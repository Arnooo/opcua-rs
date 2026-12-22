//! Publish bookkeeping of one subscription: acknowledgements, gap detection and
//! duplicate suppression (node-opcua `ClientSubscription` / `ClientSidePublishEngine`).
//!
//! Notification sequence numbers start at 1, increase by one per NotificationMessage that
//! carries notifications and wrap from `u32::MAX` to 1 (0 is never used). Keep-alive
//! messages carry the sequence number of the *next* message and are not acknowledged.

use std::collections::VecDeque;

/// Maximum number of missing messages requested with Republish for a single gap.
pub const MAX_REPUBLISH_PER_GAP: usize = 64;
const MAX_GAP: u32 = 64;
/// Number of recently received sequence numbers remembered for duplicate detection.
const RECENT: usize = 256;

/// Next sequence number after `seq` (skips 0).
pub fn next_sequence_number(seq: u32) -> u32 {
    match seq.wrapping_add(1) {
        0 => 1,
        n => n,
    }
}

/// `true` when `a` comes after `b` in the (wrapping) sequence space.
fn is_after(a: u32, b: u32) -> bool {
    let d = a.wrapping_sub(b);
    d != 0 && d < 0x8000_0000
}

/// Outcome of a received NotificationMessage.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Received {
    /// New message, to deliver and acknowledge; `missing` lists the sequence numbers skipped
    /// since the previous message (to Republish).
    New {
        /// Missing sequence numbers (oldest first, at most [`MAX_REPUBLISH_PER_GAP`]).
        missing: Vec<u32>,
    },
    /// Already received (for instance through Republish): drop it, but acknowledge again.
    Duplicate,
}

/// Sequence number state of one subscription.
#[derive(Debug, Default, Clone)]
pub struct SequenceTracker {
    /// Next expected sequence number (`None` before the first message).
    expected: Option<u32>,
    /// Acknowledgements to send with the next Publish request.
    pending_acks: Vec<u32>,
    /// Recently received sequence numbers.
    recent: VecDeque<u32>,
}

impl SequenceTracker {
    /// Empty tracker.
    pub fn new() -> Self {
        Self::default()
    }

    /// Next expected sequence number.
    pub fn expected(&self) -> Option<u32> {
        self.expected
    }

    fn remember(&mut self, seq: u32) {
        if self.recent.len() >= RECENT {
            self.recent.pop_front();
        }
        self.recent.push_back(seq);
    }

    fn gap(&self, upto: u32) -> Vec<u32> {
        let Some(mut s) = self.expected else {
            return Vec::new();
        };
        if !is_after(upto, s) {
            return Vec::new();
        }
        let mut missing = VecDeque::new();
        // walk at most 2^31 steps but keep only the most recent MAX_REPUBLISH_PER_GAP
        let distance = upto.wrapping_sub(s);
        if distance > MAX_GAP {
            s = upto.wrapping_sub(MAX_GAP);
            if s == 0 || is_after(s, upto) {
                s = 1;
            }
        }
        while s != upto && missing.len() < MAX_REPUBLISH_PER_GAP {
            if !self.recent.contains(&s) {
                missing.push_back(s);
            }
            s = next_sequence_number(s);
        }
        missing.into_iter().collect()
    }

    /// A NotificationMessage with notifications and sequence number `seq` was received.
    pub fn on_notification(&mut self, seq: u32) -> Received {
        self.pending_acks.push(seq);
        if self.recent.contains(&seq) {
            return Received::Duplicate;
        }
        let missing = self.gap(seq);
        self.remember(seq);
        match self.expected {
            Some(e) if !is_after(seq, e) && seq != e => {} // late (older) message: keep expected
            _ => self.expected = Some(next_sequence_number(seq)),
        }
        Received::New { missing }
    }

    /// A keep-alive announcing `next_seq` as the next sequence number was received.
    /// Returns the missing sequence numbers.
    pub fn on_keep_alive(&mut self, next_seq: u32) -> Vec<u32> {
        let missing = self.gap(next_seq);
        if self.expected.is_none_or(|e| is_after(next_seq, e)) {
            self.expected = Some(next_seq);
        }
        missing
    }

    /// A message obtained with Republish. Returns `false` when it was already received.
    pub fn on_republished(&mut self, seq: u32) -> bool {
        self.pending_acks.push(seq);
        if self.recent.contains(&seq) {
            return false;
        }
        self.remember(seq);
        true
    }

    /// Takes the acknowledgements to send.
    pub fn take_acks(&mut self) -> Vec<u32> {
        std::mem::take(&mut self.pending_acks)
    }

    /// Puts back acknowledgements of a Publish request that failed.
    pub fn requeue_acks(&mut self, acks: impl IntoIterator<Item = u32>) {
        for a in acks {
            if !self.pending_acks.contains(&a) {
                self.pending_acks.push(a);
            }
        }
    }

    /// Forgets everything (the subscription was recreated on the server).
    pub fn reset(&mut self) {
        *self = Self::default();
    }
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing
    )]
    use super::*;

    #[test]
    fn in_order_acks() {
        let mut t = SequenceTracker::new();
        assert_eq!(t.on_notification(1), Received::New { missing: vec![] });
        assert_eq!(t.on_notification(2), Received::New { missing: vec![] });
        assert_eq!(t.take_acks(), vec![1, 2]);
        assert!(t.take_acks().is_empty());
        assert_eq!(t.expected(), Some(3));
    }

    #[test]
    fn gap_detection_and_republish() {
        let mut t = SequenceTracker::new();
        t.on_notification(1);
        assert_eq!(t.on_notification(4), Received::New { missing: vec![2, 3] });
        assert!(t.on_republished(2));
        assert!(t.on_republished(3));
        assert!(!t.on_republished(3));
        assert_eq!(t.take_acks(), vec![1, 4, 2, 3, 3]);
        // the original (late) message 3 arriving after its republication is a duplicate
        assert_eq!(t.on_notification(3), Received::Duplicate);
        assert_eq!(t.expected(), Some(5));
    }

    #[test]
    fn keep_alive_gap() {
        let mut t = SequenceTracker::new();
        // first keep-alive only sets the expectation
        assert!(t.on_keep_alive(1).is_empty());
        assert!(t.on_keep_alive(1).is_empty());
        t.on_notification(1);
        assert!(t.on_keep_alive(2).is_empty());
        // message 2 and 3 lost: the keep-alive announces 4
        assert_eq!(t.on_keep_alive(4), vec![2, 3]);
        assert_eq!(t.expected(), Some(4));
        // keep-alives are not acknowledged
        assert_eq!(t.take_acks(), vec![1]);
    }

    #[test]
    fn requeue() {
        let mut t = SequenceTracker::new();
        t.on_notification(1);
        let acks = t.take_acks();
        t.on_notification(2);
        t.requeue_acks(acks);
        t.requeue_acks([2]);
        assert_eq!(t.take_acks(), vec![2, 1]);
    }

    #[test]
    fn wrap_around() {
        assert_eq!(next_sequence_number(u32::MAX), 1);
        let mut t = SequenceTracker::new();
        t.on_notification(u32::MAX - 1);
        assert_eq!(
            t.on_notification(2),
            Received::New {
                missing: vec![u32::MAX, 1]
            }
        );
        assert_eq!(t.expected(), Some(3));
    }

    #[test]
    fn huge_gap_is_capped() {
        let mut t = SequenceTracker::new();
        t.on_notification(1);
        let Received::New { missing } = t.on_notification(1_000_000) else {
            panic!("expected new");
        };
        assert_eq!(missing.len(), MAX_REPUBLISH_PER_GAP);
        assert_eq!(missing.last(), Some(&999_999));
    }

    #[test]
    fn reset() {
        let mut t = SequenceTracker::new();
        t.on_notification(10);
        t.reset();
        assert_eq!(t.on_notification(1), Received::New { missing: vec![] });
    }
}
