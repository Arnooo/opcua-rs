//! Sequence numbers (OPC 10000-6 §6.7.2.4).

use opcua_rs_crypto::SecurityPolicy;
use opcua_rs_types::StatusCode;

use crate::ChannelError;

/// Largest sequence number sent before wrapping around (`UInt32::MAX - 1024`).
pub const MAX_SEQUENCE_NUMBER: u32 = u32::MAX - 1024;
/// After a wrap-around the next sequence number must be below this value.
pub const WRAP_LIMIT: u32 = 1024;

/// Generates the sequence numbers of the messages sent on a channel.
///
/// "Legacy" rule (RSA policies and `None`): starts at 1, increments by one and wraps around to
/// 1 after [`MAX_SEQUENCE_NUMBER`] (same as node-opcua). Rule of the ECC policies
/// (OPC 10000-6 §6.7.2.4, `LegacySequenceNumbers = FALSE`): starts at 0 and wraps from
/// `UInt32::MAX` to 0. See [`for_policy`](Self::for_policy).
#[derive(Debug, Clone)]
pub struct SequenceNumberGenerator {
    next: u32,
    legacy: bool,
}

impl Default for SequenceNumberGenerator {
    fn default() -> Self {
        Self::new()
    }
}

impl SequenceNumberGenerator {
    /// Legacy rule, starts at 1.
    pub fn new() -> Self {
        Self {
            next: 1,
            legacy: true,
        }
    }

    /// Legacy rule, starts at `first` (tests).
    pub fn starting_at(first: u32) -> Self {
        Self {
            next: first,
            legacy: true,
        }
    }

    /// The rule of `policy`: legacy (starts at 1) or, for the ECC policies, starts at 0 and
    /// wraps from `UInt32::MAX` to 0.
    pub fn for_policy(policy: SecurityPolicy) -> Self {
        if policy.legacy_sequence_numbers() {
            Self::new()
        } else {
            Self {
                next: 0,
                legacy: false,
            }
        }
    }

    /// Non-legacy rule starting at `first` (tests).
    pub fn non_legacy_starting_at(first: u32) -> Self {
        Self {
            next: first,
            legacy: false,
        }
    }

    /// Returns the next sequence number.
    #[allow(clippy::should_implement_trait)]
    pub fn next(&mut self) -> u32 {
        let v = self.next;
        self.next = if self.legacy {
            if v >= MAX_SEQUENCE_NUMBER { 1 } else { v + 1 }
        } else {
            v.wrapping_add(1)
        };
        v
    }
}

/// Checks the sequence numbers received on a channel: each number must be the previous one
/// plus one, except that after a number ≥ [`MAX_SEQUENCE_NUMBER`] the sender may wrap around
/// to any value below [`WRAP_LIMIT`] (legacy rule), or only from `UInt32::MAX` to 0 (rule of
/// the ECC policies, see [`for_policy`](Self::for_policy)). The first number is accepted as
/// is. Replays, gaps and reordering fail with `BadSequenceNumberInvalid`.
#[derive(Debug, Clone, Default)]
pub struct SequenceValidator {
    last: Option<u32>,
    strict_wrap: bool,
}

impl SequenceValidator {
    /// Legacy rule, no number received yet.
    pub fn new() -> Self {
        Self {
            last: None,
            strict_wrap: false,
        }
    }

    /// The rule of `policy` (see [`SequenceNumberGenerator::for_policy`]).
    pub fn for_policy(policy: SecurityPolicy) -> Self {
        Self {
            last: None,
            strict_wrap: !policy.legacy_sequence_numbers(),
        }
    }

    /// Last accepted number.
    pub fn last(&self) -> Option<u32> {
        self.last
    }

    /// Validates `n` and records it.
    pub fn check(&mut self, n: u32) -> Result<(), ChannelError> {
        if let Some(last) = self.last {
            let next_ok = last.checked_add(1) == Some(n);
            let wrap_ok = if self.strict_wrap {
                last == u32::MAX && n == 0
            } else {
                last >= MAX_SEQUENCE_NUMBER && n < WRAP_LIMIT
            };
            if !next_ok && !wrap_ok {
                return Err(ChannelError::status(
                    StatusCode::BAD_SEQUENCE_NUMBER_INVALID,
                    format!("sequence number {n} after {last}"),
                ));
            }
        }
        self.last = Some(n);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn generator_wraps() {
        let mut g = SequenceNumberGenerator::starting_at(MAX_SEQUENCE_NUMBER - 1);
        assert_eq!(g.next(), MAX_SEQUENCE_NUMBER - 1);
        assert_eq!(g.next(), MAX_SEQUENCE_NUMBER);
        assert_eq!(g.next(), 1);
        assert_eq!(g.next(), 2);
        assert_eq!(SequenceNumberGenerator::new().next(), 1);
    }

    #[test]
    fn validator_accepts_increments_and_wrap() {
        let mut v = SequenceValidator::new();
        v.check(57).unwrap();
        v.check(58).unwrap();
        let mut v = SequenceValidator::new();
        v.check(MAX_SEQUENCE_NUMBER).unwrap();
        v.check(1).unwrap();
        v.check(2).unwrap();
        // a sender that uses the full range before wrapping
        let mut v = SequenceValidator::new();
        v.check(u32::MAX - 1).unwrap();
        v.check(u32::MAX).unwrap();
        v.check(0).unwrap();
        // wrap to 1023 is allowed, 1024 is not
        let mut v = SequenceValidator::new();
        v.check(MAX_SEQUENCE_NUMBER + 5).unwrap();
        v.check(1023).unwrap();
        let mut v = SequenceValidator::new();
        v.check(MAX_SEQUENCE_NUMBER + 5).unwrap();
        assert!(v.check(1024).is_err());
    }

    #[test]
    fn non_legacy_rule_of_ecc_policies() {
        let mut g = SequenceNumberGenerator::for_policy(SecurityPolicy::EccNistP256);
        assert_eq!((g.next(), g.next()), (0, 1));
        let mut g = SequenceNumberGenerator::non_legacy_starting_at(u32::MAX - 1);
        assert_eq!((g.next(), g.next(), g.next()), (u32::MAX - 1, u32::MAX, 0));
        assert_eq!(
            SequenceNumberGenerator::for_policy(SecurityPolicy::Basic256Sha256).next(),
            1
        );
        let mut v = SequenceValidator::for_policy(SecurityPolicy::EccNistP384);
        v.check(0).unwrap();
        v.check(1).unwrap();
        let mut v = SequenceValidator::for_policy(SecurityPolicy::EccNistP256);
        v.check(u32::MAX).unwrap();
        v.check(0).unwrap();
        // the legacy early wrap is refused
        let mut v = SequenceValidator::for_policy(SecurityPolicy::EccNistP256);
        v.check(MAX_SEQUENCE_NUMBER + 5).unwrap();
        assert!(v.check(1).is_err());
    }

    #[test]
    fn validator_rejects_replay_gap_and_early_wrap() {
        let code = |r: Result<(), ChannelError>| r.unwrap_err().status_code();
        let mut v = SequenceValidator::new();
        v.check(10).unwrap();
        assert_eq!(code(v.check(10)), StatusCode::BAD_SEQUENCE_NUMBER_INVALID);
        let mut v = SequenceValidator::new();
        v.check(10).unwrap();
        assert_eq!(code(v.check(12)), StatusCode::BAD_SEQUENCE_NUMBER_INVALID);
        let mut v = SequenceValidator::new();
        v.check(10).unwrap();
        assert_eq!(code(v.check(9)), StatusCode::BAD_SEQUENCE_NUMBER_INVALID);
        // wrap before the limit
        let mut v = SequenceValidator::new();
        v.check(MAX_SEQUENCE_NUMBER - 1).unwrap();
        assert_eq!(code(v.check(1)), StatusCode::BAD_SEQUENCE_NUMBER_INVALID);
        // after a rejected number the last accepted one is kept
        let mut v = SequenceValidator::new();
        v.check(5).unwrap();
        assert!(v.check(7).is_err());
        assert_eq!(v.last(), Some(5));
        v.check(6).unwrap();
    }
}
