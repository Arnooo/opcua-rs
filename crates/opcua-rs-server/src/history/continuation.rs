//! Continuation points of HistoryRead: a small cursor per point, never buffered values.

use std::collections::VecDeque;
use std::time::{Duration, Instant};

use opcua_rs_address_space::AccessContext;
use opcua_rs_crypto::random_bytes;
use opcua_rs_types::{ByteString, NodeId, StatusCode};
use parking_lot::Mutex;

use super::read::Cursor;

#[derive(Debug)]
struct Point {
    id: Vec<u8>,
    node: NodeId,
    /// Who opened the point: only valid for the same user, roles and channel protection, also
    /// when a request overlaps an ActivateSession changing them.
    owner: AccessContext,
    created: Instant,
    cursor: Cursor,
}

/// The history continuation points of a session: bounded and expiring.
#[derive(Debug, Default)]
pub struct HistoryContinuationPoints {
    points: Mutex<VecDeque<Point>>,
}

impl HistoryContinuationPoints {
    /// Number of open continuation points.
    pub fn len(&self) -> usize {
        self.points.lock().len()
    }

    /// `true` without open continuation point.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Drops every point (change of user, end of the session).
    pub fn clear(&self) {
        self.points.lock().clear();
    }

    pub(super) fn expire(&self, lifetime: Duration) {
        self.points.lock().retain(|p| p.created.elapsed() < lifetime);
    }

    /// Stores a cursor; `BadNoContinuationPoints` when `max` points are open.
    pub(super) fn add(
        &self,
        node: &NodeId,
        owner: &AccessContext,
        cursor: Cursor,
        max: usize,
    ) -> Result<ByteString, StatusCode> {
        let mut points = self.points.lock();
        if points.len() >= max {
            return Err(StatusCode::BAD_NO_CONTINUATION_POINTS);
        }
        let id = random_bytes(16);
        points.push_back(Point {
            id: id.clone(),
            node: node.clone(),
            owner: owner.clone(),
            created: Instant::now(),
            cursor,
        });
        Ok(ByteString::from(id))
    }

    /// Takes a cursor back: a continuation point is used once.
    pub(super) fn take(
        &self,
        node: &NodeId,
        owner: &AccessContext,
        id: &ByteString,
    ) -> Result<Cursor, StatusCode> {
        let mut points = self.points.lock();
        points
            .iter()
            .position(|p| p.id == id.as_bytes() && p.node == *node && p.owner == *owner)
            .and_then(|i| points.remove(i))
            .map(|p| p.cursor)
            .ok_or(StatusCode::BAD_CONTINUATION_POINT_INVALID)
    }

    /// `false` when the point does not exist.
    pub(super) fn release(&self, id: &ByteString) -> bool {
        let mut points = self.points.lock();
        let before = points.len();
        points.retain(|p| p.id != id.as_bytes());
        points.len() != before
    }
}
