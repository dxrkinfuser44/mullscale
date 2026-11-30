//! Streaming-subscription quota.
//!
//! One peer must not be able to take every subscription slot, and read-only
//! peers must never take the slots reserved for operators, so the operator
//! (and the UI of an administrator) can always watch state.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use super::acl::Role;

/// Maximum concurrent streaming subscriptions.
pub const MAX_SUBSCRIPTIONS: usize = 32;
/// Subscriptions only operators can use.
pub const OPERATOR_RESERVE: usize = 8;
/// Subscriptions per peer identity (the UI holds two, `watch` one).
pub const MAX_PER_PEER: usize = 6;

/// Why a subscription was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refused {
    /// This peer already holds its share.
    PeerLimit,
    /// No slot is free for this role.
    Full,
}

/// Shared quota state.
#[derive(Debug, Clone)]
pub struct Quota {
    all: Arc<Semaphore>,
    read_only: Arc<Semaphore>,
    per_peer: Arc<Mutex<HashMap<u32, usize>>>,
    limit: usize,
}

impl Default for Quota {
    fn default() -> Self {
        Self::new(MAX_SUBSCRIPTIONS, OPERATOR_RESERVE, MAX_PER_PEER)
    }
}

/// A held subscription slot; released on drop.
#[derive(Debug)]
pub struct Slot {
    _all: OwnedSemaphorePermit,
    _read_only: Option<OwnedSemaphorePermit>,
    per_peer: Arc<Mutex<HashMap<u32, usize>>>,
    peer: u32,
}

impl Drop for Slot {
    fn drop(&mut self) {
        if let Ok(mut map) = self.per_peer.lock()
            && let Some(n) = map.get_mut(&self.peer)
        {
            *n -= 1;
            if *n == 0 {
                map.remove(&self.peer);
            }
        }
    }
}

impl Quota {
    /// Quota of `total` slots, `reserve` of them operator-only, at most
    /// `per_peer` per peer.
    pub fn new(total: usize, reserve: usize, per_peer: usize) -> Self {
        Self {
            all: Arc::new(Semaphore::new(total)),
            read_only: Arc::new(Semaphore::new(total.saturating_sub(reserve))),
            per_peer: Arc::new(Mutex::new(HashMap::new())),
            limit: per_peer,
        }
    }

    /// Takes a slot for `peer` (an identity such as the uid) in `role`.
    pub fn acquire(&self, peer: u32, role: Role) -> Result<Slot, Refused> {
        let mut map = self.per_peer.lock().map_err(|_| Refused::Full)?;
        if map.get(&peer).copied().unwrap_or(0) >= self.limit {
            return Err(Refused::PeerLimit);
        }
        let read_only = if role == Role::Operator {
            None
        } else {
            Some(
                Arc::clone(&self.read_only)
                    .try_acquire_owned()
                    .map_err(|_| Refused::Full)?,
            )
        };
        let all = Arc::clone(&self.all)
            .try_acquire_owned()
            .map_err(|_| Refused::Full)?;
        *map.entry(peer).or_insert(0) += 1;
        Ok(Slot {
            _all: all,
            _read_only: read_only,
            per_peer: Arc::clone(&self.per_peer),
            peer,
        })
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn one_peer_cannot_take_everything() {
        let q = Quota::new(10, 3, 2);
        let a = q.acquire(1000, Role::ReadOnly).unwrap();
        let _b = q.acquire(1000, Role::ReadOnly).unwrap();
        assert_eq!(
            q.acquire(1000, Role::ReadOnly).unwrap_err(),
            Refused::PeerLimit
        );
        // Another peer is unaffected; releasing frees the share.
        let _c = q.acquire(1001, Role::ReadOnly).unwrap();
        drop(a);
        let _d = q.acquire(1000, Role::ReadOnly).unwrap();
    }

    #[test]
    fn read_only_peers_leave_the_operator_reserve() {
        let q = Quota::new(10, 3, 100);
        let mut held = Vec::new();
        for uid in 0..7 {
            held.push(q.acquire(uid, Role::ReadOnly).unwrap());
        }
        assert_eq!(q.acquire(50, Role::ReadOnly).unwrap_err(), Refused::Full);
        for uid in 100..103 {
            held.push(q.acquire(uid, Role::Operator).unwrap());
        }
        assert_eq!(q.acquire(104, Role::Operator).unwrap_err(), Refused::Full);
        held.clear();
        assert!(q.acquire(50, Role::ReadOnly).is_ok());
    }

    #[test]
    fn counts_return_to_zero() {
        let q = Quota::new(4, 1, 2);
        drop(q.acquire(1, Role::Operator).unwrap());
        assert!(q.per_peer.lock().unwrap().is_empty());
    }
}
