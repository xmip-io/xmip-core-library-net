//! What a listener takes at once, counted: its connections, and of them
//! those still in their handshake, each within its [`Limits`]. A connection
//! past either count is closed as it is accepted, and the listener is told
//! which bound it went past, and whether it is the first since one was
//! taken: the one it tells. A place is freed as what holds it is dropped,
//! so a connection that ends, or a handshake that finishes, makes room for
//! the next. What a listener's bounds are, and what it tells and where, is
//! its own: the operate plane's, Xmip Storage's and the sync plane's.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use crate::Locked;

/// What bounds one listener.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    /// The connections answered at once.
    pub connections: usize,
    /// Of them, the handshakes in progress at once.
    pub handshakes: usize,
    /// How long one handshake may take in all.
    pub handshake_within: Duration,
}

/// One connection, or one handshake, in progress: counted until dropped.
#[derive(Debug)]
pub struct Counted(Arc<AtomicUsize>);

impl Counted {
    /// One begun on `counted`, where fewer than `most` are.
    fn begun(counted: &Arc<AtomicUsize>, most: usize) -> Option<Self> {
        counted
            .try_update(Ordering::SeqCst, Ordering::SeqCst, |now| {
                now.checked_add(1).filter(|_| now < most)
            })
            .ok()
            .map(|_| Self(Arc::clone(counted)))
    }
}

impl Drop for Counted {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

/// A connection taken: counted until `connection` is dropped, and in its
/// handshake until `handshake` is, which ends within `within` in all.
#[derive(Debug)]
pub struct Taken {
    pub connection: Counted,
    pub handshake: Counted,
    pub within: Duration,
}

/// A connection closed as it was accepted: the bound it went past,
/// `connections` or `handshakes`, the most that bound takes, and whether
/// it is the first since a connection was last taken.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Refused {
    pub bound: &'static str,
    pub most: usize,
    pub first: bool,
}

/// What one listener takes at once, counted within its [`Limits`].
#[derive(Debug)]
pub struct Counts {
    limits: Mutex<Limits>,
    connections: Arc<AtomicUsize>,
    handshakes: Arc<AtomicUsize>,
    peak_connections: AtomicUsize,
    peak_handshakes: AtomicUsize,
    /// The bound and its most of the run of refusals in hand: none since a
    /// connection was last taken.
    refusing: Mutex<Option<(&'static str, usize)>>,
}

impl Counts {
    /// A listener's counts within `limits`, nothing taken.
    #[must_use]
    pub fn new(limits: Limits) -> Self {
        Self {
            limits: Mutex::new(limits),
            connections: Arc::default(),
            handshakes: Arc::default(),
            peak_connections: AtomicUsize::default(),
            peak_handshakes: AtomicUsize::default(),
            refusing: Mutex::default(),
        }
    }

    /// Bound it by `limits` from the next connection on.
    pub fn limit(&self, limits: Limits) {
        *self.limits.locked() = limits;
    }

    /// What bounds it now.
    #[must_use]
    pub fn limits(&self) -> Limits {
        *self.limits.locked()
    }

    /// Highest concurrent use of either listener bound since the previous publication.
    #[must_use]
    #[expect(
        clippy::cast_precision_loss,
        reason = "only the displayed peak rounds counts above 2^53. Admission uses integer limits"
    )]
    pub fn peak_share(&self) -> f64 {
        let limits = self.limits();
        let share = |current: &AtomicUsize, peak: &AtomicUsize, most: usize| {
            let held = current.load(Ordering::SeqCst);
            let high = peak.swap(held, Ordering::SeqCst).max(held);
            high.min(most) as f64 / most.max(1) as f64
        };
        share(
            &self.connections,
            &self.peak_connections,
            limits.connections,
        )
        .max(share(
            &self.handshakes,
            &self.peak_handshakes,
            limits.handshakes,
        ))
    }

    /// A connection just accepted, with its handshake, taken within the
    /// limits.
    ///
    /// # Errors
    ///
    /// The bound it would go past: it is closed as it was accepted.
    pub fn take(&self) -> Result<Taken, Refused> {
        let limits = self.limits();
        let connection = self.connection(limits.connections)?;
        let handshake = Counted::begun(&self.handshakes, limits.handshakes)
            .ok_or_else(|| self.refused("handshakes", limits.handshakes))?;
        self.peak_handshakes
            .fetch_max(self.handshakes.load(Ordering::SeqCst), Ordering::SeqCst);
        *self.refusing.locked() = None;
        Ok(Taken {
            connection,
            handshake,
            within: limits.handshake_within,
        })
    }

    /// A connection just accepted that shakes no hands — one on a local
    /// endpoint the operating system proves — taken within the connections.
    ///
    /// # Errors
    ///
    /// The connections it would go past.
    pub fn take_connection(&self) -> Result<Counted, Refused> {
        let connection = self.connection(self.limits().connections)?;
        *self.refusing.locked() = None;
        Ok(connection)
    }

    /// The run of refusals in hand — what it last refused past — and none
    /// once a connection has been taken since.
    #[must_use]
    pub fn refusing(&self) -> Option<Refused> {
        self.refusing.locked().map(|(bound, most)| Refused {
            bound,
            most,
            first: false,
        })
    }

    fn connection(&self, most: usize) -> Result<Counted, Refused> {
        let held = Counted::begun(&self.connections, most)
            .ok_or_else(|| self.refused("connections", most))?;
        self.peak_connections
            .fetch_max(self.connections.load(Ordering::SeqCst), Ordering::SeqCst);
        Ok(held)
    }

    fn refused(&self, bound: &'static str, most: usize) -> Refused {
        let before = self.refusing.locked().replace((bound, most));
        Refused {
            bound,
            most,
            first: before.is_none(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::assert_matches;

    fn limits(connections: usize, handshakes: usize) -> Limits {
        Limits {
            connections,
            handshakes,
            handshake_within: Duration::from_secs(1),
        }
    }

    #[test]
    fn a_short_handshake_and_a_held_connection_have_distinct_bounds() {
        let counts = Counts::new(limits(8, 2));
        let taken = counts.take().expect("within both limits");
        drop(taken.handshake);
        assert_eq!(counts.peak_share(), 0.5);
        assert_eq!(counts.peak_share(), 0.125);
        drop(taken.connection);
        assert_eq!(counts.peak_share(), 0.125);
        assert_eq!(counts.peak_share(), 0.0);
    }

    #[test]
    fn a_count_admits_up_to_its_most_and_frees_a_place_as_one_ends() {
        let counted = Arc::new(AtomicUsize::new(0));
        let first = Counted::begun(&counted, 2).expect("the first should be there");
        let second = Counted::begun(&counted, 2).expect("the second should be there");
        assert_matches!(Counted::begun(&counted, 2), None, "the third refused");
        drop(first);
        let third = Counted::begun(&counted, 2).expect("a place should be freed");
        drop((second, third));
        assert_eq!(counted.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn a_connection_past_either_bound_is_refused_and_the_first_of_a_run_is_said_so() {
        let counts = Counts::new(limits(2, 1));
        let first = counts.take().expect("it should be taken");
        let refused = counts
            .take()
            .expect_err("a handshake past the limit should be refused");
        assert_eq!(
            (refused.bound, refused.most, refused.first),
            ("handshakes", 1, true)
        );
        let again = counts
            .take()
            .expect_err("a connection still past the limit should be refused");
        assert!(!again.first, "a run is told once");
        assert_eq!(counts.refusing().map(|run| run.bound), Some("handshakes"));
        // The handshake finished: its place is free, the connection's held.
        let Taken {
            connection,
            handshake,
            ..
        } = first;
        drop(handshake);
        let second = counts.take().expect("a handshake's place should be freed");
        assert_eq!(counts.refusing(), None, "a connection taken ends the run");
        let refused = counts
            .take()
            .expect_err("a connection past the limit should be refused");
        assert_eq!((refused.bound, refused.first), ("connections", true));
        assert_matches!(counts.take_connection(), Err(_), "a local one counts too");
        drop((connection, second));
        assert_matches!(counts.take_connection(), Ok(_));
    }

    #[test]
    fn a_limit_set_bounds_the_next_connection() {
        let counts = Counts::new(limits(1, 1));
        let held = counts.take().expect("it should be taken");
        counts.limit(limits(2, 2));
        assert_eq!(counts.limits(), limits(2, 2));
        let more = counts
            .take()
            .expect("the raised bound should admit one more");
        drop((held, more));
    }
}
