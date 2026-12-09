//! The pause before a listener asks for a connection again after its
//! accept failed — out of handles, a connection reset before it was taken
//! — doubling while it keeps failing, from a millisecond to a tenth of a
//! second, never a loop holding a processor (`super::each`).

use std::time::Duration;

/// The shortest and the longest pause after an accept that failed.
const PAUSES: (Duration, Duration) = (Duration::from_millis(1), Duration::from_millis(100));

/// The pause before an accept is asked again.
#[derive(Default)]
pub(super) struct Backoff(Option<Duration>);

impl Backoff {
    /// An accept failed: wait, longer each time it fails again in a row.
    pub(super) fn failed(&mut self) {
        let pause = self
            .0
            .map_or(PAUSES.0, |last| last.saturating_mul(2).min(PAUSES.1));
        self.0 = Some(pause);
        std::thread::sleep(pause);
    }

    /// An accept succeeded: the next failure pauses least again.
    pub(super) const fn succeeded(&mut self) {
        self.0 = None;
    }
}

#[cfg(test)]
mod tests {
    use std::time::Instant;

    use super::*;

    #[test]
    fn an_accept_that_keeps_failing_waits_longer_each_time_and_at_most_the_longest() {
        let mut backoff = Backoff::default();
        let began = Instant::now();
        for _ in 0..3 {
            backoff.failed();
        }
        assert_eq!(backoff.0, Some(Duration::from_millis(4)));
        assert!(began.elapsed() >= Duration::from_millis(7));
        backoff.0 = Some(PAUSES.1);
        backoff.failed();
        assert_eq!(backoff.0, Some(PAUSES.1));
        backoff.succeeded();
        assert_eq!(backoff.0, None);
    }
}
