//! A listener's accepting thread, which tells its own end, so the stop that
//! knocks on it waits for that and looks at nothing.
//!
//! Until 2026-12-28 a stop looked every 200 µs whether the thread had
//! ended, a sleep Windows makes half a millisecond and more of, and each
//! listener's stop was that late (open problem 342).

use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::thread::{Builder, JoinHandle};
use std::time::Duration;

use crate::Locked;

/// How long a knock that reached nobody is let rest before the next.
const REST: Duration = Duration::from_millis(1);

/// Whether the thread's work ended.
#[derive(Debug, Default)]
struct Ended {
    ended: Mutex<bool>,
    told: Condvar,
}

/// Tells the end as it is dropped, the thread's work done or panicked.
struct Tells(Arc<Ended>);

impl Drop for Tells {
    fn drop(&mut self) {
        *self.0.ended.locked() = true;
        self.0.told.notify_all();
    }
}

impl Ended {
    /// Whether the work ended, waited for at most `within`.
    fn within(&self, within: Duration) -> bool {
        let ended = self.ended.locked();
        *self
            .told
            .wait_timeout_while(ended, within, |ended| !*ended)
            .unwrap_or_else(PoisonError::into_inner)
            .0
    }
}

/// A thread that accepts, started by [`started`] and joined by [`woken`].
pub struct Accepting<T> {
    thread: JoinHandle<T>,
    ended: Arc<Ended>,
}

impl<T> std::fmt::Debug for Accepting<T> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Accepting")
            .field("ended", &self.ended)
            .finish_non_exhaustive()
    }
}

/// `work` on a thread called `name`, which accepts until it is knocked on.
///
/// # Errors
///
/// Where the system starts no thread.
pub fn started<T: Send + 'static>(
    name: &str,
    work: impl FnOnce() -> T + Send + 'static,
) -> std::io::Result<Accepting<T>> {
    let ended = Arc::<Ended>::default();
    let tells = Tells(Arc::clone(&ended));
    let thread = Builder::new().name(name.to_string()).spawn(move || {
        let _tells = tells;
        work()
    })?;
    Ok(Accepting { thread, ended })
}

/// `accepting` joined once it has heard `knock` — asked again for as long
/// as it has not ended, each knock that connected given `patience` to be
/// heard — and what it returned.
///
/// # Errors
///
/// Where the thread panicked, as [`JoinHandle::join`].
pub fn woken<T>(
    accepting: Accepting<T>,
    patience: Duration,
    mut knock: impl FnMut() -> bool,
) -> std::thread::Result<T> {
    let mut ended = accepting.ended.within(Duration::ZERO);
    while !ended {
        // A connected knock ends the accept at once; one lost is asked
        // again after a rest, never in a loop that holds a processor.
        let heard = if knock() { patience } else { REST };
        ended = accepting.ended.within(heard);
    }
    accepting.thread.join()
}
