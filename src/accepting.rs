//! A listener's accept, the one way the estate does it: each connection
//! taken in turn until the listener stops, a failed accept asked again
//! after a pause ([`each`]); what it takes at once counted, a connection
//! past its count closed as it is accepted ([`Counts`]); and the thread
//! waiting in it, stopped, woken as its door is shut ([`Door`]) and joined
//! ([`woken`]).
//!
//! **The accept.** One that fails — out of handles, a connection reset
//! before it was taken — is asked again after a pause that doubles while
//! it keeps failing, never in a loop holding a processor. Until 2026-12-02
//! Xmip Storage's listener and the sync plane's asked again at once, and
//! only the operate plane's and a web host's paused.
//!
//! **The counts.** A listener takes at most so many connections at once,
//! and at most so many of them in their handshake, each handshake bounded
//! in all (`tls::bounded`), so a peer that connects and says nothing, or
//! dribbles a byte at a time, holds one place for a while and never a
//! node's threads. Until 2026-12-02 the operate plane alone was bounded
//! so, its own copy in the runtime; Xmip Storage's and the sync plane's
//! listeners started a thread for every connection before its peer was
//! known (the outside review of 2026-11-28, on unbounded accepts).
//!
//! **The stop.** Windows ends the accept itself; elsewhere a connection of
//! the listener's own does. A stop asks again until the thread has heard: a wake
//! connection given up before it was accepted — on a loaded machine, or
//! with the machine's ports in use — is no connection at all, and one wake
//! lost left a listener's accept waiting for good and its stop with it (the
//! runtime's operate listener held a landing's tests 41 minutes,
//! 2026-10-20). Until then each listener knocked once, and wrote its own
//! loopback address.

mod backoff;
mod counts;
mod door;
mod thread;

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use backoff::Backoff;
pub use counts::{Counted, Counts, Limits, Refused, Taken};
pub use door::{Door, Shuts};
pub use thread::{Accepting, started, woken};

/// Each connection `accept` takes handed to `accepted`, until `stopped`
/// says the listener stops — asked as each accept returns, so a stop's
/// ([`Shuts::shut`]) ends it. A failed accept is asked again after a pause
/// that doubles while it keeps failing.
pub fn each<T>(
    mut accept: impl FnMut() -> std::io::Result<T>,
    stopped: impl Fn() -> bool,
    mut accepted: impl FnMut(T),
) {
    let mut backoff = Backoff::default();
    loop {
        let taken = accept();
        if stopped() {
            return;
        }
        match taken {
            Ok(connection) => {
                backoff.succeeded();
                accepted(connection);
            }
            Err(_) => backoff.failed(),
        }
    }
}

/// An address a connection reaches a listener at: loopback where it
/// listens on every address.
#[must_use]
pub fn wakeable(address: SocketAddr) -> SocketAddr {
    match address.ip() {
        IpAddr::V4(ip) if ip.is_unspecified() => (Ipv4Addr::LOCALHOST, address.port()).into(),
        IpAddr::V6(ip) if ip.is_unspecified() => (Ipv6Addr::LOCALHOST, address.port()).into(),
        _ => address,
    }
}

/// A connection to the listener at `address` made within `patience`:
/// whether it was, and so whether its accept was woken.
#[must_use]
pub fn knock(address: SocketAddr, patience: Duration) -> bool {
    crate::connect(wakeable(address), Some(patience)).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::assert_matches;
    use std::io::ErrorKind;
    use std::net::TcpListener;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
    use std::time::Instant;

    #[test]
    fn a_failed_accept_is_asked_again_after_a_pause_and_a_taken_one_is_handed_over() {
        let asked = AtomicU32::new(0);
        let mut handed = Vec::new();
        let began = Instant::now();
        // Four failures in a row, one taken, two failures more, and the stop.
        each(
            || match asked.fetch_add(1, Ordering::SeqCst) {
                4 => Ok(4),
                at => Err(std::io::Error::new(ErrorKind::OutOfMemory, format!("{at}"))),
            },
            || asked.load(Ordering::SeqCst) > 7,
            |taken| handed.push(taken),
        );
        assert_eq!(handed, [4]);
        // 1 + 2 + 4 + 8 ms before the one taken, 1 + 2 after it: the pause
        // starts again from the least once one is taken.
        assert!(began.elapsed() >= Duration::from_millis(18), "paused");
    }

    #[test]
    fn a_wake_lost_is_asked_again_until_the_accept_has_heard() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("it should bind");
        let address = listener.local_addr().expect("the address should be known");
        let stopping = Arc::new(AtomicBool::new(false));
        let stopped = Arc::clone(&stopping);
        let accepting = started("a listener", move || {
            loop {
                let accepted = listener.accept();
                if stopped.load(Ordering::SeqCst) {
                    return accepted.is_ok();
                }
            }
        })
        .expect("the thread should start");
        stopping.store(true, Ordering::SeqCst);
        // The first two knocks lost, as a connection given up before it
        // was accepted is; the third connects.
        let knocks = AtomicU32::new(0);
        let woke = woken(accepting, Duration::from_secs(1), || {
            knocks.fetch_add(1, Ordering::SeqCst) >= 2 && knock(address, Duration::from_secs(1))
        })
        .expect("the thread should join");
        assert!(woke, "woken by a connection");
        assert!(knocks.load(Ordering::SeqCst) >= 3, "asked again");
    }

    #[test]
    fn a_thread_that_panicked_is_told_as_it_is_joined_and_needs_no_knock_after() {
        let accepting = started("a listener", || panic!("the accept"));
        let accepting: Accepting<()> = accepting.expect("the thread should start");
        assert_matches!(woken(accepting, Duration::from_secs(1), || false), Err(_));
    }

    #[test]
    fn every_address_is_reached_at_loopback() {
        let any: SocketAddr = "0.0.0.0:7".parse().expect("the address should be known");
        assert_eq!(
            wakeable(any),
            "127.0.0.1:7"
                .parse()
                .expect("the loopback address should parse")
        );
        let any: SocketAddr = "[::]:7".parse().expect("the address should be known");
        assert_eq!(
            wakeable(any),
            "[::1]:7"
                .parse()
                .expect("the loopback address should parse")
        );
        let one: SocketAddr = "10.0.0.1:7".parse().expect("the address should be known");
        assert_eq!(wakeable(one), one);
    }
}
