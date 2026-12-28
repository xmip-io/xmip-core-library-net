//! A listener's door: what its accepting thread takes connections at, and
//! what shuts it from another. On Windows the accept waits on the door's
//! being shut beside its next connection (`crate::system::accept`), so a
//! stop makes no connection to wake it; elsewhere a connection of the
//! listener's own does, in some fifty microseconds ([`knock`]).
//!
//! Until 2026-12-28 every listener knocked on every operating system, and a
//! stop on Windows took the 0.7 to 1.3 ms its connection did (open problem
//! 721).

use std::fmt;
use std::io::Result;
use std::net::{SocketAddr, TcpListener, TcpStream};
#[cfg(windows)]
use std::sync::Arc;
use std::time::Duration;

#[cfg(windows)]
use crate::system::overlapped::Event;

/// Where a listener's thread takes its connections.
pub struct Door {
    listener: TcpListener,
    #[cfg(windows)]
    address: SocketAddr,
    #[cfg(windows)]
    shut: Arc<Event>,
}

/// What shuts a listener's door, from any thread.
pub struct Shuts {
    address: SocketAddr,
    #[cfg(windows)]
    shut: Arc<Event>,
}

impl Door {
    /// `listener`'s door, and what shuts it.
    ///
    /// # Errors
    ///
    /// Where the listener has no address, or Windows makes no event.
    pub fn of(listener: TcpListener) -> Result<(Self, Shuts)> {
        let address = listener.local_addr()?;
        #[cfg(windows)]
        let shut = Arc::new(Event::new()?);
        let shuts = Shuts {
            address,
            #[cfg(windows)]
            shut: Arc::clone(&shut),
        };
        let door = Self {
            listener,
            #[cfg(windows)]
            address,
            #[cfg(windows)]
            shut,
        };
        Ok((door, shuts))
    }

    /// The next connection and its peer, waited for as long as the door is
    /// open.
    ///
    /// # Errors
    ///
    /// The system's own, and once the door is shut.
    pub fn accept(&self) -> Result<(TcpStream, SocketAddr)> {
        cfg_select! {
            windows => crate::system::accept::accept(&self.listener, &self.address, &self.shut),
            // bounded: a listener waits as long as it runs; a stop wakes it
            _ => self.listener.accept(),
        }
    }
}

impl Shuts {
    /// Where the listener answers.
    #[must_use]
    pub const fn address(&self) -> SocketAddr {
        self.address
    }

    /// Shut the door, its accept woken: whether it was, tried for at most
    /// `patience`. The listener says it stops before, since the accept
    /// woken may be a connection's ([`super::each`]).
    #[must_use]
    pub fn shut(&self, patience: Duration) -> bool {
        cfg_select! {
            windows => {
                let _ = patience;
                self.shut.set();
                true
            }
            _ => super::knock(self.address, patience),
        }
    }
}

impl fmt::Debug for Door {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Door")
            .field("listener", &self.listener)
            .finish_non_exhaustive()
    }
}

impl fmt::Debug for Shuts {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Shuts")
            .field("address", &self.address)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    use super::*;

    const PATIENCE: Duration = Duration::from_secs(5);

    fn doors(at: &str) -> (Door, Shuts) {
        Door::of(TcpListener::bind(at).expect("a port")).expect("a door")
    }

    #[test]
    fn a_connection_is_taken_with_its_peer_and_carries_both_ways() {
        for at in ["127.0.0.1:0", "[::1]:0"] {
            let (door, shuts) = doors(at);
            let mut near = TcpStream::connect(shuts.address()).expect("connected");
            let (mut far, peer) = door.accept().expect("taken");
            assert_eq!(peer, near.local_addr().expect("its address"));
            assert_eq!(far.local_addr().expect("its address"), shuts.address());
            near.write_all(b"asked").expect("written");
            let mut read = [0; 5];
            far.read_exact(&mut read).expect("read");
            assert_eq!(&read, b"asked");
            far.write_all(b"told").expect("written");
            drop(far);
            let mut answer = Vec::new();
            near.read_to_end(&mut answer).expect("read to its end");
            assert_eq!(answer, b"told");
        }
    }

    #[test]
    fn a_door_shut_ends_an_accept_that_waits_and_one_that_had_not_begun() {
        for before in [false, true] {
            let (door, shuts) = doors("127.0.0.1:0");
            let stopping = Arc::new(AtomicBool::new(before));
            if before {
                assert!(shuts.shut(PATIENCE), "shut");
            }
            let stopped = Arc::clone(&stopping);
            let accepting = super::super::started("a listener", move || {
                super::super::each(|| door.accept(), || stopped.load(Ordering::SeqCst), |_| {});
            })
            .expect("a thread");
            stopping.store(true, Ordering::SeqCst);
            super::super::woken(accepting, PATIENCE, || shuts.shut(PATIENCE)).expect("ended");
        }
    }
}
