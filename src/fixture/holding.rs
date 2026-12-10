//! Peers that hold a listener up rather than ask it anything, for the
//! tests of every listener of Xmip's own parts held to its counts
//! (`accepting::Counts`) and its handshake bounded in all (`tls::bounded`):
//! one that connects and says nothing ([`silent`]), one that sends a TLS
//! `ClientHello` a byte at a time ([`Dribbling`]), and whether the listener
//! closed a connection ([`closed`]). Written once for the operate plane's,
//! Xmip Storage's and the sync plane's tests (2026-12-02).

use std::io::{Read, Write};
use std::net::{Shutdown, SocketAddr, TcpStream};
use std::thread::{self, JoinHandle};
use std::time::Duration;

/// How often a dribbling peer sends its next byte: each read a listener
/// makes gets one long before its own wait could end.
const DRIBBLE: Duration = Duration::from_millis(20);

/// A connection to `at` that says nothing, waiting `patience` at most on
/// each read.
///
/// # Panics
///
/// Where it does not connect within `patience`: a test's peer, failing it.
#[must_use]
#[expect(
    clippy::expect_used,
    reason = "test support alone: a peer that cannot connect fails the test that made it"
)]
pub fn silent(at: SocketAddr, patience: Duration) -> TcpStream {
    let tcp = crate::connect(at, Some(patience)).expect("the listener should take a connection");
    tcp.set_read_timeout(Some(patience))
        .expect("a connected socket should take a read timeout");
    tcp
}

/// Whether the listener closed `tcp`: a read that ends, rather than one
/// that waits its timeout out.
#[must_use]
pub fn closed(tcp: &mut TcpStream) -> bool {
    let mut byte = [0u8; 1];
    match tcp.read(&mut byte) {
        Ok(0) => true,
        Ok(_) => false,
        Err(error) => !crate::timed_out(&error),
    }
}

/// A connection sending a TLS record of a `ClientHello` 512 bytes long, a
/// byte each 20 ms, and the thread sending it.
#[derive(Debug)]
pub struct Dribbling {
    /// The connection, read by the test to see the listener close it.
    pub tcp: TcpStream,
    sending: Option<JoinHandle<()>>,
}

impl Dribbling {
    /// A connection to `at` dribbling its hello, waiting `patience` at most
    /// on each read.
    ///
    /// # Panics
    ///
    /// Where it does not connect within `patience`, or its socket cannot be
    /// shared with its sending thread.
    #[must_use]
    #[expect(
        clippy::expect_used,
        reason = "test support alone: a peer whose socket cannot be shared fails the test that \
                  made it"
    )]
    pub fn to(at: SocketAddr, patience: Duration) -> Self {
        let tcp = silent(at, patience);
        let mut writing = tcp
            .try_clone()
            .expect("a connected socket should be shared with its sending thread");
        let sending = thread::spawn(move || {
            let record = [0x16_u8, 0x03, 0x01, 0x02, 0x00, 0x01];
            for byte in record.into_iter().chain(std::iter::repeat(0)).take(517) {
                if writing.write_all(&[byte]).is_err() {
                    return;
                }
                thread::sleep(DRIBBLE);
            }
        });
        Self {
            tcp,
            sending: Some(sending),
        }
    }

    /// Hung up, so its thread ends at its next byte, and that thread
    /// joined.
    ///
    /// # Errors
    ///
    /// Where the sending thread panicked, as [`JoinHandle::join`].
    pub fn stop(mut self) -> thread::Result<()> {
        self.hang_up();
        self.sending.take().map_or(Ok(()), JoinHandle::join)
    }

    /// The connection shut both ways: the sending thread's next byte fails,
    /// and it ends.
    fn hang_up(&self) {
        #[expect(
            clippy::let_underscore_must_use,
            reason = "a connection the listener closed first is hung up already"
        )]
        let _ = self.tcp.shutdown(Shutdown::Both);
    }
}

impl Drop for Dribbling {
    /// Hung up, so its thread ends at its next byte. Never waited for: a
    /// drop does not block, and [`Dribbling::stop`] waits.
    fn drop(&mut self) {
        self.hang_up();
    }
}
