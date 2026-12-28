//! A connection's reads, ended at once from another thread: how a stop
//! reaches a thread that waits on its peer (open problems 342 and 100).
//!
//! The thread that reads holds [`Reads`] and makes each read through
//! [`Reads::read`]; whoever stops it holds a [`Cut`] and calls
//! [`Cut::end`]. A read that waits ends then, and every later one before it
//! begins, on every operating system, and nobody looks between short
//! timeouts whether a stop came.
//!
//! **Only a read that waits is ended.** A connection answering what it was
//! asked is left to: its thread finds the end at its next read, its answer
//! written. Windows resets a connection whose reading side was shut while
//! a request lies unread, and the answer under way goes with it (measured
//! 2026-12-28).
//!
//! **How a read is woken.** The socket's reading side is shut, which ends a
//! read waiting on Linux and macOS and refuses each later one everywhere.
//! Windows leaves the one waiting to wait, so there it is cancelled after
//! (`crate::system::cancel`): shut first, a read that had not begun is
//! refused, and one that had is there to cancel, so none is missed.
//!
//! A [`Cut`] keeps no connection open: once its reads are gone it ends
//! nothing. A listener keeps those of the connections it answers in
//! [`Cuts`].

use std::fmt;
use std::io::{ErrorKind, Result};
use std::net::{Shutdown, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, Weak};

use crate::Locked;

/// What ends a read that waits, and each after it.
type Wakes = Box<dyn Fn() + Send + Sync>;

struct Shared {
    ended: AtomicBool,
    /// Whether a read is under way, set before the end is looked at, as the
    /// end is set before this is: one of the two sees the other.
    waiting: AtomicBool,
    wakes: Wakes,
}

/// A connection's reads, held by the thread that makes them.
pub struct Reads(Arc<Shared>);

/// What ends a connection's reads, from any thread.
pub struct Cut(Weak<Shared>);

impl Reads {
    /// The reads of `socket`.
    ///
    /// # Errors
    ///
    /// Where the system gives no second handle to the socket.
    pub fn of(socket: &TcpStream) -> Result<Self> {
        let socket = socket.try_clone()?;
        Ok(Self::woken_by(move || {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "a socket its peer closed already cannot be shut, and has no read waiting"
            )]
            let _ = socket.shutdown(Shutdown::Read);
            #[cfg(windows)]
            crate::system::cancel::cancel(&socket);
        }))
    }

    /// The reads of a Unix socket.
    ///
    /// # Errors
    ///
    /// As [`Reads::of`].
    #[cfg(unix)]
    pub fn of_unix(socket: &std::os::unix::net::UnixStream) -> Result<Self> {
        let socket = socket.try_clone()?;
        Ok(Self::woken_by(move || {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "a socket its peer closed already cannot be shut, and has no read waiting"
            )]
            let _ = socket.shutdown(Shutdown::Read);
        }))
    }

    /// Reads `wakes` ends: the one that waits, and each after it.
    pub fn woken_by(wakes: impl Fn() + Send + Sync + 'static) -> Self {
        Self(Arc::new(Shared {
            ended: AtomicBool::new(false),
            waiting: AtomicBool::new(false),
            wakes: Box::new(wakes),
        }))
    }

    /// What ends them from another thread.
    #[must_use]
    pub fn cut(&self) -> Cut {
        Cut(Arc::downgrade(&self.0))
    }

    /// Whether they were ended.
    #[must_use]
    pub fn ended(&self) -> bool {
        self.0.ended.load(Ordering::SeqCst)
    }

    /// `wait`, a wait on the peer the end wakes: what it came to, or nothing
    /// where the end came before it began.
    pub fn waited<T>(&self, wait: impl FnOnce() -> T) -> Option<T> {
        self.0.waiting.store(true, Ordering::SeqCst);
        let came = (!self.ended()).then(wait);
        self.0.waiting.store(false, Ordering::SeqCst);
        came
    }

    /// One read, `read`, of how many bytes: what it read, where it read
    /// anything, even as the end came.
    ///
    /// # Errors
    ///
    /// The read's own, or `ConnectionAborted` once the reads were ended.
    pub fn read(&self, read: impl FnOnce() -> Result<usize>) -> Result<usize> {
        match self.waited(read) {
            Some(Ok(count)) if count > 0 => Ok(count),
            Some(came) if !self.ended() => came,
            _ => Err(ErrorKind::ConnectionAborted.into()),
        }
    }
}

impl Cut {
    /// End the reads: the one waiting now, and every one after. Once is
    /// enough; nothing where the connection has gone.
    pub fn end(&self) {
        let Some(shared) = self.0.upgrade() else {
            return;
        };
        if !shared.ended.swap(true, Ordering::SeqCst) && shared.waiting.load(Ordering::SeqCst) {
            (shared.wakes)();
        }
    }
}

/// The reads of every connection a listener answers, ended as it stops:
/// those it has, and each it takes after.
#[derive(Default)]
pub struct Cuts(Mutex<Taken>);

#[derive(Default)]
struct Taken {
    ended: bool,
    cuts: Vec<Cut>,
}

impl Cuts {
    /// A connection taken, `reads` its own: ended at once where the listener
    /// has stopped. What connections that have gone left is let go of.
    pub fn take(&self, reads: &Reads) {
        let cut = reads.cut();
        let mut taken = self.0.locked();
        if taken.ended {
            drop(taken);
            return cut.end();
        }
        taken.cuts.retain(|cut| cut.0.strong_count() > 0);
        taken.cuts.push(cut);
    }

    /// `reads` this end's no more: what it stopped is over, and the
    /// connection goes on.
    pub fn release(&self, reads: &Reads) {
        let own = Arc::as_ptr(&reads.0);
        self.0.locked().cuts.retain(|cut| cut.0.as_ptr() != own);
    }

    /// End every connection's reads. Once is enough.
    pub fn end(&self) {
        let cuts = {
            let mut taken = self.0.locked();
            taken.ended = true;
            std::mem::take(&mut taken.cuts)
        };
        for cut in cuts {
            cut.end();
        }
    }
}

impl fmt::Debug for Cuts {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Cuts").finish_non_exhaustive()
    }
}

impl fmt::Debug for Reads {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Reads")
            .field("ended", &self.ended())
            .finish_non_exhaustive()
    }
}

impl fmt::Debug for Cut {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Cut").finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::mpsc;
    use std::time::Duration;

    use super::*;

    /// How long a read that should have been ended is given before the test
    /// fails rather than hangs.
    const LOST: Duration = Duration::from_secs(5);

    fn pair() -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("a port");
        let near = TcpStream::connect(listener.local_addr().expect("bound")).expect("connected");
        let (far, _) = listener.accept().expect("accepted");
        far.set_read_timeout(Some(LOST)).expect("a timeout");
        (near, far)
    }

    /// The kind a read of nothing fails with as it is ended.
    fn ended(reads: &Reads, mut far: &TcpStream) -> ErrorKind {
        reads
            .read(|| far.read(&mut [0; 8]))
            .expect_err("an ended read should fail")
            .kind()
    }

    #[test]
    fn a_read_is_ended_as_it_waits_as_it_begins_and_before_it_does() {
        for round in 0..200 {
            let (near, far) = pair();
            let reads = Reads::of(&far).expect("its reads");
            let cut = reads.cut();
            let (tell, told) = mpsc::channel();
            let reading = std::thread::spawn(move || {
                tell.send(()).expect("told");
                (ended(&reads, &far), ended(&reads, &far))
            });
            told.recv().expect("the reader runs");
            // Some rounds end it as it begins, the others once it is there.
            for _ in 0..round * 50 {
                std::hint::spin_loop();
            }
            cut.end();
            let aborted = ErrorKind::ConnectionAborted;
            let kinds = reading.join().expect("the reader ends");
            assert_eq!(kinds, (aborted, aborted), "round {round}");
            drop(near);
        }
    }

    #[test]
    fn a_connection_answering_as_its_reads_end_is_answered_in_full() {
        let (mut near, mut far) = pair();
        near.write_all(b"ask").expect("asked");
        let reads = Reads::of(&far).expect("its reads");
        let mut asked = [0; 3];
        assert_eq!(reads.read(|| far.read(&mut asked)).expect("read"), 3);
        // Another request lies unread as the end comes.
        near.write_all(b"again").expect("asked again");
        reads.cut().end();
        far.write_all(b"answer").expect("answered");
        let mut answer = [0; 6];
        near.read_exact(&mut answer).expect("the whole answer");
        assert_eq!(&answer, b"answer");
        assert_eq!(ended(&reads, &far), ErrorKind::ConnectionAborted);
    }

    #[test]
    fn a_listeners_stop_ends_the_connections_it_has_and_each_it_takes_after() {
        let cuts = Cuts::default();
        let (_near, far) = pair();
        let had = Reads::of(&far).expect("its reads");
        cuts.take(&had);
        cuts.end();
        assert_eq!(ended(&had, &far), ErrorKind::ConnectionAborted);
        let after = Reads::of(&far).expect("its reads");
        cuts.take(&after);
        assert!(after.ended());
    }

    #[test]
    fn a_connection_a_stop_let_go_of_is_not_ended_by_it() {
        let cuts = Cuts::default();
        let (mut near, mut far) = pair();
        let reads = Reads::of(&far).expect("its reads");
        cuts.take(&reads);
        cuts.release(&reads);
        cuts.end();
        near.write_all(b"on").expect("said");
        let read = reads.read(|| far.read(&mut [0; 8]));
        assert_eq!(read.expect("read on"), 2);
    }

    #[test]
    fn a_cut_keeps_no_connection_open() {
        let (mut near, far) = pair();
        let reads = Reads::of(&far).expect("its reads");
        let cut = reads.cut();
        drop((reads, far));
        near.set_read_timeout(Some(LOST)).expect("a timeout");
        assert_eq!(near.read(&mut [0; 1]).expect("closed"), 0);
        cut.end();
    }
}
