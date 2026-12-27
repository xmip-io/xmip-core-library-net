//! A named pipe on Unix: a FIFO, a special file a reader opens and a
//! writer opens, which the kernel joins. A writer's close is the end of
//! what the reader reads. A FIFO has no peer the kernel names, and admits
//! by its file's mode: its owner's alone, `0600`. Its path is claimed
//! before it is made, as a socket's is (`crate::socket_file`), and only
//! its own FIFO goes with it.
//!
//! An open of a FIFO blocks until the other end opens, so an open within
//! a time happens on a thread of its own, waited on with a deadline. An
//! open with `O_NONBLOCK` instead would return at once, and a reader's
//! would then read an end for a writer that has not arrived yet, which is
//! indistinguishable from one that has come and gone. When the deadline
//! passes, the waiting open is released by opening the other end — the one
//! thing a blocked open waits for — and closing it, so no thread is left
//! behind and nothing is handed out without its peer. Only where the path
//! no longer opens is the thread left waiting, and the deadline kept.

use std::fs::{File, OpenOptions};
use std::path::Path;
use std::sync::mpsc::{RecvTimeoutError, channel};
use std::thread::JoinHandle;
use std::time::Duration;

use crate::socket_file::{Claim, Kind, at, claimed};

/// The made end, a FIFO waiting for a writer; its FIFO, its own and
/// nothing that took its place, goes with it.
#[derive(Debug)]
pub struct Listener {
    claim: Claim,
}

impl Listener {
    /// Make the FIFO at `path`, its owner's alone, on the path claimed
    /// first: a FIFO a stopped one left there is made anew.
    ///
    /// # Errors
    ///
    /// `admit` naming anyone, which a FIFO's mode cannot say; `AddrInUse`
    /// where another holds the path; `AlreadyExists` where a file of
    /// another kind is there, which is kept; where the directory is
    /// missing or the name not permitted. Each but the first names the
    /// path.
    pub fn bind(path: &Path, admit: &[String]) -> std::io::Result<Self> {
        use nix::sys::stat::Mode;
        if !admit.is_empty() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "a FIFO admits its owner alone",
            ));
        }
        let mut claim = claimed(path, Kind::Fifo)?;
        nix::unistd::mkfifo(path, Mode::S_IRUSR | Mode::S_IWUSR)
            .map_err(|error| at(path, &error.into()))?;
        claim.made()?;
        Ok(Self { claim })
    }

    /// Where the pipe is.
    #[must_use]
    pub fn path(&self) -> &Path {
        self.claim.path()
    }

    /// The next writer's connection, once one has opened the FIFO: for as
    /// long as it takes, or within `within`.
    ///
    /// # Errors
    ///
    /// `TimedOut` where no writer came within `within`; where the FIFO
    /// could not be opened.
    pub fn accept(&self, within: Option<Duration>) -> std::io::Result<Stream> {
        opened(self.claim.path(), false, within).map(Stream)
    }
}

/// One connection, either end: the FIFO opened for reading or writing.
#[derive(Debug)]
pub struct Stream(File);

impl Stream {
    /// A FIFO has no peer the kernel names.
    #[must_use]
    #[expect(
        clippy::unused_self,
        reason = "the call a Windows pipe answers with its client's process, so a caller names \
                  no system"
    )]
    pub const fn peer_process(&self) -> Option<u32> {
        None
    }
}

impl std::io::Read for Stream {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        self.0.read(buffer)
    }
}

impl std::io::Write for Stream {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.write(bytes)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.0.flush()
    }
}

/// Open the FIFO at `path` for writing, once its reader has opened it:
/// for as long as it takes, or within `patience`.
///
/// # Errors
///
/// No FIFO there; `TimedOut` where no reader came within `patience`.
pub fn connect(path: &Path, patience: Option<Duration>) -> std::io::Result<Stream> {
    opened(path, true, patience).map(Stream)
}

/// The FIFO at `path` opened to `write` or to read, for as long as it
/// takes or within `within`, released at the deadline by its other end.
fn opened(path: &Path, write: bool, within: Option<Duration>) -> std::io::Result<File> {
    let open = move |path: &Path| OpenOptions::new().read(!write).write(write).open(path);
    let Some(within) = within else {
        return open(path);
    };
    let (handing, arrival) = channel();
    let opener = std::thread::spawn({
        let path = path.to_path_buf();
        move || {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "no one waits past the deadline, and the file handed to no one closes"
            )]
            let _ = handing.send(open(&path));
        }
    });
    match arrival.recv_timeout(within) {
        Ok(file) => {
            joined(opener)?;
            file
        }
        Err(RecvTimeoutError::Timeout) => {
            // Blocks only until the opener's own open meets it, which it
            // does whether that open has begun yet or not; the other end
            // is closed at once. Where it cannot be opened — the path
            // removed or its mode changed meanwhile — nothing meets the
            // opener, so it is left to end when a peer comes or the process
            // does, and the deadline is answered all the same. Until
            // 2026-12-27 it was joined and waited for without end (open
            // problem 560).
            match OpenOptions::new().read(write).write(!write).open(path) {
                Ok(met) => {
                    drop(met);
                    joined(opener)?;
                }
                Err(_) => drop(opener),
            }
            let peer = if write { "reader" } else { "writer" };
            Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                format!("no {peer} came within {} ms", within.as_millis()),
            ))
        }
        Err(RecvTimeoutError::Disconnected) => {
            joined(opener)?;
            Err(std::io::Error::other("the pipe's opener stopped"))
        }
    }
}

/// The thread that opened the FIFO, ended: a panic in it is the open's
/// failure, not lost. Until 2026-12-09 its join was dropped.
#[expect(
    clippy::map_err_ignore,
    reason = "a panic's payload is no text to repeat; the failure says the opener panicked"
)]
fn joined(opener: JoinHandle<()>) -> std::io::Result<()> {
    opener
        .join()
        .map_err(|_| std::io::Error::other("the pipe's opener panicked"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_accept_whose_path_is_removed_while_it_waits_still_times_out() {
        let within = Duration::from_millis(200);
        let folder = file::temporary::Folder::new("net-pipe-removed");
        let path = folder.join("in.pipe");
        let pipe = Listener::bind(&path, &[]).expect("a FIFO should be made");
        let (told, ended) = channel();
        std::thread::spawn(move || {
            let refused = pipe.accept(Some(within)).map(drop).map_err(|e| e.kind());
            told.send(refused).expect("the test should still wait");
        });
        std::thread::sleep(within / 4);
        std::fs::remove_file(&path).expect("the path should be removed");
        let answered = ended
            .recv_timeout(Duration::from_secs(10))
            .expect("the accept should answer its deadline");
        assert_eq!(answered, Err(std::io::ErrorKind::TimedOut));
    }
}
