//! A named local endpoint: where one is on this system ([`path_of`]), the
//! one rule for every part of Xmip that names one — the named pipe
//! transport and a node's local operate listener (ADR-0014, amendment
//! 2026-10-13) — and the named pipe itself, made, accepted, connected to,
//! read and written (ADR-0014, amendment 2026-10-21).
//!
//! On Windows a named pipe is a kernel object under `\\.\pipe\`, made
//! through the system's own calls in `system/pipe/`, inside the one folder
//! of this crate that crosses a C interface (`test/Unsafe.Test.ps1`). On Unix
//! the transport's pipe is a FIFO, a file, and a bare name is a file in the
//! temporary directory; a node's local endpoint there is a Unix domain
//! socket, which the standard library makes. A name that already is a path
//! is taken as one. [`Listener`], [`Stream`] and [`connect`] are the same
//! on both, so a caller names no system.

use std::path::PathBuf;

/// The value of a Windows service's own registration that states the local
/// endpoint its node serves: written as the node is installed, by an
/// administrator alone, and read by a surface to know whose the pipe is
/// (`Stream::verify_operations_owner`; ADR-0014, amendment 2026-12-28).
pub const ENDPOINT_VALUE: &str = "LocalEndpoint";

cfg_select! {
    unix => {
        mod unix;
        pub use unix::{Listener, Stream, connect};
    }
    windows => {
        mod windows;
        pub use windows::{Cancel, IDENTIFICATION, Listener, Stream, connect, openers, running_as};
    }
    _ => {}
}

/// The operating system's path for an endpoint called `name`: as given
/// where it already is a path, `\\.\pipe\<name>` on Windows otherwise, and
/// a file in the temporary directory on Unix otherwise.
#[must_use]
#[expect(
    clippy::disallowed_methods,
    reason = "a named endpoint on Unix is a file in the temporary directory, as one on \
              Windows is under \\\\.\\pipe (rust-style.md 5f)"
)]
pub fn path_of(name: &str) -> PathBuf {
    if name.contains(['/', '\\']) {
        return PathBuf::from(name);
    }
    if cfg!(windows) {
        PathBuf::from(format!("\\\\.\\pipe\\{name}"))
    } else {
        std::env::temp_dir().join(name)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::assert_matches;
    use std::io::{Read, Write};
    use std::time::{Duration, Instant};

    fn fresh(name: &str) -> PathBuf {
        use std::sync::atomic::{AtomicU32, Ordering};
        static COUNTER: AtomicU32 = AtomicU32::new(1);
        let count = COUNTER.fetch_add(1, Ordering::Relaxed);
        path_of(&format!("xmip-net-{name}-{}-{count}", std::process::id()))
    }

    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "asserts where a bare name lands on Unix"
    )]
    fn a_bare_name_becomes_the_systems_path_and_a_path_stays() {
        let bare = path_of("orders");
        if cfg!(windows) {
            assert_eq!(bare, PathBuf::from("\\\\.\\pipe\\orders"));
        } else {
            assert_eq!(bare, std::env::temp_dir().join("orders"));
        }
        assert_eq!(
            path_of("/run/xmip/orders"),
            PathBuf::from("/run/xmip/orders")
        );
        assert_eq!(
            path_of("\\\\server\\pipe\\orders"),
            PathBuf::from("\\\\server\\pipe\\orders")
        );
    }

    #[test]
    fn an_accept_never_returns_without_a_client() {
        let listener = Listener::bind(&fresh("nobody"), &[]).expect("it should be made");
        for _ in 0..3 {
            let began = Instant::now();
            let Err(error) = listener.accept(Some(Duration::from_millis(50))) else {
                panic!("an accept returned with nobody there");
            };
            let waited = began.elapsed();
            assert_eq!(error.kind(), std::io::ErrorKind::TimedOut, "{error}");
            // How soon after is the timing program's (tests/measured).
            assert!(
                waited >= Duration::from_millis(45),
                "gave up after {waited:?}"
            );
        }
        // The pipe still listens after its waits ran out.
        let path = listener.path().to_path_buf();
        let writer = std::thread::spawn(move || {
            connect(&path, Some(Duration::from_secs(5)))
                .and_then(|mut stream| stream.write_all(b"late"))
        });
        let mut stream = listener
            .accept(Some(Duration::from_secs(5)))
            .expect("the connection should be accepted");
        let mut read = Vec::new();
        stream
            .read_to_end(&mut read)
            .expect("the read should succeed");
        writer
            .join()
            .expect("the writer should end")
            .expect("the write should succeed");
        assert_eq!(read, b"late");
    }

    #[test]
    fn one_client_is_exactly_one_connection() {
        let listener = Listener::bind(&fresh("one"), &[]).expect("it should be made");
        for round in 0..20u8 {
            let path = listener.path().to_path_buf();
            let writer = std::thread::spawn(move || {
                connect(&path, Some(Duration::from_secs(5)))
                    .and_then(|mut stream| stream.write_all(&[round; 3]))
            });
            let mut stream = listener
                .accept(Some(Duration::from_secs(5)))
                .expect("the connection should be accepted");
            let mut read = Vec::new();
            stream
                .read_to_end(&mut read)
                .expect("it should read to its end");
            writer
                .join()
                .expect("the writer should end")
                .expect("the write should succeed");
            assert_eq!(read, [round; 3], "the client's own connection, whole");
            let second = listener.accept(Some(Duration::from_millis(30)));
            assert_matches!(
                second,
                Err(_),
                "round {round}: one client gave a second connection"
            );
        }
    }

    /// On Windows a client may connect before the accept begins; a FIFO's
    /// writer waits for its reader.
    #[cfg(windows)]
    #[test]
    fn a_client_that_closes_before_the_accept_is_one_empty_connection() {
        let listener = Listener::bind(&fresh("gone"), &[]).expect("it should be made");
        drop(
            connect(listener.path(), Some(Duration::from_secs(5)))
                .expect("the connection should be made"),
        );
        let mut stream = listener
            .accept(Some(Duration::from_secs(5)))
            .expect("the connection should be accepted");
        let mut read = Vec::new();
        stream
            .read_to_end(&mut read)
            .expect("the read should succeed");
        assert_eq!(read, [] as [u8; 0]);
        assert_matches!(listener.accept(Some(Duration::from_millis(30))), Err(_));
    }

    #[test]
    fn nothing_made_there_cannot_be_connected_to() {
        let error = connect(&fresh("unmade"), Some(Duration::from_millis(50)))
            .expect_err("a pipe nothing made should refuse a connection");
        assert_eq!(error.kind(), std::io::ErrorKind::NotFound, "{error}");
    }

    #[cfg(windows)]
    #[test]
    fn a_caller_lends_its_account_for_identification_alone() {
        let listener = Listener::bind(&fresh("lent"), &[]).expect("it should be made");
        let path = listener.path().to_path_buf();
        let client = std::thread::spawn(move || {
            let mut stream = connect(&path, Some(Duration::from_secs(5)))
                .expect("the connection should be made");
            stream
                .verify_operations_owner("xmip-no-such-node-4711")
                .expect("current test account");
            assert_matches!(stream.lent(), Err(_), "the client's end has no client");
            stream.write_all(b"x").expect("the write should succeed");
            let mut back = [0u8; 1];
            stream.read_exact(&mut back).map(|()| back)
        });
        let mut served = listener
            .accept(None)
            .expect("the connection should be accepted");
        let (_, level) = served.lent().expect("the client's token should be lent");
        assert_eq!(level, IDENTIFICATION, "identification alone");
        let caller = served.caller().expect("the caller should be named");
        assert!(caller.contains('\\'), "DOMAIN\\user: {caller}");
        // This process's own account, by its token, is the one it lent.
        assert_eq!(
            running_as().expect("this process's account should be named"),
            caller
        );
        assert_eq!(served.peer_process(), Some(std::process::id()));
        let mut first = [0u8; 1];
        served
            .read_exact(&mut first)
            .expect("what was read ahead should be read again");
        assert_eq!(first, *b"x");
        served
            .write_all(b"y")
            .expect("the request should be answered");
        // The answer reaches the connection the caller made: one, not a
        // second opened behind it.
        let heard = client.join().expect("the client should end");
        assert_eq!(
            heard.expect("the request should be answered on its own connection"),
            *b"y"
        );
    }

    #[cfg(windows)]
    #[test]
    fn an_admitted_account_may_read_and_write_and_a_name_nobody_has_is_refused() {
        let domain = std::env::var("USERDOMAIN").expect("USERDOMAIN should be set");
        let user = std::env::var("USERNAME").expect("USERNAME should be set");
        let sddl = openers(&[format!("{domain}\\{user}")])
            .expect("this test's account should be admitted");
        let always = openers(&[]).expect("the empty case should be accepted");
        let admitted = sddl
            .strip_prefix(&always)
            .expect("the openers should come first");
        assert!(admitted.starts_with("(A;;0x12008b;;;S-1-"), "{sddl}");
        assert!(admitted.ends_with(')') && admitted.matches('(').count() == 1);
        let nobody = openers(&["XMIP-NO-SUCH\\nobody-at-all".to_string()])
            .expect_err("a name nobody has should be refused");
        assert!(nobody.contains("knows no account or group"), "{nobody}");
    }

    #[cfg(windows)]
    #[test]
    fn a_connections_reads_end_as_one_waits_as_it_begins_and_before_it_does() {
        for round in 0..100 {
            let listener = Listener::bind(&fresh("reads"), &[]).expect("it should be made");
            let patience = Some(Duration::from_secs(5));
            let client = connect(listener.path(), patience).expect("connected");
            let mut served = listener.accept(None).expect("accepted");
            let reads = served.reads().expect("its reads");
            let cut = reads.cut();
            let (tell, told) = std::sync::mpsc::channel();
            let reading = std::thread::spawn(move || {
                tell.send(()).expect("told");
                let mut once = || reads.read(|| served.read(&mut [0; 1]));
                (once(), once())
            });
            told.recv().expect("the reader runs");
            for _ in 0..round * 100 {
                std::hint::spin_loop();
            }
            cut.end();
            // Joined, both ended: a read missed would wait for good.
            let (first, second) = reading.join().expect("the reader ends");
            for read in [first, second] {
                let ended = read.expect_err("an ended read should fail");
                assert_eq!(ended.kind(), std::io::ErrorKind::ConnectionAborted);
            }
            drop(client);
        }
    }

    #[cfg(windows)]
    #[test]
    fn a_read_waiting_on_its_peer_is_ended_by_its_cancel() {
        let listener = Listener::bind(&fresh("cancel"), &[]).expect("it should be made");
        let client = connect(listener.path(), Some(Duration::from_secs(5)))
            .expect("the connection should be made");
        let mut served = listener
            .accept(None)
            .expect("the connection should be accepted");
        let cancel = served.cancel();
        let ended = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let canceler = std::thread::spawn({
            let ended = std::sync::Arc::clone(&ended);
            move || {
                // Again until the read has ended: a cancel before the read
                // began cancels nothing.
                while !ended.load(std::sync::atomic::Ordering::Acquire) {
                    cancel.cancel();
                    std::thread::sleep(Duration::from_millis(1));
                }
            }
        });
        let mut buffer = [0u8; 1];
        let read = served.read(&mut buffer);
        ended.store(true, std::sync::atomic::Ordering::Release);
        canceler.join().expect("the canceler should end");
        assert_matches!(read, Err(_), "the cancel ends the read");
        drop(client);
    }
}
