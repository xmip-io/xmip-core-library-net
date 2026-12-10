//! A loopback address no one holds, for a test that starts something later
//! to bind it, or that wants nothing listening there: the estate's one,
//! for every test that needs one (`test-support`).
//!
//! Below every operating system's ephemeral range (Linux from 32768,
//! Windows and macOS from 49152). A port the kernel chose for `:0` and a
//! test released was taken by another test's connection before the service
//! bound it, on the CI's macOS machine (2026-10-15), and by another test's
//! node in the runtime's own tests, which then took each other's
//! deliveries (2026-10-16). The kernel never hands these out by itself,
//! each test process has a block of its own, and each call takes the next
//! port of it that binds, so no two calls in one process share one. Until
//! 2026-10-16 the service tests held this, and five other tests bound `:0`
//! and let it go.
//!
//! A block is held, not only chosen. Its first port is listened on for as
//! long as the process runs, and a process whose block another holds takes
//! the next block free. Until 2026-10-21 a block was the process id's
//! alone, so two test programs run at once shared one whenever their ids
//! met in it, each counting from the block's first port: a port one had
//! found free, the other found free too, and bound first (the runtime's
//! plane test, 2026-10-20).
//!
//! Beside it, an HTTP/2 peer that floods `PING`s either side of a span a
//! test passes on its clock ([`pinging`]): a client in memory, what a test
//! holds an HTTP/2 server to, and a server on a connection a client opened,
//! what it holds the client to — that each counts its peer's frames in a
//! span on the Clock its caller handed it. And peers that hold a listener
//! up rather than ask it anything, silent or dribbling ([`holding`]).

pub mod holding;
pub mod pinging;

use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener};
use std::sync::LazyLock;
use std::sync::atomic::{AtomicU16, Ordering};

/// The first port of the first block.
const FIRST: u16 = 20_000;

/// How many ports each test process has, its first holding the block.
const BLOCK: u16 = 100;

/// How many blocks there are: they end at 32,000, below Linux's range.
const BLOCKS: u32 = 120;

/// The next port of this process's block, counted from its second.
static NEXT: AtomicU16 = AtomicU16::new(0);

/// The block this process holds, taken at its first use: its first port —
/// the process id's block, or the next after it that no other process
/// holds — and the listener on it that holds the block until the process
/// ends.
#[expect(
    clippy::expect_used,
    reason = "test support alone: a test process with no block free fails its test"
)]
static HELD: LazyLock<(u16, TcpListener)> = LazyLock::new(|| {
    let own = std::process::id() % BLOCKS;
    (0..BLOCKS)
        .map(|step| {
            let block = u16::try_from(own.saturating_add(step) % BLOCKS)
                .expect("a block's number should be under BLOCKS");
            FIRST.saturating_add(block.saturating_mul(BLOCK))
        })
        .find_map(|first| {
            TcpListener::bind((Ipv4Addr::LOCALHOST, first))
                .ok()
                .map(|holding| (first, holding))
        })
        .expect("a block should be free of every other test process")
});

/// An address on `127.0.0.1` no one holds.
///
/// # Panics
///
/// Where every port of this process's block is held, or every block is.
#[must_use]
pub fn unheld() -> SocketAddr {
    unheld_on(IpAddr::V4(Ipv4Addr::LOCALHOST))
}

/// An address on `ip`, a loopback address, no one holds.
///
/// # Panics
///
/// Where every port of this process's block is held, or every block is.
#[must_use]
#[expect(
    clippy::expect_used,
    reason = "test support alone: a block with no port free fails the test that asked"
)]
pub fn unheld_on(ip: IpAddr) -> SocketAddr {
    let first = block();
    // Within the block: its first port, then at most `BLOCK - 1` past it.
    (1..BLOCK)
        .map(|_| {
            let past = NEXT.fetch_add(1, Ordering::Relaxed) % (BLOCK - 1);
            first.saturating_add(1).saturating_add(past)
        })
        .find_map(|port| TcpListener::bind((ip, port)).ok())
        .expect("a port of this process's block should be free")
        .local_addr()
        .expect("a bound listener should have its address")
}

/// The first port of the block this process holds.
fn block() -> u16 {
    HELD.0
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::assert_matches;

    #[test]
    fn no_two_calls_share_a_port_and_none_is_ephemeral() {
        let one = unheld();
        let two = unheld();
        assert_ne!(one, two);
        assert!(one.ip().is_loopback());
        assert!(one.port() >= FIRST && one.port() < 32_768, "{one}");
        TcpListener::bind(one).expect("the address should be free to bind");
    }

    #[test]
    fn the_block_is_held_while_the_process_runs() {
        let address = unheld();
        let first = block();
        assert!(
            address.port() > first && address.port() < first + BLOCK,
            "{address}"
        );
        assert_matches!(
            TcpListener::bind((Ipv4Addr::LOCALHOST, first)),
            Err(_),
            "another process finds the block held"
        );
    }
}
