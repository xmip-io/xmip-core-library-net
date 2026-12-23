//! TCP connection attempts under the caller's deadline.

use super::{Instant, Retransmission, SocketAddr, TcpStream, io, left};

/// `address` tried, a SYN sent again after each wait nobody answered
/// while the deadline has not passed, each one a socket of its own,
/// given up at the deadline: `None` where the deadline passed before
/// the first.
pub(super) fn attempt(
    address: &SocketAddr,
    deadline: Option<Instant>,
    retransmission: Retransmission,
) -> Option<io::Result<TcpStream>> {
    connect_with(
        address,
        deadline,
        retransmission,
        crate::system::connect::attempt,
    )
}

fn connect_with(
    address: &SocketAddr,
    deadline: Option<Instant>,
    retransmission: Retransmission,
    mut explicit: impl FnMut(
        &SocketAddr,
        std::time::Duration,
        Option<std::time::Duration>,
    ) -> io::Result<TcpStream>,
) -> Option<io::Result<TcpStream>> {
    let mut tried = None;
    for wait in retransmission.waits() {
        let within = match deadline {
            None => None,
            Some(deadline) => match left(deadline) {
                Some(left) => Some(left),
                None => break,
            },
        };
        let attempt = local_port(wait, within, |remaining| explicit(address, wait, remaining));
        let unanswered =
            matches!(&attempt, Err(failed) if failed.kind() == io::ErrorKind::TimedOut);
        tried = Some(attempt);
        if !unanswered {
            break;
        }
    }
    tried
}

// Winsock offers no notification when a local port becomes free.
// Back off only on a local collision, before any Stream can be sent.
// Bound allocation by the configured SYN wait and the caller's deadline.
fn local_port<T>(
    wait: std::time::Duration,
    within: Option<std::time::Duration>,
    mut open: impl FnMut(Option<std::time::Duration>) -> io::Result<T>,
) -> io::Result<T> {
    let started = Instant::now();
    let budget = within.map_or(wait, |time| time.min(wait));
    let mut pause = budget.checked_div(1024).unwrap_or_default();
    let ceiling = budget.checked_div(8).unwrap_or_default();
    let mut result = open(within);
    while matches!(&result, Err(error) if error.kind() == io::ErrorKind::AddrInUse) {
        let remaining = budget.saturating_sub(started.elapsed());
        if pause.is_zero() || pause >= remaining {
            break;
        }
        std::thread::sleep(pause);
        let elapsed = started.elapsed();
        if elapsed >= budget {
            break;
        }
        result = open(within.map(|time| time.saturating_sub(elapsed)));
        pause = pause.saturating_mul(2).min(ceiling);
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::connect::RETRANSMISSION;
    use std::net::TcpListener;

    #[test]
    fn local_port_pressure_retries_before_sending_but_refusal_stands() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("test listener");
        let peer = listener.local_addr().expect("address");
        let mut calls = 0;
        let stream = connect_with(&peer, None, RETRANSMISSION, |target, _, _| {
            calls += 1;
            if calls == 1 {
                return Err(io::ErrorKind::AddrInUse.into());
            }
            TcpStream::connect(target)
        })
        .expect("attempt")
        .expect("the next bind should connect");
        assert_eq!(calls, 2);
        assert_eq!(stream.peer_addr().expect("connected peer"), peer);

        let refusal = connect_with(&peer, None, RETRANSMISSION, |_, _, _| {
            Err(io::ErrorKind::ConnectionRefused.into())
        })
        .expect("attempt")
        .expect_err("a refusal stands");
        assert_eq!(refusal.kind(), io::ErrorKind::ConnectionRefused);
    }
}
