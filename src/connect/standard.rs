//! TCP connection attempts under the caller's deadline.

use super::{Instant, Retransmission, SocketAddr, TcpStream, io, left};

/// `address` tried, the system sending its SYN again itself: `None`
/// where the deadline passed before it was.
pub(super) fn attempt(
    address: &SocketAddr,
    deadline: Option<Instant>,
    _retransmission: Retransmission,
) -> Option<io::Result<TcpStream>> {
    match deadline {
        // bounded: the None arm: unbounded only when the caller asks for it
        None => Some(TcpStream::connect(address)),
        Some(deadline) => left(deadline).map(|left| TcpStream::connect_timeout(address, left)),
    }
}
