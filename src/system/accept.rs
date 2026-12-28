//! The TCP accept's calls into Windows (`crate::accepting::Door`): one
//! connection taken by `AcceptEx`, its end waited for beside the event that
//! stops the listener (`super::overlapped`), so a stop ends an accept with
//! no connection made to wake it. A connection to loopback takes Windows
//! 0.7 to 1.3 ms (measured 2026-12-28), all of a stop's millisecond.
#![expect(
    unsafe_code,
    reason = "a connection is accepted beside a stop through Winsock's C interface"
)]

use std::io;
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::os::windows::io::{AsRawSocket, FromRawSocket, RawSocket};

use windows_sys::Win32::Networking::WinSock::{
    AF_INET, AF_INET6, AcceptEx, INVALID_SOCKET, IPPROTO_TCP, SO_UPDATE_ACCEPT_CONTEXT,
    SOCK_STREAM, SOCKADDR_STORAGE, SOCKET, SOL_SOCKET, WSA_FLAG_NO_HANDLE_INHERIT,
    WSA_FLAG_OVERLAPPED, WSASocketW, setsockopt,
};

use super::overlapped::{Event, On, waited};

/// What `AcceptEx` writes each address in: the longest and 16 bytes, as it
/// asks.
const ADDRESS: usize = size_of::<SOCKADDR_STORAGE>() + 16;

/// The next connection to `listener`, which listens at `at`, waited for
/// until `stop` is set.
///
/// # Errors
///
/// `Interrupted` where `stop` was set first; otherwise where no socket is
/// made or the connection went before it was taken.
pub(crate) fn accept(
    listener: &TcpListener,
    at: &SocketAddr,
    stop: &Event,
) -> io::Result<(TcpStream, SocketAddr)> {
    let family = if at.is_ipv4() { AF_INET } else { AF_INET6 };
    // SAFETY: no protocol information is handed over; the socket is owned
    // below.
    let taken = unsafe {
        WSASocketW(
            i32::from(family),
            SOCK_STREAM,
            IPPROTO_TCP,
            std::ptr::null(),
            0,
            WSA_FLAG_OVERLAPPED | WSA_FLAG_NO_HANDLE_INHERIT,
        )
    };
    if taken == INVALID_SOCKET {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: a socket just made, owned by nothing else.
    let stream = unsafe { TcpStream::from_raw_socket(taken as RawSocket) };
    let listening = SOCKET::try_from(listener.as_raw_socket()).map_err(io::Error::other)?;
    let mut addresses = [0u8; ADDRESS * 2];
    let mut read = 0u32;
    let length = u32::try_from(ADDRESS).map_err(io::Error::other)?;
    let event = Event::new()?;
    waited(
        On::Socket(listening),
        &event,
        None,
        Some(stop),
        |overlapped| {
            // SAFETY: both sockets are open, and `addresses`, `read` and the
            // OVERLAPPED live until the accept has ended, which `waited` waits
            // for; no byte is read with the connection.
            unsafe {
                AcceptEx(
                    listening,
                    taken,
                    addresses.as_mut_ptr().cast(),
                    0,
                    length,
                    length,
                    &raw mut read,
                    overlapped,
                )
            }
        },
    )?;
    let option = (&raw const listening).cast();
    let size = i32::try_from(size_of::<SOCKET>()).map_err(io::Error::other)?;
    // SAFETY: the option is the listening socket's handle, as Winsock asks,
    // so the connection's names and shutdown answer.
    let updated = unsafe { setsockopt(taken, SOL_SOCKET, SO_UPDATE_ACCEPT_CONTEXT, option, size) };
    if updated != 0 {
        return Err(io::Error::last_os_error());
    }
    let peer = stream.peer_addr()?;
    Ok((stream, peer))
}
