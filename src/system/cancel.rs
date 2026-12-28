//! A socket's reads and writes in flight, cancelled from another thread
//! (`crate::reads`): Windows leaves a receive waiting on a socket shut
//! under it, and ends one that is cancelled.
#![expect(
    unsafe_code,
    reason = "what waits on a socket is cancelled through Windows' C interface"
)]

use std::net::TcpStream;
use std::os::windows::io::AsRawSocket;

use windows_sys::Win32::System::IO::CancelIoEx;

/// Cancel what waits on `socket`, whichever of its handles it waits
/// through; nothing where nothing does.
pub(crate) fn cancel(socket: &TcpStream) {
    let Ok(handle) = usize::try_from(socket.as_raw_socket()) else {
        return;
    };
    // SAFETY: the socket is open while it is borrowed, and no OVERLAPPED is
    // named, so everything in flight on it is cancelled.
    unsafe { CancelIoEx(std::ptr::without_provenance_mut(handle), std::ptr::null()) };
}
