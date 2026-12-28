//! The receiving side of flow control (RFC 9113 section 5.2): what the
//! peer may send is given back as the application takes it, so what a
//! connection holds for the application is bounded by its window, every
//! stream together — [`Limits::buffered`](super::Limits::buffered).
//!
//! A stream's window opens again as its body arrives, half a window at a
//! time, so one body larger than a window arrives whole; the connection's
//! window opens only as a body is taken off its stream, and at once for
//! what is never held — padding, and a frame on a stream let go. Each
//! `WINDOW_UPDATE` gives back half a window or more, never one per frame,
//! but where the window is shut: then whatever there is to give back is.
//!
//! Bodies arriving side by side can fill the window with none of them
//! whole, and no body is taken before it is. The newest is refused then,
//! with a `REFUSED_STREAM`, which says nothing of it was processed and it
//! may be sent again (section 8.7), and what it held goes to the others
//! ([`Connection::make_room`]).

use std::io::{Read, Write};

use super::connection::Connection;
use super::error::ErrorCode;
use super::frame::Frame;
use super::stream::Stream;
use crate::{MAX_BODY, NetError};

impl<S: Read + Write> Connection<S> {
    /// The application took `octets` of body, or they were let go: given
    /// back to the peer on the connection once half its window waits, or all
    /// of it is used.
    ///
    /// # Errors
    ///
    /// Where the connection broke.
    pub(super) fn taken(&mut self, octets: usize) -> Result<(), NetError> {
        let Some(credit) = u32::try_from(octets)
            .ok()
            .and_then(|octets| self.credit.checked_add(octets))
        else {
            return Err(NetError::new(format!(
                "{octets} octets taken, past what a WINDOW_UPDATE gives back"
            )));
        };
        self.credit = credit;
        let half = (self.limits.window() / 2).max(1);
        if credit == 0 || (credit < half && self.receive.available() > 0) {
            return Ok(());
        }
        let increment = std::mem::take(&mut self.credit);
        self.receive.grant(increment)?;
        self.emit(&Frame::window_update(0, increment))
    }

    /// Where the connection's window is shut and only bodies still arriving
    /// hold it, refuse the newest of them and give its octets back, so the
    /// others arrive whole. One body alone is let be: its end takes no window.
    ///
    /// # Errors
    ///
    /// Where the connection broke.
    pub(super) fn make_room(&mut self) -> Result<(), NetError> {
        if self.receive.available() > 0 {
            return Ok(());
        }
        // A body that is whole, or let go, is taken before more is read.
        let taken_next = |stream: &Stream| stream.finished() && !stream.body.is_empty();
        if self.streams.values().any(taken_next) {
            return Ok(());
        }
        let mut holding = self
            .streams
            .iter_mut()
            .filter(|(_, stream)| !stream.body.is_empty());
        let (Some((&newest, stream)), Some(_)) = (holding.next_back(), holding.next()) else {
            return Ok(());
        };
        let held = std::mem::take(&mut stream.body).len();
        self.reset(newest, ErrorCode::RefusedStream)?;
        self.taken(held)
    }

    /// Open `id`'s window to its full size again once half of it is used,
    /// while its body is under [`MAX_BODY`].
    ///
    /// # Errors
    ///
    /// Where the connection broke.
    pub(super) fn refill(&mut self, id: u32) -> Result<(), NetError> {
        let full = self.local.initial_window_size;
        let Some(stream) = self.streams.get_mut(&id) else {
            return Ok(());
        };
        let available = u32::try_from(stream.receive.available()).unwrap_or(full);
        if available >= full / 2 || stream.body.len() >= MAX_BODY {
            return Ok(());
        }
        let increment = full.saturating_sub(available);
        stream.receive.grant(increment)?;
        self.emit(&Frame::window_update(id, increment))
    }
}
