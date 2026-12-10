//! The asking side of HTTP/2: a connection started with the preface, a
//! request sent on a new odd stream, its answer read back whole — head,
//! body and trailers — and one request after another on the same
//! connection until either side goes away.

use std::fmt;
use std::io::{self, ErrorKind, Read, Write};

use super::Now;
use super::connection::{Connection, refused};
use super::error::ErrorCode;
use super::frame::MAX_STREAM_ID;
use super::limits::Limits;
use super::message::{check, request_fields, response_of};
use crate::NetError;
use crate::http::{Request, Response, Streamed};

/// A client connection over `S`: a socket, or one TLS agreed `h2` on.
pub struct Client<S: Read + Write> {
    connection: Connection<S>,
    scheme: String,
    next: u32,
}

impl<S: Read + Write> Client<S> {
    /// Start a connection over `io` for a service at `scheme` — `http` or
    /// `https`, which each request's `:scheme` names — within
    /// [`Limits::DEFAULT`] counted on the clock `now` reads.
    ///
    /// # Errors
    ///
    /// Where the connection broke.
    pub fn handshake(io: S, scheme: &str, now: Now) -> Result<Self, NetError> {
        Self::handshake_within(io, scheme, now, Limits::DEFAULT)
    }

    /// As [`Client::handshake`], the connection held to `limits`.
    ///
    /// # Errors
    ///
    /// Where the connection broke.
    pub fn handshake_within(
        io: S,
        scheme: &str,
        now: Now,
        limits: Limits,
    ) -> Result<Self, NetError> {
        Ok(Self {
            connection: Connection::start(io, true, limits, now)?,
            scheme: scheme.to_string(),
            next: 1,
        })
    }

    /// Send `request` on a stream of its own and read its answer.
    ///
    /// # Errors
    ///
    /// Where the connection broke or closed before the answer ended, the
    /// server reset the stream, or it has gone away — a refusal that
    /// carries `ConnectionAborted`, since nothing was processed and the
    /// request may be sent again on a new connection.
    pub fn send(&mut self, request: &Request) -> Result<Response, NetError> {
        self.send_from(request, Streamed::held(&request.body))
    }

    /// Send `request`'s head on a stream of its own, its body `body` in
    /// `DATA` as the windows allow — a piece at a time where it is written
    /// on as it is read, never gathered, the stream ended with its last
    /// byte — and read its answer.
    ///
    /// # Errors
    ///
    /// As [`Client::send`], and where `body` could not be written whole; and
    /// where a field of `request`, its method and path among them, is one
    /// HTTP/2 may not carry (`message::check`) — a value holding a CR, an
    /// LF or a NUL, a name that is not a token — refused in words before
    /// anything is written or a stream taken, which saying it again would
    /// not change.
    pub fn send_from<E: From<NetError>>(
        &mut self,
        request: &Request,
        body: Streamed<'_, E>,
    ) -> Result<Response, E> {
        let fields = request_fields(&self.scheme, request);
        check(&fields).map_err(|refused| NetError::new(refused.message))?;
        let id = self.opened()?;
        let length = body.length();
        self.connection.together(|connection| {
            connection.send_headers(id, &fields, length == 0)?;
            if length > 0 {
                body.write(&mut Data {
                    connection,
                    id,
                    left: length,
                })?;
            }
            Ok::<(), E>(())
        })?;
        Ok(self.answered(id)?)
    }

    /// The stream the next request goes on, opened.
    fn opened(&mut self) -> Result<u32, NetError> {
        if let Some((last, code)) = self.connection.goaway {
            let mut failure = NetError::new(format!(
                "the server went away ({code:?}) after stream {last}; the request was not sent"
            ));
            failure.io = Some(ErrorKind::ConnectionAborted);
            return Err(failure);
        }
        let id = self.next;
        if id > MAX_STREAM_ID {
            return Err(NetError::new("the connection has used every stream it has"));
        }
        self.next = id.saturating_add(2);
        self.connection.open(id);
        Ok(id)
    }

    /// The answer on stream `id`, read whole.
    fn answered(&mut self, id: u32) -> Result<Response, NetError> {
        while self
            .connection
            .streams
            .get(&id)
            .is_some_and(|stream| !stream.finished())
        {
            if !self.connection.pump()? {
                self.connection.streams.remove(&id);
                return Err(NetError::new(
                    "the connection closed before the answer ended",
                ));
            }
        }
        let stream = self
            .connection
            .streams
            .remove(&id)
            .ok_or_else(|| NetError::new("the stream was lost"))?;
        // Taken, or let go with its stream: the server may send as much
        // again.
        self.connection.taken(stream.body.len())?;
        if let Some(code) = stream.reset {
            return Err(refused(id, code));
        }
        let head = stream
            .head
            .ok_or_else(|| NetError::new("the answer ended without a head"))?;
        Ok(response_of(head, stream.body, stream.trailers)?)
    }

    /// Send a `PING` and wait for it to come back: whether the connection
    /// is still alive.
    ///
    /// # Errors
    ///
    /// Where it is not.
    pub fn ping(&mut self) -> Result<(), NetError> {
        let opaque = u64::from(self.next).to_be_bytes();
        self.connection.ping(opaque)
    }

    /// Whether the server has said it is going away: a connection that
    /// carries nothing more, and is let go rather than kept.
    #[must_use]
    pub const fn going_away(&self) -> bool {
        self.connection.goaway.is_some()
    }

    /// How often a request's body waited for the server to open a window.
    #[must_use]
    pub const fn stalls(&self) -> usize {
        self.connection.stalls
    }

    /// Say goodbye with a `GOAWAY` and let the connection go. A server
    /// already gone is not a failure: every answer was read.
    pub fn close(mut self) {
        #[expect(
            clippy::let_underscore_must_use,
            reason = "a server already gone is not a failure: every answer was read"
        )]
        let _ = self.connection.go_away(ErrorCode::NoError, "");
    }
}

impl<S: Read + Write> fmt::Debug for Client<S> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Client")
            .field("scheme", &self.scheme)
            .field("next", &self.next)
            .finish_non_exhaustive()
    }
}

/// A request's body written in `DATA` on stream `id` as it comes, its
/// stream ended with its last byte: each piece is released to the
/// connection as it is written, so what the connection holds is a piece,
/// never the body (open problem 38, 2026-12-02). A body held in memory is
/// one piece, and goes out with its head in one write, as it always did.
struct Data<'c, S> {
    connection: &'c mut Connection<S>,
    id: u32,
    /// What the body has still to write: its last piece ends the stream.
    left: u64,
}

impl<S: Read + Write> Write for Data<'_, S> {
    fn write(&mut self, piece: &[u8]) -> io::Result<usize> {
        if piece.is_empty() {
            return Ok(0);
        }
        let end = piece.len() as u64 >= self.left;
        self.connection
            .send_data(self.id, piece, end)
            .and_then(|()| self.connection.release())
            .map_err(|failed| {
                io::Error::new(failed.io.unwrap_or(ErrorKind::Other), failed.message)
            })?;
        self.left = self.left.saturating_sub(piece.len() as u64);
        Ok(piece.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Send `request` over `io` on a connection of its own, for a service at
/// `scheme`, its spans counted on the clock `now` reads, and read its
/// answer: the HTTP/2 counterpart of [`crate::http::exchange`].
///
/// # Errors
///
/// As [`Client::send`].
pub fn exchange<S: Read + Write>(
    io: S,
    scheme: &str,
    now: Now,
    request: &Request,
) -> Result<Response, NetError> {
    let mut client = Client::handshake(io, scheme, now)?;
    let response = client.send(request)?;
    client.close();
    Ok(response)
}
