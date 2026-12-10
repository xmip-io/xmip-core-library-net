//! The answering side of HTTP/2: a connection whose preface has been
//! read, each request taken whole off its stream as it ends, answered on
//! the same stream — head, body and trailers — and a `GOAWAY` when this
//! side is done.

use std::collections::BTreeSet;
use std::fmt;
use std::io::{Read, Write};

use super::Now;
use super::connection::Connection;
use super::error::ErrorCode;
use super::limits::Limits;
use super::message::{carried, check, request_of, response_fields};
use super::preface::PREFACE;
use crate::NetError;
use crate::http::{Request, Response};

/// The frames read after this side's `GOAWAY` while the client finishes,
/// so the connection is not closed under what it is still sending.
const DRAIN: usize = 1024;

/// A server connection over `S`.
pub struct Server<S: Read + Write> {
    connection: Connection<S>,
    /// The streams taken off and not yet answered.
    answering: BTreeSet<u32>,
}

impl<S: Read + Write> Server<S> {
    /// Read the client's preface off `io` and answer with this side's
    /// `SETTINGS`, within [`Limits::DEFAULT`] counted on the clock `now`
    /// reads. A connection [`sniff`](super::sniff) looked at is read
    /// through [`Replayed`](super::Replayed), from its first octet.
    ///
    /// # Errors
    ///
    /// Where the connection broke, or did not open with the preface.
    pub fn handshake(io: S, now: Now) -> Result<Self, NetError> {
        Self::handshake_within(io, now, Limits::DEFAULT)
    }

    /// As [`Server::handshake`], the connection held to `limits`.
    ///
    /// # Errors
    ///
    /// Where the connection broke, or did not open with the preface.
    pub fn handshake_within(mut io: S, now: Now, limits: Limits) -> Result<Self, NetError> {
        let mut preface = [0u8; PREFACE.len()];
        io.read_exact(&mut preface)
            .map_err(|failed| NetError::from_io("reading the preface", &failed))?;
        if &preface != PREFACE {
            return Err(NetError::new(
                "the connection did not open with the HTTP/2 preface",
            ));
        }
        Ok(Self {
            connection: Connection::start(io, false, limits, now)?,
            answering: BTreeSet::new(),
        })
    }

    /// The next request whose stream the client has ended, and the stream
    /// to answer it on; `None` where the client went away or closed the
    /// connection.
    ///
    /// # Errors
    ///
    /// Where the connection broke, or the client breached it.
    pub fn next_request(&mut self) -> Result<Option<(u32, Request)>, NetError> {
        loop {
            if let Some(taken) = self.finished()? {
                return Ok(Some(taken));
            }
            if !self.read_frame()? {
                return Ok(None);
            }
        }
    }

    /// A request whose stream the client has ended and that is not yet
    /// taken, without reading: `None` where every one read is taken. For a
    /// server that waits on the socket's readiness and reads only when it
    /// says so ([`Server::read_frame`]); [`Server::next_request`] is the
    /// two in a loop.
    ///
    /// # Errors
    ///
    /// Where the connection broke answering a malformed request's stream.
    pub fn finished(&mut self) -> Result<Option<(u32, Request)>, NetError> {
        loop {
            let ready = self
                .connection
                .streams
                .iter()
                .find(|(id, stream)| stream.finished() && !self.answering.contains(id))
                .map(|(&id, _)| id);
            if let Some(id) = ready {
                let Some(stream) = self.connection.streams.get_mut(&id) else {
                    return Ok(None);
                };
                let body = std::mem::take(&mut stream.body);
                let length = body.len();
                let taken = stream
                    .head
                    .take()
                    .filter(|_| stream.reset.is_none())
                    .map(|head| (head, body));
                // Taken, or let go with its stream: the client may send
                // as much again.
                self.connection.taken(length)?;
                match taken.map(|(head, body)| request_of(head, body)) {
                    Some(Ok(request)) => {
                        self.answering.insert(id);
                        return Ok(Some((id, request)));
                    }
                    Some(Err(malformed)) => self.connection.reset(id, malformed.code)?,
                    // Reset, by the client or by this side.
                    None => {}
                }
                self.connection.streams.remove(&id);
                continue;
            }
            return Ok(None);
        }
    }

    /// Read and handle one frame: `false` where the client went away or
    /// closed the connection.
    ///
    /// # Errors
    ///
    /// Where the connection broke, or the client breached it.
    pub fn read_frame(&mut self) -> Result<bool, NetError> {
        Ok(self.connection.goaway.is_none() && self.connection.pump()?)
    }

    /// Answer the request taken off `stream` with `response`: its head,
    /// its body as the windows allow, and its trailers.
    ///
    /// # Errors
    ///
    /// Where the connection broke, or the client reset the stream; and
    /// where a header or a trailer of `response` is one HTTP/2 may not
    /// carry (`message::check`) — a value holding a CR, an LF or a NUL, a
    /// name that is not a token — refused in words before any of the answer
    /// is written, and the stream reset, so the client is not left waiting.
    pub fn respond(&mut self, stream: u32, response: &Response) -> Result<(), NetError> {
        if !self.answering.remove(&stream) {
            return Err(NetError::new(format!(
                "no request waits on stream {stream}"
            )));
        }
        let head = response_fields(response);
        let trailers = carried(&response.trailers);
        if let Err(refused) = check(&head).and_then(|()| check(&trailers)) {
            let reset = self.connection.reset(stream, ErrorCode::Internal);
            self.connection.streams.remove(&stream);
            reset?;
            return Err(NetError::new(refused.message));
        }
        let bodiless = response.body.is_empty();
        let answered: Result<(), NetError> = self.connection.together(|connection| {
            connection.send_headers(stream, &head, bodiless && trailers.is_empty())?;
            if !bodiless {
                connection.send_data(stream, &response.body, trailers.is_empty())?;
            }
            if !trailers.is_empty() {
                connection.send_headers(stream, &trailers, true)?;
            }
            Ok(())
        });
        self.connection.streams.remove(&stream);
        answered
    }

    /// How often an answer's body waited for the client to open a window.
    #[must_use]
    pub const fn stalls(&self) -> usize {
        self.connection.stalls
    }

    /// Take no new stream: a `GOAWAY` naming the last one taken, which can
    /// still be answered. The client opens anything else on a new
    /// connection.
    ///
    /// # Errors
    ///
    /// Where the connection broke.
    pub fn go_away(&mut self) -> Result<(), NetError> {
        self.connection.go_away(ErrorCode::NoError, "")
    }

    /// Go away gracefully: a `GOAWAY` naming the last stream taken, where
    /// [`Server::go_away`] has not sent one, then what the client still
    /// sends read until it closes — so the connection is not closed under
    /// unread octets, which would reset it and lose the answer's tail. A
    /// client already gone is not a failure: every answer was written.
    pub fn close(mut self) {
        if !self.connection.going_away {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "a client already gone is not a failure: every answer was written"
            )]
            let _ = self.go_away();
        }
        for _ in 0..DRAIN {
            if !matches!(self.connection.pump(), Ok(true)) {
                break;
            }
        }
    }
}

impl<S: Read + Write> fmt::Debug for Server<S> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Server")
            .field("answering", &self.answering)
            .finish_non_exhaustive()
    }
}

/// Serve every request `io` carries with `answer`, until the client goes
/// away or closes, its spans counted on the clock `now` reads: how many
/// were answered.
///
/// # Errors
///
/// As [`Server::handshake`], [`Server::next_request`] and
/// [`Server::respond`].
pub fn serve<S: Read + Write>(
    io: S,
    now: Now,
    mut answer: impl FnMut(&Request) -> Response,
) -> Result<usize, NetError> {
    let mut server = Server::handshake(io, now)?;
    let mut answered = 0usize;
    while let Some((stream, request)) = server.next_request()? {
        server.respond(stream, &answer(&request))?;
        answered = answered.saturating_add(1);
    }
    server.close();
    Ok(answered)
}
