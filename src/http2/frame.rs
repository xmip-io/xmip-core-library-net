//! The frame of RFC 9113 section 4: nine octets of header — a 24-bit
//! length, a type, flags and a 31-bit stream identifier — and the payload,
//! with the layout of each of the ten types of section 6 written and read.

use std::error::Error;
use std::fmt;
use std::io::{Read, Write};

use super::error::{ErrorCode, Violation};
use crate::{NetError, read};

/// The octets of a frame's header.
pub const HEADER_LEN: usize = 9;

/// The largest payload a peer may send before it is told otherwise
/// (`SETTINGS_MAX_FRAME_SIZE`'s initial value).
pub const DEFAULT_MAX_FRAME_SIZE: u32 = 16_384;

/// The largest `SETTINGS_MAX_FRAME_SIZE` may be: 2^24 - 1.
pub const MAX_FRAME_SIZE_LIMIT: u32 = 16_777_215;

/// The largest stream identifier and window: 2^31 - 1.
pub const MAX_STREAM_ID: u32 = 0x7fff_ffff;

/// `END_STREAM`, on `DATA` and `HEADERS`.
pub const END_STREAM: u8 = 0x1;
/// `ACK`, on `SETTINGS` and `PING`.
pub const ACK: u8 = 0x1;
/// `END_HEADERS`, on `HEADERS`, `PUSH_PROMISE` and `CONTINUATION`.
pub const END_HEADERS: u8 = 0x4;
/// `PADDED`, on `DATA`, `HEADERS` and `PUSH_PROMISE`.
const PADDED: u8 = 0x8;
/// `PRIORITY`, on `HEADERS`.
pub const PRIORITY: u8 = 0x20;

/// The type of a frame (RFC 9113 section 6); one this side does not know
/// is kept by its number and ignored, as section 4.1 asks.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Kind {
    Data,
    Headers,
    Priority,
    RstStream,
    Settings,
    PushPromise,
    Ping,
    Goaway,
    WindowUpdate,
    Continuation,
    Unknown(u8),
}

impl Kind {
    /// The type as the wire carries it.
    #[must_use]
    pub const fn code(self) -> u8 {
        match self {
            Self::Data => 0x0,
            Self::Headers => 0x1,
            Self::Priority => 0x2,
            Self::RstStream => 0x3,
            Self::Settings => 0x4,
            Self::PushPromise => 0x5,
            Self::Ping => 0x6,
            Self::Goaway => 0x7,
            Self::WindowUpdate => 0x8,
            Self::Continuation => 0x9,
            Self::Unknown(code) => code,
        }
    }

    /// The type the wire carried.
    #[must_use]
    pub const fn of(code: u8) -> Self {
        match code {
            0x0 => Self::Data,
            0x1 => Self::Headers,
            0x2 => Self::Priority,
            0x3 => Self::RstStream,
            0x4 => Self::Settings,
            0x5 => Self::PushPromise,
            0x6 => Self::Ping,
            0x7 => Self::Goaway,
            0x8 => Self::WindowUpdate,
            0x9 => Self::Continuation,
            other => Self::Unknown(other),
        }
    }
}

/// One frame: its type, flags, stream and payload.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Frame {
    pub kind: Kind,
    pub flags: u8,
    pub stream: u32,
    pub payload: Vec<u8>,
}

impl Frame {
    /// A frame of `kind` on `stream`.
    #[must_use]
    pub fn new(kind: Kind, flags: u8, stream: u32, payload: Vec<u8>) -> Self {
        Self {
            kind,
            flags,
            stream,
            payload,
        }
    }

    /// Whether `flag` is set.
    #[must_use]
    pub const fn has(&self, flag: u8) -> bool {
        self.flags & flag != 0
    }

    /// `RST_STREAM`: `stream` ends with `code`.
    #[must_use]
    pub fn reset(stream: u32, code: ErrorCode) -> Self {
        Self::new(
            Kind::RstStream,
            0,
            stream,
            code.code().to_be_bytes().to_vec(),
        )
    }

    /// `PING` with `opaque`, or its acknowledgement.
    #[must_use]
    pub fn ping(opaque: [u8; 8], ack: bool) -> Self {
        Self::new(Kind::Ping, if ack { ACK } else { 0 }, 0, opaque.to_vec())
    }

    /// `GOAWAY`: nothing above `last` was or will be processed, for `code`,
    /// with `debug` for whoever reads the peer's log.
    #[must_use]
    pub fn goaway(last: u32, code: ErrorCode, debug: &[u8]) -> Self {
        let mut payload = (last & MAX_STREAM_ID).to_be_bytes().to_vec();
        payload.extend_from_slice(&code.code().to_be_bytes());
        payload.extend_from_slice(debug);
        Self::new(Kind::Goaway, 0, 0, payload)
    }

    /// `WINDOW_UPDATE`: `stream` (0 for the connection) may take
    /// `increment` more octets.
    #[must_use]
    pub fn window_update(stream: u32, increment: u32) -> Self {
        let payload = (increment & MAX_STREAM_ID).to_be_bytes().to_vec();
        Self::new(Kind::WindowUpdate, 0, stream, payload)
    }

    /// The frame as the wire carries it.
    ///
    /// # Errors
    ///
    /// As [`Frame::encode_into`].
    pub fn encode(&self) -> Result<Vec<u8>, NetError> {
        let mut out = Vec::new();
        self.encode_into(&mut out)?;
        Ok(out)
    }

    /// The frame as the wire carries it, appended to `out`.
    ///
    /// # Errors
    ///
    /// Where the payload is over [`MAX_FRAME_SIZE_LIMIT`], which a frame's
    /// 24-bit length cannot state: nothing is appended. Until 2026-12-09 the
    /// length's top octet was dropped, and such a frame went out stating a
    /// length it did not have.
    pub fn encode_into(&self, out: &mut Vec<u8>) -> Result<(), NetError> {
        let Some(length) = u32::try_from(self.payload.len())
            .ok()
            .filter(|length| *length <= MAX_FRAME_SIZE_LIMIT)
        else {
            return Err(NetError::new(format!(
                "a frame of {} octets, over the {MAX_FRAME_SIZE_LIMIT} its length can state",
                self.payload.len()
            )));
        };
        let [_, length @ ..] = length.to_be_bytes();
        out.reserve(HEADER_LEN.saturating_add(self.payload.len()));
        out.extend_from_slice(&length);
        out.push(self.kind.code());
        out.push(self.flags);
        out.extend_from_slice(&(self.stream & MAX_STREAM_ID).to_be_bytes());
        out.extend_from_slice(&self.payload);
        Ok(())
    }

    /// The content of a `DATA`, `HEADERS` or `PUSH_PROMISE` without its
    /// padding, and for `HEADERS` without its priority (RFC 9113 sections
    /// 6.1, 6.2 and 6.6).
    ///
    /// # Errors
    ///
    /// A `PROTOCOL_ERROR` where the padding is as long as what it pads.
    pub fn content(&self) -> Result<&[u8], Violation> {
        let mut body = self.payload.as_slice();
        let mut pad = 0;
        if self.has(PADDED) {
            let (&length, rest) = body
                .split_first()
                .ok_or_else(|| Violation::frame_size("a padded frame with no pad length"))?;
            pad = usize::from(length);
            body = rest;
        }
        if self.kind == Kind::Headers && self.has(PRIORITY) {
            body = body
                .get(5..)
                .ok_or_else(|| Violation::frame_size("a HEADERS too short for its priority"))?;
        }
        body.len()
            .checked_sub(pad)
            .and_then(|kept| body.get(..kept))
            .ok_or_else(|| Violation::protocol("the padding is longer than the frame"))
    }

    /// A 32-bit field at `at` of the payload.
    #[must_use]
    pub fn word(&self, at: usize) -> Option<u32> {
        let bytes = self.payload.get(at..)?.first_chunk()?;
        Some(u32::from_be_bytes(*bytes))
    }
}

/// Write `frame`, not flushed.
///
/// # Errors
///
/// Where the connection broke.
pub fn write(writer: &mut impl Write, frame: &Frame) -> Result<(), NetError> {
    writer
        .write_all(&frame.encode()?)
        .map_err(|failed| NetError::from_io("writing a frame", &failed))
}

/// Read one frame, or `None` where the connection closed cleanly between
/// two.
///
/// # Errors
///
/// Where the connection broke inside a frame, or the frame is larger than
/// `max_size`: a `FRAME_SIZE_ERROR` the caller answers with a `GOAWAY`.
pub fn read(reader: &mut impl Read, max_size: u32) -> Result<Option<Frame>, ReadFailure> {
    let header = read::header::<HEADER_LEN>(reader, "a frame header").map_err(ReadFailure::Net)?;
    let Some([high, middle, low, kind, flags, stream @ ..]) = header else {
        return Ok(None);
    };
    let length = u32::from_be_bytes([0, high, middle, low]);
    if length > max_size {
        return Err(ReadFailure::Violation(Violation::frame_size(format!(
            "a frame of {length} octets, over the {max_size} this side allows"
        ))));
    }
    let stream = u32::from_be_bytes(stream) & MAX_STREAM_ID;
    let payload =
        read::exact(reader, length as usize, "a frame's payload").map_err(ReadFailure::Net)?;
    Ok(Some(Frame::new(Kind::of(kind), flags, stream, payload)))
}

/// Why a frame could not be read: the connection's failure, or the peer's
/// breach, which is answered before the connection ends.
#[derive(Debug)]
pub enum ReadFailure {
    Net(NetError),
    Violation(Violation),
}

/// The connection's failure or the peer's breach, as it says itself.
impl fmt::Display for ReadFailure {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Net(failure) => failure.fmt(formatter),
            Self::Violation(violation) => violation.fmt(formatter),
        }
    }
}

impl Error for ReadFailure {}

#[cfg(test)]
mod tests {
    use super::*;
    use std::assert_matches;

    #[test]
    fn the_header_is_length_type_flags_and_a_31_bit_stream() {
        // RFC 9113 section 4.1: Length (24), Type (8), Flags (8), R (1),
        // Stream Identifier (31).
        let frame = Frame::new(Kind::Headers, END_HEADERS | END_STREAM, 3, b"abc".to_vec());
        let wire = frame.encode().expect("the frame should encode");
        assert_eq!(wire, [0, 0, 3, 1, 5, 0, 0, 0, 3, b'a', b'b', b'c']);
        let back = read(&mut &wire[..], DEFAULT_MAX_FRAME_SIZE)
            .expect("the read should succeed")
            .expect("the first should be there");
        assert_eq!(back, frame);
        // The reserved bit is ignored on receipt.
        let reserved = [0, 0, 0, 4, 0, 0x80, 0, 0, 0];
        let back = read(&mut &reserved[..], 16_384)
            .expect("the read should succeed")
            .expect("the first should be there");
        assert_eq!((back.kind, back.stream), (Kind::Settings, 0));
        assert_matches!(
            read(&mut &b""[..], 16_384).expect("a clean close should read as nothing"),
            None
        );
        assert_matches!(read(&mut &wire[..4], 16_384), Err(ReadFailure::Net(_)));
    }

    #[test]
    fn a_frame_over_the_maximum_is_a_frame_size_error() {
        let wire = Frame::new(Kind::Data, 0, 1, vec![0; 16_385])
            .encode()
            .expect("the frame should encode");
        assert_matches!(
            read(&mut &wire[..], DEFAULT_MAX_FRAME_SIZE),
            Err(ReadFailure::Violation(violation)) if violation.code == ErrorCode::FrameSize
        );
        assert_matches!(read(&mut &wire[..], 16_385), Ok(_));
    }

    /// 2026-12-09: a payload past what a 24-bit length states went out with
    /// the length's top octet dropped.
    #[test]
    fn a_payload_past_what_the_length_states_is_refused_and_nothing_written() {
        let limit = MAX_FRAME_SIZE_LIMIT as usize;
        let mut out = Vec::new();
        Frame::new(Kind::Data, 0, 1, vec![0; limit])
            .encode_into(&mut out)
            .expect("the largest frame should encode");
        assert_eq!(out.get(..3), Some(&[0xff, 0xff, 0xff][..]));
        out.clear();
        let over = Frame::new(Kind::Data, 0, 1, vec![0; limit + 1]);
        assert_matches!(over.encode_into(&mut out), Err(_));
        assert!(out.is_empty(), "nothing of it appended");
    }

    #[test]
    fn every_type_of_section_6_has_its_number() {
        for code in 0..=9 {
            assert_eq!(Kind::of(code).code(), code);
            assert!(!matches!(Kind::of(code), Kind::Unknown(_)));
        }
        assert_eq!(Kind::of(0xb), Kind::Unknown(0xb));
    }

    #[test]
    fn the_control_frames_have_the_layouts_of_section_6() {
        // RST_STREAM (6.4): Error Code (32).
        assert_eq!(
            Frame::reset(5, ErrorCode::Cancel)
                .encode()
                .expect("the frame should encode"),
            [0, 0, 4, 3, 0, 0, 0, 0, 5, 0, 0, 0, 8]
        );
        // PING (6.7): Opaque Data (64), ACK 0x1.
        assert_eq!(
            Frame::ping(*b"12345678", true)
                .encode()
                .expect("the frame should encode")[..9],
            [0, 0, 8, 6, 1, 0, 0, 0, 0]
        );
        // GOAWAY (6.8): R, Last-Stream-ID (31), Error Code (32), debug.
        let goaway = Frame::goaway(7, ErrorCode::Protocol, b"x");
        assert_eq!(
            goaway.encode().expect("the frame should encode"),
            [0, 0, 9, 7, 0, 0, 0, 0, 0, 0, 0, 0, 7, 0, 0, 0, 1, b'x']
        );
        assert_eq!((goaway.word(0), goaway.word(4)), (Some(7), Some(1)));
        // WINDOW_UPDATE (6.9): R, Window Size Increment (31).
        assert_eq!(
            Frame::window_update(0, 1024)
                .encode()
                .expect("the frame should encode"),
            [0, 0, 4, 8, 0, 0, 0, 0, 0, 0, 0, 4, 0]
        );
    }

    #[test]
    fn padding_and_priority_are_taken_off_what_they_surround() {
        // DATA (6.1): Pad Length (8), Data, Padding.
        let data = Frame::new(Kind::Data, PADDED, 1, vec![2, b'h', b'i', 0, 0]);
        assert_eq!(data.content().expect("the content should be there"), b"hi");
        // HEADERS (6.2): Pad Length, E + Stream Dependency (32), Weight (8),
        // the block fragment, Padding.
        let payload = vec![1, 0x80, 0, 0, 3, 16, 0x82, 0];
        let headers = Frame::new(Kind::Headers, PADDED | PRIORITY, 5, payload);
        assert_eq!(
            headers.content().expect("the content should be there"),
            [0x82]
        );
        let over = Frame::new(Kind::Data, PADDED, 1, vec![9, b'h']);
        assert_eq!(
            over.content()
                .expect_err("what is over the limit should be refused")
                .code,
            ErrorCode::Protocol
        );
        let empty = Frame::new(Kind::Data, PADDED, 1, vec![]);
        assert_eq!(
            empty
                .content()
                .expect_err("a frame with nothing past its padding should be refused")
                .code,
            ErrorCode::FrameSize
        );
    }
}
