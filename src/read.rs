//! Reading off a connection, never more than Xmip will hold: to a
//! delimiter, a line, or the end.
//!
//! `BufRead::read_until`, `read_line` and `Read::read_to_end` grow their
//! buffer for as long as the peer keeps sending, so a peer that never sends
//! a line ending, or never closes, makes the reader allocate without end.
//! [`until`] and [`to_end`] stop at a ceiling the caller names, and [`line`]
//! reads the line-oriented protocols' lines under [`MAX_LINE`], with one
//! policy for bytes that are not UTF-8: refused, never repaired, so what a
//! line says is what the peer sent. [`header`] reads a framed protocol's
//! fixed header, or nothing where the peer closed between messages, and
//! [`exact`] the length it claimed, held only as it arrives.
//!
//! One copy. Until 2026-09-27 the head reader here, STOMP, FTP, IMAP, SMTP,
//! POP3, NATS, RESP, the SSH identification, syslog, MLLP and the
//! dot-stuffed block each read lines themselves, none of them bounded, under
//! three different UTF-8 policies; and TCP, a Unix socket, a named pipe and
//! FTP's data connection each read a connection to its end unbounded; and
//! AMQP, IBM MQ, NFS, OPC UA and SMB each told a clean close
//! from a broken header themselves, taking a header cut short for a close.

use std::io::{BufRead, ErrorKind, Read};

use crate::NetError;
use crate::ceiling::within;

/// The longest line read, its line ending included: far over any line a
/// protocol writes for itself, far under what would hurt to hold.
pub const MAX_LINE: usize = 64 * 1024;

/// Append to `into` up to and including the next `delimiter`, or to the
/// connection's end, and answer how many bytes were appended: zero where the
/// connection had ended already. `into` never grows past `ceiling`.
///
/// # Errors
///
/// Where the connection could not be read, or `into` would pass `ceiling`
/// before a `delimiter` arrived — a peer misbehaving, and saying so again
/// next time.
pub fn until(
    reader: &mut impl BufRead,
    delimiter: u8,
    ceiling: usize,
    into: &mut Vec<u8>,
) -> Result<usize, NetError> {
    let start = into.len();
    loop {
        let available = match reader.fill_buf() {
            Ok(available) => available,
            Err(failed) if failed.kind() == ErrorKind::Interrupted => continue,
            Err(failed) => return Err(NetError::from_io("reading off a connection", &failed)),
        };
        if available.is_empty() {
            return Ok(into.len().saturating_sub(start));
        }
        let (piece, found) = match available.iter().position(|byte| *byte == delimiter) {
            Some(at) => (available.get(..=at).unwrap_or(available), true),
            None => (available, false),
        };
        within(
            into.len().saturating_add(piece.len()),
            ceiling,
            "Xmip reads to one delimiter",
        )?;
        into.extend_from_slice(piece);
        let taken = piece.len();
        reader.consume(taken);
        if found {
            return Ok(into.len().saturating_sub(start));
        }
    }
}

/// The next line, its one line ending — CRLF or LF — taken off; `None`
/// where the connection ended before it began. A last line without a line
/// ending is a line.
///
/// # Errors
///
/// Where the connection could not be read, the line ran past
/// [`MAX_LINE`], or it is not UTF-8.
pub fn line(reader: &mut impl BufRead) -> Result<Option<String>, NetError> {
    line_within(reader, MAX_LINE)
}

/// The next line as [`line`] reads it, under `ceiling` rather than
/// [`MAX_LINE`]: for a protocol whose line is a whole message, a JSON-RPC
/// message a line (`rpc::line`).
///
/// # Errors
///
/// Where the connection could not be read, the line ran past `ceiling`,
/// or it is not UTF-8.
pub fn line_within(reader: &mut impl BufRead, ceiling: usize) -> Result<Option<String>, NetError> {
    let mut raw = Vec::new();
    if until(reader, b'\n', ceiling, &mut raw)? == 0 {
        return Ok(None);
    }
    let length = trim_eol(&raw).len();
    raw.truncate(length);
    text(raw).map(Some)
}

/// The next line ended at a CRLF and nowhere else, the CRLF taken off;
/// `None` where the connection ended before it began: a line two readers
/// must end at one place, a chunk's size line (RFC 9112 section 7.1), where
/// [`line`] also ends one at a bare LF as a head's lines may be (section
/// 2.2).
///
/// # Errors
///
/// Where the connection could not be read, the line ran past
/// [`MAX_LINE`], it ended at a bare LF or at the connection's end, or it is
/// not UTF-8: each but the first the peer's failure.
pub fn crlf_line(reader: &mut impl BufRead) -> Result<Option<String>, NetError> {
    let mut raw = Vec::new();
    if until(reader, b'\n', MAX_LINE, &mut raw)? == 0 {
        return Ok(None);
    }
    if !raw.ends_with(b"\r\n") {
        return Err(NetError::new(if raw.ends_with(b"\n") {
            "a line that ends at a bare LF where a CRLF is due"
        } else {
            "a line the connection ended before its CRLF"
        }));
    }
    raw.truncate(raw.len().saturating_sub(2));
    text(raw).map(Some)
}

/// A line's bytes as the text they are; refused, never repaired, where they
/// are not UTF-8.
fn text(raw: Vec<u8>) -> Result<String, NetError> {
    #[expect(
        clippy::map_err_ignore,
        reason = "the refusal says what is wrong; the bytes the error holds are the peer's, and \
                  are not repeated"
    )]
    let text = String::from_utf8(raw).map_err(|_| NetError::new("a line that is not UTF-8"))?;
    Ok(text)
}

/// Everything up to the connection's end, which must come within
/// `ceiling` bytes.
///
/// # Errors
///
/// Where the connection could not be read, or sent more than `ceiling`
/// before it ended.
pub fn to_end(reader: &mut impl Read, ceiling: usize) -> Result<Vec<u8>, NetError> {
    let limit = u64::try_from(ceiling).unwrap_or(u64::MAX).saturating_add(1);
    let mut bytes = Vec::new();
    reader
        .take(limit)
        .read_to_end(&mut bytes)
        .map_err(|failed| NetError::from_io("reading a connection to its end", &failed))?;
    within(bytes.len(), ceiling, "Xmip reads to a connection's end")?;
    Ok(bytes)
}

/// The most [`exact`] asks a connection for at once.
pub const CHUNK: usize = 64 * 1024;

/// Exactly `length` bytes, asked for [`CHUNK`] at a time, so what is held
/// grows with what has arrived and never to a length a peer claimed
/// before it sent it.
///
/// # Errors
///
/// Where the connection could not be read, or ended first.
pub fn exact(reader: &mut impl Read, length: usize, what: &str) -> Result<Vec<u8>, NetError> {
    let mut bytes = Vec::new();
    exact_onto(&mut bytes, reader, length, what)?;
    Ok(bytes)
}

/// Exactly `length` bytes more onto `bytes`, held as they arrive, as
/// [`exact`] reads them.
///
/// # Errors
///
/// As [`exact`]; what arrived before is on `bytes`.
pub(crate) fn exact_onto(
    bytes: &mut Vec<u8>,
    reader: &mut impl Read,
    length: usize,
    what: &str,
) -> Result<(), NetError> {
    let end = bytes.len().saturating_add(length);
    while bytes.len() < end {
        let filled = bytes.len();
        let asked = end.saturating_sub(filled).min(CHUNK);
        bytes.resize(filled.saturating_add(asked), 0);
        match reader.read(bytes.get_mut(filled..).unwrap_or_default()) {
            Ok(0) => {
                let ended = std::io::Error::from(ErrorKind::UnexpectedEof);
                return Err(NetError::from_io(&format!("reading {what}"), &ended));
            }
            Ok(read) => bytes.truncate(filled.saturating_add(read)),
            Err(failed) if failed.kind() == ErrorKind::Interrupted => bytes.truncate(filled),
            Err(failed) => return Err(NetError::from_io(&format!("reading {what}"), &failed)),
        }
    }
    Ok(())
}

/// A header of `N` bytes whole, or `None` where the connection ended
/// cleanly before its first byte: how a framed protocol tells a peer that
/// is done from one that broke off.
///
/// # Errors
///
/// Where the connection could not be read, or ended inside the header.
pub fn header<const N: usize>(
    reader: &mut impl Read,
    what: &str,
) -> Result<Option<[u8; N]>, NetError> {
    let mut bytes = [0u8; N];
    let mut filled = 0;
    while let Some(unread) = bytes.get_mut(filled..).filter(|unread| !unread.is_empty()) {
        match reader.read(unread) {
            Ok(0) if filled == 0 => return Ok(None),
            Ok(0) => {
                let ended = std::io::Error::from(ErrorKind::UnexpectedEof);
                return Err(NetError::from_io(&format!("reading {what}"), &ended));
            }
            Ok(read) => filled = filled.saturating_add(read),
            Err(failed) if failed.kind() == ErrorKind::Interrupted => {}
            Err(failed) => return Err(NetError::from_io(&format!("reading {what}"), &failed)),
        }
    }
    Ok(Some(bytes))
}

/// `raw` without exactly one trailing line ending, CRLF or LF.
fn trim_eol(raw: &[u8]) -> &[u8] {
    raw.trim_suffix(b"\n").trim_suffix(b"\r")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::assert_matches;

    #[test]
    fn one_line_ending_comes_off_and_only_one() {
        assert_eq!(trim_eol(b"line\r\n"), b"line");
        assert_eq!(trim_eol(b"line\n"), b"line");
        assert_eq!(trim_eol(b"line"), b"line");
        assert_eq!(trim_eol(b"line\n\n"), b"line\n");
    }

    #[test]
    fn lines_read_until_the_connection_ends() {
        let mut reader = &b"one\r\ntwo\nthree"[..];
        assert_eq!(
            line(&mut reader)
                .expect("the first should be there")
                .as_deref(),
            Some("one")
        );
        assert_eq!(
            line(&mut reader)
                .expect("the second should be there")
                .as_deref(),
            Some("two")
        );
        assert_eq!(
            line(&mut reader)
                .expect("the third should be there")
                .as_deref(),
            Some("three")
        );
        assert_eq!(
            line(&mut reader).expect("the end should read as nothing"),
            None
        );
    }

    #[test]
    fn a_line_that_never_ends_is_refused_at_the_ceiling() {
        let flood = vec![b'a'; MAX_LINE + 1];
        let failure =
            line(&mut flood.as_slice()).expect_err("a peer misbehaving should be refused");
        assert_matches!(failure.io, None, "the peer's failure, not the connection's");
        let fits = [vec![b'a'; MAX_LINE - 1], b"\n".to_vec()].concat();
        assert_eq!(
            line(&mut fits.as_slice())
                .expect("the value should fit")
                .map(|l| l.len()),
            Some(MAX_LINE - 1)
        );
    }

    #[test]
    fn a_line_that_is_not_utf8_is_refused_not_repaired() {
        assert_matches!(line(&mut &b"caf\xe9\r\n"[..]), Err(_));
        assert_matches!(crlf_line(&mut &b"caf\xe9\r\n"[..]), Err(_));
    }

    #[test]
    fn a_crlf_line_ends_at_a_crlf_and_nowhere_else() {
        let mut reader = &b"5;a=b\r\nrest"[..];
        let read = crlf_line(&mut reader).expect("the read should succeed");
        assert_eq!(read.as_deref(), Some("5;a=b"));
        assert_eq!(reader, b"rest");
        assert_eq!(
            crlf_line(&mut &b""[..]).expect("the end should read as nothing"),
            None
        );
        for refused in [&b"5\n"[..], b"5\n\r\n", b"5", b"5\r"] {
            let failure =
                crlf_line(&mut &refused[..]).expect_err("a line without CRLF should be refused");
            assert_eq!(failure.io, None, "{refused:?}");
        }
        let flood = vec![b'a'; MAX_LINE + 1];
        assert_matches!(crlf_line(&mut flood.as_slice()), Err(_), "bounded");
    }

    #[test]
    fn until_appends_up_to_its_delimiter_and_no_further() {
        let mut reader = &b"body\0next"[..];
        let mut into = b"so far ".to_vec();
        assert_eq!(
            until(&mut reader, 0, 64, &mut into).expect("the read should succeed"),
            5
        );
        assert_eq!(into, b"so far body\0");
        assert_eq!(reader, b"next");
        let mut small = Vec::new();
        assert_matches!(until(&mut &b"0123456789"[..], 0, 4, &mut small), Err(_));
        assert!(small.is_empty(), "nothing past the ceiling was taken");
    }

    #[test]
    fn a_header_is_whole_or_nothing_at_a_clean_close_and_cut_short_is_refused() {
        let mut two = &b"abcd"[..];
        assert_eq!(
            header::<2>(&mut two, "a").expect("the first should be there"),
            Some(*b"ab")
        );
        assert_eq!(
            header::<2>(&mut two, "a").expect("the second should be there"),
            Some(*b"cd")
        );
        assert_eq!(
            header::<2>(&mut two, "a").expect("the end should read as nothing"),
            None
        );
        let failure = header::<4>(&mut &b"ab"[..], "a frame header")
            .expect_err("a header cut short should be refused");
        assert_eq!(failure.io, Some(ErrorKind::UnexpectedEof));
        assert!(
            failure.message.starts_with("reading a frame header"),
            "{failure}"
        );
    }

    #[test]
    fn to_end_reads_the_whole_connection_up_to_its_ceiling() {
        assert_eq!(
            to_end(&mut &b"whole"[..], 5).expect("the value should fit"),
            b"whole"
        );
        let failure =
            to_end(&mut &b"whole!"[..], 5).expect_err("one over the limit should be refused");
        assert_matches!(failure.io, None);
    }
}
