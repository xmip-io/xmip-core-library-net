//! One HTTP/1.1 message as it is written: the first line, the headers,
//! the framing its body needs, the body and, where it has one, the
//! trailer.

use std::io::{self, Write};

use super::body::frames;

use super::streamed::Streamed;
use crate::NetError;
use crate::head::{one_line, write_fields};

/// One message as it is written: its first line, headers and trailer; its
/// body is handed beside it, its length known before it is read.
pub(super) struct Message<'a> {
    pub(super) first: &'a str,
    pub(super) headers: &'a [(String, String)],
    pub(super) trailers: &'a [(String, String)],
    /// Whether the connection is said to close after this message where
    /// its headers name no `Connection` of their own; HTTP/1.1 keeps it
    /// otherwise.
    pub(super) close: bool,
    /// Whether the message is an answer that carries no body and states
    /// no length: a 1xx, a 204 or a 304.
    pub(super) bodiless: bool,
}

/// One message: its first line, its headers, the length `body` has, the
/// connection closing where the message asks and no header says
/// otherwise, the blank line and the body as it is written — or, where it
/// has a trailer, the body as one chunk and the trailer after the last;
/// an answer that carries no body writes no length and no body. The
/// framing is this writer's alone: a `Content-Length` or
/// `Transfer-Encoding` among the headers or trailers it is handed is not
/// written. The body is never held here: what it is written from is.
pub(super) fn write_message<E: From<NetError>>(
    writer: &mut impl Write,
    message: &Message<'_>,
    body: Streamed<'_, E>,
    what: &str,
) -> Result<(), E> {
    let (head, tail) = framed(message, body.length())?;
    let failed = |broke: io::Error| E::from(NetError::from_io(&format!("writing {what}"), &broke));
    writer.write_all(head.as_bytes()).map_err(failed)?;
    if !message.bodiless {
        body.write(writer)?;
    }
    writer
        .write_all(tail.as_bytes())
        .and_then(|()| writer.flush())
        .map_err(failed)
}

/// What goes before a body of `length` bytes and after it, as
/// [`write_message`] writes them: the head, its framing included, and the
/// chunked tail where the message has a trailer. A signature over a
/// request's head signs these bytes (`super::signing`).
///
/// # Errors
///
/// Where the first line holds a CR, an LF or a NUL (`crate::head::one_line`),
/// or a header or trailer is one no head may carry (`crate::head::field`):
/// nothing is written, rather than a line ended early (open problem 287).
pub(super) fn framed(message: &Message<'_>, length: u64) -> Result<(String, String), NetError> {
    let lines = |fields: &[(String, String)]| {
        let mut lines = String::new();
        write_fields(&mut lines, fields.iter().filter(|(name, _)| !frames(name)))?;
        Ok::<_, NetError>(lines)
    };
    let close = if message.close
        && codec::header::find(message.headers, codec::header::CONNECTION).is_none()
    {
        "Connection: close\r\n"
    } else {
        ""
    };
    let first = message.first;
    one_line(format_args!("the first line {first:?}"), first)?;
    let fields = lines(message.headers)?;
    Ok(if message.bodiless {
        (format!("{first}\r\n{fields}{close}\r\n"), String::new())
    } else if message.trailers.is_empty() {
        let head = format!("{first}\r\n{fields}Content-Length: {length}\r\n{close}\r\n");
        (head, String::new())
    } else {
        let chunk = if length == 0 {
            String::new()
        } else {
            format!("{length:x}\r\n")
        };
        let head = format!("{first}\r\n{fields}Transfer-Encoding: chunked\r\n{close}\r\n{chunk}");
        let end = if length == 0 { "" } else { "\r\n" };
        (head, format!("{end}0\r\n{}\r\n", lines(message.trailers)?))
    })
}

#[cfg(test)]
mod tests {
    use crate::http::{
        Request, Response, read_request, read_response, write_request, write_response,
    };
    use std::assert_matches;

    #[test]
    fn the_writer_alone_writes_the_framing() {
        // Until 2026-11-22 a Content-Length or Transfer-Encoding a caller
        // handed the writer was written beside the writer's own.
        let request = Request::new("POST", "/")
            .header(codec::header::HOST, "x")
            .header(codec::header::CONTENT_LENGTH, "99")
            .header("Transfer-Encoding", "chunked")
            .body(b"abc");
        let mut written = Vec::new();
        write_request(&mut written, &request).expect("the write should succeed");
        let text = String::from_utf8_lossy(&written);
        assert_eq!(text.matches("ength:").count(), 1, "{text}");
        assert!(text.contains("Content-Length: 3\r\n"), "{text}");
        assert!(!text.contains("ncoding"), "{text}");
        let read = read_request(&mut &written[..])
            .expect("the read should succeed")
            .expect("the first should be there");
        assert_eq!(read.body, b"abc");

        let answer = Response::new(200)
            .header(codec::header::CONTENT_LENGTH, "1")
            .body(b"abc")
            .trailer("Transfer-Encoding", "gzip")
            .trailer("grpc-status", "0");
        let mut written = Vec::new();
        write_response(&mut written, &answer).expect("the write should succeed");
        let text = String::from_utf8_lossy(&written);
        assert!(!text.contains(codec::header::CONTENT_LENGTH), "{text}");
        assert_eq!(text.matches("Transfer-Encoding:").count(), 1, "{text}");
        let back = read_response(&mut &written[..]).expect("the read should succeed");
        assert_eq!(back.body, b"abc");
        assert_eq!(
            back.trailers,
            [("grpc-status".to_string(), "0".to_string())]
        );

        let mut written = Vec::new();
        let unchanged = Response::new(304).header(codec::header::CONTENT_LENGTH, "7");
        write_response(&mut written, &unchanged).expect("the write should succeed");
        assert!(!String::from_utf8_lossy(&written).contains("Length"));
    }

    /// Open problem 287, 2026-12-05: a header, a trailer or a request line
    /// holding a CR, an LF or a NUL wrote a header, or a request, of its
    /// own. Each is refused in words and nothing reaches the wire.
    #[test]
    fn a_head_that_would_end_a_line_early_is_refused_before_anything_is_written() {
        let smuggled = "a\r\nContent-Length: 0\r\n\r\nGET /admin HTTP/1.1";
        for value in [smuggled, "a\nb", "a\0b"] {
            let request = Request::new("POST", "/").header("X-Said", value).body(b"x");
            let mut written = Vec::new();
            let Err(refused) = write_request(&mut written, &request) else {
                panic!("a header {value:?} should be refused");
            };
            assert!(refused.message.contains("X-Said"), "{refused}");
            assert!(written.is_empty(), "{value:?}");
            let answer = Response::new(200).body(b"x").trailer("grpc-message", value);
            let Err(refused) = write_response(&mut written, &answer) else {
                panic!("a trailer {value:?} should be refused");
            };
            assert!(refused.message.contains("grpc-message"), "{refused}");
            assert!(written.is_empty(), "{value:?}");
        }
        let target = Request::new("GET", "/a HTTP/1.1\r\nHost: b\r\n\r\nGET /c");
        let mut written = Vec::new();
        assert_matches!(write_request(&mut written, &target), Err(_));
        assert!(written.is_empty(), "the request line too");
    }
}
