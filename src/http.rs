//! HTTP/1.1 on the wire, both halves: a request and its answer, written and
//! read, and the one exchange of a request for its answer over whatever
//! connection it is handed — a plain socket, or one the caller wrapped in
//! TLS.
//!
//! A message is `Content-Length` framed as it is written, its body written
//! on as it is read ([`Streamed`]), and closes its connection unless it
//! names its own `Connection` — `WebDAV` keeps its
//! connection for the next method, and says `keep-alive` on both sides. An
//! answer is read by its length, its chunks or its end; a 1xx, a 204 or a
//! 304 has no body at all, and an interim answer — a 1xx but 101 — is read
//! past to the final one. Both halves are here so the two cannot drift: a
//! header written one way is read the same way, and framing two readers
//! could read apart is refused (`body`), a request so refused answered
//! `400` ([`refuse`]).
//!
//! What a capability needs to ask a service beside it — an Open Policy
//! Agent, an authorization server's introspection endpoint, a broker's
//! administration API — and what every technology riding on HTTP writes and
//! reads underneath its signature: S3, Azure Blob, Cloud Storage, AS2, AS4,
//! `WebDAV` and the rest. No TLS, no redirects, no connection pool: the
//! caller opens the connection ([`crate::connect`]), and the http
//! transport is where HTTPS is and where a connection is kept between
//! requests ([`exchange_kept`] says whether one can be).
//!
//! The [`Request`] and [`Response`] are HTTP's, not this version's:
//! [`crate::http2`] carries the same two over HTTP/2, trailers included,
//! and [`Version`] names which a connection speaks — what TLS agreed by
//! ALPN, or what a cleartext connection was told beforehand.
//!
//! One copy. Until 2026-09-24 the Open Policy Agent client, the OAuth 2.0
//! introspection client and the Redpanda Admin API client each wrote the
//! request line and read the status by hand; until 2026-09-25 the http
//! transport carried a second codec for the technologies riding on it,
//! which refused a chunked answer this one read, and a third to send a
//! Stream.

use std::io::{BufRead, BufReader, Read, Write};

use crate::NetError;
use crate::head::{fields, read_head};
use body::Framing;
use codec::percent::decode_pairs;
use message::{Message, write_message};

mod body;
mod chunk;
pub mod date;
mod message;
mod request;
mod response;
pub mod signing;
mod streamed;
mod version;

pub use request::Request;
pub use response::Response;
pub use streamed::Streamed;
pub use version::Version;

/// Write `request` over `stream` and read its answer.
///
/// # Errors
///
/// Where the connection breaks, or what comes back is not an HTTP/1.x
/// answer this client can read.
pub fn exchange<S: Read + Write>(mut stream: S, request: &Request) -> Result<Response, NetError> {
    write_request(&mut stream, request)?;
    read_response(&mut BufReader::new(stream))
}

/// Write `request`'s head over a connection kept for the next, its body
/// `body` — [`Streamed::held`] over the bytes it holds, or a Message
/// written on as it is read, its length the `Content-Length` — and read
/// its answer through `connection`, the one reader the connection keeps
/// for its life, so what it read past one answer is the next one's; and
/// say whether the connection can carry another: the request says no
/// `Connection: close` — HTTP/1.1 keeps a connection unless one side says
/// otherwise, HTTP/1.0 only where the answer says `keep-alive` — and the
/// connection is spent where the answer closes it, was framed by the
/// connection's end, or switched it to another protocol (`101`). Until
/// 2026-11-22 each answer was read through a reader of its own, dropped with
/// whatever it had read past that answer.
///
/// # Errors
///
/// As [`exchange`], and where `body` could not be written whole.
pub fn exchange_kept<S: Read + Write, E: From<NetError>>(
    connection: &mut BufReader<S>,
    request: &Request,
    body: Streamed<'_, E>,
) -> Result<(Response, bool), E> {
    write(connection.get_mut(), request, body, false)?;
    Ok(read_answer(connection)?)
}

/// Write `request`, flushed: its request line, its headers, the length its
/// body has, and `Connection: close` unless it names its own `Connection`.
///
/// # Errors
///
/// Where the connection broke, or the request line or a header holds what
/// would end its line early — a CR, an LF or a NUL — or a header's name is
/// not a token (`crate::head::field`): refused before anything is written.
pub fn write_request(writer: &mut impl Write, request: &Request) -> Result<(), NetError> {
    write(writer, request, Streamed::held(&request.body), true)
}

/// `request`'s head written, its body `body`, saying the connection closes
/// after it where `close` and the request names no `Connection` of its own.
fn write<E: From<NetError>>(
    writer: &mut impl Write,
    request: &Request,
    body: Streamed<'_, E>,
    close: bool,
) -> Result<(), E> {
    let first = request_line(request);
    let message = Message {
        first: &first,
        headers: &request.headers,
        trailers: &[],
        close,
        bodiless: false,
    };
    write_message(writer, &message, body, "the request")
}

/// `request`'s request line, as it travels.
fn request_line(request: &Request) -> String {
    format!("{} {} HTTP/1.1", request.method, request.target())
}

/// Write `response`, flushed, as [`write_request`] writes a request; an
/// answer with trailers goes chunked, the trailer after its last chunk.
///
/// # Errors
///
/// As [`write_request`]: where the connection broke, or the status line, a
/// header or a trailer would end its line early.
pub fn write_response(writer: &mut impl Write, response: &Response) -> Result<(), NetError> {
    let phrase = if response.reason.is_empty() {
        reason(response.status)
    } else {
        &response.reason
    };
    let first = format!("HTTP/1.1 {} {phrase}", response.status);
    let message = Message {
        first: &first,
        headers: &response.headers,
        trailers: &response.trailers,
        close: true,
        bodiless: bodiless(response.status),
    };
    write_message(
        writer,
        &message,
        Streamed::held(&response.body),
        "the answer",
    )
}

/// Read one final answer, the interim answers before it — a 1xx but 101 —
/// read past (RFC 9110 section 15.2). Until 2026-11-22 a `100 Continue` or
/// a `103 Early Hints` was taken for the answer, and the final one left on
/// the connection.
///
/// # Errors
///
/// A connection that closed before answering, a status line that is not
/// HTTP/1.x, more interim answers than Xmip reads past, a field or framing
/// two readers could read apart (`body::framing`), a broken chunk, or a
/// body over [`crate::MAX_BODY`] or shorter than its `Content-Length`.
pub fn read_response(reader: &mut impl BufRead) -> Result<Response, NetError> {
    read_answer(reader).map(|(answer, _)| answer)
}

/// The most interim answers read past before the final one: far over the
/// `100` and the `103` or two a server sends, and a bound on a server that
/// never ends them.
const MAX_INTERIM: usize = 16;

/// The final answer, as [`read_response`] reads it, and whether the
/// connection it came on can carry another ([`exchange_kept`]).
fn read_answer(reader: &mut impl BufRead) -> Result<(Response, bool), NetError> {
    for _ in 0..=MAX_INTERIM {
        let head = read_head(reader)?;
        let (line, rest) = head
            .split_first()
            .ok_or_else(|| NetError::new("the connection closed before an answer"))?;
        let (persistent, status, reason) = status_line(line)?;
        let headers = fields(rest)?;
        if (100..200).contains(&status) && status != 101 {
            continue;
        }
        let framing = if bodiless(status) {
            Framing::Empty
        } else {
            body::framing(&headers, true)?
        };
        let kept = status != 101
            && framing != Framing::ToEnd
            && !says(&headers, "close")
            && (persistent || says(&headers, "keep-alive"));
        let (body, trailer) = body::read(reader, framing)?;
        let answer = Response {
            status,
            reason: reason.to_string(),
            headers,
            body,
            trailers: fields(&trailer)?,
        };
        return Ok((answer, kept));
    }
    Err(NetError::new("more interim answers than Xmip will read"))
}

/// Whether the version a status line says keeps its connection unless told
/// otherwise, as every HTTP/1.x but 1.0 does (RFC 9112 section 9.3); the
/// status, and its phrase.
fn status_line(line: &str) -> Result<(bool, u16, &str), NetError> {
    let not_http = || NetError::new(format!("what came back is not an HTTP answer: {line}"));
    let mut words = line
        .strip_prefix("HTTP/1.")
        .ok_or_else(not_http)?
        .splitn(3, ' ');
    let minor = words.next().ok_or_else(not_http)?;
    let status = words
        .next()
        .filter(|code| code.len() == 3)
        .and_then(|code| code.parse::<u16>().ok())
        .ok_or_else(not_http)?;
    Ok((minor != "0", status, words.next().unwrap_or_default()))
}

/// The answering side: one request off a connection, or `None` where the
/// peer closed without sending one.
///
/// # Errors
///
/// Where the connection broke, the request line is unreadable, a field or
/// the framing is one two readers could read apart (`body::framing`), or
/// the body is broken or over [`crate::MAX_BODY`]: each but the first the
/// peer's failure, which [`refuse`] answers.
pub fn read_request(reader: &mut impl BufRead) -> Result<Option<Request>, NetError> {
    let Some(mut request) = read_request_head(reader)? else {
        return Ok(None);
    };
    let (body, _) = body::read(reader, body::framing(&request.headers, false)?)?;
    request.body = body;
    Ok(Some(request))
}

/// One request's head off `reader`, its body left unread and the request's
/// empty, or `None` where nothing was sent: what a signature over a request
/// whose body is sent apart reads, the body hashed or counted beside it.
///
/// # Errors
///
/// Where the reader broke, the request line is unreadable, or a field is one
/// two readers could read apart.
pub fn read_request_head(reader: &mut impl BufRead) -> Result<Option<Request>, NetError> {
    let head = read_head(reader)?;
    let Some((line, rest)) = head.split_first() else {
        return Ok(None);
    };
    let mut words = line.split_whitespace();
    let (Some(method), Some(target)) = (words.next(), words.next()) else {
        return Err(NetError::new(format!(
            "a request line Xmip cannot read: {line}"
        )));
    };
    let (path, query) = split_target(target);
    Ok(Some(Request {
        method: method.to_string(),
        path,
        query,
        headers: fields(rest)?,
        body: Vec::new(),
    }))
}

/// The answering side's one request off `connection`, which it holds
/// whole, as [`read_request`] reads it: a request refused is answered on
/// the connection ([`refuse`]) before the refusal is returned.
///
/// # Errors
///
/// As [`read_request`].
pub fn read_request_or_refuse<S: Read + Write>(
    connection: &mut BufReader<S>,
) -> Result<Option<Request>, NetError> {
    read_request(connection).inspect_err(|failure| refuse(connection.get_mut(), failure))
}

/// Answer a request [`read_request`] refused on `writer`: `400 Bad
/// Request`, the connection said closed after it, as a server answers a
/// request it cannot read or frame (RFC 9112 sections 5.1 and 6.3). Where
/// the connection broke instead nothing is written, since nothing would
/// reach the peer; an answer that cannot be written ends the connection
/// either way. For a server whose reader and writer are apart; one that
/// holds its connection whole reads by [`read_request_or_refuse`].
pub fn refuse(writer: &mut impl Write, failure: &NetError) {
    if failure.io.is_none() {
        #[expect(
            clippy::let_underscore_must_use,
            reason = "an answer that cannot be written ends the connection either way"
        )]
        let _ = write_response(writer, &Response::new(400));
    }
}

/// A request target as its path, still encoded, and its query decoded —
/// what the request line carries in HTTP/1.1 and `:path` in HTTP/2.
#[must_use]
pub fn split_target(target: &str) -> (String, Vec<(String, String)>) {
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    (path.to_string(), decode_pairs(query))
}

/// Whether an answer of `status` carries no body and states no length:
/// a 1xx, a 204 or a 304 (RFC 9110 sections 6.4.1 and 8.6).
const fn bodiless(status: u16) -> bool {
    status < 200 || status == 204 || status == 304
}

/// The phrase a status is written with; one the table does not know is
/// written `Status`, which a reader ignores.
#[must_use]
pub const fn reason(status: u16) -> &'static str {
    match status {
        101 => "Switching Protocols",
        200 => "OK",
        201 => "Created",
        202 => "Accepted",
        204 => "No Content",
        207 => "Multi-Status",
        304 => "Not Modified",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        408 => "Request Timeout",
        409 => "Conflict",
        423 => "Locked",
        429 => "Too Many Requests",
        500 => "Internal Server Error",
        503 => "Service Unavailable",
        _ => "Status",
    }
}

/// Whether `headers` say `option` of their connection: `Connection` is a
/// list of tokens in any case, over every field of the name (RFC 9110
/// section 7.6.1).
fn says(headers: &[(String, String)], option: &str) -> bool {
    headers
        .iter()
        .filter(|(name, _)| name.eq_ignore_ascii_case(codec::header::CONNECTION))
        .flat_map(|(_, value)| value.split(','))
        .any(|said| said.trim_matches([' ', '\t']).eq_ignore_ascii_case(option))
}

/// One header's value, however the peer capitalized it.
fn find<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(candidate, _)| candidate.eq_ignore_ascii_case(name))
        .map(|(_, value)| value.as_str())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::assert_matches;
    use std::collections::VecDeque;

    /// A connection that has `chunks` to give, as they arrive: a read
    /// never runs past the end of one. It keeps what is written.
    struct Wire {
        chunks: VecDeque<Vec<u8>>,
        written: Vec<u8>,
    }

    impl Read for Wire {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            let Some(chunk) = self.chunks.front_mut() else {
                return Ok(0);
            };
            let taken = chunk.len().min(buf.len());
            buf[..taken].copy_from_slice(&chunk[..taken]);
            chunk.drain(..taken);
            if chunk.is_empty() {
                self.chunks.pop_front();
            }
            Ok(taken)
        }
    }

    impl Write for Wire {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.written.extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    fn wire(answer: &[u8]) -> Wire {
        apart(&[answer])
    }

    /// A connection whose `chunks` arrive one by one.
    fn apart(chunks: &[&[u8]]) -> Wire {
        Wire {
            chunks: chunks.iter().map(|chunk| chunk.to_vec()).collect(),
            written: Vec::new(),
        }
    }

    fn answer(bytes: &[u8]) -> Result<Response, NetError> {
        read_response(&mut &bytes[..])
    }

    #[test]
    fn the_request_carries_its_headers_the_length_and_the_close() {
        let mut connection = wire(b"HTTP/1.1 204 No Content\r\n\r\n");
        let request = Request::new("POST", "/v1/data/allow")
            .header(codec::header::HOST, "[::1]:8181")
            .header(codec::header::CONTENT_TYPE, codec::mime::JSON)
            .body(b"{}");

        let answer = exchange(&mut connection, &request).expect("the request should be answered");

        assert_eq!((answer.status, answer.reason.as_str()), (204, "No Content"));
        assert_eq!(
            String::from_utf8(connection.written).expect("the bytes should be text"),
            "POST /v1/data/allow HTTP/1.1\r\nHost: [::1]:8181\r\n\
             Content-Type: application/json\r\nContent-Length: 2\r\n\
             Connection: close\r\n\r\n{}"
        );
    }

    #[test]
    fn a_request_round_trips_through_its_own_reader() {
        let request = Request::new("PUT", "/bucket/in/1%20a.edi")
            .query("prefix", "in/")
            .header(codec::header::HOST, "s3.local")
            .body(b"UNA");
        let mut both = wire(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
        let response = exchange(&mut both, &request).expect("the exchange should succeed");
        assert_eq!(
            (response.status, response.body.as_slice()),
            (200, &b"ok"[..])
        );
        let written = both.written;
        assert!(written.starts_with(b"PUT /bucket/in/1%20a.edi?prefix=in%2F HTTP/1.1\r\n"));
        let read = read_request(&mut &written[..])
            .expect("the read should succeed")
            .expect("the first should be there");
        assert_eq!(read.method, "PUT");
        assert_eq!(read.path, "/bucket/in/1%20a.edi");
        assert_eq!(read.query_value("prefix"), Some("in/"));
        assert_eq!(read.query_value("absent"), None);
        assert_eq!(read.header_value(codec::header::HOST), Some("s3.local"));
        assert_eq!(read.body, b"UNA");
        assert_matches!(
            read_request(&mut &b""[..]).expect("the end should read as nothing"),
            None
        );
        assert_matches!(read_request(&mut &b"GET\r\n\r\n"[..]), Err(_));
    }

    #[test]
    fn an_answer_is_read_by_its_length_its_chunks_or_its_end() {
        let plain = b"HTTP/1.1 200 OK\r\nContent-Length: 15\r\n\r\n{\"result\":true}trailing";
        let chunked = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n\
            9\r\n{\"result\"\r\n6;name=x\r\n:true}\r\n0\r\nX-Trailer: 1\r\n\r\n";
        let unframed = b"HTTP/1.0 200 OK\r\n\r\nto the end";

        for bytes in [&plain[..], &chunked[..]] {
            let read = answer(bytes).expect("the read should succeed");
            assert_eq!(
                read.text().expect("the bytes should be text"),
                "{\"result\":true}"
            );
        }
        let read = answer(unframed).expect("the read should succeed");
        assert_eq!(read.text().expect("the bytes should be text"), "to the end");
    }

    #[test]
    fn a_body_that_is_not_utf_8_is_refused_as_text_and_kept_whole_as_bytes() {
        let binary = Response::new(200).body(&[0x7b, 0xff, 0xfe, 0x7d]);
        let refused = binary
            .text()
            .expect_err("bytes that are not text should be refused");
        assert!(refused.to_string().contains("not UTF-8"), "{refused}");
        assert_eq!(binary.body, [0x7b, 0xff, 0xfe, 0x7d]);
    }

    #[test]
    fn an_answer_without_a_body_states_no_length() {
        let mut written = Vec::new();
        let switching = Response::new(101)
            .header("Upgrade", "websocket")
            .header(codec::header::CONNECTION, "Upgrade");
        write_response(&mut written, &switching).expect("the write should succeed");
        assert_eq!(
            written,
            b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n"
        );
        let read = read_response(&mut &written[..]).expect("the read should succeed");
        assert_eq!(read.status, 101);
        assert_eq!(read.header_value("upgrade"), Some("websocket"));
    }

    #[test]
    fn a_connection_kept_carries_the_next_message_and_no_body_is_read_past_a_204() {
        let kept = Request::new("PROPFIND", "/orders")
            .header(codec::header::HOST, "dav.example")
            .header(codec::header::CONNECTION, "keep-alive");
        let mut written = Vec::new();
        write_request(&mut written, &kept).expect("the write should succeed");
        write_request(&mut written, &Request::new("GET", "/orders/1"))
            .expect("the write should succeed");
        let text = String::from_utf8_lossy(&written);
        assert_eq!(text.matches("Connection:").count(), 2, "{text}");
        assert!(text.contains("Connection: keep-alive\r\n"), "{text}");
        let mut reader = &written[..];
        let first = read_request(&mut reader)
            .expect("the read should succeed")
            .expect("the first should be there");
        assert_eq!(first.method, "PROPFIND");
        let second = read_request(&mut reader)
            .expect("the read should succeed")
            .expect("the second should be there");
        assert_eq!(second.path, "/orders/1");
        let mut answers = Vec::new();
        let open = Response::new(204).header(codec::header::CONNECTION, "keep-alive");
        write_response(&mut answers, &open).expect("the write should succeed");
        write_response(&mut answers, &Response::new(207).body(b"<a/>"))
            .expect("the write should succeed");
        assert!(answers.starts_with(b"HTTP/1.1 204 No Content\r\n"));
        let mut reader = &answers[..];
        assert_eq!(
            read_response(&mut reader)
                .expect("the 204 answer should read")
                .body,
            [] as [u8; 0]
        );
        let multi = read_response(&mut reader).expect("the 207 answer should read");
        assert_eq!((multi.status, multi.body.as_slice()), (207, &b"<a/>"[..]));
    }

    #[test]
    fn the_status_and_its_phrase_are_kept_and_headers_are_found_in_any_case() {
        let read = answer(b"HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Basic\r\n\r\n")
            .expect("the read should succeed");

        assert_eq!((read.status, read.reason.as_str()), (401, "Unauthorized"));
        assert_eq!(read.header_value("www-authenticate"), Some("Basic"));

        let mut written = Vec::new();
        write_response(&mut written, &Response::new(404).body(b"<Error/>"))
            .expect("the write should succeed");
        let back = answer(&written).expect("the read should succeed");
        assert_eq!((back.status, back.body.as_slice()), (404, &b"<Error/>"[..]));
    }

    #[test]
    fn what_is_not_an_http_answer_is_refused() {
        let over = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n",
            crate::MAX_BODY + 1
        );
        let refused = [
            &b""[..],
            b"nonsense\r\n\r\n",
            b"SSH-2.0-OpenSSH\r\n\r\n",
            b"220 mail.example ESMTP\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\nshort",
            b"HTTP/1.1 200 OK\r\nContent-Length: eight\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n+5\r\nhello\r\n0\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhelloXX0\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip, chunked\r\n\r\n",
            over.as_bytes(),
        ];
        for bytes in refused {
            assert_matches!(answer(bytes), Err(_), "{}", String::from_utf8_lossy(bytes));
        }
    }

    #[test]
    fn an_answer_with_trailers_goes_chunked_and_reads_back_with_them() {
        for body in [&b"abc"[..], b""] {
            let sent = Response::new(200).body(body).trailer("grpc-status", "0");
            let mut written = Vec::new();
            write_response(&mut written, &sent).expect("the write should succeed");
            let text = String::from_utf8_lossy(&written);
            assert!(text.contains("Transfer-Encoding: chunked\r\n"), "{text}");
            assert!(!text.contains(codec::header::CONTENT_LENGTH), "{text}");
            let back = answer(&written).expect("the read should succeed");
            assert_eq!(back.body, body);
            assert_eq!(back.trailer_value("GRPC-Status"), Some("0"));
        }
        assert_eq!(
            answer(b"HTTP/1.1 200 OK\r\n\r\n")
                .expect("the read should succeed")
                .trailers,
            [] as [(String, String); 0]
        );
    }

    #[test]
    fn a_request_without_a_length_has_no_body() {
        let mut reader = &b"POST / HTTP/1.1\r\nHost: x\r\n\r\nGET /next HTTP/1.1\r\n\r\n"[..];

        let first = read_request(&mut reader)
            .expect("the read should succeed")
            .expect("the first should be there");

        assert_eq!(first.body, [] as [u8; 0]);
        assert_eq!(
            read_request(&mut reader)
                .expect("the read should succeed")
                .expect("the second should be there")
                .path,
            "/next"
        );
    }

    #[test]
    fn a_kept_exchange_says_no_close_and_knows_when_the_connection_is_spent() {
        let request = Request::new("GET", "/").header(codec::header::HOST, "example");
        let cases: [(&[u8], bool); 12] = [
            (b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok", true),
            (b"HTTP/1.1 204 No Content\r\n\r\n", true),
            (b"HTTP/1.1 101 Switching Protocols\r\n\r\n", false),
            (
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
                true,
            ),
            (
                b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: Close\r\n\r\n",
                false,
            ),
            (b"HTTP/1.1 200 OK\r\n\r\nto the end", false),
            (
                b"HTTP/1.1 204 No Content\r\nConnection: keep-alive, close\r\n\r\n",
                false,
            ),
            (
                b"HTTP/1.1 204 No Content\r\nConnection: x\r\n\
                  connection: x ,\tCLOSE\r\n\r\n",
                false,
            ),
            (
                b"HTTP/1.1 204 No Content\r\nConnection: closed, x-close\r\n\r\n",
                true,
            ),
            (b"HTTP/1.0 200 OK\r\nContent-Length: 2\r\n\r\nok", false),
            (
                b"HTTP/1.0 200 OK\r\nContent-Length: 2\r\nConnection: Keep-Alive\r\n\r\nok",
                true,
            ),
            (
                b"HTTP/1.0 204 No Content\r\nConnection: keep-alive, close\r\n\r\n",
                false,
            ),
        ];
        for (answer, reusable) in cases {
            let mut connection = BufReader::new(wire(answer));
            let (_, kept) =
                held(&mut connection, &request).expect("the request should be answered");
            assert_eq!(kept, reusable, "{}", String::from_utf8_lossy(answer));
            let written = String::from_utf8(connection.into_inner().written)
                .expect("the bytes should be text");
            assert!(!written.contains("Connection:"), "{written}");
        }
    }

    #[test]
    fn a_message_cut_inside_its_head_is_never_read_as_whole() {
        let request = b"POST /orders HTTP/1.1\r\nHost: x\r\n";
        let cut = read_request(&mut &request[..]).expect_err("a cut request");
        assert_eq!(cut.io, Some(std::io::ErrorKind::UnexpectedEof));
        let cut = answer(b"HTTP/1.1 200 OK\r\n").expect_err("a cut answer");
        assert_eq!(cut.io, Some(std::io::ErrorKind::UnexpectedEof));
        assert_matches!(read_request(&mut &b""[..]), Ok(None), "nothing sent");
    }

    #[test]
    fn interim_answers_are_read_past_and_a_kept_connection_keeps_what_it_read_ahead() {
        // Until 2026-11-22 a 100 Continue was taken for the answer, and on
        // a kept connection what was read past an answer went with it.
        let interim = &b"HTTP/1.1 100 Continue\r\n\r\n\
            HTTP/1.1 103 Early Hints\r\nLink: </a.css>\r\n\r\n"[..];
        let first = &b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"[..];
        let second = &b"HTTP/1.1 201 Created\r\nContent-Length: 0\r\n\r\n"[..];
        let request = Request::new("PUT", "/a")
            .header(codec::header::HOST, "example")
            .body(b"ok");
        let together = [interim, first, second].concat();
        for (connection, how) in [
            (wire(&together), "the answers sent together should read"),
            (
                apart(&[interim, first, second]),
                "the answers sent apart should read",
            ),
        ] {
            let mut connection = BufReader::new(connection);
            let (answer, kept) = held(&mut connection, &request).expect(how);
            assert_eq!(
                (answer.status, answer.body.as_slice(), kept),
                (200, &b"ok"[..], true),
                "{how}"
            );
            let (answer, kept) = held(&mut connection, &request).expect(how);
            assert_eq!((answer.status, kept), (201, true), "{how}");
        }
    }

    /// `request` on a kept `connection`, the bytes it holds its body.
    fn held(
        connection: &mut BufReader<Wire>,
        request: &Request,
    ) -> Result<(Response, bool), NetError> {
        exchange_kept(connection, request, Streamed::held(&request.body))
    }

    #[test]
    fn a_body_longer_than_any_buffer_is_written_on_as_it_is_read_and_framed_first() {
        // Open problem 38, 2026-12-02: a request on a kept connection
        // carries a Message a piece at a time, its length its framing.
        const LENGTH: usize = 3 * 64 * 1024 + 17;
        let whole: Vec<u8> = (0..LENGTH)
            .map(|at| u8::try_from(at % 251).unwrap_or_default())
            .collect();
        let pieces = std::cell::Cell::new(0);
        let body = Streamed::new(LENGTH as u64, |sink| {
            for piece in whole.chunks(8 * 1024) {
                pieces.set(pieces.get() + 1);
                sink.write_all(piece)
                    .map_err(|failed| NetError::from_io("piece", &failed))?;
            }
            Ok::<(), NetError>(())
        });
        let request = Request::new("PUT", "/orders/1").header(codec::header::HOST, "example");
        let mut connection = BufReader::new(wire(b"HTTP/1.1 201 Created\r\n\r\n"));
        let (answer, _) =
            exchange_kept(&mut connection, &request, body).expect("the request should be answered");
        assert_eq!(
            (answer.status, pieces.get()),
            (201, LENGTH.div_ceil(8 * 1024))
        );
        let written = connection.into_inner().written;
        let read = read_request(&mut &written[..])
            .expect("the read should succeed")
            .expect("the first should be there");
        assert_eq!(
            read.header_value(codec::header::CONTENT_LENGTH),
            Some("196625")
        );
        assert!(read.body == whole, "the body arrived whole and in order");
    }

    #[test]
    fn a_101_is_the_final_answer_and_what_follows_it_the_new_protocol_s() {
        let mut reader = &b"HTTP/1.1 100 Continue\r\n\r\n\
            HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\r\n\x81\x00"[..];
        let switched = read_response(&mut reader).expect("the read should succeed");
        assert_eq!(switched.status, 101);
        assert_eq!(reader, b"\x81\x00");
    }

    #[test]
    fn a_server_that_never_ends_its_interim_answers_is_refused() {
        let continued = "HTTP/1.1 100 Continue\r\n\r\n";
        let last = "HTTP/1.1 204 No Content\r\n\r\n";
        let within = format!("{}{last}", continued.repeat(MAX_INTERIM));
        assert_eq!(
            answer(within.as_bytes())
                .expect("the read should succeed")
                .status,
            204
        );
        let past = format!("{}{last}", continued.repeat(MAX_INTERIM + 1));
        assert_matches!(answer(past.as_bytes()), Err(_));
    }

    #[test]
    fn a_request_refused_is_answered_400_and_a_broken_connection_not_at_all() {
        let apart = &b"POST / HTTP/1.1\r\nContent-Length : 3\r\n\r\nabc"[..];
        let mut connection = BufReader::new(wire(apart));
        read_request_or_refuse(&mut connection)
            .expect_err("whitespace before the colon should be refused");
        let back = answer(&connection.into_inner().written).expect("an answer should be there");
        assert_eq!(back.status, 400);
        assert_eq!(back.header_value(codec::header::CONNECTION), Some("close"));
        let good = &b"GET / HTTP/1.1\r\nHost: x\r\n\r\n"[..];
        let mut connection = BufReader::new(wire(good));
        let read = read_request_or_refuse(&mut connection).expect("the read should succeed");
        assert_eq!(read.expect("the first should be there").path, "/");
        assert_eq!(
            connection.into_inner().written,
            b"",
            "nothing to answer yet"
        );
        let broken = std::io::Error::from(std::io::ErrorKind::ConnectionReset);
        let mut written = Vec::new();
        refuse(&mut written, &NetError::from_io("reading", &broken));
        assert_eq!(written, b"", "nothing reaches a broken connection");
    }
}
