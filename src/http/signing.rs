//! A request as a presenter that signs one is asked to sign it, and as a
//! far end hands it to the mechanism that checks it: one challenge, written
//! and read here, so the two sides cannot drift (ADR-0019 clause 3,
//! amendment 2026-12-04).
//!
//! The challenge is the scope's line — what the signature is made under
//! beside the request: an AWS region and service, an Azure resource, or
//! nothing — then the request's head as [`super::write_request`] writes it,
//! its `Content-Length` the body's length, and then the body where the
//! request holds it. A body sent as it is read is not held, and the
//! challenge carries its length alone: a mechanism that signs the bytes
//! takes their hash from a header the request carries, S3's
//! `x-amz-content-sha256`.

use super::message::{Message, framed};
use super::{Request, read_request_head, request_line};
use crate::NetError;
use crate::head::one_line;

/// The challenge for signing `request` under `scope`, its body `length`
/// bytes long.
///
/// # Errors
///
/// Where `scope` holds a CR, an LF or a NUL, which would end its line early
/// (`crate::head::one_line`), or the request's head is one its writer
/// refuses (`super::message::framed`).
pub fn challenge(scope: &str, request: &Request, length: u64) -> Result<Vec<u8>, NetError> {
    one_line(format_args!("the signing scope {scope:?}"), scope)?;
    let first = request_line(request);
    let message = Message {
        first: &first,
        headers: &request.headers,
        trailers: &[],
        close: false,
        bodiless: false,
    };
    let (head, _) = framed(&message, length)?;
    Ok([scope.as_bytes(), b"\r\n", head.as_bytes(), &request.body].concat())
}

/// A challenge read back: the scope, and the request with what it holds of
/// its body, its `Content-Length` among its headers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Signing {
    /// What the signature is made under beside the request.
    pub scope: String,
    /// The request as it travels, its body where the challenge held it.
    pub request: Request,
}

impl Signing {
    /// The length the request's body has, as its head says.
    #[must_use]
    pub fn length(&self) -> u64 {
        self.request
            .header_value(codec::header::CONTENT_LENGTH)
            .and_then(|length| length.parse().ok())
            .unwrap_or(0)
    }
}

/// Read a `challenge` [`challenge`] wrote.
///
/// # Errors
///
/// Where it is not a scope's line and a request's head.
pub fn read(challenge: &[u8]) -> Result<Signing, NetError> {
    let not =
        || NetError::new("a signing challenge that is not a scope's line and a request's head");
    let at = challenge
        .windows(2)
        .position(|pair| pair == b"\r\n")
        .ok_or_else(not)?;
    let (scope, rest) = challenge.split_at_checked(at).ok_or_else(not)?;
    let mut rest = rest.strip_prefix(b"\r\n").ok_or_else(not)?;
    #[expect(
        clippy::map_err_ignore,
        reason = "a Utf8Error says only where the scope stops being text, which the refusal says"
    )]
    let scope = core::str::from_utf8(scope).map_err(|_| not())?.to_string();
    let mut request = read_request_head(&mut rest)?.ok_or_else(not)?;
    request.body = rest.to_vec();
    Ok(Signing { scope, request })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::assert_matches;

    #[test]
    fn a_challenge_is_the_scope_the_head_as_written_and_the_held_body() {
        let request = Request::new("POST", "/orders")
            .query("Action", "SendMessage")
            .header(codec::header::HOST, "sqs.local")
            .header("x-amz-date", "20260910T120000Z")
            .body(b"Action=SendMessage");
        let challenge =
            challenge("eu-north-1/sqs", &request, 18).expect("the write should succeed");
        let text = String::from_utf8(challenge.clone()).expect("the bytes should be text");
        assert!(
            text.starts_with(
                "eu-north-1/sqs\r\nPOST /orders?Action=SendMessage HTTP/1.1\r\nHost: sqs.local\r\n"
            ),
            "{text}"
        );
        assert!(
            text.ends_with("Content-Length: 18\r\n\r\nAction=SendMessage"),
            "{text}"
        );
        let read = read(&challenge).expect("the read should succeed");
        assert_eq!(read.scope, "eu-north-1/sqs");
        assert_eq!(read.request.target(), request.target());
        assert_eq!(
            read.request.header_value("x-amz-date"),
            Some("20260910T120000Z")
        );
        assert_eq!(read.request.body, request.body);
        assert_eq!(read.length(), 18);
    }

    #[test]
    fn a_body_sent_as_it_is_read_is_carried_by_its_length_alone() {
        let head = Request::new("PUT", "/probe/in.edi").header(codec::header::HOST, "blob.local");
        let read = read(&challenge("", &head, 4096).expect("the write should succeed"))
            .expect("the read should succeed");
        assert_eq!((read.scope.as_str(), read.length()), ("", 4096));
        assert_eq!(read.request.body, b"");
        assert_matches!(challenge("a\r\nb", &head, 0), Err(_), "a scope is one line");
        assert_matches!(super::read(b"no line"), Err(_));
        assert_matches!(super::read(b"scope\r\n"), Err(_), "no head");
    }
}
