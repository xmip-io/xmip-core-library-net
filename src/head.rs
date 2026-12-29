//! A head as the line-oriented protocols write it: lines, then a blank
//! line, then a body.
//!
//! HTTP and SMTP, and a WebSocket's opening handshake, are all shaped so,
//! and each gets the same three mistakes wrong if it writes its own reader:
//! unbounded header counts, CRLF handled in one place and LF in another, and
//! the request or status line searched as if it were a header. Nothing here
//! knows which protocol is calling.
//!
//! The transport capability held this reader until 2026-09-25, when HTTP's
//! exchange came here as [`crate::http`] and needed it below the transport.
//! Each line is read by [`crate::read::line`], under its ceiling and
//! its UTF-8 policy.

use std::fmt;
use std::io::BufRead;

use crate::NetError;
use crate::read;

/// The largest number of header lines read before giving up.
const MAX_HEADERS: usize = 200;

/// Read the lines before the blank line that ends a head. A peer that sent
/// nothing reads as no lines at all; a head the connection ends after its
/// first line and before its blank line is cut, and is no head: what was cut
/// off may have framed a body.
///
/// # Errors
///
/// Where the connection could not be read or ended inside the head, which is
/// the connection's failure and not the peer's; where a line was over
/// [`crate::read::MAX_LINE`] or not UTF-8, or the peer sent more header
/// lines than [`MAX_HEADERS`] — which is a peer misbehaving, not a large
/// request.
pub fn read_head(reader: &mut impl BufRead) -> Result<Vec<String>, NetError> {
    let mut lines = Vec::new();

    while let Some(line) = read::line(reader)? {
        if line.is_empty() {
            return Ok(lines);
        }

        if lines.len() == MAX_HEADERS {
            return Err(NetError::new("more header lines than Xmip will read"));
        }

        lines.push(line);
    }

    if lines.is_empty() {
        return Ok(lines);
    }
    let cut = std::io::Error::from(std::io::ErrorKind::UnexpectedEof);
    Err(NetError::from_io("reading a head", &cut))
}

/// Header lines as names and values, the space and tabs around each value
/// taken off: the lines after the first of a head [`read_head`] read, or a
/// trailer's. A line without a colon is not a field and is passed over.
///
/// A name is taken as it came, never trimmed: until 2026-11-22 it was, so
/// `Content-Length : 3` and a folded ` Content-Length: 3` each stated a
/// length that another reader would not see.
///
/// # Errors
///
/// What two readers can read apart, refused rather than repaired (RFC 9112
/// sections 2.2, 5.1 and 5.2; RFC 9110 section 5.5): a line folded onto the
/// one before it, and a field [`field`] refuses — a name that is not a
/// token, whitespace before its colon or no name at all, or a value holding
/// a CR or a NUL.
pub fn fields(lines: &[String]) -> Result<Vec<(String, String)>, NetError> {
    let mut fields = Vec::with_capacity(lines.len());
    for line in lines {
        if line.starts_with([' ', '\t']) {
            return Err(NetError::new(format!(
                "a field line folded onto the one before it: {line:?}"
            )));
        }
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        field(name, value)?;
        let value = value.trim_matches([' ', '\t']);
        fields.push((name.to_string(), value.to_string()));
    }
    Ok(fields)
}

/// Refuse a field no head may carry, read or written: a name that is not a
/// token, and a value [`one_line`] refuses. Read, such a field is one two
/// readers can read apart; written, it would end its line early and write
/// a field, or a request, of its own (header injection). HTTP/2 holds
/// every regular field it reads or writes to it too (`crate::http2`).
///
/// # Errors
///
/// Where `name` or `value` is such, said in words.
pub fn field(name: &str, value: &str) -> Result<(), NetError> {
    if name.is_empty() || !name.chars().all(token_character) {
        return Err(NetError::new(format!(
            "a field name that is not a token: {name:?}"
        )));
    }
    one_line(format_args!("the field {name}"), value)
}

/// Refuse `text` that would end its line early: one holding a CR, an LF or
/// a NUL, which RFC 9110 section 5.5 allows in no field value and RFC 9113
/// section 8.2.1 in none HTTP/2 carries. The rule is written here once:
/// HTTP/1.1 holds every field ([`field`]) and its first line to it, a
/// signing challenge its scope, and HTTP/2 every field it reads or writes,
/// its pseudo-fields among them. `what` names `text` in the refusal.
///
/// # Errors
///
/// Where `text` holds one, said in words.
pub fn one_line(what: fmt::Arguments<'_>, text: &str) -> Result<(), NetError> {
    if text.contains(['\r', '\n', '\0']) {
        return Err(NetError::new(format!("{what} holds a CR, an LF or a NUL")));
    }
    Ok(())
}

/// Whether `character` may stand in a token, which a field name is (RFC
/// 9110 section 5.6.2) and a cookie's name too (RFC 6265 section 4.1.1):
/// visible ASCII but for the delimiters.
#[must_use]
pub fn token_character(character: char) -> bool {
    character.is_ascii_graphic() && !"\"(),/:;<=>?@[\\]{}".contains(character)
}

/// `fields` appended to `head` as they are written, `name: value` and a
/// CRLF each; the blank line that ends a head is the caller's, after
/// whatever framing it adds. Every HTTP/1.1 head Xmip writes, a request's,
/// an answer's, a trailer's and HTTPU's, is written here. Until 2026-12-05
/// a value was written as handed, so one from a Message's context, a
/// configured header or a secret holding a CR or an LF wrote a field of
/// its own (open problem 287).
///
/// # Errors
///
/// Where a field is one no head may carry ([`field`]): nothing of
/// `fields` is appended then.
pub fn write_fields<'a>(
    head: &mut String,
    fields: impl IntoIterator<Item = &'a (String, String)>,
) -> Result<(), NetError> {
    let start = head.len();
    for (name, value) in fields {
        if let Err(refused) = field(name, value) {
            head.truncate(start);
            return Err(refused);
        }
        head.push_str(name);
        head.push_str(": ");
        head.push_str(value);
        head.push_str("\r\n");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::assert_matches;
    use std::fmt::Write;

    #[test]
    fn fields_are_written_as_they_are_read() {
        let written = vec![
            (codec::header::HOST.to_string(), "x".to_string()),
            ("EXT".to_string(), String::new()),
        ];
        let mut head = String::from("NOTIFY * HTTP/1.1\r\n");
        write_fields(&mut head, &written).expect("the write should succeed");
        assert_eq!(head, "NOTIFY * HTTP/1.1\r\nHost: x\r\nEXT: \r\n");
        head.push_str("\r\n");
        let read = read_head(&mut head.as_bytes()).expect("the read should succeed");
        assert_eq!(fields(&read[1..]).expect("the fields should read"), written);
        assert_eq!(
            fields(&["no colon".to_string()])
                .expect("a line without a colon should be passed over"),
            [] as [(String, String); 0]
        );
    }

    #[test]
    fn a_field_two_readers_can_read_apart_is_refused() {
        for line in [
            "Content-Length : 3",
            "Content-Length\t: 3",
            " Content-Length: 3",
            "\tfolded",
            ": 3",
            "Content-Length\u{b}: 3",
            "Con(tent: 3",
            "X-Said: a\rContent-Length: 3",
            "X-Said: a\0b",
        ] {
            let Err(refused) = fields(&[line.to_string()]) else {
                panic!("{line:?} should be refused");
            };
            assert_eq!(refused.io, None, "the peer's failure: {line:?}");
        }
        assert!("!#$%&'*+-.^_`|~0aZ".chars().all(token_character));
        assert!(!" \"(),/:;<=>?@[\\]{}é".chars().any(token_character));
    }

    /// Open problem 287, 2026-12-05: a value holding a CR, an LF or a NUL
    /// was written as handed, ending its line early and writing a header
    /// of its own.
    #[test]
    fn a_field_that_would_end_its_line_is_refused_and_nothing_is_written() {
        let injected = [
            ("X-Said", "a\r\nContent-Length: 0"),
            ("X-Said", "a\nSet-Cookie: x=1"),
            ("X-Said", "a\rb"),
            ("X-Said", "a\0b"),
            ("X-Said\r\nContent-Length", "0"),
            ("X Said", "a"),
            ("", "a"),
        ];
        for (name, value) in injected {
            let fields = [
                (codec::header::HOST.to_string(), "x".to_string()),
                (name.to_string(), value.to_string()),
            ];
            let mut head = String::from("GET / HTTP/1.1\r\n");
            let Err(refused) = write_fields(&mut head, &fields) else {
                panic!("{name:?}: {value:?} should be refused");
            };
            assert_eq!(refused.io, None, "{name:?}: {value:?}");
            assert!(refused.message.contains("field"), "{refused}");
            assert_eq!(head, "GET / HTTP/1.1\r\n", "nothing of it written");
        }
        assert_matches!(
            field("X-Said", "a \tb\u{e9}"),
            Ok(()),
            "space, tab, obs-text"
        );
    }

    #[test]
    fn a_head_ends_at_the_blank_line() {
        let mut reader = &b"POST / HTTP/1.1\r\nHost: x\r\n\r\nbody"[..];
        let head = read_head(&mut reader).expect("the read should succeed");

        assert_eq!(head.len(), 2);
        assert_eq!(reader, b"body");
    }

    #[test]
    fn a_head_cut_before_its_blank_line_is_refused_and_nothing_sent_is_no_lines() {
        for cut in [
            "POST / HTTP/1.1",
            "POST / HTTP/1.1\r\n",
            "POST / HTTP/1.1\r\nHost: x\r\nContent-Le",
            "HTTP/1.1 200 OK\r\nContent-Length: 3\r\n",
        ] {
            let failure = read_head(&mut cut.as_bytes()).expect_err("a cut head");
            assert_eq!(
                failure.io,
                Some(std::io::ErrorKind::UnexpectedEof),
                "the connection's failure: {cut:?}"
            );
        }
        let nothing = read_head(&mut &b""[..]).expect("nothing sent is no failure");
        assert_eq!(nothing, [] as [String; 0]);
    }

    #[test]
    fn more_headers_than_xmip_will_read_is_refused() {
        let mut flood = String::from("POST / HTTP/1.1\r\n");

        for n in 0..=MAX_HEADERS {
            write!(flood, "X-{n}: v\r\n").expect("writing to a String should not fail");
        }

        flood.push_str("\r\n");

        let failure =
            read_head(&mut flood.as_bytes()).expect_err("a peer misbehaving should be refused");

        assert_matches!(failure.io, None, "a protocol failure, not a connection's");
    }
}
