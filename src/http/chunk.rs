//! A chunk's size line, as RFC 9112 section 7.1 writes it: the size in hex,
//! then each extension `BWS ";" BWS name [ BWS "=" BWS value ]`, a name a
//! token and a value a token or a quoted string, and nothing else before
//! its CRLF. An extension is read by that grammar and passed over (section
//! 7.1.1). Anything else is refused, not repaired: a reader in front of
//! Xmip that ends the line or the size elsewhere frames the body apart from
//! Xmip, and a kept connection would carry a request smuggled into the
//! next. Until 2026-12-05 the size line ended at a bare LF as well
//! (`crate::read::line`), and what came after a `;` was passed over unread,
//! a bare CR in it included (open problem 99).

use crate::NetError;
use crate::head::token_character;

/// The size `line` states, its CRLF already taken off
/// (`crate::read::crlf_line`).
///
/// # Errors
///
/// Where `line` is not a size in hex followed by extensions as the grammar
/// writes them: whitespace before the size or after the line's last
/// extension, an extension with no name, a value that is neither a token
/// nor a quoted string ended, a CR, or a size past `usize`. The peer's
/// failure, which a server answers `400` (`super::refuse`).
pub(super) fn size(line: &str) -> Result<usize, NetError> {
    let broken = || NetError::new(format!("a chunk's size line Xmip cannot read: {line:?}"));
    let digits = line.bytes().take_while(u8::is_ascii_hexdigit).count();
    let (size, mut rest) = line.split_at_checked(digits).ok_or_else(broken)?;
    let size = Some(size)
        .filter(|digits| !digits.is_empty())
        .and_then(|digits| usize::from_str_radix(digits, 16).ok())
        .ok_or_else(broken)?;
    while !rest.is_empty() {
        let after = whitespace(rest).strip_prefix(';').ok_or_else(broken)?;
        rest = past_token(whitespace(after)).ok_or_else(broken)?;
        if let Some(value) = whitespace(rest).strip_prefix('=') {
            let value = whitespace(value);
            rest = if value.starts_with('"') {
                past_quoted(value)
            } else {
                past_token(value)
            }
            .ok_or_else(broken)?;
        }
    }
    Ok(size)
}

/// `text` past the spaces and tabs it opens with: the grammar's `BWS`.
fn whitespace(text: &str) -> &str {
    text.trim_start_matches([' ', '\t'])
}

/// `text` past the token it opens with; `None` where it opens with none.
fn past_token(text: &str) -> Option<&str> {
    let length = text
        .find(|character: char| !token_character(character))
        .unwrap_or(text.len());
    if length == 0 {
        return None;
    }
    text.get(length..)
}

/// `text` past the quoted string it opens with (RFC 9110 section 5.6.4);
/// `None` where it opens with none, or the string holds a byte no quoted
/// string may, a CR or an LF among them, or never ends.
fn past_quoted(text: &str) -> Option<&str> {
    let inner = text.strip_prefix('"')?;
    let mut escaped = false;
    for (at, byte) in inner.bytes().enumerate() {
        let quotable = byte == b'\t' || (b' '..=b'~').contains(&byte) || byte >= 0x80;
        if !quotable {
            return None;
        }
        if escaped {
            escaped = false;
        } else if byte == b'\\' {
            escaped = true;
        } else if byte == b'"' {
            return inner.get(at..).and_then(|quote| quote.strip_prefix('"'));
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_size_and_its_extensions_are_read_by_the_grammar() {
        for (line, read) in [
            ("5", 5),
            ("1a", 26),
            ("0", 0),
            ("000000000000000000000000ff", 255),
            ("6;name=x", 6),
            ("6;name", 6),
            ("6 ; name = x ;other", 6),
            ("6;n=\"a quoted ; value\"", 6),
            ("6;n=\"an \\\"escaped\\\" quote\"", 6),
            ("6;n=\"\"", 6),
            ("0;last=one", 0),
        ] {
            assert_eq!(size(line), Ok(read), "{line:?}");
        }
    }

    /// Open problem 99, 2026-12-05: what came after a `;` was passed over
    /// unread, and whitespace around the size trimmed.
    #[test]
    fn a_size_line_two_readers_can_read_apart_is_refused() {
        for line in [
            "",
            " 5",
            "5 ",
            "+5",
            "5x",
            "5;",
            "5; ",
            "5;=x",
            "5;a=",
            "5;a=b c",
            "5;a b",
            "5;a=\"unended",
            "5;a=\"a\rb\"",
            "5;a=b\r",
            "5\r;a=b",
            "5;a=b\0",
            "5;a=b;",
            "10000000000000000000000",
        ] {
            let Err(refused) = size(line) else {
                panic!("a size line {line:?} should be refused");
            };
            assert_eq!(refused.io, None, "the peer's failure: {line:?}");
        }
    }
}
