//! A message's body as it is written: its length, known before its first
//! byte, and what writes that many bytes on — a Stream read a piece at a
//! time, or bytes held in memory, through one code path. A request is
//! framed by its `Content-Length` before its body is read, so a body as
//! large as a Message is written on as it comes and never held whole to be
//! counted (open problem 38, 2026-12-02). Until then a request carried its
//! body in memory, and every technology riding on HTTP gathered its
//! Message to send it.

use std::fmt;
use std::io::{self, Write};

use crate::NetError;

/// What writes a body on, once.
type Writing<'a, E> = Box<dyn FnOnce(&mut dyn Write) -> Result<(), E> + 'a>;

/// A body of a known length and what writes it on, failing as `E`: a
/// caller's own failure where the body is its — a Message that could not
/// be read is the transport's to judge — and [`NetError`] for bytes held.
pub struct Streamed<'a, E = NetError> {
    length: u64,
    writing: Writing<'a, E>,
}

impl<E> fmt::Debug for Streamed<'_, E> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Streamed")
            .field("length", &self.length)
            .finish_non_exhaustive()
    }
}

impl<'a> Streamed<'a, NetError> {
    /// `bytes` held in memory, written whole: a request a capability
    /// builds, an answer.
    #[must_use]
    pub fn held(bytes: &'a [u8]) -> Self {
        Self::new(bytes.len() as u64, move |sink| {
            sink.write_all(bytes)
                .map_err(|failed| NetError::from_io("writing the body", &failed))
        })
    }
}

impl<'a, E: From<NetError>> Streamed<'a, E> {
    /// `length` bytes, which `writing` writes on as it reads them.
    #[must_use]
    pub fn new(length: u64, writing: impl FnOnce(&mut dyn Write) -> Result<(), E> + 'a) -> Self {
        Self {
            length,
            writing: Box::new(writing),
        }
    }

    /// Its length in bytes, which its message is framed by.
    #[must_use]
    pub const fn length(&self) -> u64 {
        self.length
    }

    /// Written on `sink`, held to its length: a write that would run past
    /// it is refused, and a body that ends short of it is refused once
    /// written, so the framing written before it is never a lie the peer
    /// reads the next message by.
    ///
    /// # Errors
    ///
    /// Where the body could not be written — its source's failure, or the
    /// sink's — or was not of its length.
    pub(crate) fn write(self, sink: &mut dyn Write) -> Result<(), E> {
        let mut within = Within {
            sink,
            left: self.length,
        };
        (self.writing)(&mut within)?;
        if within.left > 0 {
            return Err(NetError::new(format!(
                "the body ended {} bytes short of its {}",
                within.left, self.length
            ))
            .into());
        }
        Ok(())
    }
}

/// A sink that takes no more than a body's length.
struct Within<'s> {
    sink: &'s mut dyn Write,
    left: u64,
}

impl Write for Within<'_> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if bytes.len() as u64 > self.left {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "the body runs on past its length",
            ));
        }
        let written = self.sink.write(bytes)?;
        self.left = self.left.saturating_sub(written as u64);
        Ok(written)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.sink.flush()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_held_body_is_written_whole_and_a_streamed_one_as_it_comes() {
        let mut sink = Vec::new();
        Streamed::held(b"UNA")
            .write(&mut sink)
            .expect("the held bytes should be written");
        let streamed: Streamed<'_, NetError> = Streamed::new(6, |sink| {
            for piece in [&b"UN"[..], b"B:+", b"."] {
                sink.write_all(piece)
                    .map_err(|failed| NetError::from_io("piece", &failed))?;
            }
            Ok(())
        });
        assert_eq!(streamed.length(), 6);
        streamed.write(&mut sink).expect("the body should stream");
        assert_eq!(sink, b"UNAUNB:+.");
    }

    #[test]
    fn a_body_shorter_or_longer_than_its_length_is_refused() {
        let short: Streamed<'_, NetError> = Streamed::new(5, |sink| {
            sink.write_all(b"abc")
                .map_err(|failed| NetError::from_io("short", &failed))
        });
        let refused = short
            .write(&mut Vec::new())
            .expect_err("a body shorter than stated should be refused");
        assert!(
            refused.message.contains("2 bytes short of its 5"),
            "{refused}"
        );
        let long: Streamed<'_, NetError> = Streamed::new(2, |sink| {
            sink.write_all(b"abc")
                .map_err(|failed| NetError::from_io("long", &failed))
        });
        let mut sink = Vec::new();
        let refused = long
            .write(&mut sink)
            .expect_err("a body longer than stated should be refused");
        assert!(refused.message.contains("runs on past"), "{refused}");
        assert_eq!(sink, b"", "not a byte past the length reaches the sink");
    }
}
