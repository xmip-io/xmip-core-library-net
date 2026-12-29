//! HTTP/2 on the wire, RFC 9113, both halves: a [`Client`] that sends a
//! request on a stream and reads its answer, and a [`Server`] that takes
//! requests off their streams and answers them — the same [`Request`] and
//! [`Response`] HTTP/1.1 carries, so a caller does not care which version
//! a connection speaks. Header blocks are compressed with HPACK, RFC 7541
//! ([`hpack`]).
//!
//! What is here: the connection preface ([`PREFACE`], and [`sniff`] to
//! tell it from an HTTP/1.1 request line), the ten frame types of section
//! 6 ([`frame`]), the settings and their acknowledgement ([`settings`]),
//! the stream states of section 5.1, flow control on the connection and
//! on each stream ([`window`]) — a body that meets a shut window waits,
//! reading what the peer sends, until a `WINDOW_UPDATE` opens it — and
//! the errors of section 7 ([`error`]), a breach of a stream answered
//! with `RST_STREAM` and of the connection with `GOAWAY`. A peer's
//! `GOAWAY` is honored: a stream above the last it names was not
//! processed, and the request fails as refused rather than lost.
//!
//! What a peer can make a connection hold is bounded ([`Limits`]): a
//! header list by `SETTINGS_MAX_HEADER_LIST_SIZE` as it is decoded, the
//! bodies of every stream together by the connection's window, which is
//! given back only as the application takes a body, and the `PING`,
//! `SETTINGS` and empty frames a span takes before the connection ends
//! with `ENHANCE_YOUR_CALM`. An acknowledgement of a `PING` this side did
//! not send is let go. The span is counted on the caller's clock, handed
//! to the handshake as its reading ([`Now`]): a Library reads no clock
//! (ADR-0068, amendments 2026-11-14 and 2026-11-15).
//!
//! Synchronous and hand-written, like every protocol in the estate: one
//! thread reads and writes, and a request waits for its answer. Server
//! push is off, which a client announces and a server never tries.
//!
//! No TLS here, as for HTTP/1.1: the caller opens the connection, and
//! `xmip-core-library-tls` agrees `h2` by ALPN ([`Version`]). Over
//! cleartext a connection speaks HTTP/2 only by prior knowledge; RFC 9113
//! removed the `Upgrade` from HTTP/1.1, and so is there none here.
//!
//! [`Request`]: crate::http::Request
//! [`Response`]: crate::http::Response
//! [`Version`]: crate::http::Version

mod boxed;
mod client;
mod connection;
pub mod error;
mod flow;
pub mod frame;
#[cfg(test)]
mod hostile;
pub mod hpack;
mod limits;
mod message;
mod preface;
mod receive;
mod server;
pub mod settings;
mod stream;
pub mod window;

pub use boxed::{Boxed, BoxedClient, BoxedServer, Duplex};
pub use client::{Client, exchange};
pub use limits::Limits;
pub use preface::{PREFACE, Replayed, sniff};
pub use server::{Server, serve};

/// What the time is on the caller's clock, in nanoseconds from a moment of
/// its own and never less than a reading before it: `xcore::Clock::
/// monotonic_nanos` of the Clock the caller was handed, which a test steps.
/// A connection counts the frames of a span ([`Limits::span`]) on it.
pub type Now = Box<dyn Fn() -> i128 + Send + Sync>;

#[cfg(test)]
mod tests {
    use super::error::ErrorCode;
    use super::frame::{self, ACK, Frame, Kind};
    use super::*;
    use crate::http::{Request, Response};
    use std::assert_matches;
    use std::io::{ErrorKind, Read, Write};
    use std::net::{TcpListener, TcpStream};
    use std::thread::JoinHandle;
    use std::time::Duration;

    const WAIT: Option<Duration> = Some(Duration::from_secs(10));

    /// A clock that never moves, for a connection no span of which ends.
    fn still() -> Now {
        Box::new(|| 0)
    }

    /// A loopback connection: the far end handed to `far` on its own
    /// thread, the near end returned.
    fn pair<T: Send + 'static>(
        far: impl FnOnce(TcpStream) -> T + Send + 'static,
    ) -> (TcpStream, JoinHandle<T>) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("the bind should succeed");
        let address = listener
            .local_addr()
            .expect("the listener should have an address");
        let serving = std::thread::spawn(move || {
            let (socket, _) = listener.accept().expect("the accept should succeed");
            socket
                .set_read_timeout(WAIT)
                .expect("the timeout should be set");
            far(socket)
        });
        let near = TcpStream::connect(address).expect("the connect should succeed");
        near.set_read_timeout(WAIT)
            .expect("the timeout should be set");
        (near, serving)
    }

    #[test]
    fn a_request_and_its_answer_round_trip_on_one_connection() {
        let (near, far) = pair(|socket| {
            serve(socket, still(), |request| {
                let mut body = request.body.clone();
                body.reverse();
                Response::new(200)
                    .header(codec::header::CONTENT_TYPE, codec::mime::PLAIN_TEXT)
                    .body(&body)
                    .trailer("x-checksum", &request.body.len().to_string())
            })
            .expect("the request should be served")
        });
        let mut client =
            Client::handshake(near, "http", still()).expect("the handshake should succeed");
        let posted = Request::new("POST", "/orders")
            .query("id", "7")
            .header(codec::header::HOST, "example")
            .body(b"abc");
        let answer = client
            .send(&posted)
            .expect("the request should be answered");
        assert_eq!((answer.status, answer.reason.as_str()), (200, "OK"));
        assert_eq!(answer.body, b"cba");
        assert_eq!(
            answer.header_value(codec::header::CONTENT_TYPE),
            Some(codec::mime::PLAIN_TEXT)
        );
        assert_eq!(answer.trailer_value("x-checksum"), Some("3"));
        let empty = client
            .send(&Request::new("GET", "/"))
            .expect("the second should be there");
        assert_eq!(empty.body, [] as [u8; 0]);
        client.ping().expect("the PING should be answered");
        client.close();
        assert_eq!(
            far.join().expect("the thread should end without a panic"),
            2
        );
    }

    #[test]
    fn a_body_past_the_window_stalls_and_resumes_both_ways() {
        let big: Vec<u8> = (0..300_000u32)
            .map(|i| u8::try_from(i % 251).expect("the value should fit a byte"))
            .collect();
        let sent = big.clone();
        let (near, far) = pair(move |socket| {
            let mut server =
                Server::handshake(socket, still()).expect("the handshake should succeed");
            let (id, request) = server
                .next_request()
                .expect("the read should succeed")
                .expect("the first should be there");
            assert_eq!(request.body, sent);
            server
                .respond(id, &Response::new(200).body(&sent))
                .expect("the request should be answered");
            let stalls = server.stalls();
            server.close();
            stalls
        });
        let mut client =
            Client::handshake(near, "http", still()).expect("the handshake should succeed");
        let answer = client
            .send(&Request::new("PUT", "/big").body(&big))
            .expect("the request should be answered");
        assert_eq!(answer.body, big);
        assert!(client.stalls() > 0, "the request never met a shut window");
        client.close();
        assert!(
            far.join().expect("the thread should end without a panic") > 0,
            "the answer never met a shut window"
        );
    }

    #[test]
    fn a_body_written_as_it_is_read_goes_a_piece_at_a_time_past_frame_and_window() {
        // Open problem 38, 2026-12-02: a Message is sent in DATA as it is
        // read, never gathered, past the frame size and the window.
        const LENGTH: usize = 300_017;
        let whole: Vec<u8> = (0..LENGTH)
            .map(|at| u8::try_from(at % 251).expect("the value should fit a byte"))
            .collect();
        let expected = whole.clone();
        let (near, far) = pair(move |socket| {
            let mut server =
                Server::handshake(socket, still()).expect("the handshake should succeed");
            let (id, request) = server
                .next_request()
                .expect("the read should succeed")
                .expect("the first should be there");
            let arrived = request.body == expected;
            server
                .respond(id, &Response::new(201))
                .expect("the request should be answered");
            server.close();
            arrived
        });
        let mut client =
            Client::handshake(near, "http", still()).expect("the handshake should succeed");
        let mut pieces = 0;
        let body = crate::http::Streamed::new(LENGTH as u64, |sink| {
            for piece in whole.chunks(8 * 1024) {
                pieces += 1;
                sink.write_all(piece)
                    .map_err(|failed| crate::NetError::from_io("piece", &failed))?;
            }
            Ok::<(), crate::NetError>(())
        });
        let answer = client
            .send_from(&Request::new("PUT", "/big"), body)
            .expect("the request should be answered");
        assert_eq!((answer.status, pieces), (201, LENGTH.div_ceil(8 * 1024)));
        assert!(client.stalls() > 0, "the body never met a shut window");
        client.close();
        assert!(
            far.join().expect("the thread should end without a panic"),
            "the body arrived whole and in order"
        );
    }

    #[test]
    fn a_goaway_lets_the_taken_stream_finish_and_refuses_the_next() {
        let (near, far) = pair(|socket| {
            let mut server =
                Server::handshake(socket, still()).expect("the handshake should succeed");
            let (id, _) = server
                .next_request()
                .expect("the read should succeed")
                .expect("the first should be there");
            server.go_away().expect("the GOAWAY should be sent");
            server
                .respond(id, &Response::new(204))
                .expect("the request should be answered");
            assert_matches!(
                server.next_request().expect("the read should succeed"),
                None
            );
        });
        let mut client =
            Client::handshake(near, "http", still()).expect("the handshake should succeed");
        assert_eq!(
            client
                .send(&Request::new("GET", "/1"))
                .expect("the first should be there")
                .status,
            204
        );
        assert!(client.going_away(), "the GOAWAY came before the answer");
        let refused = client
            .send(&Request::new("GET", "/2"))
            .expect_err("a send after the peer went away should fail");
        assert_eq!(refused.io, Some(ErrorKind::ConnectionAborted), "{refused}");
        drop(client);
        far.join().expect("the thread should end without a panic");
    }

    #[test]
    fn a_stream_above_the_goaways_last_is_refused_as_not_processed() {
        let (near, far) = pair(|mut socket| {
            let mut preface = [0u8; 24];
            socket
                .read_exact(&mut preface)
                .expect("the preface should pass");
            assert_eq!(&preface, PREFACE);
            frame::write(&mut socket, &Frame::new(Kind::Settings, 0, 0, Vec::new()))
                .expect("the SETTINGS should be written");
            frame::write(&mut socket, &Frame::goaway(0, ErrorCode::NoError, b"bye"))
                .expect("the GOAWAY should be written");
            #[expect(
                clippy::let_underscore_must_use,
                reason = "the far end waits for the client to close, however it closes"
            )]
            let _ = socket.read_to_end(&mut Vec::new());
        });
        let mut client =
            Client::handshake(near, "https", still()).expect("the handshake should succeed");
        let refused = client
            .send(&Request::new("GET", "/"))
            .expect_err("the call should be refused");
        assert_eq!(refused.io, Some(ErrorKind::ConnectionAborted), "{refused}");
        drop(client);
        far.join().expect("the thread should end without a panic");
    }

    /// What a server answers a client that writes `frames` after its
    /// preface and `SETTINGS`: every frame, up to the connection's end.
    fn answered(frames: &[Frame]) -> Vec<Frame> {
        let (mut near, far) = pair(|socket| {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "the frames the server wrote back are the test's, not how serving ended"
            )]
            let _ = serve(socket, still(), |_| Response::new(200));
        });
        near.write_all(PREFACE).expect("the preface should pass");
        frame::write(&mut near, &Frame::new(Kind::Settings, 0, 0, Vec::new()))
            .expect("the SETTINGS should be written");
        for sent in frames {
            frame::write(&mut near, sent).expect("the frame should be written");
        }
        near.flush().expect("the flush should succeed");
        let mut back = Vec::new();
        while let Ok(Some(frame)) = frame::read(&mut near, 1 << 20) {
            let goaway = frame.kind == Kind::Goaway;
            back.push(frame);
            if goaway {
                break;
            }
        }
        drop(near);
        far.join().expect("the thread should end without a panic");
        back
    }

    #[test]
    fn a_ping_is_answered_and_a_malformed_one_ends_the_connection() {
        let back = answered(&[
            Frame::ping(*b"xmip-h2!", false),
            Frame::new(Kind::Ping, 0, 0, vec![0; 7]),
        ]);
        let kinds: Vec<Kind> = back.iter().map(|frame| frame.kind).collect();
        assert_eq!(
            kinds,
            [
                Kind::Settings,
                Kind::WindowUpdate,
                Kind::Settings,
                Kind::Ping,
                Kind::Goaway
            ]
        );
        assert!(back[2].has(ACK) && back[3].has(ACK));
        assert_eq!(back[3].payload, b"xmip-h2!");
        assert_eq!(back[4].word(4), Some(ErrorCode::FrameSize.code()));
    }

    #[test]
    fn a_window_update_of_zero_resets_its_stream_and_data_on_an_idle_one_ends_all() {
        let request = hpack::Encoder::new(4096, false).encode([
            (":method", "POST"),
            (":scheme", "http"),
            (":path", "/"),
        ]);
        let back = answered(&[
            Frame::new(Kind::Headers, frame::END_HEADERS, 1, request),
            Frame::window_update(1, 0),
            Frame::new(Kind::Data, 0, 9, b"x".to_vec()),
        ]);
        let reset = back
            .iter()
            .find(|frame| frame.kind == Kind::RstStream)
            .expect("a RST_STREAM should be there");
        assert_eq!(
            (reset.stream, reset.word(0)),
            (1, Some(ErrorCode::Protocol.code()))
        );
        let goaway = back.last().expect("a GOAWAY should be there");
        assert_eq!(goaway.kind, Kind::Goaway);
        assert_eq!(goaway.word(4), Some(ErrorCode::Protocol.code()));
    }

    #[test]
    fn a_header_block_split_over_continuation_is_read_whole() {
        let block = hpack::Encoder::new(4096, true).encode([
            (":method", "GET"),
            (":scheme", "http"),
            (":path", "/split"),
            (":authority", "example"),
        ]);
        let (first, rest) = block.split_at(3);
        let back = answered(&[
            Frame::new(Kind::Headers, frame::END_STREAM, 1, first.to_vec()),
            Frame::new(Kind::Continuation, frame::END_HEADERS, 1, rest.to_vec()),
            Frame::goaway(0, ErrorCode::NoError, b""),
        ]);
        let head = back
            .iter()
            .find(|frame| frame.kind == Kind::Headers)
            .expect("the answer should read");
        assert_eq!(head.stream, 1);
        assert!(head.has(frame::END_STREAM));
    }

    /// Open problem 295, 2026-12-05: a field value holding a CR, an LF or a
    /// NUL was written as handed. A request so is refused before it takes
    /// a stream, an answer before any of it is written and its stream
    /// reset, and the connection goes on.
    #[test]
    fn a_field_that_would_end_its_line_is_refused_before_it_is_written_both_ways() {
        let (near, far) = pair(|socket| {
            let mut server =
                Server::handshake(socket, still()).expect("the handshake should succeed");
            let (mut streams, mut refused) = (Vec::new(), Vec::new());
            let trailed = Response::new(200).body(b"x");
            for answer in [
                Response::new(200).header("X-Said", "a\r\nb"),
                trailed.trailer("grpc-message", "a\0b"),
                Response::new(204),
            ] {
                let (id, _) = server
                    .next_request()
                    .expect("the read should succeed")
                    .expect("the first should be there");
                streams.push(id);
                if let Err(failure) = server.respond(id, &answer) {
                    refused.push(failure.message);
                }
            }
            server.close();
            (streams, refused)
        });
        let mut client =
            Client::handshake(near, "http", still()).expect("the handshake should succeed");
        for value in ["a\r\nhost: b", "a\nb", "a\rb", "a\0b"] {
            let request = Request::new("GET", "/").header("X-Said", value);
            let Err(refused) = client.send(&request) else {
                panic!("{value:?} should be refused");
            };
            assert!(refused.message.contains("x-said"), "{refused}");
        }
        let path = Request::new("GET", "/a HTTP/1.1\r\nhost: b");
        assert_matches!(client.send(&path), Err(_), "a path too");
        for _ in 0..2 {
            let reset = client
                .send(&Request::new("GET", "/"))
                .expect_err("a reset stream should fail the send");
            assert!(reset.message.contains("Internal"), "{reset}");
        }
        let answer = client
            .send(&Request::new("GET", "/"))
            .expect("the request should be answered");
        assert_eq!(answer.status, 204);
        client.close();
        let (streams, refused) = far.join().expect("the thread should end without a panic");
        assert_eq!(streams, [1, 3, 5], "no refused request took a stream");
        assert_eq!(refused.len(), 2, "{refused:?}");
        assert!(refused[0].contains("x-said"), "{refused:?}");
        assert!(refused[1].contains("grpc-message"), "{refused:?}");
    }
}
