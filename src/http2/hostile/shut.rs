//! Bodies side by side that use the connection's window up between them.

use super::*;

/// `sizes` of body on stream `id`, the last ending it where `end`.
fn data(id: u32, sizes: &[usize], end: bool) -> Vec<Frame> {
    let last = sizes.len().saturating_sub(1);
    let flags = |at| if end && at == last { END_STREAM } else { 0 };
    sizes
        .iter()
        .enumerate()
        .map(|(at, size)| Frame::new(Kind::Data, flags(at), id, vec![1; *size]))
        .collect()
}

/// The requests a server of a 100 000 octet window reads off `frames`,
/// each taken as it is whole: their streams and their bodies' lengths; and
/// what the server wrote.
fn taken(frames: &[Frame], requests: usize) -> (Vec<(u32, usize)>, Vec<Frame>) {
    let limits = Limits {
        buffered: 100_000,
        ..Limits::DEFAULT
    };
    let (mut scripted, output) = peer(frames);
    let mut wire = PREFACE.to_vec();
    wire.extend_from_slice(scripted.input.get_ref());
    scripted.input = Cursor::new(wire);
    let mut server =
        Server::handshake_within(scripted, still(), limits).expect("the handshake should succeed");
    let read = (0..requests)
        .map(|_| {
            let (stream, request) = server
                .next_request()
                .expect("the read should succeed")
                .expect("a request should be there");
            (stream, request.body.len())
        })
        .collect();
    let written = written(&output.borrow());
    (read, written)
}

#[test]
fn two_uploads_that_shut_the_window_between_them_do_not_stall() {
    // 52 000 octets of the first and 48 000 of the second: neither is
    // whole and the window is shut. The second is refused, to be sent
    // again, the first goes on, and the second sent again is read whole.
    let mut frames = vec![head(1, true, 0), head(3, true, 0)];
    for _ in 0..3 {
        frames.extend(data(1, &[16_000], false));
        frames.extend(data(3, &[16_000], false));
    }
    frames.extend(data(1, &[4_000], false));
    frames.extend(data(1, &[16_000, 16_000, 6_000], true));
    frames.push(head(5, true, 0));
    frames.extend(data(
        5,
        &[16_000, 16_000, 16_000, 16_000, 16_000, 10_000],
        true,
    ));

    let (read, written) = taken(&frames, 2);

    assert_eq!(read, [(1, 90_000), (5, 90_000)]);
    let resets: Vec<_> = written
        .iter()
        .filter(|frame| frame.kind == Kind::RstStream)
        .map(|frame| (frame.stream, frame.word(0)))
        .collect();
    assert_eq!(resets, [(3, Some(ErrorCode::RefusedStream.code()))]);
    assert_eq!(goaway(&written), None);
}

#[test]
fn what_was_taken_is_given_back_at_once_where_the_window_is_shut() {
    // The second is whole and taken, under half a window: the first can
    // only end if what the second held is given back all the same.
    let mut frames = vec![head(1, true, 0), head(3, true, 0)];
    frames.extend(data(1, &[15_000; 4], false));
    frames.extend(data(3, &[16_000, 16_000, 8_000], true));
    frames.extend(data(1, &[15_000, 15_000], true));

    let (read, written) = taken(&frames, 2);

    assert_eq!(read, [(3, 40_000), (1, 90_000)]);
    assert_eq!(count(&written, Kind::RstStream, 1), 0, "nothing refused");
    assert_eq!(goaway(&written), None);
}
