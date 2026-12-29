//! Request content: its declared length and the streams it may arrive on.
use super::*;

#[test]
fn positive_content_length_with_head_end_stream_is_rejected_before_admission() {
    let now = Instant::now();
    let (mut connection, mut host) = setup(Config::default(), now);
    feed(&mut connection, &head(1, true, Some(1)), now, &mut host);
    assert!(host.requests.is_empty());
    assert_eq!(host.status, [400]);
    assert_eq!(connection.highest_processed_stream(), 0);
    assert_eq!(host.ended, 0);
}

/// RFC 9113 8.1.1: content may arrive in pieces, but its sum has to match.
#[test]
fn content_length_is_compared_with_the_sum_of_the_pieces() {
    let now = Instant::now();
    for (pieces, delivered, reset) in [
        (&["ab", "cd"][..], 4, false),
        (&["ab", "cde"], 2, true),
        (&["ab", "c"], 3, true),
    ] {
        let (mut connection, mut host) = setup(Config::default(), now);
        feed(&mut connection, &head(1, false, Some(4)), now, &mut host);
        for (i, piece) in pieces.iter().enumerate() {
            let end = if i + 1 == pieces.len() {
                frame::END_STREAM
            } else {
                0
            };
            let input = frame(frame::DATA, end, 1, piece.as_bytes());
            feed(&mut connection, &input, now, &mut host);
        }
        assert_eq!(
            (host.delivered, host.ended),
            (delivered, usize::from(!reset))
        );
        let lease = connection.take_ready_work().unwrap();
        assert_eq!(lease.body_error, reset.then_some(BodyError::Malformed));
        assert_eq!(
            connection.recv_window.outstanding() as usize,
            if reset { 0 } else { 4 }
        );
    }
}

#[test]
fn discarded_live_content_checks_lengths_without_charging_payload_twice() {
    for (declared, payload, padding, trailers, malformed) in [
        (0, b"".as_slice(), 3u8, false, false),
        (0, b"x".as_slice(), 0, false, true),
        (2, b"x".as_slice(), 0, false, true),
        (1, b"x".as_slice(), 3, false, false),
        (1, b"x".as_slice(), 0, true, false),
        (2, b"x".as_slice(), 0, true, true),
    ] {
        let now = Instant::now();
        let (mut connection, mut host) = setup(Config::default(), now);
        host.discard_body = true;
        feed(
            &mut connection,
            &head(1, false, Some(declared)),
            now,
            &mut host,
        );
        let reference = host.requests[0];
        consume_ready(&mut connection);
        let mut content = Vec::new();
        let mut flags = if trailers { 0 } else { frame::END_STREAM };
        if padding != 0 {
            flags |= frame::PADDED;
            content.push(padding);
        }
        content.extend_from_slice(payload);
        content.extend(std::iter::repeat_n(0, padding as usize));
        feed(
            &mut connection,
            &frame(frame::DATA, flags, 1, &content),
            now,
            &mut host,
        );
        if trailers {
            feed(
                &mut connection,
                &frame(
                    frame::HEADERS,
                    frame::END_HEADERS | frame::END_STREAM,
                    1,
                    b"\x00\x01x\x01v",
                ),
                now,
                &mut host,
            );
        }
        let stream = connection.streams.get(reference).unwrap();
        assert_eq!(stream.received, payload.len() as u64);
        assert_eq!(stream.unreturned, 0);
        assert_eq!(stream.recv_window.outstanding(), 0);
        assert_eq!(connection.recv_window.outstanding(), 0);
        assert_eq!(host.delivered, 0);
        assert_eq!(host.ended, 0);
        let lease = connection.take_ready_work().unwrap();
        assert_eq!(lease.body_error, malformed.then_some(BodyError::Malformed));
        connection.return_work(lease).unwrap();
    }
}

#[test]
fn data_needs_a_stream_that_was_opened() {
    let now = Instant::now();
    for (id, legal) in [(1, true), (2, false), (3, true), (5, false)] {
        let (mut connection, mut host) = setup(Config::default(), now);
        for id in [1, 3] {
            feed(&mut connection, &head(id, false, None), now, &mut host);
        }
        connection.reset(host.requests[0], ErrorCode::Cancel);
        feed(
            &mut connection,
            &frame(frame::DATA, 0, id, b"x"),
            now,
            &mut host,
        );
        let error = connection.error().map(|error| error.code);
        assert_eq!(error, (!legal).then_some(ErrorCode::ProtocolError), "{id}");
    }
}
