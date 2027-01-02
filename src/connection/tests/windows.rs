//! Flow control in both directions.
use super::*;

/// The stream window is a setting, unless it is the protocol's own; the
/// connection's opens as far as possible (RFC 9113 6.9.2: not by SETTINGS).
#[test]
fn receive_windows_are_advertised_at_the_start() {
    let now = Instant::now();
    for stream_window in [INITIAL_WINDOW_SIZE, 256 * 1024] {
        let config = Config {
            stream_window,
            ..Config::default()
        };
        let mut connection = Connection::new(config, 1, now).unwrap();
        let wire = drain(&mut connection, now);
        assert_eq!(wire[3], frame::SETTINGS);
        let first = frame::HEADER_LEN + u32::from_be_bytes([0, wire[0], wire[1], wire[2]]) as usize;
        let advertised = wire[frame::HEADER_LEN..first]
            .chunks(crate::settings::SETTING_LEN)
            .find(|setting| setting[..2] == crate::settings::INITIAL_WINDOW_SIZE.to_be_bytes())
            .map(|setting| u32::from_be_bytes(setting[2..].try_into().unwrap()));
        assert_eq!(
            advertised,
            (stream_window != INITIAL_WINDOW_SIZE).then_some(stream_window)
        );
        assert_eq!(
            &wire[first..],
            frame(
                frame::WINDOW_UPDATE,
                0,
                0,
                &(MAX_WINDOW_SIZE - INITIAL_WINDOW_SIZE).to_be_bytes()
            )
        );
    }
}

/// A host may let one request send further ahead. Exactly that much more is
/// accepted; the other streams keep their window.
#[test]
fn a_grown_receive_window_is_told_and_enforced() {
    const WINDOW: usize = crate::flow::INITIAL_WINDOW_SIZE as usize;
    let now = Instant::now();
    for more in [1, 100_000] {
        grown_window(more, now);
    }

    fn grown_window(more: usize, now: Instant) {
        let (mut connection, mut host) = setup(Config::default(), now);
        for id in [1, 3] {
            feed(&mut connection, &head(id, false, None), now, &mut host);
        }
        let grown = host.requests[0];
        drain(&mut connection, now);
        connection.grow_receive_window(grown, more as u32).unwrap();
        assert_eq!(drain(&mut connection, now), window_update(1, more as u32));
        let send =
            |connection: &mut Connection<Vec<u8>>, host: &mut Recorder, id, mut left: usize| {
                while left != 0 {
                    let n = left.min(frame::DEFAULT_MAX_FRAME_SIZE);
                    feed(
                        connection,
                        &frame(frame::DATA, 0, id, &vec![b'x'; n]),
                        now,
                        host,
                    );
                    left -= n;
                }
            };
        send(&mut connection, &mut host, 1, WINDOW + more);
        send(&mut connection, &mut host, 3, WINDOW);
        assert!(connection.streams.open(grown).is_some());
        assert_eq!(host.delivered, 2 * WINDOW + more);
        assert!(
            drain(&mut connection, now).is_empty(),
            "nothing was released"
        );
        // One byte more than either window is an error of that stream.
        for id in [1, 3] {
            send(&mut connection, &mut host, id, 1);
            let reset = frame(
                frame::RST_STREAM,
                0,
                id,
                &(ErrorCode::FlowControlError as u32).to_be_bytes(),
            );
            assert_eq!(drain(&mut connection, now), reset);
        }
        assert!(connection.error().is_none());
        assert!(connection.grow_receive_window(grown, 1).is_err());
    }
}

#[test]
fn reset_during_partial_data_returns_the_unread_connection_credit_once() {
    let now = Instant::now();
    let (mut connection, mut host) = setup(Config::default(), now);
    feed(&mut connection, &head(1, false, None), now, &mut host);
    let reference = host.requests[0];
    let data = frame(frame::DATA, frame::END_STREAM, 1, b"abcdefgh");
    feed(&mut connection, &data[..12], now, &mut host); // header + three content bytes.
    assert_eq!(connection.recv_window.outstanding(), 8);
    assert_eq!(host.delivered, 3);
    assert_eq!(
        connection.reset(reference, ErrorCode::Cancel),
        SendResult::Accepted
    );
    assert_eq!(connection.take_closed().unwrap().work, b"abc");
    assert_eq!(connection.recv_window.outstanding(), 5);
    assert_eq!(connection.release(reference, 3), Err(ApiError::StaleStream));
    feed(&mut connection, &data[12..], now, &mut host);
    assert_eq!(connection.recv_window.outstanding(), 0);
    assert_eq!(host.delivered, 3);
    assert_eq!(host.ended, 0);
    feed(&mut connection, &head(3, true, None), now, &mut host);
    assert_eq!(host.requests.len(), 2);
    assert_ne!(host.requests[0], host.requests[1]);
    assert!(connection.error().is_none());
}

/// RFC 9113 6.9.1: 2^31-1 is legal, one more is not. DATA that still waits in
/// the output counts, because the peer has not seen it use its credit.
#[test]
fn window_updates_are_accepted_up_to_the_exact_limit() {
    const RESERVED: u32 = 1 << 31;
    let room = crate::flow::MAX_WINDOW_SIZE - crate::flow::INITIAL_WINDOW_SIZE;
    let now = Instant::now();
    for (id, over, code) in [
        (0, 1, ErrorCode::FlowControlError),
        (0, RESERVED, ErrorCode::ProtocolError),
        (1, 1, ErrorCode::FlowControlError),
        (1, RESERVED, ErrorCode::ProtocolError),
    ] {
        let (mut connection, mut host, reference) = queued_response(3, now);
        // The reserved bit is ignored; the rest fills the window exactly.
        feed(
            &mut connection,
            &window_update(id, room | RESERVED),
            now,
            &mut host,
        );
        assert!(connection.error().is_none());
        assert!(connection.streams.open(reference).is_some());
        let window = match id {
            0 => connection.send_window,
            _ => connection.streams.get(reference).unwrap().send_window,
        };
        assert_eq!(window.remaining(), crate::flow::MAX_WINDOW_SIZE as i32 - 3);
        feed(&mut connection, &window_update(id, over), now, &mut host);
        if id == 0 {
            assert_eq!(connection.error().unwrap().code, code);
        } else {
            assert!(connection.error().is_none());
            let sent = frames(&drain(&mut connection, now));
            let reset = (frame::RST_STREAM, 1, (code as u32).to_be_bytes().to_vec());
            assert!(sent.contains(&reset), "{sent:?}");
        }
    }
}

#[test]
fn window_updates_need_a_stream_that_was_opened() {
    let now = Instant::now();
    for (id, legal) in [(1, true), (2, false), (3, true), (5, false)] {
        let (mut connection, mut host) = setup(Config::default(), now);
        for id in [1, 3] {
            feed(&mut connection, &head(id, true, None), now, &mut host);
        }
        connection.reset(host.requests[0], ErrorCode::Cancel);
        feed(&mut connection, &window_update(id, 1), now, &mut host);
        let error = connection.error().map(|error| error.code);
        assert_eq!(error, (!legal).then_some(ErrorCode::ProtocolError), "{id}");
    }
}

#[test]
fn connection_window_reaches_waiters_in_order_and_is_applied_once() {
    let now = Instant::now();
    let (mut connection, mut host) = setup(Config::default(), now);
    for id in [1, 3, 5] {
        feed(&mut connection, &head(id, true, None), now, &mut host);
    }
    consume_ready(&mut connection);
    connection.send_window = SendWindow::new(0);
    // The longest wait goes first, whatever its slot.
    let [a, b, c] = host.requests[..] else {
        panic!("three requests");
    };
    for reference in [c, a, b] {
        assert_eq!(connection.send_capacity(reference), 0);
    }
    let input = frame(frame::WINDOW_UPDATE, 0, 0, &1u32.to_be_bytes());
    feed(&mut connection, &input, now, &mut host);
    assert_eq!(connection.send_window.remaining(), 1);
    connection.reset(a, ErrorCode::Cancel);
    connection.take_closed().unwrap();
    // A newcomer does not take the credit others already wait for.
    feed(&mut connection, &head(7, true, None), now, &mut host);
    let newcomer = host.requests[3];
    assert_eq!(connection.send_capacity(newcomer), 0);
    for expected in [c, b, newcomer] {
        let lease = connection.take_ready_work().unwrap();
        assert_eq!(lease.stream, expected);
        assert!(lease.ready.contains(ReadyReason::FLOW));
        assert_eq!(connection.send_capacity(lease.stream), 1);
        connection.return_work(lease).unwrap();
    }
    assert!(!connection.has_ready_work());
    assert_eq!(connection.send_window.remaining(), 1);
}

#[test]
fn window_increments_that_leave_credit_negative_are_not_progress_or_ready() {
    let now = Instant::now();
    let (mut connection, mut host) = setup(Config::default(), now);
    feed(&mut connection, &head(1, true, None), now, &mut host);
    let reference = host.requests[0];
    consume_ready(&mut connection);
    connection
        .try_send_headers(reference, &[hpack::Field::new(b":status", b"200")], false)
        .unwrap();
    assert_eq!(
        connection
            .send_data(reference, &Bytes::from_static(b"0123456789"), false)
            .unwrap()
            .consumed,
        10
    );
    drain(&mut connection, now);
    feed(&mut connection, &settings_window(0), now, &mut host);
    drain(&mut connection, now);
    assert_eq!(
        connection
            .send_data(reference, &Bytes::from_static(b"x"), false)
            .unwrap()
            .stop,
        DataStop::FlowBlocked
    );
    for amount in [1u32, 9] {
        feed(
            &mut connection,
            &frame(frame::WINDOW_UPDATE, 0, 1, &amount.to_be_bytes()),
            now,
            &mut host,
        );
        assert!(connection.take_ready_work().is_none());
    }
    // Both only returned credit of the DATA frame that already left. What counts
    // is the changed setting.
    assert_eq!((connection.no_progress, connection.credit_returns), (1, 0));
    feed(
        &mut connection,
        &frame(frame::WINDOW_UPDATE, 0, 1, &1u32.to_be_bytes()),
        now,
        &mut host,
    );
    let lease = connection.take_ready_work().unwrap();
    assert!(lease.ready.contains(ReadyReason::FLOW));
    connection.return_work(lease).unwrap();
    assert_eq!(connection.no_progress, 0);
}

#[test]
fn only_credit_that_lets_queued_data_move_is_progress() {
    let now = Instant::now();
    // The first five octets left; ten more wait when the window drops to zero.
    let (mut connection, mut host, reference) = queued_response(5, now);
    drain(&mut connection, now);
    let more = Bytes::from_static(b"0123456789");
    connection.send_data(reference, &more, false).unwrap();
    feed(&mut connection, &settings_window(0), now, &mut host);
    for (amount, progress) in [(4, false), (1, false), (1, true), (1, false)] {
        connection.credit_returns = 0;
        connection.no_progress = 7;
        feed(&mut connection, &window_update(1, amount), now, &mut host);
        assert_eq!(connection.no_progress, if progress { 6 } else { 8 });
    }
}
