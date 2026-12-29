//! SETTINGS of the peer, and the windows they move.
use super::*;

#[test]
fn settings_are_acknowledged_once_in_each_direction() {
    let now = Instant::now();
    let (mut connection, mut host) = setup(Config::default(), now);
    let ack = frame(frame::SETTINGS, frame::ACK, 0, &[]);
    feed(&mut connection, &ack, now, &mut host);
    assert!(connection.error().is_none());
    feed(&mut connection, &settings_window(9), now, &mut host);
    assert_eq!(
        frames(&drain(&mut connection, now)),
        [(frame::SETTINGS, 0, vec![])]
    );
    feed(&mut connection, &ack, now, &mut host);
    assert_eq!(connection.error().unwrap().code, ErrorCode::ProtocolError);
}

/// RFC 9113 6.9.2: a changed initial window moves the window of every open
/// stream, may make it negative, and wakes only streams that can send again.
#[test]
fn a_changed_initial_window_moves_every_open_stream() {
    let now = Instant::now();
    let (mut connection, mut host, first) = queued_response(5, now);
    drain(&mut connection, now);
    feed(&mut connection, &head(3, true, None), now, &mut host);
    let second = host.requests[1];
    consume_ready(&mut connection);
    let windows = |connection: &Connection<Vec<u8>>| {
        [first, second].map(|r| connection.streams.get(r).unwrap().send_window.remaining())
    };
    feed(&mut connection, &settings_window(3), now, &mut host);
    assert_eq!(windows(&connection), [-2, 3]);
    let blocked = connection.send_data(first, &Bytes::from_static(b"x"), false);
    assert_eq!(blocked.unwrap().stop, DataStop::FlowBlocked);
    feed(&mut connection, &settings_window(5), now, &mut host);
    assert_eq!(windows(&connection), [0, 5]);
    assert!(connection.take_ready_work().is_none());
    feed(&mut connection, &settings_window(6), now, &mut host);
    assert_eq!(windows(&connection), [1, 6]);
    let lease = connection.take_ready_work().unwrap();
    assert_eq!(lease.stream, first);
    connection.return_work(lease).unwrap();
    assert!(connection.take_ready_work().is_none());
}

#[test]
fn settings_overflow_includes_reserved_but_unstarted_data_credit() {
    let now = Instant::now();
    let (mut connection, mut host) = setup(Config::default(), now);
    feed(&mut connection, &head(1, true, None), now, &mut host);
    let reference = host.requests[0];
    feed(&mut connection, &settings_window(1), now, &mut host);
    connection
        .try_send_headers(reference, &[hpack::Field::new(b":status", b"200")], false)
        .unwrap();
    connection
        .send_data(reference, &Bytes::from_static(b"x"), false)
        .unwrap();
    feed(
        &mut connection,
        &frame(
            frame::WINDOW_UPDATE,
            0,
            1,
            &(crate::flow::MAX_WINDOW_SIZE - 1).to_be_bytes(),
        ),
        now,
        &mut host,
    );
    assert!(connection.error().is_none());
    feed(&mut connection, &settings_window(2), now, &mut host);
    assert_eq!(
        connection.error().unwrap().code,
        ErrorCode::FlowControlError
    );
}

#[test]
fn settings_cursor_survives_closed_slot_collection_without_skipping_a_stream() {
    let now = Instant::now();
    let (mut connection, mut host) = setup(Config::default(), now);
    for id in [1, 3, 5] {
        feed(&mut connection, &head(id, true, None), now, &mut host);
    }
    let references = host.requests.clone();
    let result = connection.receive(
        &settings_window(0),
        false,
        now,
        Budget {
            operations: 17,
            ..Budget::default()
        },
        &mut host,
    );
    assert_eq!(result.stop, ReceiveStop::BudgetExhausted);
    assert_eq!(
        connection
            .streams
            .get(references[0])
            .unwrap()
            .send_window
            .remaining(),
        0
    );
    assert_eq!(
        connection
            .streams
            .get(references[1])
            .unwrap()
            .send_window
            .remaining(),
        INITIAL_WINDOW_SIZE as i32
    );
    connection.reset(references[0], ErrorCode::Cancel);
    connection.take_closed().unwrap();
    for _ in 0..2 {
        connection.receive(
            &[],
            false,
            now,
            Budget {
                operations: 1,
                ..Budget::default()
            },
            &mut host,
        );
    }
    assert!(connection.pending.is_none());
    for &reference in &references[1..] {
        assert_eq!(
            connection
                .streams
                .get(reference)
                .unwrap()
                .send_window
                .remaining(),
            0
        );
    }
    assert!(connection.error().is_none());
}

#[test]
fn settings_window_adjustment_keeps_its_snapshot_when_a_slot_closes() {
    let now = Instant::now();
    let mut connection = Connection::new(Config::default(), 1, now).unwrap();
    let mut host = Recorder::default();
    feed(
        &mut connection,
        &[
            preface(),
            head(1, true, None),
            frame(frame::HEADERS, 5, 3, b"\x82\x86\x84\x01\x09localhost"),
        ]
        .concat(),
        now,
        &mut host,
    );
    let setting = frame(frame::SETTINGS, 0, 0, &[0, 4, 0, 0, 0, 0]);
    let result = connection.receive(
        &setting,
        false,
        now,
        Budget {
            operations: 16,
            ..Budget::default()
        },
        &mut host,
    );
    assert_eq!(result.stop, ReceiveStop::BudgetExhausted);
    assert_eq!(result.consumed, setting.len());
    let one = connection.streams.find(1).unwrap();
    assert_eq!(
        connection.reset(one, ErrorCode::Cancel),
        SendResult::Accepted
    );
    connection.take_closed().unwrap();
    feed(&mut connection, &[], now, &mut host);
    let three = connection.streams.find(3).unwrap();
    assert_eq!(
        connection
            .streams
            .get(three)
            .unwrap()
            .send_window
            .remaining(),
        0
    );
    assert_eq!(connection.error(), None);
}
