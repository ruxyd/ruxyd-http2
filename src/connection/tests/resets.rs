//! Streams that end early, by either side, and how many of them are too many.
use super::*;

#[test]
fn resets_need_a_stream_that_was_opened() {
    let now = Instant::now();
    for (id, legal) in [(1, true), (2, false), (3, true), (5, false)] {
        let (mut connection, mut host) = setup(Config::default(), now);
        for id in [1, 3] {
            feed(&mut connection, &head(id, true, None), now, &mut host);
        }
        connection.reset(host.requests[0], ErrorCode::Cancel);
        let input = frame(frame::RST_STREAM, 0, id, &8u32.to_be_bytes());
        feed(&mut connection, &input, now, &mut host);
        let error = connection.error().map(|error| error.code);
        assert_eq!(error, (!legal).then_some(ErrorCode::ProtocolError), "{id}");
    }
}

#[test]
fn local_cancel_does_not_send_rst_after_a_started_terminal_group_closes_both_halves() {
    let now = Instant::now();
    let (mut connection, mut host) = setup(Config::default(), now);
    feed(&mut connection, &head(1, true, None), now, &mut host);
    let reference = host.requests[0];
    connection
        .try_send_headers(reference, &[hpack::Field::new(b":status", b"200")], true)
        .unwrap();
    let first = connection.take_output(1).unwrap();
    let mut wire = first.wire.to_vec().clone();
    assert_eq!(
        connection.reset(reference, ErrorCode::Cancel),
        SendResult::Accepted
    );
    assert_eq!(
        connection.take_closed().unwrap().reason,
        ClosedReason::LocalReset(ErrorCode::Cancel)
    );
    connection
        .output_drained(first.id, first.wire.len(), now)
        .unwrap();
    wire.extend(drain(&mut connection, now));
    assert!(
        !frames(&wire)
            .iter()
            .any(|(kind, _, _)| *kind == frame::RST_STREAM)
    );
}

#[test]
fn malformed_request_response_end_does_not_append_rst_to_an_already_closed_stream() {
    let now = Instant::now();
    let (mut connection, mut host) = setup(Config::default(), now);
    feed(&mut connection, &head(1, true, Some(1)), now, &mut host);
    assert_eq!(host.status, [400]);
    let lease = connection.take_ready_work().unwrap();
    connection
        .try_send_headers(lease.stream, &[hpack::Field::new(b":status", b"400")], true)
        .unwrap();
    connection.return_work(lease).unwrap();
    let wire = drain(&mut connection, now);
    assert!(
        !frames(&wire)
            .iter()
            .any(|(kind, _, _)| *kind == frame::RST_STREAM)
    );
    assert_eq!(
        connection.take_closed().unwrap().reason,
        ClosedReason::Complete
    );
}

#[test]
fn rapid_reset_counts_an_undrained_end_once_and_preserves_slot_generations() {
    let now = Instant::now();
    let config = Config {
        max_concurrent_streams: 2,
        ..Config::default()
    };
    let mut connection = Connection::new(config, 1, now).unwrap();
    let mut host = Recorder::default();
    feed(&mut connection, &preface(), now, &mut host);
    drain(&mut connection, now);
    let mut previous = None;
    for id in [1, 3, 5] {
        feed(
            &mut connection,
            &frame(frame::HEADERS, 5, id, b"\x82\x86\x84\x01\x09localhost"),
            now,
            &mut host,
        );
        let lease = connection.take_ready_work().unwrap();
        let reference = lease.stream;
        if let Some(old) = previous {
            assert!(!connection.notify_ready(old, ReadyReason::APPLICATION));
        }
        assert_eq!(
            connection.try_send_headers(reference, &[hpack::Field::new(b":status", b"200")], true),
            Ok(SendResult::Accepted)
        );
        connection.return_work(lease).unwrap();
        feed(
            &mut connection,
            &frame(frame::RST_STREAM, 0, id, &8u32.to_be_bytes()),
            now,
            &mut host,
        );
        assert_eq!(
            connection.take_closed().unwrap().reason,
            ClosedReason::PeerReset(8)
        );
        assert!(!connection.notify_ready(reference, ReadyReason::APPLICATION));
        previous = Some(reference);
        drain(&mut connection, now);
    }
    assert_eq!(host.requests.len(), 3);
    assert_eq!(connection.reset_balance, 3);
    assert_eq!(connection.error().unwrap().code, ErrorCode::EnhanceYourCalm);
}

#[test]
fn reset_after_actual_end_does_not_count_as_an_incomplete_response() {
    let now = Instant::now();
    let mut connection = Connection::new(Config::default(), 1, now).unwrap();
    let mut host = Recorder::default();
    feed(
        &mut connection,
        &[preface(), head(1, true, None)].concat(),
        now,
        &mut host,
    );
    let lease = connection.take_ready_work().unwrap();
    assert_eq!(
        connection.try_send_headers(lease.stream, &[hpack::Field::new(b":status", b"200")], true),
        Ok(SendResult::Accepted)
    );
    connection.return_work(lease).unwrap();
    drain(&mut connection, now);
    assert_eq!(
        connection.take_closed().unwrap().reason,
        ClosedReason::Complete
    );
    feed(
        &mut connection,
        &frame(frame::RST_STREAM, 0, 1, &8u32.to_be_bytes()),
        now,
        &mut host,
    );
    assert_eq!(connection.reset_balance, 0);
    assert_eq!(connection.error(), None);
}

#[test]
fn protocol_body_error_completion_does_not_pay_down_rapid_reset_balance() {
    let now = Instant::now();
    let (mut connection, mut host) = setup(Config::default(), now);
    feed(&mut connection, &head(1, false, None), now, &mut host);
    feed(
        &mut connection,
        &frame(frame::RST_STREAM, 0, 1, &8u32.to_be_bytes()),
        now,
        &mut host,
    );
    connection.take_closed().unwrap();
    assert_eq!(connection.reset_balance, 1);
    feed(&mut connection, &head(3, false, Some(1)), now, &mut host);
    feed(
        &mut connection,
        &frame(frame::DATA, frame::END_STREAM, 3, b"too long"),
        now,
        &mut host,
    );
    let lease = connection.take_ready_work().unwrap();
    assert_eq!(lease.body_error, Some(BodyError::Malformed));
    assert_eq!(
        connection.try_send_headers(lease.stream, &[hpack::Field::new(b":status", b"400")], true),
        Ok(SendResult::Accepted)
    );
    connection.return_work(lease).unwrap();
    drain(&mut connection, now);
    assert_eq!(connection.reset_balance, 1);
    assert_eq!(
        connection.take_closed().unwrap().reason,
        ClosedReason::Complete
    );
}

#[test]
fn error_response_close_still_obeys_the_local_protocol_error_budget() {
    let now = Instant::now();
    let (mut connection, mut host) = setup(Config::default(), now);
    for index in 0..=MAX_LOCAL_ERROR_RESETS {
        let id = 1 + 2 * index as u32;
        feed(&mut connection, &head(id, true, Some(1)), now, &mut host);
        let lease = connection.take_ready_work().unwrap();
        connection
            .try_send_headers(lease.stream, &[hpack::Field::new(b":status", b"400")], true)
            .unwrap();
        connection.return_work(lease).unwrap();
        let wire = drain(&mut connection, now);
        assert!(
            !frames(&wire)
                .iter()
                .any(|(kind, _, _)| *kind == frame::RST_STREAM)
        );
        assert_eq!(
            connection.take_closed().unwrap().reason,
            ClosedReason::Complete
        );
    }
    assert_eq!(connection.error().unwrap().code, ErrorCode::EnhanceYourCalm);
    assert!(host.requests.is_empty());
}

#[test]
fn idle_priority_size_error_ends_the_connection_without_reset_id_storage() {
    let now = Instant::now();
    let (mut connection, mut host) = setup(Config::default(), now);
    let bad = frame(frame::PRIORITY, 0, 2047, &[0; 4]);
    feed(&mut connection, &bad, now, &mut host);
    assert_eq!(connection.error().unwrap().code, ErrorCode::FrameSizeError);
    assert_eq!(connection.highest_received, 0);
    assert_eq!(connection.streams.slot_count(), 0);
    let wire = drain(&mut connection, now);
    assert!(
        frames(&wire)
            .iter()
            .any(|(kind, _, _)| *kind == frame::GOAWAY)
    );
    assert!(
        !frames(&wire)
            .iter()
            .any(|(kind, _, _)| *kind == frame::RST_STREAM)
    );
    connection.receive(
        &head(2047, true, None),
        false,
        now,
        Budget::default(),
        &mut host,
    );
    assert!(host.requests.is_empty());
}

#[test]
fn valid_idle_priority_never_advances_the_next_request_id() {
    let now = Instant::now();
    let (mut connection, mut host) = setup(Config::default(), now);
    feed(
        &mut connection,
        &frame(frame::PRIORITY, 0, frame::MAX_STREAM_ID, &[0; 5]),
        now,
        &mut host,
    );
    assert_eq!(connection.highest_received, 0);
    feed(&mut connection, &head(1, true, None), now, &mut host);
    assert_eq!(host.requests.len(), 1);
    assert!(connection.error().is_none());
}
