//! Deadlines of input and output.
use super::*;

#[test]
fn a_header_section_keeps_its_first_byte_deadline_across_continuations() {
    let now = Instant::now();
    let mut connection = Connection::new(Config::default(), 1, now).unwrap();
    let mut host = Recorder::default();
    feed(&mut connection, &preface(), now, &mut host);
    feed(
        &mut connection,
        &frame(frame::HEADERS, 1, 1, b"\x82\x86"),
        now,
        &mut host,
    );
    let later = now + connection.config.header_timeout / 2;
    feed(
        &mut connection,
        &frame(frame::CONTINUATION, 0, 1, &[]),
        later,
        &mut host,
    );
    assert!(connection.header_timed_out(now + connection.config.header_timeout));
    assert_eq!(host.requests.len(), 0);
    connection.poll_timeout(now + connection.config.header_timeout);
    assert_eq!(connection.error().unwrap().code, ErrorCode::ProtocolError);
}

#[test]
fn accepted_preface_clock_does_not_backdate_new_settings_send_deadline() {
    let started = Instant::now();
    let now = started + Duration::from_secs(20);
    let config = Config {
        header_timeout: Duration::from_secs(100),
        send_timeout: Duration::from_secs(2),
        ..Config::default()
    };
    let mut connection: Connection<Vec<u8>> =
        Connection::new_with_preface_started(config, 1, now, started).unwrap();
    assert_eq!(connection.frame_since, Some(started));
    assert_eq!(connection.send_since, Some(now));
    connection.poll_timeout(now + Duration::from_secs(1));
    assert!(!connection.aborted);
}

#[test]
fn queued_input_keeps_its_original_arrival_deadline_when_parsed_late() {
    let started = Instant::now();
    let config = Config {
        header_timeout: Duration::from_secs(10),
        ..Config::default()
    };
    let (mut connection, mut host) = setup(config, started);
    let arrived = started + Duration::from_secs(5);
    let now = started + Duration::from_secs(20);
    let result = connection.receive_timestamped(
        &[0, 0, 8],
        false,
        now,
        arrived,
        &mut Budget::default(),
        &mut host,
    );
    assert_eq!(result.stop, ReceiveStop::NeedInput);
    assert_eq!(connection.frame_since, Some(arrived));
    assert!(connection.header_timed_out(now));
    connection.poll_timeout(now);
    assert_eq!(connection.error().unwrap().code, ErrorCode::ProtocolError);
}

#[test]
fn timely_queued_input_defers_only_the_header_deadline_and_late_input_is_rejected() {
    for timely in [true, false] {
        let start = Instant::now();
        let config = Config {
            header_timeout: Duration::from_secs(10),
            ..Config::default()
        };
        let (mut connection, mut host) = setup(config, start);
        let wire = frame(frame::PING, 0, 0, b"12345678");
        let first = start + Duration::from_secs(5);
        connection.receive_timestamped(
            &wire[..3],
            false,
            first,
            first,
            &mut Budget::default(),
            &mut host,
        );
        let arrival = start + Duration::from_secs(if timely { 14 } else { 15 });
        let now = start + Duration::from_secs(20);
        connection.poll_timeout_with_input(now, Some(arrival));
        if timely {
            assert!(connection.error().is_none());
            assert_eq!(connection.next_deadline_with_input(Some(arrival)), None);
            let result = connection.receive_timestamped(
                &wire[3..],
                false,
                now,
                arrival,
                &mut Budget::default(),
                &mut host,
            );
            assert_eq!(result.consumed, wire.len() - 3);
            assert!(connection.error().is_none());
        } else {
            assert_eq!(connection.error().unwrap().code, ErrorCode::ProtocolError);
        }
    }
    let start = Instant::now();
    let mut connection: Connection<Vec<u8>> = Connection::new(Config::default(), 1, start).unwrap();
    connection.poll_timeout_with_input(start + Duration::from_secs(30), Some(start));
    assert!(
        connection.aborted,
        "timely input cannot postpone a stalled send deadline"
    );
}

#[test]
fn late_arrival_cannot_complete_a_partial_frame_before_timeout_is_polled() {
    let start = Instant::now();
    let config = Config {
        header_timeout: Duration::from_secs(10),
        ..Config::default()
    };
    let (mut connection, mut host) = setup(config, start);
    let wire = frame(frame::PING, 0, 0, b"12345678");
    let first = start + Duration::from_secs(5);
    connection.receive_timestamped(
        &wire[..3],
        false,
        first,
        first,
        &mut Budget::default(),
        &mut host,
    );
    let now = start + Duration::from_secs(20);
    let result = connection.receive_timestamped(
        &wire[3..],
        false,
        now,
        start + Duration::from_secs(15),
        &mut Budget::default(),
        &mut host,
    );
    assert_eq!(result.consumed, 0);
    assert_eq!(connection.error().unwrap().code, ErrorCode::ProtocolError);
}

#[test]
fn complete_settings_payload_waiting_on_internal_budget_has_no_network_input_deadline() {
    let start = Instant::now();
    let (mut connection, mut host) = setup(Config::default(), start);
    for id in [1, 3, 5] {
        feed(&mut connection, &head(id, true, None), start, &mut host);
    }
    let result = connection.receive(
        &settings_window(0),
        false,
        start,
        Budget {
            operations: 16,
            ..Budget::default()
        },
        &mut host,
    );
    assert_eq!(result.stop, ReceiveStop::BudgetExhausted);
    assert_eq!(connection.frame_since, None);
    let now = start + Duration::from_secs(20);
    connection.poll_timeout(now);
    assert!(connection.error().is_none());
    connection.receive(&[], false, now, Budget::default(), &mut host);
    assert!(connection.pending.is_none());
    assert!(connection.error().is_none());
}

#[test]
fn pure_peer_credit_wait_does_not_arm_the_transport_send_deadline() {
    let now = Instant::now();
    let (mut connection, mut host) = setup(Config::default(), now);
    feed(&mut connection, &head(1, true, None), now, &mut host);
    let reference = host.requests[0];
    connection
        .try_send_headers(reference, &[hpack::Field::new(b":status", b"200")], false)
        .unwrap();
    assert!(
        connection
            .send_data(reference, &Bytes::from_static(b"abc"), true)
            .unwrap()
            .end_stream_accepted
    );
    feed(&mut connection, &settings_window(0), now, &mut host);
    let before = drain(&mut connection, now);
    assert!(
        !frames(&before)
            .iter()
            .any(|(kind, _, _)| *kind == frame::DATA)
    );
    assert!(!connection.has_output());
    assert!(connection.output_bytes() != 0);
    assert_eq!(connection.send_since, None);
    connection.poll_timeout(now + Duration::from_secs(31));
    assert!(
        !connection.aborted,
        "peer credit wait remains a per-request host timeout"
    );
}
