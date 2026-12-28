//! Regression source for input/output races found by static core review.
//! These inputs describe protocol boundaries rather than private parsing steps.
use super::*;
use bytes::Bytes;
use std::time::Duration;

#[derive(Default)]
struct AuditHost {
    requests: Vec<StreamRef>,
    status: Vec<u16>,
    status_head_only: Vec<bool>,
    ended: usize,
    delivered: usize,
    last_x: Option<Vec<u8>>,
    end_action: Option<BodyAction>,
    discard_body: bool,
}
impl Host for AuditHost {
    type Work = Vec<u8>;
    fn protocol_response(&mut self, _: StreamRef, status: u16, head_only: bool) -> Self::Work {
        self.status.push(status);
        self.status_head_only.push(head_only);
        Vec::new()
    }
    fn request(&mut self, stream: StreamRef, head: &Head, _: bool) -> Admitted<Self::Work> {
        self.requests.push(stream);
        self.last_x = head.field(b"x").map(<[u8]>::to_vec);
        if self.discard_body {
            Admitted::AcceptDiscardBody(Vec::new())
        } else {
            Admitted::Accept(Vec::new())
        }
    }
    fn data(&mut self, _: StreamRef, work: &mut Self::Work, bytes: &[u8]) -> BodyAction {
        self.delivered += bytes.len();
        work.extend_from_slice(bytes);
        BodyAction::Accepted
    }
    fn end(&mut self, _: StreamRef, _: &mut Self::Work, _: Option<&Fields>) -> BodyAction {
        self.ended += 1;
        self.end_action.unwrap_or(BodyAction::Accepted)
    }
}

fn frame(kind: u8, flags: u8, id: u32, payload: &[u8]) -> Vec<u8> {
    let len = payload.len();
    assert!(len <= frame::DEFAULT_MAX_FRAME_SIZE);
    let mut bytes = vec![(len >> 16) as u8, (len >> 8) as u8, len as u8, kind, flags];
    bytes.extend_from_slice(&id.to_be_bytes());
    bytes.extend_from_slice(payload);
    bytes
}
fn head(id: u32, end: bool, length: Option<u64>) -> Vec<u8> {
    let mut block = b"\x82\x86\x84\x01\x09localhost".to_vec();
    if let Some(length) = length {
        let text = length.to_string();
        block.extend_from_slice(b"\x00\x0econtent-length");
        block.push(text.len() as u8);
        block.extend_from_slice(text.as_bytes());
    }
    frame(
        frame::HEADERS,
        frame::END_HEADERS | if end { frame::END_STREAM } else { 0 },
        id,
        &block,
    )
}
fn drain(connection: &mut Connection<Vec<u8>>, now: Instant) -> Vec<u8> {
    let mut bytes = Vec::new();
    while let Some(batch) = connection.take_output(4096) {
        bytes.extend_from_slice(&batch.wire.to_vec());
        connection
            .output_drained(batch.id, batch.wire.len(), now)
            .unwrap();
    }
    bytes
}
fn feed(connection: &mut Connection<Vec<u8>>, input: &[u8], now: Instant, host: &mut AuditHost) {
    let mut used = 0;
    for _ in 0..1000 {
        let received = connection.receive(&input[used..], false, now, Budget::default(), host);
        used += received.consumed;
        match received.stop {
            ReceiveStop::BudgetExhausted => {}
            ReceiveStop::OutputBlocked => {
                assert!(!drain(connection, now).is_empty());
            }
            ReceiveStop::NeedInput => {
                assert_eq!(used, input.len());
                return;
            }
            ReceiveStop::Closing => return,
        }
    }
    panic!("bounded receive did not finish");
}
fn setup(config: Config, now: Instant) -> (Connection<Vec<u8>>, AuditHost) {
    let mut connection = Connection::new(config, 0x61_7564_6974, now).unwrap();
    let mut host = AuditHost::default();
    let mut preface = crate::PREFACE.to_vec();
    preface.extend(frame(frame::SETTINGS, 0, 0, &[]));
    feed(&mut connection, &preface, now, &mut host);
    drain(&mut connection, now);
    (connection, host)
}
#[test]
fn an_idle_close_names_the_last_stream_and_needs_no_answer() {
    let now = Instant::now();
    let (mut connection, _) = setup(Config::default(), now);
    assert!(connection.is_idle() && !connection.is_closed());
    assert_eq!(connection.close_idle(now), SendResult::Accepted);
    assert_eq!(connection.close_idle(now), SendResult::Accepted);
    assert!(!connection.is_closed(), "the GOAWAY is still to be sent");
    assert_eq!(
        drain(&mut connection, now),
        frame(frame::GOAWAY, 0, 0, &[0; 8])
    );
    assert!(connection.is_closed());
}
fn consume_ready(connection: &mut Connection<Vec<u8>>) {
    while let Some(lease) = connection.take_ready_work() {
        connection.return_work(lease).unwrap();
    }
}
fn settings_window(window: u32) -> Vec<u8> {
    let mut payload = vec![0, 4];
    payload.extend_from_slice(&window.to_be_bytes());
    frame(frame::SETTINGS, 0, 0, &payload)
}
fn frames(wire: &[u8]) -> Vec<(u8, u32, Vec<u8>)> {
    let mut at = 0;
    let mut result = Vec::new();
    while at < wire.len() {
        assert!(wire.len() - at >= 9);
        let length =
            (wire[at] as usize) << 16 | (wire[at + 1] as usize) << 8 | wire[at + 2] as usize;
        let id =
            u32::from_be_bytes(wire[at + 5..at + 9].try_into().unwrap()) & frame::MAX_STREAM_ID;
        let end = at + 9 + length;
        assert!(end <= wire.len());
        result.push((wire[at + 3], id, wire[at + 9..end].to_vec()));
        at = end;
    }
    result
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

#[test]
fn collected_stream_between_trailer_fragments_keeps_hpack_and_never_reuses_work() {
    let now = Instant::now();
    let (mut connection, mut host) = setup(Config::default(), now);
    feed(&mut connection, &head(1, false, None), now, &mut host);
    let first = host.requests[0];
    // Incremental literal x:v starts in HEADERS and finishes in CONTINUATION.
    feed(
        &mut connection,
        &frame(frame::HEADERS, frame::END_STREAM, 1, b"\x40\x01"),
        now,
        &mut host,
    );
    assert_eq!(
        connection.reset(first, ErrorCode::Cancel),
        SendResult::Accepted
    );
    connection.take_closed().unwrap();
    feed(
        &mut connection,
        &frame(frame::CONTINUATION, frame::END_HEADERS, 1, b"x\x01v"),
        now,
        &mut host,
    );
    assert!(connection.error().is_none());
    let mut next = b"\x82\x86\x84\x01\x09localhost".to_vec();
    next.push(0xbe); // Dynamic x:v inserted by the abandoned trailer.
    feed(
        &mut connection,
        &frame(
            frame::HEADERS,
            frame::END_HEADERS | frame::END_STREAM,
            3,
            &next,
        ),
        now,
        &mut host,
    );
    assert_eq!(host.requests.len(), 2);
    assert_eq!(host.last_x.as_deref(), Some(b"v".as_slice()));
    assert_eq!(host.ended, 1);
}

#[test]
fn valid_trailers_wake_work_and_close_an_already_drained_response() {
    for response_drained in [false, true] {
        let now = Instant::now();
        let (mut connection, mut host) = setup(Config::default(), now);
        feed(&mut connection, &head(1, false, None), now, &mut host);
        let reference = host.requests[0];
        consume_ready(&mut connection);
        if response_drained {
            assert_eq!(
                connection.try_send_headers(
                    reference,
                    &[hpack::Field::new(b":status", b"200")],
                    true
                ),
                Ok(SendResult::Accepted)
            );
            drain(&mut connection, now);
            assert_eq!(connection.active_streams(), 1);
        }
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
        assert_eq!(host.ended, 1);
        if response_drained {
            assert_eq!(
                connection.take_closed().unwrap().reason,
                ClosedReason::Complete
            );
        } else {
            let lease = connection
                .take_ready_work()
                .expect("trailer must wake its work");
            assert!(lease.ready.contains(ReadyReason::BODY));
            connection.return_work(lease).unwrap();
        }
    }
}

#[test]
fn an_end_callback_error_is_delivered_before_a_drained_response_is_collected() {
    let now = Instant::now();
    let (mut connection, mut host) = setup(Config::default(), now);
    feed(&mut connection, &head(1, false, None), now, &mut host);
    let reference = host.requests[0];
    consume_ready(&mut connection);
    connection
        .try_send_headers(reference, &[hpack::Field::new(b":status", b"200")], true)
        .unwrap();
    drain(&mut connection, now);
    host.end_action = Some(BodyAction::TooLarge);
    feed(
        &mut connection,
        &frame(frame::DATA, frame::END_STREAM, 1, b""),
        now,
        &mut host,
    );
    assert!(connection.take_closed().is_none());
    let lease = connection.take_ready_work().unwrap();
    assert_eq!(lease.body_error, Some(BodyError::TooLarge));
    connection.return_work(lease).unwrap();
    assert_eq!(
        connection.reset(reference, ErrorCode::Cancel),
        SendResult::Accepted
    );
    assert_eq!(
        connection.take_closed().unwrap().reason,
        ClosedReason::LocalReset(ErrorCode::Cancel)
    );
}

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
    // Both only returned credit of the DATA frame that already left.
    assert_eq!((connection.no_progress, connection.credit_returns), (0, 0));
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
fn timeout_and_explicit_abort_preserve_distinct_closed_reasons() {
    for timed_out in [false, true] {
        let now = Instant::now();
        let config = Config {
            send_timeout: Duration::from_secs(1),
            ..Config::default()
        };
        let (mut connection, mut host) = setup(config, now);
        feed(&mut connection, &head(1, true, None), now, &mut host);
        let reference = host.requests[0];
        connection
            .try_send_headers(reference, &[hpack::Field::new(b":status", b"200")], false)
            .unwrap();
        if timed_out {
            connection.poll_timeout(now + Duration::from_secs(1));
        } else {
            connection.abort();
        }
        assert_eq!(
            connection.take_closed().unwrap().reason,
            if timed_out {
                ClosedReason::Timeout
            } else {
                ClosedReason::Aborted
            }
        );
    }
}

#[test]
fn failing_a_pending_frame_releases_its_mandatory_goaway_reservation() {
    let now = Instant::now();
    let config = Config {
        header_timeout: Duration::from_secs(1),
        ..Config::default()
    };
    let (mut connection, mut host) = setup(config, now);
    let ping = frame(frame::PING, 0, 0, b"12345678");
    feed(&mut connection, &ping[..10], now, &mut host);
    assert!(connection.pending.as_ref().unwrap().reservation.is_some());
    while connection
        .output
        .frame(frame::WINDOW_UPDATE, 0, 0, &1u32.to_be_bytes(), true, None)
    {}
    assert!(connection.output_frames() > 1000);
    connection.poll_timeout(now + Duration::from_secs(1));
    assert_eq!(connection.error().unwrap().code, ErrorCode::ProtocolError);
    assert!(
        !connection.goaway_pending,
        "the reserved GOAWAY must still fit"
    );
    assert!(connection.pending.as_ref().unwrap().reservation.is_none());
}

#[test]
fn peer_goaway_and_clean_input_eof_report_the_server_processed_boundary() {
    for peer_goaway in [false, true] {
        let now = Instant::now();
        let (mut connection, mut host) = setup(Config::default(), now);
        if peer_goaway {
            feed(
                &mut connection,
                &frame(frame::GOAWAY, 0, 0, &[0; 8]),
                now,
                &mut host,
            );
        } else {
            connection.receive(&[], true, now, Budget::default(), &mut host);
        }
        assert!(!connection.is_closed());
        let wire = drain(&mut connection, now);
        assert!(
            frames(&wire)
                .iter()
                .any(|(kind, id, payload)| *kind == frame::GOAWAY
                    && *id == 0
                    && payload == &[0; 8])
        );
        assert!(connection.is_closed());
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

fn plain_hpack_string(wire: &mut Vec<u8>, value: &[u8]) {
    if value.len() < 127 {
        wire.push(value.len() as u8);
    } else {
        wire.push(127);
        let mut remaining = value.len() - 127;
        while remaining >= 128 {
            wire.push((remaining as u8 & 127) | 128);
            remaining >>= 7;
        }
        wire.push(remaining as u8);
    }
    wire.extend_from_slice(value);
}

fn semantic_work_head(id: u32, malformed: bool) -> Vec<u8> {
    let mut block = b"\x82\x86\x84\x01\x09localhost".to_vec();
    block.push(0x40); // Literal with incremental indexing, new name.
    plain_hpack_string(&mut block, b"y");
    let mut value = vec![b'a'; 512];
    if malformed {
        *value.last_mut().unwrap() = 0;
    }
    plain_hpack_string(&mut block, &value);
    // A later valid entry must still be available after a 400/431/reset.
    block.push(0x40);
    plain_hpack_string(&mut block, b"x");
    plain_hpack_string(&mut block, b"sync");
    frame(
        frame::HEADERS,
        frame::END_HEADERS | frame::END_STREAM,
        id,
        &block,
    )
}

fn receive_until_semantic_work(
    connection: &mut Connection<Vec<u8>>,
    wire: &[u8],
    now: Instant,
    host: &mut AuditHost,
) {
    // One HPACK literal octet may charge a whole table-candidate relocation,
    // so only the final octet, which starts semantic work, gets a tiny budget.
    let (last, head) = wire.split_last().unwrap();
    feed(connection, head, now, host);
    let result = connection.receive(
        std::slice::from_ref(last),
        false,
        now,
        Budget {
            operations: 32,
            ..Budget::default()
        },
        host,
    );
    assert_eq!(result.consumed, 1);
    assert_eq!(result.stop, ReceiveStop::BudgetExhausted);
    assert!(host.requests.is_empty());
    assert!(host.status.is_empty());
    assert!(connection.validating.is_some());
    assert_eq!(connection.frame_since, None);
    assert_eq!(connection.section_since, None);
}

#[test]
fn semantic_validation_really_yields_before_routing_and_preserves_hpack_after_a_400() {
    let start = Instant::now();
    let (mut connection, mut host) = setup(Config::default(), start);
    receive_until_semantic_work(
        &mut connection,
        &semantic_work_head(1, true),
        start,
        &mut host,
    );
    let now = start + Duration::from_secs(60);
    connection.poll_timeout(now);
    assert!(connection.error().is_none());
    assert!(
        !connection.aborted,
        "pure semantic work has no network/send timer"
    );
    // More than one tiny poll is needed to examine the final invalid byte.
    let result = connection.receive(
        &[],
        false,
        now,
        Budget {
            operations: 32,
            ..Budget::default()
        },
        &mut host,
    );
    assert_eq!(result.stop, ReceiveStop::BudgetExhausted);
    assert!(host.status.is_empty());
    feed(&mut connection, &[], now, &mut host);
    assert_eq!(host.status, [400]);
    assert!(host.requests.is_empty());
    assert_eq!(connection.highest_processed_stream(), 0);
    let mut block = b"\x82\x86\x84\x01\x09localhost".to_vec();
    block.push(0xbe); // Newest dynamic entry, x: sync.
    feed(
        &mut connection,
        &frame(
            frame::HEADERS,
            frame::END_HEADERS | frame::END_STREAM,
            3,
            &block,
        ),
        now,
        &mut host,
    );
    assert_eq!(host.requests.len(), 1);
    assert_eq!(host.last_x.as_deref(), Some(b"sync".as_slice()));
    assert_eq!(connection.highest_processed_stream(), 3);
}

#[test]
fn reset_during_semantic_work_does_not_admit_the_stale_generation() {
    let now = Instant::now();
    let (mut connection, mut host) = setup(Config::default(), now);
    receive_until_semantic_work(
        &mut connection,
        &semantic_work_head(1, false),
        now,
        &mut host,
    );
    let reference = connection.streams.find(1).unwrap();
    assert_eq!(
        connection.reset(reference, ErrorCode::Cancel),
        SendResult::Accepted
    );
    feed(&mut connection, &[], now, &mut host);
    assert!(host.requests.is_empty());
    assert!(host.status.is_empty());
    assert!(connection.validating.is_none());
    let mut block = b"\x82\x86\x84\x01\x09localhost".to_vec();
    block.push(0xbe);
    feed(
        &mut connection,
        &frame(
            frame::HEADERS,
            frame::END_HEADERS | frame::END_STREAM,
            3,
            &block,
        ),
        now,
        &mut host,
    );
    assert_eq!(host.requests.len(), 1);
    assert_eq!(host.last_x.as_deref(), Some(b"sync".as_slice()));
}

#[test]
fn soft_rejection_skips_semantic_work_but_keeps_later_dynamic_entries() {
    let now = Instant::now();
    let (mut connection, mut host) = setup(
        Config {
            max_field_section: 256,
            ..Config::default()
        },
        now,
    );
    feed(
        &mut connection,
        &semantic_work_head(1, true),
        now,
        &mut host,
    );
    assert_eq!(host.status, [431]);
    assert!(host.requests.is_empty());
    let mut block = b"\x82\x86\x84\x01\x09localhost".to_vec();
    block.push(0xbe);
    feed(
        &mut connection,
        &frame(
            frame::HEADERS,
            frame::END_HEADERS | frame::END_STREAM,
            3,
            &block,
        ),
        now,
        &mut host,
    );
    assert_eq!(host.requests.len(), 1);
    assert_eq!(host.last_x.as_deref(), Some(b"sync".as_slice()));
    assert!(connection.error().is_none());
}

#[test]
fn soft_rejection_keeps_a_late_head_method_after_a_default_limit_sized_path() {
    let now = Instant::now();
    let (mut connection, mut host) = setup(Config::default(), now);
    let mut block = b"\x86\x01\x09localhost\x04".to_vec();
    let mut path = vec![b'a'; DEFAULT_FIELD_SECTION];
    path[0] = b'/';
    plain_hpack_string(&mut block, &path);
    // All pseudo-fields precede regular fields; :method may come last.
    block.extend_from_slice(b"\x02\x04HEAD");
    let count = block.len().div_ceil(frame::DEFAULT_MAX_FRAME_SIZE);
    for (index, payload) in block.chunks(frame::DEFAULT_MAX_FRAME_SIZE).enumerate() {
        let kind = if index == 0 {
            frame::HEADERS
        } else {
            frame::CONTINUATION
        };
        let flags = if index == 0 { frame::END_STREAM } else { 0 }
            | if index + 1 == count {
                frame::END_HEADERS
            } else {
                0
            };
        feed(
            &mut connection,
            &frame(kind, flags, 1, payload),
            now,
            &mut host,
        );
    }
    assert_eq!(host.status, [431]);
    assert_eq!(host.status_head_only, [true]);
    assert!(host.requests.is_empty());
    assert!(connection.error().is_none());
}

/// Send `count` one-octet DATA frames, draining each, on an open response.
fn send_octets(connection: &mut Connection<Vec<u8>>, r: StreamRef, count: usize, now: Instant) {
    for _ in 0..count {
        assert_eq!(
            connection
                .send_data(r, &Bytes::from_static(b"x"), false)
                .unwrap()
                .consumed,
            1
        );
        drain(connection, now);
    }
}

#[test]
fn a_download_that_never_waits_for_credit_is_not_a_no_progress_flood() {
    let now = Instant::now();
    let (mut connection, mut host) = setup(Config::default(), now);
    feed(&mut connection, &head(1, true, None), now, &mut host);
    let r = connection.streams.find(1).unwrap();
    connection
        .try_send_headers(r, &[hpack::Field::new(b":status", b"200")], false)
        .unwrap();
    let update = |id| frame(frame::WINDOW_UPDATE, 0, id, &1u32.to_be_bytes());
    // More returns than the budget, each answering delivered payload.
    for _ in 0..MAX_NO_PROGRESS_FRAMES {
        send_octets(&mut connection, r, 1, now);
        for id in [0, 1] {
            feed(&mut connection, &update(id), now, &mut host);
        }
    }
    assert!(connection.error().is_none());
    // The last returns may all arrive after the final DATA was delivered.
    send_octets(&mut connection, r, MAX_NO_PROGRESS_FRAMES, now);
    for _ in 0..MAX_NO_PROGRESS_FRAMES {
        for id in [0, 1] {
            feed(&mut connection, &update(id), now, &mut host);
        }
    }
    assert!(connection.error().is_none());
    assert_eq!((connection.no_progress, connection.credit_returns), (0, 0));
    // Further updates return nothing and use the ordinary budget.
    for _ in 0..MAX_NO_PROGRESS_FRAMES {
        feed(&mut connection, &update(0), now, &mut host);
    }
    assert!(connection.error().is_none());
    feed(&mut connection, &update(0), now, &mut host);
    assert_eq!(connection.error().unwrap().code, ErrorCode::EnhanceYourCalm);
}

#[test]
fn a_skipped_stream_id_cannot_be_opened_but_an_old_stream_is_only_ignored() {
    let now = Instant::now();
    for (opened, late, fatal) in [
        (&[5][..], 3, true),
        (&[5], 1, true),
        (&[1, 3, 9], 5, true),
        (&[1, 3, 9], 7, true),
        // Stream 3 really existed: its late HEADERS are minimally processed.
        (&[1, 3, 9], 3, false),
    ] {
        let (mut connection, mut host) = setup(Config::default(), now);
        for &id in opened {
            feed(&mut connection, &head(id, true, None), now, &mut host);
            let r = connection.streams.find(id).unwrap();
            connection
                .try_send_headers(r, &[hpack::Field::new(b":status", b"200")], true)
                .unwrap();
            drain(&mut connection, now);
        }
        while let Some(closed) = connection.take_closed() {
            drop(closed);
        }
        feed(&mut connection, &head(late, true, None), now, &mut host);
        assert_eq!(
            connection.error().map(|error| error.code),
            fatal.then_some(ErrorCode::ProtocolError),
            "{opened:?} then {late}"
        );
        assert_eq!(host.requests.len(), opened.len());
    }
}

#[test]
fn skipped_id_memory_is_bounded_and_forgets_the_oldest_range() {
    let now = Instant::now();
    let (mut connection, mut host) = setup(Config::default(), now);
    for index in 0..=SKIPPED_ID_RANGES as u32 {
        // 5, 9, 13, ...: the first jump skips 1 and 3, the others one ID.
        feed(
            &mut connection,
            &head(5 + 4 * index, true, None),
            now,
            &mut host,
        );
    }
    assert_eq!(connection.skipped_ids.len(), SKIPPED_ID_RANGES);
    feed(&mut connection, &head(3, true, None), now, &mut host);
    assert!(connection.error().is_none());
    feed(&mut connection, &head(7, true, None), now, &mut host);
    assert_eq!(connection.error().unwrap().code, ErrorCode::ProtocolError);
}

fn window_update(id: u32, raw: u32) -> Vec<u8> {
    frame(frame::WINDOW_UPDATE, 0, id, &raw.to_be_bytes())
}

/// One open response whose window has had `sent` octets taken, not drained.
fn queued_response(sent: usize, now: Instant) -> (Connection<Vec<u8>>, AuditHost, StreamRef) {
    let (mut connection, mut host) = setup(Config::default(), now);
    feed(&mut connection, &head(1, true, None), now, &mut host);
    let reference = host.requests[0];
    consume_ready(&mut connection);
    connection
        .try_send_headers(reference, &[hpack::Field::new(b":status", b"200")], false)
        .unwrap();
    drain(&mut connection, now);
    let sending = connection
        .send_data(reference, &Bytes::from(vec![b'x'; sent]), false)
        .unwrap();
    assert_eq!(sending.consumed, sent);
    (connection, host, reference)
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
            |connection: &mut Connection<Vec<u8>>, host: &mut AuditHost, id, mut left: usize| {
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
        assert_eq!(connection.no_progress, if progress { 0 } else { 8 });
    }
}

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

/// Everything that a caller sees of one connection's input. The frames are
/// sorted: how output is drained decides which waiting reply goes first.
type Observed = (
    Vec<(u8, u32, Vec<u8>)>,
    usize,
    usize,
    Vec<u16>,
    Option<Vec<u8>>,
    Option<ErrorCode>,
);

fn observe(input: &[u8], budget: Budget, now: Instant) -> Observed {
    let mut connection = Connection::new(Config::default(), 7, now).unwrap();
    let mut host = AuditHost::default();
    let (mut used, mut wire, mut calls) = (0, Vec::new(), 0);
    loop {
        calls += 1;
        assert!(calls < 10_000, "no progress at {used} with {budget:?}");
        let received = connection.receive(&input[used..], false, now, budget, &mut host);
        assert!(received.consumed <= budget.bytes.min(budget.operations));
        used += received.consumed;
        wire.extend(drain(&mut connection, now));
        match received.stop {
            ReceiveStop::BudgetExhausted | ReceiveStop::OutputBlocked => {}
            ReceiveStop::NeedInput => break assert_eq!(used, input.len()),
            ReceiveStop::Closing => break,
        }
    }
    let error = connection.error().map(|error| error.code);
    let mut sent = frames(&wire);
    sent.sort();
    (
        sent,
        host.requests.len(),
        host.delivered,
        host.status,
        host.last_x,
        error,
    )
}

#[test]
fn a_budget_bounds_each_call_and_never_changes_the_result() {
    let now = Instant::now();
    let mut input = crate::PREFACE.to_vec();
    input.extend(settings_window(70_000));
    input.extend(head(1, false, Some(5)));
    // Three octets of padding, a priority block, a split section, trailers.
    input.extend(frame(frame::DATA, frame::PADDED, 1, b"\x03hello\0\0\0"));
    input.extend(frame(frame::HEADERS, 5, 1, b"\x00\x01x\x01y"));
    let mut block = vec![0, 0, 0, 0, 15];
    block.extend_from_slice(b"\x82\x86\x84\x01\x09localhost\x00\x01x\x01z");
    input.extend(frame(
        frame::HEADERS,
        frame::PRIORITY_FLAG | 1,
        3,
        &block[..11],
    ));
    input.extend(frame(frame::CONTINUATION, 0, 3, &block[11..20]));
    input.extend(frame(
        frame::CONTINUATION,
        frame::END_HEADERS,
        3,
        &block[20..],
    ));
    input.extend(frame(frame::PING, 0, 0, b"12345678"));
    input.extend(window_update(3, 9));
    // No :path. (An octet that copies a large table entry would need more
    // operations than the smallest budgets below give; see MAX_HPACK_STEP.)
    input.extend(frame(frame::HEADERS, 5, 5, b"\x82\x86\x01\x09localhost"));
    input.extend(frame(0xfa, 0xff, 9, b"unknown"));
    input.extend(frame(frame::RST_STREAM, 0, 3, &8u32.to_be_bytes()));
    input.extend(head(7, true, None));
    let whole = observe(&input, Budget::default(), now);
    assert_eq!(
        (whole.1, whole.2, &whole.3[..], whole.5),
        (3, 5, &[400][..], None)
    );
    // Then an error: it ends every variant at the same place.
    let mut broken = input.clone();
    broken.extend(frame(frame::PING, 0, 0, b"short"));
    broken.extend(head(9, true, None));
    let failed = observe(&broken, Budget::default(), now);
    assert_eq!((failed.1, failed.5), (3, Some(ErrorCode::FrameSizeError)));
    for (bytes, frames, operations) in [
        (1, 1, 200),
        (2, 9, 200),
        (7, 1, 99),
        (11, 3, 64),
        (4096, 1, 64),
        (4096, 99, 70),
    ] {
        let budget = Budget {
            bytes,
            frames,
            operations,
        };
        assert_eq!(observe(&input, budget, now), whole, "{budget:?}");
        assert_eq!(observe(&broken, budget, now), failed, "{budget:?}");
    }
}

#[test]
fn a_call_completes_no_more_frames_than_its_budget() {
    let now = Instant::now();
    let (mut connection, mut host) = setup(Config::default(), now);
    let input = frame(frame::PING, 0, 0, b"12345678").repeat(20);
    let budget = Budget {
        frames: 3,
        ..Budget::default()
    };
    let received = connection.receive(&input, false, now, budget, &mut host);
    assert_eq!(
        (received.consumed, received.stop),
        (3 * 17, ReceiveStop::BudgetExhausted)
    );
}

/// The input may end between streams, not inside a frame, a field section or
/// an upload (RFC 9113 6.8: only then is the closure clean).
#[test]
fn the_end_of_input_is_clean_only_between_messages() {
    let now = Instant::now();
    let mut preface = crate::PREFACE.to_vec();
    let settings = frame(frame::SETTINGS, 0, 0, &[]);
    let whole = head(1, true, None);
    let open = frame(frame::HEADERS, 1, 1, b"\x82\x86\x84\x01\x09localhost");
    let mut checks = vec![(preface[..23].to_vec(), false), (preface.clone(), false)];
    preface.extend(settings);
    for (more, clean) in [
        (&[][..], true),
        (&whole[..], true),
        (&whole[..5], false),
        (&whole[..whole.len() - 1], false),
        (&open[..], false),
        (&head(1, false, None)[..], false),
    ] {
        checks.push(([&preface[..], more].concat(), clean));
    }
    for (input, clean) in checks {
        let mut connection = Connection::new(Config::default(), 7, now).unwrap();
        let mut host = AuditHost::default();
        let received = connection.receive(&input, true, now, Budget::default(), &mut host);
        assert_eq!(
            (received.consumed, received.stop),
            (input.len(), ReceiveStop::Closing)
        );
        let error = connection.error().map(|error| error.code);
        assert_eq!(
            error,
            (!clean).then_some(ErrorCode::ProtocolError),
            "{input:?}"
        );
    }
}

/// RFC 9113 5.1: fields after the end of a request are STREAM_CLOSED while
/// its response is still open and are ignored once both sides have ended.
#[test]
fn fields_after_the_end_of_a_request_depend_on_its_response() {
    let now = Instant::now();
    for answered in [false, true] {
        let (mut connection, mut host, reference) = queued_response(1, now);
        if answered {
            connection
                .send_data(reference, &Bytes::new(), true)
                .unwrap();
        }
        feed(&mut connection, &head(1, true, None), now, &mut host);
        assert!(connection.error().is_none());
        assert_eq!(host.requests.len(), 1);
        let sent = frames(&drain(&mut connection, now));
        let code = (ErrorCode::StreamClosed as u32).to_be_bytes().to_vec();
        assert_eq!(
            sent.contains(&(frame::RST_STREAM, 1, code)),
            !answered,
            "{sent:?}"
        );
        // The connection and its field table go on.
        feed(&mut connection, &head(3, true, None), now, &mut host);
        assert_eq!(host.requests.len(), 2);
    }
}

/// CONTINUATION frames that never end a section cost work without a request.
#[test]
fn a_field_section_is_limited_in_continuation_frames() {
    let now = Instant::now();
    for (frames, accepted) in [(5, true), (6, false)] {
        let (mut connection, mut host) = setup(Config::default(), now);
        feed(
            &mut connection,
            &frame(frame::HEADERS, 1, 1, b"\x82\x86\x84"),
            now,
            &mut host,
        );
        for _ in 0..frames {
            feed(
                &mut connection,
                &frame(frame::CONTINUATION, 0, 1, &[]),
                now,
                &mut host,
            );
        }
        let error = connection.error().map(|error| error.code);
        assert_eq!(error, (!accepted).then_some(ErrorCode::EnhanceYourCalm));
        let last = frame(
            frame::CONTINUATION,
            frame::END_HEADERS,
            1,
            b"\x01\x09localhost",
        );
        feed(&mut connection, &last, now, &mut host);
        assert_eq!(host.requests.len(), usize::from(accepted));
    }
}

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
