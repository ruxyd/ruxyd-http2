//! Wire fixtures use RFC static HPACK indices, independently of our encoder.
use super::*;

#[derive(Default)]
struct TestHost {
    requests: usize,
    protocol_status: Vec<u16>,
    ended: usize,
}
impl Host for TestHost {
    type Work = Vec<u8>;
    fn protocol_response(&mut self, _: StreamRef, status: u16, _: bool) -> Self::Work {
        self.protocol_status.push(status);
        Vec::new()
    }
    fn request(&mut self, _: StreamRef, _: &Head, _: bool) -> Admitted<Self::Work> {
        self.requests += 1;
        Admitted::Accept(Vec::new())
    }
    fn data(&mut self, _: StreamRef, work: &mut Self::Work, payload: &[u8]) -> BodyAction {
        work.extend_from_slice(payload);
        BodyAction::Accepted
    }
    fn end(&mut self, _: StreamRef, _: &mut Self::Work, _: Option<&Fields>) -> BodyAction {
        self.ended += 1;
        BodyAction::Accepted
    }
}

fn wire_frame(kind: u8, flags: u8, id: u32, payload: &[u8]) -> Vec<u8> {
    let mut wire = Header {
        length: payload.len(),
        kind,
        flags,
        stream_id: id,
    }
    .encode()
    .to_vec();
    wire.extend_from_slice(payload);
    wire
}
fn preface() -> Vec<u8> {
    [
        crate::PREFACE.as_slice(),
        &wire_frame(frame::SETTINGS, 0, 0, &[]),
    ]
    .concat()
}
fn request() -> Vec<u8> {
    // :method GET, :scheme http, :path /, :authority localhost.
    wire_frame(
        frame::HEADERS,
        frame::END_HEADERS | frame::END_STREAM,
        1,
        b"\x82\x86\x84\x01\x09localhost",
    )
}

#[test]
fn complete_preface_and_request_accept_every_boundary_split() {
    let wire = [preface(), request()].concat();
    let now = Instant::now();
    for split in 0..=wire.len() {
        let mut connection = Connection::new(Config::default(), 1, now).unwrap();
        let mut host = TestHost::default();
        let first = connection.receive(&wire[..split], false, now, Budget::default(), &mut host);
        assert_eq!(first.consumed, split);
        let rest = connection.receive(&wire[split..], false, now, Budget::default(), &mut host);
        assert_eq!(rest.consumed, wire.len() - split);
        assert_eq!(connection.error(), None, "split {split}");
        assert_eq!(host.requests, 1);
        assert_eq!(host.ended, 1);
        let lease = connection.take_ready_work().unwrap();
        assert!(lease.ready.contains(ReadyReason::INITIAL));
        connection.return_work(lease).unwrap();
        assert!(connection.take_ready_work().is_none());
    }
}

#[test]
fn invalid_last_preface_byte_and_missing_first_settings_fail() {
    let now = Instant::now();
    let mut bad = crate::PREFACE.to_vec();
    *bad.last_mut().unwrap() = b'X';
    for wire in [
        bad,
        [
            crate::PREFACE.as_slice(),
            &wire_frame(frame::PING, 0, 0, b"12345678"),
        ]
        .concat(),
    ] {
        let mut connection = Connection::new(Config::default(), 1, now).unwrap();
        connection.receive(
            &wire,
            false,
            now,
            Budget::default(),
            &mut TestHost::default(),
        );
        assert_eq!(connection.error().unwrap().code, ErrorCode::ProtocolError);
    }
}

#[test]
fn oversized_envelope_fails_without_waiting_for_payload() {
    let now = Instant::now();
    let mut connection = Connection::new(Config::default(), 1, now).unwrap();
    let mut wire = preface();
    wire.extend_from_slice(
        &Header {
            length: frame::DEFAULT_MAX_FRAME_SIZE + 1,
            kind: frame::DATA,
            flags: 0,
            stream_id: 1,
        }
        .encode(),
    );
    let result = connection.receive(
        &wire,
        false,
        now,
        Budget::default(),
        &mut TestHost::default(),
    );
    assert_eq!(result.consumed, wire.len());
    assert_eq!(connection.error().unwrap().code, ErrorCode::FrameSizeError);
}

#[test]
fn final_headers_are_completed_only_after_the_last_transport_drain() {
    let now = Instant::now();
    let mut connection = Connection::new(Config::default(), 1, now).unwrap();
    connection.receive(
        &[preface(), request()].concat(),
        false,
        now,
        Budget::default(),
        &mut TestHost::default(),
    );
    let lease = connection.take_ready_work().unwrap();
    let s = lease.stream;
    assert_eq!(
        connection.try_send_headers(s, &[hpack::Field::new(b":status", b"200")], true),
        Ok(SendResult::Accepted)
    );
    connection.return_work(lease).unwrap();
    assert!(connection.take_closed().is_none());
    while let Some(batch) = connection.take_output(5) {
        let n = batch.wire.len();
        if n > 1 {
            connection.output_drained(batch.id, n - 1, now).unwrap();
            assert!(connection.take_closed().is_none());
        }
        connection.output_drained(batch.id, 1, now).unwrap();
    }
    assert_eq!(
        connection.take_closed().unwrap().reason,
        ClosedReason::Complete
    );
    assert!(connection.take_closed().is_none());
}

fn drain(connection: &mut Connection<Vec<u8>>, now: Instant) -> Vec<u8> {
    let mut wire = Vec::new();
    while let Some(batch) = connection.take_output(4096) {
        wire.extend_from_slice(&batch.wire.to_vec());
        connection
            .output_drained(batch.id, batch.wire.len(), now)
            .unwrap();
    }
    wire
}

fn feed(connection: &mut Connection<Vec<u8>>, wire: &[u8], now: Instant, host: &mut TestHost) {
    let mut used = 0;
    loop {
        let result = connection.receive(&wire[used..], false, now, Budget::default(), host);
        used += result.consumed;
        match result.stop {
            ReceiveStop::BudgetExhausted => continue,
            ReceiveStop::NeedInput => {
                assert_eq!(used, wire.len());
                break;
            }
            ReceiveStop::Closing => break,
            ReceiveStop::OutputBlocked => {
                drain(connection, now);
            }
        }
    }
}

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
            .chunks(settings::SETTING_LEN)
            .find(|setting| setting[..2] == settings::INITIAL_WINDOW_SIZE.to_be_bytes())
            .map(|setting| u32::from_be_bytes(setting[2..].try_into().unwrap()));
        assert_eq!(
            advertised,
            (stream_window != INITIAL_WINDOW_SIZE).then_some(stream_window)
        );
        assert_eq!(
            &wire[first..],
            wire_frame(
                frame::WINDOW_UPDATE,
                0,
                0,
                &(MAX_WINDOW_SIZE - INITIAL_WINDOW_SIZE).to_be_bytes()
            )
        );
    }
}

#[test]
fn soft_rejection_keeps_the_dynamic_table_for_the_next_stream() {
    let now = Instant::now();
    let config = Config {
        max_request_fields: 4,
        ..Config::default()
    };
    let mut connection = Connection::new(config, 1, now).unwrap();
    let mut host = TestHost::default();
    let mut wire = preface();
    // Fifth wire field crosses the count limit but inserts authority at 62.
    wire.extend(wire_frame(
        frame::HEADERS,
        5,
        1,
        b"\x82\x86\x84\x01\x09localhost\x41\x09localhost",
    ));
    wire.extend(wire_frame(frame::HEADERS, 5, 3, b"\x82\x86\x84\xbe"));
    feed(&mut connection, &wire, now, &mut host);
    assert_eq!(host.protocol_status, [431]);
    assert_eq!(host.requests, 1);
    assert_eq!(connection.error(), None);
}

#[test]
fn repeated_ping_acknowledgements_cannot_reset_the_no_progress_budget() {
    let now = Instant::now();
    let mut connection = Connection::new(Config::default(), 1, now).unwrap();
    let mut host = TestHost::default();
    feed(&mut connection, &preface(), now, &mut host);
    drain(&mut connection, now);
    for _ in 0..MAX_NO_PROGRESS_FRAMES {
        feed(
            &mut connection,
            &wire_frame(frame::PING, 0, 0, b"abcdefgh"),
            now,
            &mut host,
        );
        drain(&mut connection, now);
        if connection.error().is_some() {
            break;
        }
    }
    assert_eq!(connection.error().unwrap().code, ErrorCode::EnhanceYourCalm);
}

#[test]
fn settings_window_adjustment_keeps_its_snapshot_when_a_slot_closes() {
    let now = Instant::now();
    let mut connection = Connection::new(Config::default(), 1, now).unwrap();
    let mut host = TestHost::default();
    feed(
        &mut connection,
        &[
            preface(),
            request(),
            wire_frame(frame::HEADERS, 5, 3, b"\x82\x86\x84\x01\x09localhost"),
        ]
        .concat(),
        now,
        &mut host,
    );
    let setting = wire_frame(frame::SETTINGS, 0, 0, &[0, 4, 0, 0, 0, 0]);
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

#[test]
fn rapid_reset_counts_an_undrained_end_once_and_preserves_slot_generations() {
    let now = Instant::now();
    let config = Config {
        max_concurrent_streams: 2,
        ..Config::default()
    };
    let mut connection = Connection::new(config, 1, now).unwrap();
    let mut host = TestHost::default();
    feed(&mut connection, &preface(), now, &mut host);
    drain(&mut connection, now);
    let mut previous = None;
    for id in [1, 3, 5] {
        feed(
            &mut connection,
            &wire_frame(frame::HEADERS, 5, id, b"\x82\x86\x84\x01\x09localhost"),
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
            &wire_frame(frame::RST_STREAM, 0, id, &8u32.to_be_bytes()),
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
    assert_eq!(host.requests, 3);
    assert_eq!(connection.reset_balance, 3);
    assert_eq!(connection.error().unwrap().code, ErrorCode::EnhanceYourCalm);
}

#[test]
fn reset_after_actual_end_does_not_count_as_an_incomplete_response() {
    let now = Instant::now();
    let mut connection = Connection::new(Config::default(), 1, now).unwrap();
    let mut host = TestHost::default();
    feed(
        &mut connection,
        &[preface(), request()].concat(),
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
        &wire_frame(frame::RST_STREAM, 0, 1, &8u32.to_be_bytes()),
        now,
        &mut host,
    );
    assert_eq!(connection.reset_balance, 0);
    assert_eq!(connection.error(), None);
}

#[test]
fn a_header_section_keeps_its_first_byte_deadline_across_continuations() {
    let now = Instant::now();
    let mut connection = Connection::new(Config::default(), 1, now).unwrap();
    let mut host = TestHost::default();
    feed(&mut connection, &preface(), now, &mut host);
    feed(
        &mut connection,
        &wire_frame(frame::HEADERS, 1, 1, b"\x82\x86"),
        now,
        &mut host,
    );
    let later = now + connection.config.header_timeout / 2;
    feed(
        &mut connection,
        &wire_frame(frame::CONTINUATION, 0, 1, &[]),
        later,
        &mut host,
    );
    assert!(connection.header_timed_out(now + connection.config.header_timeout));
    assert_eq!(host.requests, 0);
    connection.poll_timeout(now + connection.config.header_timeout);
    assert_eq!(connection.error().unwrap().code, ErrorCode::ProtocolError);
}

#[test]
fn control_saturation_holds_a_ping_until_its_ack_can_be_reserved() {
    let now = Instant::now();
    let mut connection = Connection::new(Config::default(), 1, now).unwrap();
    let mut host = TestHost::default();
    feed(&mut connection, &preface(), now, &mut host);
    drain(&mut connection, now);
    while connection
        .output
        .frame(frame::PING, frame::ACK, 0, b"abcdefgh", true, None)
    {}
    let ping = wire_frame(frame::PING, 0, 0, b"12345678");
    let result = connection.receive(&ping, false, now, Budget::default(), &mut host);
    assert_eq!(result.stop, ReceiveStop::OutputBlocked);
    assert_eq!(result.consumed, frame::HEADER_LEN);
    let old_budget = connection.no_progress;
    drain(&mut connection, now);
    feed(&mut connection, &ping[result.consumed..], now, &mut host);
    assert_eq!(connection.no_progress, old_budget + 1);
    assert!(drain(&mut connection, now).ends_with(&wire_frame(
        frame::PING,
        frame::ACK,
        0,
        b"12345678"
    )));
}
