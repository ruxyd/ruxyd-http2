use super::*;
use crate::{altsvc::Origin, hpack::Field};

fn connection() -> (Connection<()>, Instant) {
    let now = Instant::now();
    let mut connection = Connection::new(Config::default(), 1, now).unwrap();
    drain(&mut connection, now);
    (connection, now)
}

fn drain(connection: &mut Connection<()>, now: Instant) -> Vec<u8> {
    let mut wire = Vec::new();
    while let Some(batch) = connection.take_output(usize::MAX) {
        wire.extend_from_slice(&batch.wire.to_vec());
        connection
            .output_drained(batch.id, batch.wire.len(), now)
            .unwrap();
    }
    wire
}

fn stream(connection: &mut Connection<()>, id: u32) -> StreamRef {
    let reference = connection
        .streams
        .insert(
            id,
            connection.peer.initial_window_size as i32,
            ReceiveWindow::default(),
        )
        .unwrap();
    connection.streams.set_work(reference, ());
    reference
}

fn frames(wire: &[u8]) -> Vec<(Header, &[u8])> {
    let mut result = Vec::new();
    let mut at = 0;
    while at < wire.len() {
        let header = Header::decode(wire[at..at + frame::HEADER_LEN].try_into().unwrap());
        at += frame::HEADER_LEN;
        result.push((header, &wire[at..at + header.length]));
        at += header.length;
    }
    result
}

fn origin() -> Origin {
    let fields = Fields::from_fields(&[
        Field::new(b":method", b"GET"),
        Field::new(b":scheme", b"https"),
        Field::new(b":authority", b"example.com"),
        Field::new(b":path", b"/"),
    ])
    .unwrap();
    Origin::from_head(&Head::validate(fields, false).unwrap()).unwrap()
}

#[test]
fn headers_block_atomically_and_retry_fields_and_table_update() {
    let (mut connection, now) = connection();
    let target = stream(&mut connection, 1);
    assert!(connection.output.push(
        vec![0; OUTPUT_LIMIT - CONTROL_OUTPUT_RESERVE],
        1,
        false,
        None
    ));
    let section = [
        Field::new(b":status", b"200"),
        Field {
            name: b"authorization",
            value: b"secret",
            sensitive: true,
        },
    ];
    let bytes = connection.output_bytes();
    assert_eq!(
        connection.try_send_headers(target, &section, true),
        Ok(SendResult::OutputBlocked)
    );
    assert_eq!(connection.output_bytes(), bytes);
    assert!(connection.encoder_update_pending);
    assert!(!connection.streams.get(target).unwrap().final_headers);
    assert!(!connection.streams.get(target).unwrap().local_end);
    drain(&mut connection, now);
    assert_eq!(
        connection.try_send_headers(target, &section, true),
        Ok(SendResult::Accepted)
    );
    let wire = drain(&mut connection, now);
    let list = frames(&wire);
    assert_eq!(list[0].1[0], 0x20);
    assert!(list[0].0.has(frame::END_HEADERS));
    assert!(list[0].0.has(frame::END_STREAM));
    // Capacity-zero, indexed :status, then a never-indexed authorization.
    assert_eq!(list[0].1[2] & 0xf0, 0x10);
}

#[test]
fn permanent_limits_and_invalid_fields_do_not_mutate_output() {
    let (mut connection, _) = connection();
    let target = stream(&mut connection, 1);
    connection.config.max_send_fields = 1;
    let before = connection.output_bytes();
    assert_eq!(
        connection.try_send_headers(
            target,
            &[Field::new(b":status", b"200"), Field::new(b"x", b"ok")],
            false
        ),
        Ok(SendResult::TooLarge)
    );
    assert_eq!(connection.output_bytes(), before);
    assert!(connection.encoder_update_pending);
    assert_eq!(
        connection.try_send_headers(
            target,
            &[
                Field::new(b":status", b"200"),
                Field::new(b"x", b"bad\r\nvalue")
            ],
            false
        ),
        Err(ApiError::InvalidFields)
    );
    connection.config.max_send_fields = 128;
    connection.config.max_send_section = 1;
    assert_eq!(
        connection.try_send_headers(target, &[Field::new(b":status", b"200")], false),
        Ok(SendResult::TooLarge)
    );
    assert!(!connection.streams.get(target).unwrap().final_headers);
}

#[test]
fn send_data_reports_prefix_and_retries_empty_end_at_zero_credit() {
    let (mut connection, now) = connection();
    let target = stream(&mut connection, 1);
    assert_eq!(
        connection.try_send_headers(target, &[Field::new(b":status", b"200")], false),
        Ok(SendResult::Accepted)
    );
    drain(&mut connection, now);
    connection.send_window = SendWindow::new(3);
    connection.streams.get_mut(target).unwrap().send_window = SendWindow::new(3);
    let sent = connection
        .send_data(target, &Bytes::from_static(b"abcdef"), true)
        .unwrap();
    assert_eq!(
        (sent.consumed, sent.end_stream_accepted, sent.stop),
        (3, false, DataStop::FlowBlocked)
    );
    assert_eq!(connection.send_window.remaining(), 0);
    assert_eq!(
        connection
            .streams
            .get(target)
            .unwrap()
            .send_window
            .remaining(),
        0
    );
    let end = connection
        .send_data(target, &Bytes::from_static(b""), true)
        .unwrap();
    assert_eq!(
        (end.consumed, end.end_stream_accepted, end.stop),
        (0, true, DataStop::Complete)
    );
    let wire = drain(&mut connection, now);
    let list = frames(&wire);
    assert_eq!(list.len(), 2);
    assert_eq!(list[0].1, b"abc");
    assert!(!list[0].0.has(frame::END_STREAM));
    assert!(list[1].1.is_empty());
    assert!(list[1].0.has(frame::END_STREAM));
}

#[test]
fn cancelled_data_refunds_connection_credit_and_wakes_other_producers() {
    let (mut connection, now) = connection();
    let a = stream(&mut connection, 1);
    let b = stream(&mut connection, 3);
    assert_eq!(
        connection.try_send_headers(a, &[Field::new(b":status", b"200")], false),
        Ok(SendResult::Accepted)
    );
    assert_eq!(
        connection.try_send_headers(b, &[Field::new(b":status", b"200")], false),
        Ok(SendResult::Accepted)
    );
    drain(&mut connection, now);
    connection.send_window = SendWindow::new(3);
    assert_eq!(
        connection
            .send_data(a, &Bytes::from_static(b"abc"), false)
            .unwrap()
            .consumed,
        3
    );
    assert_eq!(
        connection
            .send_data(b, &Bytes::from_static(b"def"), false)
            .unwrap()
            .stop,
        DataStop::FlowBlocked
    );
    connection.discard_stream_output(1).unwrap();
    assert_eq!(connection.send_window.remaining(), 3);
    assert!(!connection.streams.get(b).unwrap().waiting_flow);
    assert_eq!(
        connection
            .send_data(b, &Bytes::from_static(b"def"), false)
            .unwrap()
            .consumed,
        3
    );
    let wire = drain(&mut connection, now);
    assert!(
        frames(&wire)
            .iter()
            .all(|(header, _)| header.stream_id == 3)
    );
}

#[test]
fn altsvc_changes_only_after_acceptance_and_unsent_reset_invalidates_history() {
    let (mut connection, now) = connection();
    let a = stream(&mut connection, 1);
    let b = stream(&mut connection, 3);
    let origin = origin();
    let value = b"h3=\":443\"";
    assert_eq!(
        connection.try_send_altsvc(a, &origin, value),
        Ok(SendResult::Accepted)
    );
    let first_bytes = connection.output_bytes();
    assert_eq!(
        connection.try_send_altsvc(b, &origin, value),
        Ok(SendResult::Accepted)
    );
    assert_eq!(connection.output_bytes(), first_bytes);
    connection.discard_stream_output(1).unwrap();
    assert_eq!(connection.output_bytes(), 0);
    assert_eq!(
        connection.try_send_altsvc(b, &origin, value),
        Ok(SendResult::Accepted)
    );
    let wire = drain(&mut connection, now);
    let list = frames(&wire);
    assert_eq!(list.len(), 1);
    assert_eq!((list[0].0.kind, list[0].0.stream_id), (frame::ALTSVC, 3));
    assert_eq!(&list[0].1[..2], &[0, 0]);
    assert_eq!(&list[0].1[2..], value);
    assert_eq!(
        connection.try_send_altsvc(b, &origin, b"clear"),
        Ok(SendResult::Accepted)
    );
    drain(&mut connection, now);
    assert_eq!(
        connection.try_send_altsvc(b, &origin, value),
        Ok(SendResult::Accepted)
    );
    assert!(connection.has_output());
}

#[test]
fn forbidden_response_bodies_and_declared_lengths_are_checked_before_enqueue() {
    for (status, head_only, length) in [
        (b"200".as_slice(), true, Some(b"99".as_slice())),
        (b"204", false, None),
        (b"205", false, Some(b"0")),
        (b"304", false, Some(b"99")),
    ] {
        let (mut connection, now) = connection();
        let s = stream(&mut connection, 1);
        connection.streams.get_mut(s).unwrap().request_head_only = head_only;
        let mut fields = vec![Field::new(b":status", status)];
        if let Some(length) = length {
            fields.push(Field::new(b"content-length", length));
        }
        assert_eq!(
            connection.try_send_headers(s, &fields, false),
            Ok(SendResult::Accepted)
        );
        drain(&mut connection, now);
        let before = connection.output_bytes();
        assert_eq!(
            connection.send_data(s, &Bytes::from_static(b"x"), false),
            Err(ApiError::InvalidState)
        );
        assert_eq!(
            connection.try_send_trailers(s, &[]),
            Err(ApiError::InvalidState)
        );
        assert_eq!(connection.output_bytes(), before);
        assert!(
            connection
                .send_data(s, &Bytes::from_static(b""), true)
                .unwrap()
                .end_stream_accepted
        );
    }
    let (mut connection, now) = connection();
    let s = stream(&mut connection, 1);
    let fields = [
        Field::new(b":status", b"200"),
        Field::new(b"content-length", b"3"),
    ];
    assert_eq!(
        connection.try_send_headers(s, &fields, true),
        Err(ApiError::InvalidState)
    );
    assert_eq!(
        connection.try_send_headers(s, &fields, false),
        Ok(SendResult::Accepted)
    );
    drain(&mut connection, now);
    assert_eq!(
        connection.send_data(s, &Bytes::from_static(b"abcd"), false),
        Err(ApiError::InvalidState)
    );
    assert_eq!(
        connection.send_data(s, &Bytes::from_static(b"ab"), true),
        Err(ApiError::InvalidState)
    );
    assert_eq!(
        connection
            .send_data(s, &Bytes::from_static(b"ab"), false)
            .unwrap()
            .consumed,
        2
    );
    assert_eq!(
        connection.try_send_trailers(s, &[]),
        Err(ApiError::InvalidState)
    );
    assert_eq!(
        connection
            .send_data(s, &Bytes::from_static(b"c"), false)
            .unwrap()
            .consumed,
        1
    );
    assert_eq!(
        connection.try_send_trailers(s, &[Field::new(b"x-checksum", b"ok")]),
        Ok(SendResult::Accepted)
    );
}

#[test]
fn maximum_atomic_section_includes_future_encoder_update_in_both_states() {
    let ordinary = OUTPUT_LIMIT - CONTROL_OUTPUT_RESERVE;
    let maximum = ordinary - ordinary.div_ceil(frame::DEFAULT_MAX_FRAME_SIZE) * frame::HEADER_LEN;
    for update in [false, true] {
        let (mut connection, now) = connection();
        connection.config.max_send_section = maximum;
        connection.config.validate().unwrap();
        connection.encoder_update_pending = update;
        let target = stream(&mut connection, 1);
        // For this long raw (not Huffman) value, :status plus the literal x
        // name/string prefixes have eight encoded octets of overhead. The
        // ninth reserved octet is a possible capacity-zero instruction.
        let value = vec![0xff; maximum - 9];
        let fields = [Field::new(b":status", b"200"), Field::new(b"x", &value)];
        let mut block = Vec::new();
        hpack::encode(&fields, &mut block).unwrap();
        assert_eq!(block.len() + 1, maximum);
        assert_eq!(
            connection.try_send_headers(target, &fields, false),
            Ok(SendResult::Accepted)
        );
        assert_eq!(connection.output_bytes(), ordinary);
        drain(&mut connection, now);
        assert_eq!(connection.output_bytes(), 0);
    }
}

#[derive(Default)]
struct PassiveHost {
    streams: Vec<StreamRef>,
}
impl Host for PassiveHost {
    type Work = ();
    fn protocol_response(&mut self, _: StreamRef, _: u16, _: bool) {}
    fn request(&mut self, stream: StreamRef, _: &Head, _: bool) -> Admitted<()> {
        self.streams.push(stream);
        Admitted::Accept(())
    }
    fn data(&mut self, _: StreamRef, _: &mut (), _: &[u8]) -> BodyAction {
        BodyAction::Accepted
    }
    fn end(&mut self, _: StreamRef, _: &mut (), _: Option<&Fields>) -> BodyAction {
        BodyAction::Accepted
    }
}
fn raw_frame(kind: u8, flags: u8, id: u32, payload: &[u8]) -> Vec<u8> {
    let n = payload.len();
    let mut bytes = vec![(n >> 16) as u8, (n >> 8) as u8, n as u8, kind, flags];
    bytes.extend(id.to_be_bytes());
    bytes.extend(payload);
    bytes
}
fn opened(count: usize) -> (Connection<()>, Vec<StreamRef>, Instant) {
    let (mut connection, now) = connection();
    let mut input = crate::PREFACE.to_vec();
    input.extend(raw_frame(4, 0, 0, &[]));
    for n in 0..count {
        input.extend(raw_frame(
            1,
            5,
            n as u32 * 2 + 1,
            b"\x82\x86\x84\x01\x09localhost",
        ));
    }
    let mut host = PassiveHost::default();
    let result = connection.receive(&input, false, now, Budget::default(), &mut host);
    assert_eq!(result.consumed, input.len());
    assert_eq!(connection.error(), None);
    drain(&mut connection, now);
    (connection, host.streams, now)
}
fn settings(connection: &mut Connection<()>, now: Instant, values: &[(u16, u32)]) {
    let mut payload = Vec::new();
    for &(key, value) in values {
        payload.extend(key.to_be_bytes());
        payload.extend(value.to_be_bytes());
    }
    let frame = raw_frame(4, 0, 0, &payload);
    let result = connection.receive(
        &frame,
        false,
        now,
        Budget::default(),
        &mut PassiveHost::default(),
    );
    assert_eq!(result.consumed, frame.len());
    assert_eq!(connection.error(), None);
    let ack = send_first_frame(connection, now);
    assert_eq!((ack.kind, ack.flags), (frame::SETTINGS, frame::ACK));
}
/// Send only the first queued frame, so later settings still find the rest
/// of an otherwise shared batch unstarted.
fn send_first_frame(connection: &mut Connection<()>, now: Instant) -> frame::Header {
    let start = connection.take_output(frame::HEADER_LEN).unwrap();
    let header = frame::Header::decode(start.wire.to_vec()[..].try_into().unwrap());
    connection
        .output_drained(start.id, start.wire.len(), now)
        .unwrap();
    if header.length != 0 {
        let rest = connection.take_output(header.length).unwrap();
        connection
            .output_drained(rest.id, header.length, now)
            .unwrap();
    }
    header
}
fn grant(connection: &mut Connection<()>, now: Instant, stream_id: u32, bytes: u32) {
    let frame = raw_frame(8, 0, stream_id, &bytes.to_be_bytes());
    let result = connection.receive(
        &frame,
        false,
        now,
        Budget::default(),
        &mut PassiveHost::default(),
    );
    assert_eq!(result.consumed, frame.len());
    assert_eq!(connection.error(), None);
}

#[test]
fn settings_reduction_gates_already_accepted_end_data_and_one_byte_grants_resume() {
    let (mut connection, refs, now) = opened(1);
    let s = refs[0];
    assert_eq!(
        connection.try_send_headers(
            s,
            &[
                Field::new(b":status", b"200"),
                Field::new(b"content-length", b"3")
            ],
            false
        ),
        Ok(SendResult::Accepted)
    );
    assert!(
        connection
            .send_data(s, &Bytes::from_static(b"abc"), true)
            .unwrap()
            .end_stream_accepted
    );
    assert_eq!(send_first_frame(&mut connection, now).kind, frame::HEADERS);
    settings(&mut connection, now, &[(4, 0)]);
    assert!(
        connection.output_bytes() > 0,
        "DATA is retained within the core's output bound"
    );
    assert!(connection.take_output(usize::MAX).is_none());
    assert!(
        !connection.has_output(),
        "pure flow wait is not writable output"
    );
    for (index, byte) in b"abc".iter().enumerate() {
        grant(&mut connection, now, 1, 1);
        let batch = connection.take_output(usize::MAX).unwrap();
        let wire = batch.wire.to_vec();
        let list = frames(&wire);
        assert_eq!(
            (list.len(), list[0].0.kind, list[0].0.length),
            (1, frame::DATA, 1)
        );
        assert_eq!(list[0].1, &[*byte]);
        assert_eq!(list[0].0.has(frame::END_STREAM), index == 2);
        connection
            .output_drained(batch.id, batch.wire.len(), now)
            .unwrap();
        assert!(connection.take_output(usize::MAX).is_none());
    }
    assert_eq!(connection.take_closed().unwrap().stream, s);
    assert!(connection.take_closed().is_none());
    assert_eq!(
        (connection.output_bytes(), connection.output_frames()),
        (0, 0)
    );
}

#[test]
fn settings_reduction_keeps_trailers_ordered_and_moves_hpack_update_to_healthy_stream() {
    let (mut connection, refs, now) = opened(2);
    let (a, b) = (refs[0], refs[1]);
    assert_eq!(
        connection.try_send_headers(
            a,
            &[
                Field::new(b":status", b"200"),
                Field::new(b"content-length", b"3")
            ],
            false
        ),
        Ok(SendResult::Accepted)
    );
    assert_eq!(
        connection
            .send_data(a, &Bytes::from_static(b"abc"), false)
            .unwrap()
            .consumed,
        3
    );
    assert_eq!(
        connection.try_send_trailers(a, &[Field::new(b"x-checksum", b"ok")]),
        Ok(SendResult::Accepted)
    );
    assert_eq!(
        connection.try_send_headers(b, &[Field::new(b":status", b"200")], true),
        Ok(SendResult::Accepted)
    );
    assert_eq!(send_first_frame(&mut connection, now).kind, frame::HEADERS);
    settings(&mut connection, now, &[(4, 0), (1, 0)]);
    let healthy = connection.take_output(usize::MAX).unwrap();
    let wire = healthy.wire.to_vec();
    let list = frames(&wire);
    assert_eq!((list[0].0.kind, list[0].0.stream_id), (frame::HEADERS, 3));
    assert_eq!(
        list[0].1[0], 0x20,
        "the first actually sent section carries capacity zero"
    );
    connection
        .output_drained(healthy.id, healthy.wire.len(), now)
        .unwrap();
    assert_eq!(connection.take_closed().unwrap().stream, b);
    assert!(
        connection.take_output(usize::MAX).is_none(),
        "trailer cannot overtake stream 1 DATA"
    );
    for (index, byte) in b"abc".iter().enumerate() {
        grant(&mut connection, now, 1, 1);
        let batch = connection.take_output(usize::MAX).unwrap();
        let wire = batch.wire.to_vec();
        let list = frames(&wire);
        // The trailer follows the last DATA octet, in the same batch.
        assert_eq!(list.len(), if index == 2 { 2 } else { 1 });
        assert_eq!((list[0].0.kind, list[0].0.stream_id), (frame::DATA, 1));
        if let Some((trailer, _)) = list.get(1) {
            assert_eq!((trailer.kind, trailer.stream_id), (frame::HEADERS, 1));
            assert!(trailer.has(frame::END_STREAM));
        }
        assert_eq!(list[0].1, &[*byte]);
        assert!(!list[0].0.has(frame::END_STREAM));
        connection
            .output_drained(batch.id, batch.wire.len(), now)
            .unwrap();
    }
    assert_eq!(connection.take_closed().unwrap().stream, a);
    assert!(connection.take_closed().is_none());
    assert_eq!(
        (connection.output_bytes(), connection.output_frames()),
        (0, 0)
    );
}

#[test]
fn empty_end_stream_remains_sendable_after_peer_sets_window_zero() {
    let (mut connection, refs, now) = opened(1);
    let s = refs[0];
    assert_eq!(
        connection.try_send_headers(s, &[Field::new(b":status", b"200")], false),
        Ok(SendResult::Accepted)
    );
    drain(&mut connection, now);
    settings(&mut connection, now, &[(4, 0)]);
    let sent = connection.send_data(s, &Bytes::new(), true).unwrap();
    assert!(sent.end_stream_accepted);
    assert_eq!(sent.stop, DataStop::Complete);
    let end = connection.take_output(usize::MAX).unwrap();
    let wire = end.wire.to_vec();
    let list = frames(&wire);
    assert_eq!((list[0].0.kind, list[0].0.length), (frame::DATA, 0));
    assert!(list[0].0.has(frame::END_STREAM));
    connection
        .output_drained(end.id, end.wire.len(), now)
        .unwrap();
    assert_eq!(connection.take_closed().unwrap().stream, s);
}

/// Ready streams in visiting order, without letting them send.
fn visits(connection: &mut Connection<()>) -> Vec<u32> {
    let mut ids = Vec::new();
    while let Some(lease) = connection.take_ready_work() {
        ids.push(connection.streams.get(lease.stream).unwrap().id);
        connection.return_work(lease).unwrap();
    }
    ids
}

fn responding(connection: &mut Connection<()>, id: u32) -> StreamRef {
    let reference = stream(connection, id);
    let head = [Field::new(b":status", b"200")];
    assert_eq!(
        connection.try_send_headers(reference, &head, false),
        Ok(SendResult::Accepted)
    );
    reference
}

#[test]
fn full_output_resumes_waiting_streams_in_order_once_there_is_useful_room() {
    let (mut connection, now) = connection();
    connection.send_window = SendWindow::new(1 << 24);
    let all: Vec<_> = [1, 3, 5, 7, 9, 11]
        .map(|id| responding(&mut connection, id))
        .into();
    drain(&mut connection, now);
    visits(&mut connection);
    let content = Bytes::from(vec![7; 65_535]);
    // Four windows exceed the queue: the fourth keeps a remainder waiting.
    for &reference in &all[..4] {
        connection.send_data(reference, &content, false).unwrap();
    }
    assert_eq!(connection.send_capacity(all[4]), 0);
    assert_eq!(connection.send_capacity(all[5]), 0);
    assert!(!connection.has_ready_work());
    // A small drain wakes nobody; a new request does not overtake waiters.
    let batch = connection.take_output(1000).unwrap();
    connection.output_drained(batch.id, 1000, now).unwrap();
    assert!(!connection.has_ready_work());
    stream(&mut connection, 13);
    let batch = connection.take_output(OUTPUT_RESUME_ROOM).unwrap();
    connection
        .output_drained(batch.id, batch.wire.len(), now)
        .unwrap();
    assert_eq!(visits(&mut connection), [7, 9, 11, 13]);
    // Every waiter had its visit; none returns without new progress.
    assert_eq!(connection.send_capacity(all[4]), 65_535);
    assert!(!connection.has_ready_work());
}

#[test]
fn a_waiter_that_blocks_again_is_not_visited_until_more_output_drains() {
    let (mut connection, now) = connection();
    let [a, b] = [1, 3].map(|id| responding(&mut connection, id));
    drain(&mut connection, now);
    visits(&mut connection);
    connection.wait_output(a);
    connection.wait_output(b);
    connection.output_turns.retry();
    for expected in [a, b] {
        let lease = connection.take_ready_work().unwrap();
        assert_eq!(lease.stream, expected);
        connection.wait_output(lease.stream);
        connection.return_work(lease).unwrap();
    }
    assert!(!connection.has_ready_work());
    // A closed waiter leaves the queue with its slot.
    connection.reset(a, ErrorCode::Cancel);
    drain(&mut connection, now);
    assert_eq!(visits(&mut connection), [3]);
}

#[test]
fn data_stuck_behind_a_reduced_window_does_not_hold_other_output_waiters() {
    let (mut connection, now) = connection();
    connection.send_window = SendWindow::new(1 << 24);
    let all: Vec<_> = [1, 3, 5, 7]
        .map(|id| responding(&mut connection, id))
        .into();
    drain(&mut connection, now);
    visits(&mut connection);
    let content = Bytes::from(vec![7; 65_535]);
    for &reference in &all[..3] {
        connection.send_data(reference, &content, false).unwrap();
        // The peer takes back the credit this queued content relied on.
        let window = &mut connection.streams.get_mut(reference).unwrap().send_window;
        window.adjust(-65_535).unwrap();
    }
    assert!(!connection.output_ready(false));
    assert!(connection.output.data_room() < OUTPUT_RESUME_ROOM);
    connection.wait_output(all[3]);
    connection.output_turns.retry();
    assert_eq!(visits(&mut connection), [7]);
}
