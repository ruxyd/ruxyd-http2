//! Header sections and trailers, stream ids, and the work of checking them.
use super::*;

#[test]
fn final_headers_are_completed_only_after_the_last_transport_drain() {
    let now = Instant::now();
    let mut connection = Connection::new(Config::default(), 1, now).unwrap();
    connection.receive(
        &[preface(), head(1, true, None)].concat(),
        false,
        now,
        Budget::default(),
        &mut Recorder::default(),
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
fn skipped_id_memory_is_bounded_and_joins_the_oldest_ranges() {
    let now = Instant::now();
    let (mut connection, mut host) = setup(Config::default(), now);
    for index in 0..=SKIPPED_ID_RANGES as u32 {
        // 5, 9, 13, ...: the first jump skips 1 and 3, the others one ID.
        // Stream 5 is open, with its trailers still to come.
        feed(
            &mut connection,
            &head(5 + 4 * index, index != 0, None),
            now,
            &mut host,
        );
    }
    assert_eq!(connection.skipped_ids.len(), SKIPPED_ID_RANGES);
    let trailers = frame(
        frame::HEADERS,
        frame::END_HEADERS | frame::END_STREAM,
        5,
        b"\x00\x01x\x01y",
    );
    feed(&mut connection, &trailers, now, &mut host);
    assert!(connection.error().is_none());
    feed(&mut connection, &head(3, true, None), now, &mut host);
    assert_eq!(connection.error().unwrap().code, ErrorCode::ProtocolError);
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
    host: &mut Recorder,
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
fn soft_rejection_keeps_the_dynamic_table_for_the_next_stream() {
    let now = Instant::now();
    let config = Config {
        max_request_fields: 4,
        ..Config::default()
    };
    let mut connection = Connection::new(config, 1, now).unwrap();
    let mut host = Recorder::default();
    let mut wire = preface();
    // Fifth wire field crosses the count limit but inserts authority at 62.
    wire.extend(frame(
        frame::HEADERS,
        5,
        1,
        b"\x82\x86\x84\x01\x09localhost\x41\x09localhost",
    ));
    wire.extend(frame(frame::HEADERS, 5, 3, b"\x82\x86\x84\xbe"));
    feed(&mut connection, &wire, now, &mut host);
    assert_eq!(host.status, [431]);
    assert_eq!(host.requests.len(), 1);
    assert_eq!(connection.error(), None);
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
