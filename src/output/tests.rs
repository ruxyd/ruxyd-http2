use super::*;
use bytes::Bytes;

impl<const N: usize> From<&[u8; N]> for FieldBlock {
    fn from(encoded: &[u8; N]) -> Self {
        let mut block = Self::with_capacity(N);
        block.buffer().extend_from_slice(encoded);
        block
    }
}

fn queue_data(
    output: &mut Output,
    stream_id: u32,
    content: Bytes,
    end_stream: bool,
    marker: Option<Marker>,
) -> bool {
    output.data(stream_id, &content, 0..content.len(), end_stream, marker)
}

fn reference(index: u32) -> StreamRef {
    StreamRef {
        index,
        generation: 1,
    }
}

fn drain(output: &mut Output) -> Vec<u8> {
    let mut wire = Vec::new();
    while let Some(batch) = output.take(usize::MAX) {
        wire.extend_from_slice(&batch.wire.to_vec());
        output.drained(batch.id, batch.wire.len()).unwrap();
    }
    wire
}

fn fragments(wire: &[u8]) -> (Vec<Header>, Vec<u8>) {
    let mut headers = Vec::new();
    let mut block = Vec::new();
    let mut at = 0;
    while at < wire.len() {
        let header = Header::decode(wire[at..at + frame::HEADER_LEN].try_into().unwrap());
        at += frame::HEADER_LEN;
        block.extend_from_slice(&wire[at..at + header.length]);
        at += header.length;
        headers.push(header);
    }
    (headers, block)
}

#[test]
fn handed_off_bytes_remain_charged_and_late_drains_are_rejected() {
    let mut output = Output::new(7);
    assert!(output.frame(frame::PING, frame::ACK, 0, b"12345678", true, None));
    let batch = output.take(17).unwrap();
    assert_eq!(output.charged_bytes(), 17);
    assert!(output.take(17).is_none());
    assert_eq!(output.drained(batch.id, 0), Err(ApiError::InvalidDrain));
    assert_eq!(output.drained(batch.id, 3), Ok(None));
    assert_eq!(output.charged_bytes(), 14);
    assert_eq!(output.charged_frames(), 1);
    assert_eq!(output.drained(batch.id, 15), Err(ApiError::InvalidDrain));
    assert_eq!(output.drained(batch.id, 14), Ok(None));
    assert_eq!(output.charged_frames(), 0);
    assert_eq!(output.drained(batch.id, 1), Err(ApiError::InvalidBatch));
}

#[test]
fn control_priority_preserves_started_data_frame_and_header_section() {
    for section in [false, true] {
        let mut output = Output::new(7);
        if section {
            assert!(output.section(1, &[0x82; 50], false, 16, false, None));
        } else {
            assert!(queue_data(
                &mut output,
                1,
                Bytes::copy_from_slice(&[0x55; 50]),
                false,
                None
            ));
        }
        let part = output.take(7).unwrap();
        assert!(output.frame(frame::PING, frame::ACK, 0, b"12345678", true, None));
        output.drained(part.id, part.wire.len()).unwrap();
        let rest = output.take(usize::MAX).unwrap();
        let mut group = part.wire.to_vec();
        group.extend_from_slice(&rest.wire.to_vec());
        output.drained(rest.id, rest.wire.len()).unwrap();
        let (mut headers, payload) = fragments(&group);
        // The ACK shares the batch but follows the whole started unit.
        assert_eq!(headers.pop().unwrap().kind, frame::PING);
        assert_eq!(
            payload,
            [vec![payload[0]; 50], b"12345678".to_vec()].concat()
        );
        assert_eq!(
            headers[0].kind,
            if section { frame::HEADERS } else { frame::DATA }
        );
        assert!(headers.iter().all(|h| h.kind != frame::PING));
        if section {
            assert!(headers.last().unwrap().has(frame::END_HEADERS));
        }
        assert_eq!(output.charged_bytes(), 0);
        assert_eq!(output.charged_frames(), 0);
    }
}

#[test]
fn ping_ack_out_ranks_other_control_after_the_required_server_preface() {
    let mut output = Output::new(7);
    assert!(output.frame(frame::SETTINGS, 0, 0, &[], true, None));
    assert!(output.frame(frame::SETTINGS, frame::ACK, 0, &[], true, None));
    assert!(output.frame(frame::RST_STREAM, 0, 1, &[0; 4], true, None));
    assert!(output.frame(frame::PING, frame::ACK, 0, b"12345678", true, None));
    let wire = drain(&mut output);
    let (headers, _) = fragments(&wire);
    assert_eq!(
        headers
            .iter()
            .map(|h| (h.kind, h.flags))
            .collect::<Vec<_>>(),
        vec![
            (frame::SETTINGS, 0),
            (frame::PING, frame::ACK),
            (frame::SETTINGS, frame::ACK),
            (frame::RST_STREAM, 0),
        ]
    );
}

#[test]
fn control_space_and_descriptors_survive_application_saturation() {
    let mut output = Output::new(7);
    assert!(output.push(
        vec![0; OUTPUT_LIMIT - CONTROL_OUTPUT_RESERVE],
        1,
        false,
        None
    ));
    assert!(!queue_data(
        &mut output,
        1,
        Bytes::copy_from_slice(b"x"),
        false,
        None
    ));
    assert!(output.frame(frame::PING, frame::ACK, 0, b"12345678", true, None));
    let batch = output.take(100).unwrap();
    assert_eq!(batch.wire.to_vec()[3], frame::PING);
    let mut output = Output::new(8);
    for _ in 0..MAX_QUEUED_OUTPUT_FRAMES - CONTROL_FRAME_RESERVE {
        assert!(queue_data(
            &mut output,
            1,
            Bytes::copy_from_slice(b""),
            false,
            None
        ));
    }
    assert_eq!(output.ordinary_room(), 0);
    assert!(!queue_data(
        &mut output,
        1,
        Bytes::copy_from_slice(b""),
        false,
        None
    ));
    assert!(output.frame(frame::RST_STREAM, 0, 1, &[0; 4], true, None));
}

#[test]
fn mandatory_reply_reservation_survives_yields_without_becoming_output() {
    let mut output = Output::new(7);
    let token = output.reserve_control(64, 4).unwrap();
    assert!(!output.pending());
    assert!(output.take(1000).is_none());
    assert_eq!((output.charged_bytes(), output.charged_frames()), (64, 4));
    assert!(output.push(
        vec![1; OUTPUT_LIMIT - 64],
        MAX_QUEUED_OUTPUT_FRAMES - 4,
        true,
        None
    ));
    assert!(output.reserve_control(1, 1).is_none());
    assert!(!output.frame(frame::PING, frame::ACK, 0, b"12345678", true, None));
    output.release_control(token).unwrap();
    assert!(output.frame(frame::PING, frame::ACK, 0, b"12345678", true, None));
    assert!(output.frame(frame::RST_STREAM, 0, 1, &[0; 4], true, None));
    assert!(output.frame(frame::GOAWAY, 0, 0, &[0; 8], true, None));
    output.abort();
    assert_eq!((output.charged_bytes(), output.charged_frames()), (0, 0));
}

#[test]
fn cancel_discards_only_unstarted_groups_and_never_completes_their_markers() {
    let mut output = Output::new(7);
    assert!(queue_data(
        &mut output,
        1,
        Bytes::copy_from_slice(b"started"),
        false,
        None
    ));
    let first = output.take(1).unwrap();
    assert!(queue_data(
        &mut output,
        1,
        Bytes::copy_from_slice(b"unsent"),
        true,
        Some(Marker::End(reference(1)))
    ));
    assert!(queue_data(
        &mut output,
        3,
        Bytes::copy_from_slice(b"survivor"),
        false,
        None
    ));
    let cancelled = output.discard_stream(1);
    assert_eq!(cancelled.data_bytes, 6);
    assert!(!cancelled.encoder_update);
    output.drained(first.id, first.wire.len()).unwrap();
    let mut wire = first.wire.to_vec();
    wire.extend_from_slice(&drain(&mut output));
    let (headers, payload) = fragments(&wire);
    assert_eq!(headers.len(), 2);
    assert_eq!((headers[0].stream_id, headers[1].stream_id), (1, 3));
    assert_eq!(payload, b"startedsurvivor");
    assert!(headers.iter().all(|h| !h.has(frame::END_STREAM)));
    assert_eq!((output.charged_bytes(), output.charged_frames()), (0, 0));
}

#[test]
fn cancelling_size_update_moves_it_into_next_section_and_refunds_all_charge() {
    let mut output = Output::new(7);
    assert!(output.section(1, &[0x20, 0x82], false, 4, true, None));
    // Exactly a frame boundary: inserting a zero update needs both a byte
    // and a new CONTINUATION descriptor while the queue may otherwise fill.
    assert!(output.section(
        3,
        &[0x88; 8],
        true,
        4,
        false,
        Some(Marker::End(reference(3)))
    ));
    let before = output.charged_bytes();
    let cancelled = output.discard_stream(1);
    assert!(!cancelled.encoder_update);
    assert_eq!(output.charged_bytes(), before - 11);
    let batch = output.take(usize::MAX).unwrap();
    let (headers, block) = fragments(&batch.wire.to_vec());
    assert_eq!(block, [vec![0x20], vec![0x88; 8]].concat());
    assert_eq!(headers.len(), 3);
    assert!(headers[0].has(frame::END_STREAM));
    assert!(headers.last().unwrap().has(frame::END_HEADERS));
    assert_eq!(output.drained(batch.id, batch.wire.len() - 1), Ok(None));
    assert_eq!(
        output.drained(batch.id, 1),
        Ok(Some(Marker::End(reference(3))))
    );
    assert_eq!((output.charged_bytes(), output.charged_frames()), (0, 0));
}

#[test]
fn cancelling_last_size_update_restores_future_encoder_state() {
    let mut output = Output::new(7);
    assert!(output.section(1, &[0x20, 0x82], false, 16, true, None));
    let result = output.discard_stream(1);
    assert!(result.encoder_update);
    assert!(!output.pending());
    assert_eq!((output.charged_bytes(), output.charged_frames()), (0, 0));
}

#[test]
fn settings_update_can_repair_a_section_at_both_output_limits() {
    let mut output = Output::new(7);
    assert!(output.section(1, &[0x88; 16], false, 16, false, None));
    let left_bytes = OUTPUT_LIMIT - CONTROL_OUTPUT_RESERVE - output.ordinary_bytes;
    let left_frames = MAX_QUEUED_OUTPUT_FRAMES - CONTROL_FRAME_RESERVE - output.ordinary_frames;
    assert!(output.push(vec![0; left_bytes], left_frames, false, None));
    assert_eq!(output.ordinary_room(), 0);
    let bytes = output.charged_bytes();
    let frames = output.charged_frames();
    assert!(output.require_encoder_update());
    assert_eq!(
        (output.charged_bytes(), output.charged_frames()),
        (bytes, frames)
    );
    let batch = output.take(usize::MAX).unwrap();
    assert_eq!(batch.wire.to_vec()[frame::HEADER_LEN], 0x20);
    output.abort();
    assert_eq!(output.drained(batch.id, 1), Err(ApiError::InvalidBatch));
}

#[test]
fn marker_completes_only_after_last_actual_byte_and_abort_rejects_late_batch() {
    let mut output = Output::new(7);
    let marker = Marker::DrainPing(*b"12345678");
    assert!(output.frame(frame::PING, 0, 0, b"12345678", true, Some(marker)));
    let first = output.take(1).unwrap();
    assert_eq!(output.drained(first.id, 1), Ok(None));
    let last = output.take(100).unwrap();
    assert_eq!(output.drained(last.id, last.wire.len() - 1), Ok(None));
    assert_eq!(output.drained(last.id, 1), Ok(Some(marker)));
    assert!(queue_data(
        &mut output,
        1,
        Bytes::copy_from_slice(b"x"),
        true,
        Some(Marker::End(reference(1)))
    ));
    let old = output.take(100).unwrap();
    assert_eq!(output.batch_streams(old.id).collect::<Vec<_>>(), [1]);
    output.abort();
    assert_eq!(output.batch_streams(old.id).count(), 0);
    assert_eq!(output.drained(old.id, 1), Err(ApiError::InvalidBatch));
    assert!(queue_data(
        &mut output,
        3,
        Bytes::copy_from_slice(b"y"),
        false,
        None
    ));
    let new = output.take(100).unwrap();
    assert_ne!(old.id, new.id);
    assert_eq!(output.drained(old.id, 1), Err(ApiError::InvalidBatch));
    let mut foreign = Output::new(8);
    assert!(queue_data(
        &mut foreign,
        3,
        Bytes::copy_from_slice(b"z"),
        false,
        None
    ));
    let other = foreign.take(100).unwrap();
    assert_eq!(output.drained(other.id, 1), Err(ApiError::WrongConnection));
    assert_eq!(output.drained(new.id, new.wire.len()), Ok(None));
}

#[test]
fn cancellation_returns_only_unsent_advertisement_tokens() {
    let history = crate::altsvc::Advertisements::default();
    let tag = history.next_id().unwrap();
    let mut output = Output::new(7);
    assert!(output.altsvc(1, b"\0\0clear", tag));
    assert_eq!(output.discard_stream(1).advertisements, vec![tag]);
    assert!(!output.pending());
    assert!(output.altsvc(3, b"\0\0clear", tag));
    let started = output.take(1).unwrap();
    assert!(output.discard_stream(3).advertisements.is_empty());
    output.drained(started.id, started.wire.len()).unwrap();
    assert!(!drain(&mut output).is_empty());
}

fn accounted(output: &Output) {
    let queues = output
        .ordinary
        .iter()
        .chain(&output.control)
        .chain(&output.ping_acks);
    let (mut bytes, mut descriptors) = queues.fold((0, 0), |(b, f), group| {
        (
            b + group.wire_len() + group.spare_bytes,
            f + group.frames + group.spare_frames,
        )
    });
    for reservation in &output.reservations {
        bytes += reservation.bytes;
        descriptors += reservation.frames;
    }
    if let Some(current) = &output.current {
        bytes += current.wire_len() - current.cursor + current.spare_bytes;
        descriptors += current.frames + current.spare_frames;
        if output.in_flight.is_none() {
            bytes += current.refill_held;
        }
    }
    if let Some(flight) = &output.in_flight {
        assert_eq!(
            flight.remaining,
            flight.segments.iter().map(|s| s.remaining).sum::<usize>()
        );
        for segment in &flight.segments {
            bytes += segment.remaining + segment.refill_held;
            descriptors += segment.frames;
        }
    }
    assert_eq!(
        (output.charged_bytes(), output.charged_frames()),
        (bytes, descriptors)
    );
    assert!(bytes <= OUTPUT_LIMIT && descriptors <= MAX_QUEUED_OUTPUT_FRAMES);
    assert_eq!(
        output.queued_data_total,
        output.ordinary.iter().map(|g| g.data_bytes).sum::<usize>()
    );
    assert_eq!(
        output.queued_data_total,
        output.queued_data.values().sum::<usize>()
    );
}

#[test]
fn zero_window_holds_accepted_data_and_one_byte_grants_split_until_end() {
    let mut output = Output::new(7);
    assert!(queue_data(
        &mut output,
        1,
        Bytes::copy_from_slice(b"abc"),
        true,
        Some(Marker::End(reference(1)))
    ));
    assert_eq!(output.queued_data_bytes(None), 3);
    assert!(!output.has_ready_with_credit(|_, _, _| 0));
    assert!(
        output
            .take_with_credit(100, &mut Wire::default(), |_, _, _| 0)
            .is_none()
    );
    for (index, byte) in b"abc".iter().enumerate() {
        let batch = output
            .take_with_credit(100, &mut Wire::default(), |id, connection, stream| {
                assert_eq!(id, 1);
                assert_eq!(connection, 3 - index);
                assert_eq!(stream, connection);
                1
            })
            .unwrap();
        let (headers, payload) = fragments(&batch.wire.to_vec());
        assert_eq!(headers.len(), 1);
        assert_eq!(payload, [*byte]);
        assert_eq!(headers[0].has(frame::END_STREAM), index == 2);
        accounted(&output);
        assert_eq!(output.drained(batch.id, batch.wire.len() - 1), Ok(None));
        accounted(&output);
        assert_eq!(
            output.drained(batch.id, 1),
            Ok(if index == 2 {
                Some(Marker::End(reference(1)))
            } else {
                None
            })
        );
        accounted(&output);
        assert_eq!(output.queued_data_bytes(Some(1)), 2 - index);
        assert!(
            output
                .take_with_credit(100, &mut Wire::default(), |_, _, _| 0)
                .is_none()
        );
    }
    assert_eq!((output.charged_bytes(), output.charged_frames()), (0, 0));
}

#[test]
fn blocked_data_holds_its_trailers_but_other_stream_and_control_progress() {
    let mut output = Output::new(7);
    assert!(queue_data(
        &mut output,
        1,
        Bytes::copy_from_slice(b"ab"),
        false,
        None
    ));
    assert!(output.section(1, &[0x82], true, 16, false, Some(Marker::End(reference(1)))));
    assert!(output.section(3, &[0x88], false, 16, false, None));
    assert!(queue_data(
        &mut output,
        3,
        Bytes::copy_from_slice(b"other"),
        true,
        Some(Marker::End(reference(3)))
    ));
    assert!(output.require_encoder_update());
    assert!(output.has_ready_with_credit(|id, _, _| if id == 1 { 0 } else { usize::MAX }));
    let head = output
        .take_with_credit(100, &mut Wire::default(), |id, _, _| {
            if id == 1 { 0 } else { usize::MAX }
        })
        .unwrap();
    let (headers, block) = fragments(&head.wire.to_vec());
    assert_eq!(
        headers
            .iter()
            .map(|h| (h.kind, h.stream_id))
            .collect::<Vec<_>>(),
        [(frame::HEADERS, 3), (frame::DATA, 3)]
    );
    assert_eq!(block, b"\x20\x88other");
    output.drained(head.id, head.wire.len()).unwrap();
    assert!(!output.has_ready_with_credit(|_, _, _| 0));
    let a = output
        .take_with_credit(100, &mut Wire::default(), |_, _, _| 1)
        .unwrap();
    assert_eq!(fragments(&a.wire.to_vec()).1, b"a");
    assert!(output.frame(frame::PING, frame::ACK, 0, b"12345678", true, None));
    output.drained(a.id, a.wire.len()).unwrap();
    let rest = output
        .take_with_credit(100, &mut Wire::default(), |_, _, _| 1)
        .unwrap();
    let (headers, block) = fragments(&rest.wire.to_vec());
    assert_eq!(
        headers.iter().map(|h| h.kind).collect::<Vec<_>>(),
        [frame::PING, frame::DATA, frame::HEADERS]
    );
    assert_eq!(headers[2].stream_id, 1);
    assert!(headers[2].has(frame::END_STREAM));
    assert_eq!(
        block, b"12345678b\x82",
        "table reset was already sent on stream 3"
    );
    output.drained(rest.id, rest.wire.len()).unwrap();
    accounted(&output);
    assert!(!output.pending());
}

#[test]
fn split_reserve_survives_full_byte_descriptor_pools_and_one_byte_writes() {
    let mut output = Output::new(7);
    assert!(queue_data(
        &mut output,
        1,
        Bytes::copy_from_slice(b"abc"),
        true,
        Some(Marker::End(reference(1)))
    ));
    let remaining_bytes = OUTPUT_LIMIT - CONTROL_OUTPUT_RESERVE - output.ordinary_bytes;
    let remaining_frames =
        MAX_QUEUED_OUTPUT_FRAMES - CONTROL_FRAME_RESERVE - output.ordinary_frames;
    assert!(output.push(vec![0; remaining_bytes], remaining_frames, false, None));
    let reservation = output
        .reserve_control(CONTROL_OUTPUT_RESERVE, CONTROL_FRAME_RESERVE)
        .unwrap();
    assert_eq!(
        (output.charged_bytes(), output.charged_frames()),
        (OUTPUT_LIMIT, MAX_QUEUED_OUTPUT_FRAMES)
    );
    for expected in b"abc" {
        let before = output.charged_bytes();
        let mut wire = Vec::new();
        for _ in 0..frame::HEADER_LEN + 1 {
            let part = output
                .take_with_credit(1, &mut Wire::default(), |_, _, _| 1)
                .unwrap();
            wire.extend_from_slice(&part.wire.to_vec());
            output.drained(part.id, 1).unwrap();
            accounted(&output);
        }
        assert_eq!(fragments(&wire).1, [*expected]);
        assert!(output.charged_bytes() < before);
        assert!(output.charged_frames() <= MAX_QUEUED_OUTPUT_FRAMES);
    }
    output.release_control(reservation).unwrap();
    drain(&mut output);
    accounted(&output);
    assert_eq!((output.charged_bytes(), output.charged_frames()), (0, 0));
}

#[test]
fn cancelling_a_split_suffix_returns_only_its_payload_and_no_end_marker() {
    let mut output = Output::new(7);
    assert!(queue_data(
        &mut output,
        1,
        Bytes::copy_from_slice(b"abc"),
        true,
        Some(Marker::End(reference(1)))
    ));
    let first = output
        .take_with_credit(1, &mut Wire::default(), |_, _, _| 1)
        .unwrap();
    let discarded = output.discard_stream(1);
    assert_eq!(discarded.data_bytes, 2);
    assert_eq!(output.queued_data_bytes(None), 0);
    accounted(&output);
    output.drained(first.id, 1).unwrap();
    accounted(&output);
    // A started frame finishes despite later zero credit. Its discarded
    // suffix receives no new reservation and never completes END_STREAM.
    let rest = output
        .take_with_credit(100, &mut Wire::default(), |_, _, _| 0)
        .unwrap();
    assert_eq!(output.drained(rest.id, rest.wire.len()), Ok(None));
    accounted(&output);
    assert!(!output.pending());
    assert_eq!((output.charged_bytes(), output.charged_frames()), (0, 0));
}

#[test]
fn started_end_frame_is_atomic_across_zero_credit_and_short_batches() {
    let mut output = Output::new(7);
    let s = reference(1);
    assert!(queue_data(
        &mut output,
        1,
        Bytes::copy_from_slice(b"abc"),
        true,
        Some(Marker::End(s))
    ));
    assert!(!output.has_started_end(s));
    let first = output
        .take_with_credit(1, &mut Wire::default(), |_, _, _| 3)
        .unwrap();
    assert!(output.has_started_end(s));
    assert!(output.has_ready_with_credit(|_, _, _| 0));
    assert_eq!(output.queued_data_bytes(Some(1)), 0);
    accounted(&output);
    output.drained(first.id, 1).unwrap();
    assert!(output.has_started_end(s));
    let rest = output
        .take_with_credit(100, &mut Wire::default(), |_, _, _| 0)
        .unwrap();
    assert!(output.has_started_end(s));
    let mut wire = first.wire.to_vec();
    wire.extend_from_slice(&rest.wire.to_vec());
    let (headers, body) = fragments(&wire);
    assert_eq!((headers.len(), headers[0].length), (1, 3));
    assert!(headers[0].has(frame::END_STREAM));
    assert_eq!(body, b"abc");
    assert_eq!(
        output.drained(rest.id, rest.wire.len()),
        Ok(Some(Marker::End(s)))
    );
    assert!(!output.has_started_end(s));
    assert!(!output.pending());
    accounted(&output);
}

#[test]
fn per_stream_pending_includes_flow_wait_control_and_retained_transport_prefix() {
    let mut output = Output::new(7);
    assert!(queue_data(
        &mut output,
        1,
        Bytes::copy_from_slice(b"abc"),
        true,
        Some(Marker::End(reference(1)))
    ));
    assert!(output.frame(frame::RST_STREAM, 0, 3, &[0; 4], true, None));
    assert!(output.stream_pending(1));
    assert!(output.stream_pending(3));
    assert!(!output.stream_pending(5));
    let first = output
        .take_with_credit(1, &mut Wire::default(), |_, _, _| 0)
        .unwrap();
    assert_eq!(output.batch_streams(first.id).collect::<Vec<_>>(), [3]);
    assert!(output.stream_pending(3));
    output.drained(first.id, 1).unwrap();
    assert!(output.stream_pending(3), "current control suffix remains");
    let rest = output
        .take_with_credit(100, &mut Wire::default(), |_, _, _| 0)
        .unwrap();
    assert!(
        output.stream_pending(3),
        "in-flight control still owns bytes"
    );
    output.drained(rest.id, rest.wire.len()).unwrap();
    assert!(!output.stream_pending(3));
    assert!(!output.has_ready_with_credit(|_, _, _| 0));
    assert!(output.stream_pending(1), "flow wait keeps accepted output");
    let first = output
        .take_with_credit(1, &mut Wire::default(), |_, _, _| 1)
        .unwrap();
    assert_eq!(output.discard_stream(1).data_bytes, 2);
    assert!(output.stream_pending(1), "reset preserves started frame");
    output.drained(first.id, 1).unwrap();
    assert!(output.stream_pending(1), "current DATA prefix remains");
    let rest = output
        .take_with_credit(100, &mut Wire::default(), |_, _, _| 0)
        .unwrap();
    assert!(output.stream_pending(1), "in-flight DATA owns final bytes");
    output.drained(rest.id, rest.wire.len()).unwrap();
    assert!(!output.stream_pending(1));
    assert!(!output.pending());
    accounted(&output);
}

#[test]
fn one_batch_gathers_responses_and_completes_each_marker_at_its_own_last_byte() {
    let mut output = Output::new(7);
    let ids = [1, 3, 5];
    for id in ids {
        assert!(output.section(id, &[0x88; 4], false, 16, false, None));
        assert!(queue_data(
            &mut output,
            id,
            Bytes::copy_from_slice(b"body"),
            true,
            Some(Marker::End(reference(id)))
        ));
    }
    let batch = output.take(usize::MAX).unwrap();
    assert_eq!(fragments(&batch.wire.to_vec()).0.len(), 6);
    assert_eq!(
        output.batch_streams(batch.id).collect::<Vec<_>>(),
        [1, 1, 3, 3, 5, 5]
    );
    let response = batch.wire.len() / ids.len();
    for (index, id) in ids.into_iter().enumerate() {
        assert!(output.has_started_end(reference(id)));
        assert_eq!(output.drained(batch.id, response - 1), Ok(None));
        accounted(&output);
        assert!(output.stream_pending(id));
        assert_eq!(
            output.drained(batch.id, 1),
            Ok(Some(Marker::End(reference(id))))
        );
        accounted(&output);
        assert!(!output.stream_pending(id));
        assert_eq!(output.batch_streams(batch.id).count(), 4 - 2 * index);
    }
    assert_eq!((output.charged_bytes(), output.charged_frames()), (0, 0));
    assert!(!output.pending());
}

#[test]
fn one_drain_spanning_segments_reports_every_stream_and_marker_in_order() {
    let mut output = Output::new(7);
    for id in [1, 3] {
        assert!(queue_data(
            &mut output,
            id,
            Bytes::copy_from_slice(b"x"),
            true,
            Some(Marker::End(reference(id)))
        ));
    }
    let batch = output.take(usize::MAX).unwrap();
    let mut left = batch.wire.len();
    output.check_drain(batch.id, left).unwrap();
    let parts: Vec<_> = std::iter::from_fn(|| output.drain_next(&mut left)).collect();
    assert_eq!(
        parts,
        [1, 3].map(|id| Drained {
            stream_id: Some(id),
            marker: Some(Marker::End(reference(id))),
            data_sent: true,
        })
    );
    assert_eq!(left, 0);
    assert!(!output.pending());
}

#[test]
fn a_batch_limit_inside_a_later_group_continues_that_group_first() {
    let mut output = Output::new(7);
    assert!(queue_data(
        &mut output,
        1,
        Bytes::copy_from_slice(b"one"),
        false,
        None
    ));
    assert!(queue_data(
        &mut output,
        3,
        Bytes::copy_from_slice(b"three"),
        true,
        Some(Marker::End(reference(3)))
    ));
    let first = output.take(frame::HEADER_LEN + 3 + 5).unwrap();
    assert_eq!(first.wire.len(), frame::HEADER_LEN + 3 + 5);
    accounted(&output);
    // The started frame of stream 3 outlives its reset; an ACK follows it.
    assert_eq!(output.discard_stream(3).data_bytes, 0);
    assert!(output.frame(frame::PING, frame::ACK, 0, b"12345678", true, None));
    assert_eq!(output.drained(first.id, first.wire.len()), Ok(None));
    accounted(&output);
    let rest = output.take(usize::MAX).unwrap();
    let wire = [first.wire.to_vec(), rest.wire.to_vec()].concat();
    let (headers, payload) = fragments(&wire);
    assert_eq!(headers[2].kind, frame::PING);
    assert_eq!(payload, b"onethree12345678");
    let length = wire.len() - (frame::HEADER_LEN + 3 + 5);
    assert_eq!(
        output.drained(rest.id, length),
        Ok(Some(Marker::End(reference(3))))
    );
    assert_eq!((output.charged_bytes(), output.charged_frames()), (0, 0));
}

#[test]
fn a_credit_split_ends_the_batch_until_its_prefix_returns_the_reserve() {
    let mut output = Output::new(7);
    assert!(queue_data(
        &mut output,
        1,
        Bytes::copy_from_slice(b"abc"),
        false,
        None
    ));
    assert!(queue_data(
        &mut output,
        3,
        Bytes::copy_from_slice(b"other"),
        false,
        None
    ));
    let first = output
        .take_with_credit(100, &mut Wire::default(), |id, _, _| {
            if id == 1 { 2 } else { usize::MAX }
        })
        .unwrap();
    assert_eq!(fragments(&first.wire.to_vec()).1, b"ab");
    accounted(&output);
    output.drained(first.id, first.wire.len()).unwrap();
    accounted(&output);
    let rest = output.take(usize::MAX).unwrap();
    assert_eq!(fragments(&rest.wire.to_vec()).1, b"cother");
    output.drained(rest.id, rest.wire.len()).unwrap();
    assert_eq!((output.charged_bytes(), output.charged_frames()), (0, 0));
}

#[test]
fn shared_content_is_split_and_gathered_exactly_then_released() {
    let content: Vec<u8> = (0..10_000u32).map(|n| (n % 251) as u8).collect();
    for size in [SHARED_PAYLOAD_MIN - 1, SHARED_PAYLOAD_MIN, content.len()] {
        for first in [1, size / 2, size - 1, size] {
            let source = Bytes::copy_from_slice(&content[..size]);
            let mut output = Output::new(1);
            assert!(queue_data(&mut output, 1, source.clone(), true, None));
            assert_eq!(output.charged_bytes, size + 2 * frame::HEADER_LEN);
            let mut credit = first;
            let mut wire = Vec::new();
            loop {
                // A batch boundary may fall inside the header or the content.
                let Some(batch) =
                    output.take_with_credit(701, &mut Wire::default(), |_, _, _| credit)
                else {
                    if credit == size {
                        break;
                    }
                    credit = size;
                    continue;
                };
                if wire.is_empty() && first != size {
                    credit = 0;
                }
                wire.extend_from_slice(&batch.wire.to_vec());
                output.drained(batch.id, batch.wire.len()).unwrap();
            }
            let (headers, payload) = fragments(&wire);
            assert_eq!(headers.len(), if first == size { 1 } else { 2 });
            assert_eq!(headers.last().unwrap().flags, frame::END_STREAM);
            assert_eq!(payload, &content[..size]);
            assert_eq!(output.charged_bytes, 0);
            assert!(source.is_unique(), "a sent frame kept its content");
        }
    }
}

#[test]
fn a_host_buffer_is_taken_only_with_a_batch() {
    let mut output = Output::new(1);
    let mut spare = Wire::default();
    spare.reserve(4096);
    let all = |_: u32, _: usize, _: usize| usize::MAX;
    assert!(output.take_with_credit(100, &mut spare, all).is_none());
    assert_eq!(spare.capacity(), 4096);
    assert!(output.push(vec![7; 20], 1, false, None));
    let batch = output.take_with_credit(100, &mut spare, all).unwrap();
    assert_eq!(batch.wire.to_vec(), [7; 20]);
    assert_eq!((batch.wire.capacity(), spare.capacity()), (4096, 0));
}

/// xorshift64*: the same cases in every run.
struct Random(u64);

impl Random {
    fn below(&mut self, count: usize) -> usize {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        (self.0.wrapping_mul(0x2545_f491_4f6c_dd1d) % count as u64) as usize
    }
}

#[test]
fn a_batch_takes_what_a_search_from_the_front_for_each_group_would_find() {
    const STREAMS: usize = 5;
    let mut random = Random(7);
    let mut behind_blocked = 0;
    for _ in 0..3000 {
        let mut output = Output::new(7);
        // Each group as its stream and length: a section or, unless empty, DATA.
        let mut queue = Vec::new();
        for _ in 0..random.below(24) {
            let stream = random.below(STREAMS);
            let length = random.below(6);
            let id = 2 * stream as u32 + 1;
            if length == 0 {
                assert!(output.section(id, &[0x88], false, 16, false, None));
            } else {
                let content = Bytes::from(vec![id as u8; length]);
                assert!(queue_data(&mut output, id, content, false, None));
            }
            queue.push((stream, length));
        }
        let mut windows = [(); STREAMS].map(|()| random.below(12));
        let mut connection = random.below(40);
        let (stream_windows, connection_window) = (windows, connection);
        let queued = output.queued_data.clone();
        let total = output.queued_data_total;

        let mut expected = Vec::new();
        loop {
            let mut blocked = Vec::new();
            let next = queue.iter().position(|&(stream, length)| {
                if length != 0 && windows[stream].min(connection) == 0 {
                    blocked.push(stream);
                }
                !blocked.contains(&stream)
            });
            let Some(at) = next else { break };
            behind_blocked += usize::from(at != 0);
            let (stream, length) = queue.remove(at);
            let sent = length.min(windows[stream]).min(connection);
            windows[stream] -= sent;
            connection -= sent;
            let kind = if length == 0 {
                frame::HEADERS
            } else {
                frame::DATA
            };
            expected.push((kind, 2 * stream as u32 + 1, sent.max(1)));
            if sent != length {
                queue.insert(at, (stream, length - sent));
                break;
            }
        }

        // What the peer's windows allow, as `Connection::wire_credit` has it.
        let batch = output.take_with_credit(usize::MAX, &mut Wire::default(), |id, all, own| {
            let stream = stream_windows[(id / 2) as usize]
                - (queued[&id] - own).min(stream_windows[(id / 2) as usize]);
            stream.min(connection_window - (total - all).min(connection_window))
        });
        let wire = batch.map_or(Vec::new(), |batch| batch.wire.to_vec());
        let (headers, _) = fragments(&wire);
        let sent: Vec<_> = headers
            .iter()
            .map(|h| (h.kind, h.stream_id, h.length))
            .collect();
        assert_eq!(sent, expected);
        let left: Vec<_> = output
            .ordinary
            .iter()
            .map(|group| (group.stream_id.unwrap() as usize / 2, group.data_bytes))
            .collect();
        assert_eq!(left, queue);
        accounted(&output);
    }
    assert!(behind_blocked > 1000, "{behind_blocked}");
}

#[test]
fn one_byte_windows_copy_the_rest_of_a_frame_at_most_once() {
    let mut output = Output::new(7);
    let next = |output: &mut Output| {
        let batch = output
            .take_with_credit(100, &mut Wire::default(), |_, _, _| 1)
            .unwrap();
        let (_, payload) = fragments(&batch.wire.to_vec());
        output.drained(batch.id, batch.wire.len()).unwrap();
        payload
    };
    // Large enough to share the producer's buffer, until some of it is sent.
    let content: Vec<u8> = (0..SHARED_PAYLOAD_MIN + 2)
        .map(|n| (n % 251) as u8)
        .collect();
    let source = Bytes::copy_from_slice(&content);
    assert!(queue_data(&mut output, 1, source.clone(), true, None));
    let mut storage = source.as_ptr();
    for (index, &byte) in content.iter().enumerate().take(20) {
        assert_eq!(next(&mut output), [byte]);
        let rest = &output.ordinary[0].payload;
        assert_eq!(rest, &content[index + 1..]);
        let shared = rest.len() >= SHARED_PAYLOAD_MIN;
        assert_eq!(source.is_unique(), !shared);
        if source.is_unique() && storage == source.as_ptr() {
            storage = rest.as_ptr().wrapping_sub(index + 1);
        }
        assert_eq!(rest.as_ptr(), storage.wrapping_add(index + 1));
        accounted(&output);
    }
    output.discard_stream(1);
    // A small frame was copied when it was queued, and is not again.
    assert!(queue_data(&mut output, 3, source.slice(..100), true, None));
    let storage = output.ordinary[0]
        .bytes
        .as_ptr()
        .wrapping_add(frame::HEADER_LEN);
    for (index, &byte) in content.iter().enumerate().take(99) {
        assert_eq!(next(&mut output), [byte]);
        assert_eq!(
            output.ordinary[0].payload.as_ptr(),
            storage.wrapping_add(index + 1)
        );
        accounted(&output);
    }
    assert_eq!(next(&mut output), [content[99]]);
    assert!(!output.pending());
}
