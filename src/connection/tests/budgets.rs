//! The work of one call, and of a peer that makes no progress.
use super::*;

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
    let mut host = Recorder::default();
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

#[test]
fn repeated_ping_acknowledgements_cannot_reset_the_no_progress_budget() {
    let now = Instant::now();
    let mut connection = Connection::new(Config::default(), 1, now).unwrap();
    let mut host = Recorder::default();
    feed(&mut connection, &preface(), now, &mut host);
    drain(&mut connection, now);
    for _ in 0..MAX_NO_PROGRESS_FRAMES {
        feed(
            &mut connection,
            &frame(frame::PING, 0, 0, b"abcdefgh"),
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

/// Otherwise one octet in a thousand frames would pay for all of them.
#[test]
fn content_pays_back_as_many_frames_as_it_has_octets() {
    let now = Instant::now();
    let (mut connection, mut host) = setup(Config::default(), now);
    feed(&mut connection, &head(1, false, None), now, &mut host);
    let ping = frame(frame::PING, 0, 0, b"abcdefgh");
    for (content, left) in [(1, 99), (40, 60), (500, 0)] {
        let before = connection.no_progress;
        for _ in before..100 {
            feed(&mut connection, &ping, now, &mut host);
            drain(&mut connection, now);
        }
        let data = frame(frame::DATA, 0, 1, &vec![b'x'; content]);
        feed(&mut connection, &data, now, &mut host);
        assert_eq!(connection.no_progress, left);
    }
    // Neither does a setting that goes back and forth.
    for value in [1u8, 2, 1, 2] {
        let before = connection.no_progress;
        let setting = frame(frame::SETTINGS, 0, 0, &[0, 3, 0, 0, 0, value]);
        feed(&mut connection, &setting, now, &mut host);
        drain(&mut connection, now);
        assert_eq!(connection.no_progress, before + 1);
    }
}

#[test]
fn control_saturation_holds_a_ping_until_its_ack_can_be_reserved() {
    let now = Instant::now();
    let mut connection = Connection::new(Config::default(), 1, now).unwrap();
    let mut host = Recorder::default();
    feed(&mut connection, &preface(), now, &mut host);
    drain(&mut connection, now);
    while connection
        .output
        .frame(frame::PING, frame::ACK, 0, b"abcdefgh", true, None)
    {}
    let ping = frame(frame::PING, 0, 0, b"12345678");
    let result = connection.receive(&ping, false, now, Budget::default(), &mut host);
    assert_eq!(result.stop, ReceiveStop::OutputBlocked);
    assert_eq!(result.consumed, frame::HEADER_LEN);
    let old_budget = connection.no_progress;
    drain(&mut connection, now);
    feed(&mut connection, &ping[result.consumed..], now, &mut host);
    assert_eq!(connection.no_progress, old_budget + 1);
    assert!(drain(&mut connection, now).ends_with(&frame(frame::PING, frame::ACK, 0, b"12345678")));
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
