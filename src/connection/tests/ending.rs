//! How a connection ends.
use super::*;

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
        let mut host = Recorder::default();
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
