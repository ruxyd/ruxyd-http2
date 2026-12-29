//! The first bytes of a connection.
use super::*;

#[test]
fn complete_preface_and_request_accept_every_boundary_split() {
    let wire = [preface(), head(1, true, None)].concat();
    let now = Instant::now();
    for split in 0..=wire.len() {
        let mut connection = Connection::new(Config::default(), 1, now).unwrap();
        let mut host = Recorder::default();
        let first = connection.receive(&wire[..split], false, now, Budget::default(), &mut host);
        assert_eq!(first.consumed, split);
        let rest = connection.receive(&wire[split..], false, now, Budget::default(), &mut host);
        assert_eq!(rest.consumed, wire.len() - split);
        assert_eq!(connection.error(), None, "split {split}");
        assert_eq!(host.requests.len(), 1);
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
            &frame(frame::PING, 0, 0, b"12345678"),
        ]
        .concat(),
    ] {
        let mut connection = Connection::new(Config::default(), 1, now).unwrap();
        connection.receive(
            &wire,
            false,
            now,
            Budget::default(),
            &mut Recorder::default(),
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
        &mut Recorder::default(),
    );
    assert_eq!(result.consumed, wire.len());
    assert_eq!(connection.error().unwrap().code, ErrorCode::FrameSizeError);
}
