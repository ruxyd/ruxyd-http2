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
    for (kind, stream_id, length, code) in [
        (
            frame::DATA,
            1,
            MAX_RECEIVED_FRAME + 1,
            ErrorCode::FrameSizeError,
        ),
        // Nothing sensible needs so many settings, and they are kept.
        (
            frame::SETTINGS,
            0,
            frame::DEFAULT_MAX_FRAME_SIZE + 2,
            ErrorCode::EnhanceYourCalm,
        ),
    ] {
        let mut connection = Connection::new(Config::default(), 1, now).unwrap();
        let mut wire = preface();
        wire.extend_from_slice(
            &Header {
                length,
                kind,
                flags: 0,
                stream_id,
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
        assert_eq!(connection.error().unwrap().code, code);
    }
}

#[test]
fn the_first_settings_tell_the_largest_frame() {
    let mut connection = Connection::new(Config::default(), 1, Instant::now()).unwrap();
    let sent = drain(&mut connection, Instant::now());
    let length = usize::from(sent[2]);
    let largest = sent[frame::HEADER_LEN..][..length]
        .chunks(crate::settings::SETTING_LEN)
        .find(|setting| setting[..2] == crate::settings::MAX_FRAME_SIZE_SETTING.to_be_bytes())
        .unwrap();
    assert_eq!(largest[2..], (MAX_RECEIVED_FRAME as u32).to_be_bytes());
}
