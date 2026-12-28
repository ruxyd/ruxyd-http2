//! Independent RFC9113 wire/error-scope table. Literal frame type/error
//! numbers deliberately do not use the parser's constants as the oracle.
use ruxyd_http2::{
    Admitted, ApiError, BodyAction, Budget, Connection, Field, Fields, Head, Host, ReceiveStop,
    SendResult, StreamRef, limits::Config,
};
use std::time::{Duration, Instant};

#[derive(Default)]
struct App {
    requests: usize,
    last: Option<StreamRef>,
    marker: Option<Vec<u8>>,
    body: Vec<u8>,
}
impl Host for App {
    type Work = ();
    fn protocol_response(&mut self, _: StreamRef, _: u16, _: bool) {}
    fn request(&mut self, s: StreamRef, head: &Head, _: bool) -> Admitted<()> {
        self.requests += 1;
        self.last = Some(s);
        self.marker = head.field(b"x-late").map(|value| value.to_vec());
        Admitted::Accept(())
    }
    fn data(&mut self, _: StreamRef, _: &mut (), content: &[u8]) -> BodyAction {
        self.body.extend_from_slice(content);
        BodyAction::Accepted
    }
    fn end(&mut self, _: StreamRef, _: &mut (), _: Option<&Fields>) -> BodyAction {
        BodyAction::Accepted
    }
}
fn frame(kind: u8, flags: u8, id: u32, payload: &[u8]) -> Vec<u8> {
    let n = payload.len();
    let mut wire = vec![(n >> 16) as u8, (n >> 8) as u8, n as u8, kind, flags];
    wire.extend_from_slice(&id.to_be_bytes());
    wire.extend_from_slice(payload);
    wire
}
fn drain(c: &mut Connection<()>, now: Instant) -> Vec<u8> {
    let mut wire = Vec::new();
    while let Some(batch) = c.take_output(1024) {
        wire.extend_from_slice(&batch.wire.to_vec());
        c.output_drained(batch.id, batch.wire.len(), now).unwrap();
    }
    wire
}
fn receive(c: &mut Connection<()>, app: &mut App, wire: &[u8], now: Instant) -> Vec<u8> {
    let mut at = 0;
    let mut output = Vec::new();
    for _ in 0..128 {
        let result = c.receive(&wire[at..], false, now, Budget::default(), app);
        assert!(result.consumed <= wire.len() - at);
        at += result.consumed;
        match result.stop {
            ReceiveStop::NeedInput => {
                assert_eq!(at, wire.len());
                return output;
            }
            ReceiveStop::Closing => return output,
            ReceiveStop::BudgetExhausted => {}
            ReceiveStop::OutputBlocked => {
                output.extend(drain(c, now));
            }
        }
    }
    panic!("bounded fixture made no progress");
}
#[derive(Clone, Copy, Debug)]
enum State {
    Idle,
    Open,
    HalfRemote,
    HalfLocal,
    Closed,
    LocalReset,
    PeerReset,
}
fn setup(state: State) -> (Connection<()>, App, Instant) {
    let now = Instant::now();
    let mut c = Connection::new(Config::default(), 1, now).unwrap();
    let mut app = App::default();
    let mut start = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".to_vec();
    start.extend(frame(4, 0, 0, &[]));
    receive(&mut c, &mut app, &start, now);
    drain(&mut c, now);
    if matches!(state, State::Idle) {
        return (c, app, now);
    }
    let end = matches!(state, State::HalfRemote | State::Closed);
    receive(
        &mut c,
        &mut app,
        &frame(1, 4 | u8::from(end), 1, b"\x82\x86\x84\x01\x09localhost"),
        now,
    );
    let s = app.last.unwrap();
    if matches!(state, State::HalfLocal | State::Closed) {
        assert_eq!(
            c.try_send_headers(s, &[Field::new(b":status", b"200")], true),
            Ok(SendResult::Accepted)
        );
        drain(&mut c, now);
    }
    if matches!(state, State::LocalReset) {
        assert_eq!(
            c.reset(s, ruxyd_http2::ErrorCode::Cancel),
            SendResult::Accepted
        );
        drain(&mut c, now);
    }
    if matches!(state, State::PeerReset) {
        receive(&mut c, &mut app, &frame(3, 0, 1, &8u32.to_be_bytes()), now);
    }
    while c.take_closed().is_some() {}
    (c, app, now)
}
fn frames(mut wire: &[u8]) -> Vec<(u8, u32, &[u8])> {
    let mut result = Vec::new();
    while !wire.is_empty() {
        assert!(wire.len() >= 9);
        let n = ((wire[0] as usize) << 16) | ((wire[1] as usize) << 8) | wire[2] as usize;
        assert!(wire.len() >= n + 9);
        result.push((
            wire[3],
            u32::from_be_bytes(wire[5..9].try_into().unwrap()),
            &wire[9..9 + n],
        ));
        wire = &wire[n + 9..];
    }
    result
}
fn resets(wire: &[u8]) -> Vec<(u32, u32)> {
    frames(wire)
        .into_iter()
        .filter(|&(kind, _, _)| kind == 3)
        .map(|(_, stream, payload)| {
            assert_eq!(payload.len(), 4);
            (stream, u32::from_be_bytes(payload.try_into().unwrap()))
        })
        .collect()
}

#[derive(Clone, Copy, Debug)]
enum Expected {
    Ok,
    Connection(u32),
    Reset(u32),
}
struct Case {
    name: &'static str,
    state: State,
    wire: Vec<u8>,
    expected: Expected,
}
fn row(
    name: &'static str,
    state: State,
    kind: u8,
    id: u32,
    payload: &[u8],
    expected: Expected,
) -> Case {
    Case {
        name,
        state,
        wire: frame(kind, if kind == 1 { 4 } else { 0 }, id, payload),
        expected,
    }
}

#[test]
fn rfc9113_envelope_and_stream_state_error_scopes() {
    use Expected::{Connection as ConnError, Ok as Allowed, Reset};
    use State::*;
    let cases = [
        row("5.1 idle DATA", Idle, 0, 1, b"x", ConnError(1)),
        row("5.1 idle RST", Idle, 3, 1, &[0; 4], ConnError(1)),
        row(
            "5.1 idle WINDOW_UPDATE",
            Idle,
            8,
            1,
            &[0, 0, 0, 1],
            ConnError(1),
        ),
        row("5.1.1 even client HEADERS", Idle, 1, 2, &[], ConnError(1)),
        row("6.2 HEADERS stream zero", Idle, 1, 0, &[], ConnError(1)),
        row(
            "6.3 PRIORITY stream zero",
            Idle,
            2,
            0,
            &[0; 5],
            ConnError(1),
        ),
        row(
            "6.3 idle PRIORITY length",
            Idle,
            2,
            1,
            &[0; 4],
            ConnError(6),
        ),
        row("6.3 open PRIORITY length", Open, 2, 1, &[0; 4], Reset(6)),
        row(
            "6.3 PRIORITY self dependency",
            Idle,
            2,
            1,
            &[0, 0, 0, 1, 0],
            Allowed,
        ),
        row("6.4 RST length", Open, 3, 1, &[0; 3], ConnError(6)),
        row("6.5 SETTINGS stream", Idle, 4, 1, &[], ConnError(1)),
        row("6.5 SETTINGS alignment", Idle, 4, 0, &[0], ConnError(6)),
        row(
            "6.5.2 INITIAL_WINDOW_SIZE range",
            Idle,
            4,
            0,
            &[0, 4, 0x80, 0, 0, 0],
            ConnError(3),
        ),
        row(
            "6.5.2 MAX_FRAME_SIZE range",
            Idle,
            4,
            0,
            &[0, 5, 0, 0, 0x3f, 0xff],
            ConnError(1),
        ),
        row(
            "6.5.2 ENABLE_PUSH range",
            Idle,
            4,
            0,
            &[0, 2, 0, 0, 0, 2],
            ConnError(1),
        ),
        row(
            "6.5.2 unknown setting",
            Idle,
            4,
            0,
            &[0xfa, 0xfa, 0, 0, 0, 1],
            Allowed,
        ),
        row("6.7 PING stream", Idle, 6, 1, &[0; 8], ConnError(1)),
        row("6.7 PING length", Idle, 6, 0, &[0; 7], ConnError(6)),
        row("6.8 GOAWAY stream", Idle, 7, 1, &[0; 8], ConnError(1)),
        row("6.8 GOAWAY length", Idle, 7, 0, &[0; 7], ConnError(6)),
        row(
            "6.9 zero connection increment",
            Open,
            8,
            0,
            &[0; 4],
            ConnError(1),
        ),
        row(
            "6.9 connection overflow",
            Open,
            8,
            0,
            &[0x7f, 0xff, 0xff, 0xff],
            ConnError(3),
        ),
        row("6.9 zero stream increment", Open, 8, 1, &[0; 4], Reset(1)),
        row(
            "6.9 stream overflow",
            Open,
            8,
            1,
            &[0x7f, 0xff, 0xff, 0xff],
            Reset(3),
        ),
        row("5.1 half remote DATA", HalfRemote, 0, 1, b"x", Reset(5)),
        row("5.1 half local DATA", HalfLocal, 0, 1, b"x", Allowed),
        row(
            "5.1 half local WINDOW_UPDATE",
            HalfLocal,
            8,
            1,
            &[0, 0, 0, 1],
            Allowed,
        ),
        row(
            "5.1 closed normal minimal DATA",
            Closed,
            0,
            1,
            b"x",
            Allowed,
        ),
        row(
            "5.1 closed local reset minimal DATA",
            LocalReset,
            0,
            1,
            b"x",
            Allowed,
        ),
        row(
            "5.1 closed peer reset minimal DATA",
            PeerReset,
            0,
            1,
            b"x",
            Allowed,
        ),
        row("5.5 unknown frame on idle", Idle, 0xf0, 1, &[], Allowed),
        row(
            "6.10 unexpected CONTINUATION",
            Idle,
            9,
            1,
            &[],
            ConnError(1),
        ),
    ];
    for case in cases {
        let (mut c, mut app, now) = setup(case.state);
        let mut wire = receive(&mut c, &mut app, &case.wire, now);
        wire.extend(drain(&mut c, now));
        let error = c.error().map(|e| e.code as u32);
        match case.expected {
            Allowed => {
                assert_eq!(error, None, "{}", case.name);
                assert!(resets(&wire).is_empty(), "{}", case.name);
            }
            ConnError(code) => {
                assert_eq!(error, Some(code), "{}", case.name);
                let (_, stream, payload) = frames(&wire)
                    .into_iter()
                    .find(|&(kind, _, _)| kind == 7)
                    .unwrap_or_else(|| panic!("{}: no wire GOAWAY", case.name));
                assert_eq!(stream, 0, "{}", case.name);
                assert!(payload.len() >= 8, "{}", case.name);
                assert_eq!(
                    u32::from_be_bytes(payload[4..8].try_into().unwrap()),
                    code,
                    "{}",
                    case.name
                );
            }
            Reset(code) => {
                assert_eq!(error, None, "{}", case.name);
                assert!(resets(&wire).contains(&(1, code)), "{}", case.name);
            }
        }
    }
}

#[test]
fn closed_headers_update_hpack_without_routing_the_closed_stream_again() {
    for state in [State::Closed, State::LocalReset, State::PeerReset] {
        let (mut c, mut app, now) = setup(state);
        assert_eq!(app.requests, 1);
        // A fully valid late request inserts x-late: one as dynamic index
        // 62. :authority uses a non-indexing literal, so it adds no entry.
        let late = frame(
            1,
            5,
            1,
            b"\x82\x86\x84\x01\x09localhost\x40\x06x-late\x03one",
        );
        receive(&mut c, &mut app, &late, now);
        assert_eq!(c.error(), None, "{state:?}");
        assert_eq!(app.requests, 1, "late HEADERS rerouted {state:?}");
        let next = frame(1, 5, 3, b"\x82\x86\x84\x01\x09localhost\xbe");
        receive(&mut c, &mut app, &next, now);
        assert_eq!(c.error(), None, "{state:?}: dynamic table lost sync");
        assert_eq!(app.requests, 2, "{state:?}");
        assert_eq!(app.marker.as_deref(), Some(b"one".as_slice()), "{state:?}");
    }
}

#[test]
fn padded_data_exposes_only_content_credit_and_rejects_duplicate_release() {
    let (mut c, mut app, now) = setup(State::Open);
    let stream = app.last.unwrap();
    // Seven flow-controlled octets: one Pad Length, three content, three
    // padding. Only the three content bytes require the host's release.
    receive(&mut c, &mut app, &frame(0, 8, 1, b"\x03abc\0\0\0"), now);
    assert_eq!(c.error(), None);
    assert_eq!(app.body, b"abc");
    assert_eq!(c.receiving_credit(stream), Some(3));
    assert_eq!(c.release(stream, 4), Err(ApiError::OverRelease));
    assert_eq!(c.receiving_credit(stream), Some(3));
    assert_eq!(c.release(stream, 3), Ok(()));
    assert_eq!(c.receiving_credit(stream), Some(0));
    assert_eq!(c.release(stream, 3), Err(ApiError::OverRelease));
    receive(&mut c, &mut app, &frame(0, 8, 1, b"\x04\0\0\0\0"), now);
    assert_eq!(app.body, b"abc", "padding was delivered to the host");
    assert_eq!(c.receiving_credit(stream), Some(0));
    assert_eq!(c.release(stream, 1), Err(ApiError::OverRelease));
    receive(&mut c, &mut app, &frame(3, 0, 1, &8u32.to_be_bytes()), now);
    assert_eq!(c.receiving_credit(stream), None);
    assert_eq!(c.release(stream, 1), Err(ApiError::StaleStream));
}

#[test]
fn drain_requires_the_matching_ping_ack_after_the_final_actual_ping_byte() {
    let (mut c, mut app, now) = setup(State::Idle);
    let nonce = *b"drain123";
    assert_eq!(c.graceful_shutdown(now, nonce), SendResult::Accepted);
    let ack = frame(6, 1, 0, &nonce);
    assert!(receive(&mut c, &mut app, &ack, now).is_empty());

    let first_wire = frame(7, 0, 0, b"\x7f\xff\xff\xff\0\0\0\0");
    let first = c.take_output(first_wire.len()).unwrap();
    assert_eq!(first.wire.to_vec(), first_wire);
    c.output_drained(first.id, first.wire.len(), now).unwrap();

    let ping_wire = frame(6, 0, 0, &nonce);
    let ping = c.take_output(ping_wire.len()).unwrap();
    assert_eq!(ping.wire.to_vec(), ping_wire);
    c.output_drained(ping.id, ping.wire.len() - 1, now).unwrap();
    // Even an ACK after a positive prefix write is too early while the
    // PING's last octet is still owned by the transport.
    assert!(receive(&mut c, &mut app, &ack, now).is_empty());
    let sent = now + Duration::from_millis(1);
    c.output_drained(ping.id, 1, sent).unwrap();
    assert!(c.take_output(1024).is_none(), "early ACK advanced drain");
    assert!(!c.is_closed());

    receive(&mut c, &mut app, &frame(6, 1, 0, b"other123"), sent);
    assert!(
        c.take_output(1024).is_none(),
        "unrelated ACK advanced drain"
    );
    assert!(!c.is_closed());
    receive(&mut c, &mut app, &ack, sent);
    let final_wire = frame(7, 0, 0, &[0; 8]);
    let final_batch = c.take_output(final_wire.len()).unwrap();
    assert_eq!(final_batch.wire.to_vec(), final_wire);
    assert!(!c.is_closed(), "queued final GOAWAY is not a socket write");
    c.output_drained(final_batch.id, final_batch.wire.len() - 1, sent)
        .unwrap();
    assert!(!c.is_closed());
    c.output_drained(final_batch.id, 1, sent).unwrap();
    assert!(c.is_closed());
    assert_eq!(app.requests, 0);
    assert_eq!(c.error(), None);
}

#[test]
fn an_empty_connection_waits_for_the_drain_ack_only_briefly_after_the_ping_was_sent() {
    let (mut c, mut app, now) = setup(State::Idle);
    let timeout = ruxyd_http2::limits::DRAIN_ACK_WAIT;
    assert_eq!(c.graceful_shutdown(now, *b"drain123"), SendResult::Accepted);
    let sent = now + Duration::from_millis(1);
    let wire = drain(&mut c, sent);
    assert!(wire.ends_with(&frame(6, 0, 0, b"drain123")));
    let deadline = sent + timeout;
    assert_eq!(c.next_deadline(), Some(deadline));
    receive(
        &mut c,
        &mut app,
        &frame(6, 1, 0, b"other123"),
        sent + timeout / 2,
    );
    assert_eq!(c.next_deadline(), Some(deadline));
    c.poll_timeout(deadline - Duration::from_nanos(1));
    assert!(!c.is_closed());
    c.poll_timeout(deadline);
    assert!(
        c.is_closed(),
        "empty drain waited forever for a matching ACK"
    );
    assert_eq!(c.error(), None);
}
