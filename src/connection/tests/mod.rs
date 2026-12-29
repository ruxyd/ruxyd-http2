//! Tests of the connection that look at its counters, windows and deadlines, by
//! topic. Those that need only the public interface are in `tests/`.
//! Wire fixtures use the static HPACK indices of the RFC, independently of our
//! encoder.
use super::*;
use bytes::Bytes;
use std::time::Duration;

mod bodies;
mod budgets;
mod deadlines;
mod ending;
mod headers;
mod preface;
mod resets;
mod settings;
mod windows;

#[derive(Default)]
struct Recorder {
    requests: Vec<StreamRef>,
    status: Vec<u16>,
    status_head_only: Vec<bool>,
    ended: usize,
    delivered: usize,
    last_x: Option<Vec<u8>>,
    end_action: Option<BodyAction>,
    discard_body: bool,
}

impl Host for Recorder {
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

fn preface() -> Vec<u8> {
    [
        crate::PREFACE.as_slice(),
        &frame(frame::SETTINGS, 0, 0, &[]),
    ]
    .concat()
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

fn feed(connection: &mut Connection<Vec<u8>>, input: &[u8], now: Instant, host: &mut Recorder) {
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

fn setup(config: Config, now: Instant) -> (Connection<Vec<u8>>, Recorder) {
    let mut connection = Connection::new(config, 0x61_7564_6974, now).unwrap();
    let mut host = Recorder::default();
    let mut preface = crate::PREFACE.to_vec();
    preface.extend(frame(frame::SETTINGS, 0, 0, &[]));
    feed(&mut connection, &preface, now, &mut host);
    drain(&mut connection, now);
    (connection, host)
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

fn window_update(id: u32, raw: u32) -> Vec<u8> {
    frame(frame::WINDOW_UPDATE, 0, id, &raw.to_be_bytes())
}

/// One open response whose window has had `sent` octets taken, not drained.
fn queued_response(sent: usize, now: Instant) -> (Connection<Vec<u8>>, Recorder, StreamRef) {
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
