//! One request over an in-memory transport: the host side of the engine.
//!
//! A real server does the same with a socket: feed received bytes, poll the
//! ready work, write each output batch and report how much was written.
use bytes::Bytes;
use ruxyd_http2::{
    Admitted, BodyAction, Budget, Config, Connection, DataStop, Field, Fields, Head, Host, PREFACE,
    ReceiveStop, SendResult, StreamRef, frame, hpack,
};
use std::time::Instant;

/// The application's own bound on a request body.
const MAX_BODY: usize = 8 * 1024;
/// How much plaintext one socket write takes in this example.
const WRITE_SIZE: usize = 16 * 1024;

/// What the host keeps for one stream.
struct Echo {
    status: u16,
    head_only: bool,
    body: Vec<u8>,
    request_ended: bool,
    head_sent: bool,
    sent: usize,
}

impl Echo {
    fn new(status: u16, head_only: bool) -> Self {
        Self {
            status,
            head_only,
            body: Vec::new(),
            request_ended: false,
            head_sent: false,
            sent: 0,
        }
    }

    /// Sends as much as the connection accepts. After a blocked result the
    /// engine makes this stream ready again, so nothing is polled in vain.
    fn poll(&mut self, connection: &mut Connection<Echo>, stream: StreamRef) {
        if !self.request_ended {
            return;
        }
        let no_content = self.head_only || self.body.is_empty();
        if !self.head_sent {
            let (status, length) = (self.status.to_string(), self.body.len().to_string());
            let fields = [
                Field::new(b":status", status.as_bytes()),
                Field::new(b"content-length", length.as_bytes()),
            ];
            match connection.try_send_headers(stream, &fields, no_content) {
                Ok(SendResult::Accepted) => self.head_sent = true,
                Ok(SendResult::OutputBlocked | SendResult::Gone) => return,
                result => panic!("this response is valid and small: {result:?}"),
            }
        }
        if !no_content && self.sent < self.body.len() {
            let rest = Bytes::copy_from_slice(&self.body[self.sent..]);
            let sent = connection
                .send_data(stream, &rest, true)
                .expect("content matches the declared length");
            self.sent += sent.consumed;
            if sent.stop == DataStop::Complete {
                assert!(sent.end_stream_accepted);
            }
        }
    }
}

#[derive(Default)]
struct Application {
    /// Content taken since the last `receive`, whose credit is returned after it.
    consumed: Vec<(StreamRef, usize)>,
}

impl Host for Application {
    type Work = Echo;

    fn protocol_response(&mut self, _: StreamRef, status: u16, head_only: bool) -> Echo {
        let mut work = Echo::new(status, head_only);
        work.request_ended = true;
        work
    }

    fn request(&mut self, _: StreamRef, head: &Head, _: bool) -> Admitted<Echo> {
        if head.method() == b"POST" && head.path() == Some(b"/echo") {
            Admitted::Accept(Echo::new(200, false))
        } else {
            Admitted::Accept(Echo::new(404, head.head_only()))
        }
    }

    fn data(&mut self, stream: StreamRef, work: &mut Echo, payload: &[u8]) -> BodyAction {
        if work.body.len() + payload.len() > MAX_BODY {
            return BodyAction::TooLarge;
        }
        work.body.extend_from_slice(payload);
        self.consumed.push((stream, payload.len()));
        BodyAction::Accepted
    }

    fn end(&mut self, _: StreamRef, work: &mut Echo, _: Option<&Fields>) -> BodyAction {
        work.request_ended = true;
        BodyAction::Accepted
    }
}

/// Runs the connection until it has nothing left to do with `input`.
fn serve(
    connection: &mut Connection<Echo>,
    application: &mut Application,
    input: &[u8],
) -> Vec<u8> {
    let mut at = 0;
    let mut wire = Vec::new();
    loop {
        let now = Instant::now();
        let received = connection.receive(&input[at..], false, now, Budget::default(), application);
        at += received.consumed;
        for (stream, bytes) in application.consumed.drain(..) {
            // The stream may have closed since; its credit is then returned already.
            let _ = connection.release(stream, bytes);
        }
        while let Some(mut lease) = connection.take_ready_work() {
            lease.work.poll(connection, lease.stream);
            assert!(connection.return_work(lease).is_ok(), "same connection");
        }
        let mut wrote = false;
        while let Some(batch) = connection.take_output(WRITE_SIZE) {
            wire.extend_from_slice(&batch.wire.to_vec());
            connection
                .output_drained(batch.id, batch.wire.len(), now)
                .expect("the whole batch was written once");
            wrote = true;
        }
        while let Some(closed) = connection.take_closed() {
            println!("{:?}: {:?}", closed.stream, closed.reason);
        }
        match received.stop {
            ReceiveStop::Closing => return wire,
            ReceiveStop::NeedInput if !wrote && !connection.has_ready_work() => return wire,
            _ => {}
        }
    }
}

fn client_frame(kind: u8, flags: u8, stream_id: u32, payload: &[u8]) -> Vec<u8> {
    let header = frame::Header {
        length: payload.len(),
        kind,
        flags,
        stream_id,
    };
    [&header.encode()[..], payload].concat()
}

fn main() {
    let mut head = Vec::new();
    hpack::encode(
        &[
            Field::new(b":method", b"POST"),
            Field::new(b":scheme", b"https"),
            Field::new(b":authority", b"example.test"),
            Field::new(b":path", b"/echo"),
            Field::new(b"content-length", b"5"),
        ],
        &mut head,
    )
    .expect("valid fields");
    let input = [
        PREFACE.to_vec(),
        client_frame(frame::SETTINGS, 0, 0, &[]),
        client_frame(frame::HEADERS, frame::END_HEADERS, 1, &head),
        client_frame(frame::DATA, frame::END_STREAM, 1, b"hello"),
    ]
    .concat();

    let mut connection =
        Connection::new(Config::default(), 1, Instant::now()).expect("valid configuration");
    let mut application = Application::default();
    let mut output = Vec::new();
    // Any split of the input gives the same result.
    for piece in input.chunks(7) {
        output.extend(serve(&mut connection, &mut application, piece));
    }
    assert_eq!(connection.error(), None);

    let mut content = Vec::new();
    let mut rest = output.as_slice();
    while let Some((envelope, tail)) = rest.split_first_chunk() {
        let header = frame::Header::decode(envelope);
        let (payload, tail) = tail.split_at(header.length);
        if header.kind == frame::DATA {
            assert_eq!(header.stream_id, 1);
            content.extend_from_slice(payload);
        }
        rest = tail;
    }
    assert_eq!(content, b"hello");
    println!("content={}", String::from_utf8_lossy(&content));
}
