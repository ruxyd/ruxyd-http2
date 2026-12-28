# ruxyd-http2

The server side of HTTP/2 without input or output: you feed it received bytes, it
checks frames, HPACK, SETTINGS, flow control and stream states, hands you requests,
and returns the bytes to send. It contains no `unsafe` code and depends only on `bytes`.

**It works with any server.** The crate owns no sockets, TLS, timers or runtime and does
not depend on the ruxyd web server, so you can use it with Tokio, mio, io_uring, blocking
sockets, and the TLS library of your choice.

```toml
[dependencies]
ruxyd-http2 = "0.1"
```

```rust
use ruxyd_http2::*;
use std::time::Instant;

struct App;
impl Host for App {
    type Work = u16; // the status to answer with
    fn protocol_response(&mut self, _: StreamRef, status: u16, _: bool) -> u16 { status }
    fn request(&mut self, _: StreamRef, head: &Head, _: bool) -> Admitted<u16> {
        Admitted::Accept(if head.path() == Some(b"/") { 204 } else { 404 })
    }
    fn data(&mut self, _: StreamRef, _: &mut u16, _: &[u8]) -> BodyAction { BodyAction::Accepted }
    fn end(&mut self, _: StreamRef, _: &mut u16, _: Option<&Fields>) -> BodyAction { BodyAction::Accepted }
}

// A client that sends empty SETTINGS and GET / (indexed by the HPACK static table).
let mut input = PREFACE.to_vec();
input.extend_from_slice(&[0, 0, 0, 4, 0, 0, 0, 0, 0]);
input.extend_from_slice(b"\0\0\x0e\x01\x05\0\0\0\x01\x82\x86\x84\x01\x09localhost");

let now = Instant::now();
let mut connection = Connection::new(Config::default(), 1, now).unwrap();
let received = connection.receive(&input, false, now, Budget::default(), &mut App);
assert_eq!(received.consumed, input.len());

let lease = connection.take_ready_work().expect("one request");
let status = lease.work.to_string();
let fields = [Field::new(b":status", status.as_bytes())];
assert_eq!(connection.try_send_headers(lease.stream, &fields, true), Ok(SendResult::Accepted));
connection.return_work(lease).unwrap();

while let Some(batch) = connection.take_output(16 * 1024) {
    // Write it to the socket, then report how much was really sent.
    connection.output_drained(batch.id, batch.wire.len(), now).unwrap();
}
assert_eq!(connection.take_closed().unwrap().reason, ClosedReason::Complete);
```

`cargo run --example echo` runs a complete host loop that returns the content.

## Using it

1. Give received bytes to `Connection::receive` and advance by `consumed`. `Budget`
   bounds the bytes, frames and operations of one call. After `BudgetExhausted`, serve
   other connections and call again with the rest; after `OutputBlocked`, send output
   first. The result does not depend on where the input is split.
2. Borrow the work of a stream that can continue with `take_ready_work` and give it
   back with `return_work` at once. `receive` handles no input while work is borrowed.
3. Answer with `try_send_headers`, `send_data` and `try_send_trailers`. `OutputBlocked`
   and `FlowBlocked` mean there is no room; the stream becomes ready again when
   there is.
4. Send the batch of `take_output` and report the **plaintext bytes really sent** with
   `output_drained`, not the TLS record length. The next batch comes only after all of
   the last one was reported.
5. Return credit with `release` when you have used content from `Host::data`. Without
   it, the client stops sending.
6. Collect finished streams and their reason with `take_closed`. Call `poll_timeout` at
   `next_deadline`. Close the connection when `is_closed` is true and no output is left.

The engine never reads a clock; you pass every time. `owner` must differ between
connections that live at the same time, so that their work and batches cannot mix.

## Limits

| | Default |
| --- | --- |
| Concurrent streams | 128 (`Config`, at most 4096) |
| Request field section | 431 above 64 KiB; above four times that, the connection closes |
| Request fields | 128, pseudo-header fields included, before Cookie lines are joined |
| Unsent output of a connection | 256 KiB and 1024 frames, 4 KiB of it for control frames |
| Frames in a row without progress | 1024 |
| Streams reset by the client before their response | The connection closes above the concurrent stream limit |
| Time to complete a head, to send output | 15 s, 30 s |

A connection over a limit sends GOAWAY and keeps the reason in `error()`.

Browsers send some characters unescaped that RFC 3986 does not allow in a target,
such as the brackets in `?a[]=1`. By default such a request is malformed. Set
`Config::browser_targets` to `true` to accept them.

## Scope

The server role of [RFC 9113](https://www.rfc-editor.org/rfc/rfc9113.html) and HPACK
([RFC 7541](https://www.rfc-editor.org/rfc/rfc7541.html)): requests with the dynamic
table and Huffman, responses with the static table and literals. Fields, `Host` and
authority, `content-length` and response fields are checked. ALTSVC (RFC 7838) and
graceful shutdown with two GOAWAY frames are included.

Not included: the client role, server push, extended CONNECT, upgrades from HTTP/1.1
and prioritization. Connection counts, total memory and content, request time, routing,
authentication and certificate scope are yours.

The static table and Huffman codes are generated from the text of RFC 7541.

## Versions and license

0.1.x keeps its public API; an incompatible change, a higher minimum Rust version
included, makes 0.2. Rust 1.88 or newer, edition 2024. BSD 2-Clause (`LICENSE`).

It was written for the [ruxyd](https://github.com/ruxyd/ruxyd) web server, which is
an example of a complete integration.

Report vulnerabilities privately through the **Security** tab of the
[repository](https://github.com/ruxyd/ruxyd-http2).
