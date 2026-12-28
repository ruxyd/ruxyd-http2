//! Public-API deterministic smoke corpus. Independent RFC/frame tests are
//! the conformance oracle; this test targets bounded progress and ownership
//! across malformed input, fragmentation and host/transport interleavings.

use ruxyd_http2::{
    Admitted, ApiError, BodyAction, BodyError, Budget, Connection, DataStop, ErrorCode, Field,
    Fields, Head, Host, OutputBatch, ReadyReason, ReceiveStop, SendResult, StreamRef,
    limits::{Config, MAX_QUEUED_OUTPUT_FRAMES, OUTPUT_LIMIT},
};
use std::{
    cell::RefCell,
    collections::HashSet,
    rc::Rc,
    time::{Duration, Instant},
};

/// Fixed reproducible coverage comparable to the existing H3/HPACK smoke.
const CASES: usize = 200_000;
const SEED: u64 = 0x7275_7879_6468_3221;
/// All accepted/mutated inputs stay small even when a wire length says more.
const WIRE_LIMIT: usize = 32 * 1024;
/// Generous for a complete 32 KiB input delivered one byte at a time, while
/// still failing a parser that yields forever without consuming or closing.
const RECEIVE_CALL_LIMIT: usize = 65_536;
const WORK_STEPS: usize = 4;
const FINISH_STEPS: usize = 64;
const LARGE_RESPONSE: [u8; 64 * 1024] = [b'x'; 64 * 1024];
const SMALL_RESPONSE: &[u8] = b"reply-body";

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
    fn bytes(&mut self, maximum: usize) -> Vec<u8> {
        let n = self.below(maximum + 1);
        (0..n).map(|_| self.next() as u8).collect()
    }
    fn mutate(&mut self, seed: &[u8]) -> Vec<u8> {
        let mut wire = seed.to_vec();
        for _ in 0..1 + self.below(4) {
            match self.below(4) {
                0 if !wire.is_empty() => {
                    let i = self.below(wire.len());
                    wire[i] ^= 1 << self.below(8);
                }
                1 if !wire.is_empty() => {
                    let i = self.below(wire.len());
                    wire[i] = self.next() as u8;
                }
                2 => {
                    let at = self.below(wire.len() + 1);
                    let extra = self.bytes(8);
                    wire.splice(at..at, extra);
                }
                _ => {
                    let end = self.below(wire.len() + 1);
                    wire.truncate(end);
                }
            }
        }
        wire.truncate(WIRE_LIMIT);
        wire
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Owner {
    Core,
    Lease,
    Closed,
    Dropped,
}
#[derive(Debug)]
struct Life {
    stream: StreamRef,
    owner: Owner,
    closed: usize,
    dropped: usize,
    ends: usize,
}
#[derive(Debug, Default)]
struct Ledger {
    lives: Vec<Life>,
    streams: HashSet<StreamRef>,
    ownership_violation: bool,
}

#[derive(Debug)]
struct Work {
    ledger: Rc<RefCell<Ledger>>,
    serial: usize,
    status: u16,
    head_only: bool,
    protocol_response: bool,
    received: usize,
    response: &'static [u8],
    response_at: usize,
    headers: bool,
    continued: bool,
    trailers: bool,
    finished: bool,
}
impl Drop for Work {
    fn drop(&mut self) {
        let mut ledger = self.ledger.borrow_mut();
        let life = &mut ledger.lives[self.serial];
        let violation = life.owner != Owner::Closed || life.dropped != 0;
        life.dropped += 1;
        life.owner = Owner::Dropped;
        ledger.ownership_violation |= violation;
    }
}

struct Model {
    ledger: Rc<RefCell<Ledger>>,
    credits: Vec<(StreamRef, usize)>,
    stale: Vec<StreamRef>,
    body_mode: usize,
    discard: bool,
    large: bool,
}
impl Model {
    fn work(
        &mut self,
        stream: StreamRef,
        status: u16,
        head_only: bool,
        protocol_response: bool,
    ) -> Work {
        let mut ledger = self.ledger.borrow_mut();
        assert!(
            ledger.streams.insert(stream),
            "one Work per admitted stream generation"
        );
        let serial = ledger.lives.len();
        ledger.lives.push(Life {
            stream,
            owner: Owner::Core,
            closed: 0,
            dropped: 0,
            ends: 0,
        });
        Work {
            ledger: self.ledger.clone(),
            serial,
            status,
            head_only,
            protocol_response,
            received: 0,
            response: if self.large {
                &LARGE_RESPONSE
            } else {
                SMALL_RESPONSE
            },
            response_at: 0,
            headers: false,
            continued: false,
            trailers: serial % 3 == 0,
            finished: false,
        }
    }
    fn assert_callback(&self, stream: StreamRef, work: &Work) {
        let ledger = self.ledger.borrow();
        let life = &ledger.lives[work.serial];
        assert_eq!(life.stream, stream);
        assert_eq!(
            life.owner,
            Owner::Core,
            "callbacks cannot see leased/closed Work"
        );
        assert_eq!(
            life.ends, 0,
            "request data/end cannot be delivered after end"
        );
        assert!(
            !work.protocol_response,
            "protocol formatter Work is not application admission"
        );
    }
    fn closed(&mut self, core: &mut Connection<Work>) {
        while let Some(closed) = core.take_closed() {
            {
                let mut ledger = self.ledger.borrow_mut();
                let life = &mut ledger.lives[closed.work.serial];
                assert_eq!(life.stream, closed.stream);
                assert_eq!(life.owner, Owner::Core);
                assert_eq!(life.closed, 0, "closed Work is returned once");
                life.closed += 1;
                life.owner = Owner::Closed;
            }
            if self.stale.len() == 16 {
                self.stale.remove(0);
            }
            self.stale.push(closed.stream);
            drop(closed);
        }
    }
    fn release(&mut self, core: &mut Connection<Work>, rng: &mut Rng, all: bool) {
        let mut keep = Vec::new();
        for (stream, bytes) in self.credits.drain(..) {
            let Some(outstanding) = core.receiving_credit(stream) else {
                continue;
            };
            if outstanding == 0 {
                continue;
            }
            let count = bytes.min(outstanding);
            let release = if all || rng.below(3) != 0 {
                count
            } else {
                count / 2
            };
            core.release(stream, release).unwrap();
            if count > release {
                keep.push((stream, count - release));
            }
            if let Some(remaining) = core.receiving_credit(stream) {
                let before = core.output_bytes();
                assert_eq!(
                    core.release(stream, remaining + 1),
                    Err(ApiError::OverRelease)
                );
                assert_eq!(core.output_bytes(), before, "excess release is atomic");
            }
        }
        self.credits = keep;
    }
}
impl Host for Model {
    type Work = Work;
    fn protocol_response(&mut self, stream: StreamRef, status: u16, head_only: bool) -> Work {
        self.work(stream, status, head_only, true)
    }
    fn request(&mut self, stream: StreamRef, head: &Head, _: bool) -> Admitted<Work> {
        let work = self.work(
            stream,
            if head.method() == b"CONNECT" {
                405
            } else {
                200
            },
            head.head_only(),
            false,
        );
        if self.discard {
            Admitted::AcceptDiscardBody(work)
        } else {
            Admitted::Accept(work)
        }
    }
    fn data(&mut self, stream: StreamRef, work: &mut Work, payload: &[u8]) -> BodyAction {
        self.assert_callback(stream, work);
        work.received += payload.len();
        self.credits.push((stream, payload.len()));
        if work.received >= 2 {
            match self.body_mode {
                0 => BodyAction::TooLarge,
                1 => BodyAction::Malformed,
                2 => BodyAction::Cancelled,
                _ => BodyAction::Accepted,
            }
        } else {
            BodyAction::Accepted
        }
    }
    fn end(&mut self, stream: StreamRef, work: &mut Work, _: Option<&Fields>) -> BodyAction {
        self.assert_callback(stream, work);
        self.ledger.borrow_mut().lives[work.serial].ends += 1;
        BodyAction::Accepted
    }
}

/// Independent wire envelope: deliberately does not call the engine's frame
/// encoder, so malformed length/type/flag mutations are not normalized away.
fn frame(kind: u8, flags: u8, id: u32, payload: &[u8]) -> Vec<u8> {
    let n = payload.len();
    let mut wire = vec![(n >> 16) as u8, (n >> 8) as u8, n as u8, kind, flags];
    wire.extend_from_slice(&id.to_be_bytes());
    wire.extend_from_slice(payload);
    wire
}
fn preface() -> Vec<u8> {
    [
        ruxyd_http2::PREFACE.as_slice(),
        frame(4, 0, 0, &[]).as_slice(),
    ]
    .concat()
}
fn corpus() -> Vec<Vec<u8>> {
    // RFC 7541 static :method GET, :scheme http, :path /, then a literal
    // :authority localhost. Static expectations do not depend on our encoder.
    let get = b"\x82\x86\x84\x01\x09localhost";
    let upload = b"\x83\x86\x84\x01\x09localhost\x0f\x0d\x013";
    let mut pipeline = preface();
    pipeline.extend(frame(1, 5, 1, get));
    pipeline.extend(frame(1, 4, 3, upload));
    pipeline.extend(frame(0, 1, 3, b"abc"));
    pipeline.extend(frame(1, 1, 5, &get[..2]));
    pipeline.extend(frame(9, 4, 5, &get[2..]));
    pipeline.extend(frame(1, 4, 7, upload));
    pipeline.extend(frame(0, 0, 7, b"abc"));
    pipeline.extend(frame(1, 5, 7, b"\x00\x05x-end\x02ok"));
    pipeline.extend(frame(6, 0, 0, b"ping1234"));
    let mut dynamic = preface();
    dynamic.extend(frame(1, 5, 1, b"\x82\x86\x84\x41\x09localhost"));
    dynamic.extend(frame(1, 5, 3, b"\x82\x86\x84\xbe"));
    let mut resets = preface();
    for id in (1..=25).step_by(2) {
        resets.extend(frame(1, 5, id, get));
        resets.extend(frame(3, 0, id, &8u32.to_be_bytes()));
    }
    let mut settings = preface();
    for (id, value) in [
        (1u16, 0u32),
        (4, 0),
        (4, 65535),
        (5, 16384),
        (6, 0),
        (0xffff, u32::MAX),
    ] {
        let mut payload = id.to_be_bytes().to_vec();
        payload.extend(value.to_be_bytes());
        settings.extend(frame(4, 0, 0, &payload));
    }
    settings.extend(frame(1, 5, 1, get));
    let mut pressure = preface();
    pressure.extend(frame(8, 0, 0, &1_048_576u32.to_be_bytes()));
    for id in (1..=15).step_by(2) {
        pressure.extend(frame(1, 5, id, get));
    }
    let mut pings = preface();
    for _ in 0..1100 {
        pings.extend(frame(6, 0, 0, b"flood123"));
    }
    let mut fields = preface();
    fields.extend(frame(1, 5, 1, &vec![0x82; 129]));
    let mut padding = preface();
    padding.extend(frame(1, 4, 1, upload));
    padding.extend(frame(0, 9, 1, b"\x03abc\0\0\0"));
    let mut broken = preface();
    broken.extend(frame(
        1,
        4,
        1,
        b"\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\0",
    ));
    vec![
        pipeline, dynamic, resets, settings, pressure, pings, fields, padding, broken,
    ]
}

fn bounds(core: &Connection<Work>, model: &Model, limit: usize) {
    assert!(
        core.output_bytes() <= OUTPUT_LIMIT,
        "output byte reservation overflow"
    );
    assert!(
        core.output_frames() <= MAX_QUEUED_OUTPUT_FRAMES,
        "output descriptor overflow"
    );
    assert!(core.active_streams() <= limit);
    let ledger = model.ledger.borrow();
    assert!(!ledger.ownership_violation);
    assert!(
        ledger
            .lives
            .iter()
            .filter(|life| life.owner != Owner::Dropped)
            .count()
            <= limit
    );
}

fn pump(
    core: &mut Connection<Work>,
    model: &mut Model,
    rng: &mut Rng,
    now: Instant,
    cfg: &Config,
    owner: u64,
) {
    for _ in 0..WORK_STEPS {
        let Some(mut lease) = core.take_ready_work() else {
            break;
        };
        {
            let mut ledger = model.ledger.borrow_mut();
            let life = &mut ledger.lives[lease.work.serial];
            assert_eq!(life.owner, Owner::Core);
            life.owner = Owner::Lease;
        }
        // A negative host test: the second connection must return ownership
        // to the caller, even if its local slot/generation could coincide.
        if rng.below(256) == 0 {
            let mut foreign = Connection::<Work>::new(cfg.clone(), owner ^ (1 << 63), now).unwrap();
            lease = foreign
                .return_work(lease)
                .expect_err("foreign owner accepted a WorkLease");
            foreign.abort();
        }
        if rng.below(16) == 0 {
            let callbacks = model.ledger.borrow().lives.len();
            let result = core.receive(&[], false, now, Budget::default(), model);
            assert_eq!(result.consumed, 0);
            assert!(matches!(
                result.stop,
                ReceiveStop::BudgetExhausted | ReceiveStop::Closing
            ));
            assert_eq!(
                model.ledger.borrow().lives.len(),
                callbacks,
                "receive cannot reenter leased Work"
            );
        }
        if rng.below(16) == 0 {
            let _ = core.reset(lease.stream, ErrorCode::Cancel);
            lease.work.finished = true;
        } else {
            if let Some(error) = lease.body_error.take() {
                if lease.work.headers || error == BodyError::Cancelled {
                    let _ = core.reset(lease.stream, ErrorCode::Cancel);
                    lease.work.finished = true;
                } else {
                    lease.work.status = if error == BodyError::TooLarge {
                        413
                    } else {
                        400
                    };
                }
            }
            if !lease.work.finished && !lease.work.headers {
                if !lease.work.continued && rng.below(8) == 0 {
                    match core.try_send_continue(lease.stream).unwrap() {
                        SendResult::Accepted => lease.work.continued = true,
                        SendResult::Gone => lease.work.finished = true,
                        SendResult::TooLarge => {
                            let _ = core.reset(lease.stream, ErrorCode::InternalError);
                        }
                        SendResult::OutputBlocked => {}
                    }
                }
                if !lease.work.finished {
                    let status = lease.work.status;
                    let code = [
                        b'0' + (status / 100) as u8,
                        b'0' + (status / 10 % 10) as u8,
                        b'0' + (status % 10) as u8,
                    ];
                    let length = lease.work.response.len().to_string();
                    let fields = [
                        Field::new(b":status", &code),
                        Field::new(b"content-length", length.as_bytes()),
                    ];
                    match core
                        .try_send_headers(lease.stream, &fields, lease.work.head_only)
                        .unwrap()
                    {
                        SendResult::Accepted => {
                            lease.work.headers = true;
                            lease.work.finished = lease.work.head_only;
                        }
                        SendResult::Gone => lease.work.finished = true,
                        SendResult::TooLarge => {
                            let _ = core.reset(lease.stream, ErrorCode::InternalError);
                        }
                        SendResult::OutputBlocked => {}
                    }
                }
            }
            if !lease.work.finished && lease.work.headers {
                let remaining = &lease.work.response[lease.work.response_at..];
                let end = !lease.work.trailers;
                let sent = core
                    .send_data(lease.stream, &bytes::Bytes::copy_from_slice(remaining), end)
                    .unwrap();
                assert!(sent.consumed <= remaining.len());
                assert!(!sent.end_stream_accepted || (end && sent.consumed == remaining.len()));
                if sent.stop == DataStop::Complete {
                    assert_eq!(sent.consumed, remaining.len());
                }
                lease.work.response_at += sent.consumed;
                if sent.stop == DataStop::Gone || sent.end_stream_accepted {
                    lease.work.finished = true;
                }
                if !lease.work.finished
                    && lease.work.response_at == lease.work.response.len()
                    && lease.work.trailers
                {
                    match core
                        .try_send_trailers(lease.stream, &[Field::new(b"x-checksum", b"done")])
                        .unwrap()
                    {
                        SendResult::Accepted | SendResult::Gone => lease.work.finished = true,
                        SendResult::TooLarge => {
                            let _ = core.reset(lease.stream, ErrorCode::InternalError);
                        }
                        SendResult::OutputBlocked => {}
                    }
                }
            }
        }
        // Closing while leased cannot duplicate or destroy Work. The closed
        // queue receives this same value only after synchronous return.
        model.ledger.borrow_mut().lives[lease.work.serial].owner = Owner::Core;
        core.return_work(lease)
            .expect("original owner rejected its WorkLease");
        model.closed(core);
    }
}

fn transport(
    core: &mut Connection<Work>,
    held: &mut Option<(OutputBatch, usize)>,
    rng: &mut Rng,
    now: Instant,
    force: bool,
) {
    if !force && rng.below(3) == 0 {
        return;
    }
    if held.is_none() {
        if let Some(batch) = core.take_output(1 + rng.below(512)) {
            *held = Some((batch, 0));
        }
    }
    let Some((batch, reported)) = held.as_mut() else {
        return;
    };
    if !core.has_output() {
        assert!(core.is_closed(), "a live connection lost its leased batch");
        assert_eq!(
            core.output_drained(batch.id, 1, now),
            Err(ApiError::InvalidBatch)
        );
        *held = None;
        return;
    }
    assert!(*reported < batch.wire.len());
    let before = core.output_bytes();
    // TLS-like partial ciphertext progress advances a clock, not plaintext
    // credit. A forced abort can already have invalidated this old batch.
    if rng.below(4) == 0 {
        match core.output_progress(batch.id, now) {
            Ok(()) => assert_eq!(core.output_bytes(), before),
            Err(ApiError::InvalidBatch) if core.is_closed() => {
                *held = None;
                return;
            }
            other => panic!("unexpected batch progress result: {other:?}"),
        }
    }
    assert!(
        core.take_output(1).is_none(),
        "one in-flight plaintext batch per transport"
    );
    if rng.below(8) == 0 {
        assert_eq!(
            core.output_drained(batch.id, 0, now),
            Err(ApiError::InvalidDrain)
        );
        assert_eq!(core.output_bytes(), before);
    }
    let n = 1 + rng.below(batch.wire.len() - *reported);
    match core.output_drained(batch.id, n, now) {
        Ok(()) => {
            *reported += n;
            if *reported == batch.wire.len() {
                assert_eq!(
                    core.output_drained(batch.id, 1, now),
                    Err(ApiError::InvalidBatch)
                );
                assert_eq!(
                    core.output_progress(batch.id, now),
                    Err(ApiError::InvalidBatch)
                );
                *held = None;
            }
        }
        Err(ApiError::InvalidBatch) if core.is_closed() => {
            *held = None;
        }
        other => panic!("unexpected batch drain result: {other:?}"),
    }
}

fn stale_operations(core: &mut Connection<Work>, model: &Model) {
    if let Some(&stale) = model.stale.last() {
        assert!(!core.notify_ready(stale, ReadyReason::APPLICATION));
        assert_eq!(core.release(stale, 1), Err(ApiError::StaleStream));
        assert_eq!(core.reset(stale, ErrorCode::Cancel), SendResult::Gone);
        assert_eq!(
            core.try_send_headers(stale, &[Field::new(b":status", b"200")], true),
            Ok(SendResult::Gone)
        );
        assert_eq!(
            core.send_data(stale, &bytes::Bytes::new(), true)
                .unwrap()
                .stop,
            DataStop::Gone
        );
    }
}

struct CaseNote<'a> {
    case: usize,
    wire: &'a [u8],
}
impl Drop for CaseNote<'_> {
    fn drop(&mut self) {
        if std::thread::panicking() {
            eprintln!(
                "connection smoke seed={SEED:#x} case={} wire={:02x?}",
                self.case, self.wire
            );
        }
    }
}

fn run_case(case: usize, wire: &[u8], rng: &mut Rng, epoch: Instant) {
    let _note = CaseNote { case, wire };
    let owner = case as u64 + 1;
    let mut now = epoch + Duration::from_secs(case as u64);
    let cfg = Config {
        max_concurrent_streams: if case % 257 == 0 { 8 } else { 1 + rng.below(8) },
        max_field_section: if case % 11 == 0 {
            32
        } else {
            512 + rng.below(1536)
        },
        max_request_fields: 4 + rng.below(125),
        header_timeout: Duration::from_millis(20),
        send_timeout: Duration::from_millis(30),
        ..Config::default()
    };
    let mut core = Connection::new(cfg.clone(), owner, now).unwrap();
    let mut model = Model {
        ledger: Rc::new(RefCell::new(Ledger::default())),
        credits: Vec::new(),
        stale: Vec::new(),
        body_mode: rng.below(16),
        discard: rng.below(8) == 0,
        large: case % 257 == 0,
    };
    let mut held = None;
    let mut consumed = 0;
    let mut offered = 0;
    let mut received_at = now;
    let fragment = if case % 64 == 0 {
        1
    } else {
        1 + rng.below(127)
    };
    let eof = case % 3 == 0;
    let hold_output = case % 31 == 0 || model.large;
    let mut stopped = false;
    for step in 0..RECEIVE_CALL_LIMIT {
        if consumed == offered && offered < wire.len() {
            offered = (offered + fragment).min(wire.len());
            received_at = now;
        }
        now += Duration::from_micros(1);
        core.update_time(now);
        if step % 97 == 96 {
            let result = core.receive(
                &wire[consumed..offered],
                false,
                now,
                Budget {
                    bytes: 0,
                    frames: 0,
                    operations: 0,
                },
                &mut model,
            );
            assert_eq!(result.consumed, 0);
            assert!(matches!(
                result.stop,
                ReceiveStop::BudgetExhausted | ReceiveStop::Closing
            ));
        }
        let mut budget = Budget {
            bytes: 32 + rng.below(224),
            frames: 1 + rng.below(8),
            operations: 64 + rng.below(448),
        };
        let offered_length = offered - consumed;
        let result = core.receive_timestamped(
            &wire[consumed..offered],
            eof && offered == wire.len(),
            now,
            received_at,
            &mut budget,
            &mut model,
        );
        assert!(
            result.consumed <= offered_length,
            "receive consumed bytes the caller did not offer"
        );
        consumed += result.consumed;
        if result.stop == ReceiveStop::NeedInput {
            assert_eq!(result.consumed, offered_length);
        }
        bounds(&core, &model, cfg.max_concurrent_streams);
        model.release(&mut core, rng, false);
        pump(&mut core, &mut model, rng, now, &cfg, owner);
        let force = result.stop == ReceiveStop::OutputBlocked;
        if !hold_output || force {
            transport(&mut core, &mut held, rng, now, force);
        }
        model.closed(&mut core);
        if step % 7 == 0 {
            stale_operations(&mut core, &model);
        }
        if step % 13 == 0 {
            core.notify_all(ReadyReason::APPLICATION);
        }
        if step > 0 && rng.below(2048) == 0 {
            now += Duration::from_millis(100);
            core.poll_timeout(now);
            model.closed(&mut core);
        }
        bounds(&core, &model, cfg.max_concurrent_streams);
        if result.stop == ReceiveStop::Closing
            || (consumed == wire.len() && result.stop == ReceiveStop::NeedInput)
        {
            stopped = true;
            break;
        }
    }
    assert!(
        stopped,
        "bounded receive loop exhausted without a stop condition"
    );
    let drain = case % 2 == 0 && core.error().is_none() && !core.is_closed();
    let nonce = (case as u64).to_be_bytes();
    let acknowledgment = if drain {
        frame(6, 1, 0, &nonce)
    } else {
        Vec::new()
    };
    let mut ack_at = 0;
    for step in 0..FINISH_STEPS {
        now += Duration::from_micros(1);
        if drain && core.error().is_none() && !core.is_closed() {
            let _ = core.graceful_shutdown(now, nonce);
        }
        if step >= FINISH_STEPS / 2 && ack_at < acknowledgment.len() {
            let input = &acknowledgment[ack_at..];
            let result = core.receive(input, false, now, Budget::default(), &mut model);
            assert!(result.consumed <= input.len());
            ack_at += result.consumed;
        }
        if step == FINISH_STEPS - 1 && case % 3 == 1 {
            let result = core.receive(&[], true, now, Budget::default(), &mut model);
            assert_eq!(result.consumed, 0);
        }
        model.release(&mut core, rng, true);
        pump(&mut core, &mut model, rng, now, &cfg, owner);
        transport(&mut core, &mut held, rng, now, true);
        model.closed(&mut core);
        bounds(&core, &model, cfg.max_concurrent_streams);
        if core.is_closed() {
            break;
        }
    }
    // Deliberately cross every finite frame/send/drain wait, including a
    // retained output batch. No timeout can manufacture successful drain.
    now += Duration::from_secs(1);
    core.poll_timeout(now);
    core.abort();
    if let Some((batch, _)) = held.take() {
        assert_eq!(
            core.output_drained(batch.id, 1, now),
            Err(ApiError::InvalidBatch)
        );
    }
    model.closed(&mut core);
    assert!(core.take_closed().is_none());
    assert!(core.take_ready_work().is_none());
    assert!(core.is_closed());
    assert_eq!((core.output_bytes(), core.output_frames()), (0, 0));
    stale_operations(&mut core, &model);
    drop(core);
    let ledger = model.ledger.borrow();
    assert!(!ledger.ownership_violation);
    for life in &ledger.lives {
        assert_eq!(
            (life.owner, life.closed, life.dropped),
            (Owner::Dropped, 1, 1)
        );
        assert!(life.ends <= 1);
    }
}

#[test]
fn connection_survives_200k_deterministic_inputs_splits_and_owner_interleavings() {
    let mut rng = Rng(SEED);
    let seeds = corpus();
    let epoch = Instant::now();
    for case in 0..CASES {
        let input = if case % 257 == 0 {
            seeds[4].clone() // large response / output backpressure profile
        } else if case % 4096 == 1 {
            seeds[5].clone() // enough mandatory replies to pressure descriptors
        } else {
            match case % 4 {
                0 => rng.bytes(512),
                1 => {
                    let seed = rng.below(seeds.len());
                    rng.mutate(&seeds[seed])
                }
                2 => {
                    let seed = rng.below(seeds.len());
                    seeds[seed].clone()
                }
                _ => {
                    let mut input = preface();
                    input.extend(rng.bytes(512));
                    input
                }
            }
        };
        assert!(input.len() <= WIRE_LIMIT);
        run_case(case, &input, &mut rng, epoch);
    }
}
