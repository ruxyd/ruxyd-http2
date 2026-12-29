//! Server connection state and host contract.

use crate::{
    error::{ApiError, ConnectionError, ErrorCode},
    flow::{INITIAL_WINDOW_SIZE, MAX_WINDOW_SIZE, ReceiveWindow, SendWindow},
    frame::{self, Header, HeaderDecoder},
    hpack::{self, Decoder, FieldSection, Fields},
    limits::*,
    output::{BatchId, ControlReservation, Marker, Output, OutputBatch},
    request::Head,
    settings::{self, PeerSettings, Setting},
    streams::{BodyError, Closed, ClosedReason, ReadyReason, StreamRef, Streams, WorkLease},
    wire::Wire,
};
use std::time::Instant;

mod body;
mod control;
mod headers;
mod lifecycle;
mod receive;
mod send;
#[cfg(test)]
mod tests;
mod turns;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReceiveStop {
    NeedInput,
    OutputBlocked,
    BudgetExhausted,
    Closing,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Received {
    pub consumed: usize,
    pub stop: ReceiveStop,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SendResult {
    Accepted,
    OutputBlocked,
    TooLarge,
    Gone,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DataStop {
    Complete,
    OutputBlocked,
    FlowBlocked,
    Gone,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DataSent {
    pub consumed: usize,
    pub end_stream_accepted: bool,
    pub stop: DataStop,
}

pub enum Admitted<W> {
    Accept(W),
    AcceptDiscardBody(W),
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BodyAction {
    Accepted,
    TooLarge,
    Malformed,
    Cancelled,
}

pub trait Host {
    type Work;
    /// Formatter only: no routing, admission or hooks for protocol responses.
    fn protocol_response(&mut self, stream: StreamRef, status: u16, head_only: bool) -> Self::Work;
    fn request(&mut self, stream: StreamRef, head: &Head, end_stream: bool)
    -> Admitted<Self::Work>;
    /// All payload must be consumed or stored within an existing host grant.
    /// Release consumed credit explicitly after `receive` returns.
    fn data(&mut self, stream: StreamRef, work: &mut Self::Work, payload: &[u8]) -> BodyAction;
    fn end(
        &mut self,
        stream: StreamRef,
        work: &mut Self::Work,
        trailers: Option<&Fields>,
    ) -> BodyAction;
}

/// Frame-local state. HEADERS and DATA are never buffered as a payload;
/// control frames retain at most the advertised local frame size.
struct PendingFrame {
    header: Header,
    offset: usize,
    payload: Vec<u8>,
    prefix: [u8; 6],
    prefix_used: usize,
    content_start: usize,
    content_end: usize,
    initialized: bool,
    reservation: Option<ControlReservation>,
    stream: Option<StreamRef>,
    discard: bool,
    stream_error: Option<ErrorCode>,
    progress: bool,
    setting_cursor: usize,
    window_cursor: usize,
    window_delta: i64,
    window_slots: usize,
    changed: bool,
    table_changed: bool,
    effect_applied: bool,
    flow_resumed: bool,
}

impl PendingFrame {
    fn new(header: Header, stream_error: Option<ErrorCode>) -> Self {
        let content_start = if matches!(header.kind, frame::HEADERS | frame::DATA) {
            usize::from(header.has(frame::PADDED))
                + if header.kind == frame::HEADERS && header.has(frame::PRIORITY_FLAG) {
                    5
                } else {
                    0
                }
        } else {
            0
        };
        Self {
            header,
            offset: 0,
            payload: Vec::new(),
            prefix: [0; 6],
            prefix_used: 0,
            content_start,
            content_end: header.length,
            initialized: false,
            reservation: None,
            stream: None,
            discard: false,
            stream_error,
            progress: false,
            setting_cursor: 0,
            window_cursor: 0,
            window_delta: 0,
            window_slots: 0,
            changed: false,
            table_changed: false,
            effect_applied: false,
            flow_resumed: false,
        }
    }
}

struct Section {
    id: u32,
    stream: Option<StreamRef>,
    trailer: bool,
    end_stream: bool,
    encoded: usize,
    intermediate: usize,
    refuse: bool,
    closed_error: bool,
    ignore: bool,
}

/// An owner ID must be unique among concurrently live connections handled
/// by a host. Keep it unchanged across worker moves. It guards WorkLease
/// and batch handoff against applying a completion to a different socket.
pub struct Connection<W> {
    config: Config,
    output: Output,
    streams: Streams<W>,
    peer: PeerSettings,
    decoder: Decoder,
    recv_window: ReceiveWindow,
    send_window: SendWindow,
    preface: usize,
    header: HeaderDecoder,
    pending: Option<PendingFrame>,
    section: Option<Section>,
    validating: Option<headers::Validating>,
    first_settings: bool,
    settings_ack_pending: bool,
    encoder_update_pending: bool,
    highest_received: u32,
    highest_processed: u32,
    no_progress: usize,
    /// WINDOW_UPDATEs still expected for DATA that already left the server.
    credit_returns: usize,
    /// IDs skipped by the peer, which it can never open any more.
    skipped_ids: std::collections::VecDeque<std::ops::Range<u32>>,
    reset_balance: usize,
    error: Option<ConnectionError>,
    accepting: bool,
    frame_since: Option<Instant>,
    section_since: Option<Instant>,
    send_since: Option<Instant>,
    /// Most recent host-supplied clock value. Core send operations never read
    /// a system clock, including when work becomes ready without new input.
    last_now: Instant,
    drain: Option<Drain>,
    altsvc: crate::altsvc::Advertisements,
    aborted: bool,
    eof_received: bool,
    goaway_pending: bool,
    request_count: u64,
    local_resets: usize,
    credit_ready: std::collections::VecDeque<StreamRef>,
    reset_ready: std::collections::VecDeque<StreamRef>,
    output_turns: turns::Turns,
    credit_turns: turns::Turns,
    history: std::collections::VecDeque<(u32, ClosedReason, Instant)>,
}

struct Drain {
    ping: [u8; 8],
    ping_sent_at: Option<Instant>,
    ping_drained: bool,
    acknowledged: bool,
    final_sent: bool,
    ack_expired: bool,
}

impl<W> Connection<W> {
    pub fn new(config: Config, owner: u64, now: Instant) -> Result<Self, ConfigError> {
        config.validate()?;
        if now.checked_add(config.header_timeout).is_none()
            || now.checked_add(config.send_timeout).is_none()
        {
            return Err(ConfigError("protocol timeout exceeds the host clock range"));
        }
        let mut output = Output::new(owner);
        let mut settings_payload = Vec::new();
        for setting in [
            Setting {
                identifier: settings::MAX_CONCURRENT_STREAMS,
                value: config.max_concurrent_streams as u32,
            },
            Setting {
                identifier: settings::MAX_HEADER_LIST_SIZE,
                value: config.max_field_section as u32,
            },
            Setting {
                identifier: settings::MAX_FRAME_SIZE_SETTING,
                value: MAX_RECEIVED_FRAME as u32,
            },
        ] {
            settings_payload.extend_from_slice(&setting.encode());
        }
        if config.stream_window != INITIAL_WINDOW_SIZE {
            let window = Setting {
                identifier: settings::INITIAL_WINDOW_SIZE,
                value: config.stream_window,
            };
            settings_payload.extend_from_slice(&window.encode());
        }
        assert!(output.frame(frame::SETTINGS, 0, 0, &settings_payload, true, None));
        // SETTINGS change only the streams' windows.
        assert!(output.frame(
            frame::WINDOW_UPDATE,
            0,
            0,
            &(MAX_WINDOW_SIZE - INITIAL_WINDOW_SIZE).to_be_bytes(),
            true,
            None
        ));
        let recv_window = ReceiveWindow::new(MAX_WINDOW_SIZE).expect("the largest window");
        Ok(Self {
            streams: Streams::new(owner, config.max_concurrent_streams),
            decoder: Decoder::new(settings::DEFAULT_HEADER_TABLE_SIZE as usize),
            config,
            output,
            peer: PeerSettings::default(),
            recv_window,
            send_window: SendWindow::new(INITIAL_WINDOW_SIZE as i32),
            preface: 0,
            header: HeaderDecoder::default(),
            pending: None,
            section: None,
            validating: None,
            first_settings: true,
            settings_ack_pending: true,
            encoder_update_pending: true,
            highest_received: 0,
            highest_processed: 0,
            no_progress: 0,
            credit_returns: 0,
            skipped_ids: Default::default(),
            reset_balance: 0,
            error: None,
            accepting: true,
            frame_since: Some(now),
            section_since: None,
            send_since: Some(now),
            last_now: now,
            drain: None,
            altsvc: crate::altsvc::Advertisements::default(),
            aborted: false,
            eof_received: false,
            goaway_pending: false,
            request_count: 0,
            local_resets: 0,
            credit_ready: std::collections::VecDeque::new(),
            reset_ready: std::collections::VecDeque::new(),
            output_turns: turns::Turns::default(),
            credit_turns: turns::Turns::default(),
            history: std::collections::VecDeque::new(),
        })
    }

    /// Preserve the transport's original accept/header clock without moving
    /// the new server SETTINGS output's send clock into the past.
    pub fn new_with_preface_started(
        config: Config,
        owner: u64,
        now: Instant,
        started: Instant,
    ) -> Result<Self, ConfigError> {
        let mut connection = Self::new(config, owner, now)?;
        connection.frame_since = Some(started.min(now));
        Ok(connection)
    }

    pub fn peer_settings(&self) -> &PeerSettings {
        &self.peer
    }
    pub fn error(&self) -> Option<ConnectionError> {
        self.error
    }
    pub fn active_streams(&self) -> usize {
        self.streams.active()
    }
    pub fn highest_processed_stream(&self) -> u32 {
        self.highest_processed
    }
    pub fn stream_id(&self, stream: StreamRef) -> Option<u32> {
        self.streams.get(stream).map(|s| s.id)
    }
    /// Accepted output for this active generation, including flow-blocked
    /// frames and bytes handed to the transport but not yet drained.
    pub fn stream_output_pending(&self, stream: StreamRef) -> bool {
        self.streams
            .open(stream)
            .is_some_and(|s| self.output.stream_pending(s.id))
    }
    pub fn has_output(&self) -> bool {
        self.output_ready(self.settings_block_data())
    }
    pub fn output_bytes(&self) -> usize {
        self.output.charged_bytes()
    }
    pub fn output_frames(&self) -> usize {
        self.output.charged_frames()
    }
    pub fn take_output(&mut self, max_bytes: usize) -> Option<OutputBatch> {
        self.take_output_into(max_bytes, &mut Wire::default())
    }

    /// [`Self::take_output`] gathering into the host's empty `wire`, which
    /// only a returned batch takes away.
    pub fn take_output_into(&mut self, max_bytes: usize, wire: &mut Wire) -> Option<OutputBatch> {
        let settings_pending = self.settings_block_data();
        let connection_window = self.send_window.remaining();
        let streams = &self.streams;
        let batch =
            self.output
                .take_with_credit(max_bytes, wire, |id, queued_conn, queued_stream| {
                    Self::wire_credit(
                        streams,
                        connection_window,
                        settings_pending,
                        id,
                        queued_conn,
                        queued_stream,
                    )
                });
        self.refresh_send_wait();
        batch
    }

    fn output_ready(&self, settings_pending: bool) -> bool {
        self.output
            .has_ready_with_credit(|id, queued_conn, queued_stream| {
                Self::wire_credit(
                    &self.streams,
                    self.send_window.remaining(),
                    settings_pending,
                    id,
                    queued_conn,
                    queued_stream,
                )
            })
    }

    fn wire_credit(
        streams: &Streams<W>,
        connection_window: i32,
        settings_pending: bool,
        id: u32,
        queued_conn: usize,
        queued_stream: usize,
    ) -> usize {
        if settings_pending {
            return 0;
        }
        let Some(stream) = streams.find(id).and_then(|r| streams.open(r)) else {
            return 0;
        };
        // Queue acceptance already debited these bytes. Add only unstarted
        // reservations back to obtain the peer's actual wire-start allowance.
        // Output bounds both queued counts to OUTPUT_LIMIT, so i64 is ample.
        let connection = i64::from(connection_window) + queued_conn as i64;
        let stream = i64::from(stream.send_window.remaining()) + queued_stream as i64;
        connection.min(stream).max(0) as usize
    }
    pub fn take_ready_work(&mut self) -> Option<WorkLease<W>> {
        self.give_turn();
        self.streams.take_ready()
    }
    pub fn return_work(&mut self, work: WorkLease<W>) -> Result<(), WorkLease<W>> {
        self.streams.return_work(work)
    }
    pub fn take_closed(&mut self) -> Option<Closed<W>> {
        self.streams.take_closed()
    }
    pub fn notify_ready(&mut self, stream: StreamRef, reason: ReadyReason) -> bool {
        self.streams.notify(stream, reason)
    }

    pub fn output_drained(
        &mut self,
        id: BatchId,
        bytes: usize,
        now: Instant,
    ) -> Result<(), ApiError> {
        self.last_now = now;
        self.output.check_drain(id, bytes)?;
        let mut left = bytes;
        while let Some(part) = self.output.drain_next(&mut left) {
            if let Some(stream_id) = part.stream_id {
                Self::note_output_progress(&mut self.streams, stream_id, now);
            }
            if part.data_sent {
                // Delivered payload is progress even when window updates
                // arrive before any sender had to wait for them.
                self.no_progress = 0;
                self.credit_returns = self.credit_returns.saturating_add(CREDIT_RETURNS_PER_DATA);
            }
            if let Some(marker) = part.marker {
                self.complete_marker(marker, now);
            }
        }
        self.send_since = self.output_ready(false).then_some(now);
        self.output_turns.retry();
        self.retry_control();
        Ok(())
    }

    /// The last byte of a marked frame actually left the server.
    fn complete_marker(&mut self, marker: Marker, now: Instant) {
        match marker {
            Marker::End(reference) => {
                let complete = if let Some(stream) =
                    self.streams.open_mut(reference).filter(|s| !s.end_drained)
                {
                    stream.end_drained = true;
                    if stream.application_request && !stream.body_failed {
                        self.reset_balance = self.reset_balance.saturating_sub(1);
                    }
                    if let Some(code) = stream.cleanup_reset.filter(|_| !stream.remote_end) {
                        stream.pending_reset = Some(code);
                        self.reset_ready.push_back(reference);
                    } else if !stream.remote_end && stream.discard && stream.body_error.is_none() {
                        stream.pending_reset = Some(ErrorCode::NoError);
                        self.reset_ready.push_back(reference);
                    }
                    stream.remote_end
                        && stream.pending_reset.is_none()
                        && stream.body_error.is_none()
                } else {
                    false
                };
                if complete {
                    self.complete_stream(reference);
                }
            }
            Marker::DrainPing(payload) => {
                if let Some(drain) = self.drain.as_mut().filter(|d| d.ping == payload) {
                    drain.ping_drained = true;
                    drain.ping_sent_at = Some(now);
                }
            }
        }
    }

    pub fn release(&mut self, reference: StreamRef, bytes: usize) -> Result<(), ApiError> {
        let stream = self
            .streams
            .open_mut(reference)
            .filter(|s| !s.discard)
            .ok_or(ApiError::StaleStream)?;
        if bytes > stream.unreturned {
            return Err(ApiError::OverRelease);
        }
        stream
            .recv_window
            .release(bytes)
            .map_err(|_| ApiError::OverRelease)?;
        self.recv_window
            .release(bytes)
            .map_err(|_| ApiError::OverRelease)?;
        stream.unreturned -= bytes;
        self.queue_credit(reference);
        self.flush_credit();
        Ok(())
    }

    /// Lets the peer send `bytes` more content of this request before the host
    /// releases any. The window keeps the size until the request ends.
    pub fn grow_receive_window(
        &mut self,
        reference: StreamRef,
        bytes: u32,
    ) -> Result<(), ApiError> {
        self.streams
            .open_mut(reference)
            .ok_or(ApiError::StaleStream)?
            .recv_window
            .grow(bytes)
            .map_err(|_| ApiError::InvalidState)?;
        self.queue_credit(reference);
        self.flush_credit();
        Ok(())
    }

    fn flush_credit(&mut self) {
        if self.recv_window.update_due() && self.output.can_queue(frame::HEADER_LEN + 4, 1, true) {
            let n = self.recv_window.take_update();
            self.output
                .frame(frame::WINDOW_UPDATE, 0, 0, &n.to_be_bytes(), true, None);
        }
        while let Some(&reference) = self.credit_ready.front() {
            let Some(stream) = self.streams.open_mut(reference) else {
                self.credit_ready.pop_front();
                continue;
            };
            if stream.remote_end || !stream.recv_window.update_due() {
                stream.credit_queued = false;
                self.credit_ready.pop_front();
                continue;
            }
            if !self.output.can_queue(frame::HEADER_LEN + 4, 1, true) {
                break;
            }
            let n = stream.recv_window.take_update();
            self.output.frame(
                frame::WINDOW_UPDATE,
                0,
                stream.id,
                &n.to_be_bytes(),
                true,
                None,
            );
            stream.credit_queued = false;
            self.credit_ready.pop_front();
        }
    }

    fn reclaim(&mut self, reference: StreamRef) {
        if let Some(stream) = self.streams.get_mut(reference) {
            let n = std::mem::take(&mut stream.unreturned);
            self.recv_window
                .release(n)
                .expect("content credit returned once");
        }
    }

    /// Retryable local reset. When a wire reply is needed, stream/work state
    /// changes only after it has room. Already-started output stays contiguous.
    pub fn reset(&mut self, reference: StreamRef, code: ErrorCode) -> SendResult {
        let Some(s) = self.streams.open(reference) else {
            return SendResult::Gone;
        };
        let id = s.id;
        if s.remote_end && (s.end_drained || self.output.has_started_end(reference)) {
            if code == ErrorCode::NoError && !s.end_drained {
                // A started terminal group already closes this completed
                // request. Preserve its actual completion marker and W.
                return SendResult::Accepted;
            }
            if self.discard_stream_output(id).is_err() {
                self.fail(
                    ErrorCode::FlowControlError,
                    "cancelled output window overflow",
                );
                return SendResult::Gone;
            }
            self.close_local_reset(reference, code);
            return SendResult::Accepted;
        }
        if !self.output.can_queue(frame::HEADER_LEN + 4, 1, true) {
            self.wait_output(reference);
            return SendResult::OutputBlocked;
        }
        if self.discard_stream_output(id).is_err() {
            self.fail(
                ErrorCode::FlowControlError,
                "cancelled output window overflow",
            );
            return SendResult::Gone;
        }
        assert!(self.output.frame(
            frame::RST_STREAM,
            0,
            id,
            &(code as u32).to_be_bytes(),
            true,
            None
        ));
        self.close_local_reset(reference, code);
        SendResult::Accepted
    }

    fn close_local_reset(&mut self, reference: StreamRef, code: ErrorCode) {
        let cause = self
            .streams
            .get(reference)
            .and_then(|s| s.cleanup_reset)
            .unwrap_or(code);
        self.close_with_local_budget(reference, ClosedReason::LocalReset(code), cause);
    }

    pub(super) fn complete_stream(&mut self, reference: StreamRef) {
        let cause = self
            .streams
            .get(reference)
            .and_then(|s| s.cleanup_reset)
            .unwrap_or(ErrorCode::NoError);
        self.close_with_local_budget(reference, ClosedReason::Complete, cause);
    }

    fn close_with_local_budget(
        &mut self,
        reference: StreamRef,
        reason: ClosedReason,
        cause: ErrorCode,
    ) {
        if self.streams.open(reference).is_none() {
            return;
        }
        if !matches!(
            cause,
            ErrorCode::NoError | ErrorCode::Cancel | ErrorCode::RefusedStream
        ) {
            self.local_resets += 1;
        }
        self.close_stream(reference, reason);
        if self.local_resets > MAX_LOCAL_ERROR_RESETS {
            self.fail(ErrorCode::EnhanceYourCalm, "local error reset budget");
        }
        self.refresh_send_wait();
    }

    fn fail(&mut self, code: ErrorCode, reason: &'static str) {
        if self.error.is_some() || self.aborted {
            return;
        }
        self.error = Some(ConnectionError::new(code, reason));
        self.accepting = false;
        self.goaway_pending = true;
        self.validating = None;
        // A timeout may fail a frame between receive calls. Give its reserved
        // control space back before queuing the fatal GOAWAY; no receive
        // continuation will run to release that token once we are closing.
        if let Some(reservation) = self.pending.as_mut().and_then(|f| f.reservation.take()) {
            self.output
                .release_control(reservation)
                .expect("pending frame reservation");
        }
        let refs: Vec<_> = self.streams.refs().collect();
        for r in refs {
            if let Some(id) = self.streams.get(r).map(|s| s.id) {
                // A failed connection cannot restart flow-blocked DATA whose
                // stream is about to close. Keep a started frame contiguous,
                // discard every unsent group, then flush the fatal GOAWAY.
                let _ = self.discard_stream_output(id);
            }
            self.close_stream(r, ClosedReason::Connection(code));
        }
        self.flush_goaway();
        self.send_since.get_or_insert(self.last_now);
    }

    pub fn abort(&mut self) {
        self.abort_with_reason(ClosedReason::Aborted);
    }

    fn abort_with_reason(&mut self, reason: ClosedReason) {
        self.accepting = false;
        self.aborted = true;
        let refs: Vec<_> = self.streams.refs().collect();
        for r in refs {
            self.close_stream(r, reason);
        }
        self.output.abort();
        self.altsvc.clear();
        self.drain = None;
        self.pending = None;
        self.section = None;
        self.validating = None;
        self.frame_since = None;
        self.section_since = None;
        self.send_since = None;
    }

    /// Starts a two-GOAWAY drain. Host supplies a fresh opaque PING nonce.
    pub fn graceful_shutdown(&mut self, now: Instant, ping: [u8; 8]) -> SendResult {
        self.last_now = now;
        if self.aborted || self.error.is_some() || self.eof_received {
            return SendResult::Gone;
        }
        self.accepting = false;
        if self.drain.is_some() {
            return SendResult::Accepted;
        }
        if !self.output.can_queue(2 * frame::HEADER_LEN + 16, 2, true) {
            return SendResult::OutputBlocked;
        }
        let mut payload = frame::MAX_STREAM_ID.to_be_bytes().to_vec();
        payload.extend_from_slice(&(ErrorCode::NoError as u32).to_be_bytes());
        self.output.frame(frame::GOAWAY, 0, 0, &payload, true, None);
        self.output.frame(
            frame::PING,
            0,
            0,
            &ping,
            true,
            Some(Marker::DrainPing(ping)),
        );
        self.accepting = false;
        self.drain = Some(Drain {
            ping,
            ping_sent_at: None,
            ping_drained: false,
            acknowledged: false,
            final_sent: false,
            ack_expired: false,
        });
        self.send_since.get_or_insert(now);
        SendResult::Accepted
    }

    /// Ends an idle connection in one step: a GOAWAY naming the last stream
    /// processed, then the close, without first announcing it and waiting for
    /// the peer ([`Self::graceful_shutdown`]). The peer may retry any request
    /// it sent meanwhile (RFC 9113 section 6.8).
    pub fn close_idle(&mut self, now: Instant) -> SendResult {
        self.last_now = now;
        if self.aborted || self.error.is_some() || self.eof_received {
            return SendResult::Gone;
        }
        self.accepting = false;
        self.drain.get_or_insert(Drain {
            ping: [0; 8],
            ping_sent_at: None,
            ping_drained: false,
            acknowledged: true,
            final_sent: false,
            ack_expired: false,
        });
        self.finish_drain();
        self.send_since.get_or_insert(now);
        SendResult::Accepted
    }

    pub fn next_deadline(&self) -> Option<Instant> {
        self.next_deadline_with_input(None)
    }

    pub fn next_deadline_with_input(
        &self,
        pending_received_at: Option<Instant>,
    ) -> Option<Instant> {
        self.frame_since
            .into_iter()
            .chain(self.section_since)
            .filter_map(|t| t.checked_add(self.config.header_timeout))
            .filter(|&deadline| pending_received_at.is_none_or(|received| received >= deadline))
            .chain(
                self.send_since
                    .and_then(|t| t.checked_add(self.config.send_timeout)),
            )
            .chain(
                self.drain
                    .as_ref()
                    .filter(|d| !d.final_sent && !d.ack_expired)
                    .and_then(|d| {
                        d.ping_sent_at
                            .and_then(|t| t.checked_add(self.drain_ack_wait()))
                    }),
            )
            .min()
    }

    fn drain_ack_wait(&self) -> std::time::Duration {
        DRAIN_ACK_WAIT.min(self.config.send_timeout)
    }

    pub fn poll_timeout(&mut self, now: Instant) {
        self.poll_timeout_with_input(now, None);
    }

    pub fn poll_timeout_with_input(&mut self, now: Instant, pending_received_at: Option<Instant>) {
        self.last_now = now;
        self.refresh_send_wait();
        if self
            .frame_since
            .into_iter()
            .chain(self.section_since)
            .any(|since| {
                now.saturating_duration_since(since) >= self.config.header_timeout
                    && pending_received_at.is_none_or(|received| {
                        received.saturating_duration_since(since) >= self.config.header_timeout
                    })
            })
        {
            self.fail(ErrorCode::ProtocolError, "incomplete input deadline");
        }
        if self
            .send_since
            .is_some_and(|since| now.saturating_duration_since(since) >= self.config.send_timeout)
        {
            self.abort_with_reason(ClosedReason::Timeout);
        }
        let ack_wait = self.drain_ack_wait();
        if let Some(drain) = self.drain.as_mut()
            && drain
                .ping_sent_at
                .is_some_and(|sent| now.saturating_duration_since(sent) >= ack_wait)
            && !drain.acknowledged
        {
            drain.ack_expired = true;
        }
        self.retry_control();
    }

    fn finish_drain(&mut self) {
        if self
            .drain
            .as_ref()
            .is_some_and(|d| d.acknowledged && !d.final_sent)
        {
            let mut payload = self.highest_processed.to_be_bytes().to_vec();
            payload.extend_from_slice(&(ErrorCode::NoError as u32).to_be_bytes());
            if self.output.frame(frame::GOAWAY, 0, 0, &payload, true, None) {
                self.drain.as_mut().unwrap().final_sent = true;
            }
        }
    }

    pub fn is_closed(&self) -> bool {
        self.aborted
            || (!self.output.pending()
                && !self.goaway_pending
                && self.streams.active() == 0
                && (self.error.is_some()
                    || self.eof_received
                    || self
                        .drain
                        .as_ref()
                        .is_some_and(|d| d.final_sent || d.ack_expired)))
    }
}
