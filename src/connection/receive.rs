//! Incremental input with independent byte/frame/inner-operation budgets.
use super::*;

/// Covers a mandatory ACK/reset plus a fatal GOAWAY. Kept charged across
/// a partial frame, independently of the application's output reserve.
const FRAME_REPLY_BYTES: usize = 64;
const FRAME_REPLY_DESCRIPTORS: usize = 4;
enum Drive {
    Done,
    NeedInput,
    Budget,
    Output,
}

impl<W> Connection<W> {
    pub fn receive<H: Host<Work = W>>(
        &mut self,
        input: &[u8],
        eof: bool,
        now: Instant,
        mut budget: Budget,
        host: &mut H,
    ) -> Received {
        self.receive_timestamped(input, eof, now, now, &mut budget, host)
    }

    /// `received_at` is the first socket-receive timestamp of this input
    /// batch. Queueing, output backpressure and budget yields may postpone
    /// parsing, but do not refresh a frame/section's original header clock.
    /// `now` remains the processing/output/deadline comparison clock.
    /// What is left of `budget` serves the batches that follow.
    pub fn receive_timestamped<H: Host<Work = W>>(
        &mut self,
        input: &[u8],
        eof: bool,
        now: Instant,
        received_at: Instant,
        budget: &mut Budget,
        host: &mut H,
    ) -> Received {
        self.last_now = now;
        let received_at = received_at.min(now);
        let mut consumed = 0;
        self.retry_control();
        if self.error.is_some() || self.aborted {
            return Received {
                consumed,
                stop: ReceiveStop::Closing,
            };
        }
        if self.streams.has_leases() {
            return Received {
                consumed,
                stop: ReceiveStop::BudgetExhausted,
            };
        }
        loop {
            if self.error.is_some() || self.aborted {
                return Received {
                    consumed,
                    stop: ReceiveStop::Closing,
                };
            }
            if consumed == input.len() && self.pending.is_none() {
                break;
            }
            if consumed < input.len() && self.header_timed_out(received_at) {
                self.fail(
                    ErrorCode::ProtocolError,
                    "input arrived after header deadline",
                );
                return Received {
                    consumed,
                    stop: ReceiveStop::Closing,
                };
            }
            if budget.bytes == 0 || budget.frames == 0 || budget.operations == 0 {
                return Received {
                    consumed,
                    stop: ReceiveStop::BudgetExhausted,
                };
            }
            if self.preface < crate::PREFACE.len() {
                if consumed == input.len() {
                    break;
                }
                if input[consumed] != crate::PREFACE[self.preface] {
                    self.fail(ErrorCode::ProtocolError, "invalid client preface");
                    return Received {
                        consumed,
                        stop: ReceiveStop::Closing,
                    };
                }
                self.preface += 1;
                consumed += 1;
                budget.bytes -= 1;
                budget.operations -= 1;
                continue;
            }
            if self.pending.is_none() {
                if consumed == input.len() {
                    break;
                }
                self.frame_since.get_or_insert(received_at);
                let n = (input.len() - consumed)
                    .min(budget.bytes)
                    .min(budget.operations);
                let (used, header) = self.header.push(&input[consumed..consumed + n]);
                consumed += used;
                budget.bytes -= used;
                budget.operations -= used;
                let Some(header) = header else {
                    continue;
                };
                let stream_error = match header.validate_server(MAX_RECEIVED_FRAME) {
                    Ok(()) => None,
                    Err(error) if error.stream_id.is_some() => Some(error.code),
                    Err(error) => {
                        self.fail(error.code, "invalid frame envelope");
                        return Received {
                            consumed,
                            stop: ReceiveStop::Closing,
                        };
                    }
                };
                // The only payload that is kept until the frame is complete.
                if header.kind == frame::SETTINGS && header.length > frame::DEFAULT_MAX_FRAME_SIZE {
                    self.fail(ErrorCode::EnhanceYourCalm, "SETTINGS frame too large");
                    return Received {
                        consumed,
                        stop: ReceiveStop::Closing,
                    };
                }
                if self.first_settings && (header.kind != frame::SETTINGS || header.has(frame::ACK))
                {
                    self.fail(
                        ErrorCode::ProtocolError,
                        "first client frame is not SETTINGS",
                    );
                    return Received {
                        consumed,
                        stop: ReceiveStop::Closing,
                    };
                }
                if self
                    .section
                    .as_ref()
                    .is_some_and(|s| header.kind != frame::CONTINUATION || header.stream_id != s.id)
                    || (self.section.is_none() && header.kind == frame::CONTINUATION)
                {
                    self.fail(ErrorCode::ProtocolError, "interleaved field section");
                    return Received {
                        consumed,
                        stop: ReceiveStop::Closing,
                    };
                }
                self.pending = Some(PendingFrame::new(header, stream_error));
            }
            let mut pending = self.pending.take().unwrap();
            let before = pending.offset;
            let drive = self.drive_frame(
                &mut pending,
                &input[consumed..],
                &mut consumed,
                budget,
                host,
            );
            // A slow upload has as long for a part of a large frame as for a
            // frame of the initial size.
            let part = |offset| offset / frame::DEFAULT_MAX_FRAME_SIZE;
            if pending.header.kind == frame::DATA && part(pending.offset) != part(before) {
                self.frame_since = Some(received_at);
            }
            match drive {
                Drive::Done => {
                    if let Some(reservation) = pending.reservation.take() {
                        self.output
                            .release_control(reservation)
                            .expect("one frame reservation");
                    }
                    self.commit_frame(&mut pending, host);
                    budget.frames -= 1;
                    self.first_settings = false;
                    self.frame_since = None;
                    if pending.progress {
                        self.no_progress = 0;
                    } else if pending.returns != 0 {
                        self.no_progress = self.no_progress.saturating_sub(pending.returns);
                    } else if pending.header.kind == frame::WINDOW_UPDATE
                        && self.credit_returns != 0
                    {
                        self.credit_returns -= 1;
                    } else {
                        self.no_progress += 1;
                        if self.no_progress > MAX_NO_PROGRESS_FRAMES {
                            self.fail(ErrorCode::EnhanceYourCalm, "no progress frame budget");
                        }
                    }
                    self.retry_control();
                }
                Drive::Output => {
                    self.pending = Some(pending);
                    return Received {
                        consumed,
                        stop: ReceiveStop::OutputBlocked,
                    };
                }
                Drive::Budget => {
                    self.pending = Some(pending);
                    return Received {
                        consumed,
                        stop: ReceiveStop::BudgetExhausted,
                    };
                }
                Drive::NeedInput => {
                    self.pending = Some(pending);
                    break;
                }
            }
        }
        if eof && self.error.is_none() && !self.aborted {
            let incomplete = self.preface != crate::PREFACE.len()
                || self.first_settings
                || self.pending.is_some()
                || self.frame_since.is_some()
                || self.section.is_some()
                || self
                    .streams
                    .refs()
                    .any(|r| self.streams.open(r).is_some_and(|s| !s.remote_end));
            if incomplete {
                self.fail(ErrorCode::ProtocolError, "truncated input");
            } else {
                self.accepting = false;
                self.eof_received = true;
                self.goaway_pending |= self.drain.is_none();
                self.retry_control();
            }
        }
        Received {
            consumed,
            stop: if self.error.is_some() || self.aborted || self.eof_received {
                ReceiveStop::Closing
            } else {
                ReceiveStop::NeedInput
            },
        }
    }

    fn drive_frame<H: Host<Work = W>>(
        &mut self,
        f: &mut PendingFrame,
        input: &[u8],
        consumed: &mut usize,
        budget: &mut Budget,
        host: &mut H,
    ) -> Drive {
        if f.reservation.is_none() {
            let Some(reservation) = self
                .output
                .reserve_control(FRAME_REPLY_BYTES, FRAME_REPLY_DESCRIPTORS)
            else {
                return Drive::Output;
            };
            f.reservation = Some(reservation);
        }
        if !f.initialized {
            f.initialized = true;
            if f.stream_error.is_some() {
                f.discard = true;
            } else {
                self.begin_frame(f);
            }
        }
        if self.error.is_some() {
            return Drive::Done;
        }
        let mut cursor = 0;
        while f.offset < f.header.length {
            if budget.bytes == 0 || budget.operations == 0 {
                return Drive::Budget;
            }
            if cursor == input.len() {
                return Drive::NeedInput;
            }
            if f.offset < f.content_start && matches!(f.header.kind, frame::HEADERS | frame::DATA) {
                let n = (f.content_start - f.offset)
                    .min(input.len() - cursor)
                    .min(budget.bytes)
                    .min(budget.operations);
                f.prefix[f.prefix_used..f.prefix_used + n]
                    .copy_from_slice(&input[cursor..cursor + n]);
                f.prefix_used += n;
                if f.header.has(frame::PADDED) && f.prefix_used != 0 {
                    let pad = usize::from(f.prefix[0]);
                    if pad >= f.header.length || f.header.length - pad < f.content_start {
                        self.fail(ErrorCode::ProtocolError, "padding exceeds frame content");
                        return Drive::Done;
                    }
                    f.content_end = f.header.length - pad;
                }
                if f.header.kind == frame::DATA {
                    self.return_frame_credit(f, n);
                }
                f.offset += n;
                cursor += n;
                *consumed += n;
                budget.bytes -= n;
                budget.operations -= n;
                continue;
            }
            let content = f.offset < f.content_end;
            let boundary = if content {
                f.content_end
            } else {
                f.header.length
            };
            let n = (boundary - f.offset)
                .min(input.len() - cursor)
                .min(budget.bytes);
            let slice = &input[cursor..cursor + n];
            let used = if content
                && matches!(f.header.kind, frame::HEADERS | frame::CONTINUATION)
                && !f.discard
            {
                match self.decoder.decode_budgeted(slice, &mut budget.operations) {
                    Ok(used) => {
                        if let Some(section) = self.section.as_mut() {
                            section.encoded += used;
                            if section.encoded > self.config.encoded_section_limit().unwrap() {
                                self.fail(
                                    ErrorCode::EnhanceYourCalm,
                                    "encoded field section limit",
                                );
                            }
                        }
                        used
                    }
                    Err(error) => {
                        self.fail(
                            if matches!(error, hpack::DecodeError::HardLimit) {
                                ErrorCode::EnhanceYourCalm
                            } else {
                                ErrorCode::CompressionError
                            },
                            "HPACK decoding failed",
                        );
                        return Drive::Done;
                    }
                }
            } else if f.header.kind == frame::DATA {
                // Passed on in one piece: its bytes are the work.
                if content {
                    self.data_chunk(f, slice, host);
                } else {
                    self.return_frame_credit(f, n);
                }
                n
            } else {
                let n = n.min(budget.operations);
                let slice = &slice[..n];
                if f.header.kind == frame::SETTINGS
                    || matches!(
                        f.header.kind,
                        frame::PING | frame::RST_STREAM | frame::WINDOW_UPDATE
                    )
                {
                    f.payload.extend_from_slice(slice);
                } else if f.header.kind == frame::GOAWAY {
                    let keep = 8usize.saturating_sub(f.payload.len()).min(n);
                    f.payload.extend_from_slice(&slice[..keep]);
                }
                budget.operations -= n;
                n
            };
            f.offset += used;
            cursor += used;
            *consumed += used;
            budget.bytes -= used;
            if self.error.is_some() {
                return Drive::Done;
            }
            if used < n {
                return Drive::Budget;
            }
        }
        // Payload arrival is complete. Splitting pure SETTINGS/window wake
        // work across polls must not masquerade as incomplete network input.
        self.frame_since = None;
        if f.header.kind == frame::SETTINGS
            && !f.header.has(frame::ACK)
            && f.stream_error.is_none()
            && !self.apply_settings(f, budget)
        {
            return Drive::Budget;
        }
        if f.header.kind == frame::WINDOW_UPDATE
            && f.stream_error.is_none()
            && !self.apply_window_update(f, budget)
        {
            return Drive::Budget;
        }
        if matches!(f.header.kind, frame::HEADERS | frame::CONTINUATION)
            && f.header.has(frame::END_HEADERS)
            && f.stream_error.is_none()
        {
            // All section bytes have arrived. Semantic validation and Cookie
            // combination below are internal work, not incomplete input.
            self.section_since = None;
            if !self.prepare_section(&mut budget.operations) {
                return Drive::Budget;
            }
        }
        Drive::Done
    }

    fn begin_frame(&mut self, f: &mut PendingFrame) {
        match f.header.kind {
            frame::HEADERS => self.begin_section(f),
            frame::CONTINUATION => {
                let section = self
                    .section
                    .as_mut()
                    .expect("continuation checked at envelope");
                if !f.header.has(frame::END_HEADERS) {
                    section.intermediate += 1;
                    if section.intermediate > self.config.continuation_limit() {
                        self.fail(ErrorCode::EnhanceYourCalm, "continuation limit");
                    }
                }
            }
            frame::DATA => self.begin_data(f),
            _ => {}
        }
    }

    fn commit_frame<H: Host<Work = W>>(&mut self, f: &mut PendingFrame, host: &mut H) {
        if self.error.is_some() {
            return;
        }
        if let Some(code) = f.stream_error {
            if f.header.kind == frame::PRIORITY
                && self.streams.find(f.header.stream_id).is_none_or(|r| {
                    self.streams.open(r).is_none_or(|s| {
                        s.remote_end && (s.end_drained || self.output.has_started_end(r))
                    })
                })
            {
                // RFC 9113 §5.4.1 permits promoting a stream error to a
                // connection error. An invalid idle PRIORITY cannot elicit
                // an idle RST (§6.4), reopen that ID, or grow a permanent set
                // of error IDs. Valid PRIORITY never changes stream state.
                self.fail(code, "PRIORITY size error without an active stream");
                return;
            }
            self.reset_id(f.header.stream_id, code);
            return;
        }
        match f.header.kind {
            frame::HEADERS | frame::CONTINUATION if f.header.has(frame::END_HEADERS) => {
                let section = self.validating.take().expect("prepared field section");
                f.progress |= self.commit_section(section, host);
            }
            frame::DATA => f.progress |= self.end_data(f, host),
            frame::SETTINGS if f.header.has(frame::ACK) => {
                if !self.settings_ack_pending {
                    self.fail(ErrorCode::ProtocolError, "unsolicited SETTINGS ACK");
                }
                self.settings_ack_pending = false;
            }
            frame::SETTINGS => {
                assert!(
                    self.output
                        .frame(frame::SETTINGS, frame::ACK, 0, &[], true, None)
                );
                if f.table_changed {
                    self.encoder_settings_changed();
                }
                self.output_turns.retry();
            }
            frame::PING if !f.header.has(frame::ACK) => {
                assert!(
                    self.output
                        .frame(frame::PING, frame::ACK, 0, &f.payload, true, None)
                );
            }
            frame::PING => {
                if let Some(drain) = self.drain.as_mut()
                    && drain.ping_drained
                    && drain.ping.as_slice() == f.payload
                {
                    drain.acknowledged = true;
                }
            }
            frame::WINDOW_UPDATE => {
                // The current frame's temporary reply reservation was just
                // released. Count a real credit wake if ordinary DATA can
                // resume now, even when that reservation hid the final room.
                if f.flow_resumed && self.output.data_room() != 0 {
                    f.returns = 1;
                }
            }
            frame::RST_STREAM => f.progress |= self.peer_reset(f.header.stream_id, &f.payload),
            frame::GOAWAY => {
                self.accepting = false;
                self.eof_received = true;
                // Even when the peer initiates shutdown, report our own
                // processed-request boundary before ending the connection.
                self.goaway_pending |= self.drain.is_none();
            }
            _ => {}
        }
    }
}
