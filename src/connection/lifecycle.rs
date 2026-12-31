//! Shared close/credit/ready rules. A reset history entry is bounded memory,
//! never evidence that the peer has observed a reset.
use super::*;

impl<W> Connection<W> {
    pub(super) fn settings_block_data(&self) -> bool {
        self.pending.as_ref().is_some_and(|f| {
            f.header.kind == frame::SETTINGS
                && f.offset == f.header.length
                && !f.header.has(frame::ACK)
        })
    }

    pub(super) fn queue_credit(&mut self, reference: StreamRef) {
        if let Some(stream) = self
            .streams
            .open_mut(reference)
            .filter(|s| !s.credit_queued)
        {
            stream.credit_queued = true;
            self.credit_ready.push_back(reference);
        }
    }

    pub(super) fn queue_reset(&mut self, reference: StreamRef, code: ErrorCode) {
        if let Some(stream) = self.streams.open_mut(reference) {
            if stream.pending_reset.is_none() {
                self.reset_ready.push_back(reference);
            }
            stream.pending_reset = Some(code);
        }
    }

    pub fn update_time(&mut self, now: Instant) {
        self.last_now = now;
    }

    pub fn notify_all(&mut self, reason: ReadyReason) {
        let refs: Vec<_> = self.streams.refs().collect();
        for reference in refs {
            self.streams.notify(reference, reason);
        }
    }

    /// Actual transport progress without releasing plaintext charge. TLS
    /// may have sent a prefix of a record before the batch can be committed.
    pub fn output_progress(&mut self, id: BatchId, now: Instant) -> Result<(), ApiError> {
        if !self.output.has_batch(id) {
            return Err(ApiError::InvalidBatch);
        }
        self.last_now = now;
        self.send_since = Some(now);
        for stream_id in self.output.batch_streams(id) {
            Self::note_output_progress(&mut self.streams, stream_id, now);
        }
        Ok(())
    }

    pub(super) fn note_output_progress(streams: &mut Streams<W>, id: u32, now: Instant) {
        if let Some(stream) = streams
            .find(id)
            .and_then(|reference| streams.open_mut(reference))
        {
            stream.output_progress = Some(now);
        }
    }

    pub fn last_output_progress(&self, reference: StreamRef) -> Option<Instant> {
        self.streams.get(reference).and_then(|s| s.output_progress)
    }

    pub fn has_ready_work(&self) -> bool {
        self.streams.has_ready() || self.turn_due()
    }

    pub fn request_limit_reached(&self) -> bool {
        self.config
            .request_limit
            .is_some_and(|n| self.request_count >= n)
    }

    pub fn header_timed_out(&self, now: Instant) -> bool {
        self.frame_since
            .into_iter()
            .chain(self.section_since)
            .any(|since| now.saturating_duration_since(since) >= self.config.header_timeout)
    }

    /// A conservative production allowance. An empty END_STREAM does not
    /// need this DATA credit and is handled separately by send_data. Zero
    /// queues the stream for what it lacks, behind those already waiting.
    pub fn send_capacity(&mut self, reference: StreamRef) -> usize {
        let blocked = self.settings_block_data();
        let Some(stream) = self.streams.open_mut(reference).filter(|s| !s.local_end) else {
            return 0;
        };
        let turn = std::mem::take(&mut stream.turn);
        let own = stream.send_window.available();
        if blocked {
            // The commit of the SETTINGS frame retries both queues.
            self.wait_output(reference);
            return 0;
        }
        if own == 0 {
            stream.waiting_flow = true;
            return 0;
        }
        let shared = self.send_window.available();
        if shared == 0 || !turn && !self.credit_turns.is_empty() {
            self.wait_credit(reference);
            if shared != 0 {
                self.credit_turns.retry();
            }
            return 0;
        }
        let room = self.output.data_room();
        if room == 0 || !turn && !self.output_turns.is_empty() {
            self.wait_output(reference);
            if room != 0 {
                self.output_turns.retry();
            }
            return 0;
        }
        own.min(shared).min(room)
    }

    /// Outstanding content only. After a reset/error reclaimed it, a host
    /// discards its old release candidate instead of releasing it twice.
    pub fn receiving_credit(&self, reference: StreamRef) -> Option<usize> {
        self.streams
            .open(reference)
            .filter(|s| !s.discard)
            .map(|s| s.unreturned)
    }

    /// Stop delivering content but preserve the response until its actual
    /// END_STREAM drains. Static/preparing responses use this same rule.
    pub fn discard_body(&mut self, reference: StreamRef) -> Result<(), ApiError> {
        if self.streams.open(reference).is_none() {
            return Err(ApiError::StaleStream);
        }
        let pending = self.streams.get(reference).unwrap().unreturned;
        self.reclaim(reference);
        let stream = self.streams.get_mut(reference).unwrap();
        stream
            .recv_window
            .release(pending)
            .expect("discard content returned once");
        stream.discard = true;
        if stream.end_drained && !stream.remote_end {
            self.queue_reset(reference, ErrorCode::NoError);
        }
        self.queue_credit(reference);
        self.retry_control();
        Ok(())
    }

    pub(super) fn close_stream(&mut self, reference: StreamRef, reason: ClosedReason) {
        let Some(stream) = self.streams.open(reference) else {
            return;
        };
        let id = stream.id;
        self.reclaim(reference);
        self.leave_queues(reference);
        if self.streams.close(reference, reason) {
            while self.history.front().is_some_and(|(_, _, since)| {
                self.last_now.saturating_duration_since(*since) >= RESET_HISTORY_LIFETIME
            }) {
                self.history.pop_front();
            }
            if self.history.len() == RESET_HISTORY_LIMIT {
                self.history.pop_front();
            }
            self.history.push_back((id, reason, self.last_now));
        }
    }

    /// Its flags say where a stream waits, so most need no search. Of many
    /// that close in order, each is at the front.
    fn leave_queues(&mut self, reference: StreamRef) {
        let Some(stream) = self.streams.get(reference) else {
            return;
        };
        let (credit, reset) = (stream.credit_queued, stream.pending_reset.is_some());
        let (output, window) = (stream.waiting_output, stream.waiting_credit);
        if credit {
            unqueue(&mut self.credit_ready, reference);
        }
        if reset {
            unqueue(&mut self.reset_ready, reference);
        }
        if output {
            self.output_turns.remove(reference);
        }
        if window {
            self.credit_turns.remove(reference);
        }
    }

    pub(super) fn flush_goaway(&mut self) {
        if !self.goaway_pending {
            return;
        }
        let mut payload = [0; 8];
        payload[..4].copy_from_slice(&self.highest_processed.to_be_bytes());
        let code = self.error.map_or(ErrorCode::NoError, |error| error.code);
        payload[4..].copy_from_slice(&(code as u32).to_be_bytes());
        if self.output.frame(frame::GOAWAY, 0, 0, &payload, true, None) {
            self.goaway_pending = false;
        }
    }

    pub(super) fn retry_control(&mut self) {
        if self.aborted {
            return;
        }
        self.flush_goaway();
        if self.error.is_none() {
            while let Some(reference) = self.reset_ready.pop_front() {
                if let Some(code) = self.streams.open(reference).and_then(|s| s.pending_reset)
                    && self.reset(reference, code) == SendResult::OutputBlocked
                {
                    self.reset_ready.push_front(reference);
                    break;
                }
            }
            self.flush_credit();
            self.finish_drain();
        }
        self.refresh_send_wait();
    }

    /// Pure DATA credit waits belong to per-request host timers. A temporary
    /// SETTINGS cursor must not reset the transport timer, so ignore that
    /// scheduling gate while checking whether queued wire output could move.
    pub(super) fn refresh_send_wait(&mut self) {
        if self.output_ready(false) {
            self.send_since.get_or_insert(self.last_now);
        } else {
            self.send_since = None;
        }
    }

    pub fn is_idle(&self) -> bool {
        self.preface == crate::PREFACE.len()
            && !self.first_settings
            && self.frame_since.is_none()
            && self.section.is_none()
            && self.pending.is_none()
            && !self.output.pending()
            && !self.streams.has_closed()
            && self.streams.active() == 0
            && self.error.is_none()
            && self.drain.is_none()
            && !self.eof_received
            && !self.aborted
    }

    pub fn settle(&mut self) {
        if self.is_idle() {
            self.streams.settle();
            self.history.shrink_to_fit();
            self.credit_ready.shrink_to_fit();
            self.reset_ready.shrink_to_fit();
            self.output_turns.settle();
            self.credit_turns.settle();
        }
    }
}
