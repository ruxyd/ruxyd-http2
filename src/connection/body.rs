//! DATA accounting charges the full payload once and returns consumed padding
//! immediately. Application content is returned only by explicit host release.
use super::*;

impl<W> Connection<W> {
    pub(super) fn body_action(&mut self, r: StreamRef, action: BodyAction) {
        let error = match action {
            BodyAction::Accepted => return,
            BodyAction::TooLarge => BodyError::TooLarge,
            BodyAction::Malformed => BodyError::Malformed,
            BodyAction::Cancelled => BodyError::Cancelled,
        };
        let pending = self.streams.get(r).map_or(0, |s| s.unreturned);
        self.reclaim(r);
        if let Some(s) = self.streams.get_mut(r) {
            s.recv_window
                .release(pending)
                .expect("discard content returned once");
            s.discard = true;
            s.body_failed = true;
            s.body_error = Some(error);
            if error == BodyError::Malformed {
                s.cleanup_reset = Some(ErrorCode::ProtocolError);
            }
        }
        if let Some(code) = self
            .streams
            .get(r)
            .filter(|s| s.end_drained && !s.remote_end)
            .and_then(|s| s.cleanup_reset)
        {
            self.queue_reset(r, code);
        }
        self.queue_credit(r);
        self.streams.notify(r, ReadyReason::BODY_ERROR);
    }

    pub(super) fn begin_data(&mut self, f: &mut PendingFrame) {
        let h = f.header;
        if self.recv_window.consume(h.length).is_err() {
            self.fail(
                ErrorCode::FlowControlError,
                "connection receive window exhausted",
            );
            return;
        }
        let Some(reference) = self.streams.find_open(h.stream_id) else {
            f.discard = true;
            if h.stream_id & 1 == 0 || h.stream_id > self.highest_received {
                self.fail(ErrorCode::ProtocolError, "DATA on idle stream");
            }
            return;
        };
        let stream = self.streams.get_mut(reference).unwrap();
        if stream.remote_end {
            f.discard = true;
            // Logically closed streams receive minimal processing; a still
            // writable response half must send STREAM_CLOSED instead.
            if !stream.local_end {
                f.stream_error = Some(ErrorCode::StreamClosed);
            }
            return;
        }
        if stream.recv_window.consume(h.length).is_err() {
            f.discard = true;
            f.stream_error = Some(ErrorCode::FlowControlError);
            return;
        }
        f.stream = Some(reference);
    }

    pub(super) fn return_frame_credit(&mut self, f: &PendingFrame, n: usize) {
        self.recv_window
            .release(n)
            .expect("frame payload charged once");
        if let Some(reference) = f.stream {
            if let Some(stream) = self.streams.open_mut(reference) {
                stream
                    .recv_window
                    .release(n)
                    .expect("stream payload charged once");
                self.queue_credit(reference);
            }
        }
    }

    pub(super) fn data_chunk<H: Host<Work = W>>(
        &mut self,
        f: &mut PendingFrame,
        data: &[u8],
        host: &mut H,
    ) {
        let Some(reference) = f.stream else {
            self.return_frame_credit(f, data.len());
            return;
        };
        let Some(stream) = self.streams.open_mut(reference) else {
            self.return_frame_credit(f, data.len());
            return;
        };
        let received = stream.received.checked_add(data.len() as u64);
        let invalid =
            received.is_none_or(|received| stream.content_length.is_some_and(|n| received > n));
        if let Some(received) = received {
            stream.received = received;
        }
        if stream.discard {
            let report = invalid && !stream.body_failed;
            // DiscardBody still validates payload length. It never charges
            // this chunk to unreturned application content, so give its frame
            // credit back before reporting any message error exactly once.
            self.return_frame_credit(f, data.len());
            if report {
                self.body_action(reference, BodyAction::Malformed);
            }
            return;
        }
        stream.unreturned += data.len();
        if invalid {
            self.body_action(reference, BodyAction::Malformed);
            return;
        }
        if !data.is_empty() {
            let action = host.data(
                reference,
                stream.work.as_mut().expect("admitted request work"),
                data,
            );
            self.body_action(reference, action);
            f.progress = true;
        }
        self.streams.notify(reference, ReadyReason::BODY);
    }

    pub(super) fn end_data<H: Host<Work = W>>(&mut self, f: &PendingFrame, host: &mut H) -> bool {
        if !f.header.has(frame::END_STREAM) {
            return false;
        }
        let Some(reference) = f.stream else {
            return false;
        };
        self.end_body(reference, None, host)
    }

    /// DATA FIN and a valid trailer complete the same receive-side contract.
    /// Keep one path for length checks, the sole Host::end callback, wakeup,
    /// and closing a response whose END_STREAM has already drained.
    pub(super) fn end_body<H: Host<Work = W>>(
        &mut self,
        reference: StreamRef,
        trailers: Option<&Fields>,
        host: &mut H,
    ) -> bool {
        let Some(stream) = self.streams.open_mut(reference).filter(|s| !s.remote_end) else {
            return false;
        };
        stream.remote_end = true;
        // Keep any protocol-error cause for local error accounting, but a
        // completed receive half plus our response END closes the stream.
        // No reset may follow that close (RFC 9113 §§5.1, 8.1.1).
        if stream.content_length.is_some_and(|n| n != stream.received) && !stream.body_failed {
            self.body_action(reference, BodyAction::Malformed);
        } else if !stream.discard {
            let action = host.end(
                reference,
                stream.work.as_mut().expect("admitted request work"),
                trailers,
            );
            self.body_action(reference, action);
        }
        let complete = self
            .streams
            .get(reference)
            .is_some_and(|s| s.end_drained && s.body_error.is_none());
        if complete {
            self.complete_stream(reference);
        } else {
            self.streams.notify(reference, ReadyReason::BODY);
        }
        true
    }
}
