use super::*;

impl<W> Connection<W> {
    pub(super) fn apply_settings(&mut self, f: &mut PendingFrame, budget: &mut Budget) -> bool {
        while f.setting_cursor < f.payload.len() || f.window_delta != 0 {
            if self.error.is_some() {
                return true;
            }
            if budget.operations == 0 {
                return false;
            }
            if f.window_delta != 0 {
                while f.window_cursor < f.window_slots {
                    if budget.operations == 0 {
                        return false;
                    }
                    budget.operations -= 1;
                    let slot = f.window_cursor;
                    f.window_cursor += 1;
                    let Some(reference) = self.streams.reference_at_slot(slot) else {
                        continue;
                    };
                    let Some(stream) = self.streams.open_mut(reference).filter(|s| !s.end_drained)
                    else {
                        continue;
                    };
                    if i64::from(stream.send_window.remaining())
                        + f.window_delta
                        + self.output.queued_data_bytes(Some(stream.id)) as i64
                        > i64::from(crate::flow::MAX_WINDOW_SIZE)
                        || stream.send_window.adjust(f.window_delta).is_err()
                    {
                        self.fail(
                            ErrorCode::FlowControlError,
                            "SETTINGS stream window overflow",
                        );
                        return true;
                    }
                    if stream.waiting_flow && stream.send_window.available() != 0 {
                        stream.waiting_flow = false;
                        self.streams.notify(reference, ReadyReason::FLOW);
                    }
                }
                f.window_delta = 0;
                f.window_cursor = 0;
                f.window_slots = 0;
                continue;
            }
            budget.operations -= 1;
            let mut raw = [0; settings::SETTING_LEN];
            raw.copy_from_slice(
                &f.payload[f.setting_cursor..f.setting_cursor + settings::SETTING_LEN],
            );
            f.setting_cursor += settings::SETTING_LEN;
            match self.peer.apply(Setting::decode(raw)) {
                Ok(change) => {
                    f.changed |= change.changed;
                    f.table_changed |= change.header_table_size_changed;
                    f.window_delta = change.initial_window_delta;
                    if f.window_delta != 0 {
                        f.window_slots = self.streams.slot_count();
                    }
                }
                Err(code) => {
                    self.fail(code, "invalid setting");
                    return true;
                }
            }
        }
        true
    }

    pub(super) fn reset_id(&mut self, id: u32, code: ErrorCode) {
        if let Some(reference) = self.streams.find_open(id) {
            if self.reset(reference, code) == SendResult::OutputBlocked {
                self.queue_reset(reference, code);
            }
        } else {
            assert!(
                self.output.frame(
                    frame::RST_STREAM,
                    0,
                    id,
                    &(code as u32).to_be_bytes(),
                    true,
                    None
                ),
                "mandatory reply reservation"
            );
        }
    }

    pub(super) fn peer_reset(&mut self, id: u32, payload: &[u8]) -> bool {
        let Some(reference) = self.streams.find_open(id) else {
            if id & 1 == 0 || id > self.highest_received {
                self.fail(ErrorCode::ProtocolError, "RST_STREAM on idle stream");
            }
            return false;
        };
        let stream = self.streams.get(reference).unwrap();
        if stream.application_request && !stream.end_drained {
            self.reset_balance += 1;
        }
        if self.discard_stream_output(id).is_err() {
            self.fail(
                ErrorCode::FlowControlError,
                "cancelled output window overflow",
            );
            return false;
        }
        self.close_stream(
            reference,
            ClosedReason::PeerReset(u32::from_be_bytes(payload.try_into().unwrap())),
        );
        if self.reset_balance > self.config.max_concurrent_streams {
            self.fail(ErrorCode::EnhanceYourCalm, "rapid reset balance");
        }
        true
    }

    /// Apply a WINDOW_UPDATE once, then wake eligible streams in bounded
    /// slab steps. Stream closure between polls cannot shift this cursor.
    pub(super) fn apply_window_update(
        &mut self,
        f: &mut PendingFrame,
        budget: &mut Budget,
    ) -> bool {
        let id = f.header.stream_id;
        if !f.effect_applied {
            if budget.operations == 0 {
                return false;
            }
            budget.operations -= 1;
            f.effect_applied = true;
            let n =
                u32::from_be_bytes(f.payload.as_slice().try_into().unwrap()) & frame::MAX_STREAM_ID;
            if id == 0 {
                if n == 0
                    || i64::from(self.send_window.remaining())
                        + i64::from(n)
                        + self.output.queued_data_bytes(None) as i64
                        > i64::from(crate::flow::MAX_WINDOW_SIZE)
                    || self.send_window.increase(n).is_err()
                {
                    self.fail(
                        if n == 0 {
                            ErrorCode::ProtocolError
                        } else {
                            ErrorCode::FlowControlError
                        },
                        "connection window update",
                    );
                    return true;
                }
            } else {
                let Some(reference) = self.streams.find_open(id) else {
                    if id & 1 == 0 || id > self.highest_received {
                        self.fail(ErrorCode::ProtocolError, "WINDOW_UPDATE on idle stream");
                    }
                    return true;
                };
                let stream = self.streams.get_mut(reference).unwrap();
                if stream.end_drained {
                    return true;
                }
                let queued = self.output.queued_data_bytes(Some(id));
                let before = i64::from(stream.send_window.remaining()) + queued as i64;
                if n == 0
                    || i64::from(stream.send_window.remaining()) + i64::from(n) + queued as i64
                        > i64::from(crate::flow::MAX_WINDOW_SIZE)
                    || stream.send_window.increase(n).is_err()
                {
                    self.reset_id(
                        id,
                        if n == 0 {
                            ErrorCode::ProtocolError
                        } else {
                            ErrorCode::FlowControlError
                        },
                    );
                    return true;
                }
                // Accepted DATA can remain unsent even after local END was
                // queued. A positive wire prefix resumes that existing data
                // before the host's reserved production credit reaches zero.
                // Queued DATA already holds connection credit.
                if queued != 0 && before <= 0 && before + i64::from(n) > 0 {
                    f.progress = true;
                }
                if stream.waiting_flow && !stream.local_end && stream.send_window.available() != 0 {
                    stream.waiting_flow = false;
                    self.streams.notify(reference, ReadyReason::FLOW);
                    if self.send_window.available() != 0 {
                        f.flow_resumed = true;
                        f.progress |= self.output.data_room() != 0;
                    }
                }
                return true;
            }
        }
        if id == 0 && self.send_window.available() != 0 && !self.credit_turns.is_empty() {
            self.credit_turns.retry();
            f.flow_resumed = true;
            f.progress |= self.output.data_room() != 0;
        }
        true
    }
}
