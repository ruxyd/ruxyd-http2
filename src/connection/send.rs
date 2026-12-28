use super::*;
use crate::output::FieldBlock;
use crate::request::{EncodedFields, ResponseCheck, ResponseKind};
use bytes::Bytes;

/// Holds an ordinary response section without growing.
const SECTION_CAPACITY: usize = 256;

impl<W> Connection<W> {
    /// Called after acknowledging the peer's HEADER_TABLE_SIZE change.
    /// An already queued section may be the first one sent after that ACK.
    pub(super) fn encoder_settings_changed(&mut self) {
        self.encoder_update_pending = !self.output.require_encoder_update();
    }

    /// Discard unsent stream groups and roll back their connection credit
    /// and deferred side effects. A started frame/section remains intact.
    pub(super) fn discard_stream_output(&mut self, stream_id: u32) -> Result<(), ApiError> {
        let discarded = self.output.discard_stream(stream_id);
        self.encoder_update_pending |= discarded.encoder_update;
        for id in discarded.advertisements {
            self.altsvc.invalidate(id);
        }
        if discarded.data_bytes != 0 {
            self.send_window
                .adjust(discarded.data_bytes as i64)
                .map_err(|_| ApiError::InvalidState)?;
        }
        if discarded.bytes != 0 {
            self.output_turns.retry();
        }
        if discarded.data_bytes != 0 {
            self.credit_turns.retry();
        }
        Ok(())
    }

    /// Advertise the already validated effective site/listener Alt-Svc value
    /// on its request stream. The adapter supplies the origin from that
    /// request after its origin/certificate policy has accepted the request.
    /// Reload changes and `clear` are ordinary changes to the effective value.
    pub fn try_send_altsvc(
        &mut self,
        reference: StreamRef,
        origin: &crate::altsvc::Origin,
        value: &[u8],
    ) -> Result<SendResult, ApiError> {
        let Some(stream) = self.streams.open(reference).filter(|s| !s.local_end) else {
            return Ok(SendResult::Gone);
        };
        // Loader validation owns the complete Alt-Svc grammar. This final
        // generic value check also protects standalone core consumers.
        if value.is_empty() || !crate::request::valid_value(value) {
            return Err(ApiError::InvalidFields);
        }
        if !self.altsvc.should_send(origin, value) {
            return Ok(SendResult::Accepted);
        }
        // RFC 7838 section 4: nonzero stream IDs require an empty Origin.
        const ORIGIN_LENGTH_BYTES: usize = 2;
        let Some(payload_length) = ORIGIN_LENGTH_BYTES.checked_add(value.len()) else {
            return Ok(SendResult::TooLarge);
        };
        if payload_length > self.peer.max_frame_size.min(frame::DEFAULT_MAX_FRAME_SIZE)
            || payload_length + frame::HEADER_LEN > OUTPUT_LIMIT - CONTROL_OUTPUT_RESERVE
        {
            return Ok(SendResult::TooLarge);
        }
        if !self
            .output
            .can_queue(payload_length + frame::HEADER_LEN, 1, false)
        {
            self.wait_output(reference);
            return Ok(SendResult::OutputBlocked);
        }
        let id = self.altsvc.next_id().ok_or(ApiError::InvalidState)?;
        let stream_id = stream.id;
        let mut payload = Vec::with_capacity(payload_length);
        payload.extend_from_slice(&0u16.to_be_bytes());
        payload.extend_from_slice(value);
        assert!(self.output.frame_tagged(
            frame::ALTSVC,
            0,
            stream_id,
            &payload,
            false,
            None,
            Some(id)
        ));
        self.altsvc.accepted(id, origin, value);
        self.send_since.get_or_insert(self.last_now);
        Ok(SendResult::Accepted)
    }

    /// A borrowed, reusable section. `OutputBlocked` consumes neither fields
    /// nor the pending HPACK table-size update. Invalid fields are a host API
    /// error; adapters replace an unsent final response with 502.
    pub fn try_send_headers(
        &mut self,
        stream: StreamRef,
        fields: FieldSection<'_>,
        end_stream: bool,
    ) -> Result<SendResult, ApiError> {
        self.send_section(stream, fields, &[], &[], end_stream, ResponseKind::Final)
    }

    /// [`Self::try_send_headers`] of `status`, fields `encoded` before, and
    /// then `fields`.
    pub fn try_send_response(
        &mut self,
        stream: StreamRef,
        status: &[u8; 3],
        encoded: &[&EncodedFields],
        fields: FieldSection<'_>,
        end_stream: bool,
    ) -> Result<SendResult, ApiError> {
        self.send_section(
            stream,
            &[hpack::Field::new(b":status", status)],
            encoded,
            fields,
            end_stream,
            ResponseKind::Final,
        )
    }

    pub fn try_send_continue(&mut self, stream: StreamRef) -> Result<SendResult, ApiError> {
        self.send_section(
            stream,
            &[hpack::Field::new(b":status", b"100")],
            &[],
            &[],
            false,
            ResponseKind::Continue,
        )
    }

    pub fn try_send_trailers(
        &mut self,
        stream: StreamRef,
        fields: FieldSection<'_>,
    ) -> Result<SendResult, ApiError> {
        self.send_section(stream, fields, &[], &[], true, ResponseKind::Trailers)
    }

    fn send_section(
        &mut self,
        reference: StreamRef,
        first: FieldSection<'_>,
        encoded: &[&EncodedFields],
        fields: FieldSection<'_>,
        end_stream: bool,
        kind: ResponseKind,
    ) -> Result<SendResult, ApiError> {
        let Some(stream) = self.streams.open(reference).filter(|s| !s.local_end) else {
            return Ok(SendResult::Gone);
        };
        let trailer = kind == ResponseKind::Trailers;
        if (trailer && !stream.final_headers) || (!trailer && stream.final_headers) {
            return Err(ApiError::InvalidState);
        }
        // Message validity is checked before touching either encoder state or
        // output. The shared request validator owns field grammar.
        let mut check = ResponseCheck::new(kind);
        check
            .fields(first)
            .and_then(|()| encoded.iter().try_for_each(|part| check.encoded(part)))
            .and_then(|()| check.fields(fields))
            .and_then(|()| check.finish())
            .map_err(|_| ApiError::InvalidFields)?;
        let final_head = kind == ResponseKind::Final;
        let body_forbidden = if final_head {
            stream.request_head_only || matches!(check.status(), Some(204 | 205 | 304))
        } else {
            stream.response_body_forbidden
        };
        let content_length = if final_head {
            check.content_length()
        } else {
            stream.response_content_length
        };
        if (trailer || end_stream)
            && !body_forbidden
            && content_length
                .is_some_and(|length| length != if final_head { 0 } else { stream.response_sent })
        {
            return Err(ApiError::InvalidState);
        }
        if trailer && body_forbidden {
            return Err(ApiError::InvalidState);
        }
        if check.count() > self.config.max_send_fields {
            return Ok(SendResult::TooLarge);
        }
        // The encoder has no dynamic table: a block that is not queued below
        // is dropped without any state to restore.
        let mut section = FieldBlock::with_capacity(SECTION_CAPACITY);
        let block = section.buffer();
        if self.encoder_update_pending {
            block.extend_from_slice(&crate::output::ENCODER_TABLE_RESET);
        }
        hpack::encode(first, block).map_err(|_| ApiError::InvalidFields)?;
        for part in encoded {
            block.extend_from_slice(part.block());
        }
        hpack::encode(fields, block).map_err(|_| ApiError::InvalidFields)?;
        // Keep room inside the configured encoded limit for a future
        // mandatory capacity-zero update even if it is not needed yet.
        let reserve = if self.encoder_update_pending {
            0
        } else {
            crate::output::ENCODER_TABLE_RESET.len()
        };
        if section.len() + reserve > self.config.max_send_section {
            return Ok(SendResult::TooLarge);
        }
        // A queued frame stays legal if the peer later lowers its maximum
        // before it starts. All peers accept DEFAULT_MAX_FRAME_SIZE; larger
        // peer maxima are an upper bound, not a production requirement.
        let max_frame = self.peer.max_frame_size.min(frame::DEFAULT_MAX_FRAME_SIZE);
        let (bytes, frames) =
            Output::section_charge(section.len(), self.encoder_update_pending, max_frame)
                .ok_or(ApiError::InvalidFields)?;
        // Includes a reserved capacity-zero instruction so SETTINGS or a
        // cancelled earlier section can move the update into this section.
        if bytes > OUTPUT_LIMIT - CONTROL_OUTPUT_RESERVE
            || frames > MAX_QUEUED_OUTPUT_FRAMES - CONTROL_FRAME_RESERVE
        {
            return Ok(SendResult::TooLarge);
        }
        if !self.output.can_queue(bytes, frames, false) {
            self.wait_output(reference);
            return Ok(SendResult::OutputBlocked);
        }
        let id = stream.id;
        assert!(self.output.section(
            id,
            section,
            end_stream,
            max_frame,
            self.encoder_update_pending,
            end_stream.then_some(Marker::End(reference))
        ));
        self.encoder_update_pending = false;
        let stream = self.streams.get_mut(reference).unwrap();
        if final_head {
            stream.final_headers = true;
            stream.response_body_forbidden = body_forbidden;
            stream.response_content_length = content_length;
        }
        stream.local_end = end_stream;
        self.send_since.get_or_insert(self.last_now);
        Ok(SendResult::Accepted)
    }

    /// Large frames keep a reference to `data` until the batch that carries
    /// them is gathered, so content is copied once inside the core.
    pub fn send_data(
        &mut self,
        reference: StreamRef,
        data: &Bytes,
        end_stream: bool,
    ) -> Result<DataSent, ApiError> {
        if !data.is_empty() && self.settings_block_data() {
            let gone = self.streams.open(reference).is_none_or(|s| s.local_end);
            // The commit of the SETTINGS frame retries output waiters.
            self.wait_output(reference);
            return Ok(DataSent {
                consumed: 0,
                end_stream_accepted: false,
                stop: if gone {
                    DataStop::Gone
                } else {
                    DataStop::FlowBlocked
                },
            });
        }
        let Some(stream) = self.streams.open(reference).filter(|s| !s.local_end) else {
            return Ok(DataSent {
                consumed: 0,
                end_stream_accepted: false,
                stop: DataStop::Gone,
            });
        };
        if stream.response_body_forbidden && !data.is_empty() {
            return Err(ApiError::InvalidState);
        }
        let total = stream
            .response_sent
            .checked_add(u64::try_from(data.len()).map_err(|_| ApiError::InvalidState)?)
            .ok_or(ApiError::InvalidState)?;
        if !stream.response_body_forbidden
            && stream
                .response_content_length
                .is_some_and(|length| total > length || (end_stream && total != length))
        {
            return Err(ApiError::InvalidState);
        }
        let mut consumed = 0;
        loop {
            let Some(stream) = self.streams.open(reference).filter(|s| !s.local_end) else {
                return Ok(DataSent {
                    consumed,
                    end_stream_accepted: false,
                    stop: DataStop::Gone,
                });
            };
            if !stream.final_headers {
                return Err(ApiError::InvalidState);
            }
            let left = data.len() - consumed;
            let own = stream.send_window.available();
            let credit = own.min(self.send_window.available());
            let room = self.output.data_room();
            let n = left
                .min(credit)
                .min(room)
                .min(self.peer.max_frame_size)
                .min(frame::DEFAULT_MAX_FRAME_SIZE);
            let final_frame = end_stream && n == left;
            if left == 0 && !end_stream {
                return Ok(DataSent {
                    consumed,
                    end_stream_accepted: false,
                    stop: DataStop::Complete,
                });
            }
            if n == 0 && left != 0 {
                if own == 0 {
                    self.streams.get_mut(reference).unwrap().waiting_flow = true;
                } else if credit == 0 {
                    self.wait_credit(reference);
                } else {
                    self.wait_output(reference);
                }
                return Ok(DataSent {
                    consumed,
                    end_stream_accepted: false,
                    stop: if credit == 0 {
                        DataStop::FlowBlocked
                    } else {
                        DataStop::OutputBlocked
                    },
                });
            }
            if !self.output.data(
                stream.id,
                data,
                consumed..consumed + n,
                final_frame,
                final_frame.then_some(Marker::End(reference)),
            ) {
                self.wait_output(reference);
                return Ok(DataSent {
                    consumed,
                    end_stream_accepted: false,
                    stop: DataStop::OutputBlocked,
                });
            }
            self.send_window
                .consume(n)
                .expect("credit checked before enqueue");
            let stream = self.streams.get_mut(reference).unwrap();
            stream
                .send_window
                .consume(n)
                .expect("stream credit checked before enqueue");
            stream.local_end = final_frame;
            stream.response_sent += n as u64;
            consumed += n;
            self.send_since.get_or_insert(self.last_now);
            if consumed == data.len() {
                return Ok(DataSent {
                    consumed,
                    end_stream_accepted: final_frame,
                    stop: DataStop::Complete,
                });
            }
        }
    }
}

#[cfg(test)]
mod tests;
