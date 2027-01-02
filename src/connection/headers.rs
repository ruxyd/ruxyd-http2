//! Field-section decoding preserves HPACK state even for refused/closed streams.
use super::*;

pub(super) struct Validating {
    section: Section,
    fields: Option<Fields>,
    too_large: bool,
    head_only: bool,
    validator: crate::request::Validator,
    verdict: Option<Result<crate::request::Validated, crate::request::RequestError>>,
    combining: Option<hpack::Combining<'static>>,
    combined: bool,
}

impl<W> Connection<W> {
    /// Remember the odd IDs between the highest stream and a newly opened one.
    /// With no room left, the two oldest ranges become one. The streams between
    /// them count as skipped then, which matters only to those closed since:
    /// RFC 9113 section 5.1 lets the time end in which their frames are ignored.
    fn note_skipped_ids(&mut self, opened: u32) {
        // Client IDs are odd: 1 follows the initial zero, then steps of two.
        let expected = (self.highest_received + 1) | 1;
        if opened > expected {
            if self.skipped_ids.len() == SKIPPED_ID_RANGES {
                let oldest = self.skipped_ids.pop_front().expect("a full list");
                self.skipped_ids[0].start = oldest.start;
            }
            self.skipped_ids.push_back(expected..opened);
        }
    }

    pub(super) fn begin_section(&mut self, f: &mut PendingFrame) {
        let h = f.header;
        if h.stream_id & 1 == 0 {
            self.fail(ErrorCode::ProtocolError, "even request stream ID");
            return;
        }
        let existing = self.streams.find_open(h.stream_id);
        let new = h.stream_id > self.highest_received;
        if new {
            self.note_skipped_ids(h.stream_id);
            self.highest_received = h.stream_id;
        } else if existing.is_none()
            && self
                .skipped_ids
                .iter()
                .any(|range| range.contains(&h.stream_id))
        {
            // RFC 9113 section 5.1.1: a stream can only be opened with an ID
            // above every earlier one. Other low IDs were opened before and
            // get the closed-stream processing of section 5.1 below.
            self.fail(ErrorCode::ProtocolError, "stream ID below an opened stream");
            return;
        }
        let trailer = existing.is_some();
        let closed_error = existing.is_some_and(|r| {
            let s = self.streams.get(r).unwrap();
            s.remote_end && !s.local_end
        });
        // RFC 9113 section 5.1 permits minimal processing of every closed
        // stream. History expiry is never used as proof of reset receipt.
        let ignore = !new && existing.is_none()
            || existing.is_some_and(|r| {
                let s = self.streams.get(r).unwrap();
                s.remote_end && s.local_end
            });
        let refuse = new && (!self.accepting || !self.streams.available());
        let stream = if new && !refuse {
            match self.streams.insert(
                h.stream_id,
                self.peer.initial_window_size as i32,
                ReceiveWindow::new(self.config.stream_window).expect("validated window"),
            ) {
                Ok(r) => Some(r),
                Err(_) => {
                    self.fail(ErrorCode::InternalError, "stream generation exhausted");
                    return;
                }
            }
        } else {
            existing
        };
        if self
            .decoder
            .begin_section(hpack::DecodeLimits {
                max_field_section: self.config.max_field_section,
                max_fields: self.config.max_request_fields,
            })
            .is_err()
        {
            self.fail(ErrorCode::CompressionError, "nested HPACK section");
            return;
        }
        self.section = Some(Section {
            id: h.stream_id,
            stream,
            trailer,
            end_stream: h.has(frame::END_STREAM),
            encoded: 0,
            intermediate: 0,
            refuse,
            closed_error,
            ignore,
        });
        self.section_since
            .get_or_insert(self.frame_since.unwrap_or(self.last_now));
    }

    pub(super) fn prepare_section(&mut self, budget: &mut usize) -> bool {
        if *budget == 0 {
            return false;
        }
        let mut validating = if let Some(validating) = self.validating.take() {
            validating
        } else {
            *budget -= 1;
            let section = self.section.take().unwrap();
            let decoded = match self.decoder.finish_section() {
                Ok(decoded) => decoded,
                Err(_) => {
                    self.fail(ErrorCode::CompressionError, "incomplete HPACK section");
                    return true;
                }
            };
            Validating {
                validator: crate::request::Validator::new(
                    section.trailer,
                    self.config.browser_targets,
                ),
                section,
                fields: Some(decoded.fields),
                too_large: decoded.too_large,
                head_only: decoded.head_method,
                verdict: None,
                combining: None,
                combined: false,
            }
        };
        // A local timeout/reset can remove this generation while its semantic
        // scan yields. HPACK has already finished and remains synchronized.
        let alive = validating
            .section
            .stream
            .is_some_and(|r| self.streams.open(r).is_some());
        let skip = validating.section.refuse
            || validating.section.ignore
            || !alive
            || validating.section.closed_error;
        if !skip && !validating.too_large && validating.verdict.is_none() {
            validating.verdict = validating
                .validator
                .poll(validating.fields.as_ref().unwrap(), budget);
            if validating.verdict.is_none() {
                self.validating = Some(validating);
                return false;
            }
        }
        if !skip
            && matches!(
                validating.verdict,
                Some(Ok(crate::request::Validated::Head(parts))) if parts.split_cookie
            )
            && !validating.combined
        {
            if validating.combining.is_none() {
                validating.combining = Some(hpack::Combining::new(
                    validating.fields.take().unwrap(),
                    b"cookie",
                    b"; ",
                ));
            }
            let combine = validating.combining.as_mut().unwrap();
            let Some(fields) = combine.poll(budget) else {
                self.validating = Some(validating);
                return false;
            };
            validating.fields = Some(fields);
            validating.combining = None;
            validating.combined = true;
        }
        if *budget == 0 {
            self.validating = Some(validating);
            return false;
        }
        *budget -= 1;
        // The frame owner releases its mandatory-reply reservation before
        // commit_section queues a refused/closed-stream RST or calls Host.
        self.validating = Some(validating);
        true
    }

    pub(super) fn commit_section<H: Host<Work = W>>(
        &mut self,
        validating: Validating,
        host: &mut H,
    ) -> bool {
        let Validating {
            section,
            fields,
            too_large,
            head_only,
            verdict,
            ..
        } = validating;
        if section.refuse {
            self.reset_id(section.id, ErrorCode::RefusedStream);
            return false;
        }
        if section.ignore {
            return false;
        }
        // An application timeout/reset can close and collect an existing
        // stream between HEADERS and CONTINUATION. Finish HPACK first, then
        // ignore that now-stale generation without touching a reused slot.
        let Some(r) = section.stream.filter(|&r| self.streams.open(r).is_some()) else {
            return false;
        };
        if section.closed_error {
            self.reset_id(section.id, ErrorCode::StreamClosed);
            return false;
        }
        let fields = fields.unwrap();
        if section.trailer {
            if !section.end_stream {
                self.reset_id(section.id, ErrorCode::ProtocolError);
                return false;
            }
            if too_large {
                self.streams.get_mut(r).unwrap().remote_end = true;
                self.body_action(r, BodyAction::TooLarge);
                return false;
            }
            if !matches!(verdict, Some(Ok(crate::request::Validated::Trailers))) {
                self.streams.get_mut(r).unwrap().remote_end = true;
                self.body_action(r, BodyAction::Malformed);
                return false;
            }
            return self.end_body(r, Some(&fields), host);
        }
        let head = match verdict {
            Some(Ok(crate::request::Validated::Head(parts))) => {
                Some(parts.finish(fields)).filter(|head| {
                    // END_STREAM on the head proves that a positive declared
                    // content length is already false. Refuse before routing or
                    // admission, just like the other known message errors.
                    !section.end_stream || head.content_length().is_none_or(|n| n == 0)
                })
            }
            _ => None,
        };
        if let Some(head) = head {
            self.request_count += 1;
            if self.request_limit_reached() {
                self.accepting = false;
            }
            let s = self.streams.get_mut(r).unwrap();
            s.remote_end = section.end_stream;
            s.content_length = head.content_length();
            s.request_head_only = head.head_only();
            // This is the processing/retry boundary, immediately before any
            // application code may perform routing or acquire admission.
            self.highest_processed = self.highest_processed.max(section.id);
            s.application_request = true;
            let admitted = host.request(r, &head, section.end_stream);
            let (work, discard) = match admitted {
                Admitted::Accept(w) => (w, false),
                Admitted::AcceptDiscardBody(w) => (w, true),
            };
            s.discard = discard;
            self.streams.set_work(r, work);
            if section.end_stream {
                let s = self.streams.get_mut(r).unwrap();
                if s.content_length.is_some_and(|n| n != 0) {
                    self.body_action(r, BodyAction::Malformed);
                } else if !discard {
                    let action = host.end(r, s.work.as_mut().unwrap(), None);
                    self.body_action(r, action);
                }
            }
        } else {
            let work = host.protocol_response(r, if too_large { 431 } else { 400 }, head_only);
            let s = self.streams.get_mut(r).unwrap();
            s.discard = true;
            s.request_head_only = head_only;
            if !too_large {
                s.cleanup_reset = Some(ErrorCode::ProtocolError);
            }
            s.remote_end = section.end_stream;
            self.streams.set_work(r, work);
        }
        true
    }
}
