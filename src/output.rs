//! Bounded plaintext output. Only actual transport completion returns charge.
//!
//! One transport batch is leased at a time and gathers every runnable group
//! that fits, so one write or TLS record carries many frames. Queued
//! HEADERS/CONTINUATION are atomic groups; started groups survive cancellation
//! until their wire unit ends. Unstarted stream output can be discarded
//! without completing markers.

use bytes::Bytes;
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    ops::Range,
};

use crate::{
    altsvc::AdvertisementId,
    error::ApiError,
    frame::{self, Header},
    limits::*,
    streams::StreamRef,
    wire::Wire,
};

/// RFC 7541 section 6.3: dynamic-table-size update choosing capacity zero.
/// Output rollback and first-section encoding use the same instruction.
pub(crate) const ENCODER_TABLE_RESET: [u8; 1] = [0x20];
/// One possible suffix frame when a later SETTINGS reduction splits an
/// accepted DATA frame. The prefix's drained header replenishes this reserve
/// before that suffix can be split again, even for repeated one-byte grants.
const DATA_SPLIT_BYTES: usize = frame::HEADER_LEN;
const DATA_SPLIT_FRAMES: usize = 1;
/// A queued DATA frame, and the batch that carries it, share content at least
/// this large. Smaller pieces are copied, which bounds the producer buffers a
/// full queue can keep alive and the pieces of one batch.
const SHARED_PAYLOAD_MIN: usize = 4096;

/// Segments a connection keeps memory for between batches: the head and the
/// content of a response or two.
const SPARE_SEGMENTS: usize = 4;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BatchId {
    owner: u64,
    sequence: u64,
}

/// Plaintext retained by a transport until actual transmission. TLS maps
/// the whole batch to a cumulative ciphertext end offset; ciphertext byte
/// counts must never be used as plaintext completion counts.
#[derive(Debug)]
pub struct OutputBatch {
    pub id: BatchId,
    pub wire: Wire,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Marker {
    End(StreamRef),
    DrainPing([u8; 8]),
}

/// A single-owner reservation that survives incremental receive work.
/// Releasing it immediately before committing that frame's replies makes
/// the reserved space available to that one synchronous commit.
#[derive(Debug)]
pub(crate) struct ControlReservation {
    owner: u64,
    sequence: u64,
}

#[derive(Debug)]
struct Reservation {
    sequence: u64,
    bytes: usize,
    frames: usize,
}

#[derive(Clone, Copy, Debug)]
struct Section {
    max_frame_size: usize,
    end_stream: bool,
    encoder_update: bool,
}

#[derive(Debug)]
struct Group {
    serial: u64,
    /// Frame headers with their content, except a shared DATA payload.
    bytes: Vec<u8>,
    /// Shared content that follows `bytes` on the wire.
    payload: Bytes,
    cursor: usize,
    frames: usize,
    marker: Option<Marker>,
    stream_id: Option<u32>,
    data_bytes: usize,
    is_data: bool,
    section: Option<Section>,
    advertisement: Option<AdvertisementId>,
    /// Space for a bounded wire transformation: an absent HPACK table
    /// update, or one suffix frame after a peer's send-window reduction.
    /// The reserve remains charged through transport ownership changes.
    spare_bytes: usize,
    spare_frames: usize,
    /// A DATA prefix transfers its drained header/descriptor back to this
    /// queued suffix's split reserve. The ID survives all suffix splits.
    refill: Option<u64>,
    refill_held: usize,
    ping_ack: bool,
    initial_settings: bool,
}

#[derive(Debug)]
struct InFlight {
    id: BatchId,
    /// Undrained bytes of all segments.
    remaining: usize,
    segments: VecDeque<Segment>,
}

/// One group's bytes inside a batch, drained in wire order. Zero `frames`
/// means the group continues in the next batch as `Output::current`.
#[derive(Debug)]
struct Segment {
    remaining: usize,
    /// Response payload, as opposed to headers, control or an empty END.
    payload: bool,
    frames: usize,
    marker: Option<Marker>,
    ordinary: bool,
    stream_id: Option<u32>,
    refill: Option<u64>,
    refill_held: usize,
}

/// Progress of one batch segment after an actual transport drain.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Drained {
    pub stream_id: Option<u32>,
    pub marker: Option<Marker>,
    /// A DATA frame with payload has completely left the server.
    pub data_sent: bool,
}

#[derive(Debug, Default)]
pub(crate) struct Discarded {
    pub bytes: usize,
    pub data_bytes: usize,
    /// No surviving queued section could take over a discarded update.
    pub encoder_update: bool,
    pub advertisements: Vec<AdvertisementId>,
}

#[derive(Debug)]
pub(crate) struct Output {
    owner: u64,
    next_batch: u64,
    next_reservation: u64,
    next_group: u64,
    ordinary: VecDeque<Group>,
    control: VecDeque<Group>,
    ping_acks: VecDeque<Group>,
    reservations: Vec<Reservation>,
    current: Option<Group>,
    in_flight: Option<InFlight>,
    charged_bytes: usize,
    charged_frames: usize,
    ordinary_bytes: usize,
    ordinary_frames: usize,
    current_ordinary: bool,
    /// The memory of the last finished batch's segments.
    spare_segments: VecDeque<Segment>,
    queued_data: BTreeMap<u32, usize>,
    queued_data_total: usize,
    /// The first actually selected section carries the next size-zero
    /// instruction; flow-blocked trailers cannot hide it from another stream.
    encoder_update_required: bool,
}

/// Wire bytes and descriptors for a complete field section. `block_len`
/// includes any required HPACK table-size instruction. The default-size
/// upper bound is always legal even if the peer later lowers its maximum.
fn section_cost(block_len: usize, max_frame_size: usize) -> Option<(usize, usize)> {
    if !(1..=frame::MAX_FRAME_SIZE).contains(&max_frame_size) {
        return None;
    }
    let frames = block_len.max(1).div_ceil(max_frame_size);
    let bytes = frames
        .checked_mul(frame::HEADER_LEN)?
        .checked_add(block_len)?;
    Some((bytes, frames))
}

/// An encoded field section behind room for the header of its first frame:
/// the usual section is one frame, which then needs no second buffer.
#[derive(Debug)]
pub(crate) struct FieldBlock(Vec<u8>);

impl FieldBlock {
    pub(crate) fn with_capacity(bytes: usize) -> Self {
        let mut wire = Vec::with_capacity(frame::HEADER_LEN + bytes);
        wire.extend_from_slice(&[0; frame::HEADER_LEN]);
        Self(wire)
    }
    /// Where encoders append.
    pub(crate) fn buffer(&mut self) -> &mut Vec<u8> {
        &mut self.0
    }
    pub(crate) fn len(&self) -> usize {
        self.0.len() - frame::HEADER_LEN
    }
}

fn section_wire(
    stream_id: u32,
    block: FieldBlock,
    end_stream: bool,
    max_frame_size: usize,
) -> Vec<u8> {
    let length = block.len();
    let FieldBlock(mut wire) = block;
    if length <= max_frame_size {
        wire[..frame::HEADER_LEN].copy_from_slice(
            &Header {
                length,
                kind: frame::HEADERS,
                flags: frame::END_HEADERS | if end_stream { frame::END_STREAM } else { 0 },
                stream_id,
            }
            .encode(),
        );
        return wire;
    }
    let block = &wire[frame::HEADER_LEN..];
    let (bytes, _) = section_cost(length, max_frame_size).expect("section cost preflight");
    let mut wire = Vec::with_capacity(bytes);
    for (index, fragment) in block.chunks(max_frame_size).enumerate() {
        let first = index == 0;
        let last = (index + 1) * max_frame_size >= block.len();
        wire.extend_from_slice(
            &Header {
                length: fragment.len(),
                kind: if first {
                    frame::HEADERS
                } else {
                    frame::CONTINUATION
                },
                flags: (if first && end_stream {
                    frame::END_STREAM
                } else {
                    0
                }) | if last { frame::END_HEADERS } else { 0 },
                stream_id,
            }
            .encode(),
        );
        wire.extend_from_slice(fragment);
    }
    wire
}

impl Group {
    fn wire_len(&self) -> usize {
        self.bytes.len() + self.payload.len()
    }

    /// Append `n` wire bytes from the cursor and advance it.
    fn append_to(&mut self, n: usize, wire: &mut Wire) {
        let end = self.cursor + n;
        let head = self.bytes.len();
        if self.cursor < head {
            wire.copy(&self.bytes[self.cursor..end.min(head)]);
        }
        if end > head {
            let content = self.cursor.max(head) - head..end - head;
            if content.len() < SHARED_PAYLOAD_MIN {
                wire.copy(&self.payload[content]);
            } else if content.len() == self.payload.len() {
                wire.share(self.payload.clone());
            } else {
                wire.share(self.payload.slice(content));
            }
        }
        self.cursor = end;
    }
}

/// One DATA frame as its header bytes and the content that follows them.
fn data_wire(stream_id: u32, flags: u8, content: &Bytes, range: Range<usize>) -> (Vec<u8>, Bytes) {
    let payload = &content[range.clone()];
    let shared = payload.len() >= SHARED_PAYLOAD_MIN;
    let copied = if shared { 0 } else { payload.len() };
    let mut wire = Vec::with_capacity(frame::HEADER_LEN + copied);
    wire.extend_from_slice(
        &Header {
            length: payload.len(),
            kind: frame::DATA,
            flags,
            stream_id,
        }
        .encode(),
    );
    if shared {
        return (wire, content.slice(range));
    }
    wire.extend_from_slice(payload);
    (wire, Bytes::new())
}

impl Output {
    pub(crate) fn new(owner: u64) -> Self {
        Self {
            owner,
            next_batch: 0,
            next_reservation: 0,
            next_group: 0,
            ordinary: VecDeque::new(),
            control: VecDeque::new(),
            ping_acks: VecDeque::new(),
            reservations: Vec::new(),
            current: None,
            in_flight: None,
            charged_bytes: 0,
            charged_frames: 0,
            ordinary_bytes: 0,
            ordinary_frames: 0,
            current_ordinary: false,
            spare_segments: VecDeque::new(),
            queued_data: BTreeMap::new(),
            queued_data_total: 0,
            encoder_update_required: false,
        }
    }

    pub(crate) fn can_queue(&self, bytes: usize, frames: usize, control: bool) -> bool {
        bytes <= OUTPUT_LIMIT.saturating_sub(self.charged_bytes)
            && frames <= MAX_QUEUED_OUTPUT_FRAMES.saturating_sub(self.charged_frames)
            && (control
                || (bytes
                    <= (OUTPUT_LIMIT - CONTROL_OUTPUT_RESERVE).saturating_sub(self.ordinary_bytes)
                    && frames
                        <= (MAX_QUEUED_OUTPUT_FRAMES - CONTROL_FRAME_RESERVE)
                            .saturating_sub(self.ordinary_frames)))
    }

    pub(crate) fn ordinary_room(&self) -> usize {
        if self.charged_frames >= MAX_QUEUED_OUTPUT_FRAMES
            || self.ordinary_frames >= MAX_QUEUED_OUTPUT_FRAMES - CONTROL_FRAME_RESERVE
        {
            return 0;
        }
        (OUTPUT_LIMIT - CONTROL_OUTPUT_RESERVE)
            .saturating_sub(self.ordinary_bytes)
            .min(OUTPUT_LIMIT.saturating_sub(self.charged_bytes))
    }

    pub(crate) fn reserve_control(
        &mut self,
        bytes: usize,
        frames: usize,
    ) -> Option<ControlReservation> {
        if bytes == 0 || frames == 0 || !self.can_queue(bytes, frames, true) {
            return None;
        }
        let sequence = self.next_reservation.checked_add(1)?;
        self.next_reservation = sequence;
        self.charged_bytes += bytes;
        self.charged_frames += frames;
        self.reservations.push(Reservation {
            sequence,
            bytes,
            frames,
        });
        Some(ControlReservation {
            owner: self.owner,
            sequence,
        })
    }

    pub(crate) fn release_control(&mut self, token: ControlReservation) -> Result<(), ApiError> {
        if token.owner != self.owner {
            return Err(ApiError::WrongConnection);
        }
        let at = self
            .reservations
            .iter()
            .position(|r| r.sequence == token.sequence)
            .ok_or(ApiError::InvalidState)?;
        let reserved = self.reservations.swap_remove(at);
        self.charged_bytes -= reserved.bytes;
        self.charged_frames -= reserved.frames;
        Ok(())
    }

    fn queue(&mut self, mut group: Group, control: bool) -> bool {
        let bytes = group.wire_len() + group.spare_bytes;
        let frames = group.frames + group.spare_frames;
        if group.bytes.is_empty() || group.frames == 0 || !self.can_queue(bytes, frames, control) {
            return false;
        }
        let Some(serial) = self.next_group.checked_add(1) else {
            return false;
        };
        self.next_group = serial;
        group.serial = serial;
        self.charged_bytes += bytes;
        self.charged_frames += frames;
        if !control {
            if group.data_bytes != 0 {
                *self
                    .queued_data
                    .entry(group.stream_id.unwrap())
                    .or_default() += group.data_bytes;
                self.queued_data_total += group.data_bytes;
            }
            self.encoder_update_required |= group.section.is_some_and(|s| s.encoder_update);
            self.ordinary_bytes += bytes;
            self.ordinary_frames += frames;
            self.ordinary.push_back(group);
        } else if group.ping_ack {
            self.ping_acks.push_back(group);
        } else {
            self.control.push_back(group);
        }
        true
    }

    #[cfg(test)]
    pub(crate) fn push(
        &mut self,
        bytes: Vec<u8>,
        frames: usize,
        control: bool,
        marker: Option<Marker>,
    ) -> bool {
        self.queue(
            Group {
                serial: 0,
                bytes,
                payload: Bytes::new(),
                cursor: 0,
                frames,
                marker,
                stream_id: None,
                data_bytes: 0,
                is_data: false,
                section: None,
                advertisement: None,
                spare_bytes: 0,
                spare_frames: 0,
                refill: None,
                refill_held: 0,
                ping_ack: false,
                initial_settings: false,
            },
            control,
        )
    }

    /// Queue `range` of `content` as one response DATA frame.
    pub(crate) fn data(
        &mut self,
        stream_id: u32,
        content: &Bytes,
        range: Range<usize>,
        end_stream: bool,
        marker: Option<Marker>,
    ) -> bool {
        let data_bytes = range.len();
        // Content may later be split by a send-window reduction.
        let (spare_bytes, spare_frames) = if data_bytes == 0 {
            (0, 0)
        } else {
            (DATA_SPLIT_BYTES, DATA_SPLIT_FRAMES)
        };
        if data_bytes > frame::MAX_FRAME_SIZE
            || !(1..=frame::MAX_STREAM_ID).contains(&stream_id)
            || !self.can_queue(
                frame::HEADER_LEN + data_bytes + spare_bytes,
                1 + spare_frames,
                false,
            )
        {
            return false;
        }
        let flags = if end_stream { frame::END_STREAM } else { 0 };
        let (bytes, payload) = data_wire(stream_id, flags, content, range);
        self.queue(
            Group {
                serial: 0,
                bytes,
                payload,
                cursor: 0,
                frames: 1,
                marker,
                stream_id: Some(stream_id),
                data_bytes,
                is_data: true,
                section: None,
                advertisement: None,
                spare_bytes,
                spare_frames,
                refill: None,
                refill_held: 0,
                ping_ack: false,
                initial_settings: false,
            },
            false,
        )
    }

    /// Queue one frame other than response DATA.
    pub(crate) fn frame(
        &mut self,
        kind: u8,
        flags: u8,
        stream_id: u32,
        payload: &[u8],
        control: bool,
        marker: Option<Marker>,
    ) -> bool {
        let header = Header {
            length: payload.len(),
            kind,
            flags,
            stream_id,
        };
        self.queue_frame(header, payload, control, marker, None)
    }

    /// Queue one ALTSVC frame. If it is discarded unsent, `advertisement` is
    /// returned.
    pub(crate) fn altsvc(
        &mut self,
        stream_id: u32,
        payload: &[u8],
        advertisement: AdvertisementId,
    ) -> bool {
        let header = Header {
            length: payload.len(),
            kind: frame::ALTSVC,
            flags: 0,
            stream_id,
        };
        self.queue_frame(header, payload, false, None, Some(advertisement))
    }

    fn queue_frame(
        &mut self,
        header: Header,
        payload: &[u8],
        control: bool,
        marker: Option<Marker>,
        advertisement: Option<AdvertisementId>,
    ) -> bool {
        let Header {
            kind,
            flags,
            stream_id,
            ..
        } = header;
        if payload.len() > frame::MAX_FRAME_SIZE || stream_id > frame::MAX_STREAM_ID {
            return false;
        }
        let Some(length) = frame::HEADER_LEN.checked_add(payload.len()) else {
            return false;
        };
        assert_ne!(kind, frame::DATA, "DATA has its own queue operation");
        if !self.can_queue(length, 1, control) {
            return false;
        }
        let mut bytes = Vec::with_capacity(length);
        bytes.extend_from_slice(&header.encode());
        bytes.extend_from_slice(payload);
        self.queue(
            Group {
                serial: 0,
                bytes,
                payload: Bytes::new(),
                cursor: 0,
                frames: 1,
                marker,
                stream_id: (stream_id != 0).then_some(stream_id),
                data_bytes: 0,
                is_data: false,
                section: None,
                advertisement,
                spare_bytes: 0,
                spare_frames: 0,
                refill: None,
                refill_held: 0,
                ping_ack: kind == frame::PING && flags & frame::ACK != 0,
                initial_settings: kind == frame::SETTINGS
                    && flags & frame::ACK == 0
                    && self.next_batch == 0
                    && self.control.is_empty()
                    && self.ping_acks.is_empty()
                    && self.ordinary.is_empty(),
            },
            control,
        )
    }

    /// Reserves the possible one-octet table update even when absent now.
    /// This charge becomes actual wire data if SETTINGS/cancellation moves
    /// an update here, or is returned when the section first starts.
    pub(crate) fn section_charge(
        block_len: usize,
        encoder_update: bool,
        max_frame_size: usize,
    ) -> Option<(usize, usize)> {
        section_cost(
            block_len.checked_add(if encoder_update {
                0
            } else {
                ENCODER_TABLE_RESET.len()
            })?,
            max_frame_size,
        )
    }

    pub(crate) fn section(
        &mut self,
        stream_id: u32,
        block: impl Into<FieldBlock>,
        end_stream: bool,
        max_frame_size: usize,
        encoder_update: bool,
        marker: Option<Marker>,
    ) -> bool {
        let block = block.into();
        let Some((charge_bytes, charge_frames)) =
            Self::section_charge(block.len(), encoder_update, max_frame_size)
        else {
            return false;
        };
        if stream_id == 0
            || stream_id > frame::MAX_STREAM_ID
            || !self.can_queue(charge_bytes, charge_frames, false)
        {
            return false;
        }
        let (_, frames) = section_cost(block.len(), max_frame_size).unwrap();
        let wire = section_wire(stream_id, block, end_stream, max_frame_size);
        self.queue(
            Group {
                serial: 0,
                spare_bytes: charge_bytes - wire.len(),
                spare_frames: charge_frames - frames,
                refill: None,
                refill_held: 0,
                bytes: wire,
                payload: Bytes::new(),
                cursor: 0,
                frames,
                marker,
                stream_id: Some(stream_id),
                data_bytes: 0,
                is_data: false,
                section: Some(Section {
                    max_frame_size,
                    end_stream,
                    encoder_update,
                }),
                advertisement: None,
                ping_ack: false,
                initial_settings: false,
            },
            false,
        )
    }

    /// Transfer the next required zero update to the first section actually
    /// selected for transmission. It might overtake a flow-blocked trailer.
    /// False leaves the instruction with the caller's future-section state.
    pub(crate) fn require_encoder_update(&mut self) -> bool {
        if self.ordinary.iter().any(|g| g.section.is_some()) {
            self.encoder_update_required = true;
            true
        } else {
            false
        }
    }

    fn insert_encoder_update(group: &mut Group) {
        let section = group.section.as_mut().unwrap();
        if section.encoder_update {
            return;
        }
        let mut section_block = FieldBlock::with_capacity(group.bytes.len());
        let block = section_block.buffer();
        block.extend_from_slice(&ENCODER_TABLE_RESET);
        let mut at = 0;
        while at < group.bytes.len() {
            let header =
                Header::decode(group.bytes[at..at + frame::HEADER_LEN].try_into().unwrap());
            at += frame::HEADER_LEN;
            block.extend_from_slice(&group.bytes[at..at + header.length]);
            at += header.length;
        }
        let (_, frames) = section_cost(section_block.len(), section.max_frame_size).unwrap();
        let wire = section_wire(
            group.stream_id.unwrap(),
            section_block,
            section.end_stream,
            section.max_frame_size,
        );
        let growth = wire.len() - group.bytes.len();
        let frame_growth = frames - group.frames;
        assert!(growth <= group.spare_bytes && frame_growth <= group.spare_frames);
        group.spare_bytes -= growth;
        group.spare_frames -= frame_growth;
        group.bytes = wire;
        group.frames = frames;
        section.encoder_update = true;
    }

    /// Cancel only ordinary groups not yet handed to the driver. Current
    /// and in-flight frame/section prefixes must finish on the wire.
    pub(crate) fn discard_stream(&mut self, stream_id: u32) -> Discarded {
        let mut result = Discarded::default();
        let mut kept = VecDeque::with_capacity(self.ordinary.len());
        while let Some(group) = self.ordinary.pop_front() {
            if group.stream_id != Some(stream_id) {
                kept.push_back(group);
                continue;
            }
            let bytes = group.wire_len() + group.spare_bytes;
            let frames = group.frames + group.spare_frames;
            self.charged_bytes -= bytes;
            self.charged_frames -= frames;
            self.ordinary_bytes -= bytes;
            self.ordinary_frames -= frames;
            result.bytes += bytes;
            result.data_bytes += group.data_bytes;
            if let Some(id) = group.advertisement {
                result.advertisements.push(id);
            }
        }
        self.ordinary = kept;
        self.remove_queued_data(stream_id, result.data_bytes);
        if self.encoder_update_required && !self.ordinary.iter().any(|g| g.section.is_some()) {
            self.encoder_update_required = false;
            result.encoder_update = true;
        }
        result
    }

    /// Credit already reserved for DATA which has not started transmission.
    pub(crate) fn queued_data_bytes(&self, stream_id: Option<u32>) -> usize {
        stream_id.map_or(self.queued_data_total, |id| {
            self.queued_data.get(&id).copied().unwrap_or(0)
        })
    }

    fn remove_queued_data(&mut self, stream_id: u32, bytes: usize) {
        if bytes == 0 {
            return;
        }
        self.queued_data_total -= bytes;
        let count = self
            .queued_data
            .get_mut(&stream_id)
            .expect("queued DATA credit");
        *count -= bytes;
        if *count == 0 {
            self.queued_data.remove(&stream_id);
        }
    }

    /// Payload production also reserves a possible suffix frame header.
    pub(crate) fn data_room(&self) -> usize {
        if !self.can_queue(
            frame::HEADER_LEN + DATA_SPLIT_BYTES + 1,
            1 + DATA_SPLIT_FRAMES,
            false,
        ) {
            return 0;
        }
        self.ordinary_room()
            .saturating_sub(frame::HEADER_LEN + DATA_SPLIT_BYTES)
    }

    /// Select the first runnable stream without letting its later groups
    /// overtake a flow-blocked DATA frame. Queued credit counts are passed
    /// to the connection so the closure borrows no part of this Output.
    fn runnable(
        &self,
        credit: &mut impl FnMut(u32, usize, usize) -> usize,
    ) -> Option<(usize, usize)> {
        let mut blocked = BTreeSet::new();
        for (index, group) in self.ordinary.iter().enumerate() {
            if group.stream_id.is_some_and(|id| blocked.contains(&id)) {
                continue;
            }
            if group.is_data && group.data_bytes != 0 {
                let id = group.stream_id.unwrap();
                let allowed = credit(id, self.queued_data_total, self.queued_data_bytes(Some(id)));
                if allowed == 0 {
                    blocked.insert(id);
                    continue;
                }
                return Some((index, allowed.min(group.data_bytes)));
            }
            return Some((index, group.data_bytes));
        }
        None
    }

    pub(crate) fn has_ready_with_credit(
        &self,
        mut credit: impl FnMut(u32, usize, usize) -> usize,
    ) -> bool {
        self.current.is_some()
            || self.in_flight.is_some()
            || !self.control.is_empty()
            || !self.ping_acks.is_empty()
            || self.runnable(&mut credit).is_some()
    }

    /// Return one already charged prefix and leave its accepted suffix in
    /// place. Before splitting, one DATA frame plus its spare descriptor
    /// become two frames; its spare header becomes the suffix header.
    fn split_data(&mut self, mut tail: Group, at: usize, prefix: usize) -> Group {
        assert!(tail.is_data && prefix != 0 && prefix < tail.data_bytes);
        assert_eq!(
            (tail.spare_bytes, tail.spare_frames),
            (DATA_SPLIT_BYTES, DATA_SPLIT_FRAMES)
        );
        let old = Header::decode(tail.bytes[..frame::HEADER_LEN].try_into().unwrap());
        let content = if tail.payload.is_empty() {
            Bytes::copy_from_slice(&tail.bytes[frame::HEADER_LEN..])
        } else {
            std::mem::take(&mut tail.payload)
        };
        let (first, payload) = data_wire(
            old.stream_id,
            old.flags & !frame::END_STREAM,
            &content,
            0..prefix,
        );
        (tail.bytes, tail.payload) =
            data_wire(old.stream_id, old.flags, &content, prefix..content.len());
        tail.data_bytes -= prefix;
        tail.spare_bytes = 0;
        tail.spare_frames = 0;
        let target = tail.serial;
        self.ordinary.insert(at, tail);
        Group {
            serial: 0,
            bytes: first,
            payload,
            cursor: 0,
            frames: 1,
            marker: None,
            stream_id: Some(old.stream_id),
            data_bytes: prefix,
            is_data: true,
            section: None,
            advertisement: None,
            spare_bytes: 0,
            spare_frames: 0,
            refill: Some(target),
            refill_held: 0,
            ping_ack: false,
            initial_settings: false,
        }
    }

    #[cfg(test)]
    pub(crate) fn take(&mut self, max_bytes: usize) -> Option<OutputBatch> {
        self.take_with_credit(max_bytes, &mut Wire::default(), |_, _, _| usize::MAX)
    }

    pub(crate) fn take_with_credit(
        &mut self,
        max_bytes: usize,
        wire: &mut Wire,
        mut credit: impl FnMut(u32, usize, usize) -> usize,
    ) -> Option<OutputBatch> {
        debug_assert!(wire.is_empty());
        if max_bytes == 0 || self.in_flight.is_some() {
            return None;
        }
        let sequence = self.next_batch.checked_add(1)?;
        let mut segments = std::mem::take(&mut self.spare_segments);
        if wire.capacity() < max_bytes.min(self.charged_bytes) {
            let queued = self.current.iter().chain(&self.ordinary);
            let copied: usize = queued.map(|group| group.bytes.len()).sum();
            wire.reserve(copied.min(max_bytes));
        }
        while wire.len() < max_bytes {
            let mut split = false;
            if self.current.is_none() {
                let Some(selected) = self.select(&mut credit) else {
                    break;
                };
                split = selected;
            }
            segments.push_back(self.fill(max_bytes, wire));
            // The queued suffix regains its split reserve only when this
            // prefix drains, so it cannot join the same batch.
            if split {
                break;
            }
        }
        if segments.is_empty() {
            self.spare_segments = segments;
            return None;
        }
        let wire = std::mem::take(wire);
        self.next_batch = sequence;
        let id = BatchId {
            owner: self.owner,
            sequence,
        };
        self.in_flight = Some(InFlight {
            id,
            remaining: wire.len(),
            segments,
        });
        Some(OutputBatch { id, wire })
    }

    /// Make the next runnable group current; true if credit split its DATA.
    fn select(&mut self, credit: &mut impl FnMut(u32, usize, usize) -> usize) -> Option<bool> {
        // Preserve the mandatory server preface, then favor PING ACK;
        // started DATA/HEADERS groups remain indivisible until complete.
        let control = if self.control.front().is_some_and(|g| g.initial_settings) {
            self.control.pop_front()
        } else {
            self.ping_acks
                .pop_front()
                .or_else(|| self.control.pop_front())
        };
        if control.is_some() {
            self.current = control;
            self.current_ordinary = false;
            return Some(false);
        }
        let mut split = false;
        let (at, allowed) = self.runnable(credit)?;
        let mut group = self.ordinary.remove(at).unwrap();
        if group.is_data && group.data_bytes != 0 {
            let consumed = allowed.min(group.data_bytes);
            self.remove_queued_data(group.stream_id.unwrap(), consumed);
            if consumed < group.data_bytes {
                group = self.split_data(group, at, consumed);
                split = true;
            }
        }
        if group.section.is_some() && self.encoder_update_required {
            Self::insert_encoder_update(&mut group);
            self.encoder_update_required = false;
        }
        self.current = Some(group);
        self.current_ordinary = true;
        Some(split)
    }

    /// Move the current group's next bytes into a batch of `max_bytes`.
    fn fill(&mut self, max_bytes: usize, wire: &mut Wire) -> Segment {
        let group = self.current.as_mut().expect("selected output group");
        // Once this wire unit starts, a later setting cannot shrink it.
        // Unused transformation reserve can therefore return immediately.
        if group.cursor == 0 {
            self.charged_bytes -= group.spare_bytes;
            self.charged_frames -= group.spare_frames;
            if self.current_ordinary {
                self.ordinary_bytes -= group.spare_bytes;
                self.ordinary_frames -= group.spare_frames;
            }
            group.spare_bytes = 0;
            group.spare_frames = 0;
        }
        let n = (max_bytes - wire.len()).min(group.wire_len() - group.cursor);
        let finished = group.cursor + n == group.wire_len();
        let segment = Segment {
            remaining: n,
            payload: group.data_bytes != 0,
            frames: if finished { group.frames } else { 0 },
            marker: group.marker.filter(|_| finished),
            ordinary: self.current_ordinary,
            stream_id: group.stream_id,
            refill: group.refill,
            refill_held: group.refill_held,
        };
        group.append_to(n, wire);
        if finished {
            self.current = None;
        }
        segment
    }

    /// Validate a transport completion before applying any of it.
    pub(crate) fn check_drain(&self, id: BatchId, bytes: usize) -> Result<(), ApiError> {
        if id.owner != self.owner {
            return Err(ApiError::WrongConnection);
        }
        let flight = self
            .in_flight
            .as_ref()
            .filter(|f| f.id == id)
            .ok_or(ApiError::InvalidBatch)?;
        if bytes == 0 || bytes > flight.remaining {
            return Err(ApiError::InvalidDrain);
        }
        Ok(())
    }

    /// Return the charge of the oldest undrained segment for at most `bytes`,
    /// reducing `bytes` by what it used. Call until `bytes` is zero after
    /// `check_drain`; None means nothing is left or the batch was aborted.
    pub(crate) fn drain_next(&mut self, bytes: &mut usize) -> Option<Drained> {
        let flight = self.in_flight.as_mut().filter(|_| *bytes != 0)?;
        let segment = flight.segments.front_mut().expect("undrained segment");
        let n = segment.remaining.min(*bytes);
        *bytes -= n;
        flight.remaining -= n;
        segment.remaining -= n;
        // Keep the prefix header charged as the suffix's next split reserve.
        // Otherwise another producer could spend short-write progress before
        // the final byte, leaving no room for another one-byte window grant.
        let retained = if segment.refill.is_some() {
            (DATA_SPLIT_BYTES - segment.refill_held).min(n)
        } else {
            0
        };
        segment.refill_held += retained;
        let released = n - retained;
        self.charged_bytes -= released;
        if segment.ordinary {
            self.ordinary_bytes -= released;
        }
        // Only the last segment can be an unfinished prefix of `current`.
        if segment.frames == 0 {
            self.current.as_mut().expect("unfinished group").refill_held = segment.refill_held;
        }
        let stream_id = segment.stream_id;
        if segment.remaining != 0 {
            return Some(Drained {
                stream_id,
                marker: None,
                data_sent: false,
            });
        }
        let segment = flight.segments.pop_front().unwrap();
        if flight.segments.is_empty()
            && let Some(flight) = self.in_flight.take()
            && flight.segments.capacity() <= SPARE_SEGMENTS
        {
            self.spare_segments = flight.segments;
        }
        if segment.frames != 0 {
            self.finish_segment(&segment);
        }
        Some(Drained {
            stream_id,
            marker: segment.marker,
            data_sent: segment.payload && segment.frames != 0,
        })
    }

    /// Return a finished group's descriptors and any retained split reserve.
    fn finish_segment(&mut self, segment: &Segment) {
        let replenished = segment
            .refill
            .and_then(|serial| self.ordinary.iter_mut().find(|g| g.serial == serial));
        let frames = if let Some(tail) = replenished {
            assert!(
                segment.ordinary && segment.frames == 1 && segment.refill_held == DATA_SPLIT_BYTES
            );
            assert_eq!((tail.spare_bytes, tail.spare_frames), (0, 0));
            tail.spare_bytes = segment.refill_held;
            tail.spare_frames = DATA_SPLIT_FRAMES;
            segment.frames - DATA_SPLIT_FRAMES
        } else {
            // The suffix may have been reset while its prefix was in flight.
            self.charged_bytes -= segment.refill_held;
            if segment.ordinary {
                self.ordinary_bytes -= segment.refill_held;
            }
            segment.frames
        };
        self.charged_frames -= frames;
        if segment.ordinary {
            self.ordinary_frames -= frames;
        }
    }

    /// Drain and return the single completed marker, if any.
    #[cfg(test)]
    fn drained(&mut self, id: BatchId, mut bytes: usize) -> Result<Option<Marker>, ApiError> {
        self.check_drain(id, bytes)?;
        let mut marker = None;
        while let Some(part) = self.drain_next(&mut bytes) {
            assert!(marker.is_none() || part.marker.is_none());
            marker = marker.or(part.marker);
        }
        Ok(marker)
    }

    /// Streams with undrained bytes in this batch, in wire order.
    pub(crate) fn batch_streams(&self, id: BatchId) -> impl Iterator<Item = u32> + '_ {
        self.in_flight
            .iter()
            .filter(move |flight| flight.id == id && id.owner == self.owner)
            .flat_map(|flight| &flight.segments)
            .filter_map(|segment| segment.stream_id)
    }

    pub(crate) fn has_batch(&self, id: BatchId) -> bool {
        id.owner == self.owner
            && self
                .in_flight
                .as_ref()
                .is_some_and(|flight| flight.id == id)
    }

    /// Any retained wire bytes for this stream, independently of flow
    /// credit or scheduling. Transport ownership still belongs to Output
    /// until actual drain; the connection validates the caller's generation.
    pub(crate) fn stream_pending(&self, id: u32) -> bool {
        self.ordinary
            .iter()
            .chain(&self.control)
            .chain(&self.ping_acks)
            .any(|group| group.stream_id == Some(id))
            || self
                .current
                .as_ref()
                .is_some_and(|group| group.stream_id == Some(id))
            || self
                .in_flight
                .iter()
                .flat_map(|flight| &flight.segments)
                .any(|segment| segment.stream_id == Some(id))
    }

    pub(crate) fn has_started_end(&self, stream: StreamRef) -> bool {
        self.current.as_ref().and_then(|group| group.marker) == Some(Marker::End(stream))
            || self
                .in_flight
                .iter()
                .flat_map(|flight| &flight.segments)
                .any(|segment| segment.marker == Some(Marker::End(stream)))
    }

    pub(crate) fn pending(&self) -> bool {
        self.current.is_some()
            || self.in_flight.is_some()
            || !self.ordinary.is_empty()
            || !self.control.is_empty()
            || !self.ping_acks.is_empty()
    }
    pub(crate) fn charged_bytes(&self) -> usize {
        self.charged_bytes
    }
    pub(crate) fn charged_frames(&self) -> usize {
        self.charged_frames
    }

    pub(crate) fn abort(&mut self) {
        self.ordinary.clear();
        self.control.clear();
        self.ping_acks.clear();
        self.reservations.clear();
        self.current = None;
        self.in_flight = None;
        self.charged_bytes = 0;
        self.charged_frames = 0;
        self.ordinary_bytes = 0;
        self.ordinary_frames = 0;
        self.queued_data.clear();
        self.queued_data_total = 0;
        self.encoder_update_required = false;
    }
}

#[cfg(test)]
mod tests;
