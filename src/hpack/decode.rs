//! A decoder that never gathers a complete encoded section or literal string.

use super::{FIELD_OVERHEAD, Fields, table::Table};
use crate::huffman;

/// RFC 7541 §5.1 permits implementation bounds. This includes the initial
/// prefix octet, so otherwise unending zero extensions cannot consume a poll.
pub const HPACK_MAX_INTEGER_OCTETS: u8 = 10;
/// One string input octet can emit two Huffman bytes, each copied once to
/// the field arena and once to a still-viable dynamic table candidate, plus
/// a bounded exact-field metadata comparison for each output byte.
const STRING_STEP_WORK: usize = 7;
/// Encoded string octets decoded together, each still charged one step.
const STRING_RUN: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DecodeError {
    Compression(&'static str),
    /// Decoded name/value/overhead exceeded four times the soft limit.
    HardLimit,
}
impl std::fmt::Display for DecodeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Compression(why) => write!(f, "HPACK: {why}"),
            Self::HardLimit => f.write_str("HPACK decoded hard limit"),
        }
    }
}
impl std::error::Error for DecodeError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DecodeLimits {
    /// Soft rejection begins at >= this decoded size, including overhead.
    pub max_field_section: usize,
    /// Counts every wire field line, before Cookie combination.
    pub max_fields: usize,
}

#[derive(Debug)]
pub struct Decoded {
    pub fields: Fields,
    pub decoded_size: usize,
    pub field_count: usize,
    pub too_large: bool,
    /// Any exact `:method: HEAD` line, including lines after a soft limit.
    /// This small marker keeps a 431 response bodyless even when a legal
    /// pseudo-field ordering places :method after a very large :path.
    pub head_method: bool,
}

#[derive(Debug, Clone, Copy)]
enum Part {
    Name,
    Value,
}
#[derive(Debug, Clone, Copy)]
enum Target {
    Indexed,
    NameIndex,
    TableSize,
    StringLength { part: Part, compressed: bool },
}
#[derive(Debug)]
enum State {
    Representation,
    NameStart,
    ValueStart,
    Integer {
        value: u64,
        shift: u32,
        octets: u8,
        target: Target,
    },
    String {
        part: Part,
        remaining: usize,
        decoder: Option<huffman::Decoder>,
    },
    Failed,
}

#[derive(Debug)]
struct Building {
    /// Only a dynamic table candidate uses separate name/value buffers.
    name: Vec<u8>,
    value: Vec<u8>,
    arena_start: usize,
    name_length: usize,
    length: usize,
    insert: bool,
    sensitive: bool,
    keep_table: bool,
    head_candidate: bool,
}

#[derive(Debug)]
struct Section {
    limits: DecodeLimits,
    hard: usize,
    fields: Fields,
    decoded_size: usize,
    field_count: usize,
    too_large: bool,
    saw_field: bool,
    head_method: bool,
    building: Option<Building>,
}

impl Section {
    fn account(&mut self, size: usize) -> Result<(), DecodeError> {
        self.decoded_size = self
            .decoded_size
            .checked_add(size)
            .ok_or(DecodeError::HardLimit)?;
        if self.decoded_size > self.hard {
            return Err(DecodeError::HardLimit);
        }
        self.too_large |= self.decoded_size >= self.limits.max_field_section;
        Ok(())
    }
    fn start(
        &mut self,
        insert: bool,
        sensitive: bool,
        table_capacity: usize,
    ) -> Result<(), DecodeError> {
        self.saw_field = true;
        self.field_count = self
            .field_count
            .checked_add(1)
            .ok_or(DecodeError::HardLimit)?;
        self.too_large |= self.field_count > self.limits.max_fields;
        self.account(FIELD_OVERHEAD)?;
        self.building = Some(Building {
            name: Vec::new(),
            value: Vec::new(),
            arena_start: self.fields.buf.len(),
            name_length: 0,
            length: 0,
            insert,
            sensitive,
            keep_table: insert && table_capacity >= FIELD_OVERHEAD,
            head_candidate: true,
        });
        Ok(())
    }
    fn append(
        &mut self,
        part: Part,
        bytes: &[u8],
        table_capacity: usize,
    ) -> Result<(), DecodeError> {
        self.account(bytes.len())?;
        let field = self
            .building
            .as_mut()
            .expect("field representation started");
        if field.head_candidate {
            let (expected, offset) = match part {
                Part::Name => (b":method".as_slice(), field.name_length),
                Part::Value => (b"HEAD".as_slice(), field.length - field.name_length),
            };
            field.head_candidate = expected
                .get(offset..)
                .is_some_and(|remaining| remaining.starts_with(bytes));
        }
        field.length = field
            .length
            .checked_add(bytes.len())
            .ok_or(DecodeError::HardLimit)?;
        if matches!(part, Part::Name) {
            field.name_length += bytes.len();
        }
        if self.too_large {
            // Metadata is committed only on field completion. Rolling back
            // this field preserves every earlier accepted field without
            // leaving a soft-limit-sized temporary for finalization to copy.
            self.fields.buf.truncate(field.arena_start);
        } else {
            self.fields.buf.extend_from_slice(bytes);
        }
        let for_table = field.insert
            && field
                .length
                .checked_add(FIELD_OVERHEAD)
                .is_some_and(|size| size <= table_capacity);
        if !for_table {
            field.keep_table = false;
            field.name.clear();
            field.value.clear();
        }
        if field.keep_table {
            match part {
                Part::Name => field.name.extend_from_slice(bytes),
                Part::Value => field.value.extend_from_slice(bytes),
            }
        }
        Ok(())
    }
}

/// One decoding context per connection. An error permanently poisons the
/// context; a soft size/count rejection does not poison it or its dynamic table.
#[derive(Debug)]
pub struct Decoder {
    table: Table,
    maximum_table_size: usize,
    section: Option<Section>,
    state: State,
    failure: Option<DecodeError>,
}

impl Decoder {
    /// `maximum_table_size` is this endpoint's advertised HEADER_TABLE_SIZE,
    /// independent of the peer's setting for this endpoint's response encoder.
    pub fn new(maximum_table_size: usize) -> Self {
        Self {
            table: Table::new(maximum_table_size),
            maximum_table_size,
            section: None,
            state: State::Representation,
            failure: None,
        }
    }
    pub fn begin_section(&mut self, limits: DecodeLimits) -> Result<(), DecodeError> {
        if let Some(error) = self.failure {
            return Err(error);
        }
        if self.section.is_some() {
            return Err(DecodeError::Compression("section already open"));
        }
        let hard = limits
            .max_field_section
            .checked_mul(4)
            .filter(|&hard| hard <= u32::MAX as usize)
            .filter(|_| limits.max_field_section != 0)
            .ok_or(DecodeError::Compression("invalid section limits"))?;
        self.section = Some(Section {
            limits,
            hard,
            // No 2 MiB arena relocation may hide behind one literal octet's
            // work charge. Reserving uninitialized storage copies no bytes;
            // the decoder writes only the accepted prefix under its budget.
            fields: Fields {
                buf: Vec::with_capacity(limits.max_field_section),
                lines: Vec::with_capacity(
                    limits
                        .max_fields
                        .min(limits.max_field_section / FIELD_OVERHEAD),
                ),
            },
            decoded_size: 0,
            field_count: 0,
            too_large: false,
            saw_field: false,
            head_method: false,
            building: None,
        });
        self.state = State::Representation;
        Ok(())
    }
    pub fn dynamic_table_size(&self) -> usize {
        self.table.used()
    }
    pub fn dynamic_table_len(&self) -> usize {
        self.table.len()
    }

    /// Consume this entire fragment without a work budget. No input is retained.
    pub fn decode(&mut self, fragment: &[u8]) -> Result<usize, DecodeError> {
        let mut work = usize::MAX;
        self.decode_budgeted(fragment, &mut work)
    }

    /// Consume a prefix while charging input, decoded copies and table work.
    ///
    /// A byte that would exceed `work` remains unconsumed, with no mutation.
    /// The caller retains that suffix and supplies a fresh budget next poll.
    /// Large literals append directly to the field arena, so finishing a field
    /// does not hide a second full-field copy in one byte's work. Table name
    /// references copy at most twice their decoded name size; the server's
    /// 4096-byte table needs at most 8129 units for any single step. A caller
    /// using a larger table must supply a correspondingly larger step budget.
    pub fn decode_budgeted(
        &mut self,
        fragment: &[u8],
        work: &mut usize,
    ) -> Result<usize, DecodeError> {
        if let Some(error) = self.failure {
            return Err(error);
        }
        if self.section.is_none() {
            return Err(DecodeError::Compression("no open section"));
        }
        let mut consumed = 0;
        while let Some(&byte) = fragment.get(consumed) {
            let run = self.string_run(&fragment[consumed..], work);
            let stepped = if run != 0 {
                *work -= run * STRING_STEP_WORK;
                self.string_bytes(&fragment[consumed..consumed + run])
            } else {
                let required = self.step_work(byte);
                if required > *work {
                    return Ok(consumed);
                }
                *work -= required;
                self.step(byte)
            };
            if let Err(error) = stepped {
                self.failure = Some(error);
                self.state = State::Failed;
                return Err(error);
            }
            consumed += run.max(1);
        }
        Ok(fragment.len())
    }

    /// How many of the next octets only extend the open string: the octet
    /// that completes it, and one whose table candidate would relocate, take
    /// the single step with its own charge.
    fn string_run(&self, fragment: &[u8], work: &usize) -> usize {
        let State::String {
            part, remaining, ..
        } = &self.state
        else {
            return 0;
        };
        let room = self
            .section
            .as_ref()
            .and_then(|section| section.building.as_ref())
            .filter(|field| field.keep_table)
            .map_or(usize::MAX, |field| {
                let bytes = match part {
                    Part::Name => &field.name,
                    Part::Value => &field.value,
                };
                (bytes.capacity() - bytes.len()) / 2
            });
        (remaining - 1)
            .min(fragment.len())
            .min(*work / STRING_STEP_WORK)
            .min(room)
            .min(STRING_RUN)
    }

    /// Decode a [`Self::string_run`].
    fn string_bytes(&mut self, encoded: &[u8]) -> Result<(), DecodeError> {
        let State::String {
            part,
            remaining,
            decoder,
        } = &mut self.state
        else {
            unreachable!("a run only extends an open string");
        };
        *remaining -= encoded.len();
        let section = self.section.as_mut().expect("string within a section");
        let Some(huffman) = decoder else {
            return section.append(*part, encoded, self.table.capacity());
        };
        let mut decoded = [0; STRING_RUN * 2];
        let mut length = 0;
        let mut valid = true;
        for &byte in encoded {
            let Ok((bytes, count)) = huffman.push(byte) else {
                valid = false;
                break;
            };
            decoded[length..length + 2].copy_from_slice(&bytes);
            length += count;
        }
        section.append(*part, &decoded[..length], self.table.capacity())?;
        valid
            .then_some(())
            .ok_or(DecodeError::Compression("Huffman EOS"))
    }

    fn completion_work(&self) -> usize {
        self.section
            .as_ref()
            .and_then(|section| section.building.as_ref())
            .filter(|field| field.insert)
            .map_or(0, |_| self.table.len())
    }

    fn string_work(&self, part: Part) -> usize {
        let relocation = self
            .section
            .as_ref()
            .and_then(|section| section.building.as_ref())
            .filter(|field| field.keep_table)
            .map_or(0, |field| {
                let bytes = match part {
                    Part::Name => &field.name,
                    Part::Value => &field.value,
                };
                // One Huffman input octet can emit two bytes. Charge a
                // possible candidate-buffer relocation before mutation too.
                if bytes.capacity() - bytes.len() < 2 {
                    bytes.len()
                } else {
                    0
                }
            });
        STRING_STEP_WORK.saturating_add(relocation)
    }

    fn integer_work(&self, value: u64, target: Target) -> usize {
        match target {
            Target::Indexed => self
                .table
                .get(value)
                .map_or(0, |(name, value)| name.len().saturating_add(value.len())),
            Target::NameIndex => self
                .table
                .get(value)
                .map_or(0, |(name, _)| name.len().saturating_mul(2)),
            Target::TableSize => self.table.len(),
            Target::StringLength {
                part: Part::Value, ..
            } if value == 0 => self.completion_work(),
            Target::StringLength { .. } => 0,
        }
    }

    fn step_work(&self, byte: u8) -> usize {
        let start = |prefix: u8, target| {
            let maximum = (1u16 << prefix) as u8 - 1;
            let value = u64::from(byte & maximum);
            if value < u64::from(maximum) {
                self.integer_work(value, target)
            } else {
                0
            }
        };
        let extra = match self.state {
            State::Representation if byte & 128 != 0 => start(7, Target::Indexed),
            State::Representation if byte & 64 != 0 => start(6, Target::NameIndex),
            State::Representation if byte & 32 != 0 => start(5, Target::TableSize),
            State::Representation => start(4, Target::NameIndex),
            State::NameStart => start(
                7,
                Target::StringLength {
                    part: Part::Name,
                    compressed: false,
                },
            ),
            State::ValueStart => start(
                7,
                Target::StringLength {
                    part: Part::Value,
                    compressed: false,
                },
            ),
            State::Integer {
                value,
                shift,
                octets,
                target,
            } if byte & 128 == 0 => integer_next(value, shift, octets, byte)
                .map_or(0, |(value, _)| self.integer_work(value, target)),
            State::String {
                part: Part::Value,
                remaining: 1,
                ..
            } => {
                return self
                    .string_work(Part::Value)
                    .saturating_add(self.completion_work());
            }
            State::String { part, .. } => return self.string_work(part),
            _ => 0,
        };
        1usize.saturating_add(extra)
    }

    pub fn finish_section(&mut self) -> Result<Decoded, DecodeError> {
        if let Some(error) = self.failure {
            return Err(error);
        }
        if !matches!(self.state, State::Representation) {
            let error = DecodeError::Compression("truncated representation");
            self.failure = Some(error);
            self.state = State::Failed;
            return Err(error);
        }
        let section = self
            .section
            .take()
            .ok_or(DecodeError::Compression("no open section"))?;
        Ok(Decoded {
            fields: section.fields,
            decoded_size: section.decoded_size,
            field_count: section.field_count,
            too_large: section.too_large,
            head_method: section.head_method,
        })
    }

    fn step(&mut self, byte: u8) -> Result<(), DecodeError> {
        let state = std::mem::replace(&mut self.state, State::Failed);
        match state {
            State::Representation => {
                if byte & 128 != 0 {
                    self.section
                        .as_mut()
                        .unwrap()
                        .start(false, false, self.table.capacity())?;
                    self.integer_start(byte, 7, Target::Indexed)
                } else if byte & 64 != 0 {
                    self.section
                        .as_mut()
                        .unwrap()
                        .start(true, false, self.table.capacity())?;
                    self.integer_start(byte, 6, Target::NameIndex)
                } else if byte & 32 != 0 {
                    if self.section.as_ref().unwrap().saw_field {
                        return Err(DecodeError::Compression("table update after field"));
                    }
                    self.integer_start(byte, 5, Target::TableSize)
                } else {
                    self.section.as_mut().unwrap().start(
                        false,
                        byte & 16 != 0,
                        self.table.capacity(),
                    )?;
                    self.integer_start(byte, 4, Target::NameIndex)
                }
            }
            State::NameStart => self.integer_start(
                byte,
                7,
                Target::StringLength {
                    part: Part::Name,
                    compressed: byte & 128 != 0,
                },
            ),
            State::ValueStart => self.integer_start(
                byte,
                7,
                Target::StringLength {
                    part: Part::Value,
                    compressed: byte & 128 != 0,
                },
            ),
            State::Integer {
                value,
                shift,
                octets,
                target,
            } => {
                let (value, octets) = integer_next(value, shift, octets, byte)?;
                if byte & 128 == 0 {
                    self.integer_complete(value, target)
                } else {
                    self.state = State::Integer {
                        value,
                        shift: shift + 7,
                        octets,
                        target,
                    };
                    Ok(())
                }
            }
            State::String {
                part,
                remaining,
                mut decoder,
            } => {
                if let Some(huffman) = &mut decoder {
                    let (bytes, count) = huffman
                        .push(byte)
                        .map_err(|_| DecodeError::Compression("Huffman EOS"))?;
                    self.section.as_mut().unwrap().append(
                        part,
                        &bytes[..count],
                        self.table.capacity(),
                    )?;
                } else {
                    self.section
                        .as_mut()
                        .unwrap()
                        .append(part, &[byte], self.table.capacity())?;
                }
                if remaining == 1 {
                    if let Some(huffman) = decoder {
                        huffman
                            .finish()
                            .map_err(|_| DecodeError::Compression("Huffman padding"))?;
                    }
                    self.string_complete(part)
                } else {
                    self.state = State::String {
                        part,
                        remaining: remaining - 1,
                        decoder,
                    };
                    Ok(())
                }
            }
            State::Failed => Err(DecodeError::Compression("decoder failed")),
        }
    }
    fn integer_start(&mut self, byte: u8, prefix: u8, target: Target) -> Result<(), DecodeError> {
        let maximum = (1u16 << prefix) as u8 - 1;
        let value = u64::from(byte & maximum);
        if value < u64::from(maximum) {
            self.integer_complete(value, target)
        } else {
            self.state = State::Integer {
                value,
                shift: 0,
                octets: 1,
                target,
            };
            Ok(())
        }
    }
    fn integer_complete(&mut self, value: u64, target: Target) -> Result<(), DecodeError> {
        match target {
            Target::Indexed => {
                let (name, value) = self
                    .table
                    .get(value)
                    .ok_or(DecodeError::Compression("invalid index"))?;
                let capacity = self.table.capacity();
                let section = self.section.as_mut().unwrap();
                section.append(Part::Name, name, capacity)?;
                section.append(Part::Value, value, capacity)?;
                self.field_complete()
            }
            Target::NameIndex if value == 0 => {
                self.state = State::NameStart;
                Ok(())
            }
            Target::NameIndex => {
                let (name, _) = self
                    .table
                    .get(value)
                    .ok_or(DecodeError::Compression("invalid name index"))?;
                self.section
                    .as_mut()
                    .unwrap()
                    .append(Part::Name, name, self.table.capacity())?;
                self.state = State::ValueStart;
                Ok(())
            }
            Target::TableSize => {
                let capacity = usize::try_from(value)
                    .ok()
                    .filter(|&capacity| capacity <= self.maximum_table_size)
                    .ok_or(DecodeError::Compression(
                        "table update exceeds advertised size",
                    ))?;
                self.table.resize(capacity);
                self.state = State::Representation;
                Ok(())
            }
            Target::StringLength { part, compressed } => {
                let remaining = usize::try_from(value)
                    .map_err(|_| DecodeError::Compression("string length overflow"))?;
                if remaining == 0 {
                    self.string_complete(part)
                } else {
                    self.state = State::String {
                        part,
                        remaining,
                        decoder: compressed.then(huffman::Decoder::default),
                    };
                    Ok(())
                }
            }
        }
    }
    fn string_complete(&mut self, part: Part) -> Result<(), DecodeError> {
        match part {
            Part::Name => {
                self.state = State::ValueStart;
                Ok(())
            }
            Part::Value => self.field_complete(),
        }
    }
    fn field_complete(&mut self) -> Result<(), DecodeError> {
        let section = self.section.as_mut().unwrap();
        let field = section.building.take().expect("field completed once");
        section.head_method |= field.head_candidate
            && field.name_length == b":method".len()
            && field.length - field.name_length == b"HEAD".len();
        if !section.too_large {
            // The hard bound was validated to fit arena offsets. The field's
            // bytes arrived incrementally; completion appends metadata only.
            section.fields.lines.push((
                field.arena_start as u32,
                (field.arena_start + field.name_length) as u32,
                section.fields.buf.len() as u32,
                field.sensitive,
            ));
        }
        if field.insert {
            if field.keep_table {
                self.table.insert(field.name, field.value);
            } else {
                self.table.clear();
            }
        }
        self.state = State::Representation;
        Ok(())
    }
}

fn integer_next(value: u64, shift: u32, octets: u8, byte: u8) -> Result<(u64, u8), DecodeError> {
    let octets = octets + 1;
    let part = u64::from(byte & 127);
    if octets > HPACK_MAX_INTEGER_OCTETS
        || shift >= 64
        || part > u64::MAX >> shift
        || (octets == HPACK_MAX_INTEGER_OCTETS && byte & 128 != 0)
    {
        return Err(DecodeError::Compression("integer too long"));
    }
    let value = value
        .checked_add(part << shift)
        .ok_or(DecodeError::Compression("integer overflow"))?;
    Ok((value, octets))
}

#[cfg(test)]
mod storage_tests {
    use super::*;

    #[test]
    fn accepted_literal_arena_never_relocates_during_budgeted_byte_appends() {
        let mut decoder = Decoder::new(4096);
        decoder
            .begin_section(DecodeLimits {
                max_field_section: 512 * 1024,
                max_fields: 128,
            })
            .unwrap();
        let arena = decoder.section.as_ref().unwrap().fields.buf.as_ptr();
        // Literal name x, uncompressed value length 300 KiB.
        let mut length = 300 * 1024 - 127;
        let mut wire = vec![0, 1, b'x', 127];
        while length >= 128 {
            wire.push((length as u8 & 127) | 128);
            length >>= 7;
        }
        wire.push(length as u8);
        wire.extend_from_slice(&vec![b'a'; 300 * 1024]);
        let mut used = 0;
        while used < wire.len() {
            let count = decoder.decode_budgeted(&wire[used..], &mut 8192).unwrap();
            assert!(count != 0);
            used += count;
            assert_eq!(decoder.section.as_ref().unwrap().fields.buf.as_ptr(), arena);
        }
        assert_eq!(
            decoder.finish_section().unwrap().fields.get(0).1.len(),
            300 * 1024
        );
    }

    #[test]
    fn strings_decode_the_same_in_runs_and_in_single_octets() {
        let long: Vec<u8> = (0..500u32).map(|i| b'a' + (i % 26) as u8).collect();
        let mut wire = Vec::new();
        for first in [0x40, 0] {
            for (name, value) in [
                (b"x-long".as_slice(), &long[..]),
                (b"x", b"v"),
                (b":method", b"HEAD"),
            ] {
                wire.push(first);
                for text in [name, value] {
                    let mut coded = Vec::new();
                    huffman::encode(text, &mut coded);
                    let mut length = coded.len();
                    wire.push(128 | length.min(127) as u8);
                    if length >= 127 {
                        length -= 127;
                        while length >= 128 {
                            wire.push((length & 127) as u8 | 128);
                            length >>= 7;
                        }
                        wire.push(length as u8);
                    }
                    wire.extend(coded);
                }
            }
        }
        let read = |limit: usize, table: usize, piece: usize, work: usize| {
            let mut decoder = Decoder::new(table);
            decoder
                .begin_section(DecodeLimits {
                    max_field_section: limit,
                    max_fields: 128,
                })
                .unwrap();
            let mut used = 0;
            while used < wire.len() {
                let end = wire.len().min(used + piece);
                match decoder.decode_budgeted(&wire[used..end], &mut work.clone()) {
                    Ok(count) => {
                        assert_ne!(count, 0, "one step fits the budget");
                        used += count;
                    }
                    Err(error) => return Err(error),
                }
            }
            let section = decoder.finish_section().unwrap();
            Ok((
                section.fields,
                section.decoded_size,
                section.too_large,
                section.head_method,
                decoder.dynamic_table_size(),
                decoder.dynamic_table_len(),
            ))
        };
        for limit in [100, 300, 700, 65536] {
            for table in [0, 128, 4096] {
                let single = read(limit, table, 1, 8192);
                assert_eq!(single.is_err(), limit < 700, "four times the soft limit");
                for (piece, work) in [(wire.len(), usize::MAX), (wire.len(), 8192), (77, 1024)] {
                    assert_eq!(
                        read(limit, table, piece, work),
                        single,
                        "{limit} {table} {piece}"
                    );
                }
            }
        }
    }

    #[test]
    fn literal_bytes_are_in_the_final_arena_before_the_field_is_complete() {
        let mut decoder = Decoder::new(4096);
        decoder
            .begin_section(DecodeLimits {
                max_field_section: 64,
                max_fields: 128,
            })
            .unwrap();
        decoder.decode(&[0, 1, b'x', 4, b'a', b'b']).unwrap();
        let section = decoder.section.as_ref().unwrap();
        assert_eq!(section.fields.buf, b"xab");
        assert!(section.fields.lines.is_empty());
        let field = section.building.as_ref().unwrap();
        assert!(field.name.is_empty() && field.value.is_empty());
        decoder.decode(b"cd").unwrap();
        let fields = decoder.finish_section().unwrap().fields;
        assert_eq!(fields.get(0), (b"x".as_slice(), b"abcd".as_slice()));
    }

    #[test]
    fn inclusive_soft_rejection_rolls_back_only_the_current_arena_field() {
        let mut decoder = Decoder::new(4096);
        decoder
            .begin_section(DecodeLimits {
                max_field_section: 70,
                max_fields: 128,
            })
            .unwrap();
        // x:a (34 bytes); y:abc reaches 70 at the third value byte.
        decoder
            .decode(&[0, 1, b'x', 1, b'a', 0, 1, b'y', 3, b'a', b'b'])
            .unwrap();
        assert_eq!(decoder.section.as_ref().unwrap().fields.buf, b"xayab");
        decoder.decode(b"c").unwrap();
        assert_eq!(decoder.section.as_ref().unwrap().fields.buf, b"xa");
        let section = decoder.finish_section().unwrap();
        assert!(section.too_large);
        assert_eq!(section.decoded_size, 70);
        assert_eq!(section.fields.len(), 1);
    }
}
