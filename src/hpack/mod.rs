//! HPACK (RFC 7541): incremental request decoding and stateless response encoding.
//!
//! Compression and field-section budgets are enforced here; HTTP message
//! semantics belong to the request/response layer. Dynamic table entries survive
//! rejected sections, keeping later streams synchronized after a soft limit.

pub mod decode;
pub mod encode;
pub mod static_table;
mod table;

pub use decode::{DecodeError, DecodeLimits, Decoded, Decoder, HPACK_MAX_INTEGER_OCTETS};
pub use encode::{EncodeError, encode};

/// RFC 7541 sections 4.1 and 6.5.2: name/value lengths plus 32 decoded octets.
pub const FIELD_OVERHEAD: usize = 32;

/// A borrowed field line, including the never-indexed property.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Field<'a> {
    pub name: &'a [u8],
    pub value: &'a [u8],
    pub sensitive: bool,
}

impl<'a> Field<'a> {
    pub const fn new(name: &'a [u8], value: &'a [u8]) -> Self {
        Self {
            name,
            value,
            sensitive: false,
        }
    }
}

/// A reusable section; neither size preflight nor encoding consumes its fields.
pub type FieldSection<'a> = &'a [Field<'a>];

/// Decoded fields with a single byte arena and bounded, integer offsets.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Fields {
    buf: Vec<u8>,
    /// (name start, name end, value end, never-indexed).
    lines: Vec<(u32, u32, u32, bool)>,
}

impl Fields {
    pub fn len(&self) -> usize {
        self.lines.len()
    }
    pub fn is_empty(&self) -> bool {
        self.lines.is_empty()
    }
    pub fn get(&self, index: usize) -> (&[u8], &[u8]) {
        let (start, name_end, value_end, _) = self.lines[index];
        (
            &self.buf[start as usize..name_end as usize],
            &self.buf[name_end as usize..value_end as usize],
        )
    }
    /// The buffer that holds every name and value: what [`Self::get`]
    /// returns lies in it, so one copy of it can back them all.
    pub fn buffer(&self) -> &[u8] {
        &self.buf
    }
    pub fn is_sensitive(&self, index: usize) -> bool {
        self.lines[index].3
    }
    pub fn iter(&self) -> impl Iterator<Item = (&[u8], &[u8])> + '_ {
        (0..self.len()).map(|index| self.get(index))
    }
    pub fn regular(&self) -> impl Iterator<Item = (&[u8], &[u8])> + '_ {
        self.iter().filter(|(name, _)| !name.starts_with(b":"))
    }
    pub fn iter_fields(&self) -> impl Iterator<Item = Field<'_>> + '_ {
        (0..self.len()).map(|index| {
            let (name, value) = self.get(index);
            Field {
                name,
                value,
                sensitive: self.is_sensitive(index),
            }
        })
    }
    pub fn clear(&mut self) {
        self.buf.clear();
        self.lines.clear();
    }

    /// Build a fixture or an application-owned section. This performs storage
    /// arithmetic checks, not HTTP syntax validation or protocol size checks.
    pub fn from_fields(fields: FieldSection<'_>) -> Result<Self, EncodeError> {
        Self::try_from_iter(fields.iter().copied())
    }
    pub fn try_from_iter<'a>(
        fields: impl IntoIterator<Item = Field<'a>>,
    ) -> Result<Self, EncodeError> {
        let mut result = Self::default();
        for field in fields {
            result.push(field.name, field.value, field.sensitive)?;
        }
        Ok(result)
    }

    pub(crate) fn push(
        &mut self,
        name: &[u8],
        value: &[u8],
        sensitive: bool,
    ) -> Result<(), EncodeError> {
        let start = u32::try_from(self.buf.len()).map_err(|_| EncodeError::SizeOverflow)?;
        let name_end = self
            .buf
            .len()
            .checked_add(name.len())
            .ok_or(EncodeError::SizeOverflow)?;
        let value_end = name_end
            .checked_add(value.len())
            .ok_or(EncodeError::SizeOverflow)?;
        let name_end = u32::try_from(name_end).map_err(|_| EncodeError::SizeOverflow)?;
        let value_end = u32::try_from(value_end).map_err(|_| EncodeError::SizeOverflow)?;
        self.buf.extend_from_slice(name);
        self.buf.extend_from_slice(value);
        self.lines.push((start, name_end, value_end, sensitive));
        Ok(())
    }

    /// Combine duplicate lines at their first position, OR-ing sensitivity.
    /// Empty lines add nothing, not even a delimiter: it would leave a value
    /// that begins or ends with white space (RFC 9113 section 8.2.1).
    ///
    /// Raw wire count/size checks must happen before this transformation.
    /// The delimiter may not be longer than the name, so rebuilding cannot grow
    /// the arena beyond its already checked offset limit.
    ///
    /// # Panics
    ///
    /// If `delimiter` is longer than `name`.
    pub fn combine(&mut self, name: &[u8], delimiter: &[u8]) {
        let mut combine = Combining::new(std::mem::take(self), name, delimiter);
        loop {
            let mut work = usize::MAX;
            if let Some(fields) = combine.poll(&mut work) {
                *self = fields;
                return;
            }
        }
    }

    pub fn combine_cookie(&mut self) {
        self.combine(b"cookie", b"; ");
    }
}

/// The same field combination used by the synchronous public API, with real
/// name-comparison and arena-copy cursors for connection receive budgets.
pub(crate) struct Combining<'a> {
    old: Fields,
    result: Fields,
    name: &'a [u8],
    delimiter: &'a [u8],
    matches: Vec<usize>,
    scan: usize,
    scan_offset: usize,
    scan_done: bool,
    line: usize,
    match_cursor: usize,
    /// The next source line to join, or None for an ordinary line.
    joined: Option<usize>,
    part: CombinePart,
    offset: usize,
    start: u32,
    name_end: u32,
    sensitive: bool,
}

#[derive(Clone, Copy)]
enum CombinePart {
    Begin,
    Name,
    Delimiter,
    Value,
    End,
}

impl<'a> Combining<'a> {
    pub(crate) fn new(old: Fields, name: &'a [u8], delimiter: &'a [u8]) -> Self {
        assert!(delimiter.len() <= name.len());
        Self {
            matches: Vec::new(),
            old,
            result: Fields::default(),
            name,
            delimiter,
            scan: 0,
            scan_offset: 0,
            scan_done: false,
            line: 0,
            match_cursor: 0,
            joined: None,
            part: CombinePart::Begin,
            offset: 0,
            start: 0,
            name_end: 0,
            sensitive: false,
        }
    }

    pub(crate) fn poll(&mut self, budget: &mut usize) -> Option<Fields> {
        while *budget != 0 {
            if !self.scan_done {
                *budget -= 1;
                if self.scan == self.old.len() {
                    if self.matches.len() <= 1 {
                        return Some(std::mem::take(&mut self.old));
                    }
                    // Preallocate without initializing/copying the arena;
                    // every subsequent copied byte is charged below.
                    self.result.buf = Vec::with_capacity(self.old.buf.len());
                    self.result.lines = Vec::with_capacity(self.old.len() - self.matches.len() + 1);
                    self.scan_done = true;
                    continue;
                }
                let name = self.old.get(self.scan).0;
                if name.len() != self.name.len()
                    || (self.scan_offset < name.len()
                        && name[self.scan_offset] != self.name[self.scan_offset])
                {
                    self.scan += 1;
                    self.scan_offset = 0;
                } else if self.scan_offset == name.len() {
                    if self.matches.is_empty() {
                        // Once: growing would copy outside the budget.
                        self.matches.reserve(self.old.len() - self.scan);
                    }
                    self.matches.push(self.scan);
                    self.scan += 1;
                    self.scan_offset = 0;
                } else {
                    self.scan_offset += 1;
                }
                continue;
            }
            match self.part {
                CombinePart::Begin => {
                    *budget -= 1;
                    if self.line == self.old.len() {
                        return Some(std::mem::take(&mut self.result));
                    }
                    if self.matches.get(self.match_cursor) == Some(&self.line) {
                        self.match_cursor += 1;
                        if self.line != self.matches[0] {
                            self.line += 1;
                            continue;
                        }
                        self.joined = Some(0);
                    } else {
                        self.joined = None;
                    }
                    self.start = self.result.buf.len() as u32;
                    self.sensitive = false;
                    self.offset = 0;
                    self.part = CombinePart::Name;
                }
                CombinePart::Name | CombinePart::Delimiter | CombinePart::Value => {
                    let source = self.joined.map_or(self.line, |i| self.matches[i]);
                    let bytes = match self.part {
                        CombinePart::Name => self.old.get(self.line).0,
                        CombinePart::Delimiter => self.delimiter,
                        CombinePart::Value => self.old.get(source).1,
                        _ => unreachable!(),
                    };
                    let n = (bytes.len() - self.offset).min(*budget);
                    self.result
                        .buf
                        .extend_from_slice(&bytes[self.offset..self.offset + n]);
                    self.offset += n;
                    *budget -= n;
                    if self.offset != bytes.len() {
                        return None;
                    }
                    if *budget == 0 {
                        return None;
                    }
                    *budget -= 1;
                    self.offset = 0;
                    match self.part {
                        CombinePart::Name => {
                            self.name_end = self.result.buf.len() as u32;
                            self.part = CombinePart::Value;
                        }
                        CombinePart::Delimiter => self.part = CombinePart::Value,
                        CombinePart::Value => {
                            self.sensitive |= self.old.is_sensitive(source);
                            self.part = match self.joined.as_mut() {
                                Some(joined) if *joined + 1 < self.matches.len() => {
                                    *joined += 1;
                                    let next = self.old.get(self.matches[*joined]).1;
                                    let first = self.result.buf.len() == self.name_end as usize;
                                    if first || next.is_empty() {
                                        CombinePart::Value
                                    } else {
                                        CombinePart::Delimiter
                                    }
                                }
                                _ => CombinePart::End,
                            };
                        }
                        _ => unreachable!(),
                    }
                }
                CombinePart::End => {
                    *budget -= 1;
                    self.result.lines.push((
                        self.start,
                        self.name_end,
                        self.result.buf.len() as u32,
                        self.sensitive,
                    ));
                    self.line += 1;
                    self.part = CombinePart::Begin;
                }
            }
        }
        None
    }
}

#[cfg(test)]
mod tests;
