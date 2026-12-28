//! An encoder with no dynamic table: exact static references and literals.

use super::{Field, FieldSection, static_table::STATIC};
use crate::huffman;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EncodeError {
    SizeOverflow,
}

impl std::fmt::Display for EncodeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("HPACK encoded size overflow")
    }
}
impl std::error::Error for EncodeError {}

fn integer(mut value: usize, prefix: u8, bits: u8, out: &mut Vec<u8>) {
    let maximum = (1usize << prefix) - 1;
    if value < maximum {
        out.push(bits | value as u8);
        return;
    }
    out.push(bits | maximum as u8);
    value -= maximum;
    while value >= 128 {
        out.push((value as u8 & 127) | 128);
        value >>= 7;
    }
    out.push(value as u8);
}

fn string(value: &[u8], out: &mut Vec<u8>) -> Result<(), EncodeError> {
    let length = huffman::encoded_len(value).ok_or(EncodeError::SizeOverflow)?;
    if length < value.len() {
        out.reserve(length);
        integer(length, 7, 128, out);
        huffman::encode(value, out);
    } else {
        integer(value.len(), 7, 0, out);
        out.extend_from_slice(value);
    }
    Ok(())
}

const LONGEST_NAME: usize = {
    let (mut longest, mut index) = (0, 0);
    while index < STATIC.len() {
        if STATIC[index].0.len() > longest {
            longest = STATIC[index].0.len();
        }
        index += 1;
    }
    longest
};

/// Static-table positions grouped by name length, in wire-index order.
/// Names of length `n` are `positions[starts[n]..starts[n + 1]]`.
struct ByLength {
    positions: [u8; STATIC.len()],
    starts: [u8; LONGEST_NAME + 2],
}

static BY_LENGTH: ByLength = {
    let mut positions = [0; STATIC.len()];
    let mut starts = [0; LONGEST_NAME + 2];
    let (mut length, mut next) = (0, 0);
    while length <= LONGEST_NAME {
        starts[length] = next as u8;
        let mut index = 0;
        while index < STATIC.len() {
            if STATIC[index].0.len() == length {
                positions[next] = index as u8;
                next += 1;
            }
            index += 1;
        }
        length += 1;
    }
    starts[LONGEST_NAME + 1] = next as u8;
    ByLength { positions, starts }
};

fn static_indexes(field: Field<'_>) -> (Option<usize>, usize) {
    let mut name_index = 0;
    let length = field.name.len();
    if length > LONGEST_NAME {
        return (None, 0);
    }
    let range = BY_LENGTH.starts[length] as usize..BY_LENGTH.starts[length + 1] as usize;
    for index in BY_LENGTH.positions[range].iter().map(|&at| at as usize) {
        let (name, value) = STATIC[index];
        // The last byte tells most names of one length apart.
        if name.last() == field.name.last() && name == field.name {
            if name_index == 0 {
                name_index = index + 1;
            }
            // Never-indexed fields must retain the literal representation even
            // when their complete value is in the static table (RFC 7541 §7.1.3).
            if !field.sensitive && value == field.value {
                return (Some(index + 1), name_index);
            }
        }
    }
    (None, name_index)
}

/// Append one complete section. Failure leaves `out` untouched. There is no
/// dynamic table, so an encoded block that is not sent changes no state.
/// This does not enforce HTTP syntax, response policies, or frame budgets.
pub fn encode(section: FieldSection<'_>, out: &mut Vec<u8>) -> Result<(), EncodeError> {
    let start = out.len();
    for &field in section {
        let (exact, name) = static_indexes(field);
        let result = if let Some(index) = exact {
            integer(index, 7, 128, out);
            Ok(())
        } else {
            integer(name, 4, if field.sensitive { 16 } else { 0 }, out);
            if name == 0 {
                string(field.name, out).and_then(|()| string(field.value, out))
            } else {
                string(field.value, out)
            }
        };
        if result.is_err() {
            out.truncate(start);
            return result;
        }
    }
    Ok(())
}
