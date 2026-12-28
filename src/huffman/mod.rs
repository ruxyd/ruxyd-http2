//! RFC 7541 Appendix B Huffman coding. Strings may be fed byte by byte.
//!
//! The generated table belongs to this crate. The shared generator verifies
//! both protocol crates against the same pinned RFC, without a crate dependency.

mod codes;

use codes::CODES;

/// The EOS symbol cannot occur in a string; only its first seven bits may pad it.
const EOS: u16 = 256;
/// A link with this high bit set ends at a symbol, not another tree node.
const LEAF: u32 = 1 << 31;
/// A complete binary prefix tree has one fewer internal node than leaves.
const TREE_STATES: usize = CODES.len() - 1;

#[derive(Clone, Copy, Default)]
struct Step {
    next: u16,
    /// Symbol plus one, with zero representing no emission.
    emit: u16,
    eos: bool,
}

struct Machine {
    steps: [[Step; 16]; TREE_STATES],
    accept: [bool; TREE_STATES],
}

fn machine() -> &'static Machine {
    // Build at compile time. A first incoming Huffman byte must not perform
    // unbudgeted table construction, allocation or OnceLock initialization.
    static MACHINE: Machine = build();
    &MACHINE
}

const fn build() -> Machine {
    let mut tree = [[0u32; 2]; TREE_STATES];
    let mut nodes = 1;
    let mut symbol = 0;
    while symbol < CODES.len() {
        let (code, length) = CODES[symbol];
        let mut node = 0;
        let mut shift = length;
        while shift != 0 {
            shift -= 1;
            let bit = ((code >> shift) & 1) as usize;
            if shift == 0 {
                tree[node][bit] = LEAF | symbol as u32;
            } else {
                if tree[node][bit] == 0 {
                    assert!(nodes < TREE_STATES);
                    tree[node][bit] = nodes as u32;
                    nodes += 1;
                }
                node = tree[node][bit] as usize;
            }
        }
        symbol += 1;
    }
    assert!(nodes == TREE_STATES);
    let mut accept = [false; TREE_STATES];
    let mut node = 0;
    accept[node] = true;
    let mut depth = 0;
    while depth < 7 {
        node = tree[node][1] as usize;
        accept[node] = true;
        depth += 1;
    }
    let empty = Step {
        next: 0,
        emit: 0,
        eos: false,
    };
    let mut steps = [[empty; 16]; TREE_STATES];
    let mut state = 0;
    while state < TREE_STATES {
        let mut nibble = 0;
        while nibble < 16 {
            let mut step = empty;
            let mut node = state;
            let mut shift = 4;
            while shift != 0 {
                shift -= 1;
                let link = tree[node][(nibble >> shift) & 1];
                if link & LEAF != 0 {
                    let symbol = (link & !LEAF) as u16;
                    if symbol == EOS {
                        step.eos = true;
                    } else {
                        step.emit = symbol + 1;
                    }
                    node = 0;
                } else {
                    node = link as usize;
                }
            }
            step.next = node as u16;
            steps[state][nibble] = step;
            nibble += 1;
        }
        state += 1;
    }
    Machine { steps, accept }
}

/// State for one string, retained across frame and input boundaries.
#[derive(Debug, Default)]
pub(crate) struct Decoder {
    state: u16,
}

impl Decoder {
    /// One encoded byte emits at most two symbols (the shortest code is 5 bits).
    pub(crate) fn push(&mut self, byte: u8) -> Result<([u8; 2], usize), ()> {
        let machine = machine();
        let mut bytes = [0; 2];
        let mut len = 0;
        for nibble in [byte >> 4, byte & 15] {
            let step = machine.steps[self.state as usize][nibble as usize];
            if step.eos {
                return Err(());
            }
            if step.emit != 0 {
                bytes[len] = (step.emit - 1) as u8;
                len += 1;
            }
            self.state = step.next;
        }
        Ok((bytes, len))
    }

    pub(crate) fn finish(&self) -> Result<(), ()> {
        machine().accept[self.state as usize]
            .then_some(())
            .ok_or(())
    }
}

pub(crate) fn encoded_len(bytes: &[u8]) -> Option<usize> {
    bytes
        .iter()
        .try_fold(0usize, |bits, &b| {
            bits.checked_add(CODES[b as usize].1 as usize)
        })?
        .checked_add(7)
        .map(|bits| bits / 8)
}

pub(crate) fn encode(bytes: &[u8], out: &mut Vec<u8>) {
    let mut acc = 0u64;
    let mut bits = 0u32;
    for &byte in bytes {
        let (code, length) = CODES[byte as usize];
        acc = (acc << length) | u64::from(code);
        bits += u32::from(length);
        // A code has at most 30 bits: 64 hold one more after these stay.
        if bits >= u32::BITS {
            bits -= u32::BITS;
            out.extend_from_slice(&((acc >> bits) as u32).to_be_bytes());
        }
    }
    if bits != 0 {
        // Ones, the start of the end-of-string code, fill the last byte.
        let left = u32::BITS - bits;
        let word = ((acc << left) as u32) | ((1u64 << left) - 1) as u32;
        out.extend_from_slice(&word.to_be_bytes()[..bits.div_ceil(8) as usize]);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn decode(bytes: &[u8]) -> Result<Vec<u8>, ()> {
        let mut state = Decoder::default();
        let mut decoded = Vec::new();
        for &byte in bytes {
            let (symbols, count) = state.push(byte)?;
            decoded.extend_from_slice(&symbols[..count]);
        }
        state.finish()?;
        Ok(decoded)
    }

    #[test]
    fn appendix_b_is_complete_and_prefix_free() {
        let units: u64 = CODES.iter().map(|&(_, length)| 1u64 << (30 - length)).sum();
        assert_eq!(units, 1u64 << 30);
        for (i, &(code, length)) in CODES.iter().enumerate() {
            assert!(length <= 30 && code < 1 << length);
            for (j, &(other, other_length)) in CODES.iter().enumerate() {
                if i != j && length <= other_length {
                    assert_ne!(code, other >> (other_length - length));
                }
            }
        }
    }

    #[test]
    fn appendix_c_vectors_and_every_byte() {
        let vectors: &[(&[u8], &[u8])] = &[
            (
                b"www.example.com",
                &[
                    0xf1, 0xe3, 0xc2, 0xe5, 0xf2, 0x3a, 0x6b, 0xa0, 0xab, 0x90, 0xf4, 0xff,
                ],
            ),
            (b"no-cache", &[0xa8, 0xeb, 0x10, 0x64, 0x9c, 0xbf]),
            (
                b"custom-key",
                &[0x25, 0xa8, 0x49, 0xe9, 0x5b, 0xa9, 0x7d, 0x7f],
            ),
        ];
        for &(plain, expected) in vectors {
            let mut encoded = Vec::new();
            encode(plain, &mut encoded);
            assert_eq!(encoded, expected);
            assert_eq!(encoded_len(plain), Some(encoded.len()));
            assert_eq!(decode(expected).unwrap(), plain);
        }
        let all: Vec<u8> = (0..=255).collect();
        let mut encoded = Vec::new();
        encode(&all, &mut encoded);
        assert_eq!(decode(&encoded).unwrap(), all);
    }

    #[test]
    fn eos_and_non_eos_or_long_padding_are_invalid() {
        assert!(decode(&[0xff; 4]).is_err());
        assert!(decode(&[0]).is_err());
        let mut encoded = Vec::new();
        encode(b"a", &mut encoded);
        encoded.push(0xff);
        assert!(decode(&encoded).is_err());
        assert_eq!(decode(&[]).unwrap(), b"");
    }
}
