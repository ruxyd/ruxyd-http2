//! What must hold for every input. `tests/mutations.rs` runs these checks on
//! random and mutated input with a fixed seed, and `fuzz/` in the repository
//! lets libFuzzer look for inputs that break them.
pub mod connection;
pub mod hpack;

/// Decides what a check leaves open: from given bytes, then pseudo-random.
pub struct Choices<'a> {
    given: &'a [u8],
    state: u64,
}

impl<'a> Choices<'a> {
    pub fn seeded(state: u64) -> Self {
        Self { given: &[], state }
    }

    pub fn given(given: &'a [u8]) -> Self {
        Self {
            given,
            state: 0x7275_7879_6468_3221,
        }
    }

    pub fn next(&mut self) -> u64 {
        self.state ^= self.state >> 12;
        self.state ^= self.state << 25;
        self.state ^= self.state >> 27;
        self.state.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    pub fn below(&mut self, count: usize) -> usize {
        let value = if let Some((&[high, low], rest)) = self.given.split_first_chunk() {
            self.given = rest;
            u16::from_be_bytes([high, low]).into()
        } else {
            self.next()
        };
        (value % count as u64) as usize
    }
}
