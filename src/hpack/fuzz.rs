//! Deterministic random/mutated smoke corpus. This is a test source, not proof
//! of complete HPACK conformance; independent RFC vectors remain the oracle.
use super::*;

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }
    fn below(&mut self, count: usize) -> usize {
        (self.next() % count as u64) as usize
    }
    fn bytes(&mut self, maximum: usize) -> Vec<u8> {
        let length = self.below(maximum + 1);
        (0..length).map(|_| self.next() as u8).collect()
    }
    fn mutate(&mut self, seed: &[u8]) -> Vec<u8> {
        let mut bytes = seed.to_vec();
        for _ in 0..1 + self.below(4) {
            match self.below(4) {
                0 if !bytes.is_empty() => {
                    let at = self.below(bytes.len());
                    bytes[at] ^= 1 << self.below(8);
                }
                1 if !bytes.is_empty() => {
                    let at = self.below(bytes.len());
                    bytes[at] = self.next() as u8;
                }
                2 => {
                    let at = self.below(bytes.len() + 1);
                    let extra = self.bytes(8);
                    bytes.splice(at..at, extra);
                }
                _ => {
                    let length = self.below(bytes.len() + 1);
                    bytes.truncate(length);
                }
            }
        }
        bytes
    }
}

fn fragmented(rng: &mut Rng, bytes: &[u8], limits: DecodeLimits) -> Result<Decoded, DecodeError> {
    let mut decoder = Decoder::new(4096);
    decoder.begin_section(limits)?;
    let mut used = 0;
    while used < bytes.len() {
        let end = (used + 1 + rng.below(31)).min(bytes.len());
        let mut work = 8192;
        let consumed = decoder.decode_budgeted(&bytes[used..end], &mut work)?;
        assert!(
            consumed != 0,
            "no progress with the fixed table's step budget"
        );
        used += consumed;
    }
    assert!(decoder.dynamic_table_size() <= 4096);
    decoder.finish_section()
}
fn whole(bytes: &[u8], limits: DecodeLimits) -> Result<Decoded, DecodeError> {
    let mut decoder = Decoder::new(4096);
    decoder.begin_section(limits)?;
    decoder.decode(bytes)?;
    assert!(decoder.dynamic_table_size() <= 4096);
    decoder.finish_section()
}
fn same(
    a: Result<Decoded, DecodeError>,
    b: Result<Decoded, DecodeError>,
    case: usize,
    bytes: &[u8],
    limits: DecodeLimits,
) {
    match (a, b) {
        (Ok(a), Ok(b)) => {
            assert_eq!(a.fields, b.fields, "case={case}, bytes={bytes:x?}");
            assert_eq!(a.decoded_size, b.decoded_size);
            assert_eq!(a.field_count, b.field_count);
            assert_eq!(a.too_large, b.too_large);
            assert_eq!(a.head_method, b.head_method);
            assert!(a.fields.len() <= limits.max_fields);
            assert!(a.decoded_size <= limits.max_field_section * 4);
        }
        (Err(a), Err(b)) => assert_eq!(a, b, "case={case}, bytes={bytes:x?}"),
        (a, b) => panic!("split-dependent decode case={case}, bytes={bytes:x?}: {a:?} != {b:?}"),
    }
}

#[test]
fn hpack_survives_200k_random_and_mutated_inputs_in_arbitrary_splits() {
    let mut rng = Rng(0x6870_6163_6b32_2024);
    // RFC 7541 C.4.1, including a Huffman string and a dynamic insertion.
    let seed = [
        0x82, 0x86, 0x84, 0x41, 0x8c, 0xf1, 0xe3, 0xc2, 0xe5, 0xf2, 0x3a, 0x6b, 0xa0, 0xab, 0x90,
        0xf4, 0xff,
    ];
    for case in 0..200_000 {
        let limits = DecodeLimits {
            max_field_section: 32 + rng.below(4096),
            max_fields: 1 + rng.below(128),
        };
        let input = if case % 2 == 0 {
            rng.bytes(96)
        } else {
            rng.mutate(&seed)
        };
        same(
            whole(&input, limits),
            fragmented(&mut rng, &input, limits),
            case,
            &input,
            limits,
        );
    }
}
