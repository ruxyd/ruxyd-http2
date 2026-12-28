//! HPACK sections: the same result however they are cut, within the limits,
//! and what the encoder writes is read back.
use super::Choices;
use ruxyd_http2::hpack::{DecodeError, DecodeLimits, Decoded, Decoder, Field, encode};

const TABLE: usize = 4096;
/// RFC 7541 C.4.1, including a Huffman string and a dynamic insertion.
pub const SEED: [u8; 17] = [
    0x82, 0x86, 0x84, 0x41, 0x8c, 0xf1, 0xe3, 0xc2, 0xe5, 0xf2, 0x3a, 0x6b, 0xa0, 0xab, 0x90, 0xf4,
    0xff,
];

/// `cut` gives the length of the next piece.
fn decode(
    bytes: &[u8],
    limits: DecodeLimits,
    mut cut: impl FnMut() -> usize,
) -> Result<Decoded, DecodeError> {
    let mut decoder = Decoder::new(TABLE);
    decoder.begin_section(limits)?;
    let mut used = 0;
    while used < bytes.len() {
        let end = used.saturating_add(cut()).min(bytes.len());
        let mut work = 8192;
        let consumed = decoder.decode_budgeted(&bytes[used..end], &mut work)?;
        assert!(consumed != 0, "no progress with the table's step budget");
        used += consumed;
    }
    assert!(decoder.dynamic_table_size() <= TABLE);
    decoder.finish_section()
}

/// A section with limits and cuts of the choices.
pub fn section(bytes: &[u8], choices: &mut Choices) {
    let limits = DecodeLimits {
        max_field_section: 32 + choices.below(4096),
        max_fields: 1 + choices.below(128),
    };
    let whole = decode(bytes, limits, || usize::MAX);
    let pieces = decode(bytes, limits, || 1 + choices.below(31));
    let decoded = match (whole, pieces) {
        (Ok(whole), Ok(pieces)) => {
            assert_eq!(whole.fields, pieces.fields, "{bytes:x?}");
            assert_eq!(whole.decoded_size, pieces.decoded_size);
            assert_eq!(whole.field_count, pieces.field_count);
            assert_eq!(whole.too_large, pieces.too_large);
            assert_eq!(whole.head_method, pieces.head_method);
            whole
        }
        (whole, pieces) => {
            assert_eq!(whole.err(), pieces.err(), "{bytes:x?}");
            return;
        }
    };
    assert!(decoded.fields.len() <= limits.max_fields);
    assert!(decoded.decoded_size <= limits.max_field_section * 4);
    read_back(&decoded);
}

fn read_back(decoded: &Decoded) {
    let fields: Vec<Field> = decoded.fields.iter_fields().collect();
    let mut wire = Vec::new();
    encode(&fields, &mut wire).unwrap();
    let limits = DecodeLimits {
        // More than any section accepted above decodes to.
        max_field_section: 32 * 1024,
        max_fields: usize::MAX,
    };
    let again = decode(&wire, limits, || usize::MAX).unwrap();
    assert_eq!(again.fields, decoded.fields, "encoded as {wire:x?}");
    assert!(!again.too_large);
}

/// Bytes of a fuzz input that are choices.
const CHOICES: usize = 8;

pub fn hpack(data: &[u8]) {
    if let Some((choices, bytes)) = data.split_first_chunk::<CHOICES>() {
        section(bytes, &mut Choices::given(choices));
    }
}

pub fn fuzz_seeds() -> Vec<Vec<u8>> {
    vec![[&[255; CHOICES][..], &SEED].concat()]
}
