use super::*;

fn hex(source: &str) -> Vec<u8> {
    let source: String = source.chars().filter(|c| !c.is_whitespace()).collect();
    (0..source.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&source[i..i + 2], 16).unwrap())
        .collect()
}
fn limits() -> DecodeLimits {
    DecodeLimits {
        max_field_section: 65_536,
        max_fields: 128,
    }
}
fn decode(
    decoder: &mut Decoder,
    encoded: &[u8],
    split: usize,
    limits: DecodeLimits,
) -> Result<Decoded, DecodeError> {
    decoder.begin_section(limits)?;
    assert_eq!(decoder.decode(&encoded[..split])?, split);
    assert_eq!(decoder.decode(&encoded[split..])?, encoded.len() - split);
    decoder.finish_section()
}
fn names(decoded: &Decoded) -> Vec<(&[u8], &[u8])> {
    decoded.fields.iter().collect()
}
fn plain_integer(mut value: usize, prefix: u8, bits: u8, out: &mut Vec<u8>) {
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
fn raw_literal(name: &[u8], value: &[u8], insert: bool) -> Vec<u8> {
    let mut out = vec![if insert { 64 } else { 0 }];
    plain_integer(name.len(), 7, 0, &mut out);
    out.extend_from_slice(name);
    plain_integer(value.len(), 7, 0, &mut out);
    out.extend_from_slice(value);
    out
}

#[test]
fn appendix_c2_every_split_and_never_indexed() {
    let vectors: &[(&str, &[u8], &[u8], bool)] = &[
        (
            "400a637573746f6d2d6b65790d637573746f6d2d686561646572",
            b"custom-key",
            b"custom-header",
            false,
        ),
        (
            "040c2f73616d706c652f70617468",
            b":path",
            b"/sample/path",
            false,
        ),
        (
            "100870617373776f726406736563726574",
            b"password",
            b"secret",
            true,
        ),
        ("82", b":method", b"GET", false),
    ];
    for &(encoded, name, value, sensitive) in vectors {
        let encoded = hex(encoded);
        for split in 0..=encoded.len() {
            let decoded = decode(&mut Decoder::new(4096), &encoded, split, limits()).unwrap();
            assert_eq!(names(&decoded), [(name, value)]);
            assert_eq!(decoded.fields.is_sensitive(0), sensitive);
            assert_eq!(
                decoded.decoded_size,
                name.len() + value.len() + FIELD_OVERHEAD
            );
            assert!(!decoded.too_large);
        }
    }
}

#[test]
fn appendix_c3_and_c4_share_dynamic_context_at_every_boundary() {
    let requests = [
        [
            "828684410f7777772e6578616d706c652e636f6d",
            "828684418cf1e3c2e5f23a6ba0ab90f4ff",
        ],
        ["828684be58086e6f2d6361636865", "828684be5886a8eb10649cbf"],
        [
            "828785bf400a637573746f6d2d6b65790c637573746f6d2d76616c7565",
            "828785bf408825a849e95ba97d7f8925a849e95bb8e8b4bf",
        ],
    ];
    for representation in 0..2 {
        for chunk in 1..=32 {
            let mut decoder = Decoder::new(4096);
            for (request, variants) in requests.iter().enumerate() {
                decoder.begin_section(limits()).unwrap();
                let wire = hex(variants[representation]);
                for fragment in wire.chunks(chunk) {
                    decoder.decode(fragment).unwrap();
                }
                let head = decoder.finish_section().unwrap();
                let mut expected: Vec<(&[u8], &[u8])> = vec![
                    (b":method", b"GET"),
                    (b":scheme", if request == 2 { b"https" } else { b"http" }),
                    (b":path", if request == 2 { b"/index.html" } else { b"/" }),
                    (b":authority", b"www.example.com"),
                ];
                if request == 1 {
                    expected.push((b"cache-control", b"no-cache"));
                }
                if request == 2 {
                    expected.push((b"custom-key", b"custom-value"));
                }
                assert_eq!(names(&head), expected);
                assert!(!head.too_large);
            }
            assert_eq!(decoder.dynamic_table_size(), 164);
            assert_eq!(decoder.dynamic_table_len(), 3);
        }
    }
}

#[test]
fn appendix_c5_and_c6_response_vectors_and_eviction() {
    let plain = [
        "4803333032580770726976617465611d4d6f6e2c203231204f637420323031332032303a31333a323120474d546e1768747470733a2f2f7777772e6578616d706c652e636f6d",
        "4803333037c1c0bf",
        "88c1611d4d6f6e2c203231204f637420323031332032303a31333a323220474d54c05a04677a69707738666f6f3d4153444a4b48514b425a584f5157454f50495541585157454f49553b206d61782d6167653d333630303b2076657273696f6e3d31",
    ];
    let huffman = [
        "488264025885aec3771a4b6196d07abe941054d444a8200595040b8166e082a62d1bff6e919d29ad171863c78f0b97c8e9ae82ae43d3",
        "4883640effc1c0bf",
        "88c16196d07abe941054d444a8200595040b8166e084a62d1bffc05a839bd9ab77ad94e7821dd7f2e6c7b335dfdfcd5b3960d5af27087f3672c1ab270fb5291f9587316065c003ed4ee5b1063d5007",
    ];
    for vectors in [plain, huffman] {
        let mut decoder = Decoder::new(256);
        for (index, wire) in vectors.iter().enumerate() {
            let wire = hex(wire);
            decoder.begin_section(limits()).unwrap();
            for &byte in &wire {
                decoder.decode(&[byte]).unwrap();
            }
            let section = decoder.finish_section().unwrap();
            assert_eq!(
                section.fields.get(0),
                (
                    b":status".as_slice(),
                    [b"302".as_slice(), b"307", b"200"][index]
                )
            );
            assert!(!section.too_large);
        }
        assert_eq!(decoder.dynamic_table_size(), 215);
        assert_eq!(decoder.dynamic_table_len(), 3);
    }
}

#[test]
fn soft_size_is_inclusive_hard_size_is_exclusive_and_table_survives() {
    let literal = raw_literal(b"a", b"b", true); // 34 decoded octets.
    for soft in [33, 34, 35] {
        let mut decoder = Decoder::new(4096);
        let first = decode(
            &mut decoder,
            &literal,
            2,
            DecodeLimits {
                max_field_section: soft,
                max_fields: 128,
            },
        )
        .unwrap();
        assert_eq!(first.too_large, soft <= 34);
        assert_eq!(first.fields.len(), usize::from(soft > 34));
        assert_eq!(decoder.dynamic_table_size(), 34);
        let next = decode(&mut decoder, &[0xbe], 1, limits()).unwrap();
        assert_eq!(names(&next), [(b"a".as_slice(), b"b".as_slice())]);
    }
    for size in [256, 257] {
        let value = vec![b'x'; size - FIELD_OVERHEAD - 1];
        let literal = raw_literal(b"a", &value, false);
        let result = decode(
            &mut Decoder::new(4096),
            &literal,
            4,
            DecodeLimits {
                max_field_section: 64,
                max_fields: 128,
            },
        );
        if size == 256 {
            assert!(result.unwrap().too_large);
        } else {
            assert_eq!(result.unwrap_err(), DecodeError::HardLimit);
        }
    }
}

#[test]
fn wire_field_count_is_checked_before_cookie_merge() {
    for count in [127, 128, 129] {
        let wire = vec![0xa0; count]; // static Cookie with empty value.
        let mut section = decode(&mut Decoder::new(4096), &wire, 16, limits()).unwrap();
        assert_eq!(section.field_count, count);
        assert_eq!(section.too_large, count > 128);
        assert_eq!(section.fields.len(), count.min(128));
        section.fields.combine_cookie();
        assert_eq!(section.fields.len(), 1);
    }
    let mut fields = Fields::from_fields(&[
        Field::new(b"cookie", b"a=1"),
        Field::new(b"host", b"example"),
        Field {
            name: b"cookie",
            value: b"b=2",
            sensitive: true,
        },
    ])
    .unwrap();
    fields.combine_cookie();
    assert_eq!(
        fields.get(0),
        (b"cookie".as_slice(), b"a=1; b=2".as_slice())
    );
    assert!(fields.is_sensitive(0));
    assert_eq!(fields.get(1).0, b"host");
}

#[test]
fn giant_incremental_literal_does_not_gather_the_encoded_section() {
    // A valid section larger than the server's 256KiB input buffer, then a
    // soft rejection followed by a fresh dynamic reference on another stream.
    let value = vec![b'x'; 300 * 1024];
    let mut wire = raw_literal(b"large", &value, true);
    wire.extend_from_slice(&raw_literal(b"small", b"kept", true));
    let mut decoder = Decoder::new(4096);
    decoder
        .begin_section(DecodeLimits {
            max_field_section: 128 * 1024,
            max_fields: 128,
        })
        .unwrap();
    for fragment in wire.chunks(97) {
        decoder.decode(fragment).unwrap();
    }
    let rejected = decoder.finish_section().unwrap();
    assert!(rejected.too_large);
    assert!(rejected.fields.is_empty());
    assert_eq!(decoder.dynamic_table_len(), 1);
    let next = decode(&mut decoder, &[0xbe], 0, limits()).unwrap();
    assert_eq!(names(&next), [(b"small".as_slice(), b"kept".as_slice())]);
}

#[test]
fn compression_syntax_is_checked_even_after_soft_rejection() {
    for suffix in [
        vec![0x80],
        vec![0xff; 16],
        vec![0x20],
        vec![0, 1, b'x', 0x84, 0xff, 0xff, 0xff, 0xff],
    ] {
        let mut wire = vec![0x82; 129];
        wire.extend(suffix);
        let mut decoder = Decoder::new(4096);
        let result = decode(&mut decoder, &wire, 10, limits());
        assert!(matches!(result, Err(DecodeError::Compression(_))));
    }
    for wire in [
        vec![0x40],
        vec![0x40, 0],
        vec![0x40, 0, 1],
        vec![0xff],
        vec![0x3f],
    ] {
        let mut decoder = Decoder::new(4096);
        assert!(matches!(
            decode(&mut decoder, &wire, 0, limits()),
            Err(DecodeError::Compression(_))
        ));
    }
}

#[test]
fn table_updates_evict_and_reject_oversized_and_mid_section_values() {
    let mut decoder = Decoder::new(64);
    let first = raw_literal(b"a", b"b", true);
    decode(&mut decoder, &first, 0, limits()).unwrap();
    let second = raw_literal(b"c", b"d", true);
    decode(&mut decoder, &second, 0, limits()).unwrap();
    assert_eq!(decoder.dynamic_table_len(), 1);
    let mut wire = vec![0x20]; // resize to zero then restore to 64.
    plain_integer(64, 5, 32, &mut wire);
    wire.extend(raw_literal(b"e", b"f", true));
    decode(&mut decoder, &wire, 1, limits()).unwrap();
    let next = decode(&mut decoder, &[0xbe], 1, limits()).unwrap();
    assert_eq!(next.fields.get(0).0, b"e");
    let mut oversized = Vec::new();
    plain_integer(65, 5, 32, &mut oversized);
    assert!(matches!(
        decode(&mut decoder, &oversized, 0, limits()),
        Err(DecodeError::Compression(_))
    ));
}

#[test]
fn response_encoding_has_exact_preflight_and_never_indexes_sensitive_fields() {
    let section = [
        Field::new(b":status", b"200"),
        Field::new(b"server", b"ruxyd"),
        Field {
            name: b"authorization",
            value: b"",
            sensitive: true,
        },
        Field {
            name: b"x-private",
            value: b"custom value",
            sensitive: true,
        },
    ];
    let mut wire = Vec::new();
    encode(&section, &mut wire).unwrap();
    assert_eq!(wire[0], 0x88);
    let decoded = decode(&mut Decoder::new(4096), &wire, 3, limits()).unwrap();
    assert_eq!(decoded.fields.iter_fields().collect::<Vec<_>>(), section);
    assert!(decoded.fields.is_sensitive(2));
    assert!(decoded.fields.is_sensitive(3));
    let mut repeated = Vec::new();
    encode(&section, &mut repeated).unwrap();
    assert_eq!(wire, repeated);
    let mut only_sensitive = Vec::new();
    encode(
        &[Field {
            name: b":status",
            value: b"200",
            sensitive: true,
        }],
        &mut only_sensitive,
    )
    .unwrap();
    assert_eq!(only_sensitive[0] & 0xf0, 0x10);
}

#[test]
fn integer_expression_limit_includes_the_initial_prefix_octet() {
    // The decoded length is 127 in both cases. RFC 7541 permits nonminimal
    // integers, but the chosen implementation expression bound is ten total
    // octets, including the seven-bit prefix (HTTP2_DESIGN §5.7).
    for octets in [9usize, 10, 11] {
        let mut wire = vec![0, 127]; // literal, new name; extended name length.
        wire.extend(std::iter::repeat_n(0x80, octets - 2));
        wire.push(0);
        wire.extend(std::iter::repeat_n(b'x', 127));
        wire.push(0); // empty value.
        let result = decode(&mut Decoder::new(4096), &wire, 3, limits());
        if octets <= usize::from(HPACK_MAX_INTEGER_OCTETS) {
            let decoded = result.unwrap();
            assert_eq!(decoded.fields.get(0).0.len(), 127);
        } else {
            assert!(matches!(
                result,
                Err(DecodeError::Compression("integer too long"))
            ));
        }
    }
    let wire = [0, 127, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80];
    let mut decoder = Decoder::new(4096);
    decoder.begin_section(limits()).unwrap();
    assert_eq!(
        decoder.decode(&wire),
        Err(DecodeError::Compression("integer too long"))
    );
}

#[test]
fn budget_stops_before_large_index_copy_without_consuming_or_mutating_it() {
    let name = vec![b'x'; 4_000];
    let literal = raw_literal(&name, b"v", true);
    let mut decoder = Decoder::new(4096);
    decode(&mut decoder, &literal, 1, limits()).unwrap();
    decoder.begin_section(limits()).unwrap();
    let mut small_work = 100;
    assert_eq!(decoder.decode_budgeted(&[0xbe], &mut small_work), Ok(0));
    assert_eq!(small_work, 100);
    let mut enough_work = 8192;
    assert_eq!(decoder.decode_budgeted(&[0xbe], &mut enough_work), Ok(1));
    assert_eq!(enough_work, 8192 - 4002);
    let section = decoder.finish_section().unwrap();
    assert_eq!(section.field_count, 1);
    assert_eq!(section.fields.get(0), (name.as_slice(), b"v".as_slice()));
}

#[test]
fn largest_table_name_reference_fits_the_servers_default_work_budget() {
    let name = vec![b'x'; 4096 - FIELD_OVERHEAD];
    let mut decoder = Decoder::new(4096);
    decode(&mut decoder, &raw_literal(&name, b"", true), 1, limits()).unwrap();
    decoder.begin_section(limits()).unwrap();
    // Literal with incremental indexing, dynamic name at index 62, then
    // an empty value. The name copy step needs 1 + 2*4064 work units.
    let mut work = 8128;
    assert_eq!(decoder.decode_budgeted(&[0x7e], &mut work), Ok(0));
    let mut work = 8192;
    assert_eq!(decoder.decode_budgeted(&[0x7e, 0], &mut work), Ok(2));
    let section = decoder.finish_section().unwrap();
    assert_eq!(section.fields.get(0).0, name);
    assert_eq!(decoder.dynamic_table_len(), 1);
}

#[test]
fn budgeted_large_literal_completes_without_a_full_field_final_copy() {
    let body = vec![b'x'; 300 * 1024];
    let wire = raw_literal(b"large", &body, false);
    let mut decoder = Decoder::new(4096);
    let large = DecodeLimits {
        max_field_section: 512 * 1024,
        max_fields: 128,
    };
    decoder.begin_section(large).unwrap();
    let mut used = 0;
    while used < wire.len() {
        let mut work = 17;
        let count = decoder.decode_budgeted(&wire[used..], &mut work).unwrap();
        assert!(count != 0, "a literal step must fit 17 units at {used}");
        used += count;
    }
    let section = decoder.finish_section().unwrap();
    assert!(!section.too_large);
    assert_eq!(section.fields.get(0).1, body);
}

#[test]
fn cookie_combination_copies_only_the_granted_arena_prefix_and_ors_sensitivity() {
    let first = vec![b'a'; 4096];
    let second = vec![b'b'; 4096];
    let fields = Fields::from_fields(&[
        Field::new(b"x-before", b"one"),
        Field::new(b"cookie", &first),
        Field::new(b"x-between", b"two"),
        Field {
            name: b"cookie",
            value: &second,
            sensitive: true,
        },
    ])
    .unwrap();
    let mut combining = super::Combining::new(fields, b"cookie", b"; ");
    let fields = loop {
        let before = combining.result.buf.len();
        let mut work = 7;
        if let Some(fields) = combining.poll(&mut work) {
            assert!(fields.buf.len().saturating_sub(before) <= 7);
            break fields;
        }
        assert!(combining.result.buf.len() - before <= 7);
        assert!(work < 7);
    };
    assert_eq!(fields.len(), 3);
    assert_eq!(fields.get(0), (b"x-before".as_slice(), b"one".as_slice()));
    assert_eq!(fields.get(2), (b"x-between".as_slice(), b"two".as_slice()));
    assert!(fields.is_sensitive(1));
    assert_eq!(fields.get(1).1, [first.as_slice(), b"; ", &second].concat());
}

/// An empty line has no cookie. Joined like the others it would leave a value
/// that ends in white space, which RFC 9113 section 8.2.1 calls malformed.
#[test]
fn empty_cookie_lines_add_nothing() {
    for (lines, expected) in [
        (&["a=1", ""][..], "a=1"),
        (&["", "a=1"], "a=1"),
        (&["a=1", "", "", "b=2", ""], "a=1; b=2"),
        (&["", ""], ""),
    ] {
        for step in [1, usize::MAX] {
            let last = lines.len() - 1;
            let fields = Fields::try_from_iter(lines.iter().enumerate().map(|(i, value)| Field {
                name: b"cookie",
                value: value.as_bytes(),
                sensitive: i == last,
            }));
            let mut combining = super::Combining::new(fields.unwrap(), b"cookie", b"; ");
            let fields = loop {
                if let Some(fields) = combining.poll(&mut step.clone()) {
                    break fields;
                }
            };
            assert_eq!(fields.len(), 1);
            assert_eq!(fields.get(0).1, expected.as_bytes(), "{lines:?}");
            assert!(fields.is_sensitive(0), "{lines:?}");
        }
    }
}

#[test]
fn a_table_candidate_never_moves_while_its_string_arrives() {
    // Codes of five bits are the shortest: such a string grows most.
    let body = vec![b'a'; 512];
    let compressed = [0x18, 0xc6, 0x31, 0x8c, 0x63].repeat(body.len() / 8);
    for (encoded, flag) in [(&body, 0), (&compressed, 0x80)] {
        let name = b"small-table-candidate";
        let mut wire = vec![0x40];
        plain_integer(name.len(), 7, 0, &mut wire);
        wire.extend_from_slice(name);
        plain_integer(encoded.len(), 7, flag, &mut wire);
        wire.extend_from_slice(encoded);
        let mut decoder = Decoder::new(4096);
        decoder.begin_section(limits()).unwrap();
        let mut place = None;
        for byte in &wire {
            assert_eq!(decoder.decode_budgeted(&[*byte], &mut 17).unwrap(), 1);
            if let Some(value) = decoder.open_value().filter(|value| !value.is_empty()) {
                assert_eq!(*place.get_or_insert(value.as_ptr()), value.as_ptr());
            }
        }
        let decoded = decoder.finish_section().unwrap();
        assert_eq!(decoded.fields.get(0).1, body);
        assert_eq!(decoder.dynamic_table_len(), 1);
    }
}

#[test]
fn exact_head_marker_survives_soft_rejection_and_does_not_match_prefixes() {
    for value in [b"HEAD".as_slice(), b"HEADX", b"HEA", b"head"] {
        let mut wire = raw_literal(b":path", &[b'/'; 128], false);
        wire.extend(raw_literal(b":method", value, true));
        let small = DecodeLimits {
            max_field_section: 64,
            max_fields: 128,
        };
        for split in 0..=wire.len() {
            let mut decoder = Decoder::new(4096);
            let decoded = decode(&mut decoder, &wire, split, small).unwrap();
            assert!(decoded.too_large);
            assert!(decoded.fields.is_empty());
            assert_eq!(decoded.head_method, value == b"HEAD");
            let next = decode(&mut decoder, &[0xbe], 1, limits()).unwrap();
            assert_eq!(next.fields.get(0), (b":method".as_slice(), value));
            assert_eq!(next.head_method, value == b"HEAD");
        }
    }
}

#[test]
fn field_count_rejection_still_applies_later_dynamic_insertions() {
    let mut decoder = Decoder::new(4096);
    let mut wire = vec![0x82; 129];
    wire.extend(raw_literal(b"x-after-reject", b"synchronized", true));
    let section = decode(&mut decoder, &wire, 17, limits()).unwrap();
    assert!(section.too_large);
    assert_eq!(section.field_count, 130);
    assert_eq!(section.fields.len(), 128);
    let next = decode(&mut decoder, &[0xbe], 1, limits()).unwrap();
    assert_eq!(
        next.fields.get(0),
        (b"x-after-reject".as_slice(), b"synchronized".as_slice())
    );
}

#[test]
fn oversized_dynamic_entry_empties_the_previous_table() {
    let mut decoder = Decoder::new(64);
    decode(&mut decoder, &raw_literal(b"a", b"old", true), 1, limits()).unwrap();
    assert_eq!(decoder.dynamic_table_len(), 1);
    decode(
        &mut decoder,
        &raw_literal(b"b", &[b'x'; 64], true),
        2,
        limits(),
    )
    .unwrap();
    assert_eq!(decoder.dynamic_table_len(), 0);
    assert_eq!(decoder.dynamic_table_size(), 0);
    assert!(matches!(
        decode(&mut decoder, &[0xbe], 0, limits()),
        Err(DecodeError::Compression("invalid index"))
    ));
}

#[test]
fn maximum_two_mib_soft_and_eight_mib_hard_boundaries_are_incremental() {
    const SOFT: usize = 2 * 1024 * 1024;
    const HARD: usize = SOFT * 4;
    for total in [HARD - 1, HARD, HARD + 1] {
        let value_length = total - FIELD_OVERHEAD - 1;
        let mut prefix = vec![0, 1, b'x'];
        plain_integer(value_length, 7, 0, &mut prefix);
        let mut decoder = Decoder::new(4096);
        decoder
            .begin_section(DecodeLimits {
                max_field_section: SOFT,
                max_fields: 128,
            })
            .unwrap();
        decoder.decode(&prefix).unwrap();
        let mut remaining = value_length;
        let mut failure = None;
        const INPUT: &[u8] = &[b'x'; 8192];
        while remaining != 0 {
            let count = remaining.min(INPUT.len());
            if let Err(error) = decoder.decode(&INPUT[..count]) {
                failure = Some(error);
                break;
            }
            remaining -= count;
        }
        if total > HARD {
            assert_eq!(failure, Some(DecodeError::HardLimit));
        } else {
            assert_eq!(failure, None);
            let section = decoder.finish_section().unwrap();
            assert_eq!(section.decoded_size, total);
            assert!(section.too_large);
            assert!(section.fields.is_empty());
        }
    }
}
