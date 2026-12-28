//! Line-oriented codec oracle for `scripts/verify_http2_codec.py`.
//!
//! Building/running is a separate verification step; the Python runner never
//! invokes Cargo. N resets a context, D incrementally decodes a section, and E
//! statelessly encodes borrowed fields. Values use hexadecimal, with '-' empty.
use ruxyd_http2::{Field, Fields, Head, hpack};
use std::io::{self, BufRead, Write};

fn unhex(value: &str) -> Result<Vec<u8>, ()> {
    if value == "-" {
        return Ok(Vec::new());
    }
    if value.len() % 2 != 0 || !value.is_ascii() {
        return Err(());
    }
    (0..value.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&value[at..at + 2], 16).map_err(|_| ()))
        .collect()
}
fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    if bytes.is_empty() {
        return "-".into();
    }
    let mut value = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        value.push(DIGITS[(byte >> 4) as usize] as char);
        value.push(DIGITS[(byte & 15) as usize] as char);
    }
    value
}
fn number(words: &mut std::str::SplitWhitespace<'_>) -> Result<usize, ()> {
    words.next().ok_or(())?.parse().map_err(|_| ())
}
type OwnedField = (Vec<u8>, Vec<u8>, bool);
fn owned_fields(words: std::str::SplitWhitespace<'_>) -> Result<Vec<OwnedField>, ()> {
    words
        .map(|word| {
            let mut parts = word.split(':');
            let name = unhex(parts.next().ok_or(())?)?;
            let value = unhex(parts.next().ok_or(())?)?;
            let sensitive = match parts.next() {
                Some("0") => false,
                Some("1") => true,
                _ => return Err(()),
            };
            if parts.next().is_some() {
                return Err(());
            }
            Ok((name, value, sensitive))
        })
        .collect()
}
fn response(decoder: &mut hpack::Decoder, line: &str) -> Result<String, ()> {
    let mut words = line.split_whitespace();
    let command = words.next().ok_or(())?;
    match command {
        "N" => {
            *decoder = hpack::Decoder::new(number(&mut words)?);
            if words.next().is_some() {
                return Err(());
            }
            Ok("O".into())
        }
        "D" => {
            let max_field_section = number(&mut words)?;
            let max_fields = number(&mut words)?;
            let chunk = number(&mut words)?;
            let poll_work = number(&mut words)?;
            if chunk == 0 {
                return Err(());
            }
            let input = unhex(words.next().ok_or(())?)?;
            if words.next().is_some() {
                return Err(());
            }
            if let Err(error) = decoder.begin_section(hpack::DecodeLimits {
                max_field_section,
                max_fields,
            }) {
                return Ok(error_line(error));
            }
            let mut used = 0;
            while used < input.len() {
                let end = used.saturating_add(chunk).min(input.len());
                let mut work = poll_work;
                match decoder.decode_budgeted(&input[used..end], &mut work) {
                    Ok(0) => return Ok("S".into()),
                    Ok(count) => used += count,
                    Err(error) => return Ok(error_line(error)),
                }
            }
            let decoded = match decoder.finish_section() {
                Ok(decoded) => decoded,
                Err(error) => return Ok(error_line(error)),
            };
            let mut result = format!(
                "O {} {} {} {} {}",
                decoded.decoded_size,
                decoded.field_count,
                usize::from(decoded.too_large),
                decoder.dynamic_table_size(),
                decoder.dynamic_table_len()
            );
            for field in decoded.fields.iter_fields() {
                result.push(' ');
                result.push_str(&format!(
                    "{}:{}:{}",
                    hex(field.name),
                    hex(field.value),
                    usize::from(field.sensitive)
                ));
            }
            Ok(result)
        }
        "E" | "H" => {
            let head = command == "H";
            let owned = owned_fields(words)?;
            let fields: Vec<_> = owned
                .iter()
                .map(|(name, value, sensitive)| Field {
                    name,
                    value,
                    sensitive: *sensitive,
                })
                .collect();
            if head {
                let fields = Fields::from_fields(&fields).map_err(|_| ())?;
                return Ok(if Head::validate(fields, false).is_ok() {
                    "HOK"
                } else {
                    "HERR"
                }
                .into());
            }
            let mut wire = Vec::new();
            hpack::encode(&fields, &mut wire).map_err(|_| ())?;
            Ok(format!("W {}", hex(&wire)))
        }
        _ => Err(()),
    }
}
fn error_line(error: hpack::DecodeError) -> String {
    match error {
        hpack::DecodeError::Compression(_) => "C",
        hpack::DecodeError::HardLimit => "L",
    }
    .into()
}
fn main() -> io::Result<()> {
    let input = io::stdin();
    let mut output = io::BufWriter::new(io::stdout().lock());
    let mut decoder =
        hpack::Decoder::new(ruxyd_http2::settings::DEFAULT_HEADER_TABLE_SIZE as usize);
    for line in input.lock().lines() {
        let result = response(&mut decoder, &line?).unwrap_or_else(|()| "BAD_INPUT".into());
        writeln!(output, "{result}")?;
        output.flush()?;
    }
    Ok(())
}
