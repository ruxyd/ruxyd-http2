//! The checks of `checks` on random and mutated input. The seeds are fixed, so
//! that a failure can be repeated.
mod checks;

use checks::{Choices, connection, hpack};
use std::time::Instant;

const CASES: usize = 200_000;

fn bytes(rng: &mut Choices, maximum: usize) -> Vec<u8> {
    let length = rng.below(maximum + 1);
    (0..length).map(|_| rng.next() as u8).collect()
}

fn mutate(rng: &mut Choices, seed: &[u8]) -> Vec<u8> {
    let mut wire = seed.to_vec();
    for _ in 0..1 + rng.below(4) {
        match rng.below(4) {
            0 if !wire.is_empty() => {
                let at = rng.below(wire.len());
                wire[at] ^= 1 << rng.below(8);
            }
            1 if !wire.is_empty() => {
                let at = rng.below(wire.len());
                wire[at] = rng.next() as u8;
            }
            2 => {
                let at = rng.below(wire.len() + 1);
                let extra = bytes(rng, 8);
                wire.splice(at..at, extra);
            }
            _ => {
                let length = rng.below(wire.len() + 1);
                wire.truncate(length);
            }
        }
    }
    wire
}

#[test]
fn hpack_sections() {
    let mut rng = Choices::seeded(0x6870_6163_6b32_2024);
    for case in 0..CASES {
        let input = if case % 2 == 0 {
            bytes(&mut rng, 96)
        } else {
            mutate(&mut rng, &hpack::SEED)
        };
        hpack::section(&input, &mut rng);
    }
}

#[test]
fn connections() {
    let mut rng = Choices::seeded(0x7275_7879_6468_3221);
    let seeds = connection::corpus();
    let epoch = Instant::now();
    for case in 0..CASES {
        let mut input = if case % 257 == 0 {
            seeds[4].clone() // large response / output backpressure profile
        } else if case % 4096 == 1 {
            seeds[5].clone() // enough mandatory replies to pressure descriptors
        } else {
            let seed = rng.below(seeds.len());
            match case % 4 {
                0 => bytes(&mut rng, 512),
                1 => mutate(&mut rng, &seeds[seed]),
                2 => seeds[seed].clone(),
                _ => [connection::preface(), bytes(&mut rng, 512)].concat(),
            }
        };
        input.truncate(connection::WIRE_LIMIT);
        connection::run_case(case, &input, &mut rng, epoch);
    }
}

/// The fuzz targets read their input as these checks do.
#[test]
fn fuzz_inputs() {
    connection::fuzz_seeds()
        .iter()
        .for_each(|seed| connection::connection(seed));
    hpack::fuzz_seeds()
        .iter()
        .for_each(|seed| hpack::hpack(seed));
}

/// Writes the first inputs of `cargo fuzz`.
#[test]
#[ignore = "writes to fuzz/corpus"]
fn fuzz_corpus() {
    for (target, seeds) in [
        ("connection", connection::fuzz_seeds()),
        ("hpack", hpack::fuzz_seeds()),
    ] {
        let directory = format!("{}/fuzz/corpus/{target}", env!("CARGO_MANIFEST_DIR"));
        std::fs::create_dir_all(&directory).unwrap();
        for (number, seed) in seeds.iter().enumerate() {
            std::fs::write(format!("{directory}/seed-{number}"), seed).unwrap();
        }
    }
}
