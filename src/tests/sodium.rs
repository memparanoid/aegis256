// Copyright (c) 2026 Federico Hoerth <memparanoid@gmail.com>
// SPDX-License-Identifier: MIT OR Apache-2.0
// See LICENSE-MIT and LICENSE-APACHE in the repository root.

use crate::Aegis256;

use super::support::sodium::{EXPECTED_CASES_PER_ROW, digest_row};
use super::support::{Outcome, array};

// Generated only by vectors/generate.rs against libsodium 1.0.20.
const ROWS: &str = include_str!("../../vectors/libsodium-sha256.txt");

/// The 248 consecutive sizes and eight larger boundary sizes in vectors/PROVENANCE.
const EXPECTED_ROWS: usize = 256;
/// One shard per large boundary size at the end of the corpus.
const SHARDS: usize = 8;
/// Each shard contains 31 short messages and one large boundary size.
const EXPECTED_ROWS_PER_SHARD: usize = 32;

// ============================================================================
// encrypt and decrypt
// ============================================================================

fn check_shard(offset: usize) -> Outcome {
    let cipher = Aegis256::new()?;

    let sizes = (0..=247).chain([1024, 4095, 4096, 4097, 16384, 65535, 65536, 65537]);
    let rows = sizes.clone().zip(ROWS.lines()).skip(offset).step_by(SHARDS);

    assert_eq!(ROWS.lines().count(), EXPECTED_ROWS);
    assert_eq!(sizes.count(), EXPECTED_ROWS);
    assert_eq!(rows.clone().count(), EXPECTED_ROWS_PER_SHARD);

    for (size, row) in rows {
        let (length, hex) = row.split_once(' ').ok_or("missing row digest")?;
        let expected = array::<32>(hex)?;

        assert_eq!(length.parse::<usize>()?, size);

        let (digest, cases) = digest_row(&cipher, size)?;

        assert_eq!(cases, EXPECTED_CASES_PER_ROW, "message length {size}");
        assert_eq!(digest, expected, "message length {size}");
    }

    Ok(())
}

macro_rules! shards {
    ($($name:ident => $offset:literal),+ $(,)?) => {
        const _: () = {
            let offsets: [usize; SHARDS] = [$($offset),+];
            let mut index = 0;

            while index < SHARDS {
                assert!(offsets[index] == index);
                index += 1;
            }

            assert!(SHARDS * EXPECTED_ROWS_PER_SHARD == EXPECTED_ROWS);
        };

        $(
            #[test]
            fn $name() -> Outcome {
                check_shard($offset)
            }
        )+
    };
}

shards! {
    test_every_message_length_agrees_with_libsodium_0 => 0,
    test_every_message_length_agrees_with_libsodium_1 => 1,
    test_every_message_length_agrees_with_libsodium_2 => 2,
    test_every_message_length_agrees_with_libsodium_3 => 3,
    test_every_message_length_agrees_with_libsodium_4 => 4,
    test_every_message_length_agrees_with_libsodium_5 => 5,
    test_every_message_length_agrees_with_libsodium_6 => 6,
    test_every_message_length_agrees_with_libsodium_7 => 7,
}
