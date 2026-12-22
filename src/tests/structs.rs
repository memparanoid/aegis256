// Copyright (c) 2026 Federico Hoerth <memparanoid@gmail.com>
// SPDX-License-Identifier: MIT OR Apache-2.0
// See LICENSE-MIT and LICENSE-APACHE in the repository root.

use core::mem::size_of;

use crate::structs::Lengths;
use crate::{Aegis256, DecryptError, LengthError, Tag, UnsupportedCpu};

use super::support::Outcome;

/// Largest byte count whose bit length fits in 64 bits, RFC 10032 section 4.
const EXPECTED_LIMIT: u64 = 2_305_843_009_213_693_951;

// ============================================================================
// Tag::verify
// ============================================================================

#[test]
fn test_verify_clears_the_computed_tag_when_authentication_fails() {
    let received = Tag::new([0x71; 16]);
    let mut expected = [0x37; 16];

    assert_ne!(expected, [0; 16]);

    let refused = received.verify(&mut expected);

    assert_eq!(refused, Err(DecryptError::AuthenticationFailed));
    assert_eq!(received.as_array(), &[0x71; 16]);

    // Assert zeroization!
    assert_eq!(expected, [0; 16]);
}

#[test]
fn test_verify_clears_the_computed_tag_when_authentication_succeeds() -> Outcome {
    let received = Tag::new([0x47; 16]);
    let mut expected = [0x47; 16];

    assert_ne!(expected, [0; 16]);

    received.verify(&mut expected)?;

    assert_eq!(received.as_array(), &[0x47; 16]);

    // Assert zeroization!
    assert_eq!(expected, [0; 16]);

    Ok(())
}

// ============================================================================
// Lengths::from_bytes
// ============================================================================

#[test]
fn test_from_bytes_rejects_oversized_associated_data_first() {
    for len in [EXPECTED_LIMIT + 1, u64::MAX] {
        for message in [0, u64::MAX] {
            let refused = Lengths::from_bytes(len, message);

            assert!(matches!(
                refused,
                Err(LengthError::AssociatedData { len: actual, limit: EXPECTED_LIMIT }) if actual == len
            ));
        }
    }
}

#[test]
fn test_from_bytes_rejects_an_oversized_message() {
    for len in [EXPECTED_LIMIT + 1, u64::MAX] {
        let refused = Lengths::from_bytes(EXPECTED_LIMIT, len);

        assert!(matches!(
            refused,
            Err(LengthError::Message { len: actual, limit: EXPECTED_LIMIT }) if actual == len
        ));
    }
}

#[test]
fn test_from_bytes_encodes_independent_little_endian_bit_lengths() -> Outcome {
    for (aad, message, expected) in [
        (0, 0, [0; 16]),
        (1, 32, [8, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0]),
        (
            EXPECTED_LIMIT,
            EXPECTED_LIMIT - 1,
            [
                248, 255, 255, 255, 255, 255, 255, 255, 240, 255, 255, 255, 255, 255, 255, 255,
            ],
        ),
        (
            EXPECTED_LIMIT - 1,
            EXPECTED_LIMIT,
            [
                240, 255, 255, 255, 255, 255, 255, 255, 248, 255, 255, 255, 255, 255, 255, 255,
            ],
        ),
    ] {
        let lengths = Lengths::from_bytes(aad, message)?;

        assert_eq!(lengths.as_block(), &expected);
    }

    Ok(())
}

// ============================================================================
// Aegis256::new
// ============================================================================

#[test]
#[ignore = "Run on a CPU with AES disabled, using the same binary as the vector tests."]
fn test_new_refuses_a_cpu_without_aes() {
    let refused = Aegis256::new();

    assert!(matches!(refused, Err(UnsupportedCpu)));
}

#[test]
fn test_the_cipher_is_zero_sized() {
    assert_eq!(size_of::<Aegis256>(), 0);
}
