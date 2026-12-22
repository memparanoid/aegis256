// Copyright (c) 2026 Federico Hoerth <memparanoid@gmail.com>
// SPDX-License-Identifier: MIT OR Apache-2.0
// See LICENSE-MIT and LICENSE-APACHE in the repository root.

#[cfg(any(
    target_arch = "x86_64",
    all(target_arch = "aarch64", target_endian = "little")
))]
pub(crate) mod measurement;

pub(crate) mod observer;
pub(crate) mod sodium;

use std::boxed::Box;
use std::error::Error;
use std::vec::Vec;

pub(crate) type Outcome<T = ()> = Result<T, Box<dyn Error>>;

#[derive(Debug, Eq, PartialEq)]
pub(crate) enum HexError {
    OddLength,
    InvalidDigit,
    Width(usize),
}

impl core::fmt::Display for HexError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::OddLength => f.write_str("incomplete hex byte"),
            Self::InvalidDigit => f.write_str("invalid hexadecimal digit"),
            Self::Width(len) => write!(f, "unexpected field width of {len} bytes"),
        }
    }
}

impl Error for HexError {}

fn digit(byte: u8) -> Result<u8, HexError> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        b'A'..=b'F' => Ok(byte - b'A' + 10),
        _ => Err(HexError::InvalidDigit),
    }
}

pub(crate) fn bytes(hex: &str) -> Result<Vec<u8>, HexError> {
    let (pairs, remainder) = hex.as_bytes().as_chunks::<2>();

    if !remainder.is_empty() {
        return Err(HexError::OddLength);
    }

    pairs
        .iter()
        .map(|&[high, low]| Ok((digit(high)? << 4) | digit(low)?))
        .collect()
}

pub(crate) fn array<const N: usize>(hex: &str) -> Result<[u8; N], HexError> {
    bytes(hex)?
        .try_into()
        .map_err(|field: Vec<u8>| HexError::Width(field.len()))
}

#[cfg(test)]
mod tests {
    use super::{HexError, Outcome, array, bytes};

    // ============================================================================
    // bytes
    // ============================================================================

    #[test]
    fn test_bytes_refuses_incomplete_and_non_hex_pairs() {
        assert_eq!(bytes("abc"), Err(HexError::OddLength));
        assert_eq!(bytes("abg0"), Err(HexError::InvalidDigit));
        assert_eq!(bytes("0z"), Err(HexError::InvalidDigit));
        assert_eq!(bytes("+1"), Err(HexError::InvalidDigit));
    }

    #[test]
    fn test_bytes_keeps_leading_zeros_and_byte_order() -> Outcome {
        assert!(bytes("")?.is_empty());
        assert_eq!(bytes("00aB07ff")?, [0, 171, 7, 255]);

        Ok(())
    }

    // ============================================================================
    // array
    // ============================================================================

    #[test]
    fn test_array_accepts_only_the_exact_width() -> Outcome {
        assert_eq!(array::<2>("01"), Err(HexError::Width(1)));
        assert_eq!(array::<2>("010203"), Err(HexError::Width(3)));
        assert_eq!(array::<2>("0102")?, [1, 2]);

        Ok(())
    }
}
