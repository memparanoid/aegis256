// Copyright (c) 2026 Federico Hoerth <memparanoid@gmail.com>
// SPDX-License-Identifier: MIT OR Apache-2.0
// See LICENSE-MIT and LICENSE-APACHE in the repository root.

use core::error::Error;
use core::fmt;

/// AES support could not be established for the running process.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UnsupportedCpu;

impl fmt::Display for UnsupportedCpu {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AES acceleration is unavailable on this target")
    }
}

impl Error for UnsupportedCpu {}

/// An input exceeds the byte limit in RFC 10032 section 4.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LengthError {
    /// The associated data is too long.
    AssociatedData {
        /// Number of bytes supplied.
        len: u64,
        /// Maximum permitted byte count.
        limit: u64,
    },
    /// The plaintext or ciphertext is too long.
    Message {
        /// Number of bytes supplied.
        len: u64,
        /// Maximum permitted byte count.
        limit: u64,
    },
}

impl fmt::Display for LengthError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::AssociatedData { len, limit } => {
                write!(
                    f,
                    "associated data is {len} bytes long, exceeding the limit of {limit}"
                )
            }
            Self::Message { len, limit } => {
                write!(
                    f,
                    "the message is {len} bytes long, exceeding the limit of {limit}"
                )
            }
        }
    }
}

impl Error for LengthError {}

/// A decryption failure leaves the entire data slice zeroed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DecryptError {
    /// An input exceeded its length limit.
    Length(LengthError),
    /// The tag did not authenticate the supplied inputs.
    AuthenticationFailed,
}

impl fmt::Display for DecryptError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Length(cause) => cause.fmt(f),
            Self::AuthenticationFailed => f.write_str("authentication failed"),
        }
    }
}

impl Error for DecryptError {}
