// Copyright (c) 2026 Federico Hoerth <memparanoid@gmail.com>
// SPDX-License-Identifier: MIT OR Apache-2.0
// See LICENSE-MIT and LICENSE-APACHE in the repository root.

#![doc = include_str!("../README.md")]
#![no_std]
#![deny(unsafe_code)]
#![deny(unsafe_op_in_unsafe_fn)]
#![deny(missing_docs)]

#[cfg(test)]
extern crate std;

mod consts;
mod errors;
mod structs;

#[allow(unsafe_code)]
mod arch;

#[cfg(test)]
mod tests;

pub use consts::{AEGIS256_KEY_BYTES, AEGIS256_NONCE_BYTES, AEGIS256_TAG_BYTES};
pub use errors::{DecryptError, LengthError, UnsupportedCpu};
pub use structs::{Aegis256, Key, Nonce, Tag};
