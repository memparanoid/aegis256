// Copyright (c) 2026 Federico Hoerth <memparanoid@gmail.com>
// SPDX-License-Identifier: MIT OR Apache-2.0
// See LICENSE-MIT and LICENSE-APACHE in the repository root.

/// Size of an AEGIS-256 key in bytes.
pub const AEGIS256_KEY_BYTES: usize = 32;
/// Size of the public nonce in bytes.
pub const AEGIS256_NONCE_BYTES: usize = 32;
/// Size of the detached 128-bit authentication tag in bytes.
pub const AEGIS256_TAG_BYTES: usize = 16;

pub(crate) const BLOCK_BYTES: usize = 16;
pub(crate) const MAX_BYTES: u64 = u64::MAX / 8;
