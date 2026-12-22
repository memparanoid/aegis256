// Copyright (c) 2026 Federico Hoerth <memparanoid@gmail.com>
// SPDX-License-Identifier: MIT OR Apache-2.0
// See LICENSE-MIT and LICENSE-APACHE in the repository root.

use crate::consts::{AEGIS256_KEY_BYTES, AEGIS256_NONCE_BYTES, AEGIS256_TAG_BYTES};
use crate::errors::UnsupportedCpu;
use crate::structs::Lengths;

pub(crate) enum Aes {}

impl Aes {
    pub(crate) fn detect() -> Result<Self, UnsupportedCpu> {
        Err(UnsupportedCpu)
    }

    pub(crate) fn encrypt(
        &self,
        _key: &[u8; AEGIS256_KEY_BYTES],
        _nonce: &[u8; AEGIS256_NONCE_BYTES],
        _aad: &[u8],
        _data: &mut [u8],
        _lengths: &Lengths,
        _tag: &mut [u8; AEGIS256_TAG_BYTES],
    ) {
        match *self {}
    }

    pub(crate) fn decrypt(
        &self,
        _key: &[u8; AEGIS256_KEY_BYTES],
        _nonce: &[u8; AEGIS256_NONCE_BYTES],
        _aad: &[u8],
        _data: &mut [u8],
        _lengths: &Lengths,
        _tag: &mut [u8; AEGIS256_TAG_BYTES],
    ) {
        match *self {}
    }
}
