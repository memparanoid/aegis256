// Copyright (c) 2026 Federico Hoerth <memparanoid@gmail.com>
// SPDX-License-Identifier: MIT OR Apache-2.0
// See LICENSE-MIT and LICENSE-APACHE in the repository root.

use core::arch::x86_64::{
    __m128i, _mm_aesenc_si128, _mm_and_si128, _mm_loadu_si128, _mm_storeu_si128, _mm_xor_si128,
};

use crate::consts::BLOCK_BYTES;

pub(super) type Block = __m128i;

#[inline]
#[target_feature(enable = "aes")]
pub(super) fn load(bytes: &[u8; BLOCK_BYTES]) -> Block {
    // SAFETY: the array provides 16 readable bytes and this load accepts byte alignment.
    unsafe { _mm_loadu_si128(bytes.as_ptr().cast()) }
}

#[inline]
#[target_feature(enable = "aes")]
pub(super) fn store(block: Block, bytes: &mut [u8; BLOCK_BYTES]) {
    // SAFETY: the exclusive array provides 16 writable bytes at any alignment.
    unsafe { _mm_storeu_si128(bytes.as_mut_ptr().cast(), block) }
}

#[inline]
#[target_feature(enable = "aes")]
pub(super) fn xor(left: Block, right: Block) -> Block {
    _mm_xor_si128(left, right)
}

#[inline]
#[target_feature(enable = "aes")]
pub(super) fn and(left: Block, right: Block) -> Block {
    _mm_and_si128(left, right)
}

#[inline]
#[target_feature(enable = "aes")]
pub(super) fn round(block: Block, round_key: Block) -> Block {
    _mm_aesenc_si128(block, round_key)
}
