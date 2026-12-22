// Copyright (c) 2026 Federico Hoerth <memparanoid@gmail.com>
// SPDX-License-Identifier: MIT OR Apache-2.0
// See LICENSE-MIT and LICENSE-APACHE in the repository root.

use core::arch::aarch64::{
    uint8x16_t, vaeseq_u8, vaesmcq_u8, vandq_u8, vdupq_n_u8, veorq_u8, vld1q_u8, vst1q_u8,
};

use crate::consts::BLOCK_BYTES;

pub(super) type Block = uint8x16_t;

#[inline]
#[target_feature(enable = "aes")]
pub(super) fn load(bytes: &[u8; BLOCK_BYTES]) -> Block {
    // SAFETY: the array provides 16 readable bytes and this load accepts byte alignment.
    unsafe { vld1q_u8(bytes.as_ptr()) }
}

#[inline]
#[target_feature(enable = "aes")]
pub(super) fn store(block: Block, bytes: &mut [u8; BLOCK_BYTES]) {
    // SAFETY: the exclusive array provides 16 writable bytes at any alignment.
    unsafe { vst1q_u8(bytes.as_mut_ptr(), block) }
}

#[inline]
#[target_feature(enable = "aes")]
pub(super) fn xor(left: Block, right: Block) -> Block {
    veorq_u8(left, right)
}

#[inline]
#[target_feature(enable = "aes")]
pub(super) fn and(left: Block, right: Block) -> Block {
    vandq_u8(left, right)
}

#[inline]
#[target_feature(enable = "aes")]
pub(super) fn round(block: Block, round_key: Block) -> Block {
    // AESE adds its key before substitution. AESRound adds it after MixColumns.
    let shifted = vaeseq_u8(block, vdupq_n_u8(0));

    veorq_u8(vaesmcq_u8(shifted), round_key)
}
