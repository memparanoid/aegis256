// Copyright (c) 2026 Federico Hoerth <memparanoid@gmail.com>
// SPDX-License-Identifier: MIT OR Apache-2.0
// See LICENSE-MIT and LICENSE-APACHE in the repository root.

use zeroize::Zeroize;

#[cfg(all(target_arch = "aarch64", target_os = "windows"))]
use windows_sys::Win32::System::Threading::{
    IsProcessorFeaturePresent, PF_ARM_NEON_INSTRUCTIONS_AVAILABLE,
    PF_ARM_V8_CRYPTO_INSTRUCTIONS_AVAILABLE,
};

use crate::consts::{AEGIS256_KEY_BYTES, AEGIS256_NONCE_BYTES, AEGIS256_TAG_BYTES, BLOCK_BYTES};
use crate::errors::UnsupportedCpu;
use crate::structs::Lengths;

#[cfg(target_arch = "aarch64")]
#[path = "aarch64.rs"]
mod simd;

#[cfg(target_arch = "x86_64")]
#[path = "x86_64.rs"]
mod simd;

use simd::{Block, and, load, round, store, xor};

#[cfg(not(all(target_arch = "aarch64", target_os = "windows")))]
cpufeatures::new!(aes, "aes");

// RFC 10032 section 2 defines both constants in byte order.
const C0: [u8; BLOCK_BYTES] = [
    0x00, 0x01, 0x01, 0x02, 0x03, 0x05, 0x08, 0x0d, 0x15, 0x22, 0x37, 0x59, 0x90, 0xe9, 0x79, 0x62,
];
const C1: [u8; BLOCK_BYTES] = [
    0xdb, 0x3d, 0x18, 0x55, 0x6d, 0xc2, 0x2f, 0xf1, 0x20, 0x11, 0x31, 0x42, 0x73, 0xb5, 0x28, 0xdd,
];

fn block_pair(bytes: &[u8; 2 * BLOCK_BYTES]) -> &[[u8; BLOCK_BYTES]; 2] {
    bytes
        .as_chunks::<BLOCK_BYTES>()
        .0
        .try_into()
        .expect("Infallible: the input array holds exactly two blocks")
}

struct State([Block; 6]);

impl State {
    #[inline]
    #[target_feature(enable = "aes")]
    fn advance(&mut self, next_s0: Block) {
        let [s0, s1, s2, s3, s4, s5] = self.0;

        self.0 = [
            next_s0,
            round(s0, s1),
            round(s1, s2),
            round(s2, s3),
            round(s3, s4),
            round(s4, s5),
        ];
    }

    #[inline]
    #[target_feature(enable = "aes")]
    fn update(&mut self, message: Block) {
        let [s0, _, _, _, _, s5] = self.0;

        self.advance(round(s5, xor(s0, message)));
    }

    #[inline]
    #[target_feature(enable = "aes")]
    fn initialize(&mut self, key: &[u8; AEGIS256_KEY_BYTES], nonce: &[u8; AEGIS256_NONCE_BYTES]) {
        let [k0, k1] = block_pair(key);
        let [n0, n1] = block_pair(nonce);

        let k0 = load(k0);
        let k1 = load(k1);
        let first = xor(k0, load(n0));
        let second = xor(k1, load(n1));
        let c0 = load(&C0);
        let c1 = load(&C1);

        self.0 = [first, second, c1, c0, xor(k0, c0), xor(k1, c1)];

        for _ in 0..4 {
            self.update(k0);
            self.update(k1);
            self.update(first);
            self.update(second);
        }
    }

    #[inline]
    #[target_feature(enable = "aes")]
    fn absorb(&mut self, aad: &[u8]) {
        let (blocks, tail) = aad.as_chunks::<BLOCK_BYTES>();

        for block in blocks {
            self.update(load(block));
        }

        if !tail.is_empty() {
            let mut padded = [0; BLOCK_BYTES];
            let (prefix, _) = padded.split_at_mut(tail.len());
            prefix.copy_from_slice(tail);

            self.update(load(&padded));

            padded.zeroize();
        }
    }

    #[inline]
    #[target_feature(enable = "aes")]
    fn mask(&self) -> Block {
        let [_, s1, s2, s3, s4, s5] = self.0;

        xor(xor(s1, s4), xor(s5, and(s2, s3)))
    }

    #[inline]
    #[target_feature(enable = "aes")]
    fn encrypt(&mut self, data: &mut [u8]) {
        let (blocks, tail) = data.as_chunks_mut::<BLOCK_BYTES>();

        for block in blocks {
            let message = load(block);
            let ciphertext = xor(message, self.mask());

            self.update(message);
            store(ciphertext, block);
        }

        if !tail.is_empty() {
            let mut padded = [0; BLOCK_BYTES];
            let (prefix, _) = padded.split_at_mut(tail.len());
            prefix.copy_from_slice(tail);

            let message = load(&padded);
            let ciphertext = xor(message, self.mask());

            self.update(message);
            store(ciphertext, &mut padded);

            let (prefix, _) = padded.split_at(tail.len());
            tail.copy_from_slice(prefix);
        }
    }

    #[inline]
    #[target_feature(enable = "aes")]
    fn decrypt(&mut self, data: &mut [u8]) {
        let (blocks, tail) = data.as_chunks_mut::<BLOCK_BYTES>();

        for block in blocks {
            let [s0, _, _, _, _, s5] = self.0;
            let first = round(s5, s0);
            let message = xor(load(block), self.mask());

            // AESRound ends with XOR, so its round can run before the plaintext is ready.
            self.advance(xor(first, message));
            store(message, block);
        }

        if !tail.is_empty() {
            let mut padded = [0; BLOCK_BYTES];
            let (prefix, _) = padded.split_at_mut(tail.len());
            prefix.copy_from_slice(tail);

            let message = xor(load(&padded), self.mask());
            store(message, &mut padded);

            let (prefix, padding) = padded.split_at_mut(tail.len());
            tail.copy_from_slice(prefix);
            // Only the plaintext prefix enters the state, followed by zeros (RFC 10032 section 4.8).
            padding.fill(0);

            self.update(load(&padded));

            padded.zeroize();
        }
    }

    #[inline]
    #[target_feature(enable = "aes")]
    fn finalize(&mut self, lengths: &Lengths, tag: &mut [u8; AEGIS256_TAG_BYTES]) {
        let [_, _, _, s3, _, _] = self.0;
        let block = xor(s3, load(lengths.as_block()));

        for _ in 0..7 {
            self.update(block);
        }

        let [s0, s1, s2, s3, s4, s5] = self.0;
        let first = xor(xor(s0, s1), s2);
        let second = xor(xor(s3, s4), s5);

        store(xor(first, second), tag);
    }
}

#[cfg(not(all(target_arch = "aarch64", target_os = "windows")))]
fn has_aes() -> bool {
    aes::get()
}

#[cfg(all(target_arch = "aarch64", target_os = "windows"))]
fn has_aes() -> bool {
    // SAFETY: both arguments are defined Windows feature IDs. The Arm v8 crypto
    // flag covers AES and PMULL, as in Rust's Windows AArch64 feature detector.
    unsafe {
        IsProcessorFeaturePresent(PF_ARM_NEON_INSTRUCTIONS_AVAILABLE) != 0
            && IsProcessorFeaturePresent(PF_ARM_V8_CRYPTO_INSTRUCTIONS_AVAILABLE) != 0
    }
}

pub(crate) struct Aes(());

impl Aes {
    #[target_feature(enable = "aes")]
    fn process<const DECRYPT: bool>(
        &self,
        key: &[u8; AEGIS256_KEY_BYTES],
        nonce: &[u8; AEGIS256_NONCE_BYTES],
        aad: &[u8],
        data: &mut [u8],
        lengths: &Lengths,
        tag: &mut [u8; AEGIS256_TAG_BYTES],
    ) {
        let mut state = State([load(&[0; BLOCK_BYTES]); 6]);

        state.initialize(key, nonce);
        state.absorb(aad);

        #[cfg(test)]
        crate::tests::after_absorb::<DECRYPT>();

        // Uncovered: LLVM counts the opposite arm in each specialization of DECRYPT.
        if DECRYPT {
            state.decrypt(data);
        } else {
            state.encrypt(data);
        }

        state.finalize(lengths, tag);
    }
}

impl Aes {
    pub(crate) fn detect() -> Result<Self, UnsupportedCpu> {
        has_aes().then_some(Self(())).ok_or(UnsupportedCpu)
    }

    pub(crate) fn encrypt(
        &self,
        key: &[u8; AEGIS256_KEY_BYTES],
        nonce: &[u8; AEGIS256_NONCE_BYTES],
        aad: &[u8],
        data: &mut [u8],
        lengths: &Lengths,
        tag: &mut [u8; AEGIS256_TAG_BYTES],
    ) {
        // SAFETY: only detect can construct Aes, after checking the target feature.
        unsafe { self.process::<false>(key, nonce, aad, data, lengths, tag) }
    }

    pub(crate) fn decrypt(
        &self,
        key: &[u8; AEGIS256_KEY_BYTES],
        nonce: &[u8; AEGIS256_NONCE_BYTES],
        aad: &[u8],
        data: &mut [u8],
        lengths: &Lengths,
        tag: &mut [u8; AEGIS256_TAG_BYTES],
    ) {
        // SAFETY: only detect can construct Aes, after checking the target feature.
        unsafe { self.process::<true>(key, nonce, aad, data, lengths, tag) }
    }
}

#[cfg(test)]
impl Aes {
    pub(crate) fn update_vector(&self, blocks: &mut [[u8; 16]; 6], message: &[u8; 16]) {
        // SAFETY: the only constructor verified AES support before producing this handle.
        unsafe {
            let mut state = State(blocks.each_ref().map(|block| load(block)));

            state.update(load(message));

            for (block, output) in state.0.into_iter().zip(blocks) {
                store(block, output);
            }
        }
    }
}
