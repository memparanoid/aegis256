// Copyright (c) 2026 Federico Hoerth <memparanoid@gmail.com>
// SPDX-License-Identifier: MIT OR Apache-2.0
// See LICENSE-MIT and LICENSE-APACHE in the repository root.

use subtle::ConstantTimeEq;
use zeroize::Zeroize;

#[cfg(all(
    test,
    feature = "constant-time",
    target_os = "linux",
    target_env = "gnu"
))]
use redoubt_memcheck::declassify;

use crate::arch::Aes;
use crate::consts::{
    AEGIS256_KEY_BYTES, AEGIS256_NONCE_BYTES, AEGIS256_TAG_BYTES, BLOCK_BYTES, MAX_BYTES,
};
use crate::errors::{DecryptError, LengthError, UnsupportedCpu};

/// A borrowed secret key. The caller owns and clears its storage.
pub struct Key<'a>(&'a [u8; AEGIS256_KEY_BYTES]);

impl<'a> Key<'a> {
    /// Borrows a uniformly random 256-bit key.
    pub const fn new(bytes: &'a [u8; AEGIS256_KEY_BYTES]) -> Self {
        Self(bytes)
    }
}

/// A public nonce supplied by the caller for one message.
pub struct Nonce([u8; AEGIS256_NONCE_BYTES]);

impl Nonce {
    /// Wraps the exact bytes used by both parties.
    pub const fn new(bytes: [u8; AEGIS256_NONCE_BYTES]) -> Self {
        Self(bytes)
    }
}

/// A detached 128-bit tag. Encryption overwrites every byte.
#[derive(Default)]
pub struct Tag([u8; AEGIS256_TAG_BYTES]);

impl Tag {
    pub(crate) fn verify(
        &self,
        expected: &mut [u8; AEGIS256_TAG_BYTES],
    ) -> Result<(), DecryptError> {
        let authenticated = u128::from_ne_bytes(*expected).ct_eq(&u128::from_ne_bytes(self.0));

        expected.zeroize();

        #[cfg(all(
            test,
            feature = "constant-time",
            target_os = "linux",
            target_env = "gnu"
        ))]
        // Declassified: the caller learns only whether the full tag matched.
        let authenticated = declassify(authenticated);

        bool::from(authenticated)
            .then_some(())
            .ok_or(DecryptError::AuthenticationFailed)
    }
}

// Accessors
impl Tag {
    /// Borrows the tag in transmission order.
    pub const fn as_array(&self) -> &[u8; AEGIS256_TAG_BYTES] {
        &self.0
    }
}

impl Tag {
    /// Wraps a received tag for verification during decryption.
    pub const fn new(bytes: [u8; AEGIS256_TAG_BYTES]) -> Self {
        Self(bytes)
    }
}

/// The two little-endian bit lengths used by RFC 10032 section 4.9.
pub(crate) struct Lengths([u8; BLOCK_BYTES]);

// Accessors
impl Lengths {
    pub(crate) fn as_block(&self) -> &[u8; BLOCK_BYTES] {
        &self.0
    }
}

impl Lengths {
    pub(crate) fn from_bytes(aad: u64, message: u64) -> Result<Self, LengthError> {
        let aad_bits = aad.checked_mul(8).ok_or(LengthError::AssociatedData {
            len: aad,
            limit: MAX_BYTES,
        })?;
        let message_bits = message.checked_mul(8).ok_or(LengthError::Message {
            len: message,
            limit: MAX_BYTES,
        })?;

        let mut block = [0; BLOCK_BYTES];
        let (low, high) = block.split_at_mut(8);

        low.copy_from_slice(&aad_bits.to_le_bytes());
        high.copy_from_slice(&message_bits.to_le_bytes());

        Ok(Self(block))
    }
}

/// A hardware-backed AEGIS-256 cipher that retains no key or message state between calls.
pub struct Aegis256(Aes);

impl Aegis256 {
    /// Checks for AES acceleration and returns [`UnsupportedCpu`] if unavailable.
    pub fn new() -> Result<Self, UnsupportedCpu> {
        Aes::detect().map(Self)
    }

    /// Encrypts in place and writes the detached tag. A length error leaves both outputs unchanged.
    /// Never reuse a nonce for encryption with the same key, even with different associated data.
    pub fn encrypt(
        &self,
        key: &Key<'_>,
        nonce: &Nonce,
        aad: &[u8],
        data: &mut [u8],
        tag: &mut Tag,
    ) -> Result<(), LengthError> {
        Lengths::from_bytes(aad.len() as u64, data.len() as u64).map(|lengths| {
            self.0
                .encrypt(key.0, &nonce.0, aad, data, &lengths, &mut tag.0);
        })
    }

    /// Replaces ciphertext with authenticated plaintext on success.
    /// Every error clears the entire data slice before returning.
    pub fn decrypt(
        &self,
        key: &Key<'_>,
        nonce: &Nonce,
        aad: &[u8],
        data: &mut [u8],
        tag: &Tag,
    ) -> Result<(), DecryptError> {
        Lengths::from_bytes(aad.len() as u64, data.len() as u64)
            .map_err(DecryptError::Length)
            .and_then(|lengths| {
                let mut expected = [0; AEGIS256_TAG_BYTES];

                self.0
                    .decrypt(key.0, &nonce.0, aad, data, &lengths, &mut expected);

                tag.verify(&mut expected)
            })
            .inspect_err(|_| data.zeroize())
    }
}
