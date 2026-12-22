// Copyright (c) 2026 Federico Hoerth <memparanoid@gmail.com>
// SPDX-License-Identifier: MIT OR Apache-2.0
// See LICENSE-MIT and LICENSE-APACHE in the repository root.

use ::ring::aead as ring;
use aws_lc_rs::aead as aws;

use crate::workload::{AAD, Cipher, Outcome};

fn counter_nonce(sequence: u64) -> [u8; 12] {
    let mut bytes = [0; 12];
    let (_, counter) = bytes.split_at_mut(4);
    counter.copy_from_slice(&sequence.to_be_bytes());

    bytes
}

pub(crate) struct AwsLc(aws::LessSafeKey);

impl AwsLc {
    pub(crate) fn new(key: &[u8; 32]) -> Outcome<Self> {
        let key = aws::UnboundKey::new(&aws::AES_256_GCM, key)
            .map_err(|_| "AWS-LC refused the AES-256-GCM key")?;

        Ok(Self(aws::LessSafeKey::new(key)))
    }
}

impl Cipher for AwsLc {
    type Nonce = [u8; 12];
    type Tag = [u8; 16];

    fn nonce(sequence: u64) -> Self::Nonce {
        counter_nonce(sequence)
    }

    fn encrypt(
        &self,
        nonce: &Self::Nonce,
        data: &mut [u8],
        tag: &mut Self::Tag,
    ) -> Result<(), &'static str> {
        let nonce = aws::Nonce::assume_unique_for_key(*nonce);
        let authentication = self
            .0
            .seal_in_place_separate_tag(nonce, aws::Aad::from(AAD), data)
            .map_err(|_| "AWS-LC encryption failed")?;

        tag.copy_from_slice(authentication.as_ref());

        Ok(())
    }

    fn decrypt(
        &self,
        nonce: &Self::Nonce,
        data: &mut [u8],
        tag: &Self::Tag,
    ) -> Result<(), &'static str> {
        let nonce = aws::Nonce::assume_unique_for_key(*nonce);

        self.0
            .open_in_place_separate_tag(nonce, aws::Aad::from(AAD), tag, data)
            .map(|_| ())
            .map_err(|_| "AWS-LC decryption failed")
    }
}

pub(crate) struct Ring(ring::LessSafeKey);

impl Ring {
    pub(crate) fn new(key: &[u8; 32]) -> Outcome<Self> {
        let key = ring::UnboundKey::new(&ring::AES_256_GCM, key)
            .map_err(|_| "ring refused the AES-256-GCM key")?;

        Ok(Self(ring::LessSafeKey::new(key)))
    }
}

impl Cipher for Ring {
    type Nonce = [u8; 12];
    type Tag = [u8; 16];

    fn nonce(sequence: u64) -> Self::Nonce {
        counter_nonce(sequence)
    }

    fn encrypt(
        &self,
        nonce: &Self::Nonce,
        data: &mut [u8],
        tag: &mut Self::Tag,
    ) -> Result<(), &'static str> {
        let nonce = ring::Nonce::assume_unique_for_key(*nonce);
        let authentication = self
            .0
            .seal_in_place_separate_tag(nonce, ring::Aad::from(AAD), data)
            .map_err(|_| "ring encryption failed")?;

        tag.copy_from_slice(authentication.as_ref());

        Ok(())
    }

    fn decrypt(
        &self,
        nonce: &Self::Nonce,
        data: &mut [u8],
        tag: &Self::Tag,
    ) -> Result<(), &'static str> {
        let nonce = ring::Nonce::assume_unique_for_key(*nonce);

        self.0
            .open_in_place_separate_tag(nonce, ring::Aad::from(AAD), (*tag).into(), data, 0..)
            .map(|_| ())
            .map_err(|_| "ring decryption failed")
    }
}
