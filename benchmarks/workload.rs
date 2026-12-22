// Copyright (c) 2026 Federico Hoerth <memparanoid@gmail.com>
// SPDX-License-Identifier: MIT OR Apache-2.0
// See LICENSE-MIT and LICENSE-APACHE in the repository root.

use std::error::Error;
use std::hint::black_box;

use ring::rand::{SecureRandom, SystemRandom};

use aegis256::{Aegis256, Key, Nonce, Tag};

pub(crate) type Outcome<T = ()> = Result<T, Box<dyn Error>>;

pub(crate) const AAD: &[u8; 5] = b"bench";
pub(crate) const SIZES: [usize; 8] = [16, 64, 256, 1024, 1350, 4096, 16384, 65536];
const BATCH_BYTES: usize = 256 * 1024;

pub(crate) fn generate_keys(keys: &mut [[u8; 32]; 3]) -> Outcome {
    let random = SystemRandom::new();

    for key in keys {
        random.fill(key).map_err(|_| "key generation failed")?;
    }

    Ok(())
}

pub(crate) trait Cipher {
    type Nonce;
    type Tag: Default;

    fn nonce(sequence: u64) -> Self::Nonce;

    fn encrypt(
        &self,
        nonce: &Self::Nonce,
        data: &mut [u8],
        tag: &mut Self::Tag,
    ) -> Result<(), &'static str>;

    fn decrypt(
        &self,
        nonce: &Self::Nonce,
        data: &mut [u8],
        tag: &Self::Tag,
    ) -> Result<(), &'static str>;
}

pub(crate) struct Aegis<'a> {
    cipher: Aegis256,
    key: Key<'a>,
}

impl<'a> Aegis<'a> {
    pub(crate) fn new(key: &'a [u8; 32]) -> Outcome<Self> {
        Ok(Self {
            cipher: Aegis256::new()?,
            key: Key::new(key),
        })
    }
}

impl Cipher for Aegis<'_> {
    type Nonce = Nonce;
    type Tag = Tag;

    fn nonce(sequence: u64) -> Nonce {
        let mut bytes = [0; 32];
        let (_, counter) = bytes.split_at_mut(24);
        counter.copy_from_slice(&sequence.to_be_bytes());

        Nonce::new(bytes)
    }

    fn encrypt(&self, nonce: &Nonce, data: &mut [u8], tag: &mut Tag) -> Result<(), &'static str> {
        self.cipher
            .encrypt(&self.key, nonce, AAD, data, tag)
            .map_err(|_| "AEGIS-256 encryption failed")
    }

    fn decrypt(&self, nonce: &Nonce, data: &mut [u8], tag: &Tag) -> Result<(), &'static str> {
        self.cipher
            .decrypt(&self.key, nonce, AAD, data, tag)
            .map_err(|_| "AEGIS-256 decryption failed")
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Operation {
    Encrypt,
    Decrypt,
}

pub(crate) trait Meter {
    type Start;

    fn start(&mut self) -> Outcome<Self::Start>;
    fn stop(&mut self, operation: Operation, start: Self::Start) -> Outcome;
}

pub(crate) struct Workload<C: Cipher> {
    cipher: C,
    sequence: u64,
}

impl<C: Cipher> Workload<C> {
    pub(crate) fn new(cipher: C) -> Self {
        Self {
            cipher,
            sequence: 0,
        }
    }

    pub(crate) fn measure(
        &mut self,
        size: usize,
        mut remaining: u64,
        meter: &mut impl Meter,
    ) -> Outcome {
        if !(1..=BATCH_BYTES).contains(&size) || remaining == 0 {
            return Err("a measurement requires at least one message that fits in a batch".into());
        }

        let capacity = BATCH_BYTES / size;
        let plaintext: Vec<_> = (0..capacity * size).map(|i| i as u8).collect();
        let mut data = plaintext.clone();
        let mut tags: Vec<_> = (0..capacity).map(|_| C::Tag::default()).collect();
        let mut nonces = Vec::with_capacity(capacity);

        while remaining > 0 {
            let count = remaining.min(capacity as u64);
            let end = self
                .sequence
                .checked_add(count)
                .ok_or("nonce sequence exhausted")?;

            nonces.clear();
            nonces.extend((self.sequence..end).map(C::nonce));
            self.sequence = end;

            let len = count as usize * size;
            let (batch, _) = data.split_at_mut(len);
            let (original, _) = plaintext.split_at(len);

            let start = meter.start()?;

            for ((message, nonce), tag) in batch.chunks_exact_mut(size).zip(&nonces).zip(&mut tags)
            {
                self.cipher.encrypt(nonce, message, tag)?;
            }

            meter.stop(Operation::Encrypt, start)?;

            black_box(&tags);

            if black_box(&*batch) == original {
                return Err("encryption left the entire batch unchanged".into());
            }

            let start = meter.start()?;

            for ((message, nonce), tag) in batch.chunks_exact_mut(size).zip(&nonces).zip(&tags) {
                self.cipher.decrypt(nonce, message, tag)?;
            }

            meter.stop(Operation::Decrypt, start)?;

            if black_box(&*batch) != original {
                return Err("the batch did not recover its original plaintext".into());
            }

            remaining -= count;
        }

        Ok(())
    }
}
