// Copyright (c) 2026 Federico Hoerth <memparanoid@gmail.com>
// SPDX-License-Identifier: MIT OR Apache-2.0
// See LICENSE-MIT and LICENSE-APACHE in the repository root.

use core::hint::black_box;

use crate::{Aegis256, DecryptError, Key, Nonce, Tag};

const AAD: &[u8] = &[0, 1, 2, 3, 4, 5, 6, 7];
const MESSAGE: [u8; 32] = [
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25,
    26, 27, 28, 29, 30, 31,
];

#[derive(Clone, Copy, Debug)]
pub(crate) enum Operation {
    Encrypt,
    Reject,
    Decrypt,
}

#[derive(Default)]
pub(crate) struct Sample {
    key: [u8; 32],
    nonce: [u8; 32],
    data: [u8; 32],
    tag: Tag,
}

impl Sample {
    #[inline(never)]
    fn run(&self, cipher: &Aegis256, operation: Operation, extra: bool) {
        let key = Key::new(black_box(&self.key));
        let mut nonce_bytes = black_box(self.nonce);
        // The extra control encryption uses a separate nonce domain.
        let [.., domain] = &mut nonce_bytes;
        *domain ^= u8::from(extra && matches!(operation, Operation::Encrypt));

        let nonce = Nonce::new(nonce_bytes);
        let mut data = black_box(self.data);

        match operation {
            Operation::Encrypt => {
                let mut tag = Tag::default();

                let encrypt_attempt = cipher.encrypt(&key, &nonce, AAD, &mut data, &mut tag);

                assert_eq!(black_box(encrypt_attempt), Ok(()));
                black_box(tag.as_array());
            }
            Operation::Reject => {
                let refused = cipher.decrypt(&key, &nonce, AAD, &mut data, &self.tag);

                assert_eq!(black_box(refused), Err(DecryptError::AuthenticationFailed));
            }
            Operation::Decrypt => {
                let decrypt_attempt = cipher.decrypt(&key, &nonce, AAD, &mut data, &self.tag);

                assert_eq!(black_box(decrypt_attempt), Ok(()));
            }
        }

        black_box(&data);
    }
}

impl Sample {
    pub(crate) fn prepare(
        &mut self,
        cipher: &Aegis256,
        operation: Operation,
        sequence: u64,
        key: [u8; 32],
    ) {
        self.key = key;
        let (counter, _) = self.nonce.split_at_mut(8);
        counter.copy_from_slice(&sequence.to_le_bytes());

        self.data = MESSAGE;

        match operation {
            Operation::Encrypt => {}
            Operation::Reject | Operation::Decrypt => {
                let key = Key::new(&self.key);
                let nonce = Nonce::new(self.nonce);

                cipher
                    .encrypt(&key, &nonce, AAD, &mut self.data, &mut self.tag)
                    .expect("the fixed-size sample should fit");

                if matches!(operation, Operation::Reject) {
                    let mut bytes = *self.tag.as_array();
                    let [first, ..] = &mut bytes;
                    *first ^= 1;

                    self.tag = Tag::new(bytes);
                }
            }
        }
    }

    #[inline(never)]
    pub(crate) fn control(&self, cipher: &Aegis256, operation: Operation) {
        let [first, ..] = black_box(&self.key);

        if first & 1 == 1 {
            self.run(cipher, operation, true);
        }

        self.run(cipher, operation, false);
    }

    #[inline(never)]
    pub(crate) fn measure(&self, cipher: &Aegis256, operation: Operation) {
        self.run(cipher, operation, false);
    }
}

#[cfg(test)]
mod tests {
    use crate::Aegis256;

    use crate::tests::support::{Outcome, array};

    use super::{Operation, Sample};

    // ============================================================================
    // Sample::prepare
    // ============================================================================

    #[test]
    fn test_prepare_uses_the_rfc_10032_a3_vector_and_its_single_bit_refusal() -> Outcome {
        let cipher = Aegis256::new()?;

        let key = array::<32>("1001000000000000000000000000000000000000000000000000000000000000")?;
        let nonce =
            array::<32>("1000020000000000000000000000000000000000000000000000000000000000")?;
        let message =
            array::<32>("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")?;
        let ciphertext =
            array::<32>("f373079ed84b2709faee373584585d60accd191db310ef5d8b11833df9dec711")?;

        for (operation, data, tag) in [
            (
                Operation::Reject,
                ciphertext,
                "8c86f91ee606e9ff26a01b64ccbdd91d",
            ),
            (
                Operation::Decrypt,
                ciphertext,
                "8d86f91ee606e9ff26a01b64ccbdd91d",
            ),
            (
                Operation::Encrypt,
                message,
                "00000000000000000000000000000000",
            ),
        ] {
            let mut sample = Sample::default();

            sample.prepare(&cipher, operation, 0x0002_0010, key);

            assert_eq!(sample.key, key);
            assert_eq!(sample.nonce, nonce);
            assert_eq!(sample.data, data);
            assert_eq!(sample.tag.as_array(), &array(tag)?);
        }

        Ok(())
    }
}
