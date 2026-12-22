// Copyright (c) 2026 Federico Hoerth <memparanoid@gmail.com>
// SPDX-License-Identifier: MIT OR Apache-2.0
// See LICENSE-MIT and LICENSE-APACHE in the repository root.

use crate::{Aegis256, DecryptError, Key, Nonce, Tag};

use crate::tests::support::observer::{Window, while_paused};
use crate::tests::support::{Outcome, array};

/// RFC 10032 A.3 vectors 4, 7 and 9.
const KEY: &str = "1001000000000000000000000000000000000000000000000000000000000000";
const NONCE: &str = "1000020000000000000000000000000000000000000000000000000000000000";
const AAD: [u8; 8] = [0, 1, 2, 3, 4, 5, 6, 7];

const MESSAGE: [u8; 14] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13];
const CIPHERTEXT: &str = "f373079ed84b2709faee37358458";
const TAG: [u8; 16] = 0xc60b9c2d33ceb058f96e6dd03c215652_u128.to_be_bytes();
const WRONG_TAG: [u8; 16] = 0xc60b9c2d33ceb058f96e6dd03c215653_u128.to_be_bytes();

/// Wycheproof record 7.
const BLOCK_KEY: &str = "0001000000000000000000000000000000000000000000000000000000000000";
const BLOCK_NONCE: &str = "0000020000000000000000000000000000000000000000000000000000000000";
const BLOCK_AAD: [u8; 4] = [0, 1, 2, 3];
const BLOCK_CIPHERTEXT: [u8; 16] = 0x1f452a22fc07f2471ab4345d7ab121b1_u128.to_be_bytes();
const BLOCK_TAG: [u8; 16] = 0x065a9af5cc2fd9fee11280a51e37fdcc_u128.to_be_bytes();

/// Wycheproof record 9 authenticates an empty message and empty associated data.
const EMPTY_TAG: [u8; 16] = 0xf7a0878f68bd083e8065354071fc27c3_u128.to_be_bytes();

// ============================================================================
// Aes::process
// ============================================================================

#[test]
fn test_process_keeps_the_absorbed_state_when_a_peer_seals_an_empty_message() -> Outcome {
    let cipher = Aegis256::new()?;

    let key_bytes = array(KEY)?;
    let key = Key::new(&key_bytes);
    let nonce = Nonce::new(array(NONCE)?);
    let ciphertext = array::<14>(CIPHERTEXT)?;

    let observation_attempt = while_paused(
        Window::EncryptAfterAbsorb,
        || {
            let mut data = MESSAGE;
            let mut tag = Tag::new([0x6a; 16]);

            let encrypt_attempt = cipher.encrypt(&key, &nonce, &AAD, &mut data, &mut tag);

            assert_eq!(encrypt_attempt, Ok(()));
            assert_eq!(data, ciphertext);
            assert_eq!(tag.as_array(), &TAG);
        },
        || {
            let key = Key::new(&[0; 32]);
            let nonce = Nonce::new([0; 32]);
            let mut tag = Tag::new([0x7b; 16]);

            let encrypt_attempt = cipher.encrypt(&key, &nonce, &[], &mut [], &mut tag);

            assert_eq!(encrypt_attempt, Ok(()));
            assert_eq!(tag.as_array(), &EMPTY_TAG);
        },
    );

    assert_eq!(observation_attempt, Ok(()));

    Ok(())
}

#[test]
fn test_process_keeps_encryption_and_verification_independent_in_both_orders() -> Outcome {
    let cipher = Aegis256::new()?;

    let block_key_bytes = array(BLOCK_KEY)?;
    let block_key = Key::new(&block_key_bytes);
    let block_nonce = Nonce::new(array(BLOCK_NONCE)?);

    let key_bytes = array(KEY)?;
    let key = Key::new(&key_bytes);
    let nonce = Nonce::new(array(NONCE)?);
    let ciphertext = array::<14>(CIPHERTEXT)?;

    for (received, verdict, plaintext) in [
        (WRONG_TAG, Err(DecryptError::AuthenticationFailed), [0; 14]),
        (TAG, Ok(()), MESSAGE),
    ] {
        let seal = || {
            let mut data = [0; 16];
            let mut tag = Tag::new([0x87; 16]);

            let encrypt_attempt =
                cipher.encrypt(&block_key, &block_nonce, &BLOCK_AAD, &mut data, &mut tag);

            assert_eq!(encrypt_attempt, Ok(()));
            assert_eq!(data, BLOCK_CIPHERTEXT);
            assert_eq!(tag.as_array(), &BLOCK_TAG);
        };

        let open = || {
            let mut data = ciphertext;
            let tag = Tag::new(received);

            // Assert not zeroization!
            assert_ne!(data, [0; 14]);

            let decrypt_attempt = cipher.decrypt(&key, &nonce, &AAD, &mut data, &tag);

            assert_eq!(decrypt_attempt, verdict);
            assert_eq!(data, plaintext);
            assert_eq!(tag.as_array(), &received);
        };

        let observation_attempt = while_paused(Window::EncryptAfterAbsorb, seal, open);

        assert_eq!(observation_attempt, Ok(()));

        let observation_attempt = while_paused(Window::DecryptAfterAbsorb, open, seal);

        assert_eq!(observation_attempt, Ok(()));
    }

    Ok(())
}

#[test]
fn test_process_keeps_the_shared_tag_intact_when_one_open_fails_in_either_order() -> Outcome {
    let cipher = Aegis256::new()?;

    let key_bytes = array(KEY)?;
    let key = Key::new(&key_bytes);
    let nonce = Nonce::new(array(NONCE)?);
    let tag = Tag::new(TAG);

    let ciphertext = array::<14>(CIPHERTEXT)?;
    let altered = array::<14>("f373079ed84b2709faee37358459")?;

    assert_ne!(altered, ciphertext);

    let reject = || {
        let mut data = altered;

        // Assert not zeroization!
        assert_ne!(data, [0; 14]);

        let refused = cipher.decrypt(&key, &nonce, &AAD, &mut data, &tag);

        assert_eq!(refused, Err(DecryptError::AuthenticationFailed));

        // Assert zeroization!
        assert_eq!(data, [0; 14]);
        assert_eq!(tag.as_array(), &TAG);
    };

    let accept = || {
        let mut data = ciphertext;

        let decrypt_attempt = cipher.decrypt(&key, &nonce, &AAD, &mut data, &tag);

        assert_eq!(decrypt_attempt, Ok(()));
        assert_eq!(data, MESSAGE);
        assert_eq!(tag.as_array(), &TAG);
    };

    let observation_attempt = while_paused(Window::DecryptAfterAbsorb, accept, reject);

    assert_eq!(observation_attempt, Ok(()));

    let observation_attempt = while_paused(Window::DecryptAfterAbsorb, reject, accept);

    assert_eq!(observation_attempt, Ok(()));

    Ok(())
}
