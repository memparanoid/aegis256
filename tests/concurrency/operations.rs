// Copyright (c) 2026 Federico Hoerth <memparanoid@gmail.com>
// SPDX-License-Identifier: MIT OR Apache-2.0
// See LICENSE-MIT and LICENSE-APACHE in the repository root.

use std::thread;

use aegis256::{Aegis256, DecryptError, Key, Nonce, Tag, UnsupportedCpu};

use crate::support::Outcome;

use super::support::together;

/// Wycheproof records 8 and 10 share the key, nonce and associated data.
const KEY: [u8; 32] = [
    0x10, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0,
];
const NONCE: [u8; 32] = [
    0x10, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0,
];
const AAD: [u8; 8] = [0, 1, 2, 3, 4, 5, 6, 7];

const MESSAGE: [u8; 14] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13];
const CIPHERTEXT: [u8; 14] = [
    0xf3, 0x73, 0x07, 0x9e, 0xd8, 0x4b, 0x27, 0x09, 0xfa, 0xee, 0x37, 0x35, 0x84, 0x58,
];
const TAG: [u8; 16] = 0xc60b9c2d33ceb058f96e6dd03c215652_u128.to_be_bytes();
const WRONG_TAG: [u8; 16] = 0xc60b9c2d33ceb058f96e6dd03c215653_u128.to_be_bytes();

const FULL_MESSAGE: [u8; 32] = [
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25,
    26, 27, 28, 29, 30, 31,
];
const FULL_CIPHERTEXT: [u8; 32] = [
    0xf3, 0x73, 0x07, 0x9e, 0xd8, 0x4b, 0x27, 0x09, 0xfa, 0xee, 0x37, 0x35, 0x84, 0x58, 0x5d, 0x60,
    0xac, 0xcd, 0x19, 0x1d, 0xb3, 0x10, 0xef, 0x5d, 0x8b, 0x11, 0x83, 0x3d, 0xf9, 0xde, 0xc7, 0x11,
];
const FULL_TAG: [u8; 16] = 0x8d86f91ee606e9ff26a01b64ccbdd91d_u128.to_be_bytes();
const WRONG_FULL_TAG: [u8; 16] = 0x8d86f91ee606e9ff26a01b64ccbdd91c_u128.to_be_bytes();

/// Wycheproof record 7 uses a different key and nonce from records 8 and 10.
const BLOCK_KEY: [u8; 32] = [
    0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
];
const BLOCK_NONCE: [u8; 32] = [
    0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
];
const BLOCK_AAD: [u8; 4] = [0, 1, 2, 3];
const BLOCK_CIPHERTEXT: [u8; 16] = 0x1f452a22fc07f2471ab4345d7ab121b1_u128.to_be_bytes();
const BLOCK_TAG: [u8; 16] = 0x065a9af5cc2fd9fee11280a51e37fdcc_u128.to_be_bytes();

#[repr(align(16))]
struct Storage([u8; 48]);

// ============================================================================
// Aegis256::new
// ============================================================================

#[test]
#[ignore = "Run in a fresh process with AES disabled."]
fn test_new_refuses_both_workers_before_and_after_the_first_query() {
    let mut full = FULL_CIPHERTEXT;
    let mut tail = CIPHERTEXT;

    let check_cpu = |_: &mut [u8]| {
        for _ in 0..2 {
            let refused = Aegis256::new();

            assert!(matches!(refused, Err(UnsupportedCpu)));
        }
    };

    together(&mut full, &mut tail, check_cpu, check_cpu);
}

#[test]
fn test_new_gives_each_worker_a_usable_handle_on_first_and_repeated_use() {
    let key_bytes = KEY;
    let key = Key::new(&key_bytes);
    let nonce = Nonce::new(NONCE);

    let mut full = FULL_CIPHERTEXT;
    let mut tail = CIPHERTEXT;

    together(
        &mut full,
        &mut tail,
        |data| {
            for _ in 0..2 {
                data.copy_from_slice(&FULL_CIPHERTEXT);

                let cipher = match Aegis256::new() {
                    Ok(cipher) => cipher,
                    Err(UnsupportedCpu) => {
                        panic!("the worker refused AES on the supported test CPU")
                    }
                };

                let decrypt_attempt = cipher.decrypt(&key, &nonce, &AAD, data, &Tag::new(FULL_TAG));

                assert_eq!(decrypt_attempt, Ok(()));
                assert_eq!(data, FULL_MESSAGE);
            }
        },
        |data| {
            for (received, verdict, plaintext) in [
                (WRONG_TAG, Err(DecryptError::AuthenticationFailed), [0; 14]),
                (TAG, Ok(()), MESSAGE),
            ] {
                data.copy_from_slice(&CIPHERTEXT);

                // Assert not zeroization!
                assert_ne!(data, [0; 14]);

                let cipher = match Aegis256::new() {
                    Ok(cipher) => cipher,
                    Err(UnsupportedCpu) => {
                        panic!("the worker refused AES on the supported test CPU")
                    }
                };

                let decrypt_attempt = cipher.decrypt(&key, &nonce, &AAD, data, &Tag::new(received));

                assert_eq!(decrypt_attempt, verdict);
                assert_eq!(data, plaintext);
            }
        },
    );

    assert_eq!(full, FULL_MESSAGE);
    assert_eq!(tail, MESSAGE);
}

// ============================================================================
// Aegis256::encrypt
// ============================================================================

#[test]
fn test_encrypt_keeps_each_ciphertext_and_output_tag_with_its_owner() -> Outcome {
    let cipher = Aegis256::new()?;

    let mut block = [0; 16];
    let mut block_tag = Tag::new([0xab; 16]);

    let mut tail = MESSAGE;
    let mut tail_tag = Tag::new([0xcd; 16]);

    together(
        &mut block,
        &mut tail,
        |data| {
            let key = Key::new(&BLOCK_KEY);
            let nonce = Nonce::new(BLOCK_NONCE);

            let encrypt_attempt = cipher.encrypt(&key, &nonce, &BLOCK_AAD, data, &mut block_tag);

            assert_eq!(encrypt_attempt, Ok(()));
            assert_eq!(data, BLOCK_CIPHERTEXT);
            assert_eq!(block_tag.as_array(), &BLOCK_TAG);
        },
        |data| {
            let key = Key::new(&KEY);
            let nonce = Nonce::new(NONCE);

            let encrypt_attempt = cipher.encrypt(&key, &nonce, &AAD, data, &mut tail_tag);

            assert_eq!(encrypt_attempt, Ok(()));
            assert_eq!(data, CIPHERTEXT);
            assert_eq!(tail_tag.as_array(), &TAG);
        },
    );

    assert_eq!(block, BLOCK_CIPHERTEXT);
    assert_eq!(block_tag.as_array(), &BLOCK_TAG);

    assert_eq!(tail, CIPHERTEXT);
    assert_eq!(tail_tag.as_array(), &TAG);

    Ok(())
}

#[test]
fn test_encrypt_keeps_its_outputs_across_a_refused_or_accepted_open() -> Outcome {
    for (received, verdict, plaintext) in [
        (WRONG_TAG, Err(DecryptError::AuthenticationFailed), [0; 14]),
        (TAG, Ok(()), MESSAGE),
    ] {
        let cipher = Aegis256::new()?;

        let mut block = [0; 16];
        let mut block_tag = Tag::new([0xab; 16]);

        let mut tail = CIPHERTEXT;
        let tag = Tag::new(received);

        // Assert not zeroization!
        assert_ne!(tail, [0; 14]);

        together(
            &mut block,
            &mut tail,
            |data| {
                let key = Key::new(&BLOCK_KEY);
                let nonce = Nonce::new(BLOCK_NONCE);

                let encrypt_attempt =
                    cipher.encrypt(&key, &nonce, &BLOCK_AAD, data, &mut block_tag);

                assert_eq!(encrypt_attempt, Ok(()));
                assert_eq!(data, BLOCK_CIPHERTEXT);
                assert_eq!(block_tag.as_array(), &BLOCK_TAG);
            },
            |data| {
                let key = Key::new(&KEY);
                let nonce = Nonce::new(NONCE);

                let decrypt_attempt = cipher.decrypt(&key, &nonce, &AAD, data, &tag);

                assert_eq!(decrypt_attempt, verdict);
                assert_eq!(data, plaintext);
                assert_eq!(tag.as_array(), &received);
            },
        );

        assert_eq!(block, BLOCK_CIPHERTEXT);
        assert_eq!(block_tag.as_array(), &BLOCK_TAG);
        assert_eq!(tail, plaintext);
    }

    Ok(())
}

// ============================================================================
// Aegis256::decrypt
// ============================================================================

#[test]
fn test_decrypt_confines_each_verdict_to_its_unaligned_lane() -> Outcome {
    let cipher = Aegis256::new()?;

    let key_bytes = KEY;
    let key = Key::new(&key_bytes);
    let nonce = Nonce::new(NONCE);
    let aad = AAD;

    for (full_bytes, full_verdict, full_plaintext) in [
        (
            WRONG_FULL_TAG,
            Err(DecryptError::AuthenticationFailed),
            [0; 32],
        ),
        (FULL_TAG, Ok(()), FULL_MESSAGE),
    ] {
        for (tail_bytes, tail_verdict, tail_plaintext) in [
            (WRONG_TAG, Err(DecryptError::AuthenticationFailed), [0; 14]),
            (TAG, Ok(()), MESSAGE),
        ] {
            let full_tag = Tag::new(full_bytes);
            let tail_tag = Tag::new(tail_bytes);

            let mut storage = Storage([0xa5; 48]);
            let (prefix, rest) = storage.0.split_at_mut(1);
            let (full, rest) = rest.split_at_mut(32);
            let (tail, suffix) = rest.split_at_mut(14);

            full.copy_from_slice(&FULL_CIPHERTEXT);
            tail.copy_from_slice(&CIPHERTEXT);

            // Assert not zeroization!
            assert_ne!(full, [0; 32]);
            assert_ne!(tail, [0; 14]);

            together(
                full,
                tail,
                |data| {
                    let decrypt_attempt = cipher.decrypt(&key, &nonce, &aad, data, &full_tag);

                    assert_eq!(decrypt_attempt, full_verdict);
                    assert_eq!(data, full_plaintext);
                    assert_eq!(full_tag.as_array(), &full_bytes);
                },
                |data| {
                    let decrypt_attempt = cipher.decrypt(&key, &nonce, &aad, data, &tail_tag);

                    assert_eq!(decrypt_attempt, tail_verdict);
                    assert_eq!(data, tail_plaintext);
                    assert_eq!(tail_tag.as_array(), &tail_bytes);
                },
            );

            assert_eq!(prefix, [0xa5]);
            assert_eq!(full, full_plaintext);
            assert_eq!(tail, tail_plaintext);
            assert_eq!(suffix, [0xa5]);
        }
    }

    assert_eq!(key_bytes, KEY);

    Ok(())
}

#[test]
fn test_decrypt_shares_one_received_tag_across_opposite_verdicts() -> Outcome {
    let cipher = Aegis256::new()?;

    let key = Key::new(&KEY);
    let nonce = Nonce::new(NONCE);
    let tag = Tag::new(TAG);

    let mut altered = CIPHERTEXT;
    let mut intact = CIPHERTEXT;

    *altered.last_mut().ok_or("missing ciphertext tail")? = 0x59;

    assert_ne!(altered, CIPHERTEXT);

    // Assert not zeroization!
    assert_ne!(altered, [0; 14]);

    together(
        &mut altered,
        &mut intact,
        |data| {
            let refused = cipher.decrypt(&key, &nonce, &AAD, data, &tag);

            assert_eq!(refused, Err(DecryptError::AuthenticationFailed));

            // Assert zeroization!
            assert_eq!(data, [0; 14]);
        },
        |data| {
            let decrypt_attempt = cipher.decrypt(&key, &nonce, &AAD, data, &tag);

            assert_eq!(decrypt_attempt, Ok(()));
            assert_eq!(data, MESSAGE);
        },
    );

    // Assert zeroization!
    assert_eq!(altered, [0; 14]);
    assert_eq!(intact, MESSAGE);
    assert_eq!(tag.as_array(), &TAG);

    Ok(())
}

#[test]
fn test_decrypt_hands_back_the_same_cleared_storage_before_reuse() -> Outcome {
    let cipher = Aegis256::new()?;

    let key = Key::new(&KEY);
    let nonce = Nonce::new(NONCE);
    let mut data = Box::new(CIPHERTEXT);
    let address = data.as_ptr().addr();

    // Assert not zeroization!
    assert_ne!(*data, [0; 14]);

    let (refused, mut data) = thread::scope(|scope| {
        let worker = scope.spawn(|| {
            let refused = cipher.decrypt(&key, &nonce, &AAD, data.as_mut(), &Tag::new(WRONG_TAG));

            (refused, data)
        });

        worker.join().map_err(|_| "the decrypting worker panicked")
    })?;

    assert_eq!(refused, Err(DecryptError::AuthenticationFailed));
    assert_eq!(data.as_ptr().addr(), address);

    // Assert zeroization!
    assert_eq!(*data, [0; 14]);

    data.copy_from_slice(&CIPHERTEXT);

    cipher.decrypt(&key, &nonce, &AAD, data.as_mut(), &Tag::new(TAG))?;

    assert_eq!(*data, MESSAGE);

    Ok(())
}
