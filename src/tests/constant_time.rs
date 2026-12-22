// Copyright (c) 2026 Federico Hoerth <memparanoid@gmail.com>
// SPDX-License-Identifier: MIT OR Apache-2.0
// See LICENSE-MIT and LICENSE-APACHE in the repository root.

use core::hint::black_box;

use redoubt_memcheck::mark_as_secret;

use crate::{Aegis256, DecryptError, Key, Nonce, Tag};

use crate::tests::support::Outcome;

const AAD: &[u8] = b"header";
const MESSAGE: [u8; 33] = [0x73; 33];

// ============================================================================
// Memcheck control
// ============================================================================

#[inline(never)]
fn contains_zero(bytes: &[u8]) -> bool {
    for byte in bytes {
        if black_box(*byte) == 0 {
            return true;
        }
    }

    false
}

#[test]
#[ignore = "Memcheck must report the control under Valgrind."]
fn test_control_branches_on_a_marked_byte() {
    let mut bytes = [0x51; 33];

    mark_as_secret(&mut bytes);

    black_box(contains_zero(black_box(&bytes)));
}

// ============================================================================
// Aegis256::encrypt
// ============================================================================

#[test]
#[ignore = "Run under Valgrind Memcheck in release."]
fn test_encrypt_uses_public_control_flow() -> Outcome {
    let cipher = Aegis256::new()?;

    let mut key_bytes = [0x28; 32];
    let nonce = Nonce::new([0x71; 32]);
    let mut data = MESSAGE;
    let mut tag = Tag::default();

    // The nonce, lengths and header are public in this fixture.
    mark_as_secret(&mut key_bytes);
    mark_as_secret(&mut data);

    cipher.encrypt(&Key::new(&key_bytes), &nonce, AAD, &mut data, &mut tag)?;

    black_box((&data, tag.as_array()));

    Ok(())
}

// ============================================================================
// Aegis256::decrypt
// ============================================================================

#[test]
#[ignore = "Run under Valgrind Memcheck in release."]
fn test_decrypt_uses_public_control_flow_on_rejection() -> Outcome {
    let cipher = Aegis256::new()?;

    let mut key_bytes = [0x37; 32];
    let nonce = Nonce::new([0x83; 32]);
    let mut data = MESSAGE;
    let mut tag = Tag::default();

    cipher.encrypt(&Key::new(&key_bytes), &nonce, AAD, &mut data, &mut tag)?;

    let mut altered = *tag.as_array();
    let [first, ..] = &mut altered;
    *first ^= 1;

    // Assert not zeroization!
    assert_ne!(data, [0; 33]);

    // The ciphertext and received tag are public inputs.
    mark_as_secret(&mut key_bytes);

    let tag = Tag::new(altered);

    let refused = cipher.decrypt(&Key::new(&key_bytes), &nonce, AAD, &mut data, &tag);

    assert_eq!(refused, Err(DecryptError::AuthenticationFailed));

    // Assert zeroization!
    assert_eq!(data, [0; 33]);

    Ok(())
}

#[test]
#[ignore = "Run under Valgrind Memcheck in release."]
fn test_decrypt_uses_public_control_flow_on_success() -> Outcome {
    let cipher = Aegis256::new()?;

    let mut key_bytes = [0x42; 32];
    let nonce = Nonce::new([0x94; 32]);
    let mut data = MESSAGE;
    let mut tag = Tag::default();

    cipher.encrypt(&Key::new(&key_bytes), &nonce, AAD, &mut data, &mut tag)?;

    // The ciphertext and received tag are public inputs.
    mark_as_secret(&mut key_bytes);

    cipher.decrypt(&Key::new(&key_bytes), &nonce, AAD, &mut data, &tag)?;

    black_box(&data);

    Ok(())
}
