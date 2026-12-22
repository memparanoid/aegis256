// Copyright (c) 2026 Federico Hoerth <memparanoid@gmail.com>
// SPDX-License-Identifier: MIT OR Apache-2.0
// See LICENSE-MIT and LICENSE-APACHE in the repository root.

use aegis256::{Aegis256, DecryptError, Key, Nonce, Tag};

use crate::support::Outcome;

#[repr(align(16))]
struct Storage([u8; 96]);

// ============================================================================
// Aegis256::encrypt and Aegis256::decrypt
// ============================================================================

#[test]
fn test_every_alignment_and_tail_keeps_the_guards_intact() -> Outcome {
    let cipher = Aegis256::new()?;
    let key = Key::new(&[0x52; 32]);
    let aad = [0x27; 32];

    for offset in 0..16 {
        for length in 0..=48 {
            let mut nonce_bytes = [0; 32];
            let [position, width, ..] = &mut nonce_bytes;
            *position = offset as u8;
            *width = length as u8;

            let nonce = Nonce::new(nonce_bytes);
            let mut storage = Storage([0xa5; 96]);
            let mut tag = Tag::new([0xcc; 16]);
            let prefix_len = 16 + offset;
            let (prefix, rest) = storage.0.split_at_mut(prefix_len);
            let (data, suffix) = rest.split_at_mut(length);

            data.fill(0x53);

            let (header, _) = aad.split_at(1 + offset);
            let prefix_guard = vec![0xa5; prefix_len];
            let suffix_guard = vec![0xa5; 96 - prefix_len - length];

            cipher.encrypt(&key, &nonce, header, data, &mut tag)?;

            assert_eq!(&*prefix, &prefix_guard);
            assert_eq!(&*suffix, &suffix_guard);

            let ciphertext = data.to_vec();

            assert!(ciphertext.is_empty() || ciphertext.iter().any(|byte| *byte != 0));

            let refused = cipher.decrypt(&key, &nonce, b"", data, &tag);

            assert_eq!(refused, Err(DecryptError::AuthenticationFailed));
            assert_eq!(&*data, vec![0; length]);
            assert_eq!(&*prefix, &prefix_guard);
            assert_eq!(&*suffix, &suffix_guard);

            data.copy_from_slice(&ciphertext);

            cipher.decrypt(&key, &nonce, header, data, &tag)?;

            assert_eq!(&*data, vec![0x53; length]);
            assert_eq!(&*prefix, &prefix_guard);
            assert_eq!(&*suffix, &suffix_guard);
        }
    }

    Ok(())
}
