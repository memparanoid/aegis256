// Copyright (c) 2026 Federico Hoerth <memparanoid@gmail.com>
// SPDX-License-Identifier: MIT OR Apache-2.0
// See LICENSE-MIT and LICENSE-APACHE in the repository root.

use std::hint::black_box;

use aegis256::{Aegis256, DecryptError, Key, Nonce, Tag};

use crate::support::{Outcome, count_allocations};

// ============================================================================
// Aegis256::encrypt and Aegis256::decrypt
// ============================================================================

#[test]
fn test_success_and_authentication_failure_use_no_heap_storage() -> Outcome {
    let cipher = Aegis256::new()?;
    let key = Key::new(&[0x23; 32]);

    for size in [0_usize, 1, 15, 16, 17, 31, 32, 33, 256, 1350, 16384, 65537] {
        let mut nonce_bytes = [0; 32];
        let (counter, _) = nonce_bytes.split_at_mut(8);
        counter.copy_from_slice(&(size as u64).to_le_bytes());

        let nonce = Nonce::new(nonce_bytes);
        let plaintext = vec![0x79; size];
        let mut data = plaintext.clone();
        let mut tag = Tag::default();

        let (encrypt_attempt, allocations) = count_allocations(|| {
            cipher.encrypt(&key, &nonce, b"header", black_box(&mut data), &mut tag)
        });

        encrypt_attempt?;
        assert_eq!(allocations, 0, "encrypt {size}");

        let mut rejected = data.clone();

        assert!(rejected.is_empty() || rejected.iter().any(|byte| *byte != 0));

        let (refused, allocations) =
            count_allocations(|| cipher.decrypt(&key, &nonce, b"edited", &mut rejected, &tag));

        assert_eq!(refused, Err(DecryptError::AuthenticationFailed));
        assert_eq!(allocations, 0, "refusal {size}");
        assert_eq!(rejected, vec![0; size]);

        let (decrypt_attempt, allocations) =
            count_allocations(|| cipher.decrypt(&key, &nonce, b"header", &mut data, &tag));

        decrypt_attempt?;
        assert_eq!(allocations, 0, "decrypt {size}");
        assert_eq!(data, plaintext);
    }

    Ok(())
}
