// Copyright (c) 2026 Federico Hoerth <memparanoid@gmail.com>
// SPDX-License-Identifier: MIT OR Apache-2.0
// See LICENSE-MIT and LICENSE-APACHE in the repository root.

pub(crate) mod support;

mod operations;
mod ownership;

use std::sync::Barrier;
use std::thread;

use aegis256::{Aegis256, Key, Nonce, Tag};

use crate::support::Outcome;

// ============================================================================
// Aegis256::decrypt
// ============================================================================

#[test]
fn test_threads_share_one_cipher_and_open_distinct_rfc_messages() -> Outcome {
    let cipher = Aegis256::new()?;
    let key = Key::new(&[
        0x10, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0,
    ]);
    let nonce = Nonce::new([
        0x10, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0,
    ]);

    let records = [
        (
            0x754fc3d8c973246dcc6d741412a4b236_u128
                .to_be_bytes()
                .to_vec(),
            0x3fe91994768b332ed7f570a19ec5896e_u128,
            &[][..],
            vec![0; 16],
        ),
        (
            vec![
                0xf3, 0x73, 0x07, 0x9e, 0xd8, 0x4b, 0x27, 0x09, 0xfa, 0xee, 0x37, 0x35, 0x84, 0x58,
            ],
            0xc60b9c2d33ceb058f96e6dd03c215652_u128,
            &[0, 1, 2, 3, 4, 5, 6, 7][..],
            vec![0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13],
        ),
    ];

    let start = Barrier::new(records.len());

    thread::scope(|scope| {
        let cipher = &cipher;
        let key = &key;
        let nonce = &nonce;
        let start = &start;

        for (ciphertext, tag, aad, message) in &records {
            scope.spawn(move || {
                let tag = Tag::new(tag.to_be_bytes());
                let mut data = ciphertext.clone();

                start.wait();

                for _ in 0..1024 {
                    data.copy_from_slice(ciphertext);

                    let decrypt_attempt = cipher.decrypt(key, nonce, aad, &mut data, &tag);

                    assert_eq!(decrypt_attempt, Ok(()));
                    assert_eq!(&data, message);
                }
            });
        }
    });

    Ok(())
}
