// Copyright (c) 2026 Federico Hoerth <memparanoid@gmail.com>
// SPDX-License-Identifier: MIT OR Apache-2.0
// See LICENSE-MIT and LICENSE-APACHE in the repository root.

use std::format;
use std::vec;
use std::vec::Vec;

use sha2::{Digest, Sha256};

use crate::{Aegis256, Key, Nonce, Tag};

use super::Outcome;

/// Two samples at each of 64 associated data lengths.
pub(crate) const EXPECTED_CASES_PER_ROW: usize = 128;

fn expand(label: &str, len: usize) -> Vec<u8> {
    let mut bytes = vec![0; len];

    for (index, chunk) in bytes.chunks_mut(32).enumerate() {
        let digest = Sha256::digest(format!("{label}/{index}"));
        let (prefix, _) = digest.split_at(chunk.len());

        chunk.copy_from_slice(prefix);
    }

    bytes
}

pub(crate) fn digest_row(cipher: &Aegis256, size: usize) -> Outcome<([u8; 32], usize)> {
    let mut row = Sha256::new();
    let mut cases = 0;

    for aad_len in (0..=55).chain([127, 128, 129, 255, 256, 257, 1024, 4096]) {
        for sample in [0, 1] {
            let prefix = format!("aegis256/v1/{size}/{aad_len}/{sample}");
            let key_bytes = Sha256::digest(format!("{prefix}/key")).into();
            let key = Key::new(&key_bytes);
            let nonce = Nonce::new(Sha256::digest(format!("{prefix}/nonce")).into());
            let aad = expand(&format!("{prefix}/aad"), aad_len);
            let message = expand(&format!("{prefix}/message"), size);

            let mut data = message.clone();
            let mut tag = Tag::new([0x5a; 16]);

            cipher.encrypt(&key, &nonce, &aad, &mut data, &mut tag)?;

            row.update(&data);
            row.update(tag.as_array());

            cipher.decrypt(&key, &nonce, &aad, &mut data, &tag)?;

            if data != message {
                return Err(format!("plaintext mismatch for {prefix}").into());
            }

            cases += 1;
        }
    }

    Ok((row.finalize().into(), cases))
}

#[cfg(test)]
mod tests {
    use sha2::{Digest, Sha256};

    use crate::Aegis256;

    use super::{EXPECTED_CASES_PER_ROW, Outcome, digest_row, expand};

    // ============================================================================
    // expand
    // ============================================================================

    #[test]
    fn test_expand_uses_numbered_blocks_and_truncates_only_the_tail() {
        let first = Sha256::digest(b"example/0");
        let second = Sha256::digest(b"example/1");
        let [next, ..] = <[u8; 32]>::from(second);

        let mut expected = first.to_vec();
        expected.push(next);

        assert!(expand("example", 0).is_empty());
        assert_eq!(expand("example", 33), expected);
    }

    // ============================================================================
    // digest_row
    // ============================================================================

    #[test]
    fn test_digest_row_includes_tags_for_empty_messages() -> Outcome {
        let cipher = Aegis256::new()?;

        let (digest, cases) = digest_row(&cipher, 0)?;

        assert_eq!(cases, EXPECTED_CASES_PER_ROW);
        assert_eq!(
            digest,
            [
                0x3a, 0x06, 0xb7, 0x3b, 0xf0, 0xc9, 0xa6, 0x32, 0xc0, 0x47, 0x35, 0xdb, 0x14, 0x4e,
                0x11, 0x98, 0x1d, 0xf1, 0xe4, 0xa7, 0x9d, 0x35, 0x4f, 0x5f, 0xd6, 0x88, 0x99, 0x66,
                0x63, 0x0a, 0xf2, 0x30,
            ]
        );

        Ok(())
    }
}
