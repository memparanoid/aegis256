// Copyright (c) 2026 Federico Hoerth <memparanoid@gmail.com>
// SPDX-License-Identifier: MIT OR Apache-2.0
// See LICENSE-MIT and LICENSE-APACHE in the repository root.

use std::vec;
use std::vec::Vec;

use serde::Deserialize;

use crate::{Aegis256, DecryptError, Key, Nonce, Tag};

use crate::tests::support::{Outcome, array, bytes};

const CORPUS: &str = include_str!("../../vectors/aegis256_test.json");

/// Unique IDs in the pinned Wycheproof AEGIS-256 corpus.
const EXPECTED_VECTORS: usize = 472;
/// Accepted records in the pinned corpus.
const EXPECTED_VALID: usize = 360;
/// Rejected records in the pinned corpus.
const EXPECTED_INVALID: usize = 112;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Corpus<'a> {
    algorithm: &'a str,
    number_of_tests: usize,
    #[serde(borrow)]
    test_groups: [Group<'a>; 1],
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Group<'a> {
    key_size: usize,
    iv_size: usize,
    tag_size: usize,
    #[serde(borrow)]
    tests: Vec<Vector<'a>>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Vector<'a> {
    tc_id: usize,
    key: &'a str,
    iv: &'a str,
    aad: &'a str,
    msg: &'a str,
    ct: &'a str,
    tag: &'a str,
    result: Verdict,
}

#[derive(Deserialize, Eq, PartialEq)]
#[serde(rename_all = "lowercase")]
enum Verdict {
    Valid,
    Invalid,
}

// ============================================================================
// Corpus
// ============================================================================

#[test]
fn test_corpus_contains_each_id_once_with_the_expected_widths_and_verdicts() -> Outcome {
    let corpus: Corpus = serde_json::from_str(CORPUS)?;
    let [group] = corpus.test_groups;

    assert_eq!(corpus.algorithm, "AEGIS256");
    assert_eq!(corpus.number_of_tests, EXPECTED_VECTORS);
    assert_eq!(
        (group.key_size, group.iv_size, group.tag_size),
        (256, 256, 128)
    );
    assert_eq!(group.tests.len(), EXPECTED_VECTORS);

    for (id, vector) in (1..=EXPECTED_VECTORS).zip(&group.tests) {
        assert_eq!(vector.tc_id, id);
    }

    let (valid, invalid): (Vec<_>, Vec<_>) = group
        .tests
        .into_iter()
        .partition(|vector| vector.result == Verdict::Valid);

    assert_eq!(valid.len(), EXPECTED_VALID);
    assert_eq!(invalid.len(), EXPECTED_INVALID);

    Ok(())
}

// ============================================================================
// encrypt
// ============================================================================

#[test]
fn test_encrypt_matches_each_valid_ciphertext_and_tag() -> Outcome {
    let cipher = Aegis256::new()?;
    let [group] = serde_json::from_str::<Corpus>(CORPUS)?.test_groups;

    for vector in group.tests.iter().filter(|v| v.result == Verdict::Valid) {
        let key_bytes = array(vector.key)?;
        let key = Key::new(&key_bytes);
        let nonce = Nonce::new(array(vector.iv)?);
        let aad = bytes(vector.aad)?;
        let mut data = bytes(vector.msg)?;
        let mut tag = Tag::default();

        cipher.encrypt(&key, &nonce, &aad, &mut data, &mut tag)?;

        assert_eq!(data, bytes(vector.ct)?, "tcId {}", vector.tc_id);
        assert_eq!(tag.as_array(), &array(vector.tag)?, "tcId {}", vector.tc_id);
    }

    Ok(())
}

// ============================================================================
// decrypt
// ============================================================================

#[test]
fn test_decrypt_refuses_every_invalid_record_and_clears_the_destination() -> Outcome {
    let cipher = Aegis256::new()?;
    let [group] = serde_json::from_str::<Corpus>(CORPUS)?.test_groups;

    for vector in group.tests.iter().filter(|v| v.result == Verdict::Invalid) {
        let key_bytes = array(vector.key)?;
        let key = Key::new(&key_bytes);
        let nonce = Nonce::new(array(vector.iv)?);
        let aad = bytes(vector.aad)?;
        let mut data = bytes(vector.ct)?;
        let tag = Tag::new(array(vector.tag)?);
        let empty = vec![0; data.len()];

        assert!(data.is_empty() || data != empty, "tcId {}", vector.tc_id);

        let refused = cipher.decrypt(&key, &nonce, &aad, &mut data, &tag);

        assert_eq!(
            refused,
            Err(DecryptError::AuthenticationFailed),
            "tcId {}",
            vector.tc_id
        );
        assert_eq!(data, empty, "tcId {}", vector.tc_id);
    }

    Ok(())
}

#[test]
fn test_decrypt_recovers_each_valid_message() -> Outcome {
    let cipher = Aegis256::new()?;
    let [group] = serde_json::from_str::<Corpus>(CORPUS)?.test_groups;

    for vector in group.tests.iter().filter(|v| v.result == Verdict::Valid) {
        let key_bytes = array(vector.key)?;
        let key = Key::new(&key_bytes);
        let nonce = Nonce::new(array(vector.iv)?);
        let aad = bytes(vector.aad)?;
        let mut data = bytes(vector.ct)?;
        let tag = Tag::new(array(vector.tag)?);

        cipher.decrypt(&key, &nonce, &aad, &mut data, &tag)?;

        assert_eq!(data, bytes(vector.msg)?, "tcId {}", vector.tc_id);
    }

    Ok(())
}
