// Copyright (c) 2026 Federico Hoerth <memparanoid@gmail.com>
// SPDX-License-Identifier: MIT OR Apache-2.0
// See LICENSE-MIT and LICENSE-APACHE in the repository root.

use crate::{Aegis256, DecryptError, Key, Nonce, Tag};

use crate::tests::support::{Outcome, array, bytes};

const KEY: &str = "1001000000000000000000000000000000000000000000000000000000000000";
const NONCE: &str = "1000020000000000000000000000000000000000000000000000000000000000";

struct Encryption {
    aad: &'static str,
    message: &'static str,
    ciphertext: &'static str,
    tag: &'static str,
}

const ENCRYPTIONS: [Encryption; 5] = [
    Encryption {
        aad: "",
        message: "00000000000000000000000000000000",
        ciphertext: "754fc3d8c973246dcc6d741412a4b236",
        tag: "3fe91994768b332ed7f570a19ec5896e",
    },
    Encryption {
        aad: "",
        message: "",
        ciphertext: "",
        tag: "e3def978a0f054afd1e761d7553afba3",
    },
    Encryption {
        aad: "0001020304050607",
        message: "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
        ciphertext: "f373079ed84b2709faee373584585d60accd191db310ef5d8b11833df9dec711",
        tag: "8d86f91ee606e9ff26a01b64ccbdd91d",
    },
    Encryption {
        aad: "0001020304050607",
        message: "000102030405060708090a0b0c0d",
        ciphertext: "f373079ed84b2709faee37358458",
        tag: "c60b9c2d33ceb058f96e6dd03c215652",
    },
    Encryption {
        aad: "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20212223242526272829",
        message: "101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f3031323334353637",
        ciphertext: "57754a7d09963e7c787583a2e7b859bb24fa1e04d49fd550b2511a358e3bca252a9b1b8b30cc4a67",
        tag: "ab8a7d53fd0e98d727accca94925e128",
    },
];

// ============================================================================
// update
// ============================================================================

#[cfg(any(
    target_arch = "x86_64",
    all(target_arch = "aarch64", target_endian = "little")
))]
#[test]
fn test_update_matches_rfc_10032_appendix_a3_1() -> Outcome {
    let aes = crate::arch::Aes::detect()?;

    let mut state = [
        0x1fa1207ed76c86f2c4bb40e8b395b43e_u128.to_be_bytes(),
        0xb44c375e6c1e1978db64bcd12e9e332f_u128.to_be_bytes(),
        0x0dab84bfa9f0226432ff630f233d4e5b_u128.to_be_bytes(),
        0xd7ef65c9b93e8ee60c75161407b066e7_u128.to_be_bytes(),
        0xa760bb3da073fbd92bdc24734b1f56fb_u128.to_be_bytes(),
        0xa828a18d6a964497ac6e7e53c5f55c73_u128.to_be_bytes(),
    ];
    let message = 0xb165617ed04ab738afb2612c6d18a1ec_u128.to_be_bytes();
    let expected = [
        0xe6bc643bae82dfa3d991b1b323839dcd_u128.to_be_bytes(),
        0x648578232ba0f2f0a3677f617dc052c3_u128.to_be_bytes(),
        0xea788e0e572044a46059212dd007a789_u128.to_be_bytes(),
        0x2f1498ae19b80da13fba698f088a8590_u128.to_be_bytes(),
        0xa54c2ee95e8c2a2c3dae2ec743ae6b86_u128.to_be_bytes(),
        0xa3240fceb68e32d5d114df1b5363ab67_u128.to_be_bytes(),
    ];

    aes.update_vector(&mut state, &message);

    assert_eq!(state, expected);

    Ok(())
}

// ============================================================================
// encrypt
// ============================================================================

#[test]
fn test_encrypt_matches_rfc_10032_appendix_a3() -> Outcome {
    let cipher = Aegis256::new()?;
    let key_bytes = array(KEY)?;
    let key = Key::new(&key_bytes);
    let nonce = Nonce::new(array(NONCE)?);

    for vector in ENCRYPTIONS {
        let mut data = bytes(vector.message)?;
        let mut tag = Tag::default();

        cipher.encrypt(&key, &nonce, &bytes(vector.aad)?, &mut data, &mut tag)?;

        assert_eq!(data, bytes(vector.ciphertext)?);
        assert_eq!(tag.as_array(), &array(vector.tag)?);
    }

    Ok(())
}

// ============================================================================
// decrypt
// ============================================================================

#[test]
fn test_decrypt_rejects_rfc_10032_vectors_six_through_nine() -> Outcome {
    let cipher = Aegis256::new()?;

    for (key, nonce, aad, ciphertext, tag) in [
        (
            NONCE,
            KEY,
            "0001020304050607",
            "f373079ed84b2709faee37358458",
            "c60b9c2d33ceb058f96e6dd03c215652",
        ),
        (
            KEY,
            NONCE,
            "0001020304050607",
            "f373079ed84b2709faee37358459",
            "c60b9c2d33ceb058f96e6dd03c215652",
        ),
        (
            KEY,
            NONCE,
            "0001020304050608",
            "f373079ed84b2709faee37358458",
            "c60b9c2d33ceb058f96e6dd03c215652",
        ),
        (
            KEY,
            NONCE,
            "0001020304050607",
            "f373079ed84b2709faee37358458",
            "c60b9c2d33ceb058f96e6dd03c215653",
        ),
    ] {
        let key_bytes = array(key)?;
        let key = Key::new(&key_bytes);
        let nonce = Nonce::new(array(nonce)?);
        let tag = Tag::new(array(tag)?);
        let mut data = bytes(ciphertext)?;

        assert_ne!(data, [0; 14]);

        let refused = cipher.decrypt(&key, &nonce, &bytes(aad)?, &mut data, &tag);

        assert_eq!(refused, Err(DecryptError::AuthenticationFailed));
        assert_eq!(data, [0; 14]);
    }

    Ok(())
}

#[test]
fn test_decrypt_checks_every_tag_bit_and_clears_the_whole_message() -> Outcome {
    let cipher = Aegis256::new()?;
    let key_bytes = array(KEY)?;
    let key = Key::new(&key_bytes);
    let nonce = Nonce::new(array(NONCE)?);

    let [_, _, _, _, vector] = ENCRYPTIONS;
    let aad = bytes(vector.aad)?;
    let ciphertext = array::<40>(vector.ciphertext)?;
    let tag = u128::from_be_bytes(array(vector.tag)?);

    for bit in 0..u128::BITS {
        let mut data = ciphertext;
        let changed = Tag::new((tag ^ (1_u128 << bit)).to_be_bytes());

        assert_ne!(data, [0; 40]);

        let refused = cipher.decrypt(&key, &nonce, &aad, &mut data, &changed);

        assert_eq!(
            refused,
            Err(DecryptError::AuthenticationFailed),
            "bit {bit}"
        );
        assert_eq!(data, [0; 40], "bit {bit}");
    }

    let mut data = ciphertext;

    cipher.decrypt(&key, &nonce, &aad, &mut data, &Tag::new(tag.to_be_bytes()))?;

    assert_eq!(data, array::<40>(vector.message)?);

    Ok(())
}

#[test]
fn test_decrypt_reads_the_published_ciphertexts() -> Outcome {
    let cipher = Aegis256::new()?;
    let key_bytes = array(KEY)?;
    let key = Key::new(&key_bytes);
    let nonce = Nonce::new(array(NONCE)?);

    for vector in ENCRYPTIONS {
        let mut data = bytes(vector.ciphertext)?;
        let tag = Tag::new(array(vector.tag)?);

        cipher.decrypt(&key, &nonce, &bytes(vector.aad)?, &mut data, &tag)?;

        assert_eq!(data, bytes(vector.message)?);
    }

    Ok(())
}
