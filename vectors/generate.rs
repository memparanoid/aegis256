// Copyright (c) 2026 Federico Hoerth <memparanoid@gmail.com>
// SPDX-License-Identifier: MIT OR Apache-2.0
// See LICENSE-MIT and LICENSE-APACHE in the repository root.

use std::error::Error;
use std::ffi::{CStr, c_char, c_int};
use std::fmt::Write;

type Outcome<T = ()> = Result<T, Box<dyn Error>>;

#[link(name = "sodium")]
unsafe extern "C" {
    fn sodium_init() -> c_int;
    fn sodium_version_string() -> *const c_char;
    fn crypto_hash_sha256(out: *mut u8, input: *const u8, len: u64) -> c_int;
    fn crypto_aead_aegis256_keybytes() -> usize;
    fn crypto_aead_aegis256_npubbytes() -> usize;
    fn crypto_aead_aegis256_abytes() -> usize;
    fn crypto_aead_aegis256_encrypt_detached(
        ciphertext: *mut u8,
        tag: *mut u8,
        tag_len: *mut u64,
        message: *const u8,
        message_len: u64,
        aad: *const u8,
        aad_len: u64,
        secret_nonce: *const u8,
        nonce: *const u8,
        key: *const u8,
    ) -> c_int;
}

fn initialize() -> Outcome {
    // SAFETY: the library owns its static, NUL-terminated version string.
    unsafe {
        if sodium_init() < 0 {
            return Err("libsodium initialization failed".into());
        }

        if CStr::from_ptr(sodium_version_string()) != c"1.0.20" {
            return Err("the reference version is libsodium 1.0.20".into());
        }

        if crypto_aead_aegis256_keybytes() != 32
            || crypto_aead_aegis256_npubbytes() != 32
            || crypto_aead_aegis256_abytes() != 32
        {
            return Err("unexpected AEGIS-256 dimensions".into());
        }
    }

    Ok(())
}

fn digest(input: &[u8]) -> Outcome<[u8; 32]> {
    let mut output = [0; 32];

    // SAFETY: SHA-256 writes 32 bytes into a disjoint array and reads only input.len() bytes.
    let status =
        unsafe { crypto_hash_sha256(output.as_mut_ptr(), input.as_ptr(), input.len() as u64) };

    if status != 0 {
        return Err("libsodium SHA-256 failed".into());
    }

    Ok(output)
}

fn hex(bytes: &[u8]) -> Outcome<String> {
    let mut text = String::new();

    for byte in bytes {
        write!(text, "{byte:02x}")?;
    }

    Ok(text)
}

fn encrypt(
    key: &[u8; 32],
    nonce: &[u8; 32],
    aad: &[u8],
    message: &[u8],
) -> Outcome<(Vec<u8>, [u8; 16])> {
    let mut ciphertext = vec![0; message.len()];
    let mut tag = [0_u8; 32];
    let mut length = 0;

    // SAFETY: outputs are disjoint and sized for the message and the full libsodium tag.
    // Both input lengths match their slices. AEGIS-256 takes no secret nonce.
    let status = unsafe {
        crypto_aead_aegis256_encrypt_detached(
            ciphertext.as_mut_ptr(),
            tag.as_mut_ptr(),
            &mut length,
            message.as_ptr(),
            message.len() as u64,
            aad.as_ptr(),
            aad.len() as u64,
            std::ptr::null(),
            nonce.as_ptr(),
            key.as_ptr(),
        )
    };

    if status != 0 || length != 32 {
        return Err("libsodium did not return a full AEGIS-256 tag".into());
    }

    // RFC 10032 section 4.9 defines the short tag as the XOR of the two halves.
    let (left, right) = tag.split_at(16);
    let mut short_tag = [0; 16];

    for (byte, (a, b)) in short_tag.iter_mut().zip(left.iter().zip(right)) {
        *byte = a ^ b;
    }

    Ok((ciphertext, short_tag))
}

fn check_reference() -> Outcome {
    assert_eq!(
        hex(&digest(b"abc")?)?,
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );

    let mut key = [0_u8; 32];
    let [first, second, ..] = &mut key;
    *first = 0x10;
    *second = 1;

    let mut nonce = [0_u8; 32];
    let [first, _, third, ..] = &mut nonce;
    *first = 0x10;
    *third = 2;

    for (aad, message, ciphertext, tag) in [
        (
            vec![],
            vec![0; 16],
            "754fc3d8c973246dcc6d741412a4b236",
            "3fe91994768b332ed7f570a19ec5896e",
        ),
        (vec![], vec![], "", "e3def978a0f054afd1e761d7553afba3"),
        (
            (0..8).collect(),
            (0..32).collect(),
            "f373079ed84b2709faee373584585d60accd191db310ef5d8b11833df9dec711",
            "8d86f91ee606e9ff26a01b64ccbdd91d",
        ),
        (
            (0..8).collect(),
            (0..14).collect(),
            "f373079ed84b2709faee37358458",
            "c60b9c2d33ceb058f96e6dd03c215652",
        ),
        (
            (0..42).collect(),
            (16..56).collect(),
            "57754a7d09963e7c787583a2e7b859bb24fa1e04d49fd550b2511a358e3bca252a9b1b8b30cc4a67",
            "ab8a7d53fd0e98d727accca94925e128",
        ),
    ] {
        let (actual, authentication) = encrypt(&key, &nonce, &aad, &message)?;

        assert_eq!(hex(&actual)?, ciphertext);
        assert_eq!(hex(&authentication)?, tag);
    }

    Ok(())
}

fn expand(label: &str, len: usize) -> Outcome<Vec<u8>> {
    let mut bytes = Vec::with_capacity(len);

    for block in 0..len.div_ceil(32) {
        bytes.extend_from_slice(&digest(format!("{label}/{block}").as_bytes())?);
    }

    bytes.truncate(len);

    Ok(bytes)
}

fn main() -> Outcome {
    initialize()?;
    check_reference()?;

    let mut rows = String::new();

    for size in (0..248).chain([1024, 4095, 4096, 4097, 16384, 65535, 65536, 65537]) {
        let mut row = Vec::new();

        for aad_len in (0..56).chain([127, 128, 129, 255, 256, 257, 1024, 4096]) {
            for sample in 0..2 {
                let prefix = format!("aegis256/v1/{size}/{aad_len}/{sample}");
                let key = digest(format!("{prefix}/key").as_bytes())?;
                let nonce = digest(format!("{prefix}/nonce").as_bytes())?;
                let aad = expand(&format!("{prefix}/aad"), aad_len)?;
                let message = expand(&format!("{prefix}/message"), size)?;

                let (ciphertext, tag) = encrypt(&key, &nonce, &aad, &message)?;

                row.extend_from_slice(&ciphertext);
                row.extend_from_slice(&tag);
            }
        }

        writeln!(rows, "{size} {}", hex(&digest(&row)?)?)?;
    }

    print!("{rows}");

    Ok(())
}
