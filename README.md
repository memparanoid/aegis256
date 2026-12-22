# aegis256

AEGIS-256 authenticated encryption in `no_std` Rust for x86-64 and
little-endian AArch64. Encrypt and decrypt in place with a detached
128-bit tag. The cipher retains no key or message state between calls.

This pre-release has not been independently audited.

## Usage

Supply a uniformly random 32-byte key. **Never encrypt twice with the
same key and nonce**, even with different associated data. Reserve a fresh
32-byte nonce across all users of that key, including after a restart.
The cipher does not allocate nonces or detect reuse.

```rust
use aegis256::{Aegis256, Key, Nonce, Tag};

fn example(
    key_bytes: &[u8; 32],
    nonce_bytes: [u8; 32],
) -> Result<(), Box<dyn std::error::Error>> {
    let cipher = Aegis256::new()?;
    let key = Key::new(key_bytes);
    let nonce = Nonce::new(nonce_bytes);
    let aad = b"message header";

    let mut data = *b"hello";
    let mut tag = Tag::default();

    cipher.encrypt(&key, &nonce, aad, &mut data, &mut tag)?;

    let received = Tag::new(*tag.as_array());

    cipher.decrypt(&key, &nonce, aad, &mut data, &received)?;

    assert_eq!(&data, b"hello");

    Ok(())
}
# example(&[0x42; 32], [0x17; 32])?;
# Ok::<(), Box<dyn std::error::Error>>(())
```

Transmit the nonce and the 16 bytes of `tag.as_array()` alongside the
ciphertext. The receiver supplies the same associated data. Encode
multiple associated fields unambiguously. The example uses `std` for
error reporting only.

- `Key` borrows its bytes. The caller owns and clears that storage.
- `encrypt` leaves data and tag unchanged on a length error.
- `decrypt` returns authenticated plaintext in the data slice on success.
  Every error clears the entire slice before returning. Read it only after
  checking the result.
- Concurrent calls can share a cipher and immutable inputs. Each call
  needs exclusive access to its output storage.
- The operations need no heap allocation. The crate makes no guarantee
  about register or stack copies left by the compiler.

## CPU support

`Aegis256::new()` checks for usable AES acceleration and returns
`UnsupportedCpu` when it cannot establish support. There is no software
fallback. A generic build can run on machines without AES and handle that
error. Globally enabling extra target features assumes that every host
running the binary supports them.

## Verification

Run `cargo test --locked --release` on a supported CPU. The tests include
[RFC 10032 Appendix A.3](https://www.rfc-editor.org/rfc/rfc10032.html#appendix-A.3),
472 Wycheproof records and 32,768 cases checked against digests generated
with libsodium. The eight libsodium tests each cover 32 message lengths.
See [vector provenance](https://github.com/memparanoid/aegis256/blob/main/vectors/PROVENANCE)
for the generator and pinned revision.

## Constant-time checks

CI runs Tinopla on Linux ARM64 and Metron and Memcheck on Linux x86-64.
All three checks passed locally on a SER8 with an AMD Ryzen 7 8745HS
running Linux x86-64.

Tinopla needs hardware counters for retired instructions and branches.
The [GitHub-hosted x86-64 runner we tested](https://github.com/memparanoid/aegis256/actions/runs/51171314161/job/158041597801)
allowed the perf event group to open but returned `ENOENT` for retired
instructions. The [ARM64 runner](https://github.com/memparanoid/aegis256/actions/runs/51174405568/job/158052334989)
provided both counters and passed the same test. CI fails if a required
counter is unavailable.

To reproduce the checks on your own CPU, clone
[`memparanoid/aegis256`](https://github.com/memparanoid/aegis256) and run
the following commands one at a time from the repository root. Use a quiet
machine with AES acceleration and run the release build natively.

```sh
# Linux with access to retired instruction and branch counters
cargo test --locked --release --lib tests::pmu:: -- --ignored --nocapture --test-threads=1

# x86-64 or AArch64 with access to the cycle or system counter
cargo test --locked --release --lib tests::timing:: -- --ignored --nocapture --test-threads=1
```

Tinopla compares two synthetic keys in both orders with a tolerance of one
event per counter. Metron compares a fixed key with varying synthetic keys
over one million samples per operation. Each checks its instrument against
deliberately unequal work. A successful run gives regression evidence for
that build, CPU and workload. It cannot prove constant-time execution.

The `constant-time` feature enables Memcheck instrumentation in Linux GNU
unit tests. It requires Valgrind and libclang. The [CI workflow](https://github.com/memparanoid/aegis256/blob/main/.github/workflows/ci.yml)
runs each case in its own process and checks the control separately.
To reproduce it locally, build the test binary with
`cargo test --locked --release --features constant-time --lib --no-run`
and follow the Memcheck job with the executable Cargo reports.

The CPU refusal tests require a machine or emulator without AES. Running
all ignored tests together gives incompatible machine requirements.

## Maintenance

`aegis256` is meant to stay small. Once the API settles, releases may be
months apart. We maintain the crate between releases, respond to issues
and run CI on pull requests and pushes to `main`.

## License

Licensed under MIT or Apache-2.0, at your option. The Wycheproof Authors
provide the Wycheproof vectors under Apache-2.0.
