# Authenticated encryption benchmarks

Run from the repository root with a CPU that supports AEGIS-256.

```sh
cargo bench --manifest-path benchmarks/Cargo.toml --locked --bench aead
```

To select just the 16 KiB encryption cases, append `-- 'encrypt/.*/16384$'`.
Criterion stores the estimates in `benchmarks/target/criterion/`.

On Linux, `taskset --cpu-list 5` before the command restricts the process
to logical CPU 5. Choose an available CPU on your host. Other tasks may
still run on that CPU or on its sibling.

## Method

Criterion reports time per message and throughput in payload bytes.
Each iteration processes one message in place with five bytes of associated
data and a detached 16-byte tag. The Rust AEGIS-256 implementation uses
32-byte nonces. AWS-LC and ring use 12-byte nonces for AES-256-GCM.

Each provider reuses a key for the run and advances a separate nonce
counter across warmup, sizes and measurements. Key setup, byte generation,
nonce preparation and allocation happen outside the timed loops. The loops
include traversal, provider API calls and tag handling.

Each batch holds up to 256 KiB of payload. Encryption and authenticated
decryption always run in that order. Only the selected direction contributes
to the reported duration. A failed operation, an entirely unchanged batch
after encryption or a plaintext mismatch aborts the run.

These are single-threaded primitive measurements with reusable buffers.
They exclude TLS framing, network I/O and handshake costs.

## Linux CPU counters

Run the same message loops with thread CPU time and hardware counters.
Choose a logical CPU that the current process can use.

```sh
taskset --cpu-list 5 \
  cargo run --release --locked \
  --manifest-path benchmarks/Cargo.toml \
  --example cpu
```

The example checks two control loops before printing CSV to stdout. For each
size it discards one warmup round and collects 30 samples per provider and
direction. Provider order rotates each round. Each sample processes as many
whole messages as fit in 4 MiB, across batches of up to 256 KiB.

- `cpu_ns_per_message` divides elapsed thread CPU time by message count.
  The thread clock counts user and kernel CPU time. Scheduling delays are
  excluded. Reading the clock adds a small cost per batch.
- The perf group counts user-space cycles and retired instructions on the
  calling thread. Its interval includes the clock reads. The run fails if
  either event is missing or the group ran for less time than it was enabled.
- The per-byte denominators count payload bytes only. IPC divides retired
  instructions by cycles. Compare CPU time or cycles for the same work
  before interpreting IPC.
- `package_j_per_gib` requires a single package and permission to read
  the Linux power PMU's `energy-pkg` event. It includes other activity on
  that package and the measurement boundaries. Short batches may be below
  the energy counter's update period. When unavailable, the column stays
  empty and stderr reports the cause.

Group the rows by provider, operation and payload size. Take the median
of each metric across the samples. A sample is a batch average, so its
percentiles describe variation between samples.
