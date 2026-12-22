// Copyright (c) 2026 Federico Hoerth <memparanoid@gmail.com>
// SPDX-License-Identifier: MIT OR Apache-2.0
// See LICENSE-MIT and LICENSE-APACHE in the repository root.

mod gcm;
mod workload;

use std::time::{Duration, Instant};

use criterion::{BenchmarkId, Criterion, SamplingMode, Throughput};

use gcm::{AwsLc, Ring};
use workload::{Aegis, Cipher, Meter, Operation, Outcome, SIZES, Workload, generate_keys};

struct Timer {
    operation: Operation,
    elapsed: Duration,
}

impl Meter for Timer {
    type Start = Instant;

    fn start(&mut self) -> Outcome<Instant> {
        Ok(Instant::now())
    }

    fn stop(&mut self, operation: Operation, start: Instant) -> Outcome {
        let elapsed = start.elapsed();

        if self.operation == operation {
            self.elapsed += elapsed;
        }

        Ok(())
    }
}

fn benchmark<C: Cipher>(
    group: &mut criterion::BenchmarkGroup<'_, criterion::measurement::WallTime>,
    name: &str,
    size: usize,
    operation: Operation,
    workload: &mut Workload<C>,
) {
    group.bench_function(BenchmarkId::new(name, size), |bencher| {
        bencher.iter_custom(|iterations| {
            let mut timer = Timer {
                operation,
                elapsed: Duration::ZERO,
            };

            match workload.measure(size, iterations, &mut timer) {
                Ok(()) => timer.elapsed,
                Err(cause) => panic!("{name} failed for {size} bytes: {cause}"),
            }
        });
    });
}

fn main() -> Outcome {
    let mut criterion = Criterion::default()
        .warm_up_time(Duration::from_millis(350))
        .measurement_time(Duration::from_secs(1))
        .sample_size(30)
        .configure_from_args();

    let mut keys = [[0; 32]; 3];
    generate_keys(&mut keys)?;

    let [aegis_key, aws_key, ring_key] = &keys;
    let mut aegis = Workload::new(Aegis::new(aegis_key)?);
    let mut aws = Workload::new(AwsLc::new(aws_key)?);
    let mut ring = Workload::new(Ring::new(ring_key)?);

    for (operation, name) in [
        (Operation::Encrypt, "encrypt"),
        (Operation::Decrypt, "decrypt"),
    ] {
        let mut group = criterion.benchmark_group(name);
        group.sampling_mode(SamplingMode::Flat);

        for size in SIZES {
            group.throughput(Throughput::Bytes(size as u64));

            benchmark(&mut group, "aegis256", size, operation, &mut aegis);
            benchmark(&mut group, "aws-lc", size, operation, &mut aws);
            benchmark(&mut group, "ring", size, operation, &mut ring);
        }

        group.finish();
    }

    criterion.final_summary();

    Ok(())
}
