// Copyright (c) 2026 Federico Hoerth <memparanoid@gmail.com>
// SPDX-License-Identifier: MIT OR Apache-2.0
// See LICENSE-MIT and LICENSE-APACHE in the repository root.

#[cfg(target_os = "linux")]
mod counters;
#[cfg(target_os = "linux")]
mod gcm;
#[cfg(target_os = "linux")]
mod workload;

#[cfg(target_os = "linux")]
fn main() -> workload::Outcome {
    use counters::Counters;
    use gcm::{AwsLc, Ring};
    use workload::{Aegis, SIZES, Workload, generate_keys};

    #[derive(Clone, Copy)]
    enum Provider {
        Aegis,
        AwsLc,
        Ring,
    }

    let mut keys = [[0; 32]; 3];
    generate_keys(&mut keys)?;

    let [aegis_key, aws_key, ring_key] = &keys;
    let mut aegis = Workload::new(Aegis::new(aegis_key)?);
    let mut aws = Workload::new(AwsLc::new(aws_key)?);
    let mut ring = Workload::new(Ring::new(ring_key)?);

    let mut counters = Counters::open()?;
    counters.check()?;

    println!(
        "provider,operation,bytes,sample,messages,cpu_ns,cycles,instructions,cycles_per_byte,instructions_per_byte,ipc,cpu_ns_per_message,package_j_per_gib"
    );

    for size in SIZES {
        let messages = (4 * 1024 * 1024 / size) as u64;

        for sample in 0..=30 {
            let mut order = [Provider::Aegis, Provider::AwsLc, Provider::Ring];
            order.rotate_left(sample % 3);

            for provider in order {
                counters.clear();

                let name = match provider {
                    Provider::Aegis => {
                        aegis.measure(size, messages, &mut counters)?;

                        "aegis256"
                    }
                    Provider::AwsLc => {
                        aws.measure(size, messages, &mut counters)?;

                        "aws-lc"
                    }
                    Provider::Ring => {
                        ring.measure(size, messages, &mut counters)?;

                        "ring"
                    }
                };

                if sample > 0 {
                    counters.report(name, size, sample, messages)?;
                }
            }
        }
    }

    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn main() -> Result<(), &'static str> {
    Err("the CPU benchmark requires Linux perf events")
}
