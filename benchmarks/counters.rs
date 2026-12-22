// Copyright (c) 2026 Federico Hoerth <memparanoid@gmail.com>
// SPDX-License-Identifier: MIT OR Apache-2.0
// See LICENSE-MIT and LICENSE-APACHE in the repository root.

use std::fs;
use std::hint::black_box;
use std::time::Duration;

use perf_event::events::{Dynamic, Hardware};
use perf_event::{Builder, Counter, Group};
use rustix::time::{ClockId, clock_gettime};

use crate::workload::{Meter, Operation, Outcome};

struct Energy {
    counter: Counter,
    joules_per_tick: f64,
}

impl Energy {
    fn open() -> Outcome<Self> {
        let cpus = fs::read_to_string("/sys/bus/event_source/devices/power/cpumask")?;
        let cpu = cpus.trim().parse::<usize>()?;

        let mut power = Dynamic::builder("power")?;
        power.event("energy-pkg")?;

        if power.unit()?.as_deref() != Some("Joules") {
            return Err("energy-pkg has no Joules unit".into());
        }

        let joules_per_tick = power.scale()?.ok_or("missing energy-pkg scale")?;

        if !joules_per_tick.is_finite() || joules_per_tick <= 0.0 {
            return Err("invalid energy-pkg scale".into());
        }

        let counter = Builder::new(power.build()?)
            .any_pid()
            .one_cpu(cpu)
            .include_kernel()
            .include_hv()
            .pinned(true)
            .enabled(true)
            .build()?;

        Ok(Self {
            counter,
            joules_per_tick,
        })
    }
}

#[derive(Default)]
struct Reading {
    cycles: u64,
    instructions: u64,
    enabled: Duration,
    running: Duration,
}

#[derive(Default)]
struct Totals {
    cpu: Duration,
    cycles: u64,
    instructions: u64,
    energy_ticks: u64,
}

impl Totals {
    fn add(
        &mut self,
        cpu: Duration,
        energy_ticks: u64,
        previous: &Reading,
        current: &Reading,
    ) -> Outcome {
        let enabled = current
            .enabled
            .checked_sub(previous.enabled)
            .ok_or("enabled time decreased")?;
        let running = current
            .running
            .checked_sub(previous.running)
            .ok_or("running time decreased")?;

        if enabled.is_zero() || enabled != running {
            return Err(
                format!("invalid PMU interval: enabled {enabled:?}, running {running:?}").into(),
            );
        }

        let cycles = current
            .cycles
            .checked_sub(previous.cycles)
            .ok_or("cycles decreased")?;
        let instructions = current
            .instructions
            .checked_sub(previous.instructions)
            .ok_or("instructions decreased")?;

        if cpu.is_zero() || cycles == 0 || instructions == 0 {
            return Err("a batch returned empty counters".into());
        }

        self.cpu += cpu;
        self.cycles += cycles;
        self.instructions += instructions;
        self.energy_ticks += energy_ticks;

        Ok(())
    }

    fn print(&self, label: &str, bytes: u64, messages: u64, energy: Option<&Energy>) -> Outcome {
        let cycles = self.cycles as f64;
        let instructions = self.instructions as f64;
        let cpu_ns = self.cpu.as_nanos();
        let joules = match energy {
            Some(energy) => {
                if self.energy_ticks == 0 {
                    return Err("energy-pkg did not advance over a sample".into());
                }

                let package_joules = self.energy_ticks as f64 * energy.joules_per_tick;

                format!("{:.6}", package_joules * 1_073_741_824.0 / bytes as f64)
            }
            None => String::new(),
        };

        println!(
            "{label},{messages},{cpu_ns},{},{},{:.6},{:.6},{:.6},{:.6},{joules}",
            self.cycles,
            self.instructions,
            cycles / bytes as f64,
            instructions / bytes as f64,
            instructions / cycles,
            cpu_ns as f64 / messages as f64,
        );

        Ok(())
    }
}

pub(crate) struct Start {
    cpu: Duration,
    energy_ticks: u64,
}

pub(crate) struct Counters {
    group: Group,
    cycles: Counter,
    instructions: Counter,
    energy: Option<Energy>,
    previous: Reading,
    encryption: Totals,
    decryption: Totals,
}

impl Counters {
    fn energy_ticks(&mut self) -> Outcome<u64> {
        match &mut self.energy {
            Some(energy) => Ok(energy.counter.read()?),
            None => Ok(0),
        }
    }

    fn read(&mut self) -> Outcome<Reading> {
        let data = self.group.read()?;

        Ok(Reading {
            cycles: data.get(&self.cycles).ok_or("missing cycles")?.value(),
            instructions: data
                .get(&self.instructions)
                .ok_or("missing instructions")?
                .value(),
            enabled: data.time_enabled().ok_or("missing enabled time")?,
            running: data.time_running().ok_or("missing running time")?,
        })
    }
}

impl Counters {
    pub(crate) fn open() -> Outcome<Self> {
        let mut group = Group::new()?;

        let cycles = group.add(&Builder::new(Hardware::CPU_CYCLES))?;
        let instructions = group.add(&Builder::new(Hardware::INSTRUCTIONS))?;

        let energy = match Energy::open() {
            Ok(energy) => Some(energy),
            Err(cause) => {
                eprintln!("Package energy unavailable: {cause}");

                None
            }
        };

        Ok(Self {
            group,
            cycles,
            instructions,
            energy,
            previous: Reading::default(),
            encryption: Totals::default(),
            decryption: Totals::default(),
        })
    }

    pub(crate) fn check(&mut self) -> Outcome {
        for (operation, count) in [(Operation::Encrypt, 4096), (Operation::Decrypt, 1_048_576)] {
            let start = self.start()?;

            for number in 0..black_box(count) {
                black_box(number);
            }

            self.stop(operation, start)?;
        }

        let short = &self.encryption;
        let long = &self.decryption;

        if long.instructions <= short.instructions
            || long.cycles <= short.cycles
            || long.cpu <= short.cpu
        {
            return Err("the longer control loop did not register more work".into());
        }

        self.clear();

        Ok(())
    }

    pub(crate) fn clear(&mut self) {
        self.encryption = Totals::default();
        self.decryption = Totals::default();
    }

    pub(crate) fn report(
        &self,
        provider: &str,
        size: usize,
        sample: usize,
        messages: u64,
    ) -> Outcome {
        let bytes = messages * size as u64;

        for (operation, totals) in [("encrypt", &self.encryption), ("decrypt", &self.decryption)] {
            let label = format!("{provider},{operation},{size},{sample}");

            totals.print(&label, bytes, messages, self.energy.as_ref())?;
        }

        Ok(())
    }
}

impl Meter for Counters {
    type Start = Start;

    fn start(&mut self) -> Outcome<Start> {
        let energy_ticks = self.energy_ticks()?;

        self.group.enable()?;

        let cpu = clock_gettime(ClockId::ThreadCPUTime).try_into()?;

        Ok(Start { cpu, energy_ticks })
    }

    fn stop(&mut self, operation: Operation, start: Start) -> Outcome {
        let end = clock_gettime(ClockId::ThreadCPUTime);

        self.group.disable()?;

        let energy_ticks = self
            .energy_ticks()?
            .checked_sub(start.energy_ticks)
            .ok_or("energy decreased")?;
        let cpu = Duration::try_from(end)?
            .checked_sub(start.cpu)
            .ok_or("thread CPU time decreased")?;
        let current = self.read()?;
        let totals = match operation {
            Operation::Encrypt => &mut self.encryption,
            Operation::Decrypt => &mut self.decryption,
        };

        totals.add(cpu, energy_ticks, &self.previous, &current)?;
        self.previous = current;

        Ok(())
    }
}
