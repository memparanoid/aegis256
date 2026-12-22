// Copyright (c) 2026 Federico Hoerth <memparanoid@gmail.com>
// SPDX-License-Identifier: MIT OR Apache-2.0
// See LICENSE-MIT and LICENSE-APACHE in the repository root.

use core::hint::black_box;

use tinopla::{Pmu, Tolerance};

use crate::Aegis256;

use crate::tests::support::Outcome;
use crate::tests::support::measurement::{Operation, Sample};

// ============================================================================
// Tinopla
// ============================================================================

#[test]
#[ignore = "Requires Linux perf access to user-space instructions and branches. Run in release."]
fn test_retired_counts_distinguish_the_control_for_each_operation() -> Outcome {
    let cipher = Aegis256::new()?;
    let mut pmu = Pmu::open(Tolerance::Relaxed {
        instructions: 1,
        branches: 1,
    })?;

    for operation in [Operation::Encrypt, Operation::Reject, Operation::Decrypt] {
        let mut setup = Sample::default();
        setup.prepare(&cipher, operation, 0, [0x32; 32]);

        let initial = pmu.measure(|| setup.measure(&cipher, operation))?;

        std::println!("{operation:?} first call: {initial:?}");

        let mut even = Sample::default();
        let mut odd = Sample::default();

        even.prepare(&cipher, operation, 1, [0x42; 32]);
        odd.prepare(&cipher, operation, 2, [0x73; 32]);

        let mut control =
            |sample: &Sample| pmu.measure(|| black_box(sample).control(&cipher, operation));

        let single = control(&even)?;
        let double = control(&odd)?;

        assert!(
            double.instructions() > single.instructions(),
            "{operation:?}: {single:?}, {double:?}"
        );
        assert!(!pmu.within_tolerance(single, double));

        for (sequence, first, second) in [(3, 0x42, 0x73), (5, 0x73, 0x42)] {
            let mut left = Sample::default();
            let mut right = Sample::default();

            left.prepare(&cipher, operation, sequence, [first; 32]);
            right.prepare(&cipher, operation, sequence + 1, [second; 32]);

            let mut count =
                |sample: &Sample| pmu.measure(|| black_box(sample).measure(&cipher, operation));

            let before = count(&left)?;
            let after = count(&right)?;

            assert!(
                pmu.within_tolerance(before, after),
                "{operation:?}: {before:?}, {after:?}"
            );

            std::println!(
                "{operation:?} control: {single:?}, {double:?}, pair: {before:?}, {after:?}"
            );
        }
    }

    Ok(())
}
