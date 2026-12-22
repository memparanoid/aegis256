// Copyright (c) 2026 Federico Hoerth <memparanoid@gmail.com>
// SPDX-License-Identifier: MIT OR Apache-2.0
// See LICENSE-MIT and LICENSE-APACHE in the repository root.

use core::hint::black_box;

use sha2::{Digest, Sha256};

use redoubt_metron::{Class, THRESHOLD, Verdict, assess, assess_until_non_constant};

use crate::Aegis256;

use crate::tests::support::Outcome;
use crate::tests::support::measurement::{Operation, Sample};

/// Maximum samples allowed for the deliberately unequal control.
const CONTROL_CAP: usize = 10_000_000;
/// Sample budget for each full assessment, including both input classes.
const EXPECTED_MEASUREMENTS: usize = 1_000_000;

// ============================================================================
// Metron
// ============================================================================

#[test]
#[ignore = "Run alone in release on a native CPU with an accessible cycle counter."]
fn test_timing_distinguishes_the_control_for_each_operation() -> Outcome {
    let cipher = Aegis256::new()?;

    for operation in [Operation::Encrypt, Operation::Reject, Operation::Decrypt] {
        let mut sequence = 0_u64;
        let mut prepare = |class: Class, sample: &mut Sample| {
            let key = match class {
                Class::Fixed => [0x42; 32],
                Class::Random => Sha256::digest(sequence.to_be_bytes()).into(),
            };

            sample.prepare(&cipher, operation, sequence, key);
            sequence += 1;
        };

        let control = assess_until_non_constant(CONTROL_CAP, &mut prepare, &mut |sample| {
            black_box(sample).control(&cipher, operation);
        });

        assert!(
            matches!(control, Verdict::NonConstant { t, measurements }
                if t.is_finite() && t > THRESHOLD && (1..=CONTROL_CAP).contains(&measurements)),
            "{operation:?} control: {control:?}"
        );

        let measured = assess(EXPECTED_MEASUREMENTS, &mut prepare, &mut |sample| {
            black_box(sample).measure(&cipher, operation);
        });

        assert!(
            matches!(measured, Verdict::Constant { t, measurements: EXPECTED_MEASUREMENTS }
                if t.is_finite() && t <= THRESHOLD),
            "{operation:?}: {measured:?}"
        );

        std::println!("{operation:?}: {control:?}, {measured:?}");
    }

    Ok(())
}
