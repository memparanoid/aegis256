// Copyright (c) 2026 Federico Hoerth <memparanoid@gmail.com>
// SPDX-License-Identifier: MIT OR Apache-2.0
// See LICENSE-MIT and LICENSE-APACHE in the repository root.

use std::sync::mpsc::{RecvTimeoutError, channel};

use crate::concurrency::support::{Event, MissingWitness, observe, together};
use crate::support::Outcome;

// ============================================================================
// observe
// ============================================================================

#[test]
fn test_observe_refuses_a_missing_peer() {
    let (sender, events) = channel();

    drop(sender);

    let refused = observe(&events, Event::borrowed(&[1]));

    assert_eq!(
        refused,
        Err(MissingWitness::Receive(RecvTimeoutError::Disconnected))
    );
}

#[test]
fn test_observe_refuses_an_unexpected_phase_or_a_different_loan() -> Outcome {
    let mut lanes = [0x51; 6];
    let (left, right) = lanes.split_at_mut(3);
    let (prefix, _) = left.split_at(2);

    for (event, expected) in [
        (Event::checked(left), Event::borrowed(left)),
        (Event::borrowed(left), Event::checked(left)),
        (Event::borrowed(right), Event::borrowed(left)),
        (Event::checked(prefix), Event::checked(left)),
    ] {
        let (sender, events) = channel();

        sender.send(event)?;

        let refused = observe(&events, expected);

        assert_eq!(refused, Err(MissingWitness::Unexpected(event)));
    }

    Ok(())
}

#[test]
fn test_observe_accepts_the_exact_loan_in_order() -> Outcome {
    let data = [0x63; 3];
    let address = data.as_ptr().addr();
    let (sender, events) = channel();

    sender.send(Event::Borrowed { address, len: 3 })?;
    sender.send(Event::Checked { address, len: 3 })?;

    assert_eq!(observe(&events, Event::borrowed(&data)), Ok(()));
    assert_eq!(observe(&events, Event::checked(&data)), Ok(()));

    Ok(())
}

// ============================================================================
// together
// ============================================================================

#[test]
fn test_together_runs_each_operation_once_on_its_own_worker_and_range() {
    let mut lanes = [1, 2, 3, 4, 5];
    let (left, right) = lanes.split_at_mut(2);
    let caller = std::thread::current().id();

    together(
        left,
        right,
        |data| {
            assert_ne!(std::thread::current().id(), caller);
            assert_eq!(data, [1, 2]);

            data.fill(6);
        },
        |data| {
            assert_eq!(std::thread::current().id(), caller);
            assert_eq!(data, [3, 4, 5]);

            data.fill(7);
        },
    );

    assert_eq!(lanes, [6, 6, 7, 7, 7]);
}
