// Copyright (c) 2026 Federico Hoerth <memparanoid@gmail.com>
// SPDX-License-Identifier: MIT OR Apache-2.0
// See LICENSE-MIT and LICENSE-APACHE in the repository root.

use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender, channel};
use std::thread;
use std::time::Duration;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Event {
    Borrowed { address: usize, len: usize },
    Checked { address: usize, len: usize },
}

impl Event {
    pub(crate) fn borrowed(data: &[u8]) -> Self {
        Self::Borrowed {
            address: data.as_ptr().addr(),
            len: data.len(),
        }
    }

    pub(crate) fn checked(data: &[u8]) -> Self {
        Self::Checked {
            address: data.as_ptr().addr(),
            len: data.len(),
        }
    }
}

#[derive(Debug, Eq, PartialEq)]
pub(crate) enum MissingWitness {
    Receive(RecvTimeoutError),
    Unexpected(Event),
}

pub(crate) fn observe(events: &Receiver<Event>, expected: Event) -> Result<(), MissingWitness> {
    let event = events
        .recv_timeout(Duration::from_secs(30))
        .map_err(MissingWitness::Receive)?;

    if event != expected {
        return Err(MissingWitness::Unexpected(event));
    }

    Ok(())
}

fn hold(
    data: &mut [u8],
    peer: [Event; 2],
    outgoing: Sender<Event>,
    incoming: Receiver<Event>,
    operation: impl FnOnce(&mut [u8]),
) {
    let [borrowed, checked] = peer;

    outgoing
        .send(Event::borrowed(data))
        .expect("the peer should be waiting for this loan");
    assert_eq!(observe(&incoming, borrowed), Ok(()));

    operation(data);

    outgoing
        .send(Event::checked(data))
        .expect("the peer should be waiting for this result");
    assert_eq!(observe(&incoming, checked), Ok(()));
}

/// Both loans stay live through both checks. The operations inside may run serially.
pub(crate) fn together(
    left: &mut [u8],
    right: &mut [u8],
    on_left: impl FnOnce(&mut [u8]) + Send,
    on_right: impl FnOnce(&mut [u8]),
) {
    assert!(!left.is_empty() && !right.is_empty());

    let left_events = [Event::borrowed(left), Event::checked(left)];
    let right_events = [Event::borrowed(right), Event::checked(right)];

    let (to_right, from_left) = channel();
    let (to_left, from_right) = channel();

    thread::scope(|scope| {
        scope.spawn(move || hold(left, right_events, to_right, from_right, on_left));

        hold(right, left_events, to_left, from_left, on_right);
    });
}
