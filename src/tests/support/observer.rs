// Copyright (c) 2026 Federico Hoerth <memparanoid@gmail.com>
// SPDX-License-Identifier: MIT OR Apache-2.0
// See LICENSE-MIT and LICENSE-APACHE in the repository root.

use std::cell::RefCell;
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender, channel};
use std::thread;
use std::time::Duration;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Window {
    EncryptAfterAbsorb,
    DecryptAfterAbsorb,
}

#[derive(Debug, Eq, PartialEq)]
pub(crate) enum MissingWitness {
    Arrival(RecvTimeoutError),
    WrongWindow(Window),
    Repeated(Window),
    PrematureReturn,
    WorkerPanicked,
}

struct Observer {
    arrival: Sender<Window>,
    release: Receiver<()>,
    repeated: Option<Window>,
    paused: bool,
}

impl Observer {
    fn at(&mut self, window: Window) {
        if self.paused {
            self.repeated = Some(window);

            return;
        }

        self.paused = true;

        self.arrival
            .send(window)
            .expect("the observing thread should be waiting for the window");
        self.release
            .recv_timeout(Duration::from_secs(30))
            .expect("the peer should finish before releasing the paused operation");
    }
}

std::thread_local! {
    static OBSERVER: RefCell<Option<Observer>> = const { RefCell::new(None) };
}

pub(crate) fn after_absorb<const DECRYPT: bool>() {
    OBSERVER.with_borrow_mut(|observer| {
        if let Some(observer) = observer {
            observer.at(if DECRYPT {
                Window::DecryptAfterAbsorb
            } else {
                Window::EncryptAfterAbsorb
            });
        }
    });
}

/// The peer must finish before the worker leaves its first observed window.
pub(crate) fn while_paused(
    expected: Window,
    operation: impl FnOnce() + Send,
    peer: impl FnOnce(),
) -> Result<(), MissingWitness> {
    let (arrival, window) = channel();
    let (release, resume) = channel();

    thread::scope(move |scope| {
        let worker = scope.spawn(move || {
            OBSERVER.set(Some(Observer {
                arrival,
                release: resume,
                repeated: None,
                paused: false,
            }));

            operation();

            let observer = OBSERVER
                .take()
                .expect("the worker should retain its observer until the operation returns");

            observer.repeated
        });

        let observed = window.recv_timeout(Duration::from_secs(30));

        if observed == Ok(expected) {
            peer();
        }

        let release_attempt = release.send(());
        let repeated = worker.join().map_err(|_| MissingWitness::WorkerPanicked)?;
        let observed = observed.map_err(MissingWitness::Arrival)?;

        if observed != expected {
            return Err(MissingWitness::WrongWindow(observed));
        }

        release_attempt.map_err(|_| MissingWitness::PrematureReturn)?;

        if let Some(window) = repeated {
            return Err(MissingWitness::Repeated(window));
        }

        Ok(())
    })
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
    use std::sync::mpsc::RecvTimeoutError;

    use super::{MissingWitness, Window, after_absorb, while_paused};

    // ============================================================================
    // while_paused
    // ============================================================================

    #[test]
    fn test_while_paused_refuses_an_operation_that_never_reaches_the_window() {
        let refused = while_paused(
            Window::EncryptAfterAbsorb,
            || {},
            || panic!("the peer ran without an arrival"),
        );

        assert_eq!(
            refused,
            Err(MissingWitness::Arrival(RecvTimeoutError::Disconnected))
        );
    }

    #[test]
    fn test_while_paused_refuses_the_wrong_direction() {
        let refused = while_paused(Window::EncryptAfterAbsorb, after_absorb::<true>, || {
            panic!("the peer ran during a different operation")
        });

        assert_eq!(
            refused,
            Err(MissingWitness::WrongWindow(Window::DecryptAfterAbsorb))
        );
    }

    #[test]
    fn test_while_paused_refuses_a_repeated_window() {
        let refused = while_paused(
            Window::DecryptAfterAbsorb,
            || {
                after_absorb::<true>();
                after_absorb::<true>();
            },
            || {},
        );

        assert_eq!(
            refused,
            Err(MissingWitness::Repeated(Window::DecryptAfterAbsorb))
        );
    }

    #[test]
    fn test_while_paused_keeps_the_worker_in_the_window_until_the_peer_finishes() {
        let phase = AtomicUsize::new(0);

        let observation_attempt = while_paused(
            Window::EncryptAfterAbsorb,
            || {
                assert_eq!(phase.fetch_add(1, SeqCst), 0);
                after_absorb::<false>();
                assert_eq!(phase.fetch_add(1, SeqCst), 2);
            },
            || {
                assert_eq!(phase.fetch_add(1, SeqCst), 1);

                after_absorb::<true>();
            },
        );

        assert_eq!(observation_attempt, Ok(()));
        assert_eq!(phase.load(SeqCst), 3);
    }
}
