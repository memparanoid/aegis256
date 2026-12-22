// Copyright (c) 2026 Federico Hoerth <memparanoid@gmail.com>
// SPDX-License-Identifier: MIT OR Apache-2.0
// See LICENSE-MIT and LICENSE-APACHE in the repository root.

use aegis256::{Aegis256, Key, Nonce, Tag};

// ============================================================================
// Send and Sync
// ============================================================================

#[test]
fn test_the_cipher_and_inputs_can_cross_threads_within_the_key_borrow() {
    fn share<T: Send + Sync>() {}

    share::<Aegis256>();
    share::<Key<'_>>();
    share::<Nonce>();
    share::<Tag>();
}
