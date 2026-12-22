// Copyright (c) 2026 Federico Hoerth <memparanoid@gmail.com>
// SPDX-License-Identifier: MIT OR Apache-2.0
// See LICENSE-MIT and LICENSE-APACHE in the repository root.

mod support;

mod allocations;
mod buffers;
mod concurrency;

#[path = "concurrency/support/tests.rs"]
mod concurrency_support_tests;

#[path = "support/tests.rs"]
mod support_tests;
