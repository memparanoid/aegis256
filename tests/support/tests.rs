// Copyright (c) 2026 Federico Hoerth <memparanoid@gmail.com>
// SPDX-License-Identifier: MIT OR Apache-2.0
// See LICENSE-MIT and LICENSE-APACHE in the repository root.

use std::hint::black_box;

use crate::support::count_allocations;

// ============================================================================
// count_allocations
// ============================================================================

#[test]
fn test_count_allocations_distinguishes_heap_and_stack_on_the_same_thread() {
    let (heap, allocations) = count_allocations(|| black_box(Box::new([7_u8; 64])));

    assert_eq!(allocations, 1);
    assert_eq!(*heap, [7; 64]);

    let (stack, allocations) = count_allocations(|| black_box([3_u8; 64]));

    assert_eq!(allocations, 0);
    assert_eq!(stack, [3; 64]);
}
