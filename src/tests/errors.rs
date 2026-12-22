// Copyright (c) 2026 Federico Hoerth <memparanoid@gmail.com>
// SPDX-License-Identifier: MIT OR Apache-2.0
// See LICENSE-MIT and LICENSE-APACHE in the repository root.

use std::error::Error;
use std::string::ToString;

use crate::{DecryptError, LengthError, UnsupportedCpu};

// ============================================================================
// UnsupportedCpu
// ============================================================================

#[test]
fn test_unsupported_cpu_reports_unavailable_acceleration() {
    assert_eq!(
        UnsupportedCpu.to_string(),
        "AES acceleration is unavailable on this target"
    );
    assert!(UnsupportedCpu.source().is_none());
}

// ============================================================================
// LengthError
// ============================================================================

#[test]
fn test_length_error_identifies_the_input_and_limit() {
    for (cause, expected) in [
        (
            LengthError::AssociatedData { len: 9, limit: 8 },
            "associated data is 9 bytes long, exceeding the limit of 8",
        ),
        (
            LengthError::Message { len: 17, limit: 16 },
            "the message is 17 bytes long, exceeding the limit of 16",
        ),
    ] {
        assert_eq!(cause.to_string(), expected);
        assert!(cause.source().is_none());

        let refused = DecryptError::Length(cause);

        assert_eq!(refused.to_string(), expected);
        assert!(refused.source().is_none());
    }
}

// ============================================================================
// DecryptError
// ============================================================================

#[test]
fn test_authentication_failure_has_a_single_public_message() {
    assert_eq!(
        DecryptError::AuthenticationFailed.to_string(),
        "authentication failed"
    );
    assert!(DecryptError::AuthenticationFailed.source().is_none());
}
