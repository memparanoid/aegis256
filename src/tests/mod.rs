// Copyright (c) 2026 Federico Hoerth <memparanoid@gmail.com>
// SPDX-License-Identifier: MIT OR Apache-2.0
// See LICENSE-MIT and LICENSE-APACHE in the repository root.

mod support;

#[cfg(all(feature = "constant-time", target_os = "linux", target_env = "gnu"))]
mod constant_time;

#[cfg(all(
    target_os = "linux",
    any(
        target_arch = "x86_64",
        all(target_arch = "aarch64", target_endian = "little")
    )
))]
mod pmu;

#[cfg(any(
    target_arch = "x86_64",
    all(target_arch = "aarch64", target_endian = "little")
))]
mod timing;

mod concurrency;
mod errors;
mod rfc;
mod sodium;
mod structs;
mod wycheproof;

pub(crate) use support::observer::after_absorb;
