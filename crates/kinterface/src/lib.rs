// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The kernel interface library's logic, kept apart from its assembly and
//! its system calls so it is tested on the host (C17a; ADR 0059; kernel
//! specification, "The kernel interface library"):
//!
//! - [`status`]: the kernel's statuses as the library's return words
//!   (K30);
//! - [`kind`]: the private kind codes as the public kinds, ADR 0070's
//!   interface numbers, and back (K75);
//! - [`clock`]: the time conversions of `aspis.kernel.clock` (ADR 0051,
//!   rule 5; K19);
//! - [`copy`]: `cnode/copy_table`, the capability-table copy, built from
//!   the other CNode calls and untyped retype (K09).
//!
//! The library (`kernel-interface/`) runs this code at EL0, inside every
//! process. It holds no pointer statics and never panics: the library
//! links as a position-independent object with no relocations at all, so
//! a panic's location, a formatter or a vtable would fail its link check.
//! The lints below catch most of that at compile time.

#![no_std]
#![forbid(unsafe_code)]
#![cfg_attr(
    not(test),
    deny(
        clippy::indexing_slicing,
        clippy::arithmetic_side_effects,
        clippy::integer_division,
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::unreachable
    )
)]

pub mod clock;
pub mod copy;
pub mod kind;
pub mod status;
