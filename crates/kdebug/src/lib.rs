// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The kernel's debugging logic (ADR 0061), kept apart from the kernel so
//! it is tested on the host, as `ksched` and `kvm` are.
//!
//! - [`frames`]: the panic path's walk of the kernel's frame records, for
//!   a symbolized backtrace (ADR 0061, rule 2; kernel specification K68,
//!   "The panic symbol table").
//! - Hardware debug state (ADR 0061, rule 3; kernel specification K70):
//!   [`regs`], the debug registers' fields; [`compose`], a slot's value
//!   and control from a request, and [`compose::is_safe`]; [`counts`], the
//!   slot counts and when they are published; [`state`], a thread's state
//!   in its object, the lazy load and its invariant; [`step`], debug
//!   exceptions from EL0, spurious ones and the single-step table; and
//!   [`layout`], the debugger calls' words in the IPC buffer.
//!
//! [`frames`] runs in the kernel's panic path (ADR 0042, rule 7), and the
//! rest under the kernel lock on every return to EL0, so none of it
//! panics, allocates or takes a lock.

#![no_std]
#![forbid(unsafe_code)]
#![deny(
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::panic,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::unreachable
)]

pub mod compose;
pub mod counts;
pub mod frames;
pub mod layout;
pub mod regs;
pub mod state;
pub mod step;
