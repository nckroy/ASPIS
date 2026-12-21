// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What the fuzzer's programs tell a kernel in fuzz mode, through the test
//! trap's REPORT: one of these words in x0, and its argument in x1.
//!
//! The kernel's fuzz mode (`kernel/src/testing/fuzz.rs`) includes this file
//! itself, so both sides have one set of numbers while the kernel depends
//! on no crate of the fuzzer's. So it holds constants and nothing else.
//!
//! The supervisor may send any of them. An executor may send
//! [`AUDIT_ON`] and [`AUDIT_OFF`], and nothing else.

/// The run starts. x1 is its seed.
pub const SEED: u64 = 0x5a00;
/// x1 is the audit spacing: every how many of its own calls an executor
/// has audited.
pub const SPACING: u64 = 0x5a01;
/// The next program starts. x1 is its index.
pub const BEGIN: u64 = 0x5a02;
/// The thread whose capability is at address x1 is an executor of this
/// program.
pub const EXECUTOR: u64 = 0x5a03;
/// Every preemption point finds an interrupt waiting while x1 isn't 0.
pub const FORCE_PREEMPT: u64 = 0x5a04;
/// The executors have ended. None is registered any more, and nothing is
/// forced.
pub const EXECUTORS_DONE: u64 = 0x5a05;
/// Audit every object now; the fuller audit if x1 isn't 0.
pub const AUDIT: u64 = 0x5a06;
/// The program ended, its objects gone.
pub const END: u64 = 0x5a07;
/// Up to 8 octets of text, in x1, little-endian, for the next
/// [`PRINT`], [`FINDING`] or [`BROKEN`]. Zero octets aren't text.
pub const TEXT: u64 = 0x5a08;
/// Prints the text sent.
pub const PRINT: u64 = 0x5a09;
/// The text sent describes a bug of the kernel's: the kernel panics with
/// it.
pub const FINDING: u64 = 0x5a0a;
/// The text sent says why the fuzzer itself can't go on: the kernel panics
/// with it, and the run is no finding.
pub const BROKEN: u64 = 0x5a0b;
/// The run is over, with no finding.
pub const DONE: u64 = 0x5a0c;
/// The calling executor's next calls are audited, until [`AUDIT_OFF`].
pub const AUDIT_ON: u64 = 0x5a0d;
/// They no longer are.
pub const AUDIT_OFF: u64 = 0x5a0e;
