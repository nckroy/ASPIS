// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What a night's fuzzing must reach, over its seeds together (ADR 0068,
//! rule 11): every method made, and returned ok, and every kind of
//! fault arrived, but for the [`EXCEPTIONS`], each with its reason. A
//! night that falls short fails, though no seed found anything: the fuzzer
//! no longer tests what it claims to.
//!
//! The supervisor prints what it counted at the end of a boot, one line a
//! method and one a fault kind ([`FAULT_KINDS`]); `cargo xtask fuzz
//! kernel --coverage` adds up the seeds' lines and checks them. A method's
//! line counts the executors' calls and the supervisor's own: the legal
//! global calls, the pager's and memory server's answers, and its replies
//! to faults, which are most of `reply/reply`'s that return ok.

/// The fault kinds, by `aspis.kernel.fault/1`'s method numbers from 1, as
/// the supervisor's lines name them.
pub const FAULT_KINDS: [&str; 10] = [
    "capability",
    "unmapped",
    "page-unavailable",
    "page-deadline",
    "memory",
    "user-exception",
    "unknown-syscall",
    "timeout",
    "context-withdrawn",
    "debug",
];

/// The name of fault kind `method`, `aspis.kernel.fault/1`'s method
/// number.
pub fn fault_name(method: u16) -> Option<&'static str> {
    FAULT_KINDS
        .get(usize::from(method).checked_sub(1)?)
        .copied()
}

/// What an exception is let off.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Never {
    /// A method that no call makes: it needn't be made or return ok.
    Made,
    /// A method that is made, but needn't return ok.
    Ok,
    /// A fault kind that needn't arrive.
    Arrives,
}

/// A method, as `interface/name`, or a fault kind, that a night needn't
/// reach, and why.
#[derive(Clone, Copy, Debug)]
pub struct Exception {
    pub what: &'static str,
    pub never: Never,
    pub why: &'static str,
}

/// The short list of what a night needn't reach (module docs). A host
/// test checks that each names a method of the table or a fault kind.
pub const EXCEPTIONS: &[Exception] = &[
    Exception {
        what: "boot_framebuffer/adopt",
        never: Never::Made,
        why: "the library has no call for it until C24",
    },
    Exception {
        what: "boot_framebuffer/retire",
        never: Never::Made,
        why: "the library has no call for it until C24",
    },
    Exception {
        what: "boot_framebuffer/state",
        never: Never::Made,
        why: "the library has no call for it until C24",
    },
    Exception {
        what: "interrupt_control/msi_alloc",
        never: Never::Ok,
        why: "QEMU's SMMU translates for every requester, whose MSIs go through its device",
    },
    Exception {
        what: "power/system_off",
        never: Never::Ok,
        why: "a call that isn't refused ends the run",
    },
    Exception {
        what: "power/system_reset",
        never: Never::Ok,
        why: "a call that isn't refused ends the run",
    },
    Exception {
        what: "capability",
        never: Never::Arrives,
        why: "no code in the kernel raises it: only its name, encoder and tests exist",
    },
];

/// The exception for `what`, if it has one.
pub fn exception(what: &str) -> Option<&'static Exception> {
    EXCEPTIONS.iter().find(|e| e.what == what)
}
