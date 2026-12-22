// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! How a program calls a global method: with exactly one thing wrong.
//!
//! Fifteen methods change the whole machine, or can't be undone before the
//! next boot ([`Class::Global`](crate::rows::Class)). The supervisor makes
//! the few legal calls itself. A program's octets can ask for these methods
//! too, so that their refusals are fuzzed, but the call must be refused, or
//! it could harm the supervisor. So the decoder gives the supervisor's own
//! legal value to every operand but one
//! ([`Choice::Good`](crate::program::Choice)), and breaks that one in a way
//! the kernel refuses whatever state the machine is in.
//!
//! That rules out naming anything in the pool. A random call may empty the
//! slot that was to be full, or move an address space to where an
//! eventcount was, and the global call would then be legal. So a break
//! names one of the few capabilities the supervisor keeps for this
//! ([`Own`]), in its own capability space.
//!
//! Each [`Break`] is written from the kernel's own checks, and
//! `tests/hostile.rs` runs those checks on the values it gives. One that
//! only might be refused has no place here: an MSI request's table of the
//! wrong kind is left out, because through GICv2m the kernel needs none.
//!
//! **Power control's two methods are only ever called on the wrong object**
//! (C72): a call on the right one that wasn't refused would end the run, and
//! what it found with it. The kernel's own tests give the right one a reason
//! that it refuses.

use crate::program::{Choice, Operand};
use crate::table::{Method, kind::*};

/// What the supervisor keeps to break a global call with. It makes each
/// once, from memory that is no arena's, and no program can reach them, so
/// they stay what they are.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Own {
    /// An eventcount: no operand of a global call takes one, and its slot
    /// is full.
    Eventcount,
    /// Untyped memory that is RAM, never a device's.
    Ram,
    /// A job that isn't the root job.
    Job,
}

impl Own {
    pub const ALL: [Own; 3] = [Own::Eventcount, Own::Ram, Own::Job];

    pub(crate) const fn wrap(n: u8) -> Own {
        Own::ALL[n as usize % Own::ALL.len()]
    }

    /// Its name in a dump.
    pub const fn name(self) -> &'static str {
        match self {
            Own::Eventcount => "own-eventcount",
            Own::Ram => "own-ram",
            Own::Job => "own-job",
        }
    }

    /// Its capability's kind.
    pub const fn kind(self) -> u16 {
        match self {
            Own::Eventcount => EVENTCOUNT,
            Own::Ram => UNTYPED,
            Own::Job => JOB,
        }
    }
}

/// A way to break one operand.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Break {
    /// A capability the method refuses there: of the wrong kind, or of the
    /// right kind and unfit. For a destination, a slot that is full.
    Names(Own),
    /// At least one of these bits set, which no field owns.
    Reserved(u64),
    /// A number from the first to the second, all of them out of range.
    Outside(u64, u64),
}

/// The breaks of a global method: the operand each breaks, by name, and
/// how. Empty for any other method.
pub fn breaks(m: &Method) -> &'static [(&'static str, Break)] {
    use Break::*;
    /// Not interrupt, device or power control, untyped memory, device memory,
    /// a job, an address space or the boot framebuffer.
    const WRONG: Break = Names(Own::Eventcount);
    const FULL: Break = Names(Own::Eventcount);
    match (m.interface, m.name) {
        (UNTYPED, "make_device_memory") => &[
            ("target", WRONG),
            // RAM.
            ("target", Names(Own::Ram)),
            ("size_bits", Outside(0, 11)),
            ("size_bits", Outside(48, u64::MAX)),
            ("destination", FULL),
        ],
        (DEVICE_MEMORY, "map") => &[
            ("target", WRONG),
            ("space", WRONG),
            // Not a page's address, and past the user half.
            ("address", Reserved(0xfff)),
            ("address", Outside(1 << 48, u64::MAX)),
            ("pages", Outside(0, 0)),
            ("pages", Outside(1 << 37, u64::MAX)),
            ("offset", Outside(1 << 36, u64::MAX)),
            ("rights", Reserved(!7)),
            // No read right, and write with execute.
            ("rights", Outside(0, 0)),
            ("rights", Outside(6, 7)),
            ("fetch_timeout", Outside((1 << 62) + 1, u64::MAX - 1)),
        ],
        (JOB, "give_device") => &[
            ("target", WRONG),
            ("device", WRONG),
            // RAM.
            ("device", Names(Own::Ram)),
            ("destination", FULL),
        ],
        (JOB, "give_root") => &[
            ("target", WRONG),
            // Not the root job.
            ("target", Names(Own::Job)),
            ("piece", WRONG),
        ],
        // The same call, which a job capability can make too, so the wrong
        // job is as wrong here as the wrong kind.
        (JOB_MEMORY, "give_root") => &[
            ("target", WRONG),
            ("target", Names(Own::Job)),
            ("piece", WRONG),
        ],
        (INTERRUPT_CONTROL, "get") => &[
            ("target", WRONG),
            // Private interrupts, the special numbers, and past 32 bits.
            ("intid", Outside(0, 31)),
            ("intid", Outside(1020, 8191)),
            ("intid", Reserved(!0xffff_ffff)),
            ("mode", Reserved(!0xff01)),
            ("destination", FULL),
        ],
        (INTERRUPT_CONTROL, "msi_alloc") => &[
            ("target", WRONG),
            ("requester", Reserved(!0xffff_ffff)),
            // No core, then one core and no vectors, then too many.
            ("count", Outside(0, 0xffff_ffff)),
            ("count", Outside(1 << 32, 1 << 32)),
            ("count", Outside(1 << 32 | 65, 1 << 32 | 0xffff_ffff)),
            // Cores past the eighth.
            ("count", Reserved(!0xff_ffff_ffff)),
            ("destination", FULL),
        ],
        (INTERRUPT_CONTROL, "its_setup") => &[("target", WRONG), ("memory", WRONG)],
        (BOOT_FRAMEBUFFER, "claim" | "retire") => &[("target", WRONG)],
        (DEVICE, "setup") => &[
            ("target", WRONG),
            ("memory", WRONG),
            // Too small for the stream table.
            ("memory", Names(Own::Ram)),
        ],
        (DEVICE, "make_device") => &[
            ("target", WRONG),
            ("requester", Reserved(!0xffff_ffff)),
            ("memory", WRONG),
            // Smaller than a device's least, and larger than its most.
            ("bits", Outside(0, 12)),
            ("bits", Outside(22, u64::MAX)),
            ("destination", FULL),
        ],
        (DEVICE, "narrow") => &[
            ("target", WRONG),
            ("first", Reserved(!0xffff_ffff)),
            ("last", Reserved(!0xffff_ffff)),
            // Past the good `last`, requester 8.
            ("first", Outside(9, 0xffff_ffff)),
            ("last", Outside(0, 7)),
            ("destination", FULL),
        ],
        (POWER, "system_off" | "system_reset") => &[
            ("target", WRONG),
            ("target", Names(Own::Ram)),
            ("target", Names(Own::Job)),
        ],
        _ => &[],
    }
}

impl Break {
    /// The operand `o`, broken this way. One that is broken already stays
    /// as it is.
    pub(crate) fn apply(self, o: Operand) -> Operand {
        let raw = match self {
            Break::Names(s) => {
                return Operand {
                    choice: Choice::Own,
                    pick: s as u8,
                    raw: 0,
                };
            }
            Break::Reserved(mask) if o.raw & mask != 0 => o.raw,
            Break::Reserved(mask) => o.raw | 1 << mask.trailing_zeros(),
            Break::Outside(lo, hi) if (lo..=hi).contains(&o.raw) => o.raw,
            Break::Outside(lo, hi) => match (hi - lo).checked_add(1) {
                Some(n) => lo + o.raw % n,
                None => o.raw,
            },
        };
        Operand {
            choice: Choice::Raw,
            pick: 0,
            raw,
        }
    }
}
