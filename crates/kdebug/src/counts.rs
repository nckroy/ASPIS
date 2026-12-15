// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! How many breakpoint and watchpoint slots a thread may use (kernel
//! specification K70, "Debugger access to threads and memory").
//!
//! Each core reads its counts from `ID_AA64DFR0_EL1` as it comes online
//! ([`implemented`]): `BRPs + 1` breakpoints and `WRPs + 1` watchpoints.
//! The counts every thread sees are published once, when every core is
//! up ([`published`]): the minimum over the online cores, capped at
//! [`MAX_BREAKPOINTS`] and [`MAX_WATCHPOINTS`], what a thread's state
//! holds. Before then they are 0, so a call made in the boot core's test
//! phase, before the secondary cores are up, finds no slot, and the counts
//! never drop after a thread has used a slot. seL4 compiles its counts in
//! per platform; ASPIS builds one kernel for several CPUs (ADR 0047,
//! rule 3).

use crate::regs::dfr0;

/// The most breakpoints a thread has: a thread's state holds six.
pub const MAX_BREAKPOINTS: u8 = 6;
/// The most watchpoints a thread has: a thread's state holds four.
pub const MAX_WATCHPOINTS: u8 = 4;

/// Slot counts.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Counts {
    pub breakpoints: u8,
    pub watchpoints: u8,
}

impl Counts {
    /// No slots: the counts before they are published.
    pub const NONE: Counts = Counts {
        breakpoints: 0,
        watchpoints: 0,
    };

    /// The smaller of each count.
    pub const fn min(self, other: Counts) -> Counts {
        Counts {
            breakpoints: if self.breakpoints < other.breakpoints {
                self.breakpoints
            } else {
                other.breakpoints
            },
            watchpoints: if self.watchpoints < other.watchpoints {
                self.watchpoints
            } else {
                other.watchpoints
            },
        }
    }

    /// The counts capped at what a thread's state holds.
    pub const fn capped(self) -> Counts {
        self.min(Counts {
            breakpoints: MAX_BREAKPOINTS,
            watchpoints: MAX_WATCHPOINTS,
        })
    }

    /// The counts as one word, for an atomic: breakpoints in bits 7:0,
    /// watchpoints in bits 15:8.
    pub const fn to_u16(self) -> u16 {
        u16::from_le_bytes([self.breakpoints, self.watchpoints])
    }

    /// The counts [`Counts::to_u16`] made.
    pub const fn from_u16(v: u16) -> Counts {
        let [breakpoints, watchpoints] = v.to_le_bytes();
        Counts {
            breakpoints,
            watchpoints,
        }
    }
}

/// A 4-bit field of `ID_AA64DFR0_EL1`.
const fn field(id: u64, shift: u32) -> u8 {
    ((id >> shift) & dfr0::FIELD) as u8
}

/// The slots a core implements, from its `ID_AA64DFR0_EL1`: from 2 to 16
/// of each (the field holds the count less one). The boot setup clears
/// every one of them.
pub const fn implemented(id_aa64dfr0: u64) -> Counts {
    // Each field is at most 15, so adding 1 never overflows.
    Counts {
        breakpoints: field(id_aa64dfr0, dfr0::BRPS_SHIFT).wrapping_add(1),
        watchpoints: field(id_aa64dfr0, dfr0::WRPS_SHIFT).wrapping_add(1),
    }
}

/// Whether the core has the OS double lock, so the boot setup clears
/// `OSDLR_EL1`: `DoubleLock` is 0 when it is implemented, 0b1111 when it
/// isn't.
pub const fn has_double_lock(id_aa64dfr0: u64) -> bool {
    field(id_aa64dfr0, dfr0::DOUBLE_LOCK_SHIFT) == 0
}

/// Whether the core has FEAT_FGT, from its `ID_AA64MMFR0_EL1`.
pub const fn has_fine_grained_traps(id_aa64mmfr0: u64) -> bool {
    field(id_aa64mmfr0, crate::regs::MMFR0_FGT_SHIFT) != 0
}

/// The counts every thread sees (module docs): [`Counts::NONE`] until the
/// bring-up has settled, then the minimum over `cores`, the online cores'
/// [`implemented`] counts, capped. No core at all gives none.
pub fn published(settled: bool, cores: impl IntoIterator<Item = Counts>) -> Counts {
    if !settled {
        return Counts::NONE;
    }
    cores
        .into_iter()
        .map(Counts::capped)
        .reduce(Counts::min)
        .unwrap_or(Counts::NONE)
}
