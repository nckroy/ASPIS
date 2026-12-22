// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Interrupt handlers: the kernel's interrupt table and each entry's state
//! machine (ADR 0055, rules 1 to 3; kernel specification, "Interrupt
//! handlers" and K07).
//!
//! **The table** is taken from boot memory, as seL4's interrupt state table
//! is: an entry of 128 bytes, aligned to its size, for every SPI below the
//! distributor's lines, then for every LPI the kernel took at boot (K37). A
//! handler capability names its entry.
//!
//! **An entry** is an object with two capability slots, then its state:
//!
//! | Offset | Contents |
//! |---|---|
//! | 0x00 | Slot 0, the park slot that deletion uses |
//! | 0x20 | Slot 1, a plain copy of the bound eventcount, as seL4 keeps a handler's notification in its slot of the interrupt CNode |
//! | 0x40 | The state word ([`Entry`]) |
//! | 0x48 | An LPI's ITS device object, as a physical address |
//! | 0x50 | An LPI's event ID (u32), then its device ID (u32); or, for an MSI's SPI under GICv2m, 0, then its device's requester ID (u32) |
//! | 0x58 to 0x7f | Kept for later chunks |
//!
//! **The transitions** below decide what the kernel does to the hardware,
//! and record it in the state word. The kernel does the MMIO and the ITS
//! commands. Every transition runs under the kernel lock.
//!
//! - [`Entry::make`]: free to live, with the trigger the hardware took.
//! - [`Entry::fire`]: the interrupt fired. A level-triggered one is masked
//!   until the driver acknowledges it; an edge-triggered one or an MSI
//!   never is, while it is bound or being rebound.
//! - [`Entry::ack`]: unmask what the kernel masked.
//! - [`Entry::start_replace`], [`Entry::end_replace`] and
//!   [`Entry::abandon_replace`]: a rebind deletes the old eventcount's
//!   copy, and the fires while it does are kept for the new one.
//! - [`Entry::zombify`] and [`Entry::finish`]: the last capability is
//!   deleted.
//! - [`Entry::device_gone`]: an LPI's ITS device was freed, so the entry
//!   never reads it again.

use crate::intid::{Intid, LPI_BASE, SPI_BASE};

/// log2 of an entry's size: 128 bytes.
pub const ENTRY_BITS: u32 = 7;
/// An entry's size in bytes.
pub const ENTRY_SIZE: u64 = 1 << ENTRY_BITS;
/// Capability slots in an entry: the park slot, then the eventcount's copy.
pub const ENTRY_SLOTS: u64 = 2;
/// The slot that holds the bound eventcount's copy.
pub const EVENTCOUNT_SLOT: u64 = 1;
/// Where the state word lies in an entry.
pub const STATE_OFFSET: u64 = 0x40;
/// Where an LPI's device object lies in an entry.
pub const DEVICE_OFFSET: u64 = 0x48;
/// Where an LPI's event ID (u32) and device ID (u32) lie in an entry, or 0
/// and a GICv2m vector's requester ID.
pub const EVENT_OFFSET: u64 = 0x50;

/// The interrupt table's geometry: an entry for each SPI below the
/// distributor's lines, then one for each LPI the kernel took at boot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Table {
    /// Entries for SPIs: the lines less the 32 private INTIDs.
    pub spis: u32,
    /// Entries for LPIs, from INTID 8192.
    pub lpis: u32,
}

impl Table {
    /// The table for `lines` interrupt lines ([`crate::regs::lines`]) and
    /// `lpis` LPIs.
    pub const fn new(lines: u32, lpis: u32) -> Table {
        Table {
            spis: lines.saturating_sub(SPI_BASE),
            lpis,
        }
    }

    /// Every entry.
    pub const fn entries(&self) -> u64 {
        self.spis as u64 + self.lpis as u64
    }

    /// The entries' bytes.
    pub const fn bytes(&self) -> u64 {
        self.entries() * ENTRY_SIZE
    }

    /// The index of `intid`'s entry: `i - 32` for an SPI, `spis + (i -
    /// 8192)` for an LPI, or `None` for an INTID the table doesn't hold.
    pub const fn index(&self, intid: Intid) -> Option<u64> {
        let i = intid.0;
        if i >= SPI_BASE && i - SPI_BASE < self.spis {
            Some((i - SPI_BASE) as u64)
        } else if i >= LPI_BASE && i - LPI_BASE < self.lpis {
            Some(self.spis as u64 + (i - LPI_BASE) as u64)
        } else {
            None
        }
    }

    /// The INTID of entry `index`, the inverse of [`Table::index`].
    pub const fn intid(&self, index: u64) -> Option<Intid> {
        if index < self.spis as u64 {
            Some(Intid(SPI_BASE + index as u32))
        } else if index < self.entries() {
            Some(Intid(LPI_BASE + (index - self.spis as u64) as u32))
        } else {
            None
        }
    }
}

/// The interrupts no handler may be made for (kernel specification,
/// "Interrupt handlers", reserved interrupts).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Reserved<'a> {
    /// The distributor's lines.
    pub lines: u32,
    /// The SPIs GICv2m frames reserve for MSIs, as `(first INTID, count)`.
    pub v2m: &'a [(u32, u32)],
    /// The SPI of the UART the kernel drives, from its node's `interrupts`.
    pub uart: Option<Intid>,
}

impl Reserved<'_> {
    /// Whether `get` refuses a handler for `intid`: anything but an SPI
    /// below the lines, so every SGI and PPI (the virtual timer's among
    /// them), the special INTIDs, extended SPIs and LPIs; an SPI a GICv2m
    /// frame reserves, whose handlers come only from an MSI request; and the
    /// kernel's UART's SPI, which it drives itself.
    pub fn is_reserved(&self, intid: Intid) -> bool {
        !intid.is_spi()
            || intid.0 >= self.lines
            || self
                .v2m
                .iter()
                .any(|&(base, n)| intid.0 >= base && intid.0 - base < n)
            || self.uart == Some(intid)
    }
}

/// An entry's state.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum State {
    /// No handler: a new one may be made.
    #[default]
    Free,
    /// A handler capability names it.
    Live,
    /// Its last capability is a zombie, clearing its slots.
    Dying,
    /// Its ITS device was freed while capabilities still name it: every
    /// operation but deletion fails "object destroyed" (C13b).
    Dead,
}

/// What an entry serves.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum EntryKind {
    /// A shared peripheral interrupt, made by `get`.
    #[default]
    Spi,
    /// An SPI that a GICv2m frame reserves, made by an MSI request.
    V2mSpi,
    /// An LPI, made by an MSI request through the ITS.
    Lpi,
}

/// The state word, at [`STATE_OFFSET`]:
///
/// | Bits | Field |
/// |---|---|
/// | 0-1 | [`State`]: 0 free, 1 live, 2 dying, 3 dead |
/// | 2-3 | [`EntryKind`]: 0 SPI, 1 an MSI's SPI under GICv2m, 2 LPI |
/// | 4 | Edge-triggered, as the hardware took it |
/// | 5 | Masked until an acknowledge |
/// | 6 | A fire with no bound eventcount logged |
/// | 7 | An advance that found the count at its maximum logged |
/// | 8-10 | The target core |
/// | 11 | Device gone: an LPI's ITS device was freed |
/// | 12 | A runtime wait for the distributor that ran out logged |
/// | 13 | A fire on an entry that is dying or dead logged |
/// | 14 | Replacing: a rebind is deleting slot 1's old copy |
/// | 15 | A fire while replacing, to deliver to the new eventcount |
///
/// Every other bit is zero, and bits 14 and 15 are set only on a live
/// entry, bit 15 only with bit 14. [`Entry::finish`] leaves an entry all
/// zero. The
/// kernel never changes a free entry's word on a fire: a free SPI or LPI
/// takes the unclaimed path, logged once per INTID. A free entry may carry
/// bit 12, which [`Entry::make`] keeps, so that wait is logged once until
/// the entry's next finish.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Entry {
    pub state: State,
    pub kind: EntryKind,
    pub edge: bool,
    pub masked: bool,
    pub unbound_logged: bool,
    pub max_logged: bool,
    pub core: u8,
    /// Set on an LPI entry when its ITS device's table is freed. Zombify,
    /// finish, fire and acknowledge read the device only while it is
    /// clear. It is a bit of its own, not a [`State`], because a dying
    /// entry can lose its device too.
    pub device_gone: bool,
    pub rwp_logged: bool,
    pub not_live_logged: bool,
    /// A rebind is deleting slot 1's old copy ([`Entry::start_replace`]),
    /// which may stop at a preemption point. Set only while live.
    pub replacing: bool,
    /// The interrupt fired while replacing: the rebind's end advances the
    /// new eventcount once, however many fires came. Set only with
    /// `replacing`.
    pub replace_fired: bool,
}

/// Why [`Entry::make`] refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MakeError {
    /// The interrupt has a handler already, or one still being deleted.
    Busy,
    /// The core doesn't fit the entry's three bits.
    Core,
}

/// What a fire asks of the kernel, in this order, before the end of
/// interrupt.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Fire {
    /// Mask the interrupt: disable an SPI, or clear an LPI's property
    /// byte's enable bit, then, while it is live and its ITS works, `INV`
    /// and `SYNC`, so its redistributor rereads the byte: a redistributor
    /// may cache an LPI's configuration until then (IHI 0069, "LPI
    /// Configuration tables").
    pub mask: bool,
    /// Advance the bound eventcount by one, on this core's work list (C14;
    /// K24).
    pub advance: bool,
    /// Log this fire, once per handler.
    pub log: Option<FireLog>,
}

/// What a fire logs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FireLog {
    /// A live handler with no bound eventcount: masked until an acknowledge,
    /// as seL4 masks an interrupt with no bound notification.
    Unbound,
    /// A dying entry: its handler is being deleted.
    NotLive,
    /// A dead entry: an LPI whose device's object was freed while its
    /// handler stays in user CNodes.
    Dead,
}

/// Why [`Entry::ack`] refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AckError {
    /// The handler is dead, or its object is being destroyed.
    Destroyed,
    /// An LPI's ITS has failed (K39): no command can unmask it.
    Unavailable,
}

/// What an acknowledge asks of the kernel.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ack {
    /// Nothing was masked.
    Nothing,
    /// Unmask it: enable the SPI, or set the LPI's property byte's enable
    /// bit, then `INV` and `SYNC`.
    Unmask,
}

/// What the kernel does when an entry's last capability becomes a zombie.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Zombify {
    /// Mask the interrupt: always.
    pub mask: bool,
    /// For an LPI, follow the property byte's change with `INV` and `SYNC`:
    /// only while its device is mapped and its ITS works.
    pub its_commands: bool,
}

/// What the kernel does when an entry's zombie is finished.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Finish {
    /// An SPI's: clear its pending state, make it level-triggered again and
    /// target the boot core again, as the distributor's setup left it.
    pub reset_spi: bool,
    /// An LPI's: `DISCARD` it and `SYNC`, which drops its translation and
    /// its pending state, while its device is mapped and its ITS works.
    pub discard: bool,
    /// An LPI's: clear its event's bit in its device's header. Never once
    /// the device is gone: its memory may be anything's now.
    pub clear_event: bool,
    /// An LPI's: free it in the LPI bitmap.
    pub free_lpi: bool,
}

impl Entry {
    /// A free entry: all zero.
    pub const FREE: Entry = Entry {
        state: State::Free,
        kind: EntryKind::Spi,
        edge: false,
        masked: false,
        unbound_logged: false,
        max_logged: false,
        core: 0,
        device_gone: false,
        rwp_logged: false,
        not_live_logged: false,
        replacing: false,
        replace_fired: false,
    };

    /// The bits a state word may have set.
    const KNOWN: u64 = (1 << 16) - 1;

    /// The state word.
    pub const fn word(&self) -> u64 {
        let state = match self.state {
            State::Free => 0,
            State::Live => 1,
            State::Dying => 2,
            State::Dead => 3,
        };
        let kind = match self.kind {
            EntryKind::Spi => 0,
            EntryKind::V2mSpi => 1,
            EntryKind::Lpi => 2,
        };
        state
            | kind << 2
            | (self.edge as u64) << 4
            | (self.masked as u64) << 5
            | (self.unbound_logged as u64) << 6
            | (self.max_logged as u64) << 7
            | (self.core as u64 & 7) << 8
            | (self.device_gone as u64) << 11
            | (self.rwp_logged as u64) << 12
            | (self.not_live_logged as u64) << 13
            | (self.replacing as u64) << 14
            | (self.replace_fired as u64) << 15
    }

    /// The entry a state word holds, or `None` if it has a bit no field
    /// owns, a kind of 3, bit 14 on an entry that isn't live, or bit 15
    /// without bit 14: a corrupt entry, which the kernel treats as a bug.
    pub const fn from_word(w: u64) -> Option<Entry> {
        if w & !Self::KNOWN != 0 {
            return None;
        }
        let replacing = w & 1 << 14 != 0;
        let replace_fired = w & 1 << 15 != 0;
        if (replacing && w & 3 != 1) || (replace_fired && !replacing) {
            return None;
        }
        let state = match w & 3 {
            0 => State::Free,
            1 => State::Live,
            2 => State::Dying,
            _ => State::Dead,
        };
        let kind = match (w >> 2) & 3 {
            0 => EntryKind::Spi,
            1 => EntryKind::V2mSpi,
            2 => EntryKind::Lpi,
            _ => return None,
        };
        Some(Entry {
            state,
            kind,
            edge: w & 1 << 4 != 0,
            masked: w & 1 << 5 != 0,
            unbound_logged: w & 1 << 6 != 0,
            max_logged: w & 1 << 7 != 0,
            core: ((w >> 8) & 7) as u8,
            device_gone: w & 1 << 11 != 0,
            rwp_logged: w & 1 << 12 != 0,
            not_live_logged: w & 1 << 13 != 0,
            replacing,
            replace_fired,
        })
    }

    /// Makes a free entry live, for a handler of `kind` whose trigger the
    /// hardware took as `edge` (read back from `GICD_ICFGR`) and which
    /// targets `core`. An LPI is always edge-triggered.
    pub fn make(&mut self, kind: EntryKind, edge: bool, core: u8) -> Result<(), MakeError> {
        if self.state != State::Free {
            return Err(MakeError::Busy);
        }
        if core as usize >= crate::MAX_CORES {
            return Err(MakeError::Core);
        }
        *self = Entry {
            state: State::Live,
            kind,
            edge: edge || kind == EntryKind::Lpi,
            core,
            rwp_logged: self.rwp_logged,
            ..Entry::FREE
        };
        Ok(())
    }

    /// The interrupt fired. `bound` says whether slot 1 holds an eventcount
    /// capability, or the queue zombie of a deletion of one that stopped at
    /// a preemption point, which the kernel takes as bound with nothing to
    /// advance (`kernel/src/irq/handler.rs`'s `fire`); nothing there is
    /// unbound.
    ///
    /// - An entry that isn't live is masked, and logged once, with a bit of
    ///   its own: [`FireLog::NotLive`] while dying, [`FireLog::Dead`] once
    ///   an LPI's device object is freed.
    /// - A live entry already marked masked is masked again, with no advance
    ///   and no log: its disable had been posted and hadn't taken yet (a
    ///   GICv2 has no `RWP`), so this is the same fire seen twice.
    /// - A replacing entry records the fire, for the rebind's end to
    ///   deliver ([`Entry::end_replace`]), whatever slot 1 holds: an
    ///   edge-triggered one or an MSI is never masked, and a level-triggered
    ///   one is masked and marked masked, since it would fire again at
    ///   once. Neither advances or logs.
    /// - A bound level-triggered entry is masked and marked masked, then
    ///   advances.
    /// - A bound edge-triggered entry or MSI advances, and is never masked.
    /// - An unbound live entry is masked and marked, whatever its trigger,
    ///   and logged once, as seL4 does. Acknowledging it unmasks it.
    pub fn fire(&mut self, bound: bool) -> Fire {
        if self.state != State::Live {
            let first = !self.not_live_logged;
            self.not_live_logged = true;
            let log = if self.state == State::Dead {
                FireLog::Dead
            } else {
                FireLog::NotLive
            };
            return Fire {
                mask: true,
                advance: false,
                log: first.then_some(log),
            };
        }
        if self.masked {
            return Fire {
                mask: true,
                advance: false,
                log: None,
            };
        }
        if self.replacing {
            self.replace_fired = true;
            self.masked = !self.edge;
            return Fire {
                mask: !self.edge,
                advance: false,
                log: None,
            };
        }
        if !bound {
            self.masked = true;
            return Fire {
                mask: true,
                advance: false,
                log: {
                    let first = !self.unbound_logged;
                    self.unbound_logged = true;
                    first.then_some(FireLog::Unbound)
                },
            };
        }
        if !self.edge {
            self.masked = true;
        }
        Fire {
            mask: !self.edge,
            advance: true,
            log: None,
        }
    }

    /// A rebind of a live entry starts deleting slot 1's old copy, which
    /// may stop at a preemption point and leave slot 1 holding the old
    /// eventcount's queue zombie, or, once anything else finishes that
    /// zombie, nothing: from here until [`Entry::end_replace`] or
    /// [`Entry::abandon_replace`], a fire is recorded, not taken as
    /// unbound. A rebind made again from its `SVC` calls it again, which
    /// keeps a fire already recorded. An entry that isn't live is
    /// unchanged.
    pub fn start_replace(&mut self) {
        if self.state == State::Live {
            self.replacing = true;
        }
    }

    /// The rebind's new copy is in slot 1: the entry is no longer
    /// replacing. Returns whether a fire was recorded while it was, so the
    /// kernel advances the new eventcount once, as [`Entry::fire`]'s
    /// advance would have, under [`Entry::count_at_max`]'s rule. A
    /// level-triggered interrupt that fired stays masked until the driver
    /// acknowledges, as after any bound fire. Without a rebind under way it
    /// returns false.
    pub fn end_replace(&mut self) -> bool {
        let fired = self.replace_fired;
        self.replacing = false;
        self.replace_fired = false;
        fired
    }

    /// The rebind is abandoned with the handler still live: a clear, from
    /// whichever holder, leaves slot 1 empty or still being cleared. A
    /// refused rebind call doesn't abandon it, since the kernel can't tell a
    /// refused restart from another holder's call: the mark stays for the
    /// next bind that succeeds. A recorded fire is dropped, as an unbound
    /// handler's fire is: returns whether to log that, once per handler,
    /// with the bit [`FireLog::Unbound`] uses. An edge-triggered interrupt
    /// stays unmasked, and its next fire takes the unbound path; a
    /// level-triggered one stays masked until an acknowledge. Without a
    /// rebind under way it changes nothing and returns false.
    pub fn abandon_replace(&mut self) -> bool {
        let fired = self.end_replace();
        let first = fired && !self.unbound_logged;
        if fired {
            self.unbound_logged = true;
        }
        first
    }

    /// The advance found the eventcount at its maximum and changed nothing
    /// (ADR 0053, rule 3). Returns whether to log it: once per handler. A
    /// level-triggered interrupt stays masked, as [`Entry::fire`] left it.
    pub fn count_at_max(&mut self) -> bool {
        let first = !self.max_logged;
        self.max_logged = true;
        first
    }

    /// A runtime wait for the distributor's `RWP` ran out (C13b): returns
    /// whether to log it, once per entry. The operation goes on.
    pub fn rwp_timed_out(&mut self) -> bool {
        let first = !self.rwp_logged;
        self.rwp_logged = true;
        first
    }

    /// The driver acknowledges, through the handler. `its_failed` says
    /// whether the ITS has failed (K39), which an LPI's acknowledge needs.
    ///
    /// - A dead, dying or free entry: "object destroyed".
    /// - An LPI when the ITS has failed: "unavailable", with no command.
    /// - A live entry marked masked: unmask it, and clear the mark.
    /// - Otherwise nothing; it succeeds.
    pub fn ack(&mut self, its_failed: bool) -> Result<Ack, AckError> {
        if self.state != State::Live {
            return Err(AckError::Destroyed);
        }
        if self.kind == EntryKind::Lpi && its_failed {
            return Err(AckError::Unavailable);
        }
        if self.masked {
            self.masked = false;
            Ok(Ack::Unmask)
        } else {
            Ok(Ack::Nothing)
        }
    }

    /// The entry's last capability becomes a zombie: the entry is dying,
    /// and its interrupt is masked. An LPI's change of property byte is
    /// followed by `INV` and `SYNC` only while its device is mapped and
    /// `its_ok`, the ITS enabled and not failed. A rebind under way is
    /// abandoned, and a fire it recorded dropped with no log: the handler
    /// is going.
    pub fn zombify(&mut self, its_ok: bool) -> Zombify {
        self.state = State::Dying;
        self.masked = true;
        self.end_replace();
        Zombify {
            mask: true,
            its_commands: self.kind == EntryKind::Lpi && !self.device_gone && its_ok,
        }
    }

    /// The entry's zombie is finished: the entry is free again, all zero.
    /// What the kernel must do first depends on its kind, on whether its
    /// device is gone, and on `its_ok`.
    pub fn finish(&mut self, its_ok: bool) -> Finish {
        let lpi = self.kind == EntryKind::Lpi;
        let device = lpi && !self.device_gone;
        let f = Finish {
            reset_spi: !lpi,
            discard: device && its_ok,
            clear_event: device,
            free_lpi: lpi,
        };
        *self = Entry::FREE;
        f
    }

    /// The entry's ITS device's table was freed (C13b; ADR 0055, rule 4).
    /// A live entry becomes dead, and a dying one stays dying; either never
    /// reads the device again. A rebind under way is abandoned, and a fire
    /// it recorded dropped with no log, since a dead handler can't be bound
    /// again. A free entry is unchanged.
    pub fn device_gone(&mut self) {
        if self.state == State::Free {
            return;
        }
        self.device_gone = true;
        self.end_replace();
        if self.state == State::Live {
            self.state = State::Dead;
        }
    }
}
