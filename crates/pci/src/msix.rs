// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! MSI-X: interrupts that a function sends by writing to memory (PCI Local
//! Bus Specification 3.0, section 6.8.2).
//!
//! A function's table says what it writes, and where: whoever writes the
//! table can have the function raise any interrupt. So the table is the PCIe
//! driver's, and so is every BAR that holds it or its pending bits
//! ([`Msix::withholds`]).

use crate::{BARS, Bar, Fault, scan::Snapshot};

/// Most interrupts that a function's driver gets.
pub const VECTORS: usize = 3;

/// The octets of an entry of the table: the address, the data, and a control
/// word whose bit 0 masks the entry.
pub(crate) const ENTRY: u32 = 16;
/// Bit 0 of an entry's control word.
pub(crate) const MASKED: u32 = 1;

/// The message control's bits, as they lie in the capability's first
/// register: MSI-X is on, and every entry is masked.
pub(crate) const ENABLE: u32 = 1 << 31;
pub(crate) const MASK_ALL: u32 = 1 << 30;

/// A function's MSI-X capability.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Msix {
    /// The capability's register, which holds the message control.
    pub capability: u16,
    /// How many entries the table has: 1 to 2,048.
    pub entries: u32,
    /// The BAR of the table, and where it starts in it.
    pub table: (u8, u32),
    /// The BAR of the pending bits, and where they start in it.
    pub pending: (u8, u32),
}

impl Msix {
    /// The capability at `at`, whose three registers lie in the space.
    pub(crate) fn read(snapshot: &Snapshot, at: u16) -> Msix {
        // The low three bits are the BAR's number.
        let place = |register| {
            let v = snapshot.get(register);
            ((v & 7) as u8, v & !7)
        };
        Msix {
            capability: at,
            entries: ((snapshot.get(at) >> 16) & 0x7ff) + 1,
            table: place(at + 4),
            pending: place(at + 8),
        }
    }

    /// Whether the table and the pending bits each lie in a memory BAR.
    pub(crate) fn check(&self, bars: &[Bar; BARS]) -> Result<(), Fault> {
        let fits = |(bar, offset): (u8, u32), octets: u32| {
            matches!(bars.get(usize::from(bar)), Some(Bar::Memory(m))
                if u64::from(offset) + u64::from(octets) <= m.size)
        };
        // One pending bit for each entry, in words of 64 bits.
        let table = fits(self.table, self.entries * ENTRY);
        if table && fits(self.pending, self.entries.div_ceil(64) * 8) {
            Ok(())
        } else {
            Err(Fault::MsixPlace)
        }
    }

    /// Whether a BAR stays with the PCIe driver, whole.
    pub fn withholds(&self, bar: u8) -> bool {
        bar == self.table.0 || bar == self.pending.0
    }

    /// How many interrupts the function's driver gets.
    pub fn vectors(&self) -> u8 {
        self.entries.min(VECTORS as u32) as u8
    }
}
