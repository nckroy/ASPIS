// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The BARs (base address registers): their kinds and their sizes.

use crate::{BARS, Config, Fault, Place, config::register, scan::Snapshot};

/// The largest BAR that is used: 1 MiB. One that asks for more can't take
/// the whole window.
pub const MAX_BAR: u64 = 1 << 20;

/// A BAR.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Bar {
    /// There is none.
    Absent,
    /// It is of I/O space, and never gets an address.
    Io,
    /// It is the upper half of the one before it.
    High,
    Memory(Memory),
}

/// A memory BAR.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Memory {
    /// Its size in octets: a power of two from 16 to [`MAX_BAR`].
    pub size: u64,
    /// Whether it is of 64 bits, and has the next one's place as well.
    pub wide: bool,
    /// Its address on the bus, once it is placed.
    pub address: Option<u32>,
}

impl Memory {
    /// The size of its object, in bits: whole pages, so that no two
    /// functions share one.
    pub fn bits(&self) -> u8 {
        self.size.max(4096).trailing_zeros() as u8
    }
}

/// The register of a BAR.
pub(crate) const fn at(index: usize) -> u16 {
    register::BAR + 4 * index as u16
}

/// Sizes a function's BARs: writes ones to each, reads what stays, and puts
/// back what was there. The function's decoding is off meanwhile.
pub(crate) fn size<C: Config>(
    c: &mut C,
    place: Place,
    snapshot: &Snapshot,
) -> Result<[Bar; BARS], Fault> {
    let mut probe = |index: usize| {
        c.write(place, at(index), u32::MAX);
        let mask = c.read(place, at(index));
        c.write(place, at(index), snapshot.get(at(index)));
        mask
    };
    let mut bars = [Bar::Absent; BARS];
    let mut high = false;
    for (i, bar) in bars.iter_mut().enumerate() {
        if core::mem::take(&mut high) {
            *bar = Bar::High;
            continue;
        }
        let n = i as u8;
        let kind = snapshot.get(at(i)) & 0xf;
        if kind & 1 != 0 {
            *bar = Bar::Io;
            continue;
        }
        let wide = match (kind >> 1) & 3 {
            0 => false,
            2 => true,
            // 1 was memory below 1 MiB, and 3 never was anything.
            _ => return Err(Fault::BarType(n)),
        };
        if wide && i + 1 == BARS {
            return Err(Fault::BarLast);
        }
        let low = probe(i);
        if low == 0 && kind == 0 {
            continue;
        }
        if low & 0xf != kind {
            return Err(Fault::BarType(n));
        }
        let upper = if wide { probe(i + 1) } else { u32::MAX };
        high = wide;
        // The bits that stay are the address's: the size is one more than
        // what the others can hold.
        let size = (u64::from(upper) << 32 | u64::from(low & !0xf)).wrapping_neg();
        if !size.is_power_of_two() || size > MAX_BAR {
            return Err(Fault::BarSize(n));
        }
        *bar = Bar::Memory(Memory {
            size,
            wide,
            address: None,
        });
    }
    Ok(bars)
}
