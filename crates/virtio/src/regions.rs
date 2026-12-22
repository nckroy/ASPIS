// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Where a device's registers are: the structures that its vendor-specific
//! capabilities name (VIRTIO 1.4, section 4.1.4).

use crate::Fault;

/// A structure that the library uses.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Part {
    /// The common configuration: status, features and queues.
    Common,
    /// The queues' notifications.
    Notify,
    /// The interrupt status. With MSI-X nothing reads it, but a device
    /// without one is no virtio device.
    Interrupt,
    /// The configuration of the device's own kind.
    Device,
}

impl core::fmt::Display for Part {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Part::Common => "common configuration",
            Part::Notify => "notification",
            Part::Interrupt => "interrupt status",
            Part::Device => "device configuration",
        })
    }
}

/// One structure: `length` octets at `offset` in a BAR, whose end lies
/// inside the BAR.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Region {
    pub bar: u8,
    pub offset: u32,
    pub length: u32,
}

impl Region {
    /// Where `size` octets at `at` in the structure are in the BAR, if they
    /// are inside the structure and aligned to their size.
    pub(crate) fn place(&self, at: u64, size: u32) -> Option<u64> {
        let end = at.checked_add(u64::from(size))?;
        let place = u64::from(self.offset).checked_add(at)?;
        (end <= u64::from(self.length) && place.is_multiple_of(u64::from(size))).then_some(place)
    }
}

/// A device's structures.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Regions {
    pub common: Region,
    pub notify: Region,
    /// How far apart the queues' notifications are, in octets.
    pub multiplier: u32,
    pub interrupt: Region,
    /// Not every kind of device has one.
    pub device: Option<Region>,
}

/// Most capabilities that fit between 0x40 and 0xff.
const MOST: usize = 48;
/// The vendor-specific capability's ID.
const VENDOR: u32 = 0x09;
/// The common configuration, up to the last field that every device has.
pub(crate) const COMMON: u32 = 0x38;

impl Regions {
    /// Reads the capabilities, each register once.
    ///
    /// `read` reads the 32 bits of the function's configuration space at a
    /// multiple of 4. `bar` gives the size of a BAR of memory that the driver
    /// can use, and is asked once for each BAR that a capability names.
    ///
    /// The first structure of a kind that is in a BAR of the driver's counts,
    /// and later ones are ignored. If that one is out of place, the device
    /// isn't used.
    pub fn find(
        mut read: impl FnMut(u16) -> Option<u32>,
        mut bar: impl FnMut(u8) -> Option<u64>,
    ) -> Result<Regions, Fault> {
        let mut found: [Option<Region>; 4] = [None; 4];
        let mut multiplier = 0;
        let mut bars: [Option<Option<u64>>; 6] = [None; 6];
        let mut register = |at: u16| read(at).ok_or(Fault::Space);

        let mut at = register(0x34)? & 0xfc;
        for _ in 0..MOST {
            if at == 0 {
                break;
            }
            if at < 0x40 {
                return Err(Fault::List);
            }
            let head = register(at as u16)?;
            let next = head >> 8 & 0xfc;
            let part = match head >> 24 {
                1 => Part::Common,
                2 => Part::Notify,
                3 => Part::Interrupt,
                4 => Part::Device,
                _ => {
                    at = next;
                    continue;
                }
            };
            let slot = found.get_mut(part as usize).ok_or(Fault::List)?;
            if head & 0xff != VENDOR || slot.is_some() {
                at = next;
                continue;
            }
            let needs = if part == Part::Notify { 20 } else { 16 };
            if head >> 16 & 0xff < needs || at + needs > 0x100 {
                return Err(Fault::Region(part));
            }
            let index = register(at as u16 + 4)? as u8;
            // A number over 5 is reserved, and such a capability ignored.
            let size = match bars.get_mut(usize::from(index)) {
                Some(known) => *known.get_or_insert_with(|| bar(index)),
                None => None,
            };
            if let Some(size) = size {
                let region = Region {
                    bar: index,
                    offset: register(at as u16 + 8)?,
                    length: register(at as u16 + 12)?,
                };
                let (least, align) = match part {
                    Part::Common => (COMMON, 4),
                    Part::Notify => (2, 2),
                    Part::Interrupt => (1, 1),
                    Part::Device => (1, 4),
                };
                let end = u64::from(region.offset) + u64::from(region.length);
                if region.length < least || !region.offset.is_multiple_of(align) || end > size {
                    return Err(Fault::Region(part));
                }
                if part == Part::Notify {
                    multiplier = register(at as u16 + 16)?;
                }
                *slot = Some(region);
            }
            at = next;
        }
        if at != 0 {
            return Err(Fault::List);
        }
        let [common, notify, interrupt, device] = found;
        Ok(Regions {
            common: common.ok_or(Fault::Missing(Part::Common))?,
            notify: notify.ok_or(Fault::Missing(Part::Notify))?,
            multiplier,
            interrupt: interrupt.ok_or(Fault::Missing(Part::Interrupt))?,
            device,
        })
    }
}
