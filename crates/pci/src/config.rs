// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Configuration space, behind a trait (PCI Local Bus Specification 3.0,
//! chapter 6; PCI Express Base Specification 6.0, section 7.5).
//!
//! Every access is of 32 bits. The half of a register that isn't meant is
//! written as zero: each such half here is a status whose bits are cleared
//! by writing ones, or is read-only.

/// One function of the bus: its device in bits 3 to 7, and its number in the
/// device in bits 0 to 2.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Place(u8);

impl Place {
    pub const fn new(device: u8, function: u8) -> Option<Place> {
        if device < 32 && function < 8 {
            Some(Place(device << 3 | function))
        } else {
            None
        }
    }

    /// The place with this number, the low octet of its requester ID.
    pub const fn from_number(number: u8) -> Place {
        Place(number)
    }

    pub const fn number(self) -> u8 {
        self.0
    }

    pub const fn device(self) -> u8 {
        self.0 >> 3
    }

    pub const fn function(self) -> u8 {
        self.0 & 7
    }

    /// Where its configuration space starts in the bus's: each function has
    /// 4 KiB (the enhanced configuration access mechanism, ECAM).
    pub const fn offset(self) -> usize {
        (self.0 as usize) << 12
    }
}

/// A bus's configuration space. `register` is a multiple of 4 below 4,096.
/// Each call makes one access of 32 bits, no more and no less.
pub trait Config {
    fn read(&mut self, at: Place, register: u16) -> u32;
    fn write(&mut self, at: Place, register: u16, value: u32);
}

/// Time to wait in.
pub trait Sleep {
    fn sleep_ms(&mut self, ms: u64);
}

/// The registers of the header.
pub mod register {
    /// The vendor, and the device in the upper half.
    pub const ID: u16 = 0x00;
    /// The command, and the status in the upper half.
    pub const COMMAND: u16 = 0x04;
    /// The revision, and the class in the upper three octets.
    pub const CLASS: u16 = 0x08;
    /// The header's type is in bits 16 to 22, and bit 23 says that the
    /// device has more functions.
    pub const HEADER: u16 = 0x0c;
    /// The first BAR.
    pub const BAR: u16 = 0x10;
    /// The subsystem's vendor, and the subsystem.
    pub const SUBSYSTEM: u16 = 0x2c;
    /// The expansion ROM's address, of an endpoint and of a bridge. With its
    /// bit 0 set, the ROM answers there whenever the memory BARs do.
    pub const ROM: u16 = 0x30;
    pub const BRIDGE_ROM: u16 = 0x38;
    /// The first capability, in the lowest octet.
    pub const CAPABILITIES: u16 = 0x34;
}

/// The command register's bits.
pub mod command {
    /// The function's memory BARs answer.
    pub const MEMORY: u32 = 1 << 1;
    /// The function may access memory by itself, and send MSIs.
    pub const MASTER: u32 = 1 << 2;
    /// The function sends no INTx.
    pub const NO_INTX: u32 = 1 << 10;
    /// Off: no memory, no I/O, no bus mastering, no INTx.
    pub const OFF: u32 = NO_INTX;
}

/// Whether an ID register's value is of a function that isn't there: reads
/// of nothing give all ones. While a function comes back from a reset, its
/// vendor may also read as 1 ([`returning`]).
pub const fn absent(id: u32) -> bool {
    matches!(id & 0xffff, 0xffff) || returning(id)
}

/// Whether an ID register's value says that a function is there, and not
/// yet back from a reset.
pub const fn returning(id: u32) -> bool {
    id & 0xffff == 1
}

/// `aspis.pci`'s `read_config`: `size` octets at `offset`, as one
/// little-endian value. `None` when the place is past configuration space,
/// `size` isn't 1, 2 or 4, or `offset` isn't a multiple of it.
pub fn read_config<C: Config>(c: &mut C, at: Place, offset: u16, size: u8) -> Option<u32> {
    if !matches!(size, 1 | 2 | 4) || offset >= 4096 || !offset.is_multiple_of(u16::from(size)) {
        return None;
    }
    let value = c.read(at, offset & !3) >> (8 * u32::from(offset & 3));
    Some(match size {
        1 => value & 0xff,
        2 => value & 0xffff,
        _ => value,
    })
}
