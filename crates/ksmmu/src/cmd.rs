// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The commands the kernel sends an SMMU (Arm IHI 0070 H.a, chapter 4).
//! Each is 16 octets, two 64-bit words, with its opcode in bits 7:0.
//!
//! A command has no effect the kernel can rely on until a later
//! [`Command::sync`] is consumed. Then every invalidation before it is
//! complete, and every transaction that was translated through what they
//! removed is globally observable (4.7.3): the confirmation that ADR 0075,
//! rule 2 asks for before memory is used again.

/// A command's size in octets.
pub const BYTES: u64 = 16;

/// The opcodes (4.1.1).
pub mod op {
    pub const CFGI_STE: u8 = 0x03;
    /// `CMD_CFGI_ALL` is `CMD_CFGI_STE_RANGE` with every stream in range.
    pub const CFGI_ALL: u8 = 0x04;
    pub const TLBI_NH_ASID: u8 = 0x11;
    pub const TLBI_NH_VA: u8 = 0x12;
    pub const TLBI_NSNH_ALL: u8 = 0x30;
    pub const SYNC: u8 = 0x46;
}

/// One command, as the queue holds it. `SSec`, bit 10, and the VMID, bits
/// 47:32 of an invalidation, are 0 in all: the kernel's streams are
/// Non-secure, and stage 2 is unused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Command(pub [u64; 2]);

/// `Leaf`, bit 64.
const LEAF: u64 = 1 << 0;

impl Command {
    /// The opcode.
    pub const fn op(&self) -> u8 {
        self.0[0] as u8
    }

    /// `CMD_CFGI_STE` (4.3.1): forgets the stream's cached entry, and the
    /// context descriptor cached through it. `Leaf` is 1, which is enough
    /// for a linear stream table.
    pub const fn cfgi_ste(sid: u32) -> Command {
        Command([(sid as u64) << 32 | op::CFGI_STE as u64, LEAF])
    }

    /// `CMD_CFGI_ALL` (4.3.9): forgets every cached entry and descriptor.
    /// `Range`, bits 68:64, is 31.
    pub const fn cfgi_all() -> Command {
        Command([op::CFGI_ALL as u64, 31])
    }

    /// `CMD_TLBI_NH_ASID` (4.4.2.2): forgets every translation of the
    /// address space `asid`, bits 63:48.
    pub const fn tlbi_asid(asid: u16) -> Command {
        Command([(asid as u64) << 48 | op::TLBI_NH_ASID as u64, 0])
    }

    /// `CMD_TLBI_NH_VA` (4.4.2.4): forgets the translation of the page
    /// that holds `address` in `asid`. `Address` is bits 127:76. `Leaf` is
    /// 1: only the last level's entry, since the kernel never takes a table
    /// page out of a live address space.
    pub const fn tlbi_page(asid: u16, address: u64) -> Command {
        Command([
            (asid as u64) << 48 | op::TLBI_NH_VA as u64,
            address & !0xfff | LEAF,
        ])
    }

    /// `CMD_TLBI_NSNH_ALL` (4.4.4.1): forgets every Non-secure translation
    /// but EL2's.
    pub const fn tlbi_all() -> Command {
        Command([op::TLBI_NSNH_ALL as u64, 0])
    }

    /// `CMD_SYNC` (4.7.3), with no signal (`CS`, bits 13:12, is 0): the
    /// kernel polls `CMDQ_CONS` until it is consumed ([`crate::queue`]).
    pub const fn sync() -> Command {
        Command([op::SYNC as u64, 0])
    }
}
