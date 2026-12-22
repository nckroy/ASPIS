// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The kernel's SMMUv3 logic, kept apart from the kernel so that it can be
//! tested on the host (C20a; ADR 0075, rules 2 to 4; kernel specification
//! K85 to K88).
//!
//! An SMMU, a system memory management unit, translates the addresses that
//! devices use for DMA. The kernel drives an SMMUv3 to keep each device to
//! the memory mapped for it.
//!
//! Nothing here touches hardware. The kernel does the MMIO, the barriers
//! and the memory accesses; this crate gives it register offsets and bits,
//! what the ID registers say, the encodings of the stream table entry, the
//! context descriptor and the commands, the queues' arithmetic, the event
//! records, the shared tables' sizes, and which stream a PCIe requester ID
//! reaches. The crate is `no_std`, has no `unsafe`, allocates nothing, and
//! never panics on its input.
//!
//! The architecture is Arm IHI 0070, issue H.a, "Arm System Memory
//! Management Unit Architecture Specification, SMMU architecture version
//! 3"; the section numbers below are that issue's. Every structure is
//! little-endian (chapters 4, 5 and 7): the words here are values, which
//! the kernel stores as they are on a little-endian core.
//!
//! - [`regs`]: register offsets, bits and values (chapter 6).
//! - [`caps`]: what an SMMU can do, and why the kernel can't use one.
//! - [`ste`]: the stream table entry (5.2).
//! - [`cd`]: the context descriptor (5.4).
//! - [`cmd`]: the commands the kernel sends (chapter 4).
//! - [`queue`]: the queues' positions (3.5.1), and the wait for a sync.
//! - [`event`]: the event queue's records (7.3).
//! - [`size`]: the shared tables' sizes (K85).
//! - [`idmap`]: a host bridge's `iommu-map` and `dma-ranges`.

#![no_std]
#![forbid(unsafe_code)]
#![deny(
    clippy::panic,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::unreachable
)]

pub mod caps;
pub mod cd;
pub mod cmd;
pub mod event;
pub mod idmap;
pub mod queue;
pub mod regs;
pub mod size;
pub mod ste;

/// The most bits of a physical address the kernel gives an SMMU: 48, all
/// that its translation tables, with 4 KiB pages, can hold.
pub const PA_BITS: u32 = 48;

/// `pa`, if it is below 2^[`PA_BITS`] and aligned to `align`, a power of
/// two.
const fn address(pa: u64, align: u64) -> Option<u64> {
    if pa >> PA_BITS != 0 || pa & (align - 1) != 0 {
        return None;
    }
    Some(pa)
}
