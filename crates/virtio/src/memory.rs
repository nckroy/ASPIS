// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The memory that a driver shares with its device.
//!
//! The device may write any octet of it at any moment. So it is never lent
//! as a slice, which would let the compiler read a value twice, or make up a
//! write: each load and store is a call, and data is copied in and out.

/// The page of 4 KiB: within one, the device's addresses follow each other.
pub const PAGE: usize = 4096;

/// One stretch of shared memory: the driver sees it at offsets from 0, and
/// the device at each page's [`address`](Shared::address).
///
/// - Each load and store is one access of its size, which the compiler
///   neither repeats, splits, merges nor drops. `at` is a multiple of its
///   size, and the access lies inside the memory.
/// - Values are little-endian in memory.
/// - A copy may take any number of accesses, in any order. What it copies
///   out may be torn.
///
/// An implementation panics on an access that is out of place. This crate
/// makes none, whatever the device writes.
///
/// The barriers order accesses as the device sees them, so on ARM64 they are
/// those of the outer shareable domain. A compiler fence, or the inner
/// domain's, isn't enough.
pub trait Shared {
    /// Its size in octets.
    fn size(&self) -> usize;
    /// Where the device sees the octet `at`, which is inside. The addresses
    /// of one [`PAGE`] follow each other, and it starts at a multiple of the
    /// page's size. The next page may be anywhere, where no IOMMU
    /// (input/output memory management unit) stands between the device and
    /// memory.
    fn address(&self, at: usize) -> u64;

    fn load8(&mut self, at: usize) -> u8;
    fn load16(&mut self, at: usize) -> u16;
    fn load32(&mut self, at: usize) -> u32;
    fn load64(&mut self, at: usize) -> u64;
    fn store8(&mut self, at: usize, value: u8);
    fn store16(&mut self, at: usize, value: u16);
    fn store32(&mut self, at: usize, value: u32);
    fn store64(&mut self, at: usize, value: u64);

    /// Copies `from` into the memory at `at`.
    fn copy_in(&mut self, at: usize, from: &[u8]);
    /// Copies the memory at `at` out to `to`.
    fn copy_out(&mut self, at: usize, to: &mut [u8]);

    /// Every load before it comes before every access after it
    /// (`dmb oshld`).
    fn acquire(&mut self);
    /// Every store before it comes before every store after it, those to
    /// registers too (`dmb oshst`).
    fn publish(&mut self);
    /// Every access before it comes before every access after it, those to
    /// registers too (`dmb osh`).
    fn full(&mut self);
}
