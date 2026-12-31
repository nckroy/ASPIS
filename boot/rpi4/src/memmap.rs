// SPDX-FileCopyrightText: 2026 Timothy Middelkoop
// SPDX-License-Identifier: MPL-2.0

//! The memory map for the kernel (ADR 0041, rule 3), from the firmware's device tree.
//!
//! The kernel takes every address the map leaves out for a device's, which it hands to user space
//! (`kmem::memmap`). On a Raspberry Pi 4 some RAM belongs to the VideoCore, and the device tree says
//! so only by leaving it out. So this map leaves nothing out below the device registers: what isn't
//! RAM the firmware gave is firmware-reserved.

use crate::{IO_AT, IO_END};
use bootinfo::{MemoryRange, MemoryType, PAGE_SIZE};

/// The most ranges of RAM, of reserved memory, and of the loader's own, all together.
pub const MAX_RANGES: usize = 64;

/// Why there is no map.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// More ranges than [`MAX_RANGES`], or than the caller has room for.
    TooMany,
    /// A range that ends beyond the address space.
    Overflow,
    /// RAM where the device registers are.
    RamOverDevices,
    /// Something of the loader's isn't on page boundaries, or is empty.
    Unaligned,
    /// Something of the loader's isn't wholly in one range of RAM, or the picture's memory isn't wholly in
    /// the VideoCore's.
    NotRam,
    /// Something of the loader's is in reserved memory.
    Reserved,
    /// Two things of the loader's overlap.
    Overlap,
}

/// Writes the map into `out` and returns its length: sorted, without overlaps, neighbors of one kind
/// joined. `ram` and `reserved` are `(base, size)` in bytes, as the device tree has them; `placed` is
/// what the loader put into RAM, each with its kind, and the picture's memory, which the VideoCore has.
pub fn build(
    ram: &[(u64, u64)],
    reserved: &[(u64, u64)],
    placed: &[(u64, u64, MemoryType)],
    out: &mut [MemoryRange],
) -> Result<usize, Error> {
    if ram.len() + reserved.len() + placed.len() > MAX_RANGES {
        return Err(Error::TooMany);
    }
    for &r in ram {
        let (s, e) = inward(r)?;
        if s < e && s < IO_END && e > IO_AT {
            return Err(Error::RamOverDevices);
        }
    }
    for (i, &(base, size, kind)) in placed.iter().enumerate() {
        let end = base.checked_add(size).ok_or(Error::Overflow)?;
        if size == 0 || !base.is_multiple_of(PAGE_SIZE) || !size.is_multiple_of(PAGE_SIZE) {
            return Err(Error::Unaligned);
        }
        let picture = kind == MemoryType::Framebuffer;
        let mut in_ram = false;
        for &r in ram {
            let (s, e) = inward(r)?;
            in_ram |= s <= base && end <= e;
            if picture && s < end && base < e {
                return Err(Error::NotRam);
            }
        }
        if !(in_ram || picture && end <= IO_AT) {
            return Err(Error::NotRam);
        }
        for &r in reserved {
            let (s, e) = outward(r)?;
            if s < end && base < e {
                return Err(Error::Reserved);
            }
        }
        for &(b, l, _) in &placed[..i] {
            if b < end && base < b.saturating_add(l) {
                return Err(Error::Overlap);
            }
        }
    }

    // Every address where the kind can change, sorted: between two neighbors it is the same.
    let mut points = [0u64; 2 * MAX_RANGES + 2];
    let mut n = 0;
    let mut add = |s: u64, e: u64| {
        points[n] = s;
        points[n + 1] = e;
        n += 2;
    };
    add(0, IO_AT);
    for &r in ram {
        let (s, e) = inward(r)?;
        add(s, e);
    }
    for &r in reserved {
        let (s, e) = outward(r)?;
        add(s, e);
    }
    for &(b, l, _) in placed {
        add(b, b + l);
    }
    let points = &mut points[..n];
    points.sort_unstable();

    let mut len = 0;
    for w in points.windows(2) {
        let (start, end) = (w[0], w[1]);
        if start == end {
            continue;
        }
        let Some(kind) = kind_at(start, ram, reserved, placed)? else {
            continue;
        };
        let kind = kind as u32;
        let pages = (end - start) / PAGE_SIZE;
        if let Some(last) = out[..len].last_mut()
            && last.kind == kind
            && last.base + last.pages * PAGE_SIZE == start
        {
            last.pages += pages;
            continue;
        }
        *out.get_mut(len).ok_or(Error::TooMany)? = MemoryRange {
            base: start,
            pages,
            kind,
            uefi_type: 0,
            uefi_attributes: 0,
        };
        len += 1;
    }
    Ok(len)
}

/// The kind of the page at `at`, or `None` above the RAM and among the devices, which the map
/// leaves out.
fn kind_at(
    at: u64,
    ram: &[(u64, u64)],
    reserved: &[(u64, u64)],
    placed: &[(u64, u64, MemoryType)],
) -> Result<Option<MemoryType>, Error> {
    for &(b, l, kind) in placed {
        if (b..b + l).contains(&at) {
            return Ok(Some(kind));
        }
    }
    let mut in_ram = false;
    for &r in ram {
        let (s, e) = inward(r)?;
        in_ram |= (s..e).contains(&at);
    }
    if !in_ram {
        return Ok((at < IO_AT).then_some(MemoryType::FirmwareReserved));
    }
    for &r in reserved {
        let (s, e) = outward(r)?;
        if (s..e).contains(&at) {
            return Ok(Some(MemoryType::FirmwareReserved));
        }
    }
    Ok(Some(MemoryType::Usable))
}

/// The whole pages inside a range, as `(start, end)`: for RAM.
fn inward((base, size): (u64, u64)) -> Result<(u64, u64), Error> {
    let end = base.checked_add(size).ok_or(Error::Overflow)?;
    let start = base
        .checked_next_multiple_of(PAGE_SIZE)
        .ok_or(Error::Overflow)?;
    Ok((start, (end & !(PAGE_SIZE - 1)).max(start)))
}

/// Every page that holds any of a range, as `(start, end)`: for reserved memory.
fn outward((base, size): (u64, u64)) -> Result<(u64, u64), Error> {
    let end = base.checked_add(size).ok_or(Error::Overflow)?;
    let end = end
        .checked_next_multiple_of(PAGE_SIZE)
        .ok_or(Error::Overflow)?;
    let start = base & !(PAGE_SIZE - 1);
    Ok(if size == 0 {
        (start, start)
    } else {
        (start, end)
    })
}
