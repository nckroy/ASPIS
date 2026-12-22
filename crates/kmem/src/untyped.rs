// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Untyped memory and retype, as in seL4 (ADR 0047, rule 2; ADR 0048,
//! rule 1; kernel specification, "Untyped memory and kernel records").
//!
//! A piece of untyped memory is a naturally aligned power-of-two block, from
//! 4 KiB to 2^47 bytes, with a watermark: everything below the watermark has
//! been retyped, everything above it is free. Retype aligns the watermark up
//! to the object's size and places the objects there, one after another.
//!
//! **Free untyped memory is always zero.** The kernel zeroes RAM untyped
//! memory once at boot, and a reset clears the used part, from the top down
//! in chunks, recording its progress in the watermark as seL4's
//! `resetUntypedCap` does. So a retype never needs to clear. Device untyped
//! memory is MMIO: it is never cleared, and a reset only moves its watermark.
//!
//! As in seL4, the watermark lives in the untyped capability: the capability
//! system (crate `kcap`, C11) rebuilds an [`Untyped`] from a capability with
//! [`Untyped::from_parts`], and writes the watermark back after each change.

use crate::{PAGE_SHIFT, align_down, align_up};

/// The smallest piece: one page.
pub const MIN_BITS: u8 = PAGE_SHIFT as u8;
/// The largest piece: 128 TiB, the direct map's reach.
pub const MAX_BITS: u8 = 47;

/// The largest RAM boot piece, 2^26 octets, 64 MiB (C19a; ADR 0074, rule
/// 1), so that the root server divides the node's RAM between fault pages
/// and untyped memory in steps of at most that. Device pieces have no such
/// limit.
pub const RAM_PIECE_BITS: u8 = 26;

/// Splits `[start, end)` into naturally aligned power-of-two pieces, largest
/// first where alignment allows, between [`MIN_BITS`] and [`MAX_BITS`]. The
/// range is first rounded inward to pages. Yields `(base, bits)`.
pub fn decompose(start: u64, end: u64) -> impl Iterator<Item = (u64, u8)> {
    decompose_max(start, end, MAX_BITS)
}

/// [`decompose`], with no piece above `2^max_bits` octets: a larger one is
/// divided into pieces of that size. `max_bits` is held between
/// [`MIN_BITS`] and [`MAX_BITS`].
pub fn decompose_max(start: u64, end: u64, max_bits: u8) -> impl Iterator<Item = (u64, u8)> {
    let max = max_bits.clamp(MIN_BITS, MAX_BITS) as u32;
    let mut at = align_up(start, 1 << MIN_BITS).unwrap_or(u64::MAX);
    let end = align_down(end, 1 << MIN_BITS);
    core::iter::from_fn(move || {
        if at >= end {
            return None;
        }
        let align = if at == 0 { 64 } else { at.trailing_zeros() };
        let fits = 63 - (end - at).leading_zeros();
        let bits = align.min(fits).min(max) as u8;
        let piece = (at, bits);
        at += 1 << bits;
        Some(piece)
    })
}

/// The boot pieces of one range of boot memory, in address order: RAM in
/// pieces of at most [`RAM_PIECE_BITS`], device memory in pieces of up to
/// [`MAX_BITS`]. The kernel's boot, [`store_piece`] and [`piece_at`] all
/// divide memory with this one function (kernel specification K91), so
/// they agree on every piece.
pub fn split(start: u64, end: u64, device: bool) -> impl Iterator<Item = (u64, u8)> {
    decompose_max(start, end, if device { MAX_BITS } else { RAM_PIECE_BITS })
}

/// The `k`th boot piece of `ranges`, each a start, an end and whether it is
/// device memory, in the order the kernel split them ([`split`]): its base,
/// its bits and whether it is device memory. `None` past the last.
///
/// Splitting a range in two around one of its own pieces leaves its other
/// pieces as they were, so ranges that leave the store's piece out this way
/// give the pieces of the untyped CNodes, in their order.
pub fn piece_at(
    ranges: impl IntoIterator<Item = (u64, u64, bool)>,
    k: usize,
) -> Option<(u64, u8, bool)> {
    ranges
        .into_iter()
        .flat_map(|(s, e, device)| split(s, e, device).map(move |(b, bits)| (b, bits, device)))
        .nth(k)
}

/// The ranges the root server is told its boot pieces come from (C19a;
/// kernel specification K91), for [`piece_at`]: `ram`, then `device`, each
/// a start and an end in address order, rounded inward to pages as
/// [`split`] rounds them, with the RAM range that holds the store's piece
/// cut in two around it. An empty range is left out. So [`piece_at`] on
/// them gives the pieces [`BootPlacer`] puts in the untyped CNodes, in
/// their order. `ram_end` is [`BootPlacer::ram_end`]: the RAM from there on
/// went unused, so it is left out, or every device piece's place would be
/// off by the RAM pieces dropped. Cutting a range where one of its pieces
/// starts leaves the pieces before it as they were.
pub fn boot_ranges(
    ram: impl IntoIterator<Item = (u64, u64)>,
    device: impl IntoIterator<Item = (u64, u64)>,
    store: Option<(u64, u8)>,
    ram_end: u64,
) -> impl Iterator<Item = (u64, u64, bool)> {
    let cut = store.map_or((u64::MAX, u64::MAX), |(base, bits)| {
        (base, base + (1 << bits))
    });
    let pages = |(s, e): (u64, u64)| {
        let page = 1 << MIN_BITS;
        (align_up(s, page).unwrap_or(u64::MAX), align_down(e, page))
    };
    let ram = ram.into_iter().map(pages).flat_map(move |(s, e)| {
        let e = e.min(ram_end);
        if s <= cut.0 && cut.1 <= e {
            [(s, cut.0, false), (cut.1, e, false)]
        } else {
            [(s, e, false), (e, e, false)]
        }
    });
    let device = device.into_iter().map(pages).map(|(s, e)| (s, e, true));
    ram.chain(device).filter(|&(s, e, _)| s < e)
}

/// The smallest boot piece the root job's store takes at boot: 2^23 octets,
/// 8 MiB (C17b; ADR 0048, rule 1). Its pages pay for the root
/// server's first page tables and mapping records.
pub const STORE_PIECE_BITS: u8 = 23;

/// The RAM boot piece the kernel gives the root job's store at boot
/// (C17b): of the pieces [`split`] makes of `ram`, the smallest of at
/// least `2^min_bits` octets, the lowest address on a tie. `ram` is the
/// RAM left once the boot allocator is sealed, in address order. `None`
/// when no piece is that large.
pub fn store_piece(ram: impl IntoIterator<Item = (u64, u64)>, min_bits: u8) -> Option<(u64, u8)> {
    ram.into_iter()
        .flat_map(|(s, e)| split(s, e, false))
        .filter(|&(_, bits)| bits >= min_bits)
        // The first of the smallest: `min_by_key` keeps the first of equal
        // keys, and the pieces come in address order.
        .min_by_key(|&(_, bits)| bits)
}

/// Where a boot piece goes (kernel specification, "Boot memory"; C17b).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Placement {
    /// The root job's store: the one piece [`store_piece`] chose. It never
    /// takes a slot in the boot capability space.
    Store,
    /// The next slot of the untyped CNodes.
    Space,
    /// Nowhere: the untyped CNodes are full. The piece goes unused.
    Dropped,
}

/// Places the boot pieces in order, RAM before device memory: the chosen
/// store piece in the store, whatever came before it, and every other piece
/// in the untyped CNodes up to their capacity. Handling the store's piece
/// before the capacity check means the store always gets it, and the CNodes
/// have no gap where it would have been.
///
/// **Device memory first in need** (C19a). RAM in pieces of 64 MiB can fill
/// the CNodes alone, from about 128 GiB on, and a node with no device
/// memory can drive nothing. So the device pieces' room is kept, and RAM
/// has what is left: past it, the RAM pieces of the highest addresses are
/// dropped.
#[derive(Clone, Copy, Debug)]
pub struct BootPlacer {
    store: Option<(u64, u8)>,
    capacity: usize,
    /// How many RAM pieces the CNodes have room for.
    ram_capacity: usize,
    placed: usize,
    ram_end: u64,
}

impl BootPlacer {
    /// A placer for at most `capacity` pieces in the CNodes, `device` of
    /// them kept for that many device pieces, with the store's piece, if
    /// any.
    pub const fn new(store: Option<(u64, u8)>, capacity: usize, device: usize) -> BootPlacer {
        BootPlacer {
            store,
            capacity,
            ram_capacity: capacity.saturating_sub(device),
            placed: 0,
            ram_end: u64::MAX,
        }
    }

    /// Where the piece `(base, bits)` goes.
    pub fn place(&mut self, base: u64, bits: u8, device: bool) -> Placement {
        if !device && self.store == Some((base, bits)) {
            // Once: a piece is never yielded twice, but a second call with
            // the same piece must not reach the store again.
            self.store = None;
            return Placement::Store;
        }
        let capacity = if device {
            self.capacity
        } else {
            self.ram_capacity
        };
        if self.placed >= capacity {
            if !device {
                self.ram_end = self.ram_end.min(base);
            }
            return Placement::Dropped;
        }
        self.placed += 1;
        Placement::Space
    }

    /// How many pieces went to the CNodes.
    pub const fn placed(&self) -> usize {
        self.placed
    }

    /// Where the RAM that went unused starts, for [`boot_ranges`]: the
    /// first dropped RAM piece's base, and `u64::MAX` if none was dropped.
    /// Only the store's piece can lie past it and be used.
    pub const fn ram_end(&self) -> u64 {
        self.ram_end
    }
}

/// What a retype makes (C10's, C11's, C12's, C13b's, C14's, C15's and C16's
/// objects; later chunks add theirs).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ObjectType {
    /// A smaller piece of untyped memory, of `2^bits` bytes.
    Untyped(u8),
    /// A 4 KiB frame.
    Frame4K,
    /// A 2 MiB frame.
    Frame2M,
    /// A 1 GiB frame.
    Frame1G,
    /// A translation table, at any level: 4 KiB.
    PageTable,
    /// An address space: its level-0 table at offset 0, then a 4 KiB kernel
    /// record. The record is a 32-byte header, the ASID word, the space's
    /// job, the root of its mapping records' tree and a spare word, then
    /// one capability slot, the park slot that deletion uses (kernel
    /// specification K07). Its mappings' copies live in their mapping
    /// records (C15), so C11's binding slots went with C16. The level-0
    /// table needs all 512 entries for a 48-bit lower half, so the record
    /// can't live inside it, and the object stays 8 KiB.
    AddressSpace,
    /// A CNode of `2^radix` capability slots of 32 bytes each, with a radix
    /// from [`MIN_RADIX`] to [`MAX_RADIX`] (C11; ADR 0049, rule 1).
    CNode(u8),
    /// An endpoint: 64 bytes, its queue's state and roots (C14; kernel
    /// specification K07 and K25).
    Endpoint,
    /// A thread: 2 KiB, its eight capability slots first, then its saved
    /// registers and its scheduling state (C12; kernel specification K07).
    Thread,
    /// A scheduling context of `2^bits` bytes, from
    /// [`MIN_SCHED_CONTEXT_BITS`] to [`MAX_SCHED_CONTEXT_BITS`]: a header,
    /// then its refills. Its size sets how many refills it can hold, as in
    /// seL4 (C12; kernel specification K15).
    SchedContext(u8),
    /// A reply object: 128 bytes (C12; kernel specification, "Passive
    /// servers and taking a context back").
    Reply,
    /// An eventcount: 64 bytes, its count, its waiters' tree and its links
    /// on a core's work list (C14; ADR 0053, rule 1; kernel specification
    /// K07).
    Eventcount,
    /// A wait set of `2^bits` bytes, from [`MIN_WAIT_SET_BITS`] to
    /// [`MAX_WAIT_SET_BITS`]: its slot array in the first half, then a
    /// header and one queue node per entry. Its size sets how many entries
    /// it holds, `2^(bits - 6) - 1`, at most 60, as a CNode's radix sets its
    /// slots (C14; ADR 0053, rule 4; kernel specification K33).
    WaitSet(u8),
    /// An anonymous memory object: a 512-byte record, its two capability
    /// slots first (slot 0 the park slot, slot 1 a pager-backed object's
    /// copy of its pager's endpoint), then its page index's root, its
    /// lists and its op record. Its frames, page-index nodes and other
    /// small records come from its job, never from this piece (C15; ADR
    /// 0057, rule 1; kernel specification K02 and K07).
    MemoryObject,
    /// A pager-backed memory object: the same 512-byte record, whose
    /// retype yields the pager capability, from which the pager derives
    /// memory-object capabilities (C15; ADR 0057, rules 5 and 6).
    PagerObject,
    /// A device memory object of `2^bits` bytes, from [`MIN_BITS`] to
    /// [`MAX_BITS`], made only from device untyped memory. It has no
    /// record: its capability names the range, as a frame's does, so the
    /// kernel never keeps a record in MMIO (C15; ADR 0057, rule 1).
    DeviceMemory(u8),
    /// One of the ITS's shared tables, of `2^bits` bytes from
    /// [`MIN_ITS_TABLE_BITS`] to [`MAX_ITS_TABLE_BITS`]: its command queue,
    /// device table or collection table (C13b; kernel specification K38).
    /// Only the kernel makes one, when the root server sets the ITS up.
    ItsTable(u8),
    /// An ITS device, of `2^bits` bytes from [`MIN_ITS_DEVICE_BITS`] to
    /// [`MAX_ITS_DEVICE_BITS`]: a 256-byte header, then the device's
    /// interrupt translation table (C13b). Only the kernel makes one, for an
    /// MSI request.
    ItsDevice(u8),
    /// One of the SMMUv3's shared tables, of `2^bits` bytes from
    /// [`MIN_SMMU_TABLE_BITS`] to [`MAX_SMMU_TABLE_BITS`]: its stream table,
    /// command queue or event queue (C20a; ADR 0075, rule 2; kernel
    /// specification K85). Only the kernel makes one, when the root server
    /// sets the SMMU up.
    SmmuTable(u8),
    /// A device, of `2^bits` bytes from [`MIN_DMA_DEVICE_BITS`] to
    /// [`MAX_DMA_DEVICE_BITS`]: a page of capability slots and its header, a
    /// page of its DMA mappings' records, and, where an SMMU translates for
    /// it, its I/O address space's tables (C20a; ADR 0075, rule 3). Only the
    /// kernel makes one, from a device-control capability.
    DmaDevice(u8),
    /// A job: a 2 KiB record, aligned to its size, its ten capability
    /// slots first (slot 0 the park slot, slot 1 its memory endpoint's
    /// copy, slots 2 to 9 its first object pieces), then its place in the
    /// job tree, its accounts, its CPU shares and its long operation (C16;
    /// ADR 0058, rule 1; kernel specification K07). Only the kernel's
    /// make-child operation makes one, from the parent's memory: a plain
    /// retype to a job is refused, so every job has a parent.
    Job,
}

/// The size of an address space object, in bits: 8 KiB.
pub const ADDRESS_SPACE_BITS: u8 = 13;
/// log2 of a capability slot's size: 32 bytes, as seL4's `cte_t` on AArch64.
pub const SLOT_BITS: u8 = 5;
/// The smallest CNode radix: two slots.
pub const MIN_RADIX: u8 = 1;
/// The largest CNode radix: a CNode of 2^47 bytes, the largest piece.
pub const MAX_RADIX: u8 = MAX_BITS - SLOT_BITS;
/// The size of an endpoint, in bits: 64 bytes (C14; K07).
pub const ENDPOINT_BITS: u8 = 6;
/// The size of a thread, in bits: 2 KiB (kernel specification K07).
pub const THREAD_BITS: u8 = 11;
/// The smallest scheduling context, in bits: 256 bytes (K15).
pub const MIN_SCHED_CONTEXT_BITS: u8 = 8;
/// The largest scheduling context, in bits: 4 KiB (K15).
pub const MAX_SCHED_CONTEXT_BITS: u8 = 12;
/// The size of a reply object, in bits: 128 bytes.
pub const REPLY_BITS: u8 = 7;
/// The size of an eventcount, in bits: 64 bytes (C14; K07).
pub const EVENTCOUNT_BITS: u8 = 6;
/// The smallest wait set, in bits: 128 bytes, one entry (K33).
pub const MIN_WAIT_SET_BITS: u8 = 7;
/// The largest wait set, in bits: 4 KiB, 60 entries (K33; ADR 0053, rule 4).
pub const MAX_WAIT_SET_BITS: u8 = 12;
/// The smallest and largest ITS shared table, in bits: 4 KiB, one ITS page,
/// to 2 MiB, the largest flat device table (C13b; K38).
pub const MIN_ITS_TABLE_BITS: u8 = 12;
pub const MAX_ITS_TABLE_BITS: u8 = 21;
/// The smallest and largest ITS device, in bits: 512 bytes to 4 KiB
/// (C13b).
pub const MIN_ITS_DEVICE_BITS: u8 = 9;
pub const MAX_ITS_DEVICE_BITS: u8 = 12;
/// The smallest and largest SMMUv3 shared table, in bits: 4 KiB, a queue of
/// one page, to 4 MiB, a linear stream table of 2^16 entries of 64 bytes
/// (C20a; K85).
pub const MIN_SMMU_TABLE_BITS: u8 = 12;
pub const MAX_SMMU_TABLE_BITS: u8 = 22;
/// The smallest and largest device, in bits: 8 KiB, its two pages, to 2 MiB
/// (C20a).
pub const MIN_DMA_DEVICE_BITS: u8 = 13;
pub const MAX_DMA_DEVICE_BITS: u8 = 21;
/// The most entries a wait set holds (ADR 0053, rule 4).
pub const MAX_WAIT_SET_ENTRIES: u64 = 60;
/// The size of a memory object's record, in bits: 512 bytes (C15; kernel
/// specification K07).
pub const MEMORY_OBJECT_BITS: u8 = 9;
/// The size of a job's record, in bits: 2 KiB, as a thread's (C16; kernel
/// specification K07).
pub const JOB_BITS: u8 = 11;

/// The entries a wait set of `2^bits` bytes holds: its first half is
/// `2^(bits - 6)` capability slots, of which slot 0 is the park slot, so
/// `2^(bits - 6) - 1`, at most [`MAX_WAIT_SET_ENTRIES`]: 1, 3, 7, 15, 31
/// or 60 (K33). 0 for a size out of range.
pub const fn wait_set_entries(bits: u8) -> u64 {
    if bits < MIN_WAIT_SET_BITS || bits > MAX_WAIT_SET_BITS {
        return 0;
    }
    let n = (1u64 << (bits - 6)) - 1;
    if n > MAX_WAIT_SET_ENTRIES {
        MAX_WAIT_SET_ENTRIES
    } else {
        n
    }
}

impl ObjectType {
    /// log2 of the object's size in bytes.
    pub const fn size_bits(self) -> u8 {
        match self {
            ObjectType::Untyped(bits) => bits,
            ObjectType::Frame4K | ObjectType::PageTable => 12,
            ObjectType::Frame2M => 21,
            ObjectType::Frame1G => 30,
            ObjectType::AddressSpace => ADDRESS_SPACE_BITS,
            ObjectType::CNode(radix) => radix.saturating_add(SLOT_BITS),
            ObjectType::Endpoint => ENDPOINT_BITS,
            ObjectType::Thread => THREAD_BITS,
            ObjectType::SchedContext(bits) => bits,
            ObjectType::Reply => REPLY_BITS,
            ObjectType::Eventcount => EVENTCOUNT_BITS,
            ObjectType::WaitSet(bits) => bits,
            ObjectType::MemoryObject | ObjectType::PagerObject => MEMORY_OBJECT_BITS,
            ObjectType::DeviceMemory(bits) => bits,
            ObjectType::ItsTable(bits) | ObjectType::ItsDevice(bits) => bits,
            ObjectType::SmmuTable(bits) | ObjectType::DmaDevice(bits) => bits,
            ObjectType::Job => JOB_BITS,
        }
    }

    /// Whether the size argument is in range: an untyped size from
    /// [`MIN_BITS`] to [`MAX_BITS`], a CNode radix from [`MIN_RADIX`] to
    /// [`MAX_RADIX`], a scheduling context's size from
    /// [`MIN_SCHED_CONTEXT_BITS`] to [`MAX_SCHED_CONTEXT_BITS`], a wait
    /// set's from [`MIN_WAIT_SET_BITS`] to [`MAX_WAIT_SET_BITS`], an ITS
    /// table's, an ITS device's, an SMMU table's and a device's within their
    /// bounds. Other types take no
    /// size.
    pub const fn size_ok(self) -> bool {
        match self {
            ObjectType::Untyped(bits) => bits >= MIN_BITS && bits <= MAX_BITS,
            ObjectType::CNode(radix) => radix >= MIN_RADIX && radix <= MAX_RADIX,
            ObjectType::SchedContext(bits) => {
                bits >= MIN_SCHED_CONTEXT_BITS && bits <= MAX_SCHED_CONTEXT_BITS
            }
            ObjectType::WaitSet(bits) => bits >= MIN_WAIT_SET_BITS && bits <= MAX_WAIT_SET_BITS,
            ObjectType::DeviceMemory(bits) => bits >= MIN_BITS && bits <= MAX_BITS,
            ObjectType::ItsTable(bits) => bits >= MIN_ITS_TABLE_BITS && bits <= MAX_ITS_TABLE_BITS,
            ObjectType::ItsDevice(bits) => {
                bits >= MIN_ITS_DEVICE_BITS && bits <= MAX_ITS_DEVICE_BITS
            }
            ObjectType::SmmuTable(bits) => {
                bits >= MIN_SMMU_TABLE_BITS && bits <= MAX_SMMU_TABLE_BITS
            }
            ObjectType::DmaDevice(bits) => {
                bits >= MIN_DMA_DEVICE_BITS && bits <= MAX_DMA_DEVICE_BITS
            }
            _ => true,
        }
    }

    /// Whether device untyped memory can make it. Device memory makes only
    /// frames, device memory objects and smaller device untyped pieces: the
    /// kernel never keeps its own records in MMIO, and the ITS and the SMMU
    /// read their tables from RAM.
    pub const fn allowed_from_device(self) -> bool {
        matches!(
            self,
            ObjectType::Untyped(_)
                | ObjectType::Frame4K
                | ObjectType::Frame2M
                | ObjectType::Frame1G
                | ObjectType::DeviceMemory(_)
        )
    }

    /// Whether only device untyped memory can make it: a device memory
    /// object names device memory, never RAM (C15).
    pub const fn device_only(self) -> bool {
        matches!(self, ObjectType::DeviceMemory(_))
    }
}

/// Why a retype failed. Nothing was changed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RetypeError {
    /// A count of zero.
    ZeroCount,
    /// An untyped size outside [`MIN_BITS`] to [`MAX_BITS`].
    BadSize,
    /// The object is larger than the whole piece.
    TooBig,
    /// The free part of the piece can't hold that many.
    NoRoom,
    /// Device untyped memory can't make that type.
    DeviceMemory,
    /// RAM untyped memory can't make that type: a device memory object
    /// (C15).
    NotDevice,
}

/// A piece of untyped memory.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Untyped {
    base: u64,
    bits: u8,
    device: bool,
    /// Bytes from `base` that have been retyped. During a reset, the bytes
    /// below it that are still to be cleared.
    watermark: u64,
}

impl Untyped {
    /// A free piece of `2^bits` bytes at `base`, which must be aligned to its
    /// size. RAM pieces must already be zero.
    pub const fn new(base: u64, bits: u8, device: bool) -> Option<Self> {
        Self::from_parts(base, bits, device, 0)
    }

    /// A piece with its watermark, as an untyped capability records it (C11).
    /// `None` if the piece is misaligned, of a size out of range, or the
    /// watermark lies beyond its end.
    pub const fn from_parts(base: u64, bits: u8, device: bool, watermark: u64) -> Option<Self> {
        if bits < MIN_BITS || bits > MAX_BITS || base & ((1 << bits) - 1) != 0 {
            return None;
        }
        if watermark > 1 << bits {
            return None;
        }
        Some(Self {
            base,
            bits,
            device,
            watermark,
        })
    }

    /// Marks the whole piece used, as seL4's `setUntypedCapAsFull` does when
    /// an untyped capability is copied: two capabilities to one piece then
    /// never hand out the same memory. The piece makes objects again only
    /// after a reset, once nothing derives from it.
    pub fn set_full(&mut self) {
        self.watermark = self.size();
    }

    pub const fn base(&self) -> u64 {
        self.base
    }

    pub const fn bits(&self) -> u8 {
        self.bits
    }

    pub const fn size(&self) -> u64 {
        1 << self.bits
    }

    pub const fn is_device(&self) -> bool {
        self.device
    }

    pub const fn watermark(&self) -> u64 {
        self.watermark
    }

    /// Bytes still free above the watermark.
    pub const fn free(&self) -> u64 {
        self.size() - self.watermark
    }

    /// Makes `count` objects of type `ty`, and returns the physical address
    /// of the first. They lie one after another, each aligned to its size.
    pub fn retype(&mut self, ty: ObjectType, count: u64) -> Result<u64, RetypeError> {
        if count == 0 {
            return Err(RetypeError::ZeroCount);
        }
        if !ty.size_ok() {
            return Err(RetypeError::BadSize);
        }
        if self.device && !ty.allowed_from_device() {
            return Err(RetypeError::DeviceMemory);
        }
        if !self.device && ty.device_only() {
            return Err(RetypeError::NotDevice);
        }
        let bits = ty.size_bits();
        if bits > self.bits {
            return Err(RetypeError::TooBig);
        }
        let size = 1u64 << bits;
        let start = align_up(self.watermark, size).ok_or(RetypeError::NoRoom)?;
        let end = count
            .checked_mul(size)
            .and_then(|total| start.checked_add(total))
            .filter(|&end| end <= self.size())
            .ok_or(RetypeError::NoRoom)?;
        self.watermark = end;
        Ok(self.base + start)
    }

    /// Begins a reset, once nothing made from the piece is left (the
    /// capability system checks that through the derivation tree, as seL4
    /// does). A device piece is
    /// never cleared, so its watermark drops to zero at once. A RAM piece
    /// keeps its watermark, which [`Untyped::reset_step`] lowers.
    pub fn begin_reset(&mut self) {
        if self.device {
            self.watermark = 0;
        }
    }

    /// The next range to clear, from the top down, in chunks of `chunk`
    /// bytes (a power of two, at least a page), or `None` when the reset is
    /// done. The watermark is lowered to the range's start: the caller clears
    /// the range before it next releases the kernel lock, so a reset that
    /// is preempted resumes from the watermark. A device piece yields
    /// nothing: MMIO is never written.
    pub fn reset_step(&mut self, chunk: u64) -> Option<(u64, u64)> {
        assert!(
            chunk.is_power_of_two(),
            "reset chunk must be a power of two"
        );
        if self.device {
            self.watermark = 0;
            return None;
        }
        if self.watermark == 0 {
            return None;
        }
        let start = align_down(self.watermark - 1, chunk);
        let len = self.watermark - start;
        self.watermark = start;
        Some((self.base + start, len))
    }
}
