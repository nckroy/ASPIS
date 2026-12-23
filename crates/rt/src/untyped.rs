// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The process's untyped memory, for its own objects (kernel
//! specification K64; ADR 0060, rule 7).
//!
//! A spawned process gets the spawn memory past its skeleton as aligned
//! power-of-two pieces, and the root server the boot's untyped memory; the
//! startup block's UNTYPED record lists them (C17b). [`Pool`] keeps,
//! per piece, a watermark that mirrors the kernel's retype: each object is
//! aligned to its size, after the last one made (`kmem::untyped`). It
//! makes an object from the smallest piece it fits, so large pieces stay
//! whole for large objects.
//!
//! **Stale entries.** A piece may have been used or deleted by someone the
//! pool doesn't see: the root server's list names every boot piece, and a
//! revoke above a piece empties its slot. A retype refused with
//! `no_memory` marks the piece spent and tries the next. The kernel
//! refuses a bad destination with `invalid_capability` or `wrong_kind`
//! too, so on those the pool first asks `cnode/identify` of the slot an
//! invocation of the piece reaches (`crate::identify::reached`): at
//! depth 64, which names every piece the startup block lists, the root
//! server's in its untyped CNodes included, and at the depth the
//! process's CNode record gives when that fails. If it is still untyped
//! memory, the destination was at fault and the refusal is returned, with
//! the piece kept; if it is a CNode short of 64 bits, a CNode the record
//! doesn't hold, the pool can't tell, and keeps the piece and returns the
//! refusal too; otherwise the piece is marked spent and the next tried.
//! So a stale entry costs one to three calls, and a bad destination two
//! or three calls and no piece. With no root CNode recorded the pool
//! can't ask, and takes either refusal as the piece's. Device pieces are
//! never used: they make only frames and device memory.
//!
//! [`physical`] says where the root server's pieces lie in physical memory,
//! from the startup block's RANGES record (K91), which only the root
//! server's block has.
//!
//! [`Piece`] is a whole untyped capability and its size: what the spawn
//! engine's `begin` takes as a child's memory ([`Pool::carve`] makes one).

use aspis_interfaces::aspis::kernel::untyped::v1 as untyped;
use aspis_object_id::well_known;
use aspis_startup_block::{MAX_PIECE_BITS, MIN_PIECE_BITS, Untyped as UntypedRecord};
use idl_rt::error::{CallError, ErrorKind};
use idl_rt::kernel::Slot;

use crate::cspace;
use crate::identify::reached;
use crate::kernel::Untyped;
use crate::slots::CSlot;
use crate::start::Start;

/// A whole untyped capability and its size: the spawn engine's memory
/// handle.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Piece {
    /// Its capability address.
    pub slot: u64,
    /// Its size, as a power of two.
    pub bits: u8,
}

/// The physical address of UNTYPED's piece `k` (K91), for the root server:
/// it divides the startup block's RANGES with the kernel's own function
/// (`kmem::untyped::piece_at`) and takes the `k`th piece. `None` in a
/// process without RANGES, which is every other one; past the last piece;
/// for a piece past the ranges the block had room for; and if the piece's
/// size or kind isn't what UNTYPED says, so a disagreement never gives a
/// wrong address. It counts pieces from the first, so it takes time in
/// proportion to `k`.
pub fn physical(start: &Start<'_>, k: usize) -> Option<u64> {
    let (_, piece) = start.block.untyped?.iter().nth(k)?;
    let ranges = start.block.ranges?;
    let ranges = ranges.iter().map(|r| (r.base, r.end(), r.device));
    let (base, bits, device) = kmem::untyped::piece_at(ranges, k)?;
    (bits == piece.bits && device == piece.device).then_some(base)
}

/// Every piece of UNTYPED with its physical address, for the root server:
/// its capability's address, what it is, and where it starts. One that
/// [`physical`] gives no address for is left out. It walks the pieces once,
/// so whoever wants more than one address uses this.
pub fn placed<'s>(
    start: &'s Start<'_>,
) -> impl Iterator<Item = (u64, aspis_startup_block::Piece, u64)> + 's {
    let ranges = start.block.ranges.iter().flat_map(|r| r.iter());
    let bases = ranges.flat_map(|r| {
        let all = kmem::untyped::split(r.base, r.end(), r.device);
        all.map(move |(base, bits)| (base, bits, r.device))
    });
    let pieces = start.block.untyped.iter().flat_map(|u| u.iter());
    pieces
        .zip(bases)
        .filter_map(|((address, piece), (base, bits, device))| {
            let same = bits == piece.bits && device == piece.device;
            same.then_some((address, piece, base))
        })
}

/// Makes `count` objects of `ty` from the untyped memory at `from` into
/// consecutive slots from `dest`: for memory that is in no [`Pool`], as
/// device memory never is.
pub fn retype(
    from: u64,
    ty: Object,
    count: u64,
    dest: &CSlot,
) -> Result<(), CallError<'static, untyped::errors::Error<'static>>> {
    untyped::Calls::retype(
        &Untyped::from(Slot(from)),
        ty.kind(),
        ty.size_arg(),
        Slot(dest.root),
        dest.node_index,
        dest.node_depth,
        dest.offset,
        count,
    )
}

/// What a retype makes, with the size argument retype takes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Object {
    /// Untyped memory of `2^bits` octets.
    Untyped(u8),
    /// A CNode of `2^radix` slots.
    CNode(u8),
    AddressSpace,
    Endpoint,
    Thread,
    /// A scheduling context of `2^bits` octets, 8 to 12.
    SchedContext(u8),
    Reply,
    Eventcount,
    /// A wait set of `2^bits` octets, 7 to 12.
    WaitSet(u8),
}

/// The object sizes the kernel's retype uses (`kmem::untyped`; kernel
/// specification K07), as powers of two.
pub mod size {
    pub const ADDRESS_SPACE: u8 = 13;
    pub const SLOT: u8 = 5;
    pub const ENDPOINT: u8 = 6;
    pub const THREAD: u8 = 11;
    pub const REPLY: u8 = 7;
    pub const EVENTCOUNT: u8 = 6;
    /// A memory object's record, which `make_memory` and `clone` make from
    /// the piece; its pages come from the job.
    pub const MEMORY_OBJECT: u8 = 9;
}

impl Object {
    /// Its `kind`, as retype takes it.
    pub fn kind(self) -> untyped::types::Kind {
        use aspis_object_id::well_known as wk;
        untyped::types::Kind(match self {
            Object::Untyped(_) => wk::KERNEL_UNTYPED,
            Object::CNode(_) => wk::KERNEL_CNODE,
            Object::AddressSpace => wk::KERNEL_ADDRESS_SPACE,
            Object::Endpoint => wk::KERNEL_ENDPOINT,
            Object::Thread => wk::KERNEL_THREAD,
            Object::SchedContext(_) => wk::KERNEL_SCHED_CONTEXT,
            Object::Reply => wk::KERNEL_REPLY,
            Object::Eventcount => wk::KERNEL_EVENTCOUNT,
            Object::WaitSet(_) => wk::KERNEL_WAIT_SET,
        })
    }

    /// Retype's `size_bits`: the size argument, 0 for a fixed size.
    pub fn size_arg(self) -> u8 {
        match self {
            Object::Untyped(b)
            | Object::CNode(b)
            | Object::SchedContext(b)
            | Object::WaitSet(b) => b,
            _ => 0,
        }
    }

    /// Its size in octets, as a power of two.
    pub fn bits(self) -> u8 {
        match self {
            Object::Untyped(b) | Object::SchedContext(b) | Object::WaitSet(b) => b,
            Object::CNode(radix) => radix.saturating_add(size::SLOT),
            Object::AddressSpace => size::ADDRESS_SPACE,
            Object::Endpoint => size::ENDPOINT,
            Object::Thread => size::THREAD,
            Object::Reply => size::REPLY,
            Object::Eventcount => size::EVENTCOUNT,
        }
    }
}

/// Why the pool made nothing.
#[derive(Clone, Debug, PartialEq)]
pub enum AllocError {
    /// No piece has room: the caller asks its manager, or the memory
    /// service, for more.
    NoMemory,
    /// The kernel refused the call for another reason.
    Retype(CallError<'static, untyped::errors::Error<'static>>),
}

/// One piece: its capability address, and its size, device bit, spent bit
/// and watermark packed in a word.
#[derive(Clone, Copy, Debug, Default)]
struct Entry {
    address: u64,
    meta: u64,
}

/// The watermark: bits 0 to 47, so up to a 2^47-octet piece's size.
const WATERMARK: u64 = (1 << 48) - 1;
const BITS_SHIFT: u32 = 48;
const DEVICE: u64 = 1 << 62;
const SPENT: u64 = 1 << 63;

impl Entry {
    fn bits(self) -> u8 {
        ((self.meta >> BITS_SHIFT) & 0x3f) as u8
    }
    fn watermark(self) -> u64 {
        self.meta & WATERMARK
    }
    fn usable(self) -> bool {
        self.meta & (DEVICE | SPENT) == 0
    }
    /// Where `count` objects of `2^bits` octets would start and end, as
    /// the kernel's retype places them, or None if they don't fit.
    fn fit(self, bits: u8, count: u64) -> Option<(u64, u64)> {
        let size = 1u64.checked_shl(u32::from(bits))?;
        let piece = 1u64.checked_shl(u32::from(self.bits()))?;
        if bits > self.bits() {
            return None;
        }
        let start = self.watermark().checked_next_multiple_of(size)?;
        let end = count.checked_mul(size)?.checked_add(start)?;
        (end <= piece).then_some((start, end))
    }
}

/// A process's untyped pieces, up to `N` (module docs).
#[derive(Clone, Debug)]
pub struct Pool<const N: usize> {
    entries: [Entry; N],
    len: usize,
}

impl<const N: usize> Default for Pool<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> Pool<N> {
    /// An empty pool.
    pub const fn new() -> Pool<N> {
        Pool {
            entries: [Entry {
                address: 0,
                meta: 0,
            }; N],
            len: 0,
        }
    }

    /// The startup block's pieces, the first `N`, each fresh.
    pub fn from_block(u: &UntypedRecord<'_>) -> Pool<N> {
        let mut p = Pool::new();
        p.load(Some(u));
        p
    }

    /// Forgets every piece, then takes the startup block's, the first `N`,
    /// each fresh, in place: so a large pool is never built on the stack.
    pub fn load(&mut self, u: Option<&UntypedRecord<'_>>) {
        self.len = 0;
        for (address, piece) in u.iter().flat_map(|u| u.iter()) {
            self.add(address, piece.bits, piece.device);
        }
    }

    /// Adds a fresh piece of `2^bits` octets at `address`. Whether it was
    /// taken: not when the pool is full, nor when `bits` is outside the
    /// startup block's 12 to 47, the sizes the watermark holds.
    pub fn add(&mut self, address: u64, bits: u8, device: bool) -> bool {
        if !(MIN_PIECE_BITS..=MAX_PIECE_BITS).contains(&bits) {
            return false;
        }
        let Some(e) = self.entries.get_mut(self.len) else {
            return false;
        };
        *e = Entry {
            address,
            meta: (u64::from(bits) << BITS_SHIFT) | if device { DEVICE } else { 0 },
        };
        self.len += 1;
        true
    }

    /// The pieces held.
    pub fn len(&self) -> usize {
        self.len
    }

    /// Whether it holds none.
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Each piece's address and size, its watermark, and whether it is
    /// still used: for tests and diagnostics.
    pub fn pieces(&self) -> impl Iterator<Item = (u64, u8, u64, bool)> + '_ {
        self.entries
            .iter()
            .take(self.len)
            .map(|e| (e.address, e.bits(), e.watermark(), e.usable()))
    }

    /// Octets free above the usable pieces' watermarks.
    pub fn free(&self) -> u64 {
        self.entries
            .iter()
            .take(self.len)
            .filter(|e| e.usable())
            .map(|e| (1u64 << e.bits()).saturating_sub(e.watermark()))
            .sum()
    }

    /// The usable piece, by index, with the smallest size that fits `count`
    /// objects of `2^bits` octets; the first such on a tie.
    fn choose(&self, bits: u8, count: u64) -> Option<(usize, u64)> {
        let mut best: Option<(usize, u8, u64)> = None;
        for (i, e) in self.entries.iter().take(self.len).enumerate() {
            if !e.usable() {
                continue;
            }
            let Some((_, end)) = e.fit(bits, count) else {
                continue;
            };
            if best.is_none_or(|(_, b, _)| e.bits() < b) {
                best = Some((i, e.bits(), end));
            }
        }
        best.map(|(i, _, end)| (i, end))
    }

    /// Runs `call` on the best piece for `count` objects of `2^bits`
    /// octets, and on success moves its watermark; marks a stale piece
    /// spent and tries the next, and returns a refusal the destination
    /// caused (module docs). Returns the piece's index.
    fn with_piece(
        &mut self,
        bits: u8,
        count: u64,
        mut call: impl FnMut(Untyped) -> Result<(), CallError<'static, untyped::errors::Error<'static>>>,
    ) -> Result<usize, AllocError> {
        loop {
            let (i, end) = self.choose(bits, count).ok_or(AllocError::NoMemory)?;
            let e = self.entries.get_mut(i).ok_or(AllocError::NoMemory)?;
            match call(Untyped::from(Slot(e.address))) {
                Ok(()) => {
                    e.meta = (e.meta & !WATERMARK) | (end & WATERMARK);
                    return Ok(i);
                }
                Err(err) if no_memory(&err) => e.meta |= SPENT,
                Err(err) if maybe_stale(&err) && still_untyped(e.address) == Some(false) => {
                    e.meta |= SPENT
                }
                Err(err) => return Err(AllocError::Retype(err)),
            }
        }
    }

    /// Makes `count` objects of `ty` into consecutive slots from `dest`.
    /// Returns the index of the piece it used.
    pub fn retype(&mut self, ty: Object, count: u64, dest: &CSlot) -> Result<usize, AllocError> {
        self.with_piece(ty.bits(), count, |u| retype(u.address(), ty, count, dest))
    }

    /// Makes an anonymous memory object of `pages` pages into `dest`: its
    /// record from a piece, its pages from the job as they are touched.
    pub fn make_memory(&mut self, pages: u64, dest: &CSlot) -> Result<usize, AllocError> {
        self.with_piece(size::MEMORY_OBJECT, 1, |u| {
            untyped::Calls::make_memory(&u, pages, dest.address)
        })
    }

    /// Makes a memory object of `pages` pages that a pager backs, whose
    /// requests go to the endpoint at the address `endpoint`, into `dest`:
    /// the pager's capability. A mapping that names no time of its own waits
    /// for a page for at most `fetch_timeout` counts.
    pub fn make_pager(
        &mut self,
        endpoint: u64,
        pages: u64,
        fetch_timeout: u64,
        dest: &CSlot,
    ) -> Result<usize, AllocError> {
        let flags = untyped::types::PagerFlags(0);
        self.with_piece(size::MEMORY_OBJECT, 1, |u| {
            untyped::Calls::make_pager(
                &u,
                Slot(endpoint),
                pages,
                fetch_timeout,
                flags,
                dest.address,
            )
        })
    }

    /// Carves a whole untyped piece of `2^bits` octets into `dest`, such
    /// as a child's memory for the spawn engine.
    pub fn carve(&mut self, bits: u8, dest: &CSlot) -> Result<Piece, AllocError> {
        self.retype(Object::Untyped(bits), 1, dest)?;
        Ok(Piece {
            slot: dest.address,
            bits,
        })
    }
}

/// Whether a retype's refusal means the piece is full: used by someone
/// the pool doesn't see.
fn no_memory(e: &CallError<'static, untyped::errors::Error<'static>>) -> bool {
    matches!(e.kind, ErrorKind::App(untyped::errors::Error::NoMemory(_)))
}

/// Whether a retype's refusal may mean the piece is gone or isn't untyped
/// memory: the kernel refuses a bad destination with the same codes.
fn maybe_stale(e: &CallError<'static, untyped::errors::Error<'static>>) -> bool {
    matches!(
        e.kind,
        ErrorKind::App(
            untyped::errors::Error::InvalidCapability(_) | untyped::errors::Error::WrongKind(_)
        )
    )
}

/// Whether the capability at `address` is still untyped memory, by
/// `cnode/identify` of the slot an invocation of it reaches (module
/// docs): None when that can't tell, a CNode short of 64 bits; false when
/// no root CNode is recorded to ask through, or identify fails.
fn still_untyped(address: u64) -> Option<bool> {
    if cspace::root().is_none() {
        return Some(false);
    }
    match reached(address) {
        Ok((r, _)) if r.kind.0 == well_known::KERNEL_UNTYPED => Some(true),
        Ok((r, depth)) if r.kind.0 == well_known::KERNEL_CNODE && depth < 64 => None,
        _ => Some(false),
    }
}
