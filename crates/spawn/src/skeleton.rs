// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The skeleton: what a spawn makes from its memory, in what order, and
//! where the memory past it goes (kernel specification K64; C17b).
//!
//! The engine makes everything from one full-size untyped child of the
//! spawn memory, starting at watermark 0 ([`crate::Spawner::begin`]). So
//! where each object lands is known before any retype: retype aligns the
//! watermark up to each object's size and places the objects one after
//! another (`kmem::untyped`; kernel specification, "Untyped memory and
//! kernel records"). The objects are made largest first ([`order`]), so no
//! alignment is wasted between them:
//!
//! | Order | Object | Size |
//! |---|---|---|
//! | 1 | the root CNode, radix 8 | 8 KiB, and twice as much for each bit more ([`TABLE_BITS`]) |
//! | 2 | the address space | 8 KiB |
//! | 3 | the main thread | 2 KiB |
//! | 4 | each memory object's record, in [`Records`]' order | 512 octets each |
//! | 5 | the main scheduling context | 256 octets |
//! | 6 | the ID eventcount | 64 octets |
//!
//! A memory object's pages come from its job as they are touched, never
//! from the piece its record was made from (ADR 0057, rule 1).
//!
//! **The rest of the memory** (K64): with `give_untyped`, everything from
//! the skeleton's end, rounded up to a page, to the memory's end is given
//! to the process as naturally aligned power-of-two untyped pieces, made
//! in `kmem::untyped::decompose`'s order ([`pieces`]). Each lies exactly
//! where retype puts it, so the pieces fill the memory to its last octet.
//! A wrong prediction could only fail a retype with `no_memory`, which
//! fails the spawn whole; it never misplaces memory.
//!
//! Everything here is pure, so the host tests check it against `kmem`'s
//! own retype.

use aspis_elf::{Plan, Segment, page_down, page_up};
use aspis_rt::untyped::{Object, size};

/// A page.
const PAGE: u64 = 4096;

/// The child's root CNode's radix, if its spawner doesn't choose another
/// ([`Session::set_table_bits`](crate::Session::set_table_bits)): 256 slots
/// (section "A spawned child's CNode" of the crate docs).
pub const DEFAULT_TABLE_BITS: u8 = 8;
/// The radixes that a spawner may choose. The smallest is the first whose
/// slots reach past [`slot::FIRST_FREE`](crate::slot::FIRST_FREE); the
/// largest has 4,096 slots and takes 128 KiB. `aspis-boot` allows a boot
/// manifest the same, and its rule 8 counts what a larger table takes.
pub const TABLE_BITS: core::ops::RangeInclusive<u8> = 8..=12;

/// The guard's size of a child's root CNode of this radix: with the radix,
/// 64 bits in one level, so slot `s` is capability address `s`.
pub const fn guard_size(table_bits: u8) -> u8 {
    64 - table_bits
}
/// The main scheduling context's size, as a power of two: the smallest
/// (K15), with no refills past the minimum.
pub const MAIN_SC_BITS: u8 = 8;
/// The most untyped pieces a process is given: the child CNode's slots 80
/// to 127. [`pieces`] of any memory from 2^12 to 2^47 octets yields at
/// most 35.
pub const MAX_PIECES: usize = 48;
/// The smallest and largest untyped piece (`kmem::untyped`).
pub const MIN_BITS: u8 = kmem::untyped::MIN_BITS;
pub const MAX_BITS: u8 = kmem::untyped::MAX_BITS;

/// How the engine loads one `PT_LOAD` (kernel specification, loading
/// steps 3 and 4; K66).
///
/// - A read-only segment whose memory is all file data is mapped **in
///   place** from the executable's memory object.
/// - Any other segment is **cloned**: its file pages are a copy-on-write
///   clone of the executable's pages (ADR 0057, rule 4), whose last page's
///   tail past the file data the engine zeroes; the pages past them are an
///   anonymous object. A writable segment's relocations are written into
///   the clone. A read-only segment with a zero-filled tail, which no
///   ASPIS link makes but another toolchain may (ADR 0060, rule 5), is
///   cloned so its tail can be zeroed, and mapped with its own rights.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Load {
    /// The segment's first page, as a link address.
    pub start: u64,
    /// Its pages mapped in place: all of them, or 0 when cloned.
    pub in_place: u64,
    /// Its file pages, cloned: 0 when mapped in place or with no file
    /// data.
    pub clone: u64,
    /// Its zero-filled pages past the file pages, an anonymous object.
    pub zero: u64,
}

impl Load {
    /// How `s` is loaded. `s` is from an accepted plan, so its ends don't
    /// overflow.
    pub fn of(s: &Segment) -> Load {
        let start = page_down(s.vaddr);
        let end = page_up(s.end()).unwrap_or(u64::MAX);
        let pages = (end - start) / PAGE;
        if !s.writable() && s.filesz == s.memsz {
            return Load {
                start,
                in_place: pages,
                clone: 0,
                zero: 0,
            };
        }
        let clone = if s.filesz == 0 {
            0
        } else {
            let file_end = page_up(s.vaddr.wrapping_add(s.filesz)).unwrap_or(end);
            (file_end - start) / PAGE
        };
        Load {
            start,
            in_place: 0,
            clone,
            zero: pages - clone,
        }
    }

    /// Whether it is cloned.
    pub fn cloned(&self) -> bool {
        self.in_place == 0
    }

    /// The link address of its zero-filled pages' start.
    pub fn zero_start(&self) -> u64 {
        self.start + self.clone * PAGE
    }

    /// Its memory objects' records: a clone and an anonymous object, each
    /// when it has pages.
    pub fn records(&self) -> u64 {
        u64::from(self.clone > 0) + u64::from(self.zero > 0)
    }
}

/// The memory objects a spawn makes, in the order their records are made:
/// each cloned segment's clone, then its anonymous object, in segment
/// order; then the stack, the thread-pointer area, the IPC buffer, the
/// startup block and, when there is one, the environment.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Records {
    /// The segments' records.
    pub segments: u64,
    /// Whether there is an environment.
    pub environment: bool,
}

impl Records {
    /// The records of `plan`'s segments, and an environment or not.
    pub fn of(plan: &Plan, environment: bool) -> Records {
        Records {
            segments: plan.segments().iter().map(|s| Load::of(s).records()).sum(),
            environment,
        }
    }

    /// How many records in all: the segments', and the stack, the
    /// thread-pointer area, the IPC buffer, the startup block and the
    /// environment.
    pub fn count(&self) -> u64 {
        self.segments + 4 + u64::from(self.environment)
    }
}

/// One step of [`order`]: `count` objects of one type.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Made {
    /// `count` objects of a type retype makes.
    Objects(Object, u64),
    /// `count` memory objects' records (`make_memory`, `clone`).
    Records(u64),
}

impl Made {
    /// The objects' size, as a power of two, and their count.
    pub fn bits_and_count(self) -> (u8, u64) {
        match self {
            Made::Objects(o, n) => (o.bits(), n),
            Made::Records(n) => (size::MEMORY_OBJECT, n),
        }
    }
}

/// The skeleton's objects, in the order the engine makes them (module
/// docs), with a root CNode of radix `table_bits`: sizes never grow along
/// it, so none is padded.
pub fn order(records: Records, table_bits: u8) -> [Made; 6] {
    [
        Made::Objects(Object::CNode(table_bits), 1),
        Made::Objects(Object::AddressSpace, 1),
        Made::Objects(Object::Thread, 1),
        Made::Records(records.count()),
        Made::Objects(Object::SchedContext(MAIN_SC_BITS), 1),
        Made::Objects(Object::Eventcount, 1),
    ]
}

/// `x` rounded up to a multiple of `align`, a power of two, or None.
fn align_up(x: u64, align: u64) -> Option<u64> {
    Some(x.checked_add(align - 1)? & !(align - 1))
}

/// Where the skeleton ends, from watermark 0, if it fits in `2^bits`
/// octets: the watermark after [`order`]'s last object. None when it
/// doesn't fit, `bits` isn't an untyped piece's size, or `table_bits` isn't
/// in [`TABLE_BITS`].
pub fn watermark(records: Records, table_bits: u8, bits: u8) -> Option<u64> {
    if !(MIN_BITS..=MAX_BITS).contains(&bits) || !TABLE_BITS.contains(&table_bits) {
        return None;
    }
    let mut w = 0u64;
    for m in order(records, table_bits) {
        let (b, n) = m.bits_and_count();
        if n == 0 {
            continue;
        }
        let size = 1u64 << b;
        w = align_up(w, size)?.checked_add(n.checked_mul(size)?)?;
    }
    (w <= 1u64 << bits).then_some(w)
}

/// The untyped pieces past a skeleton ending at `watermark`, in a memory
/// of `2^bits` octets: each piece's offset from the memory's start and its
/// size as a power of two, in the order retype makes them. At most
/// [`MAX_PIECES`] (module docs).
pub fn pieces(watermark: u64, bits: u8) -> impl Iterator<Item = (u64, u8)> {
    let end = 1u64.checked_shl(u32::from(bits)).unwrap_or(0);
    kmem::untyped::decompose(watermark, end).take(MAX_PIECES)
}
