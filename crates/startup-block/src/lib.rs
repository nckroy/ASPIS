// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The startup block (ADR 0060, rule 4; kernel specification, "The
//! startup block", K65).
//!
//! The startup block is the one page a process's creator fills before the
//! process runs: the spawner for a spawned process, the kernel for the
//! root server. The main thread gets its address in `x0`, and the runtime,
//! `aspis-rt`, reads it once at start. It tells the runtime where
//! everything is: the kernel interface library, the named capabilities,
//! the process's own CNode, address space, thread and scheduling context,
//! its untyped memory, its environment, its ID, its stack and thread
//! pointer, where its image was loaded, the prefix of its request IDs, the
//! processor's features, its namespace and, for the root server, where its
//! memory lies.
//!
//! **The layout** (K65), little-endian, one page at most ([`PAGE`]). Laid
//! out like the boot information (ADR 0041, rule 2): a 32-octet header,
//! then records. Each record is a `u32` type and a `u32` length that
//! counts its own 8-octet header, then its payload, padded with zeros to
//! 8 octets. A type with bit 31 set is critical: a reader that doesn't
//! know it refuses the block. Records come in ascending type order, each
//! known type at most once. A new record type is a minor version;
//! changing a record's meaning is a major one. No v1 type is critical.
//!
//! | Offset | Size | Header field |
//! |---:|---:|---|
//! | 0 | 8 | magic `ASPISSB\0` |
//! | 8 | 2 | major, 1 |
//! | 10 | 2 | minor, 2 |
//! | 12 | 2 | header length, 32 |
//! | 14 | 2 | flags, 0 |
//! | 16 | 4 | total length, header and records, at most 4096 |
//! | 20 | 4 | record count |
//! | 24 | 8 | reserved, 0 |
//!
//! The records are [`kind`]'s, each payload described at its type below.
//! LIBRARY, SELF, ID, MAIN_THREAD and IMAGE are required.
//!
//! **Minors.** 1.0 (C17b) has types 1 to 9. 1.1 (C19a) adds
//! REQUEST_ID_PREFIX, RANGES and CPU_FEATURES, types 10 to 12, each
//! optional: a 1.0 block decodes as before, with none of them. 1.2 (C23)
//! adds NAMESPACE, type 13, optional too ([`namespace`]).
//!
//! **Capability addresses.** Every capability address in the block is a
//! 64-bit address at depth 64, as the `[kernel]` interfaces take them,
//! SELF's first free slot included. The root CNode's slots are
//! [`SelfRecord::stride`] apart, from SELF's radix and guard size
//! ([`SelfRecord`]).
//!
//! **Canonical decoding** (ADR 0068, rule 5). [`Block::decode`] refuses
//! nonzero reserved and padding octets, octets past the block that aren't
//! zero, records out of ascending type order and a repeated known type. It keeps
//! the header's minor and every unknown non-critical record's octets, so
//! [`Block::encode`] writes back exactly the octets it read. The ID
//! record's octets are kept as read, whatever its present word says: the
//! manager may write them while the process copies the block (K67). So are
//! the request-ID prefix's, which the manager may write with the ID, and
//! any bit of the feature word this crate doesn't know.
//!
//! **Writing.** [`Writer`] writes a block record by record, in type order,
//! with the same checks the decoder makes, so it never writes a block the
//! decoder refuses. It reserves the ID record at full size and reports its
//! offset, for the manager's later write (K67), and the prefix's and the
//! feature word's, which are written again too ([`Written`]).
//!
//! The crate is `no_std`, allocates nothing, has no dependencies, never
//! panics on its input and has no `unsafe` code: the fuzz target
//! `startup-block` runs [`fuzz`] (ADR 0068, rules 1, 2 and 5;
//! docs/design/call-language.md, "Trust-boundary parsers"). [`layout`]
//! holds the default start layout that the kernel's root build and the
//! spawn engine share, and [`root_server`] the root server's shape: its
//! SELF, UNTYPED's first slot and CAPS's names.

#![no_std]
#![forbid(unsafe_code)]
#![deny(
    clippy::indexing_slicing,
    clippy::panic,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::unreachable
)]

pub mod fuzz;
pub mod layout;
pub mod namespace;
pub mod root_server;
mod writer;

pub use namespace::{MAX_PREFIX, MAX_PREFIXES, Namespace, PREFIX_ENTRY_LEN, Prefix, Systype};
pub use writer::{Writer, Written};

use core::fmt;

/// The block's magic, header octets 0 to 7.
pub const MAGIC: [u8; 8] = *b"ASPISSB\0";
/// The major version this crate reads and writes.
pub const MAJOR: u16 = 1;
/// The minor version this crate writes. A reader accepts any minor of its
/// major.
pub const MINOR: u16 = 2;
/// The header's length.
pub const HEADER_LEN: usize = 32;
/// A record's header: its type and its length.
pub const RECORD_HEADER_LEN: usize = 8;
/// One page: the most a block may be.
pub const PAGE: usize = 4096;
/// The type bit that marks a record critical.
pub const CRITICAL: u32 = 1 << 31;

/// The record types (K65).
pub mod kind {
    /// LIBRARY (required): the kernel interface library's base and size,
    /// as mapped in the process (ADR 0059, rule 5; K60). Payload: 0 base
    /// `u64`, 8 size `u64`.
    pub const LIBRARY: u32 = 1;
    /// CAPS: the named initial capabilities. Payload: 0 count `u32`, at
    /// most [`MAX_CAPS`](crate::MAX_CAPS); 4 reserved; then `count`
    /// entries of 48 octets: 0 the capability address `u64`, 8 the name's
    /// length `u8`, 1 to 32; 9 the name, 32 octets, zero past its length;
    /// 41 reserved, 7 octets. Names are `grammars/names.abnf`'s `label`,
    /// unique in the block.
    pub const CAPS: u32 = 2;
    /// MEMORY_ENDPOINT: the job's session of `aspis.memory/1`, on which the
    /// runtime asks for more memory (ADR 0058, rule 6; ADR 0074, rule 5). The
    /// kernel sends the job's requests on another endpoint. Payload: 0 the
    /// capability address `u64`. Absent when the job has none, as when no
    /// memory server ran at its start, and for the root server.
    pub const MEMORY_ENDPOINT: u32 = 3;
    /// SELF (required): the process's own capabilities (K64). Payload: 0
    /// the root CNode `u64`; 8 its radix `u8`; 9 its guard size `u8`; 10
    /// reserved, 6 octets; 16 its guard `u64`; 24 the address space; 32
    /// the main thread; 40 the main scheduling context; 48 the fault
    /// endpoint, or 0; 56 the manager session (C18), or 0; 64 the
    /// first free slot. Each a `u64` capability address.
    pub const SELF: u32 = 4;
    /// UNTYPED: the process's untyped memory, for its own threads (K64).
    /// Payload: 0 the first piece's capability address `u64`; 8 the count
    /// `u32`, at most [`MAX_PIECES`](crate::MAX_PIECES); 12 reserved;
    /// then one octet per piece, piece `k` at address `first + k`: bits 0
    /// to 5 its size as a power of two, 12 to 47; bit 6 reserved; bit 7
    /// device.
    pub const UNTYPED: u32 = 5;
    /// ENVIRONMENT: the environment block, read-only (D107). Payload: 0
    /// address `u64`, 8 length `u64`. Absent when empty.
    pub const ENVIRONMENT: u32 = 6;
    /// ID (required, reserved at full size): the process's ID, or a mark
    /// that it has none yet (K67). Payload: 0 present `u64`, 0 or 1; 8 the
    /// ID, 32 octets; 40 the ID eventcount's capability address `u64`, or
    /// 0.
    pub const ID: u32 = 7;
    /// MAIN_THREAD (required): the main thread's stack, IPC buffer, thread
    /// pointer and `PT_TLS` template. Payload: 0 stack base (its lowest
    /// address); 8 stack size; 16 guard size; 24 IPC buffer; 32 thread
    /// pointer; 40 the template's address; 48 its file size; 56 its
    /// memory size; 64 its alignment. Each `u64`; the template's four are
    /// 0 when there is none.
    pub const MAIN_THREAD: u32 = 8;
    /// IMAGE (required): where the program was loaded, for symbolizing
    /// faults (C70). Payload: 0 the load base, the bias; 8 the program
    /// headers' address, or 0; 16 their entry size; 24 their count. Each
    /// `u64`.
    pub const IMAGE: u32 = 9;
    /// REQUEST_ID_PREFIX, from 1.1: the first 8 octets of every request ID
    /// the process makes, as they go in the ID (ADR 0071, rule 1; K91).
    /// Payload: the 8 octets. Absent from a 1.0 block, whose process has no
    /// prefix and makes no request ID. The manager may write it again,
    /// once, with the ID (K67).
    pub const REQUEST_ID_PREFIX: u32 = 10;
    /// RANGES, from 1.1, for the root server alone: the memory its untyped
    /// pieces were divided from (K91). Payload: 0 count `u32`, 1 to
    /// [`MAX_RANGES`](crate::MAX_RANGES); 4 reserved; then `count` entries
    /// of 16 octets: 0 the base `u64`, a page's address, with bit 0 set for
    /// device memory; 8 the size `u64`, a nonzero multiple of a page, the
    /// end at most 2^48. RAM comes first, then device memory, ascending and
    /// disjoint within each. UNTYPED's piece `k` is the `k`th piece of the
    /// ranges, divided as the kernel divides them
    /// (`kmem::untyped::piece_at`); past the last range's pieces, a piece's
    /// address isn't known.
    pub const RANGES: u32 = 11;
    /// CPU_FEATURES, from 1.1: the processor features that every online
    /// core has (ADR 0076, rule 12; K90). Payload: a `u64` word of
    /// [`feature`](crate::feature)'s bits. A reader keeps bits it doesn't
    /// know, and takes a missing record as 0.
    pub const CPU_FEATURES: u32 = 12;
    /// NAMESPACE, from 1.2: the path prefixes the process can name objects
    /// under, and the capability each leads to (ADR 0078, rule 10). Payload:
    /// 0 count `u32`, 1 to [`MAX_PREFIXES`](crate::MAX_PREFIXES); 4 the
    /// value of `SYSTYPE`, `u8`: 0 none, 1 `native`, 2 `posix`; 5 reserved,
    /// 3 octets; then `count` entries of 56 octets: 0 the capability's place
    /// in CAPS, `u8`, from 0; 1 flags, `u8`: bit 0 set when the capability
    /// is a bind grant, and clear when it is a session; 2 the prefix's
    /// length, `u8`, 1 to 48; 3 reserved, 5 octets; 8 the prefix, 48 octets,
    /// zero past its length. Prefixes are clean absolute paths
    /// ([`is_prefix`](crate::namespace::is_prefix)), ascending in the order
    /// of their octets, so none repeats. Absent when the process has no
    /// namespace: then it can't name a path. An application that asks for
    /// more prefixes gets its table in a memory object that CAPS names.
    pub const NAMESPACE: u32 = 13;
    /// The highest type this crate knows.
    pub const LAST: u32 = NAMESPACE;
}

/// CPU_FEATURES's bits. Bits 1 to 63 are 0 in this minor.
pub mod feature {
    /// FEAT_RNG: EL0 can read random numbers from `RNDR` and `RNDRRS`.
    pub const RNG: u64 = 1;
}

/// The most named capabilities a block carries.
pub const MAX_CAPS: usize = 64;
/// The longest capability name, in octets.
pub const MAX_NAME: usize = 32;
/// One CAPS entry's length.
pub const CAP_ENTRY_LEN: usize = 48;
/// The most untyped pieces a block carries: the root server's bound. A
/// spawned process gets at most 48 (the spawn engine's bound).
pub const MAX_PIECES: usize = 2048;
/// The smallest and largest untyped piece, as powers of two.
pub const MIN_PIECE_BITS: u8 = 12;
pub const MAX_PIECE_BITS: u8 = 47;
/// An ID's length (ADR 0070).
pub const ID_LEN: usize = 32;
/// A request-ID prefix's length (ADR 0071, rule 1).
pub const PREFIX_LEN: usize = 8;
/// The most ranges a block carries.
pub const MAX_RANGES: usize = 48;
/// One RANGES entry's length.
pub const RANGE_ENTRY_LEN: usize = 16;
/// Where a range ends at most: the 48-bit physical address space's end.
pub const RANGE_LIMIT: u64 = 1 << 48;

/// Offsets in the ID record's payload, from [`Block::id_offset`] or
/// [`Written::id_offset`]: the present word, the ID's octets and the ID
/// eventcount's address (K67).
pub const ID_PRESENT: usize = 0;
pub const ID_OCTETS: usize = 8;
pub const ID_EVENTCOUNT: usize = 40;

/// Each known record's payload length; CAPS and UNTYPED add their entries
/// to theirs.
const LIBRARY_LEN: usize = 16;
const CAPS_HEAD_LEN: usize = 8;
const MEMORY_ENDPOINT_LEN: usize = 8;
const SELF_LEN: usize = 72;
const UNTYPED_HEAD_LEN: usize = 16;
const ENVIRONMENT_LEN: usize = 16;
const ID_LEN_PAYLOAD: usize = 48;
const MAIN_THREAD_LEN: usize = 72;
const IMAGE_LEN: usize = 32;
const RANGES_HEAD_LEN: usize = 8;
const CPU_FEATURES_LEN: usize = 8;

/// The page size the layout's alignments use.
const PAGE_U64: u64 = PAGE as u64;

/// Why a block was refused, by the decoder or the writer. Each is a fuzz
/// kind ([`Error::name`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Error {
    /// The input ends before the header or the block's total length.
    Truncated,
    /// The magic isn't `ASPISSB\0`.
    BadMagic,
    /// A major other than [`MAJOR`].
    BadMajor,
    /// A header length other than [`HEADER_LEN`].
    BadHeaderLength,
    /// Header flags other than 0.
    BadFlags,
    /// A total length below the header's, past a page, or not a multiple
    /// of 8.
    BadTotalLength,
    /// The header's record count isn't the number of records.
    BadRecordCount,
    /// A reserved field isn't zero.
    NonzeroReserved,
    /// Padding isn't zero: after a record's payload, after a name, or
    /// after the block.
    NonzeroPadding,
    /// A record's length is below its header, runs past the block, or
    /// isn't its type's.
    BadRecordLength,
    /// A record of type 0.
    BadRecordType,
    /// A record's type is below the one before it.
    OutOfOrder,
    /// A known record's type is the one before it. An unknown
    /// non-critical type may repeat.
    Repeated,
    /// A critical record this reader doesn't know.
    UnknownCritical,
    /// A required record is missing: LIBRARY, SELF, ID, MAIN_THREAD or
    /// IMAGE.
    Missing,
    /// More than [`MAX_CAPS`] capabilities.
    TooManyCaps,
    /// A name that isn't a `label` of 1 to 32 octets.
    BadName,
    /// A name that repeats.
    DuplicateName,
    /// More than [`MAX_PIECES`] untyped pieces.
    TooManyPieces,
    /// A piece's size out of range, or its reserved bit set.
    BadPiece,
    /// A required address is 0.
    ZeroAddress,
    /// An address or size that must be page-aligned isn't, or a thread
    /// pointer isn't aligned to its template.
    Misaligned,
    /// SELF's radix, guard or first free slot don't fit.
    BadSelf,
    /// The ID's present word is neither 0 nor 1.
    BadId,
    /// MAIN_THREAD's ranges overflow, or its template is malformed.
    BadMainThread,
    /// IMAGE's program headers are half there, or overflow.
    BadImage,
    /// An empty or overflowing environment, or a library or untyped range
    /// that overflows.
    BadRange,
    /// More than [`MAX_RANGES`] ranges.
    TooManyRanges,
    /// No ranges, or one that isn't whole pages, is empty, ends past
    /// [`RANGE_LIMIT`], or is out of order.
    BadRanges,
    /// More than [`MAX_PREFIXES`] prefixes.
    TooManyPrefixes,
    /// NAMESPACE has no prefix, or an unknown `SYSTYPE`.
    BadNamespace,
    /// A prefix that isn't a clean absolute path of 1 to [`MAX_PREFIX`]
    /// octets ([`namespace::is_prefix`]).
    BadPrefix,
    /// A prefix that repeats, or comes before the one before it.
    PrefixOrder,
    /// A prefix's capability isn't in CAPS.
    BadPrefixCap,
    /// The writer: the block would pass a page.
    TooLarge,
    /// The writer: records written out of type order, a known type
    /// written twice, or a known type written as an unknown one.
    WriteOrder,
}

impl Error {
    /// Every kind, for the fuzz gate's table.
    pub const ALL: [Error; 36] = [
        Error::Truncated,
        Error::BadMagic,
        Error::BadMajor,
        Error::BadHeaderLength,
        Error::BadFlags,
        Error::BadTotalLength,
        Error::BadRecordCount,
        Error::NonzeroReserved,
        Error::NonzeroPadding,
        Error::BadRecordLength,
        Error::BadRecordType,
        Error::OutOfOrder,
        Error::Repeated,
        Error::UnknownCritical,
        Error::Missing,
        Error::TooManyCaps,
        Error::BadName,
        Error::DuplicateName,
        Error::TooManyPieces,
        Error::BadPiece,
        Error::ZeroAddress,
        Error::Misaligned,
        Error::BadSelf,
        Error::BadId,
        Error::BadMainThread,
        Error::BadImage,
        Error::BadRange,
        Error::TooManyRanges,
        Error::BadRanges,
        Error::TooManyPrefixes,
        Error::BadNamespace,
        Error::BadPrefix,
        Error::PrefixOrder,
        Error::BadPrefixCap,
        Error::TooLarge,
        Error::WriteOrder,
    ];

    /// The kind's name, in kebab case.
    pub fn name(self) -> &'static str {
        match self {
            Error::Truncated => "truncated",
            Error::BadMagic => "bad-magic",
            Error::BadMajor => "bad-major",
            Error::BadHeaderLength => "bad-header-length",
            Error::BadFlags => "bad-flags",
            Error::BadTotalLength => "bad-total-length",
            Error::BadRecordCount => "bad-record-count",
            Error::NonzeroReserved => "nonzero-reserved",
            Error::NonzeroPadding => "nonzero-padding",
            Error::BadRecordLength => "bad-record-length",
            Error::BadRecordType => "bad-record-type",
            Error::OutOfOrder => "out-of-order",
            Error::Repeated => "repeated",
            Error::UnknownCritical => "unknown-critical",
            Error::Missing => "missing",
            Error::TooManyCaps => "too-many-caps",
            Error::BadName => "bad-name",
            Error::DuplicateName => "duplicate-name",
            Error::TooManyPieces => "too-many-pieces",
            Error::BadPiece => "bad-piece",
            Error::ZeroAddress => "zero-address",
            Error::Misaligned => "misaligned",
            Error::BadSelf => "bad-self",
            Error::BadId => "bad-id",
            Error::BadMainThread => "bad-main-thread",
            Error::BadImage => "bad-image",
            Error::BadRange => "bad-range",
            Error::TooManyRanges => "too-many-ranges",
            Error::BadRanges => "bad-ranges",
            Error::TooManyPrefixes => "too-many-prefixes",
            Error::BadNamespace => "bad-namespace",
            Error::BadPrefix => "bad-prefix",
            Error::PrefixOrder => "prefix-order",
            Error::BadPrefixCap => "bad-prefix-cap",
            Error::TooLarge => "too-large",
            Error::WriteOrder => "write-order",
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// Whether `s` is `grammars/names.abnf`'s `label`, at most [`MAX_NAME`]
/// octets: a lowercase letter, or `_` and a lowercase letter or digit,
/// then lowercase letters, digits and `_`; and not one of the grammar's
/// twelve reserved words (C17b).
pub fn is_name(s: &[u8]) -> bool {
    fn lchar(b: u8) -> bool {
        b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_'
    }
    const RESERVED: [&[u8]; 12] = [
        b"true", b"false", b"if", b"then", b"else", b"in", b"is", b"like", b"has", b"self",
        b"super", b"crate",
    ];
    let shape = match s {
        [first, rest @ ..] if first.is_ascii_lowercase() => rest.iter().all(|&b| lchar(b)),
        [b'_', second, rest @ ..] if second.is_ascii_lowercase() || second.is_ascii_digit() => {
            rest.iter().all(|&b| lchar(b))
        }
        _ => false,
    };
    shape && s.len() <= MAX_NAME && !RESERVED.contains(&s)
}

/// LIBRARY: the kernel interface library as mapped in the process.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Library {
    /// Its first page's address, page-aligned and nonzero.
    pub base: u64,
    /// The octets mapped from there, a nonzero multiple of a page.
    pub size: u64,
}

/// One named capability.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Cap<'a> {
    /// Its capability address, nonzero.
    pub address: u64,
    /// Its name: a `label` of 1 to 32 octets ([`is_name`]).
    pub name: &'a [u8],
}

impl<'a> Cap<'a> {
    /// The name as text. Names are ASCII, so this never fails for a
    /// decoded block.
    pub fn name_str(&self) -> &'a str {
        core::str::from_utf8(self.name).unwrap_or("")
    }
}

/// CAPS, as the block holds it: its entries, read on demand.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Caps<'a> {
    /// The entries' octets, [`CAP_ENTRY_LEN`] each, already checked.
    entries: &'a [u8],
}

impl<'a> Caps<'a> {
    /// How many.
    pub fn len(&self) -> usize {
        self.entries.len() / CAP_ENTRY_LEN
    }

    /// Whether there are none.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// The capabilities, in the block's order.
    pub fn iter(&self) -> impl ExactSizeIterator<Item = Cap<'a>> + Clone + 'a {
        self.entries.as_chunks::<CAP_ENTRY_LEN>().0.iter().map(|e| {
            cap_entry(e).unwrap_or(Cap {
                address: 0,
                name: &[],
            })
        })
    }

    /// The capability named `name`, if there is one.
    pub fn get(&self, name: &str) -> Option<u64> {
        self.iter()
            .find(|c| c.name == name.as_bytes())
            .map(|c| c.address)
    }
}

/// One CAPS entry's capability, from its 48 octets.
fn cap_entry(e: &[u8]) -> Option<Cap<'_>> {
    let address = u64_at(e, 0)?;
    let len = usize::from(*e.get(8)?);
    let name = e.get(9..9 + len)?;
    Some(Cap { address, name })
}

/// SELF: the process's own capabilities, and its root CNode's shape (K64).
///
/// **Slot arithmetic.** An address at depth 64 resolves the root CNode's
/// guard, then its radix, from its top bits; the bits left over, `64 −
/// guard_size − radix` of them, resolve inside whatever the slot holds. So
/// root slot `i` is the address `((guard << radix) | i) << (64 −
/// guard_size − radix)`, and the root's slots are [`SelfRecord::stride`]
/// apart: 1 for a spawned process (radix 8, guard size 56), `1 << 7` for
/// the root server (radix 7, guard size 50). A CNode operation on the root
/// CNode names a root slot by its index at depth `guard_size + radix`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SelfRecord {
    /// The root CNode's capability address.
    pub root_cnode: u64,
    /// Its radix, 1 to 63.
    pub radix: u8,
    /// Its guard's size in bits; `guard_size + radix` is at most 64.
    pub guard_size: u8,
    /// Its guard, below `2^guard_size`.
    pub guard: u64,
    /// The address space, with read and write.
    pub address_space: u64,
    /// The main thread, with no rights (K63).
    pub main_thread: u64,
    /// A copy of the main thread's scheduling context, already bound
    /// (K64).
    pub main_sc: u64,
    /// The badged fault endpoint, or 0 for none.
    pub fault_endpoint: u64,
    /// The manager session (C18), or 0.
    pub manager_session: u64,
    /// The first free slot of the root CNode, as an address.
    pub first_free: u64,
}

impl SelfRecord {
    /// The bits the root CNode resolves: its guard, then its index.
    pub fn level(&self) -> u32 {
        u32::from(self.guard_size) + u32::from(self.radix)
    }

    /// The distance between two of the root's slots' addresses: `1 << (64
    /// − guard_size − radix)`. 0 if the shape is out of range.
    pub fn stride(&self) -> u64 {
        64u32
            .checked_sub(self.level())
            .and_then(|s| 1u64.checked_shl(s))
            .unwrap_or(0)
    }

    /// The number of the root's slots, `2^radix`; 0 if out of range.
    pub fn slots(&self) -> u64 {
        1u64.checked_shl(u32::from(self.radix)).unwrap_or(0)
    }

    /// The root slot an address resolves through: its index, or None when
    /// its guard bits aren't the root's guard or the shape is out of
    /// range. The bits below the root's level, which deeper CNodes
    /// resolve, are ignored.
    pub fn index(&self, address: u64) -> Option<u64> {
        let level = self.level();
        if self.radix == 0 || level > 64 {
            return None;
        }
        let top = address.checked_shr(64 - level).unwrap_or(0);
        let guard = top.checked_shr(u32::from(self.radix)).unwrap_or(0);
        (guard == self.guard).then(|| top & self.slots().wrapping_sub(1))
    }

    /// Root slot `index`'s address, or None past the last slot.
    pub fn address(&self, index: u64) -> Option<u64> {
        let level = self.level();
        if self.radix == 0 || level > 64 || index >= self.slots() {
            return None;
        }
        // At least 1 and at most 64, so the shift is 0 to 63.
        let top = self.guard.checked_shl(u32::from(self.radix))? | index;
        top.checked_shl(64 - level)
    }

    /// The root's last slot, as an address.
    pub fn last_slot(&self) -> Option<u64> {
        self.address(self.slots().checked_sub(1)?)
    }

    /// Whether `address` names a root slot itself, with no bits left for
    /// a deeper CNode.
    pub fn is_slot(&self, address: u64) -> bool {
        self.index(address)
            .and_then(|i| self.address(i))
            .is_some_and(|a| a == address)
    }

    /// The checks the decoder and the writer make.
    fn check(&self) -> Result<(), Error> {
        if self.radix == 0 || self.radix > 63 || self.level() > 64 {
            return Err(Error::BadSelf);
        }
        if self
            .guard
            .checked_shr(u32::from(self.guard_size))
            .unwrap_or(0)
            != 0
        {
            return Err(Error::BadSelf);
        }
        if self.root_cnode == 0
            || self.address_space == 0
            || self.main_thread == 0
            || self.main_sc == 0
            || self.first_free == 0
        {
            return Err(Error::ZeroAddress);
        }
        if !self.is_slot(self.first_free) {
            return Err(Error::BadSelf);
        }
        Ok(())
    }
}

/// One untyped piece's description.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Piece {
    /// Its size as a power of two, 12 to 47.
    pub bits: u8,
    /// Whether it is device memory.
    pub device: bool,
}

impl Piece {
    /// The piece's octet in the block, or None if its size is out of
    /// range.
    pub fn octet(self) -> Option<u8> {
        (MIN_PIECE_BITS..=MAX_PIECE_BITS)
            .contains(&self.bits)
            .then_some(self.bits | if self.device { 0x80 } else { 0 })
    }

    /// The piece an octet describes, or None if malformed.
    pub fn from_octet(o: u8) -> Option<Piece> {
        let bits = o & 0x3f;
        if o & 0x40 != 0 || !(MIN_PIECE_BITS..=MAX_PIECE_BITS).contains(&bits) {
            return None;
        }
        Some(Piece {
            bits,
            device: o & 0x80 != 0,
        })
    }
}

/// UNTYPED: the process's untyped pieces, piece `k` at address `first +
/// k`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Untyped<'a> {
    /// The first piece's capability address; nonzero when there are
    /// pieces.
    pub first: u64,
    /// One octet per piece, already checked.
    octets: &'a [u8],
}

impl<'a> Untyped<'a> {
    /// How many.
    pub fn len(&self) -> usize {
        self.octets.len()
    }

    /// Whether there are none.
    pub fn is_empty(&self) -> bool {
        self.octets.is_empty()
    }

    /// Each piece with its capability address.
    pub fn iter(&self) -> impl ExactSizeIterator<Item = (u64, Piece)> + Clone + 'a {
        let first = self.first;
        self.octets.iter().enumerate().map(move |(k, &o)| {
            (
                first.wrapping_add(k as u64),
                Piece::from_octet(o).unwrap_or(Piece {
                    bits: MIN_PIECE_BITS,
                    device: false,
                }),
            )
        })
    }
}

/// ENVIRONMENT: the environment block, mapped read-only (D107).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Environment {
    /// Its address, page-aligned and nonzero.
    pub address: u64,
    /// Its length, nonzero.
    pub length: u64,
}

/// ID: the process's ID, or a mark that it has none yet (K67). A decoded
/// block keeps the record's octets as read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Id {
    /// Whether the ID is there: the present word, 1 or 0.
    pub present: bool,
    /// The ID's octets: meaningful only when `present`.
    pub id: [u8; ID_LEN],
    /// The ID eventcount's capability address, with read, or 0.
    pub eventcount: u64,
}

impl Id {
    /// No ID yet; the manager advances `eventcount` once it writes one.
    pub const fn absent(eventcount: u64) -> Id {
        Id {
            present: false,
            id: [0; ID_LEN],
            eventcount,
        }
    }

    /// The ID `id`.
    pub const fn present(id: [u8; ID_LEN], eventcount: u64) -> Id {
        Id {
            present: true,
            id,
            eventcount,
        }
    }
}

/// MAIN_THREAD: the main thread's stack, IPC buffer, thread pointer and
/// thread-local storage (TLS) template.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MainThread {
    /// The stack's lowest address, page-aligned and nonzero.
    pub stack_base: u64,
    /// Its size, a nonzero multiple of a page.
    pub stack_size: u64,
    /// The guard below it, a multiple of a page.
    pub guard_size: u64,
    /// The IPC buffer's page, nonzero.
    pub ipc_buffer: u64,
    /// The thread pointer, `TPIDR_EL0`'s value: the thread control block,
    /// aligned to the larger of 16 and the template's alignment.
    pub thread_pointer: u64,
    /// The `PT_TLS` template's address, or 0 with the other three for
    /// none.
    pub tls_template: u64,
    /// Its file size.
    pub tls_filesz: u64,
    /// Its memory size.
    pub tls_memsz: u64,
    /// Its alignment, a power of two.
    pub tls_align: u64,
}

impl MainThread {
    /// Whether there is a TLS template.
    pub fn has_tls(&self) -> bool {
        self.tls_template != 0 || self.tls_filesz != 0 || self.tls_memsz != 0 || self.tls_align != 0
    }

    /// The checks the decoder and the writer make.
    fn check(&self) -> Result<(), Error> {
        if self.stack_base == 0 || self.ipc_buffer == 0 || self.thread_pointer == 0 {
            return Err(Error::ZeroAddress);
        }
        if self.stack_size == 0 {
            return Err(Error::BadMainThread);
        }
        if !self.stack_base.is_multiple_of(PAGE_U64)
            || !self.stack_size.is_multiple_of(PAGE_U64)
            || !self.guard_size.is_multiple_of(PAGE_U64)
            || !self.ipc_buffer.is_multiple_of(PAGE_U64)
            || !self.thread_pointer.is_multiple_of(16)
        {
            return Err(Error::Misaligned);
        }
        if self.stack_base.checked_add(self.stack_size).is_none()
            || self.stack_base < self.guard_size
            || self.ipc_buffer.checked_add(PAGE_U64).is_none()
        {
            return Err(Error::BadMainThread);
        }
        if self.has_tls() {
            if self.tls_template == 0 {
                return Err(Error::ZeroAddress);
            }
            if !self.tls_align.is_power_of_two()
                || self.tls_filesz > self.tls_memsz
                || self.tls_template.checked_add(self.tls_filesz).is_none()
            {
                return Err(Error::BadMainThread);
            }
            if !self.thread_pointer.is_multiple_of(self.tls_align) {
                return Err(Error::Misaligned);
            }
        }
        Ok(())
    }
}

/// IMAGE: where the program was loaded (C70).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Image {
    /// The load base, the bias added to every address in the file;
    /// page-aligned and nonzero.
    pub base: u64,
    /// The program headers' address in the process, or 0.
    pub phdrs: u64,
    /// Their entry size; 0 when there are none.
    pub phentsize: u64,
    /// Their count; 0 when there are none.
    pub phnum: u64,
}

impl Image {
    /// The checks the decoder and the writer make.
    fn check(&self) -> Result<(), Error> {
        if self.base == 0 {
            return Err(Error::ZeroAddress);
        }
        if !self.base.is_multiple_of(PAGE_U64) {
            return Err(Error::Misaligned);
        }
        let none = self.phdrs == 0;
        if none != (self.phentsize == 0) || none != (self.phnum == 0) {
            return Err(Error::BadImage);
        }
        if self
            .phentsize
            .checked_mul(self.phnum)
            .and_then(|n| self.phdrs.checked_add(n))
            .is_none()
        {
            return Err(Error::BadImage);
        }
        Ok(())
    }
}

impl Library {
    /// The checks the decoder and the writer make.
    fn check(&self) -> Result<(), Error> {
        if self.base == 0 {
            return Err(Error::ZeroAddress);
        }
        if !self.base.is_multiple_of(PAGE_U64) || !self.size.is_multiple_of(PAGE_U64) {
            return Err(Error::Misaligned);
        }
        if self.size == 0 || self.base.checked_add(self.size).is_none() {
            return Err(Error::BadRange);
        }
        Ok(())
    }
}

impl Environment {
    /// The checks the decoder and the writer make.
    fn check(&self) -> Result<(), Error> {
        if self.address == 0 {
            return Err(Error::ZeroAddress);
        }
        if !self.address.is_multiple_of(PAGE_U64) {
            return Err(Error::Misaligned);
        }
        if self.length == 0 || self.address.checked_add(self.length).is_none() {
            return Err(Error::BadRange);
        }
        Ok(())
    }
}

/// The tag of a request-ID prefix made before the entropy gate
/// ([`spawn_prefix`]).
pub const SPAWN_TAG: [u8; 4] = *b"SPWN";

/// The request-ID prefix of the `n`th process a spawner starts before the
/// entropy gate (ADR 0071, rule 1; K91): [`SPAWN_TAG`], then `n`,
/// big-endian. The root server's is number 0, which the kernel writes, and
/// a spawner numbers its processes from 1. After the gate a prefix is
/// random; nothing depends on telling the two apart.
pub const fn spawn_prefix(n: u32) -> [u8; PREFIX_LEN] {
    let [s, p, w, m] = SPAWN_TAG;
    let [a, b, c, d] = n.to_be_bytes();
    [s, p, w, m, a, b, c, d]
}

/// One range of RANGES: memory the root server's pieces were divided from.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MemoryRange {
    /// Its physical address, a page's.
    pub base: u64,
    /// Its size, a nonzero multiple of a page.
    pub size: u64,
    /// Whether it is device memory.
    pub device: bool,
}

impl MemoryRange {
    /// Its end; the checks keep it from overflowing.
    pub fn end(&self) -> u64 {
        self.base.saturating_add(self.size)
    }

    /// The check the decoder and the writer make of a range after
    /// `before`, the one before it.
    fn check(&self, before: Option<&MemoryRange>) -> Result<(), Error> {
        let fits = self.base.is_multiple_of(PAGE_U64)
            && self.size.is_multiple_of(PAGE_U64)
            && self.size != 0
            && self
                .base
                .checked_add(self.size)
                .is_some_and(|end| end <= RANGE_LIMIT);
        // RAM, then device memory; ascending and disjoint within each.
        let follows = before.is_none_or(|b| match (b.device, self.device) {
            (false, true) => true,
            (true, false) => false,
            _ => b.end() <= self.base,
        });
        if fits && follows {
            Ok(())
        } else {
            Err(Error::BadRanges)
        }
    }

    /// Its entry's two words.
    fn words(&self) -> (u64, u64) {
        (self.base | u64::from(self.device), self.size)
    }

    /// The range an entry holds, unchecked.
    fn from_entry(e: &[u8]) -> MemoryRange {
        let base = word(e, 0);
        MemoryRange {
            base: base & !1,
            size: word(e, 8),
            device: base & 1 != 0,
        }
    }
}

/// RANGES, as the block holds it: its entries, read on demand.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ranges<'a> {
    /// The entries' octets, [`RANGE_ENTRY_LEN`] each, already checked.
    entries: &'a [u8],
}

impl<'a> Ranges<'a> {
    /// How many: at least 1.
    #[allow(clippy::len_without_is_empty)]
    pub fn len(&self) -> usize {
        self.entries.len() / RANGE_ENTRY_LEN
    }

    /// The ranges, in the block's order.
    pub fn iter(&self) -> impl ExactSizeIterator<Item = MemoryRange> + Clone + 'a {
        self.entries
            .as_chunks::<RANGE_ENTRY_LEN>()
            .0
            .iter()
            .map(|e| MemoryRange::from_entry(e))
    }
}

/// A decoded startup block. It borrows the octets it was decoded from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Block<'a> {
    /// The header's minor, as read.
    pub minor: u16,
    pub library: Library,
    pub caps: Option<Caps<'a>>,
    pub memory_endpoint: Option<u64>,
    pub self_: SelfRecord,
    pub untyped: Option<Untyped<'a>>,
    pub environment: Option<Environment>,
    /// The ID record, as read.
    pub id: Id,
    pub main_thread: MainThread,
    pub image: Image,
    /// The request-ID prefix, as read, or None in a 1.0 block.
    pub request_prefix: Option<[u8; PREFIX_LEN]>,
    /// The root server's memory, or None.
    pub ranges: Option<Ranges<'a>>,
    /// The feature word, as read ([`feature`]), or None in a 1.0 block.
    pub cpu_features: Option<u64>,
    /// The process's namespace, or None: it can't name a path.
    pub namespace: Option<Namespace<'a>>,
    /// The ID record's payload offset from the block's start.
    id_offset: usize,
    /// The prefix's and the feature word's, when there.
    request_prefix_offset: Option<usize>,
    cpu_features_offset: Option<usize>,
    /// The unknown non-critical records, as read: every one comes after
    /// the known ones, since their types are higher.
    unknown: &'a [u8],
    /// How many.
    unknown_count: u32,
}

/// The little-endian `u16` at `at`.
fn u16_at(b: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(b.get(at..at + 2)?.try_into().ok()?))
}

/// The little-endian `u32` at `at`.
fn u32_at(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(at..at + 4)?.try_into().ok()?))
}

/// The little-endian `u64` at `at`.
fn u64_at(b: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_le_bytes(b.get(at..at + 8)?.try_into().ok()?))
}

/// Whether every octet of `b` is zero.
fn zero(b: &[u8]) -> bool {
    b.iter().all(|&o| o == 0)
}

/// `n` rounded up to 8.
fn pad8(n: usize) -> Option<usize> {
    Some(n.checked_add(7)? & !7)
}

/// The `u64` at `at` of a payload whose length was already checked.
fn word(p: &[u8], at: usize) -> u64 {
    u64_at(p, at).unwrap_or(0)
}

/// The records a decoder has seen, for the required ones.
#[derive(Default)]
struct Seen {
    library: Option<Library>,
    self_: Option<SelfRecord>,
    id: Option<(Id, usize)>,
    main_thread: Option<MainThread>,
    image: Option<Image>,
}

impl<'a> Block<'a> {
    /// Decodes and checks a block (module docs). `data` is the block's
    /// page, or a prefix of it at least the block's total length; every
    /// octet past the block must be zero.
    pub fn decode(data: &'a [u8]) -> Result<Block<'a>, Error> {
        let h = data.get(..HEADER_LEN).ok_or(Error::Truncated)?;
        if h.get(..8) != Some(&MAGIC[..]) {
            return Err(Error::BadMagic);
        }
        if u16_at(h, 8) != Some(MAJOR) {
            return Err(Error::BadMajor);
        }
        let minor = u16_at(h, 10).ok_or(Error::Truncated)?;
        if u16_at(h, 12) != Some(HEADER_LEN as u16) {
            return Err(Error::BadHeaderLength);
        }
        if u16_at(h, 14) != Some(0) {
            return Err(Error::BadFlags);
        }
        let total = u32_at(h, 16).ok_or(Error::Truncated)? as usize;
        if !(HEADER_LEN..=PAGE).contains(&total) || !total.is_multiple_of(8) {
            return Err(Error::BadTotalLength);
        }
        let count = u32_at(h, 20).ok_or(Error::Truncated)?;
        if !zero(h.get(24..32).ok_or(Error::Truncated)?) {
            return Err(Error::NonzeroReserved);
        }
        let block = data.get(..total).ok_or(Error::Truncated)?;
        if !zero(data.get(total..).unwrap_or(&[])) {
            return Err(Error::NonzeroPadding);
        }

        let mut seen = Seen::default();
        let mut caps: Option<Caps<'a>> = None;
        let mut untyped: Option<Untyped<'a>> = None;
        let mut memory_endpoint = None;
        let mut environment = None;
        let mut request_prefix = None;
        let mut request_prefix_offset = None;
        let mut ranges: Option<Ranges<'a>> = None;
        let mut cpu_features = None;
        let mut cpu_features_offset = None;
        let mut namespace = None;
        let mut unknown_at: Option<usize> = None;
        let mut unknown_count = 0u32;
        let mut records = 0u32;
        let mut last = 0u32;
        let mut pos = HEADER_LEN;
        while pos < total {
            let ty = u32_at(block, pos).ok_or(Error::BadRecordLength)?;
            let len = u32_at(block, pos + 4).ok_or(Error::BadRecordLength)? as usize;
            if len < RECORD_HEADER_LEN {
                return Err(Error::BadRecordLength);
            }
            let end = pos.checked_add(len).ok_or(Error::BadRecordLength)?;
            let padded = pad8(end).ok_or(Error::BadRecordLength)?;
            if padded > total {
                return Err(Error::BadRecordLength);
            }
            if !zero(block.get(end..padded).ok_or(Error::BadRecordLength)?) {
                return Err(Error::NonzeroPadding);
            }
            if ty == 0 {
                return Err(Error::BadRecordType);
            }
            // A known type at most once; an unknown one may repeat, since
            // a later minor may add a record type that does (K65,
            // "Versions"). A critical unknown one is refused below.
            if ty == last && ty <= kind::LAST {
                return Err(Error::Repeated);
            }
            if ty < last {
                return Err(Error::OutOfOrder);
            }
            last = ty;
            let p = block
                .get(pos + RECORD_HEADER_LEN..end)
                .ok_or(Error::BadRecordLength)?;
            let payload_at = pos + RECORD_HEADER_LEN;
            match ty {
                kind::LIBRARY => {
                    exact(p, LIBRARY_LEN)?;
                    let l = Library {
                        base: word(p, 0),
                        size: word(p, 8),
                    };
                    l.check()?;
                    seen.library = Some(l);
                }
                kind::CAPS => caps = Some(decode_caps(p)?),
                kind::MEMORY_ENDPOINT => {
                    exact(p, MEMORY_ENDPOINT_LEN)?;
                    let a = word(p, 0);
                    if a == 0 {
                        return Err(Error::ZeroAddress);
                    }
                    memory_endpoint = Some(a);
                }
                kind::SELF => {
                    exact(p, SELF_LEN)?;
                    if !zero(p.get(10..16).unwrap_or(&[])) {
                        return Err(Error::NonzeroReserved);
                    }
                    let s = SelfRecord {
                        root_cnode: word(p, 0),
                        radix: p.get(8).copied().unwrap_or(0),
                        guard_size: p.get(9).copied().unwrap_or(0),
                        guard: word(p, 16),
                        address_space: word(p, 24),
                        main_thread: word(p, 32),
                        main_sc: word(p, 40),
                        fault_endpoint: word(p, 48),
                        manager_session: word(p, 56),
                        first_free: word(p, 64),
                    };
                    s.check()?;
                    seen.self_ = Some(s);
                }
                kind::UNTYPED => untyped = Some(decode_untyped(p)?),
                kind::ENVIRONMENT => {
                    exact(p, ENVIRONMENT_LEN)?;
                    let e = Environment {
                        address: word(p, 0),
                        length: word(p, 8),
                    };
                    e.check()?;
                    environment = Some(e);
                }
                kind::ID => {
                    exact(p, ID_LEN_PAYLOAD)?;
                    let present = match word(p, ID_PRESENT) {
                        0 => false,
                        1 => true,
                        _ => return Err(Error::BadId),
                    };
                    let mut id = [0u8; ID_LEN];
                    id.copy_from_slice(
                        p.get(ID_OCTETS..ID_OCTETS + ID_LEN)
                            .ok_or(Error::BadRecordLength)?,
                    );
                    let i = Id {
                        present,
                        id,
                        eventcount: word(p, ID_EVENTCOUNT),
                    };
                    seen.id = Some((i, payload_at));
                }
                kind::MAIN_THREAD => {
                    exact(p, MAIN_THREAD_LEN)?;
                    let m = MainThread {
                        stack_base: word(p, 0),
                        stack_size: word(p, 8),
                        guard_size: word(p, 16),
                        ipc_buffer: word(p, 24),
                        thread_pointer: word(p, 32),
                        tls_template: word(p, 40),
                        tls_filesz: word(p, 48),
                        tls_memsz: word(p, 56),
                        tls_align: word(p, 64),
                    };
                    m.check()?;
                    seen.main_thread = Some(m);
                }
                kind::IMAGE => {
                    exact(p, IMAGE_LEN)?;
                    let i = Image {
                        base: word(p, 0),
                        phdrs: word(p, 8),
                        phentsize: word(p, 16),
                        phnum: word(p, 24),
                    };
                    i.check()?;
                    seen.image = Some(i);
                }
                kind::REQUEST_ID_PREFIX => {
                    let prefix = p.try_into().map_err(|_| Error::BadRecordLength)?;
                    request_prefix = Some(prefix);
                    request_prefix_offset = Some(payload_at);
                }
                kind::RANGES => ranges = Some(decode_ranges(p)?),
                kind::CPU_FEATURES => {
                    exact(p, CPU_FEATURES_LEN)?;
                    cpu_features = Some(word(p, 0));
                    cpu_features_offset = Some(payload_at);
                }
                // CAPS comes before it, since types ascend.
                kind::NAMESPACE => {
                    namespace = Some(namespace::decode(p, caps.map_or(0, |c| c.len()))?);
                }
                t if t & CRITICAL != 0 => return Err(Error::UnknownCritical),
                _ => {
                    // Unknown and not critical: skipped, and kept as read.
                    unknown_at.get_or_insert(pos);
                    unknown_count += 1;
                }
            }
            records = records.checked_add(1).ok_or(Error::BadRecordCount)?;
            pos = padded;
        }
        if records != count {
            return Err(Error::BadRecordCount);
        }
        let (Some(library), Some(self_), Some((id, id_offset)), Some(main_thread), Some(image)) = (
            seen.library,
            seen.self_,
            seen.id,
            seen.main_thread,
            seen.image,
        ) else {
            return Err(Error::Missing);
        };
        let unknown = match unknown_at {
            Some(at) => block.get(at..).ok_or(Error::BadRecordLength)?,
            None => &[],
        };
        Ok(Block {
            minor,
            library,
            caps,
            memory_endpoint,
            self_,
            untyped,
            environment,
            id,
            main_thread,
            image,
            request_prefix,
            ranges,
            cpu_features,
            namespace,
            id_offset,
            request_prefix_offset,
            cpu_features_offset,
            unknown,
            unknown_count,
        })
    }

    /// The ID record's payload offset from the block's start: its present
    /// word is at `id_offset() + ID_PRESENT` (K67).
    pub fn id_offset(&self) -> usize {
        self.id_offset
    }

    /// The request-ID prefix's offset from the block's start, 8-aligned, if
    /// the block has one.
    pub fn request_prefix_offset(&self) -> Option<usize> {
        self.request_prefix_offset
    }

    /// The feature word's offset from the block's start, 8-aligned, if the
    /// block has one.
    pub fn cpu_features_offset(&self) -> Option<usize> {
        self.cpu_features_offset
    }

    /// The unknown non-critical records' types and payloads, in order.
    pub fn unknown(&self) -> impl Iterator<Item = (u32, &'a [u8])> + 'a {
        Records {
            data: self.unknown,
            pos: 0,
        }
    }

    /// How many unknown non-critical records the block has.
    pub fn unknown_count(&self) -> u32 {
        self.unknown_count
    }

    /// The capability named `name` in CAPS, if there is one.
    pub fn cap(&self, name: &str) -> Option<u64> {
        self.caps.and_then(|c| c.get(name))
    }

    /// The namespace's prefixes, in order, each with its capability's
    /// address; none without a NAMESPACE.
    pub fn prefixes(&self) -> impl Iterator<Item = (Prefix<'a>, u64)> + use<'a> {
        let caps = self.caps;
        let all = self.namespace.into_iter().flat_map(|n| n.iter());
        // The decoder checked that every place is one of CAPS.
        all.filter_map(move |p| Some((p, caps?.iter().nth(p.cap.into())?.address)))
    }

    /// Writes the block back with [`Writer`], minor and unknown records
    /// included: for a decoded block, exactly the octets it was decoded
    /// from, and the block's total length is returned.
    pub fn encode(&self, out: &mut [u8; PAGE]) -> Result<Written, Error> {
        let mut w = Writer::with_minor(out, self.minor);
        self.write_known(&mut w)?;
        for (ty, payload) in self.unknown() {
            w.record(ty, payload)?;
        }
        w.finish()
    }

    /// The same block without its unknown records, at this crate's minor:
    /// what a writer of this version would write for the same values.
    pub fn known(&self) -> Block<'a> {
        Block {
            minor: MINOR,
            unknown: &[],
            unknown_count: 0,
            ..*self
        }
    }

    /// Writes the known records into `w`, in type order.
    pub fn write_known(&self, w: &mut Writer<'_>) -> Result<(), Error> {
        w.library(self.library)?;
        if let Some(c) = self.caps {
            w.caps(c.iter())?;
        }
        if let Some(m) = self.memory_endpoint {
            w.memory_endpoint(m)?;
        }
        w.self_record(&self.self_)?;
        if let Some(u) = self.untyped {
            w.untyped(u.first, u.iter().map(|(_, p)| p))?;
        }
        if let Some(e) = self.environment {
            w.environment(e)?;
        }
        w.id(&self.id)?;
        w.main_thread(&self.main_thread)?;
        w.image(&self.image)?;
        if let Some(p) = self.request_prefix {
            w.request_prefix(p)?;
        }
        if let Some(r) = self.ranges {
            w.ranges(r.iter())?;
        }
        if let Some(f) = self.cpu_features {
            w.cpu_features(f)?;
        }
        if let Some(n) = self.namespace {
            w.namespace(n.systype, n.iter())?;
        }
        Ok(())
    }
}

/// Refuses a payload whose length isn't `n`.
fn exact(p: &[u8], n: usize) -> Result<(), Error> {
    if p.len() == n {
        Ok(())
    } else {
        Err(Error::BadRecordLength)
    }
}

/// Checks one CAPS entry and returns its capability.
fn check_cap_entry(e: &[u8]) -> Result<Cap<'_>, Error> {
    let address = u64_at(e, 0).ok_or(Error::BadRecordLength)?;
    let len = usize::from(*e.get(8).ok_or(Error::BadRecordLength)?);
    if len == 0 || len > MAX_NAME {
        return Err(Error::BadName);
    }
    let name = e.get(9..9 + len).ok_or(Error::BadRecordLength)?;
    if !zero(e.get(9 + len..9 + MAX_NAME).ok_or(Error::BadRecordLength)?) {
        return Err(Error::NonzeroPadding);
    }
    if !zero(
        e.get(9 + MAX_NAME..CAP_ENTRY_LEN)
            .ok_or(Error::BadRecordLength)?,
    ) {
        return Err(Error::NonzeroReserved);
    }
    if !is_name(name) {
        return Err(Error::BadName);
    }
    if address == 0 {
        return Err(Error::ZeroAddress);
    }
    Ok(Cap { address, name })
}

/// Checks CAPS's payload.
fn decode_caps(p: &[u8]) -> Result<Caps<'_>, Error> {
    let count = u32_at(p, 0).ok_or(Error::BadRecordLength)? as usize;
    if count > MAX_CAPS {
        return Err(Error::TooManyCaps);
    }
    // A payload too short for the reserved field is a length error.
    if u32_at(p, 4).ok_or(Error::BadRecordLength)? != 0 {
        return Err(Error::NonzeroReserved);
    }
    exact(p, CAPS_HEAD_LEN + count * CAP_ENTRY_LEN)?;
    let entries = p.get(CAPS_HEAD_LEN..).ok_or(Error::BadRecordLength)?;
    for (i, e) in entries.as_chunks::<CAP_ENTRY_LEN>().0.iter().enumerate() {
        let c = check_cap_entry(e)?;
        let before = entries.get(..i * CAP_ENTRY_LEN).unwrap_or(&[]);
        if before
            .as_chunks::<CAP_ENTRY_LEN>()
            .0
            .iter()
            .any(|o| cap_entry(o).is_some_and(|o| o.name == c.name))
        {
            return Err(Error::DuplicateName);
        }
    }
    Ok(Caps { entries })
}

/// Checks UNTYPED's payload.
fn decode_untyped(p: &[u8]) -> Result<Untyped<'_>, Error> {
    let first = u64_at(p, 0).ok_or(Error::BadRecordLength)?;
    let count = u32_at(p, 8).ok_or(Error::BadRecordLength)? as usize;
    if count > MAX_PIECES {
        return Err(Error::TooManyPieces);
    }
    // A payload too short for the reserved field is a length error.
    if u32_at(p, 12).ok_or(Error::BadRecordLength)? != 0 {
        return Err(Error::NonzeroReserved);
    }
    exact(p, UNTYPED_HEAD_LEN + count)?;
    let octets = p.get(UNTYPED_HEAD_LEN..).ok_or(Error::BadRecordLength)?;
    if octets.iter().any(|&o| Piece::from_octet(o).is_none()) {
        return Err(Error::BadPiece);
    }
    check_untyped_range(first, count)?;
    Ok(Untyped { first, octets })
}

/// UNTYPED's first address: nonzero when there are pieces, and the last
/// piece's address doesn't overflow.
fn check_untyped_range(first: u64, count: usize) -> Result<(), Error> {
    if count != 0 && first == 0 {
        return Err(Error::ZeroAddress);
    }
    if first.checked_add(count as u64).is_none() {
        return Err(Error::BadRange);
    }
    Ok(())
}

/// Checks RANGES's payload.
fn decode_ranges(p: &[u8]) -> Result<Ranges<'_>, Error> {
    let count = u32_at(p, 0).ok_or(Error::BadRecordLength)? as usize;
    if count > MAX_RANGES {
        return Err(Error::TooManyRanges);
    }
    // A payload too short for the reserved field is a length error.
    if u32_at(p, 4).ok_or(Error::BadRecordLength)? != 0 {
        return Err(Error::NonzeroReserved);
    }
    exact(p, RANGES_HEAD_LEN + count * RANGE_ENTRY_LEN)?;
    if count == 0 {
        return Err(Error::BadRanges);
    }
    let entries = p.get(RANGES_HEAD_LEN..).ok_or(Error::BadRecordLength)?;
    let ranges = Ranges { entries };
    let mut before = None;
    for r in ranges.iter() {
        r.check(before.as_ref())?;
        before = Some(r);
    }
    Ok(ranges)
}

/// The records of a run of checked records.
struct Records<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Iterator for Records<'a> {
    type Item = (u32, &'a [u8]);

    fn next(&mut self) -> Option<Self::Item> {
        let ty = u32_at(self.data, self.pos)?;
        let len = u32_at(self.data, self.pos + 4)? as usize;
        let end = self.pos.checked_add(len)?;
        let payload = self.data.get(self.pos + RECORD_HEADER_LEN..end)?;
        self.pos = pad8(end)?;
        Some((ty, payload))
    }
}
