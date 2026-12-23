// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! ASPIS's ELF load policy (kernel specification, "Native spawn and
//! program loading", K79 and K66; ADR 0060, rules 3 and 5).
//!
//! An ASPIS program is a static position-independent executable (PIE):
//! ELF64, little-endian, AArch64, `ET_DYN`, with no interpreter. [`plan`]
//! is a pure function from such a file to a [`Plan`]: the loadable
//! segments and their rights, the span they cover, the entry point, the
//! pages made read-only after relocation (RELRO), the stack size, the
//! thread-local storage (TLS) template, where the program headers are, and
//! where the relocation table is. It reads the ELF header, the program
//! headers, `PT_DYNAMIC` and the relocation table, and never the section
//! headers, which a loader has no use for. Every spawner and the boot stub,
//! for the root server (K80), take a program through it, so one policy
//! serves them all.
//!
//! **What it accepts** (K79; K66):
//!
//! - Segment types `PT_LOAD`, `PT_DYNAMIC`, `PT_GNU_RELRO`,
//!   `PT_GNU_STACK`, `PT_GNU_EH_FRAME`, `PT_PHDR`, `PT_TLS`, `PT_NOTE`,
//!   `PT_GNU_PROPERTY` and `PT_NULL`, with at most one each of
//!   `PT_DYNAMIC`, `PT_GNU_RELRO`, `PT_GNU_STACK`, `PT_TLS`, `PT_PHDR` and
//!   `PT_GNU_PROPERTY`. `PT_NULL` is ignored. `PT_NOTE`, `PT_GNU_EH_FRAME`
//!   and `PT_GNU_PROPERTY` are ignored too, but must lie inside the file:
//!   ASPIS maps no guarded pages for branch target identification until a
//!   record says so. Any other type is refused.
//! - 1 to [`MAX_LOADS`] `PT_LOAD`s, sorted by address, each readable,
//!   never both writable and executable (ADR 0048, rule 6), with `p_align`
//!   a power of two from 4096 to [`MAX_ALIGN`], `p_offset` congruent to `p_vaddr`
//!   modulo 4096, file data no larger than memory, and file data inside
//!   the file. Rounded outward to 4 KiB pages, no two share a page, so
//!   each page has one set of rights (K66). Their span ends at most
//!   [`MAX_SPAN`] octets above address 0.
//! - A 4-aligned entry point whose instruction lies in an executable
//!   segment's file data, not its zero-filled tail.
//! - `PT_GNU_STACK` not executable and asking for at most [`MAX_STACK`]
//!   octets; `PT_TLS` aligned to a power of two of at most
//!   [`MAX_TLS_ALIGN`], of at most [`MAX_TLS`] octets, its template inside
//!   a loaded segment. A template without file data, for variables that all
//!   start as zero, only has to be inside the span: lld puts it between two
//!   segments, and nobody reads it there.
//! - `PT_GNU_RELRO` inside one writable `PT_LOAD`. Its start is rounded
//!   down to a page and its end down to a page; those pages are mapped
//!   read-only once relocated, and a RELRO shorter than a page after
//!   rounding marks none (K79). lld already ends RELRO on a page boundary,
//!   with `.relro_padding`; the rounding is for other linkers.
//! - Dynamic tags `DT_NULL`, `DT_RELA`, `DT_RELASZ`, `DT_RELAENT` (24),
//!   `DT_RELACOUNT`, `DT_FLAGS` (without `DF_TEXTREL`), `DT_FLAGS_1`
//!   (`DF_1_PIE` only), `DT_DEBUG`, which lld always emits for an
//!   executable, and the symbol and hash tables' tags, which a static PIE
//!   carries and the loader ignores. At most [`MAX_TAGS`] before `DT_NULL`.
//! - Relocations in RELA form only, at most [`MAX_RELOCATIONS`]: each
//!   `R_AARCH64_RELATIVE` with symbol 0, its 8 octets inside one writable
//!   `PT_LOAD`, or `R_AARCH64_NONE`. RELR isn't accepted (C17b).
//!
//! **What it refuses**, each with its own [`Error`]: everything else,
//! among it `PT_INTERP` while dynamic linking is open (K73), `DT_TEXTREL`
//! and `DF_TEXTREL` (lld sets them whenever a program links with
//! `-z notext`, so refusing them amounts to requiring `-z text`), `DT_REL`,
//! `DT_RELR`, `DT_JMPREL`, `DT_NEEDED`, symbolic relocations, and targets
//! outside the writable segments. The last check, not `DT_TEXTREL`, is
//! what keeps read-only segments mapped in place unchanged (ADR 0060,
//! rule 3).
//!
//! **Using a plan.** A spawner maps in place a read-only segment whose
//! memory is all file data. It clones any other segment's file pages,
//! read-only ones with a zero-filled tail included, zeroes the last file
//! page's tail, maps an anonymous object for the pages past them, and
//! writes [`relocations`] into the writable segments' clones and, for a
//! relocation past the file pages, their anonymous objects, mapping
//! RELRO's pages read-only in both (kernel specification, loading steps 3
//! and 4; K66, K79). The boot stub copies the whole span into
//! one allocation with [`place`]. Both add the load base, the bias, to
//! every address in the plan: a segment's virtual address is
//! `base + vaddr`. The base must be a multiple of [`MAX_ALIGN`], so every
//! segment keeps its `p_align`. [`tls_offset`] gives the TLS template's
//! place from the thread pointer.
//!
//! The octets of a segment's pages outside `[vaddr, vaddr + memsz)`, the
//! head of its first page and the end of its last, are unspecified: a
//! spawner's mappings show the file's octets there, and [`place`] zeroes
//! them. No program may read them.
//!
//! The crate is `no_std`, allocates nothing, never panics on its input and
//! has no `unsafe` code: the fuzz target `elf-load-plan` runs [`fuzz`]
//! (ADR 0068, rules 2 and 5). The `writer` feature adds [`writer`], which
//! builds test inputs and allocates.

#![no_std]
#![forbid(unsafe_code)]
#![deny(
    clippy::indexing_slicing,
    clippy::panic,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::unreachable
)]

#[cfg(feature = "writer")]
extern crate alloc;

pub mod fuzz;
#[cfg(feature = "writer")]
pub mod refusals;
#[cfg(feature = "writer")]
pub mod writer;

use core::fmt;

/// The ELF magic, `e_ident[0..4]`.
pub const MAGIC: [u8; 4] = *b"\x7fELF";
/// `ELFCLASS64`, `e_ident[4]`.
pub const ELFCLASS64: u8 = 2;
/// `ELFDATA2LSB`, `e_ident[5]`.
pub const ELFDATA2LSB: u8 = 1;
/// `EV_CURRENT`, in `e_ident[6]` and `e_version`.
pub const EV_CURRENT: u8 = 1;
/// `ET_DYN`: a position-independent executable.
pub const ET_DYN: u16 = 3;
/// `EM_AARCH64`.
pub const EM_AARCH64: u16 = 183;
/// The ELF64 header's length.
pub const EHDR_LEN: u64 = 64;
/// One ELF64 program header's length, the only `e_phentsize` accepted.
pub const PHDR_LEN: u16 = 56;
/// One `Elf64_Dyn`'s length.
pub const DYN_LEN: u64 = 16;
/// One `Elf64_Rela`'s length, the only `DT_RELAENT` accepted.
pub const RELA_LEN: u64 = 24;
/// The page size every rule is stated in (ADR 0048, rule 3).
pub const PAGE: u64 = 4096;

// Segment types (`p_type`).
pub const PT_NULL: u32 = 0;
pub const PT_LOAD: u32 = 1;
pub const PT_DYNAMIC: u32 = 2;
pub const PT_INTERP: u32 = 3;
pub const PT_NOTE: u32 = 4;
pub const PT_SHLIB: u32 = 5;
pub const PT_PHDR: u32 = 6;
pub const PT_TLS: u32 = 7;
pub const PT_GNU_EH_FRAME: u32 = 0x6474_e550;
pub const PT_GNU_STACK: u32 = 0x6474_e551;
pub const PT_GNU_RELRO: u32 = 0x6474_e552;
pub const PT_GNU_PROPERTY: u32 = 0x6474_e553;

// Segment flags (`p_flags`).
pub const PF_X: u32 = 1;
pub const PF_W: u32 = 2;
pub const PF_R: u32 = 4;

// Dynamic tags (`d_tag`).
pub const DT_NULL: u64 = 0;
pub const DT_NEEDED: u64 = 1;
pub const DT_PLTRELSZ: u64 = 2;
pub const DT_HASH: u64 = 4;
pub const DT_STRTAB: u64 = 5;
pub const DT_SYMTAB: u64 = 6;
pub const DT_RELA: u64 = 7;
pub const DT_RELASZ: u64 = 8;
pub const DT_RELAENT: u64 = 9;
pub const DT_STRSZ: u64 = 10;
pub const DT_SYMENT: u64 = 11;
pub const DT_REL: u64 = 17;
pub const DT_RELSZ: u64 = 18;
pub const DT_RELENT: u64 = 19;
pub const DT_PLTREL: u64 = 20;
pub const DT_DEBUG: u64 = 21;
pub const DT_TEXTREL: u64 = 22;
pub const DT_JMPREL: u64 = 23;
pub const DT_FLAGS: u64 = 30;
pub const DT_RELRSZ: u64 = 35;
pub const DT_RELR: u64 = 36;
pub const DT_RELRENT: u64 = 37;
pub const DT_GNU_HASH: u64 = 0x6fff_fef5;
pub const DT_RELACOUNT: u64 = 0x6fff_fff9;
pub const DT_FLAGS_1: u64 = 0x6fff_fffb;
/// `DT_FLAGS`' text-relocation bit.
pub const DF_TEXTREL: u64 = 0x4;
/// `DT_FLAGS_1`'s position-independent-executable bit, the only one
/// accepted.
pub const DF_1_PIE: u64 = 0x0800_0000;

/// `R_AARCH64_NONE`, skipped.
pub const R_AARCH64_NONE: u32 = 0;
/// `R_AARCH64_RELATIVE`: write `base + addend`.
pub const R_AARCH64_RELATIVE: u32 = 1027;

/// The most program headers accepted.
pub const MAX_PHNUM: u16 = 32;
/// The most `PT_LOAD`s accepted.
pub const MAX_LOADS: usize = 16;
/// The most dynamic tags accepted before `DT_NULL`.
pub const MAX_TAGS: usize = 64;
/// The most relocations accepted, `R_AARCH64_NONE` included, counted from
/// `DT_RELASZ` before the table is looked for in the file.
pub const MAX_RELOCATIONS: u64 = 65_536;
/// The highest end of the loaded span, 64 GiB above address 0, so a
/// program placed at the default base stays far below the library's
/// (K60).
pub const MAX_SPAN: u64 = 1 << 36;
/// The largest stack `PT_GNU_STACK` may ask for, 1 GiB.
pub const MAX_STACK: u64 = 1 << 30;
/// The largest `PT_TLS` memory size, 1 MiB.
pub const MAX_TLS: u64 = 1 << 20;
/// The largest `PT_TLS` alignment, one page.
pub const MAX_TLS_ALIGN: u64 = 4096;
/// The largest `PT_LOAD` alignment, 4 MiB: the default program base's
/// (K79). Every load base must be a multiple of it, so a segment linked
/// to an alignment up to it keeps that alignment when loaded; a larger one
/// is refused rather than misplaced.
pub const MAX_ALIGN: u64 = 1 << 22;

/// Why [`plan`] refused a file, or [`place`] or [`relocations`] stopped.
/// Each refusal of the policy has its own variant, and each is a kind the
/// fuzz target reaches.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Error {
    /// The file is shorter than the ELF header, or than a structure the
    /// plan says is in it.
    Truncated,
    /// The first four octets aren't `\x7fELF`.
    BadMagic,
    /// Not ELF64.
    NotElf64,
    /// Not little-endian.
    NotLittleEndian,
    /// `e_ident[EI_VERSION]` or `e_version` isn't `EV_CURRENT`.
    BadVersion,
    /// `e_machine` isn't AArch64.
    NotAarch64,
    /// `e_type` isn't `ET_DYN`.
    NotDyn,
    /// `e_phentsize` isn't 56.
    BadPhentsize,
    /// No program headers, or more than [`MAX_PHNUM`].
    BadPhnum,
    /// The program headers aren't all inside the file.
    HeadersOutsideFile,
    /// A segment type outside the accepted list.
    UnknownSegment,
    /// A second `PT_DYNAMIC`, `PT_GNU_RELRO`, `PT_GNU_STACK`, `PT_TLS`,
    /// `PT_PHDR` or `PT_GNU_PROPERTY`.
    RepeatedSegment,
    /// No `PT_LOAD`.
    NoLoad,
    /// More than [`MAX_LOADS`] `PT_LOAD`s.
    TooManyLoads,
    /// A `PT_LOAD` whose address isn't above the one before it.
    LoadsOutOfOrder,
    /// A `PT_LOAD`'s `p_align` isn't a power of two from 4096 to
    /// [`MAX_ALIGN`].
    BadAlign,
    /// A `PT_LOAD`'s `p_offset` isn't congruent to its `p_vaddr` modulo
    /// 4096 (K66).
    NotCongruent,
    /// A `PT_LOAD` or `PT_TLS` with more file data than memory.
    FileAboveMemory,
    /// A segment's file data isn't inside the file.
    SegmentOutsideFile,
    /// An address or offset overflows.
    AddressOverflow,
    /// A `PT_LOAD` with no memory.
    EmptyLoad,
    /// Two `PT_LOAD`s share a page, rounded outward to 4 KiB.
    SharedPage,
    /// The loaded span ends past [`MAX_SPAN`].
    SpanTooLarge,
    /// A `PT_LOAD` that isn't readable.
    NotReadable,
    /// A `PT_LOAD` both writable and executable (ADR 0048, rule 6).
    WritableExecutable,
    /// A `PT_INTERP`: dynamic linking is open (K73).
    Interp,
    /// An executable `PT_GNU_STACK`.
    ExecutableStack,
    /// A `PT_GNU_STACK` asking for more than [`MAX_STACK`].
    StackTooLarge,
    /// A `PT_TLS` with a bad alignment, size or template.
    BadTls,
    /// The entry point isn't 4-aligned inside an executable segment's
    /// file data.
    EntryNotExecutable,
    /// A `PT_PHDR` that doesn't describe the program headers where a
    /// `PT_LOAD` maps them.
    BadPhdr,
    /// `PT_DYNAMIC` isn't inside a loaded segment's file data, has no
    /// `DT_NULL`, or repeats or contradicts a relocation tag.
    BadDynamic,
    /// More than [`MAX_TAGS`] dynamic tags before `DT_NULL`.
    TooManyTags,
    /// A dynamic tag outside the accepted list.
    UnknownTag,
    /// `DT_TEXTREL`, or `DT_FLAGS` with `DF_TEXTREL`.
    TextRel,
    /// `DT_RELR`, `DT_RELRSZ` or `DT_RELRENT` (C17b).
    Relr,
    /// `DT_REL`, `DT_RELSZ` or `DT_RELENT`.
    Rel,
    /// `DT_JMPREL`, `DT_PLTREL` or `DT_PLTRELSZ`.
    JmpRel,
    /// `DT_NEEDED`: dynamic linking is open (K73).
    Needed,
    /// `DT_FLAGS_1` with a bit other than `DF_1_PIE`.
    BadFlags,
    /// `DT_RELAENT` isn't 24.
    BadRelaEnt,
    /// `DT_RELA` without `DT_RELASZ`.
    MissingRelaSize,
    /// More than [`MAX_RELOCATIONS`] relocations.
    TooManyRelocations,
    /// The relocation table isn't inside one loaded segment's file data.
    RelocationsOutsideFile,
    /// A relocation type other than `R_AARCH64_RELATIVE` or
    /// `R_AARCH64_NONE`.
    BadRelocationType,
    /// A relocation naming a symbol (K73).
    SymbolicRelocation,
    /// A relocation's 8 octets aren't inside one writable `PT_LOAD`.
    TargetNotWritable,
    /// `PT_GNU_RELRO` isn't inside one writable `PT_LOAD`.
    BadRelro,
    /// [`place`]'s destination isn't the plan's span.
    Destination,
}

impl Error {
    /// Every variant, in declaration order: the fuzz target's kinds.
    pub const ALL: [Error; 49] = [
        Error::Truncated,
        Error::BadMagic,
        Error::NotElf64,
        Error::NotLittleEndian,
        Error::BadVersion,
        Error::NotAarch64,
        Error::NotDyn,
        Error::BadPhentsize,
        Error::BadPhnum,
        Error::HeadersOutsideFile,
        Error::UnknownSegment,
        Error::RepeatedSegment,
        Error::NoLoad,
        Error::TooManyLoads,
        Error::LoadsOutOfOrder,
        Error::BadAlign,
        Error::NotCongruent,
        Error::FileAboveMemory,
        Error::SegmentOutsideFile,
        Error::AddressOverflow,
        Error::EmptyLoad,
        Error::SharedPage,
        Error::SpanTooLarge,
        Error::NotReadable,
        Error::WritableExecutable,
        Error::Interp,
        Error::ExecutableStack,
        Error::StackTooLarge,
        Error::BadTls,
        Error::EntryNotExecutable,
        Error::BadPhdr,
        Error::BadDynamic,
        Error::TooManyTags,
        Error::UnknownTag,
        Error::TextRel,
        Error::Relr,
        Error::Rel,
        Error::JmpRel,
        Error::Needed,
        Error::BadFlags,
        Error::BadRelaEnt,
        Error::MissingRelaSize,
        Error::TooManyRelocations,
        Error::RelocationsOutsideFile,
        Error::BadRelocationType,
        Error::SymbolicRelocation,
        Error::TargetNotWritable,
        Error::BadRelro,
        Error::Destination,
    ];

    /// The variant's name in kebab case, as the fuzz target's kinds and
    /// messages print it.
    pub fn name(self) -> &'static str {
        match self {
            Error::Truncated => "truncated",
            Error::BadMagic => "bad-magic",
            Error::NotElf64 => "not-elf64",
            Error::NotLittleEndian => "not-little-endian",
            Error::BadVersion => "bad-version",
            Error::NotAarch64 => "not-aarch64",
            Error::NotDyn => "not-dyn",
            Error::BadPhentsize => "bad-phentsize",
            Error::BadPhnum => "bad-phnum",
            Error::HeadersOutsideFile => "headers-outside-file",
            Error::UnknownSegment => "unknown-segment",
            Error::RepeatedSegment => "repeated-segment",
            Error::NoLoad => "no-load",
            Error::TooManyLoads => "too-many-loads",
            Error::LoadsOutOfOrder => "loads-out-of-order",
            Error::BadAlign => "bad-align",
            Error::NotCongruent => "not-congruent",
            Error::FileAboveMemory => "file-above-memory",
            Error::SegmentOutsideFile => "segment-outside-file",
            Error::AddressOverflow => "address-overflow",
            Error::EmptyLoad => "empty-load",
            Error::SharedPage => "shared-page",
            Error::SpanTooLarge => "span-too-large",
            Error::NotReadable => "not-readable",
            Error::WritableExecutable => "writable-executable",
            Error::Interp => "interp",
            Error::ExecutableStack => "executable-stack",
            Error::StackTooLarge => "stack-too-large",
            Error::BadTls => "bad-tls",
            Error::EntryNotExecutable => "entry-not-executable",
            Error::BadPhdr => "bad-phdr",
            Error::BadDynamic => "bad-dynamic",
            Error::TooManyTags => "too-many-tags",
            Error::UnknownTag => "unknown-tag",
            Error::TextRel => "text-rel",
            Error::Relr => "relr",
            Error::Rel => "rel",
            Error::JmpRel => "jmp-rel",
            Error::Needed => "needed",
            Error::BadFlags => "bad-flags",
            Error::BadRelaEnt => "bad-rela-ent",
            Error::MissingRelaSize => "missing-rela-size",
            Error::TooManyRelocations => "too-many-relocations",
            Error::RelocationsOutsideFile => "relocations-outside-file",
            Error::BadRelocationType => "bad-relocation-type",
            Error::SymbolicRelocation => "symbolic-relocation",
            Error::TargetNotWritable => "target-not-writable",
            Error::BadRelro => "bad-relro",
            Error::Destination => "destination",
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// `x` rounded down to a page.
pub const fn page_down(x: u64) -> u64 {
    x & !(PAGE - 1)
}

/// `x` rounded up to a page, or `None` if that overflows.
pub const fn page_up(x: u64) -> Option<u64> {
    match x.checked_add(PAGE - 1) {
        Some(y) => Some(page_down(y)),
        None => None,
    }
}

/// One `PT_LOAD`, as the file gives it. Its addresses are link addresses:
/// add the load base to place it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Segment {
    /// `p_vaddr`.
    pub vaddr: u64,
    /// `p_memsz`, never 0.
    pub memsz: u64,
    /// `p_filesz`, at most `memsz`.
    pub filesz: u64,
    /// `p_offset`, congruent to `vaddr` modulo 4096.
    pub offset: u64,
    /// `p_align`, a power of two from 4096 to [`MAX_ALIGN`].
    pub align: u64,
    /// `p_flags`: [`PF_R`] always, [`PF_W`] or [`PF_X`] or neither.
    pub flags: u32,
}

impl Segment {
    /// Whether the segment is writable.
    pub const fn writable(&self) -> bool {
        self.flags & PF_W != 0
    }

    /// Whether the segment is executable.
    pub const fn executable(&self) -> bool {
        self.flags & PF_X != 0
    }

    /// The end of its memory, `vaddr + memsz`, which [`plan`] checked
    /// doesn't overflow.
    pub const fn end(&self) -> u64 {
        self.vaddr.wrapping_add(self.memsz)
    }

    /// Its pages: `vaddr` rounded down and its end rounded up.
    pub const fn pages(&self) -> (u64, u64) {
        let end = match page_up(self.end()) {
            Some(e) => e,
            None => u64::MAX,
        };
        (page_down(self.vaddr), end)
    }

    /// Whether `[at, at + len)` lies inside its memory.
    pub const fn holds(&self, at: u64, len: u64) -> bool {
        match at.checked_add(len) {
            Some(end) => at >= self.vaddr && end <= self.end(),
            None => false,
        }
    }

    /// Whether `[at, at + len)` lies inside its file data.
    const fn holds_file(&self, at: u64, len: u64) -> bool {
        match at.checked_add(len) {
            Some(end) => at >= self.vaddr && end <= self.vaddr.wrapping_add(self.filesz),
            None => false,
        }
    }
}

/// The loaded span: from the first `PT_LOAD`'s address rounded down to the
/// last one's end rounded up, both page-aligned.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Span {
    pub start: u64,
    pub end: u64,
}

impl Span {
    /// Its length in octets, a multiple of 4096.
    pub const fn len(&self) -> u64 {
        self.end - self.start
    }

    /// Whether it is empty, which an accepted plan's never is.
    pub const fn is_empty(&self) -> bool {
        self.end == self.start
    }
}

/// The pages mapped read-only once relocated (K79): `PT_GNU_RELRO`'s start
/// rounded down to a page, to its end rounded down to a page, inside one
/// writable segment.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Relro {
    /// The first page's address.
    pub start: u64,
    /// The end of the last page, above `start`.
    pub end: u64,
    /// The index in [`Plan::segments`] of the writable segment holding it.
    pub segment: usize,
}

/// The `PT_TLS` template (K65; ADR 0060, rule 4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Tls {
    /// The template's address, inside a loaded segment.
    pub vaddr: u64,
    /// Its initialized octets.
    pub filesz: u64,
    /// Its whole size, zero past `filesz`; at most [`MAX_TLS`].
    pub memsz: u64,
    /// Its alignment, a power of two of at most [`MAX_TLS_ALIGN`].
    pub align: u64,
}

impl Tls {
    /// Its offset from the thread pointer: [`tls_offset`].
    pub const fn offset(&self) -> u64 {
        tls_offset(self.vaddr, self.align)
    }
}

/// Where the program headers are once loaded.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Phdrs {
    /// Their address: `PT_PHDR`'s, or `e_phoff` mapped through the
    /// `PT_LOAD` whose file data holds them.
    pub vaddr: u64,
    /// The index in [`Plan::segments`] of that `PT_LOAD`.
    pub segment: usize,
}

/// The relocation table, `DT_RELA`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RelaTable {
    /// Its offset in the file.
    pub offset: u64,
    /// Its entries, `R_AARCH64_NONE` included.
    pub count: u64,
}

/// One relocation to apply: write `base + addend`, little-endian, at
/// `base + offset` (`R_AARCH64_RELATIVE`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Reloc {
    /// The target's link address, its 8 octets inside a writable segment.
    pub offset: u64,
    /// The addend, as the file's two's-complement bits.
    pub addend: u64,
}

impl Reloc {
    /// The value to write for a load base.
    pub const fn value(&self, base: u64) -> u64 {
        base.wrapping_add(self.addend)
    }
}

/// A program's load plan: what [`plan`] found, every field checked
/// against the policy (module docs). It holds no reference to the file,
/// and allocates nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Plan {
    segments: [Segment; MAX_LOADS],
    count: usize,
    span: Span,
    entry: u64,
    relro: Option<Relro>,
    stack: Option<u64>,
    tls: Option<Tls>,
    phdrs: Option<Phdrs>,
    phnum: u16,
    rela: Option<RelaTable>,
    relative: u64,
}

impl Plan {
    /// The `PT_LOAD`s, 1 to [`MAX_LOADS`], sorted by address, no two
    /// sharing a page.
    pub fn segments(&self) -> &[Segment] {
        self.segments.get(..self.count).unwrap_or(&[])
    }

    /// The loaded span.
    pub const fn span(&self) -> Span {
        self.span
    }

    /// The entry point's link address: 4-aligned, its instruction in an
    /// executable segment's file data.
    pub const fn entry(&self) -> u64 {
        self.entry
    }

    /// The pages made read-only after relocation, if any.
    pub const fn relro(&self) -> Option<Relro> {
        self.relro
    }

    /// The stack size `PT_GNU_STACK` asks for, or `None` for the
    /// spawner's default (K65).
    pub const fn stack_size(&self) -> Option<u64> {
        self.stack
    }

    /// The TLS template, if the program has one.
    pub const fn tls(&self) -> Option<Tls> {
        self.tls
    }

    /// Where the program headers are once loaded, if a `PT_LOAD` holds
    /// them.
    pub const fn phdrs(&self) -> Option<Phdrs> {
        self.phdrs
    }

    /// Whether the program headers are loaded in a read-only segment: one
    /// neither writable nor executable. The boot stub requires it of the
    /// root server, whose IMAGE record points at them (K80).
    pub fn phdrs_read_only(&self) -> bool {
        self.phdrs
            .and_then(|p| self.segments().get(p.segment))
            .is_some_and(|s| !s.writable() && !s.executable())
    }

    /// The program headers' entry size, 56.
    pub const fn phentsize(&self) -> u16 {
        PHDR_LEN
    }

    /// The number of program headers.
    pub const fn phnum(&self) -> u16 {
        self.phnum
    }

    /// The relocation table, if the program has one.
    pub const fn rela(&self) -> Option<RelaTable> {
        self.rela
    }

    /// The number of `R_AARCH64_RELATIVE` relocations: what
    /// [`relocations`] yields.
    pub const fn relocation_count(&self) -> u64 {
        self.relative
    }

    /// The writable segment holding `[at, at + len)`, if one does.
    fn writable_holding(&self, at: u64, len: u64) -> Option<usize> {
        self.segments()
            .iter()
            .position(|s| s.writable() && s.holds(at, len))
    }
}

/// The offset of a TLS template at `vaddr` from the thread pointer, in
/// TLS variant 1 (ADR 0060, rule 4): `16 + ((vaddr − 16) mod align)`, the
/// rule lld and musl use, so the template keeps its alignment's residue
/// once the thread pointer is aligned to `max(align, 16)`. `align` is a
/// power of two of at most [`MAX_TLS_ALIGN`], as [`plan`] checks; 0 is
/// read as 1. Any other `align` gives some offset, never a panic: the sum
/// wraps.
pub const fn tls_offset(vaddr: u64, align: u64) -> u64 {
    let mask = if align == 0 { 0 } else { align - 1 };
    16u64.wrapping_add(vaddr.wrapping_sub(16) & mask)
}

/// `N` octets at `at`, or `err` if they aren't all in `b`.
fn get<const N: usize>(b: &[u8], at: u64, err: Error) -> Result<[u8; N], Error> {
    let at = usize::try_from(at).map_err(|_| err)?;
    let end = at.checked_add(N).ok_or(err)?;
    let s = b.get(at..end).ok_or(err)?;
    let mut out = [0; N];
    out.copy_from_slice(s);
    Ok(out)
}

fn u16_at(b: &[u8], at: u64, err: Error) -> Result<u16, Error> {
    get(b, at, err).map(u16::from_le_bytes)
}

fn u32_at(b: &[u8], at: u64, err: Error) -> Result<u32, Error> {
    get(b, at, err).map(u32::from_le_bytes)
}

fn u64_at(b: &[u8], at: u64, err: Error) -> Result<u64, Error> {
    get(b, at, err).map(u64::from_le_bytes)
}

/// Whether `[offset, offset + len)` lies inside a file of `file_len`
/// octets.
fn in_file(offset: u64, len: u64, file_len: usize) -> bool {
    offset
        .checked_add(len)
        .is_some_and(|end| end <= file_len as u64)
}

/// One program header, as read.
#[derive(Clone, Copy, Debug, Default)]
struct Phdr {
    kind: u32,
    flags: u32,
    offset: u64,
    vaddr: u64,
    filesz: u64,
    memsz: u64,
    align: u64,
}

fn phdr_at(file: &[u8], at: u64) -> Result<Phdr, Error> {
    let e = Error::HeadersOutsideFile;
    Ok(Phdr {
        kind: u32_at(file, at, e)?,
        flags: u32_at(file, at + 4, e)?,
        offset: u64_at(file, at + 8, e)?,
        vaddr: u64_at(file, at + 16, e)?,
        filesz: u64_at(file, at + 32, e)?,
        memsz: u64_at(file, at + 40, e)?,
        align: u64_at(file, at + 48, e)?,
    })
}

/// Checks one `PT_LOAD` alone (module docs), and returns it as a
/// [`Segment`].
fn load(p: &Phdr, file_len: usize) -> Result<Segment, Error> {
    if p.flags & PF_R == 0 {
        return Err(Error::NotReadable);
    }
    if p.flags & PF_W != 0 && p.flags & PF_X != 0 {
        return Err(Error::WritableExecutable);
    }
    if !p.align.is_power_of_two() || p.align < PAGE || p.align > MAX_ALIGN {
        return Err(Error::BadAlign);
    }
    if p.offset % PAGE != p.vaddr % PAGE {
        return Err(Error::NotCongruent);
    }
    if p.filesz > p.memsz {
        return Err(Error::FileAboveMemory);
    }
    if !in_file(p.offset, p.filesz, file_len) {
        return Err(Error::SegmentOutsideFile);
    }
    if p.memsz == 0 {
        return Err(Error::EmptyLoad);
    }
    let end = p.vaddr.checked_add(p.memsz).ok_or(Error::AddressOverflow)?;
    page_up(end).ok_or(Error::AddressOverflow)?;
    Ok(Segment {
        vaddr: p.vaddr,
        memsz: p.memsz,
        filesz: p.filesz,
        offset: p.offset,
        align: p.align,
        flags: p.flags,
    })
}

/// The singular segments: at most one of each.
#[derive(Default)]
struct Singles {
    dynamic: Option<Phdr>,
    relro: Option<Phdr>,
    stack: Option<Phdr>,
    tls: Option<Phdr>,
    phdr: Option<Phdr>,
    property: Option<Phdr>,
}

fn once(slot: &mut Option<Phdr>, p: Phdr) -> Result<(), Error> {
    if slot.replace(p).is_some() {
        return Err(Error::RepeatedSegment);
    }
    Ok(())
}

/// Plans a program's load (module docs), or says which rule it breaks.
/// Never panics, and reads nothing outside `file`.
pub fn plan(file: &[u8]) -> Result<Plan, Error> {
    // The ELF header.
    let ident: [u8; 16] = get(file, 0, Error::Truncated)?;
    if (file.len() as u64) < EHDR_LEN {
        return Err(Error::Truncated);
    }
    if ident.get(..4) != Some(&MAGIC[..]) {
        return Err(Error::BadMagic);
    }
    if ident.get(4) != Some(&ELFCLASS64) {
        return Err(Error::NotElf64);
    }
    if ident.get(5) != Some(&ELFDATA2LSB) {
        return Err(Error::NotLittleEndian);
    }
    let t = Error::Truncated;
    if ident.get(6) != Some(&EV_CURRENT) || u32_at(file, 20, t)? != u32::from(EV_CURRENT) {
        return Err(Error::BadVersion);
    }
    if u16_at(file, 18, t)? != EM_AARCH64 {
        return Err(Error::NotAarch64);
    }
    if u16_at(file, 16, t)? != ET_DYN {
        return Err(Error::NotDyn);
    }
    let entry = u64_at(file, 24, t)?;
    let phoff = u64_at(file, 32, t)?;
    if u16_at(file, 54, t)? != PHDR_LEN {
        return Err(Error::BadPhentsize);
    }
    let phnum = u16_at(file, 56, t)?;
    if phnum == 0 || phnum > MAX_PHNUM {
        return Err(Error::BadPhnum);
    }
    let table_len = u64::from(phnum) * u64::from(PHDR_LEN);
    if !in_file(phoff, table_len, file.len()) {
        return Err(Error::HeadersOutsideFile);
    }

    // The program headers.
    let mut segments = [Segment::default(); MAX_LOADS];
    let mut count = 0usize;
    let mut singles = Singles::default();
    for i in 0..u64::from(phnum) {
        let p = phdr_at(file, phoff + i * u64::from(PHDR_LEN))?;
        match p.kind {
            PT_NULL => {}
            PT_LOAD => {
                let s = load(&p, file.len())?;
                if let Some(prev) = count.checked_sub(1).and_then(|j| segments.get(j)) {
                    if s.vaddr <= prev.vaddr {
                        return Err(Error::LoadsOutOfOrder);
                    }
                    if prev.pages().1 > page_down(s.vaddr) {
                        return Err(Error::SharedPage);
                    }
                }
                *segments.get_mut(count).ok_or(Error::TooManyLoads)? = s;
                count += 1;
            }
            PT_DYNAMIC => once(&mut singles.dynamic, p)?,
            PT_GNU_RELRO => once(&mut singles.relro, p)?,
            PT_GNU_STACK => once(&mut singles.stack, p)?,
            PT_TLS => once(&mut singles.tls, p)?,
            PT_PHDR => once(&mut singles.phdr, p)?,
            PT_GNU_PROPERTY => {
                once(&mut singles.property, p)?;
                if !in_file(p.offset, p.filesz, file.len()) {
                    return Err(Error::SegmentOutsideFile);
                }
            }
            PT_NOTE | PT_GNU_EH_FRAME => {
                if !in_file(p.offset, p.filesz, file.len()) {
                    return Err(Error::SegmentOutsideFile);
                }
            }
            PT_INTERP => return Err(Error::Interp),
            _ => return Err(Error::UnknownSegment),
        }
    }
    let loads = segments.get(..count).unwrap_or(&[]);
    let (Some(first), Some(last)) = (loads.first(), loads.last()) else {
        return Err(Error::NoLoad);
    };
    let span = Span {
        start: page_down(first.vaddr),
        end: last.pages().1,
    };
    if span.end > MAX_SPAN {
        return Err(Error::SpanTooLarge);
    }

    let mut plan = Plan {
        segments,
        count,
        span,
        entry,
        relro: None,
        stack: None,
        tls: None,
        phdrs: None,
        phnum,
        rela: None,
        relative: 0,
    };

    // The stack (K79: never executable).
    if let Some(p) = singles.stack {
        if p.flags & PF_X != 0 {
            return Err(Error::ExecutableStack);
        }
        if p.memsz > MAX_STACK {
            return Err(Error::StackTooLarge);
        }
        plan.stack = (p.memsz != 0).then_some(p.memsz);
    }

    // The TLS template.
    if let Some(p) = singles.tls {
        if !p.align.is_power_of_two() || p.align > MAX_TLS_ALIGN {
            return Err(Error::BadTls);
        }
        if p.filesz > p.memsz || p.memsz > MAX_TLS {
            return Err(Error::BadTls);
        }
        let empty = p.filesz == 0 && (span.start..=span.end).contains(&p.vaddr);
        let held = |s: &Segment| s.holds(p.vaddr, p.filesz);
        if !empty && !plan.segments().iter().any(held) {
            return Err(Error::BadTls);
        }
        plan.tls = Some(Tls {
            vaddr: p.vaddr,
            filesz: p.filesz,
            memsz: p.memsz,
            align: p.align,
        });
    }

    // The entry point: an instruction, 4-aligned as AAELF64 aligns code,
    // in an executable segment's file data, not its zero-filled tail.
    if !entry.is_multiple_of(4)
        || !plan
            .segments()
            .iter()
            .any(|s| s.executable() && s.holds_file(entry, 4))
    {
        return Err(Error::EntryNotExecutable);
    }

    // The program headers' place: the `PT_LOAD` whose file data holds
    // them, which `PT_PHDR`, if present, must agree with.
    // Both ends were checked against the file's length, so neither sum
    // overflows.
    let held = plan
        .segments()
        .iter()
        .position(|s| phoff >= s.offset && phoff + table_len <= s.offset + s.filesz);
    plan.phdrs = match held {
        Some(i) => {
            let s = plan.segments().get(i).ok_or(Error::BadPhdr)?;
            Some(Phdrs {
                vaddr: s.vaddr + (phoff - s.offset),
                segment: i,
            })
        }
        None => None,
    };
    if let Some(p) = singles.phdr {
        match plan.phdrs {
            Some(h) if p.offset == phoff && p.vaddr == h.vaddr => {}
            _ => return Err(Error::BadPhdr),
        }
    }

    // RELRO: inside one writable `PT_LOAD`; both ends rounded down.
    if let Some(p) = singles.relro {
        let segment = plan
            .writable_holding(p.vaddr, p.memsz)
            .ok_or(Error::BadRelro)?;
        let start = page_down(p.vaddr);
        let end = page_down(p.vaddr + p.memsz);
        plan.relro = (end > start).then_some(Relro {
            start,
            end,
            segment,
        });
    }

    // The dynamic table and the relocations.
    if let Some(d) = singles.dynamic {
        dynamic(file, &mut plan, &d)?;
    }
    Ok(plan)
}

/// The relocation tags `PT_DYNAMIC` gave.
#[derive(Default)]
struct RelaTags {
    rela: Option<u64>,
    relasz: Option<u64>,
    relaent: Option<u64>,
    relacount: Option<u64>,
    flags: Option<u64>,
    flags_1: Option<u64>,
}

fn tag_once(slot: &mut Option<u64>, v: u64) -> Result<(), Error> {
    if slot.replace(v).is_some() {
        return Err(Error::BadDynamic);
    }
    Ok(())
}

/// Reads `PT_DYNAMIC` (module docs) and checks the relocation table.
fn dynamic(file: &[u8], plan: &mut Plan, d: &Phdr) -> Result<(), Error> {
    // It must lie in one loaded segment's file data, where that segment
    // maps it.
    let mapped = plan.segments().iter().any(|s| {
        s.holds_file(d.vaddr, d.filesz) && d.offset.checked_sub(s.offset) == Some(d.vaddr - s.vaddr)
    });
    if !mapped {
        return Err(Error::BadDynamic);
    }
    let mut tags = RelaTags::default();
    let mut i = 0u64;
    loop {
        if (i + 1) * DYN_LEN > d.filesz {
            return Err(Error::BadDynamic);
        }
        let at = d.offset + i * DYN_LEN;
        let tag = u64_at(file, at, Error::BadDynamic)?;
        let v = u64_at(file, at + 8, Error::BadDynamic)?;
        if tag == DT_NULL {
            break;
        }
        if i == MAX_TAGS as u64 {
            return Err(Error::TooManyTags);
        }
        match tag {
            DT_RELA => tag_once(&mut tags.rela, v)?,
            DT_RELASZ => tag_once(&mut tags.relasz, v)?,
            DT_RELAENT => tag_once(&mut tags.relaent, v)?,
            DT_RELACOUNT => tag_once(&mut tags.relacount, v)?,
            DT_FLAGS => tag_once(&mut tags.flags, v)?,
            DT_FLAGS_1 => tag_once(&mut tags.flags_1, v)?,
            DT_DEBUG | DT_SYMTAB | DT_SYMENT | DT_STRTAB | DT_STRSZ | DT_HASH | DT_GNU_HASH => {}
            DT_TEXTREL => return Err(Error::TextRel),
            DT_REL | DT_RELSZ | DT_RELENT => return Err(Error::Rel),
            DT_RELR | DT_RELRSZ | DT_RELRENT => return Err(Error::Relr),
            DT_JMPREL | DT_PLTREL | DT_PLTRELSZ => return Err(Error::JmpRel),
            DT_NEEDED => return Err(Error::Needed),
            _ => return Err(Error::UnknownTag),
        }
        i += 1;
    }
    if tags.flags.is_some_and(|f| f & DF_TEXTREL != 0) {
        return Err(Error::TextRel);
    }
    if tags.flags_1.is_some_and(|f| f & !DF_1_PIE != 0) {
        return Err(Error::BadFlags);
    }
    if tags.relaent.is_some_and(|e| e != RELA_LEN) {
        return Err(Error::BadRelaEnt);
    }
    let (addr, size) = match (tags.rela, tags.relasz) {
        (None, None) => return Ok(()),
        (None, Some(0)) => return Ok(()),
        (None, Some(_)) => return Err(Error::BadDynamic),
        (Some(_), None) => return Err(Error::MissingRelaSize),
        (Some(a), Some(s)) => (a, s),
    };
    // Bound the count before looking for the table, so a huge size in a
    // small file is refused as too many, not merely as outside.
    let count = size / RELA_LEN;
    if count > MAX_RELOCATIONS {
        return Err(Error::TooManyRelocations);
    }
    if size % RELA_LEN != 0 {
        return Err(Error::BadDynamic);
    }
    if count == 0 {
        return Ok(());
    }
    let offset = plan
        .segments()
        .iter()
        .find(|s| s.holds_file(addr, size))
        .map(|s| s.offset + (addr - s.vaddr))
        .ok_or(Error::RelocationsOutsideFile)?;
    let table = RelaTable { offset, count };
    let mut relative = 0;
    for r in Relocations::new(plan, file, Some(table)) {
        r?;
        relative += 1;
    }
    plan.rela = Some(table);
    plan.relative = relative;
    Ok(())
}

/// Checks one RELA entry against the plan: `Ok(None)` for
/// `R_AARCH64_NONE`, `Ok(Some(_))` for a `R_AARCH64_RELATIVE` whose 8
/// octets lie in a writable segment.
fn check_rela(plan: &Plan, offset: u64, info: u64, addend: u64) -> Result<Option<Reloc>, Error> {
    if info >> 32 != 0 {
        return Err(Error::SymbolicRelocation);
    }
    match info as u32 {
        R_AARCH64_NONE => Ok(None),
        R_AARCH64_RELATIVE => {
            if plan.writable_holding(offset, 8).is_none() {
                return Err(Error::TargetNotWritable);
            }
            Ok(Some(Reloc { offset, addend }))
        }
        _ => Err(Error::BadRelocationType),
    }
}

/// The program's `R_AARCH64_RELATIVE` relocations, each checked again
/// against the plan as it is read; [`relocations`] makes one.
///
/// It reads the table from the file it is given, which should be the
/// file the plan came from. If it isn't, and an entry breaks the policy
/// or the table isn't in it, the iterator yields that error once and
/// stops, so a mismatch is never applied in silence.
#[derive(Clone, Debug)]
pub struct Relocations<'a> {
    plan: &'a Plan,
    table: &'a [u8],
    next: u64,
    count: u64,
    failed: bool,
}

impl<'a> Relocations<'a> {
    fn new(plan: &'a Plan, file: &'a [u8], table: Option<RelaTable>) -> Self {
        let (table, count, failed) = match table {
            None => (&[][..], 0, false),
            Some(t) => {
                let slice = usize::try_from(t.offset).ok().and_then(|o| {
                    let len = usize::try_from(t.count.checked_mul(RELA_LEN)?).ok()?;
                    file.get(o..o.checked_add(len)?)
                });
                match slice {
                    Some(s) => (s, t.count, false),
                    None => (&[][..], 1, true),
                }
            }
        };
        Self {
            plan,
            table,
            next: 0,
            count,
            failed,
        }
    }
}

impl Iterator for Relocations<'_> {
    type Item = Result<Reloc, Error>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.failed {
            self.failed = false;
            self.next = self.count;
            return Some(Err(Error::RelocationsOutsideFile));
        }
        while self.next < self.count {
            let at = self.next * RELA_LEN;
            self.next += 1;
            let e = Error::RelocationsOutsideFile;
            let entry = (|| {
                let offset = u64_at(self.table, at, e)?;
                let info = u64_at(self.table, at + 8, e)?;
                let addend = u64_at(self.table, at + 16, e)?;
                check_rela(self.plan, offset, info, addend)
            })();
            match entry {
                Ok(None) => continue,
                Ok(Some(r)) => return Some(Ok(r)),
                Err(err) => {
                    self.next = self.count;
                    return Some(Err(err));
                }
            }
        }
        None
    }
}

impl core::iter::FusedIterator for Relocations<'_> {}

/// The plan's `R_AARCH64_RELATIVE` relocations, read from `file`, the
/// file the plan came from. `R_AARCH64_NONE` entries are skipped.
pub fn relocations<'a>(plan: &'a Plan, file: &'a [u8]) -> Relocations<'a> {
    Relocations::new(plan, file, plan.rela)
}

/// Places a program into one contiguous span, as the boot stub loads the
/// root server (K80): `dst` is the span, [`Plan::span`]'s length, which
/// will appear at `base + span.start`. It zeroes `dst`, copies each
/// segment's file data to its place, and writes `base + addend`,
/// little-endian, at each relocation's target. Every read and write is
/// bounds-checked; a file other than the plan's, or a `dst` of another
/// length, is refused before or while writing, never past `dst`.
pub fn place(plan: &Plan, file: &[u8], dst: &mut [u8], base: u64) -> Result<(), Error> {
    let span = plan.span;
    if dst.len() as u64 != span.len() {
        return Err(Error::Destination);
    }
    dst.fill(0);
    let at = |vaddr: u64, len: u64| -> Option<core::ops::Range<usize>> {
        let start = usize::try_from(vaddr.checked_sub(span.start)?).ok()?;
        Some(start..start.checked_add(usize::try_from(len).ok()?)?)
    };
    for s in plan.segments() {
        let src = usize::try_from(s.offset)
            .ok()
            .and_then(|o| {
                let len = usize::try_from(s.filesz).ok()?;
                file.get(o..o.checked_add(len)?)
            })
            .ok_or(Error::Truncated)?;
        let to = at(s.vaddr, s.filesz)
            .and_then(|r| dst.get_mut(r))
            .ok_or(Error::Destination)?;
        to.copy_from_slice(src);
    }
    for r in relocations(plan, file) {
        let r = r?;
        let to = at(r.offset, 8)
            .and_then(|range| dst.get_mut(range))
            .ok_or(Error::Destination)?;
        to.copy_from_slice(&r.value(base).to_le_bytes());
    }
    Ok(())
}
