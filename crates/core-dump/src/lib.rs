// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! ELF core files for ASPIS user processes (ADR 0061, rule 5; kernel
//! specification K72 and "User crash dumps").
//!
//! When a process dies of a fault and policy asks for a dump, its fault
//! handler writes an ELF (Executable and Linkable Format) core file: the
//! registers of every thread of the process, found through the process's
//! own job, and its resident memory. Writing dumps of real processes
//! starts in M4. Before then, only test builds write them, from their own
//! test code: the test root program dumps a faulting child.
//!
//! [`write`] makes the file from a [`Snapshot`] of the process, through a
//! [`Sink`] that takes octets at offsets, so the file can be larger than
//! any one buffer. It allocates nothing and decodes nothing: the snapshot
//! hands it each thread's fault message already encoded as
//! `aspis.kernel.fault/1` encodes it. With the `reader` feature, [`read`]
//! parses a core back, for the test root program's in-guest check and the
//! host tests.
//!
//! **The layout is Linux's AArch64 core layout**, so GDB, LLDB and
//! `llvm-readobj` read a dump unchanged (ADR 0061, Consequences). An
//! ELF64 little-endian header, `ET_CORE`, `EM_AARCH64`, OS ABI 0; one
//! `PT_NOTE` program header, then one `PT_LOAD` per run of resident pages.
//! The notes, in Linux's order:
//!
//! | Notes | Owner, type | Size | What |
//! |---|---|---|---|
//! | first thread's `NT_PRSTATUS` | `CORE`, 1 | 392 | signal at 0 and 12, thread number at 32, `x0` to `x30`, `sp`, `pc` and `pstate` at 112, FP valid at 384 |
//! | `NT_PRPSINFO` | `CORE`, 3 | 136 | the program's name at 40, its arguments at 56 |
//! | `NT_SIGINFO`, if the first thread faulted | `CORE`, 0x5349_4749 | 128 | signal, code, the fault address at 16 |
//! | `NT_AUXV`, if the program is known | `CORE`, 6 | 112 | `AT_PHDR`, `AT_PHENT`, `AT_PHNUM`, `AT_PAGESZ`, `AT_BASE` (0), `AT_ENTRY`, `AT_NULL` |
//! | first thread's `NT_FPREGSET` and `NT_ARM_TLS` | `CORE`, 2; `LINUX`, 0x401 | 528; 8 | `v0` to `v31`, `FPSR`, `FPCR`; `TPIDR_EL0` |
//! | each other thread's three notes | as above | | |
//! | ASPIS notes | `ASPIS`, from 0x4153_0001 | | the process, each thread, the mappings, truncation |
//!
//! The threads come in the snapshot's order, except that every thread
//! with a fault comes first, since GDB and LLDB take the first as the
//! current thread. A thread's number for display, `pr_pid`, is its join
//! number in the job cut to 31 bits, and never 0: ASPIS threads have no
//! ID unless one is presented (ADR 0050, rule 4). The full join number is
//! in the ASPIS thread note. The signal is for display only, mapped from
//! the fault's kind ([`signal`]); the fault itself is in the ASPIS thread
//! note.
//!
//! **The ASPIS notes.** Owner `ASPIS`. GNU BFD, which GDB uses, reads a
//! note of an owner it doesn't know by its type alone, so the types are
//! clear of every Linux and generic number: 0x4153_0001 up ("AS" in the
//! top half). All fields little-endian.
//!
//! - [`NT_ASPIS_PROCESS`]: flags (bit 0 the ID, bit 1 the executable's
//!   digest, bit 2 the kernel's build ID: each present), the ID's length,
//!   the load base, the executable's SHA3-256 (programs link without a
//!   GNU build ID), the kernel's build-ID kind and length (1 and 32, or
//!   0), 4 reserved octets, the kernel's build ID, then the process's ID
//!   in its text form (ADR 0070).
//! - [`NT_ASPIS_THREAD`], one per thread, in the same order as the
//!   threads' `NT_PRSTATUS` notes: the join number, the state word as
//!   `aspis.kernel.job`'s `thread_entry` reports it (its flags, its wait
//!   and its core), the `pr_pid` it was given, the fault message's length
//!   (0 for none), then the message.
//! - [`NT_ASPIS_MAPPINGS`]: the entry size, 40, and the count, then each
//!   mapping as `aspis.kernel.address_space`'s `list` describes it:
//!   address, pages, offset in pages, flags and fetch timeout. The pager's
//!   badge is left out. So a reader can tell a page that is mapped but not
//!   resident from one that isn't mapped.
//! - [`NT_ASPIS_TRUNCATED`], always written, last: flags ([`truncated`]),
//!   the holes listed, the pages left out, the holes in all, then
//!   [`MAX_HOLES`] hole addresses.
//!
//! **Memory.** One `PT_LOAD` per run of resident pages in one mapping,
//! with `p_flags` from the mapping's rights and `p_filesz` equal to
//! `p_memsz`; each segment's octets start on a page boundary in the file.
//! A page that isn't resident is left out, never fetched and never
//! zero-filled: a dump doesn't wait on a pager, which may be gone when the
//! process dies (ADR 0061, rule 3, "never waits"), and an evicted page of
//! a file isn't zero. The mappings note says which pages were mapped. The
//! kernel interface library's code is resident, so it is included, and a
//! debugger can disassemble and unwind through a call into it.
//!
//! **The size limit.** [`write`] takes a limit in octets, whose value is
//! the caller's (M4 sets it as policy). The notes are always kept; if they
//! don't fit, with the ELF header and the notes' one program header, the
//! write is refused. Memory then fills what is left: first the first
//! thread's stack, from the page its stack pointer is in up to the end of
//! that mapping, then every other run in address order, the last one cut
//! to fit. Each run kept costs its own program header as well as its
//! pages, so a run whose header leaves no room for a page is left out.
//! What is left out is counted in the truncation note.
//!
//! **Planning, then filling.** [`write`] asks the snapshot which pages are
//! resident once, and keeps the runs in a table the caller gives it. It
//! then lays the file out, and fills it. A page read that fails after the
//! plan, because a pager evicted the page meanwhile, is written as zeros
//! and listed as a hole in the truncation note.

#![no_std]
#![forbid(unsafe_code)]
#![deny(
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::panic,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::unreachable
)]

mod write;
pub use write::write;

#[cfg(feature = "reader")]
pub mod read;

/// A page, in octets: every user leaf is one 4 KiB page.
pub const PAGE: usize = 4096;
const PAGE_U64: u64 = 4096;

/// `NT_PRSTATUS`, owner `CORE`.
pub const NT_PRSTATUS: u32 = 1;
/// `NT_FPREGSET`, owner `CORE`.
pub const NT_FPREGSET: u32 = 2;
/// `NT_PRPSINFO`, owner `CORE`.
pub const NT_PRPSINFO: u32 = 3;
/// `NT_AUXV`, owner `CORE`.
pub const NT_AUXV: u32 = 6;
/// `NT_SIGINFO`, owner `CORE`.
pub const NT_SIGINFO: u32 = 0x5349_4749;
/// `NT_ARM_TLS`, owner `LINUX`: `TPIDR_EL0`.
pub const NT_ARM_TLS: u32 = 0x401;
/// The process note, owner `ASPIS`.
pub const NT_ASPIS_PROCESS: u32 = 0x4153_0001;
/// A thread's note, owner `ASPIS`.
pub const NT_ASPIS_THREAD: u32 = 0x4153_0002;
/// The mappings note, owner `ASPIS`.
pub const NT_ASPIS_MAPPINGS: u32 = 0x4153_0003;
/// The truncation note, owner `ASPIS`.
pub const NT_ASPIS_TRUNCATED: u32 = 0x4153_0004;

/// The owners of the notes.
pub const OWNER_CORE: &[u8] = b"CORE";
/// `NT_ARM_TLS`'s owner.
pub const OWNER_LINUX: &[u8] = b"LINUX";
/// The ASPIS notes' owner.
pub const OWNER_ASPIS: &[u8] = b"ASPIS";

/// `NT_PRSTATUS`'s size: Linux's `struct elf_prstatus` on AArch64.
pub const PRSTATUS_SIZE: usize = 392;
/// Where `NT_PRSTATUS` holds the registers.
pub const PRSTATUS_REGS: usize = 112;
/// `NT_FPREGSET`'s size: Linux's `struct user_fpsimd_state`.
pub const FPREGSET_SIZE: usize = 528;
/// `NT_PRPSINFO`'s size: Linux's `struct elf_prpsinfo` on AArch64.
pub const PRPSINFO_SIZE: usize = 136;
/// `NT_SIGINFO`'s size: Linux's `siginfo_t`.
pub const SIGINFO_SIZE: usize = 128;
/// The longest program name `NT_PRPSINFO` holds.
pub const NAME_LEN: usize = 16;
/// The longest argument string `NT_PRPSINFO` holds.
pub const ARGUMENTS_LEN: usize = 80;
/// The ASPIS process note's size before the ID's text.
pub const PROCESS_FIXED: usize = 88;
/// The ASPIS thread note's size before the fault message.
pub const THREAD_FIXED: usize = 24;
/// One mapping's entry in the mappings note.
pub const MAPPING_ENTRY: usize = 40;
/// The hole addresses the truncation note lists; it counts the rest.
pub const MAX_HOLES: usize = 16;
/// The truncation note's size.
pub const TRUNCATED_SIZE: usize = 24 + 8 * MAX_HOLES;
/// The most `PT_LOAD` segments a core holds, so its program headers stay
/// below ELF's `PN_XNUM` extension.
pub const MAX_SEGMENTS: usize = 0xfffd;

/// The truncation note's flags.
pub mod truncated {
    /// The size limit left memory out.
    pub const LIMIT: u32 = 1 << 0;
    /// A page read failed after the plan: the page is zeros, a hole.
    pub const HOLES: u32 = 1 << 1;
    /// More holes than the note lists.
    pub const MORE_HOLES: u32 = 1 << 2;
    /// More runs of resident pages than the writer's run table holds.
    pub const RUNS: u32 = 1 << 3;
}

/// The ASPIS process note's flags.
pub mod process_flags {
    /// The process's ID is present.
    pub const ID: u32 = 1 << 0;
    /// The executable's digest is present.
    pub const EXECUTABLE: u32 = 1 << 1;
    /// The kernel's build ID is present.
    pub const KERNEL_BUILD_ID: u32 = 1 << 2;
}

/// The kernel's build ID's kind: SHA3-256 of `kernel.elf` (ADR 0061,
/// rule 2; boot information's kernel symbols record, ADR 0041, rule 3).
pub const BUILD_ID_SHA3_256: u16 = 1;

/// A thread's general registers, as `aspis.kernel.thread`'s
/// `read_registers` gives them.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Registers {
    pub x: [u64; 31],
    pub sp: u64,
    pub pc: u64,
    /// The saved status: its condition flags, NZCV, only.
    pub pstate: u64,
}

/// A thread's FP and SIMD registers, as `read_fp_registers` gives them:
/// `v0` to `v31`, each as two words, the low half first, then FPSR and
/// FPCR.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FpRegisters {
    pub v: [u64; 64],
    pub fpsr: u32,
    pub fpcr: u32,
}

impl Default for FpRegisters {
    fn default() -> Self {
        FpRegisters {
            v: [0; 64],
            fpsr: 0,
            fpcr: 0,
        }
    }
}

/// A fault's kind, for the display signal ([`signal`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FaultKind {
    /// An access to an address that isn't mapped, or without the right.
    Unmapped,
    /// A page its pager didn't supply, or not in time.
    PageUnavailable,
    /// `BRK`, a breakpoint, a watchpoint or a single step.
    Debug,
    /// An undefined instruction.
    Undefined,
    /// Any other fault.
    Other,
}

/// The Linux signal number and `si_code` a fault of `kind` shows as: for
/// display only, since the fault itself is in the ASPIS thread note.
/// `SIGSEGV` (11) with `SEGV_MAPERR` for an unmapped address, `SIGBUS`
/// (7) with `BUS_ADRERR` for a page unavailable, `SIGTRAP` (5) with
/// `TRAP_BRKPT` for debugging, `SIGILL` (4) with `ILL_ILLOPC` for an
/// undefined instruction, and `SIGSEGV` with code 0 for anything else.
pub const fn signal(kind: FaultKind) -> (i32, i32) {
    match kind {
        FaultKind::Unmapped => (11, 1),
        FaultKind::PageUnavailable => (7, 2),
        FaultKind::Debug => (5, 1),
        FaultKind::Undefined => (4, 1),
        FaultKind::Other => (11, 0),
    }
}

/// A thread's fault, if it faulted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Fault<'a> {
    pub kind: FaultKind,
    /// The address the fault names, if it names one.
    pub address: Option<u64>,
    /// The fault message, as `aspis.kernel.fault/1` encodes it.
    pub message: &'a [u8],
}

/// One thread of the process.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Thread<'a> {
    /// Its join number in the job.
    pub join: u64,
    /// Its state word, as `aspis.kernel.job`'s `thread_entry` reports it.
    pub state: u64,
    pub registers: Registers,
    pub fp: FpRegisters,
    /// `TPIDR_EL0`.
    pub tpidr: u64,
    pub fault: Option<Fault<'a>>,
}

/// One mapping, as `aspis.kernel.address_space`'s `list` describes it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Mapping {
    pub address: u64,
    pub pages: u64,
    /// The offset in the object, in pages.
    pub offset: u64,
    /// The rights in bits 0 to 2 (read, write, execute), the object's kind
    /// in bits 4 to 7, and the listing's other flags.
    pub flags: u64,
    pub fetch_timeout: u64,
}

/// Where the program's ELF headers lie, for `NT_AUXV`: from `AT_ENTRY` and
/// `AT_PHDR` a debugger places the program at its base.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Program {
    /// The program headers' address in the process.
    pub phdr: u64,
    /// One program header's size.
    pub phent: u64,
    pub phnum: u64,
    /// The entry point's address in the process.
    pub entry: u64,
}

/// The process.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Process<'a> {
    /// The program's name, cut to [`NAME_LEN`] octets.
    pub name: &'a [u8],
    /// Its arguments, cut to [`ARGUMENTS_LEN`] octets.
    pub arguments: &'a [u8],
    /// The process's ID in its text form (ADR 0070), if it has one.
    pub id: Option<&'a [u8]>,
    /// The executable's SHA3-256, if the caller computed it.
    pub executable: Option<[u8; 32]>,
    /// Where the executable is loaded.
    pub load_base: u64,
    /// The kernel's build ID (SHA3-256 of `kernel.elf`), if known.
    pub kernel_build_id: Option<[u8; 32]>,
    pub program: Option<Program>,
}

/// A page that can't be read: not resident, not RAM, or gone.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Absent;

/// What the writer reads: a stopped process.
///
/// The writer asks [`Snapshot::resident`] once for each page of each
/// mapping, then reads the resident ones with [`Snapshot::read_page`].
/// The mappings must be in ascending address order, without overlap, as
/// listing gives them.
/// Its answers must stay the same for the whole of one [`write`]: the
/// writer measures the notes before it writes them, and refuses a
/// snapshot whose notes came out a different size.
pub trait Snapshot {
    fn process(&self) -> Process<'_>;
    fn thread_count(&self) -> usize;
    /// The thread at `index`, below [`Snapshot::thread_count`].
    fn thread(&self, index: usize) -> Option<Thread<'_>>;
    fn mapping_count(&self) -> usize;
    /// The mapping at `index`, below [`Snapshot::mapping_count`].
    fn mapping(&self, index: usize) -> Option<Mapping>;
    /// Whether the page at `address` is resident and readable.
    fn resident(&mut self, address: u64) -> bool;
    /// Reads the page at `address`.
    fn read_page(&mut self, address: u64, page: &mut [u8; PAGE]) -> Result<(), Absent>;
}

/// The sink refused a write: it has no room there.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SinkError;

/// Where the writer puts the file: octets at offsets. The writer writes
/// every octet from 0 to the size it returns, once.
pub trait Sink {
    fn write_at(&mut self, offset: u64, data: &[u8]) -> Result<(), SinkError>;
}

/// A sink over a buffer.
pub struct SliceSink<'a>(pub &'a mut [u8]);

impl Sink for SliceSink<'_> {
    fn write_at(&mut self, offset: u64, data: &[u8]) -> Result<(), SinkError> {
        let at = usize::try_from(offset).map_err(|_| SinkError)?;
        self.0
            .get_mut(at..)
            .and_then(|b| b.get_mut(..data.len()))
            .ok_or(SinkError)?
            .copy_from_slice(data);
        Ok(())
    }
}

/// One run of resident pages, in the table the caller gives [`write`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Run {
    address: u64,
    pages: u64,
    flags: u32,
    stack: bool,
    keep: u64,
}

impl Run {
    /// An empty entry, to make a table from.
    pub const EMPTY: Run = Run {
        address: 0,
        pages: 0,
        flags: 0,
        stack: false,
        keep: 0,
    };
}

/// What [`write`] wrote.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Written {
    /// The file's size, in octets.
    pub size: u64,
    pub threads: usize,
    /// The `PT_LOAD` segments.
    pub segments: usize,
    /// The pages written.
    pub pages: u64,
    /// Resident pages left out, by the limit or the run table.
    pub left_out: u64,
    /// Pages that read as absent after the plan, written as zeros.
    pub holes: u64,
}

/// Why [`write`] refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// The ELF header, the notes' program header and the notes need
    /// `needed` octets, more than the limit.
    LimitTooSmall { needed: u64 },
    /// The mappings aren't page-aligned, in ascending order and apart, or
    /// one is empty or runs past the address space.
    Mappings,
    /// The snapshot gave no thread or mapping at an index below its
    /// count, or its notes changed between their measuring and their
    /// writing.
    Snapshot,
    /// The sink refused a write.
    Sink,
}

impl From<SinkError> for Error {
    fn from(_: SinkError) -> Error {
        Error::Sink
    }
}

/// The display number a thread with join number `join` gets: cut to 31
/// bits, and 0x7fff_ffff in place of 0.
pub const fn display_pid(join: u64) -> i32 {
    let cut = (join & 0x7fff_ffff) as i32;
    if cut == 0 { 0x7fff_ffff } else { cut }
}
