// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A child the test root program spawns (C17b; kernel specification K63
//! to K67, K79 and K81).
//!
//! The test root program spawns it with `aspis-spawn`, once for each of
//! its checks, and says which check through the environment block's
//! first octet ([`mode`]); some modes take arguments after it. The child
//! runs the check on itself and ends with its result as its exit status
//! (`brk #0x0e00`, K81): 0 when the check passed, otherwise a number that
//! names the part that failed ([`Fail`]'s codes, 10 and up). The test root
//! program reads the status from `x0` after the exit's fault, and tears the
//! child down. Its panic is the runtime's default: exit status 101, with
//! the message's address and length in `x1` and `x2`.
//!
//! It has initialized data whose size isn't a multiple of a page, and
//! zero-initialized data after it, both used at run time, so its last
//! writable segment always ends in a zero-filled tail. The test image also
//! carries `test-child-dirty-tail`, a copy whose file holds nonzero octets
//! past that segment's file data, which a spawner must zero (K66).

#![no_std]
#![no_main]

#[cfg(not(aspis_test_build))]
compile_error!("test-child is a test program: build it with `cargo xtask build --test-build`");

use core::hint::black_box;
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use aspis_rt::interfaces::{
    address_space::v1 as space, clock::v1 as clock, cnode::v1 as cnode, endpoint::v1 as endpoint,
    sched_context::v1 as sched_context, thread::v1 as thread,
};
use aspis_rt::kernel::{AddressSpace, CNode, Clock, Endpoint, Memory, SchedContext, Thread};
use aspis_rt::start::Start;
use aspis_rt::thread::Builder;
use aspis_rt::window::{Access, Paged};
use aspis_startup_block::layout::TCB_IPC_BUFFER;
use cnode::types::Kind;
use idl_rt::kernel::Slot;

/// What the test root program asks for, in the environment's first octet.
/// `programs/test-root` holds the same values.
mod mode {
    /// R3: the start: `TPIDR_EL0`, the thread control block, CAPS (an
    /// endpoint, the log ring, a memory object, a CNode and an untyped
    /// piece, each of its kind), SELF, UNTYPED and the first free slot.
    pub const START: u8 = b'S';
    /// R4 and R5: the data reads as the file gave it, the zero-initialized
    /// data and the rest of its last page read zero (K66), and the text is
    /// mapped in place from the executable, whose first page in its object
    /// is octets 1 to 8.
    pub const DATA: u8 = b'D';
    /// R4: as [`DATA`], then writes its data, which a sibling mustn't see.
    pub const WRITE: u8 = b'W';
    /// R6: exits with the status in octet 1.
    pub const EXIT: u8 = b'X';
    /// R7: panics.
    pub const PANIC: u8 = b'P';
    /// R2: writes into its own RELRO, which must fault.
    pub const RELRO: u8 = b'R';
    /// R8 and R12: makes a thread from its own untyped memory, sends its
    /// scheduling context and the thread to the parent through `svc`, and
    /// checks the thread's `TPIDR_EL0`.
    pub const THREAD: u8 = b'T';
    /// R9: reads its main scheduling context's `consumed`.
    pub const CONSUMED: u8 = b'C';
    /// R11: waits for its ID, and compares it with octets 1 to 32.
    pub const ID: u8 = b'I';
    /// R13: makes a thread as [`THREAD`] does, which panics, while the
    /// main thread waits for good: the parent must not read the main
    /// thread's `x0` as the status (K81).
    pub const THREAD_PANIC: u8 = b'Q';
    /// R14 to R17: a debuggee. It checks that its own main-thread
    /// capability, which spawn gives with no rights, reads nothing; calls
    /// the parent through `svc` with label `G` and five words, the
    /// addresses of [`test_child_spin`](super::test_child_spin), of
    /// [`reported`](super::reported), of [`WORD`](super::WORD) and of
    /// [`KNOWN`](super::KNOWN), and its main stack's lowest page, which it
    /// never touches; then spins until `WORD` isn't 0, and exits with its
    /// value. The parent debugs it while it spins.
    pub const DEBUGGEE: u8 = b'G';
    /// R18: a crash. It makes a thread as [`THREAD`] does, which waits for
    /// good, then its main thread loads from address 0x10, which is never
    /// mapped, with [`KNOWN`](super::KNOWN)'s address in `x1` and its value
    /// in `x2`, so the parent's dump can be checked against them.
    pub const CRASH: u8 = b'K';
    /// R31: the startup block's 1.1 records. Its request-ID prefix is
    /// octets 1 to 8 and its feature word octets 9 to 16, with `RNDR` read
    /// when the word has FEAT_RNG, and it has no RANGES. If octet 17 is 1,
    /// the parent also writes its ID, octets 26 to 57, with a new prefix,
    /// octets 18 to 25: the prefix is one of the two until the ID is there,
    /// and then the new one.
    pub const PREFIX: u8 = b'N';
    /// R50: a window with a fetch timeout of 0 on the memory object `paged`,
    /// of two pages or more. Page 0 is resident, and starts with the word in
    /// octets 1 to 8. Page 1 isn't, so the load of its first word faults,
    /// with the virtual count from just before it in `x1`.
    pub const PAGED: u8 = b'V';
}

/// The word [`mode::DEBUGGEE`] spins on: the parent ends the spin by
/// writing it.
static WORD: AtomicU64 = AtomicU64::new(0);

/// A word with a value the parent knows, for its memory reads and its
/// dump: "KNOWN" in ASCII, then 1.
const KNOWN_VALUE: u64 = 0x4b4e_4f57_4e00_0001;
static KNOWN: AtomicU64 = AtomicU64::new(KNOWN_VALUE);

/// The address [`mode::CRASH`] loads from: inside the first page, which
/// a spawner never maps.
const UNMAPPED: u64 = 0x10;

// `test_child_spin(word)`: loads the word at `word` until it isn't 0, and
// returns it. Written in assembly so that its three instructions are at
// known offsets: the parent sets breakpoints, a watchpoint and steps on
// them (R16), and writes a `brk` over the first (R17).
core::arch::global_asm!(
    ".text",
    ".balign 4",
    ".global test_child_spin",
    ".type test_child_spin, %function",
    "test_child_spin:",
    "    ldr x1, [x0]",
    "    cbz x1, test_child_spin",
    "    mov x0, x1",
    "    ret",
    ".size test_child_spin, . - test_child_spin",
);

unsafe extern "C" {
    /// The spin above.
    fn test_child_spin(word: *const u64) -> u64;
}

/// Where the parent points the main thread's program counter in R14, with
/// a value in `x0`: exits with that value as its status.
extern "C" fn reported(value: u64) -> ! {
    aspis_rt::exit::exit(value)
}

/// Initialized data, in `.data`: 100 octets, not a multiple of a page.
static DATA: [AtomicU32; 25] = [const { AtomicU32::new(0x5a5a_5a5a) }; 25];

/// Zero-initialized data, in `.bss`, after `DATA`.
static BSS: [AtomicU64; 64] = [const { AtomicU64::new(0) }; 64];

/// Where [`THREAD`](mode::THREAD)'s thread writes its `TPIDR_EL0`, and a
/// word nothing ever changes, which it then waits on for good.
static THREAD_TP: AtomicU64 = AtomicU64::new(0);
static NEVER: AtomicU64 = AtomicU64::new(0);

/// Where [`THREAD`](mode::THREAD)'s thread is mapped: a range of the
/// child's space nothing else uses.
const THREAD_WINDOW: u64 = 0x0000_2000_0000_0000;

/// The program header's segment types and flags this program reads.
const PT_LOAD: u32 = 1;
const PT_GNU_RELRO: u32 = 0x6474_e552;
const PF_W: u32 = 2;
const PAGE: u64 = 4096;

/// The octet the dirty-tail copy's file holds past its file data, and how
/// many in a row mean the spawner let them through (`xtask`'s
/// `programs::DIRTY`).
const DIRTY: u8 = 0xaa;
const DIRTY_RUN: usize = 16;

/// A failed check's exit status: `code`, 10 and up (module docs).
#[derive(Clone, Copy, Debug)]
struct Fail(u64);

fn check(ok: bool, code: u64) -> Result<(), Fail> {
    if ok { Ok(()) } else { Err(Fail(code)) }
}

/// The environment block's octets.
fn environment(start: &Start<'_>) -> &'static [u8] {
    match start.block.environment {
        // SAFETY: the spawner mapped the environment read-only at this
        // address, for the process's life (K65).
        Some(e) => unsafe {
            core::slice::from_raw_parts(
                core::ptr::with_exposed_provenance::<u8>(e.address as usize),
                e.length as usize,
            )
        },
        None => &[],
    }
}

/// The little-endian `u64` at `at` of `b`, or 0.
fn u64_at(b: &[u8], at: usize) -> u64 {
    b.get(at..at + 8)
        .and_then(|s| s.try_into().ok())
        .map_or(0, u64::from_le_bytes)
}

/// One program header: its type, flags, file offset, address, file size
/// and memory size.
#[derive(Clone, Copy, Debug)]
struct Phdr {
    kind: u32,
    flags: u32,
    offset: u64,
    vaddr: u64,
    filesz: u64,
    memsz: u64,
}

/// The program headers, from the startup block's IMAGE record, which
/// names them where the spawner mapped them (K65).
fn phdrs(start: &Start<'_>) -> impl Iterator<Item = Phdr> {
    let i = start.block.image;
    // IMAGE may name no program headers (K65); a null pointer can't make
    // even an empty slice.
    let bytes: &'static [u8] = if i.phdrs == 0 {
        &[]
    } else {
        // SAFETY: IMAGE names the program headers inside a loaded
        // read-only segment, mapped for the process's life: the spawner
        // took them from its aspis-elf plan, which accepts only 56-octet
        // entries inside a load's file data (K79), and the decoder checked
        // that the range doesn't overflow. `as_chunks` below doesn't
        // depend on the entry size.
        unsafe {
            core::slice::from_raw_parts(
                core::ptr::with_exposed_provenance::<u8>(i.phdrs as usize),
                (i.phentsize * i.phnum) as usize,
            )
        }
    };
    bytes.as_chunks::<56>().0.iter().map(|h| Phdr {
        kind: u32::from_le_bytes([h[0], h[1], h[2], h[3]]),
        flags: u32::from_le_bytes([h[4], h[5], h[6], h[7]]),
        offset: u64_at(h, 8),
        vaddr: u64_at(h, 16),
        filesz: u64_at(h, 32),
        memsz: u64_at(h, 40),
    })
}

/// `TPIDR_EL0`.
fn tpidr() -> u64 {
    let tp: u64;
    // SAFETY: reads a system register EL0 may read; no memory.
    unsafe {
        core::arch::asm!("mrs {}, tpidr_el0", out(reg) tp, options(nomem, nostack, preserves_flags));
    }
    tp
}

/// The kind of the capability at `address` in the child's own CNode:
/// one level of 64 bits, so every address is a slot at depth 64.
fn kind_of(start: &Start<'_>, address: u64) -> Option<Kind> {
    cnode::Calls::identify(
        &CNode::from(Slot(start.block.self_.root_cnode)),
        address,
        64,
    )
    .ok()
    .map(|r| r.kind)
}

/// A deadline `ms` milliseconds from now.
fn after_ms(ms: u64) -> Option<u64> {
    <Clock as clock::Calls>::deadline_after(ms * 1_000_000).ok()
}

/// R3 (module docs, [`mode::START`]).
fn start_check(start: &mut Start<'_>) -> Result<(), Fail> {
    let m = start.block.main_thread;
    check(tpidr() == m.thread_pointer, 10)?;
    // SAFETY: the thread pointer's area is mapped read-write for the main
    // thread, and the runtime checked word 8 there already.
    let word = unsafe {
        core::ptr::with_exposed_provenance::<u64>((m.thread_pointer + TCB_IPC_BUFFER) as usize)
            .read_volatile()
    };
    check(word == m.ipc_buffer, 11)?;
    let svc = start.cap("svc").ok_or(Fail(12))?;
    check(kind_of(start, svc) == Some(Kind::ENDPOINT), 13)?;
    // The root server's log ring, which it named through the bridge: a
    // root-level capability the spawn engine copied (CAPS, K65).
    let log = start.cap("log").ok_or(Fail(22))?;
    check(kind_of(start, log) == Some(Kind::LOG_RING), 23)?;
    // A boot memory object through the bridge (CAPS' `initial_image`), a
    // CNode through the bridge (the root server's CNode in root slot 38),
    // and an untyped piece from a second-level CNode, each copied into
    // the child's CNode with its kind.
    let image = start.cap("image").ok_or(Fail(24))?;
    check(kind_of(start, image) == Some(Kind::MEMORY), 25)?;
    let cn = start.cap("cnode").ok_or(Fail(26))?;
    check(kind_of(start, cn) == Some(Kind::CNODE), 27)?;
    let piece = start.cap("piece").ok_or(Fail(28))?;
    check(kind_of(start, piece) == Some(Kind::UNTYPED), 29)?;
    let s = start.block.self_;
    check(kind_of(start, s.root_cnode) == Some(Kind::CNODE), 14)?;
    check(
        kind_of(start, s.address_space) == Some(Kind::ADDRESS_SPACE),
        15,
    )?;
    check(kind_of(start, s.main_thread) == Some(Kind::THREAD), 16)?;
    check(kind_of(start, s.main_sc) == Some(Kind::SCHED_CONTEXT), 17)?;
    check(kind_of(start, s.fault_endpoint) == Some(Kind::ENDPOINT), 18)?;
    let u = start.block.untyped.ok_or(Fail(19))?;
    check(!u.is_empty(), 19)?;
    for (address, _) in u.iter() {
        check(kind_of(start, address) == Some(Kind::UNTYPED), 20)?;
    }
    let first = start.slots.alloc().ok_or(Fail(21))?;
    check(first.address == 128, 21)?;
    Ok(())
}

/// R4 and R5 (module docs, [`mode::DATA`]).
fn data_check(start: &Start<'_>, env: &[u8]) -> Result<(), Fail> {
    for w in &DATA {
        check(w.load(Ordering::Relaxed) == 0x5a5a_5a5a, 30)?;
    }
    for w in &BSS {
        check(w.load(Ordering::Relaxed) == 0, 31)?;
    }
    // Past each writable segment's file data (K66): its zero-initialized
    // data, where the runtime has written its own statics by now, and
    // then the rest of its last page, which reads zero. The dirty-tail
    // copy's file holds 0xaa octets from the file data's end to that
    // page's end (`xtask/src/programs.rs`), so a spawner that let them
    // through leaves a run of them here, which no static of the runtime
    // holds; and `BSS`, above, reads zero.
    let base = start.block.image.base;
    for h in phdrs(start).filter(|h| h.kind == PT_LOAD && h.flags & PF_W != 0) {
        let from = base + h.vaddr + h.filesz;
        let end = base + h.vaddr + h.memsz;
        let to = end.next_multiple_of(PAGE);
        let mut run = 0;
        for a in from..to {
            // SAFETY: inside the segment's mapped pages, read-write.
            let o = unsafe { core::ptr::with_exposed_provenance::<u8>(a as usize).read_volatile() };
            run = if o == DIRTY { run + 1 } else { 0 };
            check(run < DIRTY_RUN, 32)?;
            check(a < end || o == 0, 33)?;
        }
    }
    // The text is mapped in place from the executable's object,
    // immutable, at the page the file puts it: the parent's page offset
    // in octets 1 to 8, and the segment's file offset (aspis-spawn's
    // skeleton). So two children share its frames (R4).
    let entry = (main as fn(&mut Start<'_>) -> u64) as usize as u64;
    let link = entry - base;
    let text = phdrs(start)
        .find(|h| h.kind == PT_LOAD && (h.vaddr..h.vaddr + h.memsz).contains(&link))
        .ok_or(Fail(38))?;
    let expected =
        u64_at(env, 1) + (text.offset & !(PAGE - 1)) / PAGE + (link / PAGE - text.vaddr / PAGE);
    let space = AddressSpace::from(Slot(start.block.self_.address_space));
    let mut cursor = 0;
    loop {
        let r = space::Calls::list(&space, cursor, 0).map_err(|_| Fail(34))?;
        for m in r.mappings.as_slice() {
            if (m.address..m.address + m.pages * PAGE).contains(&entry) {
                let rights = m.flags & 7;
                let immutable = m.flags & (1 << 8) != 0;
                check(rights == 5 && immutable, 35)?;
                let page = (entry - m.address) / PAGE + m.offset;
                return check(page == expected, 36);
            }
        }
        if r.next == 0 {
            return Err(Fail(37));
        }
        cursor = r.next;
    }
}

/// R2's probe (module docs, [`mode::RELRO`]): a write to the first page of
/// RELRO, which the spawner maps read-only. It never returns when the
/// write faults, as it must.
fn relro_probe(start: &Start<'_>) -> Result<(), Fail> {
    let base = start.block.image.base;
    let r = phdrs(start)
        .find(|h| h.kind == PT_GNU_RELRO)
        .ok_or(Fail(40))?;
    let from = (base + r.vaddr) & !(PAGE - 1);
    let to = (base + r.vaddr + r.memsz) & !(PAGE - 1);
    check(to > from, 41)?;
    // SAFETY: a deliberate write to a read-only mapping, which faults to
    // the parent; if it didn't, the status says so.
    unsafe { core::ptr::with_exposed_provenance_mut::<u64>(from as usize).write_volatile(1) };
    Err(Fail(42))
}

/// The thread [`mode::THREAD`] makes: writes its `TPIDR_EL0` where its
/// creator reads it, wakes it, and waits for good.
extern "C" fn thread_main() -> ! {
    THREAD_TP.store(tpidr(), Ordering::Release);
    let _ = <AddressSpace as space::Calls>::word_wake(THREAD_TP.as_ptr() as u64, 1);
    loop {
        let _ = <AddressSpace as space::Calls>::word_wait(NEVER.as_ptr() as u64, 8, 0, None);
    }
}

/// The thread [`mode::THREAD_PANIC`] makes: panics at once.
extern "C" fn thread_panics() -> ! {
    panic!("test-child's second thread panics, as asked")
}

/// R8 (module docs, [`mode::THREAD`]).
fn thread_check(start: &mut Start<'_>) -> Result<(), Fail> {
    let thread_pointer = make_thread(start, thread_main, mode::THREAD)?;
    let deadline = after_ms(5_000);
    while THREAD_TP.load(Ordering::Acquire) == 0 {
        if <AddressSpace as space::Calls>::word_wait(THREAD_TP.as_ptr() as u64, 8, 0, deadline)
            .is_err()
            && THREAD_TP.load(Ordering::Acquire) == 0
        {
            return Err(Fail(55));
        }
    }
    // The builder gave it the thread-pointer area's base (ADR 0060, rule 7).
    check(THREAD_TP.load(Ordering::Acquire) == thread_pointer, 56)
}

/// R13 (module docs, [`mode::THREAD_PANIC`]): never returns once the
/// thread runs, since its panic ends the process.
fn thread_panic(start: &mut Start<'_>) -> Result<(), Fail> {
    make_thread(start, thread_panics, mode::THREAD_PANIC)?;
    loop {
        let _ = <AddressSpace as space::Calls>::word_wait(NEVER.as_ptr() as u64, 8, 0, None);
    }
}

/// Makes a thread from the child's own untyped memory that runs `entry`,
/// sends its scheduling context and the thread to the parent through
/// `svc` with `label`, and binds and resumes it once the parent replies.
/// Returns the thread's thread pointer.
fn make_thread(start: &mut Start<'_>, entry: extern "C" fn() -> !, label: u8) -> Result<u64, Fail> {
    let svc = Endpoint::from(Slot(start.cap("svc").ok_or(Fail(50))?));
    let b = Builder::new(start.block.self_, THREAD_WINDOW).priority(50, 50);
    // SAFETY: THREAD_WINDOW's range is the child's own, and nothing else
    // maps there for the thread's life.
    let made = unsafe { b.make(start.untyped, &mut start.slots, entry as usize as u64, &[]) }
        .map_err(|e| {
            use aspis_rt::thread::BuildError as B;
            // 51, and which step of the make failed.
            Fail(match e {
                B::BadTls => 510,
                B::BadStack => 511,
                B::NoSlots => 512,
                B::Alloc(_) => 513,
                B::Map(_) => 514,
                B::Thread(_) => 515,
            })
        })?;
    // The parent configures the context: it holds the core's scheduling
    // control (C18's session in time).
    let mut caps = idl_rt::kernel::Bounded::new();
    caps.push(made.sc.address()).map_err(|_| Fail(52))?;
    caps.push(made.thread.address()).map_err(|_| Fail(52))?;
    let msg = endpoint::plain::Message {
        label: u64::from(label),
        data: idl_rt::kernel::Bytes::default(),
        caps,
    };
    endpoint::Calls::call(&svc, &msg, &[], after_ms(5_000)).map_err(|_| Fail(53))?;
    made.bind_and_resume().map_err(|_| Fail(54))?;
    Ok(made.thread_pointer)
}

/// R9 (module docs, [`mode::CONSUMED`]).
fn consumed_check(start: &Start<'_>) -> Result<(), Fail> {
    let sc = SchedContext::from(Slot(start.block.self_.main_sc));
    sched_context::Calls::consumed(&sc)
        .map(|_| ())
        .map_err(|_| Fail(60))
}

/// R11 (module docs, [`mode::ID`]).
fn id_check(env: &[u8]) -> Result<(), Fail> {
    let id = aspis_rt::id::wait_id().map_err(|_| Fail(70))?;
    check(env.get(1..33) == Some(&id[..]), 71)
}

/// R31 (module docs, [`mode::PREFIX`]).
fn prefix_check(start: &Start<'_>, env: &[u8]) -> Result<(), Fail> {
    let prefix = || aspis_rt::id::request_prefix();
    let given = env.get(1..9).ok_or(Fail(100))?;
    let written = env.get(18..26).ok_or(Fail(100))?;
    let rewrites = env.get(17) == Some(&1);
    let now = prefix().ok_or(Fail(101))?;
    check(now == given || (rewrites && now == written), 102)?;
    check(start.block.ranges.is_none(), 103)?;
    check(start.cpu_features() == u64_at(env, 9), 104)?;
    if start.cpu_features() & aspis_startup_block::feature::RNG != 0 {
        let (mut n, mut ok) = (0u64, 0u64);
        for _ in 0..100 {
            // SAFETY: reads `RNDR`, which EL0 may read when the processor
            // has FEAT_RNG, as the feature word says; it changes only the
            // flags.
            unsafe {
                core::arch::asm!(
                    "mrs {n}, s3_3_c2_c4_0",
                    "cset {ok}, ne",
                    n = out(reg) n,
                    ok = out(reg) ok,
                    options(nomem, nostack),
                );
            }
            if ok == 1 {
                break;
            }
        }
        black_box(n);
        check(ok == 1, 105)?;
    }
    if rewrites {
        let id = aspis_rt::id::wait_id().map_err(|_| Fail(106))?;
        check(env.get(26..58) == Some(&id[..]), 107)?;
        check(prefix().as_ref().map(|p| &p[..]) == Some(written), 108)?;
    }
    Ok(())
}

/// R14 to R17 (module docs, [`mode::DEBUGGEE`]): returns the exit status,
/// `WORD`'s value once the parent writes it.
fn debuggee(start: &Start<'_>) -> Result<u64, Fail> {
    // Spawn gives the process its main thread's capability with no rights
    // (ADR 0061, rule 4): a debugger's reads need the read right.
    let me = Thread::from(Slot(start.block.self_.main_thread));
    check(thread::Calls::read_state(&me).is_err(), 80)?;
    let svc = Endpoint::from(Slot(start.cap("svc").ok_or(Fail(81))?));
    let words = [
        (test_child_spin as unsafe extern "C" fn(*const u64) -> u64) as usize as u64,
        (reported as extern "C" fn(u64) -> !) as usize as u64,
        WORD.as_ptr() as u64,
        KNOWN.as_ptr() as u64,
        start.block.main_thread.stack_base,
    ];
    let mut data = [0u8; 40];
    for (d, w) in data.as_chunks_mut::<8>().0.iter_mut().zip(words) {
        d.copy_from_slice(&w.to_le_bytes());
    }
    let msg = endpoint::plain::Message {
        label: u64::from(mode::DEBUGGEE),
        data: idl_rt::kernel::Bytes::from_slice(&data).ok_or(Fail(82))?,
        caps: idl_rt::kernel::Bounded::new(),
    };
    endpoint::Calls::call(&svc, &msg, &[], after_ms(5_000)).map_err(|_| Fail(83))?;
    // SAFETY: the spin reads the word, a valid static, with plain loads.
    Ok(unsafe { test_child_spin(WORD.as_ptr()) })
}

/// R18 (module docs, [`mode::CRASH`]): never returns once the load
/// faults, as it must.
fn crash(start: &mut Start<'_>) -> Result<(), Fail> {
    make_thread(start, thread_main, mode::CRASH)?;
    let deadline = after_ms(5_000);
    while THREAD_TP.load(Ordering::Acquire) == 0 {
        if <AddressSpace as space::Calls>::word_wait(THREAD_TP.as_ptr() as u64, 8, 0, deadline)
            .is_err()
            && THREAD_TP.load(Ordering::Acquire) == 0
        {
            return Err(Fail(90));
        }
    }
    black_box(&KNOWN);
    // SAFETY: a deliberate load from an address that is never mapped,
    // which faults to the parent; it reads no Rust object.
    unsafe {
        core::arch::asm!(
            "ldr {v}, [{at}]",
            v = out(reg) _,
            at = in(reg) UNMAPPED,
            in("x1") KNOWN.as_ptr(),
            in("x2") KNOWN_VALUE,
            options(nostack, readonly),
        );
    }
    Err(Fail(91))
}

/// R50 (module docs, [`mode::PAGED`]): never returns once the load faults,
/// as it must.
fn paged(start: &Start<'_>, env: &[u8]) -> Result<(), Fail> {
    let object = Memory::from(Slot(start.cap("paged").ok_or(Fail(110))?));
    let area = start.area().ok_or(Fail(111))?;
    let (area, _) = area.split(2).map_err(|_| Fail(111))?;
    let there = Paged::map_in(area, object, 0, Access::Read, 0).map_err(|_| Fail(112))?;
    let mut word = [0; 8];
    check(there.read(0, &mut word), 113)?;
    check(u64::from_le_bytes(word) == u64_at(env, 1), 114)?;
    let at = there.address() + PAGE;
    // SAFETY: a deliberate load from the window's second page, which the
    // parent never supplies, so it faults to the parent. It reads no Rust
    // object, and the count is a register that EL0 may read.
    unsafe {
        core::arch::asm!(
            "isb",
            "mrs x1, cntvct_el0",
            "ldr {v}, [{at}]",
            v = out(reg) _,
            at = in(reg) at,
            out("x1") _,
            options(nostack, readonly),
        );
    }
    Err(Fail(115))
}

/// Runs the check the environment asks for (module docs).
fn main(start: &mut Start<'_>) -> u64 {
    // The data is used whatever the mode, so the link keeps it.
    black_box(&DATA);
    black_box(&BSS);
    let env = environment(start);
    let r = match env.first().copied() {
        Some(mode::START) => start_check(start),
        Some(mode::DATA) => data_check(start, env),
        Some(mode::WRITE) => data_check(start, env).map(|()| {
            DATA[0].store(7, Ordering::Relaxed);
            BSS[0].store(7, Ordering::Relaxed);
        }),
        Some(mode::EXIT) => return u64::from(env.get(1).copied().unwrap_or(0)),
        Some(mode::PANIC) => panic!("test-child panics, as asked"),
        Some(mode::RELRO) => relro_probe(start),
        Some(mode::THREAD) => thread_check(start),
        Some(mode::CONSUMED) => consumed_check(start),
        Some(mode::ID) => id_check(env),
        Some(mode::PREFIX) => prefix_check(start, env),
        Some(mode::THREAD_PANIC) => thread_panic(start),
        Some(mode::DEBUGGEE) => match debuggee(start) {
            Ok(status) => return status,
            Err(f) => Err(f),
        },
        Some(mode::CRASH) => crash(start),
        Some(mode::PAGED) => paged(start, env),
        _ => Err(Fail(1)),
    };
    match r {
        Ok(()) => 0,
        Err(Fail(code)) => code,
    }
}

aspis_rt::entry!(main);
