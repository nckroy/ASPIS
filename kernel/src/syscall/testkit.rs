// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What the in-QEMU tests of the kernel interface library share (test
//! builds only; C17a; kernel specification, "The kernel interface
//! library"): mapping the library's boot object into an address space,
//! and an EL0 thread that calls the library's functions, as a program's
//! runtime would.
//!
//! **The functions.** A test finds each function's offset in the
//! library's own entry table, read here at EL1 with `aspis_kil_format`, as
//! a runtime reads it at EL0. Its request and result layouts are the
//! `[kernel]` interfaces' ABI modules ([`abi`]), which `cargo xtask build`
//! generates beside the library (`build/library/abi.rs`), the same modules
//! the library's stubs are built from.
//!
//! **The calls.** A [`Proc`] is an address space with the test programs,
//! the library at [`LIB_VA`], a page of entries at [`CALLS_VA`] and an IPC
//! buffer at [`BUF_VA`]. A test pushes entries, each a function, its
//! target and its request, and [`Proc::run`] starts a thread on
//! `Program::LibraryCalls`, which calls each in turn, up to an entry that
//! names no function, stores its return word and reports it. The test then reads each entry's return word and
//! results.

/// The `[kernel]` interfaces' ABI modules: each method's `In` and `Out`
/// layouts, its function's index and its declared errors (ADR 0067,
/// rule 10).
#[allow(dead_code, clippy::all)]
pub mod abi {
    include!(env!("ASPIS_KIL_ABI"));
}

use crate::cap::testkit::Scratch;
use crate::cap::{self, boot as cboot};
use crate::mm::phys::{DirectMem, Window};
use crate::sched::object::{Tcb, flag};
use crate::sched::testkit::{Spec, User, ms, space, spawn_from};
use crate::testing::driver::run_until;
use crate::testing::user::Program;
use crate::vm::testkit as vm;
use aspis_kil_format::Table;
use core::sync::atomic::{AtomicU64, Ordering};
use kcap::SlotRef;
use kcap::ops::MintData;
use kcap::rights::Rights;
use kvm::fault::Access;

/// Where the library is mapped: its entry table and read-only data, then
/// its code at [`code_offset`] past it.
pub const LIB_VA: u64 = 0x2000_0000;
/// Where the entries are mapped, read-write.
pub const CALLS_VA: u64 = 0x100_0000;
/// Where the IPC buffer is mapped, read-write.
pub const BUF_VA: u64 = crate::ipc::testkit::BUF_VA;
/// An entry's size: the function, its four arguments and its return word,
/// then the request from word 8 and the result from word 24.
const ENTRY: u64 = 512;
const IN_AT: u64 = 64;
const OUT_AT: u64 = 192;
/// The entries' pages, and the entries they hold.
const CALL_PAGES: u64 = 16;
pub const MAX_CALLS: usize = (CALL_PAGES * 4096 / ENTRY) as usize;

/// The library's image, and its code segment's offset and size.
fn image() -> (&'static [u8], usize, usize) {
    crate::library::image()
}

/// The code segment's offset from the library's base.
pub fn code_offset() -> u64 {
    image().1 as u64
}

/// The code segment's size.
pub fn code_size() -> u64 {
    image().2 as u64
}

/// The offset from the library's base of `interface`'s major 1 function
/// for method `method`, from the library's entry table.
pub fn function(interface: u16, method: u16) -> u64 {
    let t = Table::read(image().0).expect("the library's entry table");
    let e = t
        .find(interface, 1)
        .unwrap_or_else(|| panic!("the library carries no {interface:#06x}/1"));
    u64::from(
        t.function(&e, method)
            .unwrap_or_else(|| panic!("the library has no {interface:#06x}/1 method {method}")),
    )
}

/// Maps the library into the address space in `space` at `va`, through a
/// copy of root slot 13's capability (the read right only) in the scratch:
/// its entry table and read-only data read-only, and its code read-only
/// and executable, exactly the code segment (kernel specification,
/// "Mapping the library"). Returns the copy's slot.
pub fn map_library(sc: &mut Scratch, space: SlotRef, va: u64) -> SlotRef {
    let lib = sc.take();
    cap::mint(
        cboot::root_slot(cboot::LIBRARY),
        lib,
        Rights::READ,
        MintData::None,
    )
    .unwrap();
    let data = code_offset() / 4096;
    vm::map(lib, space, va, 0, data, vm::R)
        .unwrap_or_else(|e| panic!("can't map the library's data: {e:?}"));
    vm::map(
        lib,
        space,
        va + code_offset(),
        data,
        code_size() / 4096,
        vm::RX,
    )
    .unwrap_or_else(|e| panic!("can't map the library's code: {e:?}"));
    lib
}

/// `w` as a request's words.
pub fn words<T: Copy>(w: &T) -> [u64; 16] {
    let n = core::mem::size_of::<T>();
    assert!(n <= 128 && n.is_multiple_of(8), "a request of {n} octets");
    let mut out = [0u64; 16];
    // SAFETY: the ABI modules' requests are `#[repr(C)]` structs of `u64`
    // words, `n` octets, which fit `out`.
    unsafe {
        core::ptr::copy_nonoverlapping(
            (w as *const T).cast::<u8>(),
            out.as_mut_ptr().cast::<u8>(),
            n,
        )
    };
    out
}

/// An address space that calls the library (module docs).
pub struct Proc {
    pub space: SlotRef,
    /// The entries' memory object, and the IPC buffer's.
    pub calls: SlotRef,
    pub buffer: SlotRef,
    /// The entries pushed.
    pub n: usize,
}

/// The thread [`Proc::run`] waits for.
static WATCHED: AtomicU64 = AtomicU64::new(0);

fn ended() -> bool {
    let t = Tcb(WATCHED.load(Ordering::Relaxed));
    t.has(flag::DONE) || !t.has(flag::RESUMED)
}

impl Proc {
    /// A new address space with the test programs, the library, the
    /// entries and the IPC buffer.
    pub fn new(sc: &mut Scratch) -> Proc {
        let s = space(sc);
        Proc::with_space(sc, s)
    }

    /// The same, in the address space `s`, which has the test programs.
    pub fn with_space(sc: &mut Scratch, s: SlotRef) -> Proc {
        map_library(sc, s, LIB_VA);
        Proc::mapped(sc, s)
    }

    /// The same, in the address space `s`, which has the test programs and
    /// whatever the test mapped at [`LIB_VA`].
    pub fn mapped(sc: &mut Scratch, s: SlotRef) -> Proc {
        let calls = vm::anonymous(sc, CALL_PAGES);
        vm::map(calls, s, CALLS_VA, 0, CALL_PAGES, vm::RW).unwrap();
        let buffer = vm::anonymous(sc, 1);
        vm::map(buffer, s, BUF_VA, 0, 1, vm::RW).unwrap();
        vm::fault_in(s, BUF_VA, Access::Write);
        Proc {
            space: s,
            calls,
            buffer,
            n: 0,
        }
    }

    /// The kernel's view of the entry `i`'s word `w`.
    fn word(&self, i: usize, at: u64) -> *mut u64 {
        let off = i as u64 * ENTRY + at;
        let pa = vm::page(self.calls, off / 4096);
        (DirectMem.va(pa) + off % 4096) as *mut u64
    }

    /// The EL0 address of entry `i`'s offset `at`.
    fn el0(i: usize, at: u64) -> u64 {
        CALLS_VA + i as u64 * ENTRY + at
    }

    /// Adds a call of `interface`'s method `method` on `target`, with the
    /// request words `input`, and the IPC buffer. Returns its index.
    pub fn push(&mut self, interface: u16, method: u16, target: u64, input: &[u64; 16]) -> usize {
        self.push_at(LIB_VA, interface, method, target, input)
    }

    /// [`Proc::push`], with the library's base at `base`: for a function
    /// reached through another mapping, such as a clone's.
    pub fn push_at(
        &mut self,
        base: u64,
        interface: u16,
        method: u16,
        target: u64,
        input: &[u64; 16],
    ) -> usize {
        let i = self.n;
        // The entry after the last stays 0, and ends the calls.
        assert!(i + 1 < MAX_CALLS, "too many calls");
        self.n += 1;
        let head = [
            base + function(interface, method),
            target,
            Proc::el0(i, IN_AT),
            Proc::el0(i, OUT_AT),
            BUF_VA,
            u64::MAX,
        ];
        for (k, v) in head.iter().chain(input.iter()).enumerate() {
            let at = if k < 6 {
                8 * k as u64
            } else {
                IN_AT + 8 * (k as u64 - 6)
            };
            // SAFETY: a word of the entries' page, in the direct map, which
            // no thread runs on yet.
            unsafe { self.word(i, at).write_volatile(*v) };
        }
        i
    }

    /// The word entry `i`'s function returned, or `u64::MAX` if it wasn't
    /// called.
    pub fn ret(&self, i: usize) -> u64 {
        // SAFETY: as in `push_at`; the thread has ended.
        unsafe { self.word(i, 40).read_volatile() }
    }

    /// Entry `i`'s result.
    pub fn out<O: Copy>(&self, i: usize) -> O {
        assert!(core::mem::size_of::<O>() <= (ENTRY - OUT_AT) as usize);
        // SAFETY: the results are `#[repr(C)]` structs of `u64` words, the
        // function wrote them at an aligned address in the entry, and the
        // thread has ended.
        unsafe { (self.word(i, OUT_AT) as *const O).read_volatile() }
    }

    /// The word at offset `at` of the IPC buffer.
    pub fn buffer_word(&self, at: u64) -> u64 {
        let pa = vm::page(self.buffer, 0);
        // SAFETY: a word of the buffer's page, in the direct map.
        unsafe { ((DirectMem.va(pa) + at) as *const u64).read_volatile() }
    }

    /// Writes `v` at offset `at` of the IPC buffer, before the thread runs.
    pub fn set_buffer_word(&self, at: u64, v: u64) {
        let pa = vm::page(self.buffer, 0);
        // SAFETY: a word of the buffer's page, in the direct map, which no
        // thread of this process runs on yet.
        unsafe { ((DirectMem.va(pa) + at) as *mut u64).write_volatile(v) };
    }

    /// The IPC buffer's octets from `at`, into `out`.
    pub fn buffer_octets(&self, at: u64, out: &mut [u8]) {
        let pa = vm::page(self.buffer, 0);
        for (i, b) in out.iter_mut().enumerate() {
            // SAFETY: an octet of the buffer's page, in the direct map.
            *b = unsafe { ((DirectMem.va(pa) + at + i as u64) as *const u8).read_volatile() };
        }
    }

    /// Writes `data` into the IPC buffer from `at`, before the thread runs.
    pub fn set_buffer_octets(&self, at: u64, data: &[u8]) {
        let pa = vm::page(self.buffer, 0);
        for (i, b) in data.iter().enumerate() {
            // SAFETY: as in `set_buffer_word`.
            unsafe { ((DirectMem.va(pa) + at + i as u64) as *mut u8).write_volatile(*b) };
        }
    }

    /// Makes a thread on the entries, with `spec`'s scheduling and its IPC
    /// buffer registered, resumed but not yet run: it makes the calls
    /// pushed when it runs, so a test may push calls that name it.
    pub fn spawn(&self, sc: &mut Scratch, spec: Spec) -> User {
        let ram = sc.ram;
        self.spawn_from(sc, ram, spec)
    }

    /// [`Proc::spawn`], with the thread made from the untyped memory in
    /// `ut`, so it joins that memory's job (C16; `spawn_from`).
    pub fn spawn_from(&self, sc: &mut Scratch, ut: SlotRef, mut spec: Spec) -> User {
        spec.program = Program::LibraryCalls;
        spec.args = [CALLS_VA, 0, 0];
        let u = spawn_from(sc, ut, self.space, spec);
        loop {
            match crate::ipc::buffer::set(u.tcb, Some(self.buffer), BUF_VA, &mut cap::budget()) {
                Ok(r) => break r.unwrap_or_else(|e| panic!("no IPC buffer: {e:?}")),
                Err(_) => continue,
            }
        }
        u
    }

    /// Makes a thread on the calls pushed, then waits up to 5 seconds for
    /// it to end; it must end, not fault.
    pub fn run(&self, sc: &mut Scratch) -> User {
        let u = self.spawn(sc, Spec::of(Program::LibraryCalls));
        wait(u.tcb);
        assert!(
            u.tcb.has(flag::DONE),
            "the library calls didn't end: fault {:x?}",
            u.tcb.state().fault
        );
        u
    }
}

/// Waits up to 5 seconds for `t` to end or be suspended.
pub fn wait(t: Tcb) {
    WATCHED.store(t.0, Ordering::Relaxed);
    assert!(
        run_until(ended, ms(5_000)),
        "the thread neither ended nor faulted: wait {:?}, pc {:#x}",
        t.wait(),
        t.with(|b| b.ctx.pc),
    );
}

/// The return word of an interface's own error `code`.
pub const fn own(code: u16) -> u64 {
    aspis_kil_format::word::Error::own(code).word()
}

/// The return word of `aspis.rpc`'s error `code`, with `detail`.
pub const fn rpc(code: u16, detail: u8) -> u64 {
    aspis_kil_format::word::Error {
        detail,
        ..aspis_kil_format::word::Error::rpc(code)
    }
    .word()
}
