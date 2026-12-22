// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! R14 to R18: debugging and dumping a child (C70; ADR 0061, rules 3 to
//! 5; kernel specification K70 to K72, K78; the M2 exit criterion).
//!
//! Each step spawns test-child as a debuggee (`programs/test-child`'s
//! `DEBUGGEE` mode): it calls the program on `svc` with the addresses of
//! its spin, of a function that exits with `x0`, of the word it spins on,
//! of a word whose value the program knows, and of its main stack's lowest
//! page, which it never touches; then spins until the word isn't 0, and
//! exits with the word's value. So every step ends by writing the word
//! through the child's address space and reading the exit status, which
//! shows the child ran on as it should. R18 spawns it as a crash instead.
//!
//! A child the program debugs or dumps lives in a job of its own
//! (aspis-spawn's crate docs, "A job of the process's own"): a child of
//! the root job made for it, with pages and a share of the boot core
//! carved for it, and of the core its main thread runs on if that is
//! another, and its memory carved in as a reserved piece. The program
//! ends that job after the teardown. R17's child runs on another core
//! than the program's when there is one, so the `brk` the program writes
//! into its clone reaches a core that is running the old code.

#![allow(
    clippy::result_large_err,
    reason = "the closures return the kernel calls' and aspis_spawn's errors as they come"
)]

use aspis_core_dump::read::Core;
use aspis_core_dump::{OWNER_ASPIS, Run};
use aspis_rt::interfaces::{
    address_space::v1 as space, cnode::v1 as cnode, endpoint::v1 as endpoint, job::v1 as job,
    reply::v1 as reply, thread::v1 as thread,
};
use aspis_rt::kernel::{AddressSpace, CNode, Endpoint, Job, Memory, Reply, Thread};
use aspis_rt::slots::CSlot;
use aspis_rt::untyped::{Object as Obj, Piece};
use aspis_rt::window::{Area, Rw};
use aspis_spawn::debug::{self, DebugError};
use aspis_spawn::{Begin, Process, Start as Launch};
use aspis_startup_block::Block;
use idl_rt::error::ErrorKind;
use idl_rt::kernel::Slot;

use crate::{
    CHILD_BITS, CHILD_PRIORITY, CHILD_SCHED, Ended, Lab, PAGE, WAIT_MS, account, after_ms, dump,
    mode, passed,
};

/// A job of a child's own: its limit, the pages carved into it for the
/// child's faults, and its share of the boot core, which admits the
/// child's main context and the thread R18's child makes, 1 ms in 10 ms
/// each.
const OWN_LIMIT: u64 = 1024;
const OWN_PAGES: u64 = 64;
const OWN_BUDGET: u64 = 3_000;
const OWN_PERIOD: u64 = 10_000;

/// The clone memory R17 gives attach: one object record, and a frame for
/// the page it writes a `brk` into.
const CLONE_BITS: u8 = 16;

/// Where R18 maps its dump, and the dump object's pages: a range of the
/// program's own space that nothing else uses. `kernel/src/root_tests.rs`
/// holds the same values.
const DUMP_VIEW: u64 = 0x0000_6200_0000_0000;
const DUMP_PAGES: u64 = 128;

/// `brk #0`, little-endian.
const BRK0: [u8; 4] = 0xd420_0000u32.to_le_bytes();

/// The value test-child's known word holds (`programs/test-child`'s
/// `KNOWN_VALUE`), and the address its crash loads from.
const KNOWN_VALUE: u64 = 0x4b4e_4f57_4e00_0001;
const UNMAPPED: u64 = 0x10;

/// What a debuggee sends when it starts (module docs).
#[derive(Clone, Copy, Debug)]
struct Debuggee {
    /// Its spin: `ldr x1, [x0]`, `cbz x1` back to the `ldr`, `mov`, `ret`.
    spin: u64,
    /// A function that exits with `x0`.
    reported: u64,
    /// The word it spins on.
    word: u64,
    /// The word whose value is [`KNOWN_VALUE`].
    known: u64,
    /// Its main stack's lowest page, never touched.
    untouched: u64,
}

/// A child's job of its own (module docs).
struct Own {
    job: Job,
    slot: CSlot,
    /// The slots of the pieces carved into it: the child's memory, and
    /// R17's clone memory.
    pieces: [Option<CSlot>; 2],
}

/// Whether `r` failed with the kernel's error `$e`, of interface `$i`.
macro_rules! failed_with {
    ($r:expr, $i:ident :: $e:ident) => {
        matches!($r, Err(ref e) if matches!(e.kind, ErrorKind::App($i::errors::Error::$e(_))))
    };
}

/// Sleeps `ms` milliseconds: a word wait on a word that never changes.
pub fn sleep_ms(ms: u64) {
    static NEVER: u64 = 0;
    let _ = <AddressSpace as space::Calls>::word_wait(
        core::ptr::addr_of!(NEVER) as u64,
        8,
        0,
        after_ms(ms),
    );
}

impl Lab<'_> {
    /// A job of a child's own, a child of the root job, with a share of
    /// the boot core and of `core` (module docs).
    fn own_job(&mut self, core: usize) -> Own {
        let record = self.memory(12);
        let slot = self.slot();
        if let Err(e) =
            job::Calls::make_child(&self.job, Slot(record.slot), slot.address, OWN_LIMIT)
        {
            panic!("can't make a job of the child's own: {e:?}");
        }
        let child = Slot(slot.address);
        if let Err(e) = job::Calls::carve(&self.job, child, job::types::Unit::PAGES, OWN_PAGES, 0) {
            panic!("can't carve pages into the child's job: {e:?}");
        }
        if let Err(e) = job::Calls::set_share(&self.job, child, 0, OWN_BUDGET, OWN_PERIOD) {
            panic!("can't give the child's job a share: {e:?}");
        }
        if core != 0
            && let Err(e) =
                job::Calls::set_share(&self.job, child, core as u64, OWN_BUDGET, OWN_PERIOD)
        {
            panic!("can't give the child's job a share of core {core}: {e:?}");
        }
        Own {
            job: Job::from(child),
            slot,
            pieces: [None; 2],
        }
    }

    /// Carves a reserved piece of `2^bits` octets into `own`, from fresh
    /// root-job memory, and returns it.
    fn give(&mut self, own: &mut Own, bits: u8) -> Piece {
        let giver = self.memory(bits);
        let d = self.slot();
        let r = job::Calls::carve(
            &self.job,
            Slot(own.slot.address),
            job::types::Unit::PIECE,
            giver.slot,
            d.address,
        );
        if let Err(e) = r {
            panic!("can't carve a piece of 2^{bits} octets into the child's job: {e:?}");
        }
        match own.pieces.iter_mut().find(|p| p.is_none()) {
            Some(p) => *p = Some(d),
            None => panic!("a third piece for the child's job"),
        }
        Piece {
            slot: d.address,
            bits,
        }
    }

    /// Spawns test-child with `env` and `svc` into a job of its own, its
    /// main thread on `core`.
    fn spawn_own(&mut self, env: &[u8], core: usize) -> (Process, Own) {
        let mut own = self.own_job(core);
        let memory = self.give(&mut own, CHILD_BITS);
        let svc = self.svc.address();
        let (exe, me) = (self.child, self.me);
        let request_prefix = self.next_prefix();
        let r = (|| {
            let mut s = self.spawner.begin(Begin {
                executable: exe,
                job: own.job,
                memory,
                caller_thread: me,
                memory_endpoint: None,
                manager_session: None,
                give_untyped: true,
                own_job: Some(own.job),
            })?;
            s.add(&[("svc", svc)])?;
            s.environment(env)?;
            s.start(Launch {
                priority: CHILD_PRIORITY,
                mcp: CHILD_PRIORITY,
                sc: aspis_spawn::Sched {
                    core,
                    ..CHILD_SCHED
                },
                id: None,
                request_prefix,
            })
        })();
        match r {
            Ok(p) => (p, own),
            Err(e) => panic!("spawn into the child's own job refused: {e:?}"),
        }
    }

    /// Tears `p` down, removes the reply object its last fault held, and
    /// ends its job.
    fn end_own(&mut self, p: Process, own: Own, reply_: CSlot) {
        if let Err(e) = self.spawner.teardown(p) {
            panic!("teardown: {e:?}");
        }
        self.remove(reply_);
        if let Err(e) = job::Calls::end(&own.job) {
            panic!("can't end the child's job: {e:?}");
        }
        // The end unbinds the pieces, which deletes their copies.
        for s in own.pieces.into_iter().flatten() {
            let _ = cnode::Calls::delete(&self.root, s.index, s.depth);
            self.spawner.slots().free(&s);
        }
        self.remove(own.slot);
    }

    /// Receives the call a debuggee makes when it starts, replies, and
    /// gives it time to reach its spin.
    fn debuggee(&mut self) -> Debuggee {
        let call = self.make(Obj::Reply);
        let d = match endpoint::Calls::recv(&self.svc, Slot(call.address), &[], after_ms(WAIT_MS)) {
            Ok(d) => d,
            Err(e) => panic!("the debuggee didn't call: {e:?}"),
        };
        assert_eq!(d.label, u64::from(mode::DEBUGGEE), "the debuggee's call");
        let data = d.data.as_slice();
        let word = |i: usize| match data.get(8 * i..8 * i + 8) {
            Some(w) => u64::from_le_bytes([w[0], w[1], w[2], w[3], w[4], w[5], w[6], w[7]]),
            None => panic!("the debuggee sent {} octets", data.len()),
        };
        let g = Debuggee {
            spin: word(0),
            reported: word(1),
            word: word(2),
            known: word(3),
            untouched: word(4),
        };
        let answer = reply::plain::Message::default();
        if let Err(e) = reply::Calls::reply(&Reply::from(Slot(call.address)), &answer) {
            panic!("can't reply to the debuggee: {e:?}");
        }
        self.remove(call);
        sleep_ms(30);
        g
    }

    /// Answers the fault whose reply object is `reply_`: the thread runs
    /// on. Removes the reply object.
    fn answer(&mut self, reply_: CSlot) {
        let answer = reply::plain::Message::default();
        if let Err(e) = reply::Calls::reply(&Reply::from(Slot(reply_.address)), &answer) {
            panic!("can't answer the fault: {e:?}");
        }
        self.remove(reply_);
    }

    /// A copy of the fault endpoint badged for `p`, as spawn gave its main
    /// thread: what detach sets the threads' fault endpoints to.
    fn badged_for(&mut self, p: &Process) -> CSlot {
        let d = self.slot();
        let from = cnode::plain::SlotName {
            cnode: d.root,
            index: self.fault_ep.address(),
            depth: 64,
        };
        let rights =
            cnode::types::Rights(cnode::types::Rights::WRITE.0 | cnode::types::Rights::GRANT.0);
        if let Err(e) = cnode::Calls::mint(
            &CNode::from(Slot(d.root)),
            d.index,
            d.depth,
            from,
            rights,
            p.badge(),
        ) {
            panic!("can't mint the badged fault endpoint: {e:?}");
        }
        d
    }

    /// A copy of the thread capability at `from`, with only `rights`.
    fn copy_with(&mut self, from: u64, rights: cnode::types::Rights) -> CSlot {
        let d = self.slot();
        let source = cnode::plain::SlotName {
            cnode: d.root,
            index: from,
            depth: 64,
        };
        if let Err(e) =
            cnode::Calls::copy(&CNode::from(Slot(d.root)), d.index, d.depth, source, rights)
        {
            panic!("can't copy {from:#x}: {e:?}");
        }
        d
    }
}

/// Writes `value` into the debuggee's word through `space_`, which ends
/// its spin.
fn release(space_: &AddressSpace, g: &Debuggee, value: u64) {
    if let Err(e) = space::Calls::write_memory(space_, g.word, &value.to_le_bytes(), None) {
        panic!("can't write the debuggee's word: {e:?}");
    }
}

/// The `n` octets at `address` of `space_`.
fn read<const N: usize>(space_: &AddressSpace, address: u64) -> [u8; N] {
    match space::Calls::read_memory(space_, address, N as u16) {
        Ok(r) => match r.data.as_slice().try_into() {
            Ok(a) => a,
            Err(_) => panic!(
                "read_memory of {N} octets returned {}",
                r.data.as_slice().len()
            ),
        },
        Err(e) => panic!("read_memory at {address:#x}: {e:?}"),
    }
}

/// Checks that `ended` is a debug fault with `event` at `pc`.
fn debug_fault(ended: &Ended, event: kmsg::DebugEvent, pc: u64, what: &str) {
    match ended.fault {
        kmsg::Fault::Debug { event: e, address } if e == event => {
            if event != kmsg::DebugEvent::Watchpoint {
                assert_eq!(address, pc, "{what}: the fault's address");
            }
        }
        f => panic!("{what}: {f:?} at pc {:#x}, not a {event:?}", ended.site.pc),
    }
    assert_eq!(ended.site.pc, pc, "{what}: the fault's program counter");
}

/// R14: stop, registers, resume, and the copies' rights.
fn registers(l: &mut Lab<'_>) {
    let (mut p, own) = l.spawn_own(&[mode::DEBUGGEE], 0);
    let g = l.debuggee();

    // Its own job's listing names exactly its main thread.
    let mut listed = 0;
    let r = debug::threads(&p, l.spawner.slots(), |_, _| {
        listed += 1;
        Ok(())
    });
    assert!(
        r.is_ok() && listed == 1,
        "the child's job lists {listed} threads: {r:?}"
    );

    // A session that only reads: the copies rule 4 hands a debugger.
    let mut s = match debug::attach(&mut p, l.spawner.slots(), None) {
        Ok(s) => s,
        Err(e) => panic!("attach: {e:?}"),
    };
    if let Err(e) = debug::debug_copies(&mut s, &p, l.spawner.slots(), false) {
        panic!("debug_copies: {e:?}");
    }
    let Some((_, t)) = s.threads().next() else {
        panic!("debug_copies made no thread copy");
    };
    let Some(sp) = s.address_space() else {
        panic!("debug_copies made no address-space copy");
    };
    // The thread's copy has read and write.
    assert!(
        thread::Calls::suspend(&t).is_ok(),
        "R14: suspend through the copy"
    );
    let regs = match thread::Calls::read_registers(&t) {
        Ok(r) => r,
        Err(e) => panic!("R14: read_registers through the copy: {e:?}"),
    };
    assert!(
        thread::Calls::write_registers(&t, &regs).is_ok(),
        "R14: write_registers through the copy"
    );
    assert!(thread::Calls::read_state(&t).is_ok() && thread::Calls::read_fp_registers(&t).is_ok());
    assert!(thread::Calls::configure_single_stepping(&t, 0).is_ok());
    // The slots and the step as `read_debug` reports them, field by field,
    // through the IPC buffer (kdebug's layout, K70): breakpoint 0, then
    // watchpoint 0, every other slot not set, and the step's count.
    use thread::types::{DebugKind, WatchAccess};
    assert!(thread::Calls::set_breakpoint(&t, 0, g.reported).is_ok());
    assert!(thread::Calls::set_watchpoint(&t, 0, g.known, 4, WatchAccess::BOTH).is_ok());
    assert!(thread::Calls::configure_single_stepping(&t, 5).is_ok());
    let d = match thread::Calls::read_debug(&t) {
        Ok(d) => d,
        Err(e) => panic!("R14: read_debug: {e:?}"),
    };
    assert!(
        d.breakpoints > 0 && d.watchpoints > 0,
        "R14: the slot counts {} and {}",
        d.breakpoints,
        d.watchpoints
    );
    assert_eq!((d.step_interval, d.steps_left), (5, 5), "R14: the step");
    for (k, slot) in d.slots.iter().enumerate() {
        let (kind, number) = if k < 6 {
            (DebugKind::BREAKPOINT, k as u8)
        } else {
            (DebugKind::WATCHPOINT, k as u8 - 6)
        };
        let want = match k {
            0 => (true, g.reported, 0, WatchAccess(0)),
            6 => (true, g.known, 4, WatchAccess::BOTH),
            _ => (false, 0, 0, WatchAccess(0)),
        };
        assert_eq!(
            (
                slot.kind,
                slot.number,
                (slot.enabled, slot.address, slot.size, slot.access)
            ),
            (kind, number, want),
            "R14: read_debug's slot {k}"
        );
    }
    assert!(thread::Calls::configure_single_stepping(&t, 0).is_ok());
    assert!(thread::Calls::unset_breakpoint(&t, DebugKind::WATCHPOINT, 0).is_ok());
    assert!(thread::Calls::unset_breakpoint(&t, DebugKind::BREAKPOINT, 0).is_ok());
    match thread::Calls::read_debug(&t) {
        Ok(d) => assert!(
            d.step_interval == 0 && d.slots.iter().all(|s| !s.enabled),
            "R14: read_debug after the unsets: {d:?}"
        ),
        Err(e) => panic!("R14: read_debug: {e:?}"),
    }
    assert!(
        thread::Calls::resume(&t).is_ok(),
        "R14: resume through the copy"
    );
    // The space's copy reads, and doesn't write.
    assert_eq!(read::<8>(&sp, g.known), KNOWN_VALUE.to_le_bytes());
    assert!(
        failed_with!(
            space::Calls::write_memory(&sp, g.known, &[0; 8], None),
            space::MissingRight
        ),
        "R14: a write through a read-only session's space copy"
    );
    // A read-only copy of the thread's copy reads, and changes nothing.
    let ro = l.copy_with(t.address(), cnode::types::Rights::READ);
    let ro_t = Thread::from(Slot(ro.address));
    assert!(
        thread::Calls::read_registers(&ro_t).is_ok() && thread::Calls::read_state(&ro_t).is_ok()
    );
    assert!(failed_with!(
        thread::Calls::write_registers(&ro_t, &regs),
        thread::MissingRight
    ));
    assert!(failed_with!(
        thread::Calls::suspend(&ro_t),
        thread::MissingRight
    ));
    assert!(failed_with!(
        thread::Calls::configure_single_stepping(&ro_t, 1),
        thread::MissingRight
    ));
    assert!(failed_with!(
        thread::Calls::set_breakpoint(&ro_t, 0, g.spin),
        thread::MissingRight
    ));
    l.remove(ro);
    let ep = l.badged_for(&p);
    if let Err(e) = debug::detach(
        &mut p,
        l.spawner.slots(),
        s,
        debug::Handlers {
            fault: Some(Endpoint::from(Slot(ep.address))),
            timeout: None,
        },
    ) {
        panic!("detach: {e:?}");
    }

    // Stop it: it is in its spin. Its state, its FP registers, then `x0`
    // and the program counter written: it reports the value.
    if let Err(e) = debug::stop(&p) {
        panic!("stop: {e:?}");
    }
    let t = p.thread();
    let mut regs = match thread::Calls::read_registers(&t) {
        Ok(r) => r,
        Err(e) => panic!("read_registers: {e:?}"),
    };
    assert!(
        (g.spin..g.spin + 8).contains(&regs.pc),
        "R14: the stopped child's program counter {:#x} isn't in its spin at {:#x}",
        regs.pc,
        g.spin
    );
    match thread::Calls::read_state(&t) {
        Ok(st) => assert!(st.job_stopped && !st.suspended, "R14: its state: {st:?}"),
        Err(e) => panic!("read_state: {e:?}"),
    }
    // Its FP registers: a pattern written reads back word for word, an
    // FPSR above its 32 bits is refused, and the originals go back.
    let fp = match thread::Calls::read_fp_registers(&t) {
        Ok(fp) => fp,
        Err(e) => panic!("read_fp_registers: {e:?}"),
    };
    let mut pattern = fp;
    for (i, w) in pattern.v.iter_mut().enumerate() {
        *w = 0x1400_0000_0000_0000 | i as u64;
    }
    pattern.fpsr = 0x0800_0000;
    pattern.fpcr = fp.fpcr;
    if let Err(e) = thread::Calls::write_fp_registers(&t, &pattern) {
        panic!("R14: write_fp_registers: {e:?}");
    }
    match thread::Calls::read_fp_registers(&t) {
        Ok(back) => assert_eq!(back, pattern, "R14: the FP registers read back"),
        Err(e) => panic!("read_fp_registers: {e:?}"),
    }
    let mut wide = pattern;
    wide.fpsr = 1 << 32;
    assert!(
        failed_with!(
            thread::Calls::write_fp_registers(&t, &wide),
            thread::InvalidArgument
        ),
        "R14: an FPSR above 32 bits"
    );
    if let Err(e) = thread::Calls::write_fp_registers(&t, &fp) {
        panic!("R14: write_fp_registers: {e:?}");
    }
    regs.x[0] = 0x5a;
    regs.pc = g.reported;
    if let Err(e) = thread::Calls::write_registers(&t, &regs) {
        panic!("write_registers: {e:?}");
    }
    if let Err(e) = debug::resume(&p) {
        panic!("resume: {e:?}");
    }
    let (ended, reply_) = l.wait(&p);
    assert_eq!(ended.status(), 0x5a, "R14: the value written into x0");
    l.end_own(p, own, reply_);
    l.remove(ep);
}

/// R15: the child's memory.
fn memory(l: &mut Lab<'_>) {
    let (p, memory) = l.spawn(l.child, &[mode::DEBUGGEE], &[("svc", l.svc.address())]);
    let g = l.debuggee();
    let sp = p.address_space();
    assert_eq!(
        read::<8>(&sp, g.known),
        KNOWN_VALUE.to_le_bytes(),
        "R15: the known word"
    );
    // A read may cross one page boundary; this one stays in the page.
    let _ = read::<512>(&sp, g.known & !(PAGE - 1));
    assert!(
        failed_with!(
            space::Calls::read_memory(&sp, UNMAPPED, 8),
            space::NotMapped
        ),
        "R15: a read of the first page"
    );
    assert!(
        failed_with!(
            space::Calls::read_memory(&sp, g.untouched, 8),
            space::NotResident
        ),
        "R15: a read of the untouched stack page"
    );
    // Its code, through a mapping without the write right, with no clone.
    let before = read::<4>(&sp, g.spin);
    assert!(
        failed_with!(
            space::Calls::write_memory(&sp, g.spin, &BRK0, None),
            space::MissingRight
        ),
        "R15: a write to the child's code without its clone"
    );
    assert_eq!(
        read::<4>(&sp, g.spin),
        before,
        "R15: the refused write changed the code"
    );
    // A write it sees: the value it exits with.
    release(&sp, &g, 0x15);
    let (ended, reply_) = l.wait(&p);
    assert_eq!(ended.status(), 0x15, "R15: the child didn't see the write");
    l.end(p, memory, reply_);
}

/// R16: breakpoints, a watchpoint and steps, as the child's fault handler.
fn hardware(l: &mut Lab<'_>) {
    let (p, memory) = l.spawn(l.child, &[mode::DEBUGGEE], &[("svc", l.svc.address())]);
    let g = l.debuggee();
    let t = p.thread();
    let ok = |r: Result<(), _>, what: &str| {
        if let Err(e) = r {
            panic!("R16: {what}: {e:?}");
        }
    };
    let bp = thread::types::DebugKind::BREAKPOINT;
    use kmsg::DebugEvent as E;
    // A breakpoint on the spin's branch.
    ok(
        thread::Calls::set_breakpoint(&t, 0, g.spin + 4),
        "set_breakpoint",
    );
    let (ended, r) = l.wait(&p);
    debug_fault(&ended, E::Breakpoint, g.spin + 4, "R16's breakpoint");
    // Stepped over: unset, one step, which branches back, set again.
    ok(
        thread::Calls::unset_breakpoint(&t, bp, 0),
        "unset_breakpoint",
    );
    ok(
        thread::Calls::configure_single_stepping(&t, 1),
        "configure_single_stepping",
    );
    l.answer(r);
    let (ended, r) = l.wait(&p);
    debug_fault(
        &ended,
        E::SingleStep,
        g.spin,
        "R16's step over the breakpoint",
    );
    ok(
        thread::Calls::set_breakpoint(&t, 0, g.spin + 4),
        "set_breakpoint again",
    );
    ok(
        thread::Calls::configure_single_stepping(&t, 0),
        "stepping off",
    );
    l.answer(r);
    let (ended, r) = l.wait(&p);
    debug_fault(&ended, E::Breakpoint, g.spin + 4, "R16's breakpoint again");
    // A watchpoint on the word, for loads: the spin's load.
    ok(
        thread::Calls::unset_breakpoint(&t, bp, 0),
        "unset_breakpoint",
    );
    let load = thread::types::WatchAccess::LOAD;
    ok(
        thread::Calls::set_watchpoint(&t, 0, g.word, 8, load),
        "set_watchpoint",
    );
    l.answer(r);
    let (ended, r) = l.wait(&p);
    debug_fault(&ended, E::Watchpoint, g.spin, "R16's watchpoint");
    match ended.fault {
        kmsg::Fault::Debug { address, .. } => assert!(
            (g.word..g.word + 8).contains(&address),
            "R16: the watchpoint's address {address:#x}, not the word {:#x}",
            g.word
        ),
        _ => unreachable!(),
    }
    // Three instructions from the load: the branch, the load, the branch.
    ok(
        thread::Calls::unset_breakpoint(&t, thread::types::DebugKind::WATCHPOINT, 0),
        "unset the watchpoint",
    );
    ok(
        thread::Calls::configure_single_stepping(&t, 3),
        "three-instruction steps",
    );
    l.answer(r);
    let (ended, r) = l.wait(&p);
    debug_fault(
        &ended,
        E::SingleStep,
        g.spin + 4,
        "R16's three-instruction step",
    );
    ok(
        thread::Calls::configure_single_stepping(&t, 0),
        "stepping off",
    );
    release(&p.address_space(), &g, 0x16);
    l.answer(r);
    let (ended, reply_) = l.wait(&p);
    assert_eq!(
        ended.status(),
        0x16,
        "R16: the child didn't run on to its exit"
    );
    l.end(p, memory, reply_);
}

/// R17: a private clone, a `brk` in it, and detach. The child spins on
/// another core than the program's when there is one, so the program's
/// write into the clone reaches a core running the old code.
fn clone(l: &mut Lab<'_>) {
    let core = if l.cores > 1 { 1 } else { 0 };
    let (mut p, mut own) = l.spawn_own(&[mode::DEBUGGEE], core);
    let g = l.debuggee();
    let original = read::<4>(&p.address_space(), g.spin);
    let clone_memory = l.give(&mut own, CLONE_BITS);
    let before = account(own.job);
    let mut s = match debug::attach(&mut p, l.spawner.slots(), Some(clone_memory)) {
        Ok(s) => s,
        Err(e) => panic!("R17: attach with clone memory: {e:?}"),
    };
    if let Err(e) = debug::debug_copies(&mut s, &p, l.spawner.slots(), true) {
        panic!("R17: debug_copies: {e:?}");
    }
    let Some(sp) = s.address_space() else {
        panic!("R17: no address-space copy");
    };
    // The clone reads the original code, after attach's unmap and map
    // (K78).
    assert_eq!(read::<4>(&sp, g.spin), original, "R17: the clone's code");
    let Some((_, clone_copy)) = s
        .clone_copies()
        .find(|(c, _)| (c.address..c.address + c.pages * PAGE).contains(&g.spin))
    else {
        panic!("R17: no clone holds the spin at {:#x}", g.spin);
    };
    if let Err(e) = space::Calls::write_memory(&sp, g.spin, &BRK0, Some(Slot(clone_copy.address())))
    {
        panic!("R17: can't write brk #0 into the clone: {e:?}");
    }
    let (ended, held) = l.wait(&p);
    assert_eq!(
        (ended.site.pc, (ended.site.esr >> 26) & 0x3f),
        (g.spin, 0x3c),
        "R17: the child didn't stop at the brk: {:?}",
        ended.fault
    );

    // A second child of the program runs through the same address
    // untouched; without a job of its own, no debug function takes it.
    let (q, q_memory) = l.spawn(l.child, &[mode::DEBUGGEE], &[("svc", l.svc.address())]);
    let h = l.debuggee();
    assert_eq!(
        h.spin - q.base(),
        g.spin - p.base(),
        "the two children's spins"
    );
    assert!(
        matches!(debug::stop(&q), Err(DebugError::NoOwnJob)),
        "R17: stop on a child without a job of its own"
    );
    release(&q.address_space(), &h, 0x18);
    let (q_ended, q_reply) = l.wait(&q);
    assert_eq!(q_ended.status(), 0x18, "R17: the second child");
    l.end(q, q_memory, q_reply);

    // A breakpoint, a step and a suspend, which detach clears.
    let Some((_, t)) = s.threads().next() else {
        panic!("R17: no thread copy");
    };
    let set = thread::Calls::set_breakpoint(&t, 1, g.spin + 4)
        .and_then(|()| thread::Calls::configure_single_stepping(&t, 1))
        .and_then(|()| thread::Calls::suspend(&t));
    if let Err(e) = set {
        panic!("R17: the session's breakpoint, step and suspend: {e:?}");
    }
    let ep = l.badged_for(&p);
    if let Err(e) = debug::detach(
        &mut p,
        l.spawner.slots(),
        s,
        debug::Handlers {
            fault: Some(Endpoint::from(Slot(ep.address))),
            timeout: None,
        },
    ) {
        panic!("R17: detach: {e:?}");
    }
    assert_eq!(
        account(own.job),
        before,
        "R17: the job's account after detach"
    );
    assert_eq!(
        read::<4>(&p.address_space(), g.spin),
        original,
        "R17: the code after detach"
    );
    // Detach canceled the fault held (step 5): the thread no longer has a
    // fault delivered. Removing the reply object would end the fault too,
    // so this is checked first. Then the reply object goes.
    match thread::Calls::read_state(&p.thread()) {
        Ok(st) => assert_ne!(
            st.fault,
            thread::types::FaultState::DELIVERED,
            "R17: detach left the held fault delivered"
        ),
        Err(e) => panic!("R17: read_state: {e:?}"),
    }
    l.remove(held);
    // The child runs the original instruction, and on to its exit: no
    // debug fault reaches the program first.
    release(&p.address_space(), &g, 0x17);
    let (ended, reply_) = l.wait(&p);
    assert_eq!(ended.status(), 0x17, "R17: the child after detach");
    l.end_own(p, own, reply_);
    l.remove(ep);
}

/// R18: a crash dump of a two-thread child.
fn crash_dump(l: &mut Lab<'_>, control: aspis_rt::kernel::SchedControl) {
    let env = [mode::CRASH];
    let (p, own) = l.spawn_own(&env, 0);
    let (sc, th, call) = crate::serve_thread(l, &p, mode::CRASH, control);
    let mut page = [0u8; PAGE as usize];
    assert!(p.block().read(0, &mut page), "can't read the child's block");
    let untouched = match Block::decode(&page) {
        Ok(b) => b.main_thread.stack_base,
        Err(e) => panic!("the child's block doesn't decode: {e:?}"),
    };
    let (ended, reply_) = l.wait(&p);
    match ended.fault {
        kmsg::Fault::Unmapped { address, .. } => assert_eq!(address, UNMAPPED),
        f => panic!("R18: the crash: {f:?}"),
    }
    if let Err(e) = debug::stop(&p) {
        panic!("R18: stop: {e:?}");
    }
    let raw = ended.raw.get(..ended.raw_len).unwrap_or(&[]);
    let program = dump::program(&p, &l.child_ehdr);
    let mut snap = dump::capture(&p, l.spawner.slots(), b"test-child", &env, program, raw);

    // The sink: an anonymous object, mapped read-write, which the reader
    // then reads.
    let obj = l.slot();
    if let Err(e) = l.pool.make_memory(DUMP_PAGES, &obj) {
        panic!("R18: can't make the dump's object: {e:?}");
    }
    let object = Memory::from(Slot(obj.address));
    let own_space = l.own_space;
    // SAFETY: the range is the program's own, and nothing else maps there.
    let Some(area) = (unsafe { Area::new(own_space, DUMP_VIEW, DUMP_PAGES) }) else {
        panic!("R18: the dump view's range is bad");
    };
    let rw = match Rw::map_in(area, object, 0) {
        Ok(w) => w,
        Err((_, e)) => panic!("R18: can't map the dump's object: {e:?}"),
    };
    let mut runs = [Run::EMPTY; 64];
    let written = aspis_core_dump::write(
        &mut snap,
        &mut dump::WindowSink(&rw),
        DUMP_PAGES * PAGE,
        &mut runs,
    );
    let written = match written {
        Ok(w) => w,
        Err(e) => panic!("R18: the dump: {e:?}"),
    };
    assert!(
        written.size <= DUMP_PAGES * PAGE && written.threads == 2,
        "R18: what the writer wrote: {written:?}"
    );
    // SAFETY: the window maps the object read-write for `DUMP_PAGES`
    // pages, and nothing writes it while the reader reads: the writer is
    // done, and only this program maps the object. An `Ro` window takes
    // only immutable objects.
    let bytes = unsafe {
        core::slice::from_raw_parts(
            core::ptr::with_exposed_provenance::<u8>(rw.address() as usize),
            written.size as usize,
        )
    };
    let core = match Core::parse(bytes) {
        Ok(c) => c,
        Err(e) => panic!("R18: the dump doesn't parse: {e:?}"),
    };

    // Two threads, the faulting one first, with its registers.
    assert_eq!(core.threads().count(), 2, "R18: the dump's threads");
    let Some(first) = core.threads().next() else {
        unreachable!()
    };
    let regs = &ended.regs;
    assert_eq!(
        first.registers.pc, ended.site.pc,
        "R18: the faulting thread isn't first"
    );
    assert_eq!(
        (first.registers.x, first.registers.sp, first.registers.pc),
        (regs.x, regs.sp, regs.pc),
        "R18: the registers against read_registers"
    );
    assert_eq!(first.tpidr, Some(regs.tpidr), "R18: TPIDR_EL0");
    // The known word, at the address the child left in x1.
    assert_eq!(
        (regs.x[1] != 0, regs.x[2]),
        (true, KNOWN_VALUE),
        "R18: x1 and x2"
    );
    let mut w = [0u8; 8];
    assert!(
        core.read(regs.x[1], &mut w),
        "R18: the known word isn't in the dump"
    );
    assert_eq!(u64::from_le_bytes(w), KNOWN_VALUE, "R18: the known word");
    // The untouched stack page is left out.
    assert!(
        !core.read(untouched, &mut w),
        "R18: an absent page is in the dump"
    );
    // The ASPIS fault note: the first thread's, with the fault message.
    let Some(note) = core.thread_notes().next() else {
        panic!("R18: no ASPIS thread note");
    };
    assert_eq!(note.message, raw, "R18: the fault note's message");
    assert!(
        core.note(OWNER_ASPIS, aspis_core_dump::NT_ASPIS_PROCESS)
            .is_some()
    );
    assert_eq!(
        core.process().map(|c| c.load_base),
        Some(p.base()),
        "R18: the load base"
    );

    // The dump stays mapped, its object kept: R18 is the last step, and
    // the kernel's `root_server` test prints it from here for `cargo xtask
    // test --keep-core` (`kernel/src/root_tests.rs`, which holds the same
    // address).
    let _ = (rw, obj);
    l.end_own(p, own, reply_);
    l.spawner.slots().free(&sc);
    l.spawner.slots().free(&th);
    l.remove(call);
}

/// Runs R14 to R18 (module docs).
pub fn run(l: &mut Lab<'_>, control: aspis_rt::kernel::SchedControl) {
    registers(l);
    passed(14);
    memory(l);
    passed(15);
    hardware(l);
    passed(16);
    clone(l);
    passed(17);
    crash_dump(l, control);
    passed(18);
}
