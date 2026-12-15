// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A child's crash dump, read through capabilities (C70; ADR 0061, rule
//! 5; kernel specification K72 and "User crash dumps").
//!
//! Before M4 only test builds write dumps, from their own test code, so
//! the capability-backed [`Snapshot`] lives here, in the test root
//! program, rather than in the process manager, which takes it over with
//! M4's storage and policy (C49). R18 uses it: a two-thread child in a job
//! of its own faults, the test root program, its fault handler, stops the
//! job, captures the child with [`capture`], writes the core into an
//! anonymous object through a [`WindowSink`], and checks it with the
//! writer's reader.
//!
//! [`capture`] reads what doesn't change while the job is stopped once:
//! each thread, through the process's own job's listing
//! ([`aspis_spawn::debug::threads`]), with its registers, FP registers and
//! state, and the mappings, through the address space's `list`. Pages are
//! read when the writer asks, through the address space's `read_memory`
//! (ADR 0061, rule 3), which never waits: a page that isn't resident, or
//! isn't RAM, is left out (K69).

use aspis_core_dump::{
    Absent, Fault, FaultKind, FpRegisters, Mapping, PAGE, Process as CoreProcess, Program,
    Registers, Sink, SinkError, Snapshot, Thread as CoreThread,
};
use aspis_rt::interfaces::{address_space::v1 as space, thread::v1 as thread};
use aspis_rt::kernel::AddressSpace;
use aspis_rt::slots::Slots;
use aspis_rt::window::Rw;
use aspis_spawn::Process;
use aspis_spawn::debug;

/// The most threads [`capture`] keeps; R18's child has two.
pub const MAX_THREADS: usize = 8;
/// The most mappings it keeps: the child's segments, stack, startup
/// block, IPC buffer and the library's code, with room.
pub const MAX_MAPPINGS: usize = 32;
/// What `read_memory` returns at most in one call.
const CHUNK: usize = 512;

/// `aspis.kernel.thread`'s `fault_state`: a fault received by its handler.
const FAULT_DELIVERED: u8 = 2;

/// One thread, as [`capture`] read it.
#[derive(Clone, Copy)]
struct Captured {
    join: u64,
    state: u64,
    registers: Registers,
    fp: FpRegisters,
    tpidr: u64,
    /// Whether it is the thread the fault message is about.
    faulted: bool,
}

/// A stopped child, read through its capabilities.
pub struct ChildSnapshot<'a> {
    space: AddressSpace,
    name: &'a [u8],
    arguments: &'a [u8],
    load_base: u64,
    program: Option<Program>,
    threads: [Option<Captured>; MAX_THREADS],
    mappings: [Mapping; MAX_MAPPINGS],
    mapping_count: usize,
    /// The fault message, as `aspis.kernel.fault/1` encodes it.
    message: [u8; kmsg::MAX_LEN],
    message_len: usize,
    kind: FaultKind,
    address: Option<u64>,
}

/// The display kind of a fault (`aspis_core_dump::signal`), and the
/// address it names: an undefined instruction is a user exception of
/// class 0.
pub fn kind_of(site: &kmsg::Site, fault: &kmsg::Fault) -> (FaultKind, Option<u64>) {
    match *fault {
        kmsg::Fault::Unmapped { address, .. } => (FaultKind::Unmapped, Some(address)),
        kmsg::Fault::PageUnavailable { address, .. }
        | kmsg::Fault::PageDeadline { address, .. } => (FaultKind::PageUnavailable, Some(address)),
        kmsg::Fault::Debug { address, .. } => (FaultKind::Debug, Some(address)),
        kmsg::Fault::UserException { class: 0, .. } => (FaultKind::Undefined, Some(site.pc)),
        _ => (FaultKind::Other, site.far),
    }
}

/// Where the program's headers lie in the child, from its ELF file's
/// header, for the core's `NT_AUXV`.
pub fn program(p: &Process, elf: &[u8]) -> Option<Program> {
    let word = |at: usize| Some(u64::from_le_bytes(elf.get(at..at + 8)?.try_into().ok()?));
    let half = |at: usize| Some(u16::from_le_bytes(elf.get(at..at + 2)?.try_into().ok()?));
    Some(Program {
        phdr: p.base() + word(0x20)?,
        phent: u64::from(half(0x36)?),
        phnum: u64::from(half(0x38)?),
        entry: p.entry(),
    })
}

/// Reads the child `p`, whose job the caller has stopped
/// ([`debug::stop`]): every thread of its own job, and its mappings.
/// `fault` is the message its fault handler received; the thread it is
/// about is the one with that fault delivered whose program counter is
/// the fault's. A failure fails the test, as every check here does.
#[allow(
    clippy::result_large_err,
    reason = "aspis_spawn::debug::threads's visitor returns its DebugError"
)]
pub fn capture<'a>(
    p: &Process,
    slots: &mut Slots,
    name: &'a [u8],
    arguments: &'a [u8],
    program: Option<Program>,
    fault: &[u8],
) -> ChildSnapshot<'a> {
    let Some((site, f)) = kmsg::decode_fault(fault) else {
        panic!("the fault message doesn't decode");
    };
    let (kind, address) = kind_of(&site, &f);
    let mut s = ChildSnapshot {
        space: p.address_space(),
        name,
        arguments,
        load_base: p.base(),
        program,
        threads: [None; MAX_THREADS],
        mappings: [Mapping::default(); MAX_MAPPINGS],
        mapping_count: 0,
        message: [0; kmsg::MAX_LEN],
        message_len: fault.len(),
        kind,
        address,
    };
    match s.message.get_mut(..fault.len()) {
        Some(m) => m.copy_from_slice(fault),
        None => panic!("a fault message of {} octets", fault.len()),
    }

    // The threads, in join order.
    let mut n = 0;
    let mut faulted = false;
    let listed = debug::threads(p, slots, |l, _| {
        let t = l.thread;
        let regs = thread::Calls::read_registers(&t)
            .unwrap_or_else(|e| panic!("thread/read_registers: {e:?}"));
        let fp = thread::Calls::read_fp_registers(&t)
            .unwrap_or_else(|e| panic!("thread/read_fp_registers: {e:?}"));
        let state =
            thread::Calls::read_state(&t).unwrap_or_else(|e| panic!("thread/read_state: {e:?}"));
        let this = !faulted && state.fault.0 == FAULT_DELIVERED && regs.pc == site.pc;
        faulted |= this;
        let Some(slot) = s.threads.get_mut(n) else {
            panic!("more than {MAX_THREADS} threads");
        };
        *slot = Some(Captured {
            join: l.join,
            state: l.state,
            registers: Registers {
                x: regs.x,
                sp: regs.sp,
                pc: regs.pc,
                pstate: regs.spsr,
            },
            // The kernel keeps both registers' bits above 31 clear.
            fp: FpRegisters {
                v: fp.v,
                fpsr: fp.fpsr as u32,
                fpcr: fp.fpcr as u32,
            },
            tpidr: regs.tpidr,
            faulted: this,
        });
        n += 1;
        Ok(())
    });
    if let Err(e) = listed {
        panic!("listing the child's threads: {e:?}");
    }

    // The mappings, in address order, as listing gives them.
    let mut cursor = 0;
    loop {
        let r = space::Calls::list(&s.space, cursor, 0)
            .unwrap_or_else(|e| panic!("address_space/list: {e:?}"));
        for m in r.mappings.as_slice() {
            let Some(slot) = s.mappings.get_mut(s.mapping_count) else {
                panic!("more than {MAX_MAPPINGS} mappings");
            };
            *slot = Mapping {
                address: m.address,
                pages: m.pages,
                offset: m.offset,
                flags: m.flags,
                fetch_timeout: m.fetch_timeout,
            };
            s.mapping_count += 1;
        }
        if r.next == 0 {
            break;
        }
        cursor = r.next;
    }
    s
}

impl Snapshot for ChildSnapshot<'_> {
    fn process(&self) -> CoreProcess<'_> {
        CoreProcess {
            name: self.name,
            arguments: self.arguments,
            // A child spawned by the test root program has no ID unless
            // R11 wrote one, and it doesn't dump that child; the
            // executable's digest and the kernel's build ID aren't
            // available to it.
            id: None,
            executable: None,
            load_base: self.load_base,
            kernel_build_id: None,
            program: self.program,
        }
    }

    fn thread_count(&self) -> usize {
        self.threads.iter().take_while(|t| t.is_some()).count()
    }

    fn thread(&self, index: usize) -> Option<CoreThread<'_>> {
        let t = (*self.threads.get(index)?)?;
        Some(CoreThread {
            join: t.join,
            state: t.state,
            registers: t.registers,
            fp: t.fp,
            tpidr: t.tpidr,
            fault: t.faulted.then(|| Fault {
                kind: self.kind,
                address: self.address,
                message: self.message.get(..self.message_len).unwrap_or(&[]),
            }),
        })
    }

    fn mapping_count(&self) -> usize {
        self.mapping_count
    }

    fn mapping(&self, index: usize) -> Option<Mapping> {
        self.mappings.get(..self.mapping_count)?.get(index).copied()
    }

    /// A page is resident when its first octet reads: the debugger's read
    /// never waits, and fails "not resident" or "not RAM" otherwise.
    fn resident(&mut self, address: u64) -> bool {
        space::Calls::read_memory(&self.space, address, 1).is_ok()
    }

    fn read_page(&mut self, address: u64, page: &mut [u8; PAGE]) -> Result<(), Absent> {
        for (i, chunk) in page.chunks_mut(CHUNK).enumerate() {
            let at = address + (i * CHUNK) as u64;
            let r = space::Calls::read_memory(&self.space, at, CHUNK as u16).map_err(|_| Absent)?;
            let data = r.data.as_slice();
            if data.len() != chunk.len() {
                return Err(Absent);
            }
            chunk.copy_from_slice(data);
        }
        Ok(())
    }
}

/// The core's sink: an anonymous object, mapped read-write in the test
/// root program's window.
pub struct WindowSink<'w>(pub &'w Rw);

impl Sink for WindowSink<'_> {
    fn write_at(&mut self, offset: u64, data: &[u8]) -> Result<(), SinkError> {
        if self.0.write(offset, data) {
            Ok(())
        } else {
            Err(SinkError)
        }
    }
}
