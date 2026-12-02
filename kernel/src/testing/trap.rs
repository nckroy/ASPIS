// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The test trap: how EL0 test programs reach the kernel until C17's
//! system-call ABI exists (test builds only; kernel specification, "Until C17: the
//! test trap").
//!
//! A program executes `svc #0x7e57` with the call's number in x8. The IPC
//! calls take their arguments in K28's registers (`kipc::msg::regs`): x0
//! the capability, x1 the info word, x2 to x5 the message's first words,
//! x6 the reply object, x7 the deadline; the rest take theirs in x0 to x3,
//! and a wait's deadline in x7.
//! The status comes back in x0 (`kipc::msg::Status`, with its delivered
//! bit), and a message in x1 to x6. In production every SVC is an
//! unknown-system-call fault (`crate::sched::entry`), and `cargo xtask
//! check-production` checks that production images hold neither this
//! file's marker nor the trap's `svc` instruction. C17's entry table and
//! private ABI replace it, calling the same decoded calls
//! (`crate::ipc::syscall`).
//!
//! Capabilities are named by their address in the calling thread's root
//! CNode, its slot 1, as C17's calls will name them.
//!
//! | x8 | Call | Arguments | After |
//! |---|---|---|---|
//! | 0 | END: the program is done; the thread suspends itself | — | — |
//! | 1 | YIELD | — | x0 0 |
//! | 2 | REPORT a value into the test log | x0 the value | x0 0 |
//! | 3 | SLEEP_UNTIL a deadline, a value of the virtual count, or 0 for none | x0 the deadline | x0 0, canceled (1) or timed out (2) |
//! | 4 | CALL | x0 endpoint, x1 info, x2-x5, x7 deadline | x0 status, x1 info, x2-x5 the reply, x6 0 |
//! | 5 | RECV | x0 endpoint, x6 reply object, x7 deadline | x0 status, x1 info, x2-x5, x6 badge or count |
//! | 6 | REPLY | x6 reply object, x1 info, x2-x5 | x0 status |
//! | 7 | REVOKE a capability | x0 its address | x0 status, x1 the ITS tables it kept (C13b; K40) |
//! | 8 | DELETE a capability | x0 its address | x0 status |
//! | 9 | CANCEL a thread's wait | x0 the thread, with the write right | x0 status |
//! | 10 | REPLY_RECV | x0 endpoint, x1 info, x2-x5, x6 reply object, x7 deadline | as RECV |
//! | 11 | SEND | x0 endpoint, x1 info, x2-x5, x7 deadline | x0 status |
//! | 12 | NBSEND | x0 endpoint, x1 info, x2-x5 | x0 status |
//! | 13 | CANCEL_BADGED_SENDS | x0 the badged endpoint capability, with all four rights | x0 status |
//! | 14 | EC_ADVANCE | x0 eventcount | x0 status, x1 the count |
//! | 15 | EC_READ | x0 eventcount | x0 status, x1 the count |
//! | 16 | EC_WAIT | x0 eventcount, x1 target, x7 deadline | x0 status; on ok, x1 the count |
//! | 17 | WS_ADD | x0 wait set, x1 entry, x2 eventcount, x3 target | x0 status |
//! | 18 | WS_REMOVE | x0 wait set, x1 entry | x0 status |
//! | 19 | WS_WAIT | x0 wait set, x7 deadline | x0 status; on ok, x1 the mask |
//! | 20 | BIND_EC | x0 thread, x1 eventcount | x0 status |
//! | 21 | UNBIND_EC | x0 thread | x0 status |
//! | 22 | SET_IPC_BUFFER | x0 thread, x1 memory object (C15; a frame in C14), x2 the buffer's address, 0 to unregister | x0 status |
//! | 64 | IRQ_GET (C13b) | x0 interrupt control, x1 INTID (bits 32-63 reserved), x2 bit 0 edge-triggered and bits 8-15 the target core (the rest reserved), x3 the destination slot, at depth 64 | x0 status |
//! | 65 | IRQ_ACK | x0 handler | x0 status |
//! | 66 | IRQ_SET_EC | x0 handler, x1 eventcount, with the write right | x0 status |
//! | 67 | IRQ_CLEAR | x0 handler | x0 status |
//! | 68 | SPI_PEND (tests only): sets an SPI pending through `GICD_ISPENDR`, as a device's line would | x0 INTID | x0 status |
//! | 69 | MSI_ALLOC | x0 interrupt control, x1 the requester ID (segment << 16 \| bus << 8 \| device << 3 \| function; bits 32-63 reserved), x2 the count (bits 0-31, 1 to 64) \| the core set << 32 (bits past the core table reserved), x3 the untyped capability for an ITS device's table (0 on GICv2m), x4 the first destination slot, at depth 64: through the ITS it gets the device's object and the count slots after it the handlers; through GICv2m it and the slots after it get the handlers, the count rounded up to a power of two | x0 status, x1 the doorbell's physical address, x2 vector 0's data, x3 the handlers made |
//! | 70 | MSI_WRITE (tests only): writes a handler's data to its doorbell, a 32-bit store, as its device would | x0 handler | x0 status |
//! | 71 | ITS_SETUP | x0 interrupt control, x1 the untyped capability the ITS's tables are made from | x0 status; x1 the size in bits the tables need, on "invalid argument" for a piece too small (K38) |
//! | 72 | ITS_TEST (tests only) | x0 the operation: 0 make the next wait for the ITS fail, 1 restore a failed ITS, 2 read the queue's positions when the last device object was freed, 3 make the next IRQ_GET's trigger readback differ (the next one that decodes takes it, refused or not) | x0 status; for 2, x1 `GITS_CREADR`, x2 `GITS_CWRITER`, x3 the offset after the teardown's last `SYNC` |
//!
//! Calls 23 to 31, 73 to 79 and 99 are kept for later chunks, C15 takes 32
//! to 63 and C16 80 to 98, below. C13b's calls, 64 to 72, are decoded in
//! `crate::irq::syscall`.
//!
//! C15's calls (`crate::vm::syscall`), offsets and lengths in pages:
//!
//! | x8 | Call | Arguments | After |
//! |---|---|---|---|
//! | 32 | POOL_GIVE | x0 a root RAM untyped capability with nothing derived from it | x0 status |
//! | 33 | POOL_INFO | — | x1 free pages, x2 frames charged, x3 slab pages |
//! | 34 | MO_CREATE | x0 untyped, x1 pages, x2 destination slot | x0 status |
//! | 37 | DEVICE_CREATE | x0 device untyped, x1 size bits, x2 destination slot | x0 status |
//! | 38 | MAP | x0 memory object, x1 address space, x2 address, x3 offset, x4 pages, x5 rights (1 read, 2 write, 4 execute), x6 fetch timeout, or `u64::MAX` for the default | x0 status |
//! | 39 | UNMAP | x0 address space, x1 address, x2 pages | x0 status |
//! | 40 | LIST | x0 address space, x1 cursor, x2 destination slot or 0 | x0 status, x1 count, x2 next cursor, x3 the yield's status; descriptions in the IPC buffer |
//! | 41 | CLONE | x0 source memory object, x1 untyped, x2 offset, x3 pages, x4 destination slot | x0 status |
//! | 42 | DECOMMIT | x0 memory object (write), x1 offset, x2 pages | x0 status |
//! | 35 | PAGER_CREATE | x0 untyped, x1 endpoint (write), x2 pages, x3 default fetch timeout, x4 flags (bit 0 immutable), x5 destination slot | x0 status; the pager capability |
//! | 36 | MO_DERIVE | x0 pager capability, x1 destination slot, x2 rights (1 read, 2 write) | x0 status |
//! | 43 | SUPPLY | x0 pager, x1 offset, x2 pages (1 to 64), x3 the source's address in the caller's space | x0 status, x1 supplied, x2 not pending (masks) |
//! | 44 | FAIL | x0 pager, x1 offset, x2 pages (1 to 64), x3 to x7 the error key, five big-endian words, the last 4 octets zero | x0 status, x1 failed, x2 not pending |
//! | 45 | READ_AHEAD | x0 pager, x1 offset, x2 pages (1 to 64) | x0 status, x1 marked, x2 skipped for memory |
//! | 46 | QUERY | x0 pager, x1 offset, x2 pages (1 to 64), x3 flags (bit 0 clear accessed) | x0 status, x1 dirty, x2 accessed, x3 resident |
//! | 47 | CLEAN | x0 pager, x1 offset, x2 pages | x0 status |
//! | 48 | EVICT | x0 pager, x1 offset, x2 pages | x0 status |
//! | 49 | WORD_WAIT | x0 the word's address in the caller's space, x1 its size (4 or 8), x2 the value expected, x7 deadline | x0 status |
//! | 50 | WORD_WAKE | x0 the word's address, x1 the most waiters to wake | x0 status, x1 how many it woke |
//! | 51 | MO_INFO | x0 memory object or pager | x0 status, x1 pages, x2 flags, x3 resident pages |
//!
//! C16's calls (`crate::job::syscall`): "job" is a job capability, with
//! the right named; "pool" the root job's job-memory or write job
//! capability; pages counted in 4 KiB pages. A listing's descriptions
//! go into the caller's IPC buffer from its first buffer word, and
//! JOB_LIST_THREADS and JOB_LIST_CHILDREN read the path to the job they
//! list from there: a count of at most 32, then a join number per level.
//!
//! | x8 | Call | Arguments | After |
//! |---|---|---|---|
//! | 80 | JOB_CHILD | x0 the parent's job (write), x1 untyped memory of the parent, x2 destination slot, x3 the limit | x0 status |
//! | 81 | JOB_CARVE | x0 the parent's job (write), x1 its child's job, x2 0 pages or 1 a piece, x3 the pages or the piece's giver: untyped memory of the parent of the piece's size (2^12 to 2^26 bytes) with nothing derived from it, x4 the piece's destination slot | x0 status, x1 pages moved |
//! | 82 | JOB_LEND | x0 the pool, x1 the target's job (write) or job memory, x2 0 pages or 1 a piece, x3 the pages or the piece's giver: root-job untyped memory of the piece's size with nothing derived from it, x4 the piece's destination slot | x0 status, x1 pages moved |
//! | 83 | JOB_TAKE_BACK | x0 the target's job (write) or job memory, x1 0 pages or 1 a piece, x2 the pages or the piece's base | x0 status, x1 pages moved (pages only) |
//! | 84 | JOB_LIST_PIECES | x0 a job (read) or job memory, x1 the cursor, a base address | x0 status, x1 count, x2 next cursor; two words a piece |
//! | 85 | JOB_GIVE_DEVICE | x0 the job (write), x1 a device untyped capability of at most 2^26 bytes with nothing derived from it, x2 the process copy's destination slot | x0 status |
//! | 86 | JOB_SET_LIMIT | x0 the parent's job (write), x1 its child's job, x2 the limit | x0 status |
//! | 87 | JOB_SET_SHARE | x0 the parent's job (write), x1 its child's job, x2 the core, x3 the budget and x4 the period in µs, a period of 0 for none | x0 status |
//! | 88 | JOB_SET_MEMORY_EP | x0 the job (write), x1 a badged endpoint capability with the write right, or 0 to unset | x0 status |
//! | 89 | JOB_STOP | x0 the job (write) | x0 status |
//! | 90 | JOB_RESUME | x0 the job (write) | x0 status |
//! | 91 | JOB_END | x0 the job (write) | x0 status |
//! | 92 | JOB_LIST_THREADS | x0 the job (read; read and write to yield capabilities), x1 the cursor, x2 the first of a run of 16 empty destination slots for the threads, or 0, x3 the first of a run of 16 for their address spaces, or 0, apart from x2's run; the path in the buffer | x0 status ("invalid argument" for a run past the last address, or overlapping runs), x1 count, x2 next cursor, x3 the yields' status; two words a thread |
//! | 93 | JOB_LIST_CHILDREN | x0 the job (read; read and write to yield capabilities), x1 the cursor, x2 the first of a run of 8 empty destination slots for the children's job capabilities, or 0; the path in the buffer | x0 status, x1 count, x2 next cursor, x3 the yields' status; seven words a child |
//! | 94 | JOB_INFO | x0 a job (read) or job memory | x0 status, x1 free, x2 reserved, x3 borrowed; with a buffer, the accounts, the largest child limit, the flags and the shares |
//! | 95 | JOB_DERIVE_MEMORY | x0 the job (write), x1 destination slot | x0 status |
//! | 96 | MEM_ANSWER | x0 the paying job's job memory (or write job), x1 the sequence number, x2 1 lent, 2 freed, 3 refused | x0 status |
//! | 97 | JOB_OWNS | x0 a job (read), x1 an untyped capability | x0 status, x1 1 if the untyped memory is the job's or a descendant's |
//! | 98 | JOB_GIVE_ROOT | x0 the root job (write), x1 a RAM untyped boot piece with nothing derived from it | x0 status |
//!
//! POOL_GIVE stays as JOB_GIVE_ROOT without its capability check: it
//! names no job, and needs only the untyped capability. POOL_INFO reads
//! the root job's accounts in C15's shape, with no capability. Both are
//! test-build calls, like the rest of this trap.
//!
//! REVOKE, DELETE, CANCEL_BADGED_SENDS, WS_REMOVE, UNBIND_EC,
//! SET_IPC_BUFFER, IRQ_SET_EC, IRQ_CLEAR, MSI_ALLOC, ITS_SETUP, MO_CREATE,
//! PAGER_CREATE, DEVICE_CREATE, UNMAP, CLONE, DECOMMIT, CLEAN, EVICT,
//! QUERY with clearing, JOB_CHILD, JOB_TAKE_BACK of a piece,
//! JOB_SET_MEMORY_EP, JOB_STOP, JOB_RESUME and JOB_END are long operations
//! with preemption points: one
//! stopped there is made again when the thread next runs, picking up the
//! progress recorded in the objects (the restart, `crate::sched::entry`).
//! SUPPLY, FAIL, READ_AHEAD and QUERY first help a long operation on their
//! range, and are made again only if that help is stopped, having done
//! nothing of their own. CANCEL has no long part to restart: a take-back's
//! walk runs in batches. Nor has EC_ADVANCE: its wakes past a preemption
//! point go to the core's work list (K31). Nor has WORD_WAKE: at a
//! preemption point it returns how many it woke, and the caller wakes the
//! rest with another call.

use crate::ipc::endpoint::set_status;
use crate::ipc::syscall::{self, Args};
use crate::job::syscall as job;
use crate::sched::donation;
use crate::sched::entry::restart;
use crate::sched::object::{Ended, Tcb, Wait, flag};
use crate::sched::percore::this_core;
use crate::sched::run::{self, Stop};
use crate::vm::syscall as vm;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use kcap::preempt::{Budget, Pending};
use kipc::msg::{Status, UNKNOWN_CALL};
use kjob::op::Want;
use kvm::mapping::MapArgs;

/// The SVC immediate of the test trap.
pub const IMM: u64 = 0x7e57;

/// Marks the trap's code; production images must not hold it.
#[used]
#[unsafe(link_section = ".aspis_test_marker")]
static TRAP_MARKER: [u8; 16] = *b"ASPIS-TEST-TRAP!";

pub const END: u64 = 0;
pub const YIELD: u64 = 1;
pub const REPORT: u64 = 2;
pub const SLEEP_UNTIL: u64 = 3;
pub const CALL: u64 = 4;
pub const RECV: u64 = 5;
pub const REPLY: u64 = 6;
pub const REVOKE: u64 = 7;
pub const DELETE: u64 = 8;
pub const CANCEL: u64 = 9;
pub const REPLY_RECV: u64 = 10;
pub const SEND: u64 = 11;
pub const NBSEND: u64 = 12;
pub const CANCEL_BADGED_SENDS: u64 = 13;
pub const EC_ADVANCE: u64 = 14;
pub const EC_READ: u64 = 15;
pub const EC_WAIT: u64 = 16;
pub const WS_ADD: u64 = 17;
pub const WS_REMOVE: u64 = 18;
pub const WS_WAIT: u64 = 19;
pub const BIND_EC: u64 = 20;
pub const UNBIND_EC: u64 = 21;
pub const SET_IPC_BUFFER: u64 = 22;
pub const POOL_GIVE: u64 = 32;
pub const POOL_INFO: u64 = 33;
pub const MO_CREATE: u64 = 34;
pub const PAGER_CREATE: u64 = 35;
pub const MO_DERIVE: u64 = 36;
pub const DEVICE_CREATE: u64 = 37;
pub const MAP: u64 = 38;
pub const UNMAP: u64 = 39;
pub const LIST: u64 = 40;
pub const CLONE: u64 = 41;
pub const DECOMMIT: u64 = 42;
pub const SUPPLY: u64 = 43;
pub const FAIL: u64 = 44;
pub const READ_AHEAD: u64 = 45;
pub const QUERY: u64 = 46;
pub const CLEAN: u64 = 47;
pub const EVICT: u64 = 48;
pub const WORD_WAIT: u64 = 49;
pub const WORD_WAKE: u64 = 50;
pub const MO_INFO: u64 = 51;

// C13b's (64 to 72; 73 to 79 are kept for later chunks, and C15 takes 32
// to 63).
pub const IRQ_GET: u64 = 64;
pub const IRQ_ACK: u64 = 65;
pub const IRQ_SET_EC: u64 = 66;
pub const IRQ_CLEAR: u64 = 67;
pub const SPI_PEND: u64 = 68;
pub const MSI_ALLOC: u64 = 69;
pub const MSI_WRITE: u64 = 70;
pub const ITS_SETUP: u64 = 71;
pub const ITS_TEST: u64 = 72;

// C16's (80 to 98; 99 is kept for later chunks).
pub const JOB_CHILD: u64 = 80;
pub const JOB_CARVE: u64 = 81;
pub const JOB_LEND: u64 = 82;
pub const JOB_TAKE_BACK: u64 = 83;
pub const JOB_LIST_PIECES: u64 = 84;
pub const JOB_GIVE_DEVICE: u64 = 85;
pub const JOB_SET_LIMIT: u64 = 86;
pub const JOB_SET_SHARE: u64 = 87;
pub const JOB_SET_MEMORY_EP: u64 = 88;
pub const JOB_STOP: u64 = 89;
pub const JOB_RESUME: u64 = 90;
pub const JOB_END: u64 = 91;
pub const JOB_LIST_THREADS: u64 = 92;
pub const JOB_LIST_CHILDREN: u64 = 93;
pub const JOB_INFO: u64 = 94;
pub const JOB_DERIVE_MEMORY: u64 = 95;
pub const MEM_ANSWER: u64 = 96;
pub const JOB_OWNS: u64 = 97;
pub const JOB_GIVE_ROOT: u64 = 98;

/// `DAIF` at the last trap, for the SError test (K77).
pub static LAST_DAIF: AtomicU64 = AtomicU64::new(u64::MAX);
/// Makes every preemption point of the long calls find an interrupt
/// pending, so a test sees the restart at every check.
pub static FORCE_PREEMPT: AtomicBool = AtomicBool::new(false);
/// Makes the next SVC's budget check fail once, as if the budget had less
/// than the minimum left, so a test sees the retry
/// (`crate::sched::entry`). The first SVC to find it set clears it.
pub static FORCE_BUDGET_END: AtomicBool = AtomicBool::new(false);

/// The pending check of a trapped long operation: an interrupt pending, or
/// [`FORCE_PREEMPT`].
struct TrapPending;

impl Pending for TrapPending {
    fn pending(&mut self) -> bool {
        FORCE_PREEMPT.load(Ordering::Relaxed) || crate::irq::pending()
    }
}

fn set_x0(t: Tcb, v: u64) {
    t.with(|b| b.ctx.x[0] = v);
}

/// A trapped long operation's budget, with [`TrapPending`].
fn budget() -> Budget<TrapPending> {
    Budget::new(TrapPending)
}

/// Handles the trap for the running thread `t`.
pub fn handle(t: Tcb) {
    LAST_DAIF.store(crate::sched::boot::daif(), Ordering::Relaxed);
    let (num, a) = t.with(|b| (b.ctx.x[8], [b.ctx.x[0], b.ctx.x[1], b.ctx.x[2], b.ctx.x[3]]));
    use crate::irq::syscall as irq;
    let more = t.with(|b| [b.ctx.x[4], b.ctx.x[5], b.ctx.x[6]]);
    let args = Args::of(t);
    match num {
        END => {
            t.update(|s| s.flags = (s.flags | flag::DONE) & !flag::RESUMED);
            run::place(t);
        }
        YIELD => {
            set_x0(t, Ended::Done as u64);
            run::stop_current(Stop::Yield);
        }
        REPORT => {
            super::report::push(this_core().index, t.0, a[0]);
            set_x0(t, Ended::Done as u64);
        }
        SLEEP_UNTIL => sleep(t, a[0]),
        CALL => {
            let _ = syscall::call(t, &args);
        }
        RECV => {
            let _ = syscall::recv(t, &args);
        }
        REPLY => {
            let _ = syscall::reply(t, &args);
        }
        REPLY_RECV => {
            let _ = syscall::reply_recv(t, &args);
        }
        SEND | NBSEND => {
            let _ = syscall::send(t, &args, num == SEND);
        }
        REVOKE | DELETE => long(t, num, a[0]),
        CANCEL => syscall::cancel(t, a[0]),
        CANCEL_BADGED_SENDS => {
            if syscall::cancel_badged_sends(t, &args, &mut budget()).is_err() {
                restart(t);
            }
        }
        EC_ADVANCE => syscall::ec_advance(t, a[0], &mut budget()),
        EC_READ => syscall::ec_read(t, a[0]),
        EC_WAIT => {
            let _ = syscall::ec_wait(t, a[0], a[1], args.deadline);
        }
        WS_ADD => syscall::ws_add(t, a[0], a[1], a[2], a[3]),
        WS_REMOVE => {
            if syscall::ws_remove(t, a[0], a[1], &mut budget()).is_err() {
                restart(t);
            }
        }
        WS_WAIT => {
            let _ = syscall::ws_wait(t, a[0], args.deadline);
        }
        BIND_EC => syscall::bind_eventcount(t, a[0], a[1]),
        UNBIND_EC => {
            if syscall::unbind_eventcount(t, a[0], &mut budget()).is_err() {
                restart(t);
            }
        }
        SET_IPC_BUFFER => {
            if syscall::set_ipc_buffer(t, a[0], a[1], a[2], &mut budget()).is_err() {
                restart(t);
            }
        }
        IRQ_GET => irq::get(t, a[0], a[1], a[2], a[3]),
        IRQ_ACK => irq::ack(t, a[0]),
        IRQ_SET_EC => {
            if irq::set_eventcount(t, a[0], a[1], &mut budget()).is_err() {
                restart(t);
            }
        }
        IRQ_CLEAR => {
            if irq::clear(t, a[0], &mut budget()).is_err() {
                restart(t);
            }
        }
        SPI_PEND => irq::spi_pend(t, a[0]),
        MSI_ALLOC => {
            let x4 = t.with(|b| b.ctx.x[4]);
            if irq::msi_alloc(t, a[0], [a[1], a[2], a[3], x4], &mut budget()).is_err() {
                restart(t);
            }
        }
        MSI_WRITE => irq::msi_write(t, a[0]),
        ITS_SETUP => {
            if irq::its_setup(t, a[0], a[1], &mut budget()).is_err() {
                restart(t);
            }
        }
        ITS_TEST => irq::its_test(t, a[0]),
        POOL_GIVE => vm::pool_give(t, a[0]),
        POOL_INFO => vm::pool_info(t),
        MO_CREATE => {
            if vm::mo_create(t, a[0], a[1], a[2], &mut budget()).is_err() {
                restart(t);
            }
        }
        DEVICE_CREATE => {
            if vm::device_create(t, a[0], a[1], a[2], &mut budget()).is_err() {
                restart(t);
            }
        }
        MAP => {
            let m = MapArgs {
                va: a[2],
                offset: a[3],
                pages: more[0],
                rights: more[1],
                timeout: more[2],
            };
            vm::map(t, a[0], a[1], &m);
        }
        UNMAP => {
            if vm::unmap(t, a[0], a[1], a[2], &mut budget()).is_err() {
                restart(t);
            }
        }
        LIST => vm::list(t, a[0], a[1], a[2]),
        CLONE => {
            if vm::clone(t, a[0], a[1], a[2], a[3], more[0], &mut budget()).is_err() {
                restart(t);
            }
        }
        DECOMMIT => {
            if vm::decommit(t, a[0], a[1], a[2], &mut budget()).is_err() {
                restart(t);
            }
        }
        MO_INFO => vm::mo_info(t, a[0]),
        PAGER_CREATE => {
            if vm::pager_create(t, a[0], a[1], a[2], a[3], more[0], more[1], &mut budget()).is_err()
            {
                restart(t);
            }
        }
        MO_DERIVE => vm::mo_derive(t, a[0], a[1], a[2]),
        SUPPLY => {
            if vm::supply(t, a[0], a[1], a[2], a[3], &mut budget()).is_err() {
                restart(t);
            }
        }
        FAIL => {
            let key = t.with(|b| [b.ctx.x[3], b.ctx.x[4], b.ctx.x[5], b.ctx.x[6], b.ctx.x[7]]);
            if vm::fail(t, a[0], a[1], a[2], &key, &mut budget()).is_err() {
                restart(t);
            }
        }
        READ_AHEAD => {
            if vm::read_ahead(t, a[0], a[1], a[2], &mut budget()).is_err() {
                restart(t);
            }
        }
        QUERY => {
            if vm::query(t, a[0], a[1], a[2], a[3], &mut budget()).is_err() {
                restart(t);
            }
        }
        CLEAN | EVICT => {
            if vm::clean_or_evict(t, num == EVICT, a[0], a[1], a[2], &mut budget()).is_err() {
                restart(t);
            }
        }
        WORD_WAIT => crate::vm::word::wait(t, a[0], a[1], a[2], args.deadline),
        WORD_WAKE => crate::vm::word::wake(t, a[0], a[1], &mut budget()),
        JOB_CHILD => {
            if job::child(t, a, &mut budget()).is_err() {
                restart(t);
            }
        }
        JOB_CARVE => job::carve(t, a, more[0]),
        JOB_LEND => job::lend(t, a, more[0]),
        JOB_TAKE_BACK => {
            if job::take_back(t, a, &mut budget()).is_err() {
                restart(t);
            }
        }
        JOB_LIST_PIECES => job::list_pieces(t, a),
        JOB_GIVE_DEVICE => job::give_device(t, a),
        JOB_SET_LIMIT => job::set_limit(t, a),
        JOB_SET_SHARE => job::set_share(t, a, more[0]),
        JOB_SET_MEMORY_EP => {
            if job::set_memory_endpoint(t, a, &mut budget()).is_err() {
                restart(t);
            }
        }
        JOB_STOP | JOB_RESUME | JOB_END => {
            let want = match num {
                JOB_STOP => Want::Stop,
                JOB_RESUME => Want::Resume,
                _ => Want::End,
            };
            if job::run(t, want, a[0], &mut budget()).is_err() {
                restart(t);
            }
        }
        JOB_LIST_THREADS => job::list_threads(t, a),
        JOB_LIST_CHILDREN => job::list_children(t, a),
        JOB_INFO => job::info(t, a),
        JOB_DERIVE_MEMORY => job::derive_memory(t, a),
        MEM_ANSWER => job::answer(t, a),
        JOB_OWNS => job::owns(t, a),
        JOB_GIVE_ROOT => job::give_root(t, a),
        _ => set_x0(t, UNKNOWN_CALL),
    }
}

/// Sleeps until `deadline`, or until canceled with none. A deadline that
/// has passed returns "timed out" at once, since the sleep would block
/// (K19).
fn sleep(t: Tcb, deadline: u64) {
    if deadline != 0 && deadline <= crate::timer::now() {
        set_x0(t, Ended::TimedOut as u64);
        return;
    }
    t.update(|s| s.wait = Wait::TestSleep as u8);
    if deadline != 0 {
        run::deadline_insert(t, deadline);
    }
    donation::wait_other(t);
}

/// REVOKE and DELETE, stopped at a preemption point when an interrupt is
/// pending, and then made again (module docs).
fn long(t: Tcb, num: u64, addr: u64) {
    let slot = match syscall::lookup(t, addr) {
        Ok((slot, _)) => slot,
        Err(s) => return set_status(t, s),
    };
    let r = if num == REVOKE {
        crate::cap::revoke_with(slot, &mut budget())
    } else {
        crate::cap::delete_with(slot, &mut budget())
    };
    match r {
        Ok(()) => {
            set_status(t, Status::Ok);
            // A revocation leaves the ITS's shared tables, and says how
            // many (C13b; K40): C17's revoke result carries the count.
            if num == REVOKE {
                let kept = kcap::mdb::kept_children(&crate::cap::DirectSlots, slot);
                t.with(|b| b.ctx.x[1] = kept as u64);
            }
        }
        Err(_) => restart(t),
    }
}
