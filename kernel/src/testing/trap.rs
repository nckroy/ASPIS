// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The test trap: how EL0 test programs reach the kernel without the
//! kernel interface library (test builds only; ADR 0036, rule 8; kernel
//! specification, "The kernel interface library", "The test trap").
//!
//! A program executes `svc #0x7e57` (`kabi::TRAP`) with the trap's call
//! number in x8. The trap skips the call check that every other `svc`
//! passes first, so a test program needs no library mapped
//! (`crate::sched::entry`). Most trap numbers are aliases of real calls:
//! the trap runs the real call's body (`crate::syscall::run`) with the
//! same registers, K28's (`kipc::msg::regs`). The tables below give each
//! trap number's real call; the registers are the real call's, listed here
//! for the tests' convenience. Three are adapted, and keep an older form
//! that the existing tests use: REPLY takes the reply object in x6, where
//! the real call takes it in x0, and REVOKE and DELETE take a capability's
//! full-depth address, where the real calls are CNode invocations (a CNode,
//! an index and a depth); each decodes its form, then runs the real call's
//! body. The rest are the calls only tests make ("trap only"). A number
//! the trap doesn't know returns `kipc::msg::UNKNOWN_CALL` in x0.
//!
//! The status comes back in x0 (`kipc::msg::Status`, with its delivered
//! bit), and a message in x1 to x6. A production kernel faults on the
//! trap's `svc` as on any unknown call, and `cargo xtask check-production`
//! checks that production images hold neither this file's marker nor the
//! trap's `svc` instruction.
//!
//! Capabilities are named by their address in the calling thread's root
//! CNode, its slot 1, as the real calls name them.
//!
//! | x8 | Real call | Call | Arguments | After |
//! |---|---|---|---|---|
//! | 0 | trap only | END: the program is done; the thread suspends itself | — | — |
//! | 1 | `0x0405` | YIELD | — | x0 0 |
//! | 2 | trap only | REPORT a value into the test log | x0 the value | x0 0 |
//! | 3 | trap only | SLEEP_UNTIL a deadline, a value of the virtual count, or 0 for none | x0 the deadline | x0 0, canceled (1) or timed out (2) |
//! | 4 | `0x0003` | CALL | x0 endpoint, x1 info, x2-x5, x7 deadline | x0 status, x1 info, x2-x5 the reply, x6 0 |
//! | 5 | `0x0004` | RECV | x0 endpoint, x6 reply object, x7 deadline | x0 status, x1 info, x2-x5, x6 badge or count |
//! | 6 | `0x0101`, adapted: the trap keeps the reply object in x6 | REPLY | x6 reply object, x1 info, x2-x5 | x0 status |
//! | 7 | `0x0701`, adapted: the trap takes a full-depth address | REVOKE a capability | x0 its address | x0 status, x1 the ITS tables it kept (C13b; K40) |
//! | 8 | `0x0702`, adapted: the trap takes a full-depth address | DELETE a capability | x0 its address | x0 status |
//! | 9 | `0x0401` | CANCEL a thread's wait | x0 the thread, with the write right | x0 status |
//! | 10 | `0x0005` | REPLY_RECV | x0 endpoint, x1 info, x2-x5, x6 reply object, x7 deadline | as RECV |
//! | 11 | `0x0001` | SEND | x0 endpoint, x1 info, x2-x5, x7 deadline | x0 status |
//! | 12 | `0x0002` | NBSEND | x0 endpoint, x1 info, x2-x5 | x0 status |
//! | 13 | `0x0006` | CANCEL_BADGED_SENDS | x0 the badged endpoint capability, with all four rights | x0 status |
//! | 14 | `0x0301` | EC_ADVANCE | x0 eventcount | x0 status, x1 the count |
//! | 15 | `0x0303` | EC_READ | x0 eventcount | x0 status, x1 the count |
//! | 16 | `0x0302` | EC_WAIT | x0 eventcount, x1 target, x7 deadline | x0 status; on ok, x1 the count |
//! | 17 | `0x0201` | WS_ADD | x0 wait set, x1 entry, x2 eventcount, x3 target | x0 status |
//! | 18 | `0x0202` | WS_REMOVE | x0 wait set, x1 entry | x0 status |
//! | 19 | `0x0203` | WS_WAIT | x0 wait set, x7 deadline | x0 status; on ok, x1 the mask |
//! | 20 | `0x0402` | BIND_EC | x0 thread, x1 eventcount | x0 status |
//! | 21 | `0x0403` | UNBIND_EC | x0 thread | x0 status |
//! | 22 | `0x0404` | SET_IPC_BUFFER | x0 thread, x1 memory object (C15; a frame in C14), x2 the buffer's address, 0 to unregister | x0 status |
//! | 64 | `0x0d01` | IRQ_GET (C13b) | x0 interrupt control, x1 INTID (bits 32-63 reserved), x2 bit 0 edge-triggered and bits 8-15 the target core (the rest reserved), x3 the destination slot, at depth 64 | x0 status |
//! | 65 | `0x0e01` | IRQ_ACK | x0 handler | x0 status |
//! | 66 | `0x0e02` | IRQ_SET_EC | x0 handler, x1 eventcount, with the write right | x0 status |
//! | 67 | `0x0e03` | IRQ_CLEAR | x0 handler | x0 status |
//! | 68 | trap only | SPI_PEND (tests only): sets an SPI pending through `GICD_ISPENDR`, as a device's line would | x0 INTID | x0 status |
//! | 69 | `0x0d02` | MSI_ALLOC | x0 interrupt control, x1 the requester ID (segment << 16 \| bus << 8 \| device << 3 \| function; bits 32-63 reserved), x2 the count (bits 0-31, 1 to 64) \| the core set << 32 (bits past the core table reserved), x3 the untyped capability for an ITS device's table (0 on GICv2m), x4 the first destination slot, at depth 64: through the ITS it gets the device's object and the count slots after it the handlers; through GICv2m it and the slots after it get the handlers, the count rounded up to a power of two | x0 status, x1 the doorbell's physical address, x2 vector 0's data, x3 the handlers made |
//! | 70 | trap only | MSI_WRITE (tests only): writes a handler's data to its doorbell, a 32-bit store, as its device would | x0 handler | x0 status |
//! | 71 | `0x0d03` | ITS_SETUP | x0 interrupt control, x1 the untyped capability the ITS's tables are made from | x0 status; x1 the size in bits the tables need, on "invalid argument" for a piece too small (K38) |
//! | 72 | trap only | ITS_TEST (tests only) | x0 the operation: 0 make the next wait for the ITS fail, 1 restore a failed ITS, 2 read the queue's positions when the last device object was freed, 3 make the next IRQ_GET's trigger readback differ (the next one that decodes takes it, refused or not) | x0 status; for 2, x1 `GITS_CREADR`, x2 `GITS_CWRITER`, x3 the offset after the teardown's last `SYNC` |
//! | 73 | trap only | PHYSICAL (tests only; C20a): where memory lies, which no call tells a program | x0 an untyped or memory object capability, x1 a page of it | x0 status, "invalid argument" for a page past its end or not resident; x1 the page's physical address |
//! | 74 | trap only | PANIC (tests only; C24): the kernel panics, with `forced by the test trap`, while the program's other threads and other programs run | — | — |
//!
//! In fuzz mode (`crate::testing::fuzz`), REPORT takes a second argument,
//! in x1, and the trap is closed to every thread but the first, except for
//! an executor's two REPORTs: `svc #0x7e57` is an unknown system call.
//!
//! Trap numbers 23 to 31, 75 to 79 and 99 are unused, and no call's number
//! is added after C16: a later call has a real number only (`kabi::call`),
//! which tests reach through the kernel interface library. C15 took 32 to
//! 63 and C16 80 to 98, below. C13b's calls, 64 to 72, are decoded in
//! `crate::irq::syscall`.
//!
//! C15's calls (`crate::vm::syscall`), offsets and lengths in pages:
//!
//! | x8 | Real call | Call | Arguments | After |
//! |---|---|---|---|---|
//! | 32 | trap only | POOL_GIVE | x0 a root RAM untyped capability with nothing derived from it, reset first if it was used | x0 status |
//! | 33 | trap only | POOL_INFO | — | x1 free pages, x2 frames charged, x3 slab pages |
//! | 34 | `0x0802` | MO_CREATE | x0 untyped, x1 pages, x2 destination slot | x0 status |
//! | 37 | `0x0804` | DEVICE_CREATE | x0 device untyped, x1 size bits, x2 destination slot | x0 status |
//! | 38 | `0x0a01` | MAP | x0 memory object, x1 address space, x2 address, x3 offset, x4 pages, x5 rights (1 read, 2 write, 4 execute), x6 fetch timeout, or `u64::MAX` for the default | x0 status |
//! | 39 | `0x0901` | UNMAP | x0 address space, x1 address, x2 pages | x0 status |
//! | 40 | `0x0902` | LIST | x0 address space, x1 cursor, x2 destination slot or 0 | x0 status, x1 count, x2 next cursor, x3 the yield's status; descriptions in the IPC buffer |
//! | 41 | `0x0a02` | CLONE | x0 source memory object, x1 untyped, x2 offset, x3 pages, x4 destination slot | x0 status |
//! | 42 | `0x0a03` | DECOMMIT | x0 memory object (write), x1 offset, x2 pages | x0 status |
//! | 35 | `0x0803` | PAGER_CREATE | x0 untyped, x1 endpoint (write), x2 pages, x3 default fetch timeout, x4 flags (bit 0 immutable), x5 destination slot | x0 status; the pager capability |
//! | 36 | `0x0b01` | MO_DERIVE | x0 pager capability, x1 destination slot, x2 rights (1 read, 2 write) | x0 status |
//! | 43 | `0x0b02` | SUPPLY | x0 pager, x1 offset, x2 pages (1 to 64), x3 the source's address in the caller's space | x0 status, x1 supplied, x2 not pending (masks) |
//! | 44 | `0x0b03` | FAIL | x0 pager, x1 offset, x2 pages (1 to 64), x3 to x7 the error key, five big-endian words, the last 4 octets zero | x0 status, x1 failed, x2 not pending |
//! | 45 | `0x0b04` | READ_AHEAD | x0 pager, x1 offset, x2 pages (1 to 64) | x0 status, x1 marked, x2 skipped for memory |
//! | 46 | `0x0b05` | QUERY | x0 pager, x1 offset, x2 pages (1 to 64), x3 flags (bit 0 clear accessed) | x0 status, x1 dirty, x2 accessed, x3 resident |
//! | 47 | `0x0b06` | CLEAN | x0 pager, x1 offset, x2 pages | x0 status |
//! | 48 | `0x0b07` | EVICT | x0 pager, x1 offset, x2 pages | x0 status |
//! | 49 | `0x0903` | WORD_WAIT | x0 the word's address in the caller's space, x1 its size (4 or 8), x2 the value expected, x7 deadline | x0 status |
//! | 50 | `0x0904` | WORD_WAKE | x0 the word's address, x1 the most waiters to wake | x0 status, x1 how many it woke |
//! | 51 | `0x0a04` | MO_INFO | x0 memory object or pager | x0 status, x1 pages, x2 flags, x3 resident pages |
//!
//! C16's calls (`crate::job::syscall`): "job" is a job capability, with
//! the right named; "pool" the root job's job-memory or write job
//! capability; pages counted in 4 KiB pages. A listing's descriptions
//! go into the caller's IPC buffer from its first buffer word, and
//! JOB_LIST_THREADS and JOB_LIST_CHILDREN read the path to the job they
//! list from there: a count of at most 32, then a join number per level.
//!
//! | x8 | Real call | Call | Arguments | After |
//! |---|---|---|---|---|
//! | 80 | `0x0c01` | JOB_CHILD | x0 the parent's job (write), x1 untyped memory of the parent, x2 destination slot, x3 the limit | x0 status |
//! | 81 | `0x0c02` | JOB_CARVE | x0 the parent's job (write), x1 its child's job, x2 0 pages or 1 a piece, x3 the pages or the piece's giver: untyped memory of the parent of the piece's size (2^12 to 2^26 bytes) with nothing derived from it, x4 the piece's destination slot | x0 status, x1 pages moved |
//! | 82 | `0x0c03` | JOB_LEND | x0 the pool, x1 the target's job (write) or job memory, x2 0 pages or 1 a piece, x3 the pages or the piece's giver: root-job untyped memory of the piece's size with nothing derived from it, x4 the piece's destination slot | x0 status, x1 pages moved |
//! | 83 | `0x0c04` | JOB_TAKE_BACK | x0 the target's job (write) or job memory, x1 0 pages or 1 a piece, x2 the pages or the piece's base | x0 status, x1 pages moved (pages only) |
//! | 84 | `0x0c05` | JOB_LIST_PIECES | x0 a job (read) or job memory, x1 the cursor, a base address | x0 status, x1 count, x2 next cursor; two words a piece |
//! | 85 | `0x0c06` | JOB_GIVE_DEVICE | x0 the job (write), x1 a device untyped capability of at most 2^26 bytes with nothing derived from it, x2 the process copy's destination slot | x0 status |
//! | 86 | `0x0c07` | JOB_SET_LIMIT | x0 the parent's job (write), x1 its child's job, x2 the limit | x0 status |
//! | 87 | `0x0c08` | JOB_SET_SHARE | x0 the parent's job (write), x1 its child's job, x2 the core, x3 the budget and x4 the period in µs, a period of 0 for none | x0 status |
//! | 88 | `0x0c09` | JOB_SET_MEMORY_EP | x0 the job (write), x1 a badged endpoint capability with the write right, or 0 to unset | x0 status |
//! | 89 | `0x0c0a` | JOB_STOP | x0 the job (write) | x0 status |
//! | 90 | `0x0c0b` | JOB_RESUME | x0 the job (write) | x0 status |
//! | 91 | `0x0c0c` | JOB_END | x0 the job (write) | x0 status |
//! | 92 | `0x0c0d` | JOB_LIST_THREADS | x0 the job (read; read and write to yield capabilities), x1 the cursor, x2 the first of a run of 16 empty destination slots for the threads, or 0, x3 the first of a run of 16 for their address spaces, or 0, apart from x2's run; the path in the buffer | x0 status ("invalid argument" for a run past the last address, or overlapping runs), x1 count, x2 next cursor, x3 the yields' status; two words a thread |
//! | 93 | `0x0c0e` | JOB_LIST_CHILDREN | x0 the job (read; read and write to yield capabilities), x1 the cursor, x2 the first of a run of 8 empty destination slots for the children's job capabilities, or 0; the path in the buffer | x0 status, x1 count, x2 next cursor, x3 the yields' status; seven words a child |
//! | 94 | `0x0c0f` | JOB_INFO | x0 a job (read) or job memory | x0 status, x1 free, x2 reserved, x3 borrowed; in the IPC buffer, which it needs, the accounts, the largest child limit, the flags and the shares |
//! | 95 | `0x0c10` | JOB_DERIVE_MEMORY | x0 the job (write), x1 destination slot | x0 status |
//! | 96 | `0x0c11` | MEM_ANSWER | x0 the paying job's job memory (or write job), x1 the sequence number, x2 1 lent, 2 freed, 3 refused | x0 status |
//! | 97 | `0x0c12` | JOB_OWNS | x0 a job (read), x1 an untyped capability | x0 status, x1 1 if the untyped memory is the job's or a descendant's |
//! | 98 | `0x0c13` | JOB_GIVE_ROOT | x0 the root job (write) or its job memory, x1 a RAM untyped boot piece with nothing derived from it, reset first if it was used | x0 status |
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

use crate::ipc::syscall::{self as ipc, Args};
use crate::irq::syscall as irq;
use crate::sched::donation;
use crate::sched::object::{Ended, Tcb, Wait, flag};
use crate::sched::percore::this_core;
use crate::sched::run;
use crate::syscall::{self, cnode};
use crate::vm::syscall as vm;
use core::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use kabi::call as real;
use kipc::msg::UNKNOWN_CALL;

/// The SVC immediate of the test trap.
pub const IMM: u64 = kabi::TRAP as u64;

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

// C13b's (64 to 72), C20a's (73) and C24's (74; 75 to 79 are kept for later
// chunks, and C15 takes 32 to 63).
pub const IRQ_GET: u64 = 64;
pub const IRQ_ACK: u64 = 65;
pub const IRQ_SET_EC: u64 = 66;
pub const IRQ_CLEAR: u64 = 67;
pub const SPI_PEND: u64 = 68;
pub const MSI_ALLOC: u64 = 69;
pub const MSI_WRITE: u64 = 70;
pub const ITS_SETUP: u64 = 71;
pub const ITS_TEST: u64 = 72;
pub const PHYSICAL: u64 = 73;
pub const PANIC: u64 = 74;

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
/// (`crate::sched::entry`). The first SVC to find it set clears it. The
/// turn-away merges the context's refills as a real one does, so the call
/// is made again once the merged refill comes: about a period later, at
/// the turned-away entry's own use (`crate::sched::run::Stop::TurnedAway`).
pub static FORCE_BUDGET_END: AtomicBool = AtomicBool::new(false);

/// K23-a's IRQ at the `svc`: the thread that takes an IRQ at its `svc`
/// the next time it returns to EL0 holding the restart mark, or 0. The
/// exit path then makes a reschedule SGI pending on this core, and waits
/// until the core sees it, so the IRQ is taken before the `svc` executes
/// ([`returning`]). The first such return clears it.
pub static IRQ_AT_SVC: AtomicU64 = AtomicU64::new(0);
/// What that IRQ's entry saw of the thread once `crate::irq::handle`
/// had run: its PC, 1 if it still held the restart mark, and the mark's
/// target. All 0 until the entry came ([`irq_entered`]).
pub static IRQ_SAW: [AtomicU64; 3] = [AtomicU64::new(0), AtomicU64::new(0), AtomicU64::new(0)];
/// The thread whose IRQ entry [`irq_entered`] records, set by
/// [`returning`].
static IRQ_WATCH: AtomicU64 = AtomicU64::new(0);

/// The stubs' register contract test (`crate::syscall::regs_tests`): the
/// thread whose calls [`registers`] records, or 0.
pub static REGS_WATCH: AtomicU64 = AtomicU64::new(0);
/// How many calls [`registers`] has recorded.
pub static REGS_COUNT: AtomicUsize = AtomicUsize::new(0);
/// Each recorded call: its number, then x0 to x7 as the dispatch read
/// them. Calls past 128 are counted, not kept.
pub static REGS_SEEN: [[AtomicU64; 9]; 128] = [const { [const { AtomicU64::new(0) }; 9] }; 128];
/// The restart mark each recorded call's decoder was handed (K23-a): its
/// target, or 0 for none.
pub static REGS_MARK: [AtomicU64; 128] = [const { AtomicU64::new(0) }; 128];

/// Called by the dispatch (`crate::syscall::run`) for every call:
/// records [`REGS_WATCH`]'s thread's call `n`, its registers `x` and the
/// restart mark the call consumed, `mark`.
pub fn registers(t: Tcb, n: u16, x: &[u64; 8], mark: Option<u64>) {
    if REGS_WATCH.load(Ordering::Relaxed) != t.0 {
        return;
    }
    let k = REGS_COUNT.fetch_add(1, Ordering::Relaxed);
    if let Some(row) = REGS_SEEN.get(k) {
        row[0].store(u64::from(n), Ordering::Relaxed);
        for (r, v) in row[1..].iter().zip(x) {
            r.store(*v, Ordering::Relaxed);
        }
        REGS_MARK[k].store(mark.unwrap_or(0), Ordering::Relaxed);
    }
}

/// Called by the exit path as `t` returns to EL0 (`crate::sched::run`):
/// for [`IRQ_AT_SVC`]'s thread, holding its mark, makes an IRQ pending.
pub fn returning(t: Tcb) {
    if IRQ_AT_SVC.load(Ordering::Relaxed) != t.0 || !t.has(flag::RESTART) {
        return;
    }
    IRQ_AT_SVC.store(0, Ordering::Relaxed);
    IRQ_WATCH.store(t.0, Ordering::Relaxed);
    let Some(gic) = crate::irq::get() else {
        return;
    };
    let me = gic.this_core();
    gic.send_sgi(crate::irq::Sgi::Reschedule, crate::irq::Target::Core(me))
        .expect("can't send an SGI to this core");
    // Only TCG makes an SGI pending as the write completes: wait, bounded,
    // until this core sees it, so the IRQ comes before the `svc`.
    let until = crate::timer::now().saturating_add(crate::timer::frequency() / 100);
    while !crate::irq::pending() && crate::timer::now() < until {
        core::hint::spin_loop();
    }
}

/// Called by the IRQ entry from EL0 after `crate::irq::handle`
/// (`crate::sched::entry`): records what [`returning`]'s thread holds.
pub fn irq_entered(t: Tcb) {
    if IRQ_WATCH.load(Ordering::Relaxed) != t.0 {
        return;
    }
    IRQ_WATCH.store(0, Ordering::Relaxed);
    let (pc, kept, mark) = (
        t.with(|b| b.ctx.pc),
        u64::from(t.has(flag::RESTART)),
        t.state().mark,
    );
    IRQ_SAW[0].store(pc, Ordering::Relaxed);
    IRQ_SAW[1].store(kept, Ordering::Relaxed);
    IRQ_SAW[2].store(mark, Ordering::Relaxed);
}

/// The thread whose entries from EL0 [`entering`], [`dropped`] and
/// [`spurious`] record, or 0.
pub static ENTRY_WATCH: AtomicU64 = AtomicU64::new(0);
/// The watched thread's last entry, as [`entering`] saw it before the
/// wait for the kernel lock. Element 0 is the entry's vector kind plus
/// one, so 0 means no entry yet. Element 1 is its ESR_EL1 for a
/// synchronous entry (kind 0), and 0 for an IRQ, whose ESR_EL1 is stale.
pub static ENTRY_SEEN: [AtomicU64; 2] = [AtomicU64::new(0), AtomicU64::new(0)];
/// The watched thread's first entry that [`dropped`] saw since a test set
/// element 0 to 0, laid out as [`ENTRY_SEEN`].
pub static ENTRY_DROPPED: [AtomicU64; 2] = [AtomicU64::new(0), AtomicU64::new(0)];
/// How many of the watched thread's debug exceptions [`spurious`] saw.
pub static SPURIOUS: AtomicU64 = AtomicU64::new(0);

/// Called by each IRQ and synchronous entry from EL0 before it waits for
/// the kernel lock (`crate::sched::entry`; an FIQ or SError panics
/// first): records [`ENTRY_WATCH`]'s thread's entry in [`ENTRY_SEEN`], so
/// a test that holds the lock can tell which entry waits for it.
pub fn entering(t: Tcb, kind: u64, esr: u64) {
    if ENTRY_WATCH.load(Ordering::Relaxed) != t.0 {
        return;
    }
    ENTRY_SEEN[1].store(if kind == 0 { esr } else { 0 }, Ordering::Relaxed);
    ENTRY_SEEN[0].store(kind + 1, Ordering::Release);
}

/// Called by an entry from EL0 that got the kernel lock and found another
/// thread current, so drops itself (`crate::sched::entry`): records the
/// first such entry of [`ENTRY_WATCH`]'s thread in [`ENTRY_DROPPED`]. It
/// reads only the thread's number, since the thread may be gone.
pub fn dropped(t: Tcb, kind: u64, esr: u64) {
    if ENTRY_WATCH.load(Ordering::Relaxed) != t.0 || ENTRY_DROPPED[0].load(Ordering::Relaxed) != 0 {
        return;
    }
    ENTRY_DROPPED[1].store(if kind == 0 { esr } else { 0 }, Ordering::Relaxed);
    ENTRY_DROPPED[0].store(kind + 1, Ordering::Release);
}

/// Called by `crate::debug::hw::exception` when the spurious check
/// returns a thread to EL0 with no fault: counts it in [`SPURIOUS`] for
/// [`ENTRY_WATCH`]'s thread.
pub fn spurious(t: Tcb) {
    if ENTRY_WATCH.load(Ordering::Relaxed) == t.0 {
        SPURIOUS.fetch_add(1, Ordering::Relaxed);
    }
}

/// The trap numbers that are aliases of real calls (module docs), with
/// the real call each names.
const ALIASES: [(u64, u16); 60] = [
    (YIELD, real::THREAD_YIELD),
    (CALL, real::ENDPOINT_CALL),
    (RECV, real::ENDPOINT_RECV),
    (CANCEL, real::THREAD_CANCEL),
    (REPLY_RECV, real::ENDPOINT_REPLY_RECV),
    (SEND, real::ENDPOINT_SEND),
    (NBSEND, real::ENDPOINT_NB_SEND),
    (CANCEL_BADGED_SENDS, real::ENDPOINT_CANCEL_BADGED_SENDS),
    (EC_ADVANCE, real::EVENTCOUNT_ADVANCE),
    (EC_READ, real::EVENTCOUNT_READ),
    (EC_WAIT, real::EVENTCOUNT_WAIT),
    (WS_ADD, real::WAIT_SET_ADD),
    (WS_REMOVE, real::WAIT_SET_REMOVE),
    (WS_WAIT, real::WAIT_SET_WAIT),
    (BIND_EC, real::THREAD_BIND_EVENTCOUNT),
    (UNBIND_EC, real::THREAD_UNBIND_EVENTCOUNT),
    (SET_IPC_BUFFER, real::THREAD_SET_IPC_BUFFER),
    (MO_CREATE, real::UNTYPED_MAKE_MEMORY),
    (PAGER_CREATE, real::UNTYPED_MAKE_PAGER),
    (MO_DERIVE, real::PAGER_OBJECT_DERIVE),
    (DEVICE_CREATE, real::UNTYPED_MAKE_DEVICE_MEMORY),
    (MAP, real::MEMORY_MAP),
    (UNMAP, real::ADDRESS_SPACE_UNMAP),
    (LIST, real::ADDRESS_SPACE_LIST),
    (CLONE, real::MEMORY_CLONE),
    (DECOMMIT, real::MEMORY_DECOMMIT),
    (SUPPLY, real::PAGER_OBJECT_SUPPLY),
    (FAIL, real::PAGER_OBJECT_FAIL),
    (READ_AHEAD, real::PAGER_OBJECT_READ_AHEAD),
    (QUERY, real::PAGER_OBJECT_QUERY),
    (CLEAN, real::PAGER_OBJECT_CLEAN),
    (EVICT, real::PAGER_OBJECT_EVICT),
    (WORD_WAIT, real::ADDRESS_SPACE_WORD_WAIT),
    (WORD_WAKE, real::ADDRESS_SPACE_WORD_WAKE),
    (MO_INFO, real::MEMORY_INFO),
    (IRQ_GET, real::INTERRUPT_CONTROL_GET),
    (IRQ_ACK, real::INTERRUPT_HANDLER_ACK),
    (IRQ_SET_EC, real::INTERRUPT_HANDLER_SET_EVENTCOUNT),
    (IRQ_CLEAR, real::INTERRUPT_HANDLER_CLEAR),
    (MSI_ALLOC, real::INTERRUPT_CONTROL_MSI_ALLOC),
    (ITS_SETUP, real::INTERRUPT_CONTROL_ITS_SETUP),
    (JOB_CHILD, real::JOB_MAKE_CHILD),
    (JOB_CARVE, real::JOB_CARVE),
    (JOB_LEND, real::JOB_LEND),
    (JOB_TAKE_BACK, real::JOB_TAKE_BACK),
    (JOB_LIST_PIECES, real::JOB_LIST_PIECES),
    (JOB_GIVE_DEVICE, real::JOB_GIVE_DEVICE),
    (JOB_SET_LIMIT, real::JOB_SET_LIMIT),
    (JOB_SET_SHARE, real::JOB_SET_SHARE),
    (JOB_SET_MEMORY_EP, real::JOB_SET_MEMORY_ENDPOINT),
    (JOB_STOP, real::JOB_STOP),
    (JOB_RESUME, real::JOB_RESUME),
    (JOB_END, real::JOB_END),
    (JOB_LIST_THREADS, real::JOB_LIST_THREADS),
    (JOB_LIST_CHILDREN, real::JOB_LIST_CHILDREN),
    (JOB_INFO, real::JOB_INFO),
    (JOB_DERIVE_MEMORY, real::JOB_DERIVE_MEMORY),
    (MEM_ANSWER, real::JOB_ANSWER),
    (JOB_OWNS, real::JOB_OWNS),
    (JOB_GIVE_ROOT, real::JOB_GIVE_ROOT),
];

// Every alias names a real call, and no trap number is listed twice.
const _: () = {
    let mut i = 0;
    while i < ALIASES.len() {
        assert!(kabi::is_call(ALIASES[i].1));
        let mut j = i + 1;
        while j < ALIASES.len() {
            assert!(ALIASES[i].0 != ALIASES[j].0);
            j += 1;
        }
        i += 1;
    }
};

/// The real call the trap number `num` is an alias of.
fn alias(num: u64) -> Option<u16> {
    ALIASES.iter().find(|&&(n, _)| n == num).map(|&(_, r)| r)
}

fn set_x0(t: Tcb, v: u64) {
    t.with(|b| b.ctx.x[0] = v);
}

/// Handles the trap for the running thread `t`, with what the entry
/// consumed in `cx`, its restart mark (module docs).
pub fn handle(t: Tcb, cx: &syscall::Cx) {
    LAST_DAIF.store(crate::sched::boot::daif(), Ordering::Relaxed);
    let (num, x0) = t.with(|b| (b.ctx.x[8], b.ctx.x[0]));
    match num {
        // The calls only tests make.
        END => {
            t.update(|s| s.flags = (s.flags | flag::DONE) & !flag::RESUMED);
            run::place(t);
        }
        REPORT => {
            if super::fuzz::on() {
                super::fuzz::report(t, x0, t.with(|b| b.ctx.x[1]));
            } else {
                super::report::push(this_core().index, t.0, x0);
            }
            set_x0(t, Ended::Done as u64);
        }
        SLEEP_UNTIL => sleep(t, x0),
        POOL_GIVE => syscall::long(t, vm::pool_give(t, x0, &mut syscall::budget())),
        POOL_INFO => vm::pool_info(t),
        SPI_PEND => irq::spi_pend(t, x0),
        MSI_WRITE => irq::msi_write(t, x0),
        ITS_TEST => irq::its_test(t, x0),
        PHYSICAL => vm::physical(t, x0, t.with(|b| b.ctx.x[1])),
        PANIC => panic!("forced by the test trap"),
        // The adapted aliases: the reply object in x6.
        REPLY => {
            super::status::dispatched(t, real::REPLY_REPLY);
            let _ = ipc::reply(t, &Args::of(t));
            super::status::made(t);
        }
        // And a capability's full-depth address, where the real calls name
        // a slot as a CNode invocation.
        REVOKE | DELETE => {
            let revoke = num == REVOKE;
            super::status::dispatched(
                t,
                if revoke {
                    real::CNODE_REVOKE
                } else {
                    real::CNODE_DELETE
                },
            );
            match ipc::lookup(t, x0) {
                Ok((slot, _)) if revoke => cnode::revoke_slot(t, slot),
                Ok((slot, _)) => cnode::delete_slot(t, slot),
                Err(s) => crate::ipc::endpoint::set_status(t, s),
            }
            super::status::made(t);
        }
        _ => match alias(num) {
            Some(n) => {
                // A dead alias would leave the program's first argument in
                // x0 to read as a status.
                let known = syscall::run(t, n, cx);
                assert!(
                    known,
                    "trap {num} names call {n:#06x}, which `syscall::run` doesn't dispatch"
                );
            }
            None => set_x0(t, UNKNOWN_CALL),
        },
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
