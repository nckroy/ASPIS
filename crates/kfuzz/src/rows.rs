// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What the IDL can't say about each method, by hand: its [`Class`], how
//! often to call it, what it makes, and the [`Role`] of each word that is a
//! plain number in the IDL. A `u64` may be a slot's address, an index, a
//! virtual address, a count or a time, and only a person knows which.
//!
//! **A new method needs a row.** `tests/table.rs` fails when a method has
//! none, when a row names no method, and when a number has no role. So a
//! chunk that adds a call has to say what it does before its tests pass.
//! Until then no program calls it.

use crate::pool::{DEVICE_IO, Seed, Window};
use crate::sandbox::{ARENA_BUDGET_US, MAX_STEP_INTERVAL, PERIOD_US, POOL_MCP, VICTIMS_BUDGET_US};
use crate::table::{Method, kind::*};

/// What a method can do to the fuzzer, and so who calls it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Class {
    /// Safe on any capability.
    Any,
    /// Works on the pool's objects, and could disturb one the fuzzer needs.
    Pool,
    /// Destroys objects or takes memory, CPU time or slots: safe because
    /// the pool names none of the fuzzer's own.
    Sandbox,
    /// Acts on a thread, an address space or a job that runs: victims only.
    Victim,
    /// Changes the whole machine, or can't be undone before the next boot.
    /// Only the supervisor calls it, and a program only in a way the kernel
    /// must refuse ([`crate::hostile`]).
    Global,
    /// No call yet.
    Unbuilt,
}

/// What a number is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    /// A number, usually from the first to the second.
    Range(u64, u64),
    /// Usually one of these.
    OneOf(&'static [u64]),
    /// Anything.
    Any,
    /// The address of an empty slot, which the call fills.
    Dest,
    /// The same, or 0 for none.
    MaybeDest,
    /// The address of the first of a run of empty slots, or 0 for none.
    MaybeRun,
    /// The index of an empty slot of the pool.
    Empty,
    /// The index of a slot of the pool that holds something.
    Full,
    /// As [`Role::Full`], of something the call takes away.
    Spare,
    /// The address of the pool CNode's capability.
    PoolCnode,
    /// A virtual address in one of these, a multiple of the second.
    Address(&'static [Window], u64),
    /// A page fetch's timeout, in counts.
    Timeout,
    /// The instructions between two steps. The decoder keeps it below
    /// [`MAX_STEP_INTERVAL`], whoever wrote it.
    Interval,
    /// What `cnode/mint` and `mutate` add: a badge, or a CNode's guard.
    Data,
    /// The pages or the piece that `unit` says.
    Amount,
    /// A slot: usually this seed, the one the call can work with
    /// (`thread/set_ipc_buffer`'s memory is the victims' data's).
    Usually(Seed),
}

/// What a call leaves in the pool.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Makes {
    Nothing,
    /// A capability of this kind, at its destination.
    One(u16),
    /// As many objects as it was asked for, of the kind it was asked for.
    Asked,
    /// A capability of its source's kind.
    Copy,
    /// A run of these, then a run of those.
    Runs(&'static [u16]),
}

/// One method's row.
#[derive(Clone, Copy, Debug)]
pub struct Row {
    /// The interface's number.
    pub interface: u16,
    pub name: &'static str,
    pub class: Class,
    /// How often to call it, against the others' weights.
    pub weight: u8,
    /// Whether it ends so much that it belongs late in a program.
    pub late: bool,
    pub makes: Makes,
    /// The role of each number, by its word's name, or by its field's name
    /// in the value the method takes in the IPC buffer.
    pub roles: &'static [(&'static str, Role)],
}

impl Row {
    const fn makes(mut self, m: Makes) -> Row {
        self.makes = m;
        self
    }

    const fn late(mut self) -> Row {
        self.late = true;
        self
    }

    /// The role of the number called `name`.
    pub fn role(&self, name: &str) -> Option<Role> {
        self.roles.iter().find(|(n, _)| *n == name).map(|(_, r)| *r)
    }
}

const fn row(
    interface: u16,
    name: &'static str,
    class: Class,
    weight: u8,
    roles: &'static [(&'static str, Role)],
) -> Row {
    Row {
        interface,
        name,
        class,
        weight,
        late: false,
        makes: Makes::Nothing,
        roles,
    }
}

/// `m`'s row: the one at its place, as `tests/table.rs` checks, so that
/// finding it takes no search.
pub fn of(m: &Method) -> Option<&'static Row> {
    ROWS.get(m.place as usize)
        .filter(|r| r.interface == m.interface && r.name == m.name)
}

/// `m`'s class. A method with no row is the supervisor's to leave alone:
/// [`Class::Unbuilt`], which no program calls.
pub fn class(m: &Method) -> Class {
    of(m).map_or(Class::Unbuilt, |r| r.class)
}

use Class::{Any as Free, Global, Pool, Sandbox, Victim};
use Role::*;

const PAGE: u64 = 4096;
/// An offset in an object, in pages, and a length.
const OFFSET: (&str, Role) = ("offset", Range(0, 15));
const PAGES: (&str, Role) = ("pages", Range(1, 8));
/// Page addresses a device may use, few enough that one program's calls meet
/// there, in three translation tables, and the two just out of range.
const IO_ADDRESS: (&str, Role) = (
    "io_address",
    OneOf(&[
        1 << 20,
        (1 << 20) + PAGE,
        (1 << 20) + 4 * PAGE,
        (1 << 21) - PAGE,
        DEVICE_IO,
        (1 << 48) - PAGE,
        (1 << 20) - PAGE,
        1 << 48,
    ]),
);
/// A PCIe requester on segment 0.
const REQUESTER: Role = Range(0, 0xffff);
/// A CNode call's depth, for the pool.
const DEPTH: Role = OneOf(&[crate::pool::RADIX as u64]);
const DEST: (&str, Role) = ("destination", Dest);
/// Where to look in a victim.
/// The alignment of a word wait's and a word wake's address: the start of
/// the executors' shared window, so that one executor's wait can meet
/// another's wake, which are rare enough in one program as it is.
const MEET: u64 = crate::pool::WINDOW_BYTES;

const LOOK: Role = Address(&[Window::Data, Window::Code, Window::Paged], 1);
/// Budgets and periods, in microseconds, that fit the arena's job's share
/// and some that don't.
const BUDGET: Role = OneOf(&[10, 20, 50, ARENA_BUDGET_US / 2, ARENA_BUDGET_US, PERIOD_US]);
const PERIOD: Role = OneOf(&[PERIOD_US, PERIOD_US, 2 * PERIOD_US, 100 * PERIOD_US]);
/// A job's limit, in pages.
const LIMIT: Role = Range(16, 512);
/// A pager's key and other opaque words.
const KEY: Role = Any;

/// The rows, in the table's order.
pub static ROWS: &[Row] = &[
    row(ENDPOINT, "send", Pool, 2, &[]),
    row(ENDPOINT, "nb_send", Pool, 3, &[]),
    row(ENDPOINT, "call", Pool, 2, &[]),
    row(ENDPOINT, "recv", Pool, 2, &[]),
    row(ENDPOINT, "reply_recv", Pool, 2, &[]),
    row(ENDPOINT, "cancel_badged_sends", Pool, 2, &[]),
    row(ENDPOINT, "set_calls_only", Pool, 1, &[]),
    row(ENDPOINT, "calls_only", Free, 1, &[]),
    row(REPLY, "reply", Pool, 2, &[]),
    row(
        WAIT_SET,
        "add",
        Pool,
        3,
        &[("entry", Range(0, 7)), ("target", Range(0, 4))],
    ),
    row(WAIT_SET, "remove", Pool, 2, &[("entry", Range(0, 7))]),
    row(WAIT_SET, "wait", Pool, 2, &[]),
    row(EVENTCOUNT, "advance", Pool, 4, &[]),
    // A far target makes the call wait out its deadline.
    row(
        EVENTCOUNT,
        "wait",
        Pool,
        3,
        &[("target", OneOf(&[0, 1, 2, 4, 1 << 40, 1 << 40]))],
    ),
    row(EVENTCOUNT, "read", Free, 2, &[]),
    row(THREAD, "cancel", Victim, 2, &[]),
    row(THREAD, "bind_eventcount", Victim, 2, &[]),
    row(THREAD, "unbind_eventcount", Victim, 2, &[]),
    row(
        THREAD,
        "set_ipc_buffer",
        Victim,
        2,
        &[
            ("memory", Usually(Seed::MemoryTouched)),
            ("address", Address(&[Window::Data], PAGE)),
        ],
    ),
    row(THREAD, "yield", Free, 1, &[]),
    row(THREAD, "configure_space", Victim, 1, &[]),
    row(THREAD, "set_endpoint", Victim, 2, &[]),
    row(
        THREAD,
        "set_priority",
        Victim,
        2,
        &[("priority", Range(0, POOL_MCP as u64))],
    ),
    row(
        THREAD,
        "set_mcp",
        Victim,
        1,
        &[("mcp", Range(POOL_MCP as u64 - 10, POOL_MCP as u64))],
    ),
    row(THREAD, "bind_context", Victim, 2, &[]),
    row(THREAD, "unbind_context", Victim, 2, &[]),
    row(THREAD, "suspend", Victim, 2, &[]),
    row(THREAD, "resume", Victim, 4, &[]),
    row(THREAD, "read_registers", Free, 2, &[]),
    row(
        THREAD,
        "write_registers",
        Victim,
        2,
        &[
            ("x", Any),
            ("sp", Address(&[Window::Data], 16)),
            ("pc", Address(&[Window::Code], 4)),
            // The four condition flags, which are all it takes.
            ("spsr", OneOf(&[0, 1 << 28, 1 << 29, 1 << 30, 1 << 31])),
            ("tpidr", Address(&[Window::Data], 16)),
        ],
    ),
    row(THREAD, "read_state", Free, 2, &[]),
    row(THREAD, "read_fp_registers", Free, 1, &[]),
    row(
        THREAD,
        "write_fp_registers",
        Victim,
        1,
        &[
            ("v", Any),
            ("fpsr", OneOf(&[0, 0x1f, 1 << 27])),
            ("fpcr", OneOf(&[0, 1 << 22, 1 << 24])),
        ],
    ),
    row(THREAD, "read_debug", Free, 2, &[]),
    row(
        THREAD,
        "set_breakpoint",
        Victim,
        2,
        &[
            ("number", Range(0, 5)),
            ("address", Address(&[Window::Code], 4)),
        ],
    ),
    row(
        THREAD,
        "set_watchpoint",
        Victim,
        2,
        &[
            ("number", Range(0, 3)),
            ("address", Address(&[Window::Data], 8)),
            ("size", OneOf(&[1, 2, 4, 8])),
        ],
    ),
    row(
        THREAD,
        "unset_breakpoint",
        Victim,
        2,
        &[("number", Range(0, 5))],
    ),
    row(
        THREAD,
        "configure_single_stepping",
        Victim,
        2,
        &[("instructions", Interval)],
    ),
    row(SCHED_CONTEXT, "bind", Sandbox, 2, &[]),
    row(SCHED_CONTEXT, "unbind", Sandbox, 2, &[]),
    row(SCHED_CONTEXT, "unbind_object", Sandbox, 1, &[]),
    row(SCHED_CONTEXT, "consumed", Free, 2, &[]),
    row(
        SCHED_CONTROL,
        "configure",
        Sandbox,
        3,
        &[
            ("budget", BUDGET),
            ("period", PERIOD),
            ("extra_refills", Range(0, 4)),
            ("badge", Range(0, 1000)),
            ("flags", Range(0, 0)),
        ],
    ),
    row(
        CNODE,
        "revoke",
        Sandbox,
        1,
        &[("index", Spare), ("depth", DEPTH)],
    )
    .late(),
    row(
        CNODE,
        "delete",
        Sandbox,
        3,
        &[("index", Spare), ("depth", DEPTH)],
    ),
    row(
        CNODE,
        "copy",
        Sandbox,
        4,
        &[
            ("index", Empty),
            ("depth", DEPTH),
            ("source_cnode", PoolCnode),
            ("source_index", Full),
            ("source_depth", DEPTH),
        ],
    )
    .makes(Makes::Copy),
    row(
        CNODE,
        "mint",
        Sandbox,
        4,
        &[
            ("index", Empty),
            ("depth", DEPTH),
            ("source_cnode", PoolCnode),
            ("source_index", Full),
            ("source_depth", DEPTH),
            ("data", Data),
        ],
    )
    .makes(Makes::Copy),
    row(
        CNODE,
        "mutate",
        Sandbox,
        2,
        &[
            ("index", Empty),
            ("depth", DEPTH),
            ("source_cnode", PoolCnode),
            ("source_index", Spare),
            ("source_depth", DEPTH),
            ("data", Data),
        ],
    )
    .makes(Makes::Copy),
    row(
        CNODE,
        "move",
        Sandbox,
        3,
        &[
            ("index", Empty),
            ("depth", DEPTH),
            ("source_cnode", PoolCnode),
            ("source_index", Spare),
            ("source_depth", DEPTH),
        ],
    )
    .makes(Makes::Copy),
    row(
        CNODE,
        "identify",
        Free,
        3,
        &[("index", Full), ("depth", DEPTH)],
    ),
    row(
        CNODE,
        "copy_table",
        Sandbox,
        2,
        &[
            ("scratch_cnode", PoolCnode),
            ("scratch_index", Empty),
            ("scratch_depth", DEPTH),
            ("limit", Range(1 << crate::pool::CNODE_RADIX, 64)),
            // One CNode: the source's root.
            ("layout", Range(1, 1)),
            ("address", Range(0, 0)),
            ("depth", Range(0, 0)),
            ("radix", OneOf(&[crate::pool::CNODE_RADIX as u64])),
            ("guard_size", Range(0, 0)),
            ("guard", Range(0, 0)),
        ],
    ),
    // The generator writes a retype's words itself: the size goes by the
    // type.
    row(
        UNTYPED,
        "retype",
        Sandbox,
        16,
        &[
            ("size_bits", Range(0, 12)),
            ("node_index", Range(0, 0)),
            ("node_depth", Range(0, 0)),
            ("offset", Empty),
            ("count", Range(1, 4)),
        ],
    )
    .makes(Makes::Asked),
    row(
        UNTYPED,
        "make_memory",
        Sandbox,
        3,
        &[("pages", Range(1, 16)), DEST],
    )
    .makes(Makes::One(MEMORY)),
    row(
        UNTYPED,
        "make_pager",
        Sandbox,
        2,
        &[("pages", Range(1, 16)), ("fetch_timeout", Timeout), DEST],
    )
    .makes(Makes::One(PAGER_OBJECT)),
    row(
        UNTYPED,
        "make_device_memory",
        Global,
        0,
        &[("size_bits", Range(12, 12)), DEST],
    ),
    row(
        ADDRESS_SPACE,
        "unmap",
        Victim,
        2,
        &[
            (
                "address",
                Address(&[Window::Data, Window::Paged, Window::Hole], PAGE),
            ),
            PAGES,
        ],
    ),
    row(
        ADDRESS_SPACE,
        "list",
        Sandbox,
        2,
        &[("cursor", Range(0, 0)), ("destination", MaybeDest)],
    )
    .makes(Makes::One(MEMORY)),
    row(
        ADDRESS_SPACE,
        "word_wait",
        Pool,
        2,
        &[
            ("address", Address(&[Window::Own], MEET)),
            ("size", OneOf(&[4, 8])),
            ("expected", Range(0, 0)),
        ],
    ),
    row(
        ADDRESS_SPACE,
        "word_wake",
        Free,
        2,
        &[
            ("address", Address(&[Window::Own], MEET)),
            ("count", Range(0, 4)),
        ],
    ),
    row(
        ADDRESS_SPACE,
        "read_memory",
        Free,
        3,
        &[("address", LOOK), ("length", Range(1, 512))],
    ),
    row(
        ADDRESS_SPACE,
        "write_memory",
        Victim,
        2,
        &[("address", LOOK), ("data", Any)],
    ),
    row(
        MEMORY,
        "map",
        Victim,
        4,
        &[
            ("address", Address(&[Window::Hole], PAGE)),
            ("offset", Range(0, 3)),
            PAGES,
            // Read, read and write, read and execute.
            ("rights", OneOf(&[1, 3, 3, 5])),
            ("fetch_timeout", Timeout),
        ],
    ),
    row(
        MEMORY,
        "clone",
        Sandbox,
        3,
        &[("offset", Range(0, 3)), PAGES, DEST],
    )
    .makes(Makes::One(MEMORY)),
    row(MEMORY, "decommit", Sandbox, 3, &[OFFSET, PAGES]),
    row(MEMORY, "info", Free, 2, &[]),
    row(PAGER_OBJECT, "derive", Sandbox, 2, &[DEST]).makes(Makes::One(MEMORY)),
    row(
        PAGER_OBJECT,
        "supply",
        Pool,
        2,
        &[OFFSET, PAGES, ("source", Address(&[Window::Own], PAGE))],
    ),
    row(
        PAGER_OBJECT,
        "fail",
        Pool,
        2,
        &[
            OFFSET,
            PAGES,
            ("key_w0", KEY),
            ("key_w1", KEY),
            ("key_w2", KEY),
            ("key_w3", KEY),
            ("key_w4", KEY),
        ],
    ),
    row(PAGER_OBJECT, "read_ahead", Pool, 2, &[OFFSET, PAGES]),
    row(PAGER_OBJECT, "query", Pool, 2, &[OFFSET, PAGES]),
    row(PAGER_OBJECT, "clean", Pool, 2, &[OFFSET, PAGES]),
    row(PAGER_OBJECT, "evict", Pool, 2, &[OFFSET, PAGES]),
    row(PAGER_OBJECT, "info", Free, 1, &[]),
    row(JOB, "make_child", Sandbox, 2, &[DEST, ("limit", LIMIT)]).makes(Makes::One(JOB)),
    row(JOB, "carve", Sandbox, 2, &[("amount", Amount), DEST]).makes(Makes::One(UNTYPED)),
    row(JOB, "lend", Sandbox, 1, &[("amount", Amount), DEST]).makes(Makes::One(UNTYPED)),
    row(JOB, "take_back", Sandbox, 1, &[("amount", Range(0, 32))]),
    row(JOB, "list_pieces", Free, 1, &[("cursor", Range(0, 0))]),
    row(JOB, "give_device", Global, 0, &[DEST]),
    row(JOB, "set_limit", Sandbox, 2, &[("limit", LIMIT)]),
    row(
        JOB,
        "set_share",
        Sandbox,
        2,
        &[
            ("core", Range(0, 3)),
            (
                "budget",
                // 0 with a period of 0 takes a share away.
                OneOf(&[0, 10, 50, ARENA_BUDGET_US / 2, VICTIMS_BUDGET_US]),
            ),
            ("period", OneOf(&[0, PERIOD_US, PERIOD_US, 2 * PERIOD_US])),
        ],
    ),
    row(JOB, "set_memory_endpoint", Sandbox, 2, &[]),
    row(JOB, "stop", Victim, 1, &[]).late(),
    row(JOB, "resume", Victim, 2, &[]),
    row(JOB, "end", Victim, 1, &[]).late(),
    row(
        JOB,
        "list_threads",
        Sandbox,
        2,
        &[
            ("cursor", Range(0, 0)),
            ("threads", MaybeRun),
            ("spaces", MaybeRun),
            ("path", Range(0, 3)),
        ],
    )
    .makes(Makes::Runs(&[THREAD, ADDRESS_SPACE])),
    row(
        JOB,
        "list_children",
        Sandbox,
        2,
        &[
            ("cursor", Range(0, 0)),
            ("children", MaybeRun),
            ("path", Range(0, 3)),
        ],
    )
    .makes(Makes::Runs(&[JOB])),
    row(JOB, "info", Free, 2, &[]),
    row(JOB, "derive_memory", Sandbox, 2, &[DEST]).makes(Makes::One(JOB_MEMORY)),
    row(JOB, "answer", Sandbox, 1, &[("sequence", Range(0, 8))]),
    row(JOB, "owns", Free, 2, &[]),
    row(JOB, "give_root", Global, 0, &[]),
    row(JOB, "lend_memory", Sandbox, 1, &[("amount", Amount), DEST]).makes(Makes::One(UNTYPED)),
    row(
        INTERRUPT_CONTROL,
        "get",
        Global,
        0,
        &[("intid", Range(32, 1019)), ("mode", Range(0, 1)), DEST],
    ),
    row(
        INTERRUPT_CONTROL,
        "msi_alloc",
        Global,
        0,
        &[
            ("requester", Range(0, 0xffff)),
            ("count", Range(1 << 32, 1 << 32 | 64)),
            DEST,
        ],
    ),
    row(INTERRUPT_CONTROL, "its_setup", Global, 0, &[]),
    row(INTERRUPT_HANDLER, "ack", Pool, 2, &[]),
    row(INTERRUPT_HANDLER, "set_eventcount", Pool, 2, &[]),
    row(INTERRUPT_HANDLER, "clear", Pool, 1, &[]),
    // With no position to read after, `after` must be 0, and with one, few
    // positions start a record: 0 always does or lies before the oldest.
    // So a third of the reads can work, and the rest name a place inside a
    // record, one the ring may have dropped, and ones past the head.
    row(
        LOG_RING,
        "read",
        Free,
        2,
        &[
            (
                "after",
                OneOf(&[0, 0, 0, 8, 64, 100, 1 << 12, 1 << 40, u64::MAX]),
            ),
            ("offset", Range(0, 64)),
        ],
    ),
    // A count the ring has passed returns at once; the others wait.
    row(
        LOG_RING,
        "wait",
        Pool,
        1,
        &[("count", OneOf(&[0, 1, 8, 1 << 12, u64::MAX]))],
    ),
    // One level in six is the kernel's own, and a text's control character
    // is refused (`crate::fill`). What the badge's limit lets through is
    // the pool's writer's (`Seed::LogRing`).
    row(LOG_RING, "write", Free, 2, &[]),
    // Its states only go forward, for the whole machine.
    row(BOOT_FRAMEBUFFER, "claim", Global, 0, &[]),
    row(BOOT_FRAMEBUFFER, "retire", Global, 0, &[]),
    row(BOOT_FRAMEBUFFER, "state", Free, 1, &[]),
    row(BOOT_FRAMEBUFFER, "info", Free, 1, &[]),
    row(
        DEVICE_MEMORY,
        "map",
        Global,
        0,
        &[
            ("address", Address(&[Window::Hole], PAGE)),
            ("offset", Range(0, 0)),
            ("pages", Range(1, 1)),
            ("rights", OneOf(&[1, 3])),
            ("fetch_timeout", Timeout),
        ],
    ),
    row(JOB_MEMORY, "lend", Sandbox, 1, &[("amount", Amount), DEST]).makes(Makes::One(UNTYPED)),
    row(
        JOB_MEMORY,
        "lend_memory",
        Sandbox,
        1,
        &[("amount", Amount), DEST],
    )
    .makes(Makes::One(UNTYPED)),
    row(
        JOB_MEMORY,
        "take_back",
        Sandbox,
        1,
        &[("amount", Range(0, 32))],
    ),
    row(
        JOB_MEMORY,
        "list_pieces",
        Free,
        1,
        &[("cursor", Range(0, 0))],
    ),
    row(JOB_MEMORY, "info", Free, 2, &[]),
    row(
        JOB_MEMORY,
        "answer",
        Sandbox,
        1,
        &[("sequence", Range(0, 8))],
    ),
    row(JOB_MEMORY, "give_root", Global, 0, &[]),
    row(CLOCK, "now", Free, 1, &[]),
    row(CLOCK, "frequency", Free, 1, &[]),
    row(CLOCK, "to_counts", Free, 1, &[("nanoseconds", Any)]),
    row(CLOCK, "to_nanos", Free, 1, &[("counts", Any)]),
    row(CLOCK, "deadline_after", Free, 1, &[("nanoseconds", Any)]),
    // Device control's three calls, for the supervisor, then the pool's
    // device's, which no real device is behind (`Seed::Device`).
    row(DEVICE, "setup", Global, 0, &[]),
    row(
        DEVICE,
        "make_device",
        Global,
        0,
        &[("requester", REQUESTER), ("bits", Range(13, 21)), DEST],
    ),
    row(
        DEVICE,
        "narrow",
        Global,
        0,
        &[("first", REQUESTER), ("last", REQUESTER), DEST],
    ),
    row(DEVICE, "info", Free, 2, &[]),
    row(
        DEVICE,
        "map",
        Pool,
        3,
        &[IO_ADDRESS, OFFSET, ("pages", Range(1, 4))],
    ),
    row(DEVICE, "unmap", Pool, 2, &[IO_ADDRESS]),
    row(DEVICE, "resolve", Free, 1, &[IO_ADDRESS]),
    row(DEVICE, "faults", Free, 1, &[]),
    // A few vectors, on core 0 or cores 0 and 1. Through GICv2m they are the
    // program's until its pool goes; through the ITS the supervisor's own
    // request came first, so the device's table is made and it is busy.
    row(
        DEVICE,
        "msi_alloc",
        Sandbox,
        2,
        &[
            (
                "count",
                OneOf(&[1 << 32 | 1, 1 << 32 | 2, 3 << 32 | 1, 3 << 32 | 3, 3 << 32]),
            ),
            DEST,
        ],
    )
    .makes(Makes::One(INTERRUPT_HANDLER)),
    // Power control, which nobody here has: called on wrong objects alone.
    row(POWER, "system_off", Global, 0, &[("reason", Any)]),
    row(POWER, "system_reset", Global, 0, &[("reason", Any)]),
];

/// Whether the supervisor makes this method's calls itself when a program
/// gives it one, with the root job's memory: a lend's pool is always the
/// root job's, so no executor's lend can succeed (`aspis.kernel.job`).
pub fn is_lending(m: &Method) -> bool {
    matches!(m.interface, JOB | JOB_MEMORY)
        && matches!(m.name, "lend" | "lend_memory" | "take_back")
}

const _: () = assert!(MAX_STEP_INTERVAL.is_power_of_two());
