// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Makes thousands of copies of its session with the memory server, and then
//! calls it from two threads as fast as it can. The first messages carry
//! large memory objects, of which the server has the last capability. The
//! server ends the job's sessions, and with them every copy. The kernel's
//! requests for the job are served as before.
//!
//! `copier` is the same, with a thread that copies its copies all the time,
//! and it begins with sessions that it closes.

use core::sync::atomic::{AtomicU64, Ordering::Relaxed};

use aspis_interfaces::aspis::memory::v1::{self as memory, methods::info};
use aspis_rt::exit;
use aspis_rt::handoff::Handoff;
use aspis_rt::interfaces::cnode::v1::{self as cnode, plain::SlotName, types::Kind};
use aspis_rt::kernel::CNode;
use aspis_rt::slots::CSlot;
use aspis_rt::untyped::Object;
use aspis_session::{Caller, Kernel, Rt, Session as Channel};
use idl_rt::kernel::Slot;
use idl_rt::view::Unknown;

use super::{FLOOR, copier};
use crate::lent::{self, ONE, Session, Threads, by};
use crate::waits::{Waits, now_us};
use crate::{Process, opts, touch};

/// The size of the copies' CNode, as a power of two: the most copies.
const NODE_BITS: u8 = 13;
/// How many copies there are to be, how many places the threads took to
/// make them, and how many are there.
static COPIES: AtomicU64 = AtomicU64::new(0);
static TAKEN: AtomicU64 = AtomicU64::new(0);
static THERE: AtomicU64 = AtomicU64::new(0);
/// The large objects, and the pages of each.
const LARGE: usize = 4;
const LARGE_PAGES: u64 = 64;
/// The pages that it may need besides those that it counts, less than its
/// floor, so that it borrows in the end.
const SPARE: u64 = 40;

/// How many calls were made.
static CALLS: AtomicU64 = AtomicU64::new(0);
/// The address of the copies' CNode.
static NODE: AtomicU64 = AtomicU64::new(0);
/// How long the copying goes on, and when it began.
static COPY_US: AtomicU64 = AtomicU64::new(0);
static COPIED: AtomicU64 = AtomicU64::new(0);
static OBJECTS: [Handoff<CSlot>; LARGE] = [const { Handoff::new() }; LARGE];

/// The place of a copy, for a call on the process's own table.
fn place(n: u64) -> SlotName {
    SlotName {
        cnode: NODE.load(Relaxed),
        index: n,
        depth: NODE_BITS,
    }
}

fn node() -> CNode {
    CNode::from(Slot(NODE.load(Relaxed)))
}

fn copy(n: u64, from: SlotName) -> bool {
    let all = cnode::types::Rights(aspis_call::port::ALL_RIGHTS.bits());
    cnode::Calls::copy(&node(), n, NODE_BITS, from, all).is_ok()
}

/// Puts `count` copies of a session in the places from `first` on.
pub fn copy_all(first: u64, count: u64, session: &CSlot) {
    for n in first..first + count {
        assert!(copy(n, session.name()), "no copy {n}");
    }
}

/// Makes the copies, with the other threads. All have more processor time
/// than one.
fn fill(session: &Session) {
    let copies = COPIES.load(Relaxed);
    let own = session.session.name();
    for _ in 0..copies {
        let n = TAKEN.fetch_add(1, Relaxed);
        if n >= copies {
            break;
        }
        assert!(copy(n, own), "no copy {n}");
        THERE.fetch_add(1, Relaxed);
    }
    lent::wait_until("the last copies", || THERE.load(Relaxed) == copies);
}

/// Whether nothing is in every `step`-th place.
fn is_empty(step: usize) -> bool {
    (0..COPIES.load(Relaxed))
        .step_by(step)
        .all(|n| cnode::Calls::identify(&node(), n, NODE_BITS).is_ok_and(|r| r.kind == Kind::NONE))
}

/// Calls until the session is gone, and not for good.
fn floods(n: u64, caller: &Caller<'_, Rt>, session: &Session) {
    let s = session.session;
    fill(session);
    if n == 0 {
        for o in OBJECTS.iter().filter_map(Handoff::take) {
            // Whoever has the other capability is the server.
            let _ = caller
                .kernel
                .send(s, b"flood", &[Some(o), None, None], Some(by()));
            caller.space.discard(&caller.kernel, o);
        }
    }
    let mut channel: Channel<'_, Rt> = Channel::borrowed(caller, s, memory::MINOR);
    channel.set_auto_retries(0);
    let mut client = memory::Client { channel };
    for _ in 0..1_000_000 {
        if caller.kernel.identify(s).is_none() {
            return;
        }
        let unknown_ = Unknown::default();
        let _ = client.info(&opts(), info::Request { unknown_ });
        CALLS.fetch_add(1, Relaxed);
    }
}

/// Puts a copy of the next one's in one place after the other, for as long
/// as it may. So the copies of copies get ever deeper.
fn copies(_: u64, _: &Caller<'_, Rt>, session: &Session) {
    fill(session);
    let copies = COPIES.load(Relaxed);
    let end = now_us() + COPY_US.load(Relaxed);
    for n in 0..u64::MAX {
        if now_us() >= end {
            break;
        }
        let to = n % copies;
        let _ = cnode::Calls::delete(&node(), to, NODE_BITS);
        if copy(to, place((to + 1) % copies)) {
            COPIED.fetch_add(1, Relaxed);
        }
    }
    COPY_US.store(0, Relaxed);
}

/// `CORE`: where its share is. `COPIES`: how many. `COPY_MS`: how long a
/// thread copies them again, or 0.
pub fn run(p: &mut Process<'_, '_>) -> ! {
    let (core, copy_ms) = (p.number("CORE") as u16, p.number("COPY_MS"));
    let session = Session::of(p);
    let node = p.make(Object::CNode(NODE_BITS));
    NODE.store(node.address, Relaxed);
    let count = p.number("COPIES");
    assert!(count <= 1 << NODE_BITS);
    COPIES.store(count, Relaxed);
    if copy_ms > 0 {
        copier::closes(p, &session);
        // The next copies take the first places again.
        let used = 0..copier::SESSIONS * copier::COPIES;
        used.for_each(|n| _ = cnode::Calls::delete(&self::node(), n, NODE_BITS));
    }
    for to in &OBJECTS {
        let o = p.memory(LARGE_PAGES);
        let there = p.map(o, LARGE_PAGES);
        touch(&there, 0..LARGE_PAGES);
        let _ = there.unmap();
        assert!(to.put(o).is_ok());
    }
    // What it is owed once the server has let go of the large objects: the
    // rest of its reservation, and its floor. A few of those pages are for
    // the threads' stacks and for tables.
    let has = match session.memory(p.caller).info(by()) {
        Ok(i) => i,
        Err(e) => panic!("info: {e:?}"),
    };
    let used = (has.reserved + has.borrowed).saturating_sub(has.free);
    let kept = used.saturating_sub(LARGE as u64 * LARGE_PAGES) + SPARE;
    let owed = (has.reserved + FLOOR).saturating_sub(kept);
    let two = Threads {
        count: 2,
        core,
        // The highest that an entry's threads may call at.
        priority: 190,
        ..ONE
    };
    if copy_ms > 0 {
        COPY_US.store(copy_ms * 1_000, Relaxed);
        lent::start(p, session, Threads { core, ..ONE }, copies);
    }
    lent::start(p, session, two, floods);
    fill(&session);
    let began = now_us();
    say!(p, "has {count} copies of its session");
    lent::wait_until("the flood", || CALLS.load(Relaxed) > 8);
    p.ready();

    let kernel = p.caller.kernel;
    lent::wait_until("the end of its session", || {
        kernel.identify(session.session).is_none()
    });
    let over = now_us();
    let ms = (over - began) / 1_000;
    let calls = CALLS.load(Relaxed);
    say!(p, "lost its session after {calls} calls, and {ms} ms");
    lent::wait_until("the end of its copies", || is_empty(256) && is_empty(1));
    let ms = (now_us() - over) / 1_000;
    let copied = COPIED.load(Relaxed);
    say!(p, "lost every copy {ms} ms later, after {copied} more");

    // Its page faults are served as before, whatever the others have taken.
    let there = p.pages(owed);
    let waits = Waits::new();
    waits.touch(&there, 0..owed);
    say!(p, "still borrows: {owed} pages more, {waits}");
    waits.check();
    lent::wait_until("the end of the copying", || COPY_US.load(Relaxed) == 0);
    exit::exit(0)
}
