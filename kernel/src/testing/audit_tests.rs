// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The audit finds what it checks for ([`super::audit`]; C71): each test
//! makes a few objects, breaks one record of theirs by hand, as a kernel
//! bug would leave it, expects the audit to fail with that check's name,
//! and puts the record back. The runner's own audit after the test then
//! shows that nothing else was left broken. `crate::smmu::device_tests` does
//! the same for devices, which need an SMMU that is set up.

use super::audit::{audit, full};
use super::catch;
use crate::cap::testkit::{Scratch, base};
use crate::cap::{self, DirectSlots, boot as cboot, budget};
use crate::ipc::testkit::{
    badged, copy_with, ec_obj, endpoint_obj, epc, idle_thread, info, scratch, ws_obj,
};
use crate::ipc::{endpoint, eventcount};
use crate::job::{KJobs, ops};
use crate::sched::object::{Sc, flag, sc_flag};
use crate::sched::percore;
use crate::sched::testkit::{self, Spec, space, spawn_in};
use crate::testing::driver;
use crate::testing::user::Program;
use crate::vm::KStore;
use crate::vm::testkit::{self as vm, RW};
use kcap::SlotRef;
use kcap::cap::{Binding, Cap, THREAD_ANCHOR};
use kcap::preempt::{Always, Budget};
use kcap::rights::Rights;
use kcap::slot;
use kipc::Outcome;
use kmem::PAGE_SIZE;
use kmem::untyped::ObjectType;
use kvm::fault::Access;
use kvm::index::Entry;
use kvm::{Obj, PhysWords};

/// Expects `run` to fail the check `check`, saying `what`.
pub fn finds_with(run: fn(), check: &str, what: &str) {
    let m = catch::panics(run);
    let m = m.as_str();
    let named = m
        .strip_prefix("audit: ")
        .and_then(|m| m.strip_prefix(check))
        .is_some_and(|m| m.starts_with(": ") && m.contains(what));
    assert!(named, "\"{m}\" doesn't name {check}: {what}");
}

pub fn finds(check: &str, what: &str) {
    finds_with(audit, check, what);
}

/// Changes the slot's contents with `f` while `check` runs.
fn with_slot(s: SlotRef, f: impl FnOnce(&mut slot::Slot), check: impl FnOnce()) {
    let was = slot::read(&DirectSlots, s);
    let mut now = was;
    f(&mut now);
    slot::write(&mut DirectSlots, s, &now);
    check();
    slot::write(&mut DirectSlots, s, &was);
}

/// Changes a word of a record while `check` runs.
pub fn with_word(pa: u64, v: u64, check: impl FnOnce()) {
    let was = KStore.read(pa);
    assert_ne!(was, v, "the word at {pa:#x} is {v:#x} already");
    KStore.write(pa, v);
    check();
    KStore.write(pa, was);
}

/// The first two pages on the store's list of free pages. It frees two
/// first: the list is empty until something has.
fn free_pages(sc: &mut Scratch) -> [u64; 2] {
    let mo = vm::anonymous(sc, 2);
    for i in 0..2 {
        vm::page(mo, i);
    }
    cap::delete(mo);
    let mut pages = [0u64; 2];
    let mut n = 0;
    let root = kjob::Job(crate::vm::pool::root_job().0);
    let given = kjob::store::given(&KJobs, root);
    kjob::store::walk_with(&KJobs, root, given, |pa| {
        if let Some(p) = pages.get_mut(n) {
            *p = pa;
        }
        n += 1;
    })
    .expect("the store's list");
    assert!(n >= 2, "the store lists {n} pages");
    pages
}

crate::kernel_test!(the_audit_finds_a_broken_derivation_tree, {
    let mut sc = scratch(18);
    let (e, _) = endpoint_obj(&mut sc);
    let ro = copy_with(&mut sc, e, Rights::READ);
    let below = copy_with(&mut sc, ro, Rights::READ);
    let b = badged(&mut sc, e, 0xb1, Rights::ALL);
    let bb = copy_with(&mut sc, b, Rights::ALL);
    audit();

    // A back link to another slot, before it or after it.
    with_slot(below, |s| s.prev = Some(e), || finds("links", "holds"));
    with_slot(b, |s| s.prev = Some(bb), || finds("links", "holds"));
    // A capability in a list of its own that goes round, which no walk
    // from a list's head reaches.
    let alone = sc.take();
    with_slot(
        alone,
        |s| {
            s.cap = cap::cap(e);
            (s.prev, s.next) = (Some(alone), Some(alone));
        },
        || finds("links", "the lists reach"),
    );
    // Two levels down at once, with nothing deleted between.
    with_slot(
        below,
        |s| s.depth += 4,
        || finds("depths", "with barrier None"),
    );
    // A right its parent lacks, and another badge than its parent's.
    with_slot(
        below,
        |s| {
            if let Cap::Endpoint { rights, .. } = &mut s.cap {
                *rights = Rights::ALL;
            }
        },
        || finds("rights", "a right its parent lacks"),
    );
    with_slot(
        bb,
        |s| {
            if let Cap::Endpoint { badge, .. } = &mut s.cap {
                *badge = 0xb2;
            }
        },
        || finds("badge", "isn't its parent's"),
    );
    // The same of a log-ring capability (C19a).
    let ring = crate::cap::boot::root_slot(crate::cap::boot::LOG_RING);
    let writer = sc.take();
    cap::mint(
        ring,
        writer,
        Rights::WRITE,
        kcap::ops::MintData::Badge(0xb1),
    )
    .unwrap();
    let writers = copy_with(&mut sc, writer, Rights::ALL);
    audit();
    with_slot(
        writers,
        |s| {
            if let Cap::LogRing { badge, .. } = &mut s.cap {
                *badge = 0xb2;
            }
        },
        || finds("badge", "isn't its parent's"),
    );
    // Untyped memory that says it is free where its objects are, and an
    // object outside it.
    let ram = sc.ram;
    with_slot(
        ram,
        |s| s.cap = s.cap.with_watermark(0),
        || finds("derivation", "above the watermark"),
    );
    let other = cap::testkit::free_piece(false, 12);
    let outside = base(other);
    with_slot(
        b,
        |s| {
            if let Cap::Endpoint { ptr, .. } = &mut s.cap {
                *ptr = outside;
            }
        },
        || finds("derivation", "aren't related"),
    );
    sc.finish();
});

crate::kernel_test!(the_audit_finds_overlapping_objects, {
    let mut sc = scratch(18);
    let (e1, _) = endpoint_obj(&mut sc);
    let _between = ec_obj(&mut sc);
    let (e2, _) = endpoint_obj(&mut sc);
    let ut = sc.make(ObjectType::Untyped(12));
    audit();
    let to = |s: SlotRef, at: u64, what: &str| {
        with_slot(
            s,
            |s| {
                if let Cap::Endpoint { ptr, .. } = &mut s.cap {
                    *ptr = at;
                }
            },
            || finds("overlap", what),
        );
    };
    to(e2, base(e1), "is inside that of slot");
    // Inside untyped memory it wasn't made from, which the next retype of
    // that memory would hand out again.
    to(e2, base(ut), "not in its run");
    sc.finish();
});

crate::kernel_test!(the_audit_finds_misplaced_bindings_and_anchors, {
    let mut sc = scratch(18);
    let (es, _) = ec_obj(&mut sc);
    let (_, t) = idle_thread(&mut sc, 10);
    let cn = sc.make(ObjectType::CNode(3));
    let first = crate::ipc::testkit::slots_of(cn);
    for i in 0..8 {
        cap::copy(es, first.offset(i)).unwrap();
    }
    audit();
    with_slot(
        es,
        |s| {
            if let Cap::Eventcount { binding, .. } = &mut s.cap {
                *binding = Some(Binding::BoundEventcount);
            }
        },
        || finds("binding", "of CNode"),
    );
    with_word(t.0 + THREAD_ANCHOR, 0, || finds("anchor", "thread"));
    // A CNode's deletion, stopped with its last slots empty: one of them
    // full again would be freed full.
    loop {
        assert!(cap::delete_with(cn, &mut Budget::with_threshold(Always, 1)).is_err());
        match cap::cap(cn) {
            Cap::Zombie { n: 8, .. } => {}
            Cap::Zombie { .. } => break,
            c => panic!("no zombie: {c:x?}"),
        }
    }
    audit();
    let word = slot::Slot::unlinked(cap::cap(es), 0).encode()[0];
    with_word(first.offset(7).0, word, || finds("zombie", "full"));
    cap::delete(cn);
    sc.finish();
});

crate::kernel_test!(the_audit_finds_broken_scheduler_records, {
    let mut sc = scratch(21);
    let s = space(&mut sc);
    let u = spawn_in(&mut sc, s, Spec::of(Program::TrapAll));
    let v = spawn_in(&mut sc, s, Spec::of(Program::TrapAll));
    let (t, c) = (u.tcb, u.tcb.home().expect("its context"));
    assert!(t.has(flag::QUEUED));
    audit();

    // The context's holder, and its refills.
    let holder = c.header().holder;
    c.with(|h| h.holder = v.tcb.0);
    finds("donation", "");
    c.with(|h| h.holder = holder);
    let amount = c.refills(|r| core::mem::replace(&mut r.ring[r.st.head as usize].amount, 0));
    finds("refills", "context");
    c.refills(|r| r.ring[r.st.head as usize].amount = amount);

    // A queued thread that says it isn't, and one that may run and is in no
    // queue: it would never run again.
    t.set(flag::QUEUED, false);
    finds("scheduler", "a queued thread says otherwise");
    t.set(flag::QUEUED, true);
    let links = t.state().q;
    t.update(|s| s.q.prev = t.0);
    finds("scheduler", "run queue: Links");
    t.update(|s| s.q = links);
    crate::sched::run::dequeue(t);
    finds("scheduler", "may run, and no core knows it");
    crate::sched::run::enqueue_back(t);
    // A deadline and a release in no tree.
    v.tcb.set(flag::DEADLINE, true);
    finds("scheduler", "-1 deadlines");
    v.tcb.set(flag::DEADLINE, false);
    let flags = |c: Sc, f: u8| c.with(|h| h.flags ^= f);
    flags(c, sc_flag::RELEASE);
    finds("scheduler", "-1 contexts");
    flags(c, sc_flag::RELEASE);
    // A thread in its deadline tree that waits for nothing, and a context
    // its release tree that says it isn't, or is another core's.
    let far = crate::timer::now() + testkit::ms(60_000);
    let home = v.tcb.home().expect("its context");
    crate::sched::run::deadline_insert(v.tcb, far);
    finds("scheduler", "a thread in its deadline tree says otherwise");
    crate::sched::run::deadline_remove(v.tcb);
    crate::sched::run::dequeue(v.tcb);
    crate::sched::run::release_insert(home, crate::timer::now());
    audit();
    flags(home, sc_flag::RELEASE);
    finds("scheduler", "a context in its release tree says otherwise");
    flags(home, sc_flag::RELEASE);
    let core = home.header().core;
    home.with(|h| h.core = core + 1);
    finds("scheduler", "a context in its release tree says otherwise");
    home.with(|h| h.core = core);
    crate::sched::run::release_remove(home);
    crate::sched::run::enqueue_back(v.tcb);
    audit();
    // The counters only a bug moves.
    let stats = &mut percore::this_core().stats;
    stats.idle_with_work = 1;
    finds("scheduler", "idled with work left");
    stats.idle_with_work = 0;
    let most = core::mem::replace(&mut stats.batch_max, u64::from(ksched::BATCH_UNITS) + 1);
    finds("scheduler", "a batch past its bound");
    stats.batch_max = most;
    testkit::finish(sc);
});

// The audit checks the thread each other core runs. That core can't enter
// the kernel while this test holds the lock, so the thread stays current
// there.
crate::kernel_smp_test!(the_audit_finds_a_broken_running_thread, {
    fn always() -> bool {
        true
    }
    let me = percore::index();
    let other = (0..kirq::MAX_CORES).find(|&k| k != me && crate::smp::is_online(k));
    let Some(k) = other else {
        crate::uart::write("  (one core: skipped)\n");
        return;
    };
    let mut sc = scratch(21);
    let s = space(&mut sc);
    let u = spawn_in(&mut sc, s, Spec::of(Program::Spin).on(k));
    let (t, c) = (u.tcb, u.tcb.home().expect("its context"));
    assert!(
        driver::run_until_running(t, always, testkit::ms(5_000)),
        "the thread didn't run on core {k}"
    );
    audit();
    for f in [flag::QUEUED, flag::DEAD] {
        t.set(f, true);
        finds("scheduler", "its thread is dead, queued");
        t.set(f, false);
    }
    c.with(|h| h.core = me as u8);
    finds("scheduler", "it runs a thread on another core's context");
    c.with(|h| h.core = k as u8);
    audit();
    testkit::finish(sc);
});

crate::kernel_test!(the_audit_finds_broken_ipc_records, {
    let mut sc = scratch(18);
    let (e, ep) = endpoint_obj(&mut sc);
    let (_, ec) = ec_obj(&mut sc);
    let (_, set) = ws_obj(&mut sc, 8);
    let (_, sender) = idle_thread(&mut sc, 10);
    let (_, waiter) = idle_thread(&mut sc, 10);
    let blocked = endpoint::send(sender, epc(e), info(0, 8, 0), true, 0);
    assert_eq!(blocked, Ok(Outcome::Blocked));
    let far = crate::timer::now() + testkit::ms(60_000);
    let blocked = eventcount::wait(waiter, ec, Rights::ALL, 5, far);
    assert_eq!(blocked, Ok(Outcome::Blocked));
    audit();
    // A thread in its deadline tree that says it isn't.
    waiter.set(flag::DEADLINE, false);
    finds("scheduler", "a thread in its deadline tree says otherwise");
    waiter.set(flag::DEADLINE, true);
    // An endpoint that says its queued sender receives.
    let state = crate::ipc::object::ep_word::STATE;
    with_word(ep.ep.0 + state, 1, || finds("endpoints", "Queued"));
    // A count its waiter waits for, with no wake on its way.
    eventcount::set_count(ec, 5);
    finds("eventcounts", "LostWakeup");
    eventcount::set_count(ec, 0);
    // A wait set with a waiter that doesn't wait on it.
    let (at, bits) = crate::ipc::object::ws_of(set.0);
    let header = crate::ipc::object::ws_header(at, bits);
    with_word(
        header + crate::ipc::object::ws_word::WAITER,
        sender.0,
        || finds("eventcounts", "WaitSet"),
    );
    testkit::finish(sc);
});

crate::kernel_test!(the_audit_finds_broken_memory_records, {
    const VA: u64 = 0x0100_0000;
    let mut sc = scratch(20);
    let s = space(&mut sc);
    let mo = vm::anonymous(&mut sc, 2);
    vm::map(mo, s, VA, 0, 2, RW).unwrap();
    vm::fault_in(s, VA, Access::Write);
    let other = vm::anonymous(&mut sc, 1);
    let mine = vm::page(other, 0);
    audit();

    // A mapping record that moved from under its page table entry.
    let sp = vm::space_of(s);
    let (m, _) = kvm::space::containing(&KStore, sp, VA).expect("its record");
    with_word(m.0 + kvm::mapping::VA, VA + 16 * PAGE_SIZE, || {
        finds("spaces", "Stray")
    });
    // A count of resident pages that doesn't match the index.
    let o = Obj(base(mo));
    let was = kvm::object::read(&KStore, o).expect("made");
    let mut r = was;
    r.resident += 1;
    kvm::object::write(&mut KStore, o, &r);
    finds("memory objects", "Counts");
    kvm::object::write(&mut KStore, o, &was);
    // One frame in two objects, and one that isn't the store's.
    let root = kvm::object::index_root(&KStore, Obj(base(other)));
    let give = |to: u64| {
        let old = kvm::index::update(&mut KStore, &root, 0, |e| match e {
            Entry::Resident {
                dirty,
                accessed,
                pins,
                ..
            } => Entry::Resident {
                frame: to,
                dirty,
                accessed,
                pins,
            },
            e => e,
        });
        assert!(matches!(old, Some(Entry::Resident { .. })));
    };
    give(vm::frame(mo, 0).expect("resident"));
    finds("frames", "held twice");
    give(base(cap::testkit::free_piece(false, 12)));
    finds("frames", "lie in the store");
    // And one that is free too, on the store's list: the next fault would
    // give it to a second owner.
    give(free_pages(&mut sc)[0]);
    finds_with(full, "frames", "held twice");
    give(mine);

    // A share record that counts one entry too many: its frame would never
    // be freed.
    let sh = kvm::share::make(&mut KStore, mine, crate::vm::pool::root_job(), 2)
        .expect("a share record");
    let old = kvm::index::lookup(&KStore, &root, 0);
    let set = |e: Entry| {
        kvm::index::update(&mut KStore, &root, 0, |_| e).expect("its entry");
    };
    let count = |n: u64| {
        let o = Obj(base(other));
        let mut r = kvm::object::read(&KStore, o).expect("made");
        r.resident = n;
        kvm::object::write(&mut KStore, o, &r);
    };
    set(Entry::Shared(sh.0));
    count(0);
    finds("shares", "Share");
    set(old);
    count(1);
    // The record back, with no frame of its own to give.
    kvm::slab::give(&mut KStore, sh.0);

    // A thread in a word-wait bucket that waits on nothing.
    let (_, t) = idle_thread(&mut sc, 10);
    with_word(crate::vm::word::bucket(7), t.0, || {
        finds("word waits", "Words")
    });
    testkit::finish(sc);
});

crate::kernel_test!(the_audit_finds_broken_job_records, {
    let mut sc = scratch(20);
    let root = cboot::root_slot(cboot::ROOT_JOB);
    let (j, ut) = (sc.take(), sc.take());
    while ops::make_child(&cap::cap(root), sc.ram, j, 64, &mut budget()).is_err() {}
    let (sibling, _) = endpoint_obj(&mut sc);
    let giver = sc.make(ObjectType::Untyped(13));
    ops::carve(&cap::cap(root), &cap::cap(j), Some((giver, ut)), 0).expect("a piece");
    let job = ops::job_of(&cap::cap(j), ops::Need::Accounts).expect("a job");
    audit();

    // A free page that no list holds.
    let free = job.0 + kjob::object::FREE;
    with_word(free, KStore.read(free) + 1, || finds("jobs", ""));
    // A giver that isn't full: its memory would be handed out again.
    with_slot(
        giver,
        |s| s.cap = s.cap.with_watermark(PAGE_SIZE),
        || finds("piece", "isn't full"),
    );
    // A second child of the giver's: here the capability after its run,
    // made one of it.
    let inside = base(giver);
    with_slot(
        sibling,
        |s| {
            s.depth += 1;
            if let Cap::Endpoint { ptr, .. } = &mut s.cap {
                *ptr = inside;
            }
        },
        || finds("piece", "has another child"),
    );
    with_word(job.0 + kcap::cap::JOB_ANCHOR, 0, || finds("anchor", "job"));

    // The full audit's: an empty slot that isn't zero, and a list of the
    // store's that never ends.
    let empty = sc.take();
    with_word(empty.0 + 3 * 8, 1 << 48, || {
        finds_with(full, "links", "isn't zero")
    });
    let pages = free_pages(&mut sc);
    with_word(pages[0], pages[0], || finds_with(full, "frames", "Corrupt"));
    full();
    testkit::finish(sc);
});

crate::kernel_test!(the_audit_reads_every_slot_page_of_the_store, {
    // C19a: the store's header given a second slot page, a frame of the
    // test's, which a boot has only once it has given the store 129 boot
    // pieces.
    let mut sc = scratch(18);
    let page = base(sc.make(ObjectType::Frame4K));
    let header = crate::vm::pool::root_job().0 + kjob::object::STORE;
    let (second, slot_pages, untaken) = (header + 0x18, header + 0x38, header + 0xa0);
    with_word(second, page, || {
        // With no page counted, nothing reads it but the store's check.
        finds("jobs", "Store");
        with_word(slot_pages, 1, || {
            finds("frames", "lie in the store");
            // A capability in its last slot, in a list of its own that goes
            // round: only an audit that reads that slot finds it.
            let s = SlotRef(page).offset(127);
            let e = cap::cap(cboot::root_slot(cboot::ROOT_SELF));
            with_slot(
                s,
                |s| {
                    s.cap = e;
                    (s.prev, s.next) = (
                        Some(SlotRef(page).offset(127)),
                        Some(SlotRef(page).offset(127)),
                    );
                },
                || finds("links", "the lists reach"),
            );
        });
    });
    // Its counts: a page that no piece holds.
    with_word(untaken, KStore.read(untaken) + 1, || finds("jobs", "Store"));
    audit();
    testkit::finish(sc);
});
