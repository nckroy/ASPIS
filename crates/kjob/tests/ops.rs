// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Stop, resume and end as long operations (ADR 0058, rules 1 and 9;
//! kernel specification, "Ending a job" and "Suspending a thread"; K23).

mod common;

use common::{ROOT, World};
use kcap::SlotRef;
use kcap::cap::{Cap, ZombieKind};
use kcap::slot;
use kjob::accounts::{self, accounts as acc};
use kjob::object::{self, thread_stopped};
use kjob::op::{self, Want};
use kjob::piece::{self, Source};
use kjob::tree::{self, Which};
use kjob::{Error, Job, MAX_DEPTH, Unit, store};
use kmem::untyped::ObjectType;

/// A job A with a carved piece, a lent piece, threads, an object holding
/// frames, and a child B with its own thread and object.
struct Tree {
    a: Job,
    b: Job,
    ta: u64,
    tb: u64,
    ua: SlotRef,
}

fn tree(w: &World) -> Tree {
    let mut m = w.clone();
    let a = w.root_child(1000);
    accounts::carve_pages(&mut m, a, 20).expect("carve");
    let ua = w.piece(a, Source::Carve, 15).expect("a reserved piece");
    let ul = w.piece(a, Source::Lend, 14).expect("a lent piece");
    accounts::lend_pages(&mut m, ROOT, a, 10).expect("lend");
    let ta = w.thread(a, ua).expect("A's thread");
    w.object(a, ul, 6).expect("A's object");
    let b = w.child_from(a, ua, 100).expect("B");
    accounts::carve_pages(&mut m, b, 8).expect("carve into B");
    let ub = w.piece(b, Source::Lend, 13).expect("B's piece");
    let tb = w.thread(b, ub).expect("B's thread");
    w.object(b, ub, 5).expect("B's object");
    w.check();
    Tree { a, b, ta, tb, ua }
}

#[test]
fn nested_stops_and_resumes_set_the_or_of_the_marks() {
    let w = World::new();
    let t = tree(&w);
    w.run(t.b, Want::Stop, 100).expect("stop B");
    assert!(!thread_stopped(&w, t.ta) && thread_stopped(&w, t.tb));
    w.run(t.a, Want::Stop, 100).expect("stop A");
    assert!(thread_stopped(&w, t.ta) && thread_stopped(&w, t.tb));
    w.run(t.a, Want::Resume, 100).expect("resume A");
    // B is still stopped by its own mark.
    assert!(!thread_stopped(&w, t.ta) && thread_stopped(&w, t.tb));
    // A thread made in a stopped job starts stopped.
    let ub = w.piece(t.b, Source::Lend, 12).expect("a piece");
    let t2 = w.thread(t.b, ub).expect("a thread");
    assert!(thread_stopped(&w, t2));
    w.run(t.b, Want::Resume, 100).expect("resume B");
    assert!(!thread_stopped(&w, t.tb) && !thread_stopped(&w, t2));
    w.check();
}

#[test]
fn overlapping_walks_end_with_the_flags_matching() {
    let w = World::new();
    let t = tree(&w);
    let mut m = w.clone();
    // Interleave a stop of A and a resume of B, one unit each.
    let mut a_done = false;
    let mut b_done = false;
    w.run(t.b, Want::Stop, 100).expect("stop B");
    while !(a_done && b_done) {
        if !a_done {
            a_done = op::run(&mut m, ROOT, t.a, Want::Stop) == Ok(Unit::Done);
        }
        if !b_done {
            b_done = op::run(&mut m, ROOT, t.b, Want::Resume) == Ok(Unit::Done);
        }
    }
    assert!(thread_stopped(&w, t.ta) && thread_stopped(&w, t.tb));
    w.check();
}

#[test]
fn the_root_job_is_never_stopped_or_ended() {
    let w = World::new();
    let mut m = w.clone();
    for want in [Want::Stop, Want::Resume, Want::End, Want::TakeBack(0)] {
        assert_eq!(op::run(&mut m, ROOT, ROOT, want), Err(Error::Invalid));
    }
}

#[test]
fn ending_destroys_everything_and_returns_every_page() {
    let w = World::new();
    let t = tree(&w);
    let root_before = acc(&w, ROOT);
    let ua_slot = t.ua;
    let n = w.run(t.a, Want::End, 10_000).expect("end");
    assert!(n > 20, "{n} units");
    assert!(object::flags(&w, t.a) & object::ENDED != 0);
    assert_eq!(
        acc(&w, t.a),
        kjob::accounts::Accounts {
            limit: 1000,
            ..Default::default()
        }
    );
    // B's record lay in A's piece, which went back to its giver as it was:
    // the giver's next retype resets it (`kjob::piece`).
    assert!(object::flags(&w, t.b) & object::ENDED != 0);
    assert_eq!(acc(&w, ROOT).bound_borrowed, 0);
    assert!(w.0.borrow().threads.is_empty(), "every thread is destroyed");
    assert!(w.0.borrow().objects.is_empty(), "every object is destroyed");
    assert!(
        slot::is_empty(&w, ua_slot),
        "the process's untyped copy is revoked"
    );
    // Everything back to the root: its reservation never moved, its pool
    // has it all again, and A's pieces are back with their givers.
    let root = acc(&w, ROOT);
    // A's 20 carved pages; its 8-page reserved piece was the pool's
    // untyped memory, not the root's reservation.
    assert_eq!(root.reserved, root_before.reserved + 20);
    assert_eq!(root.reserved, store::given(&w, ROOT));
    assert_eq!(root_before.bound_reserved, 8);
    assert_eq!((root.bound_reserved, root.bound_borrowed), (0, 0));
    assert_eq!(root.free, store::given(&w, ROOT));
    assert_eq!(store::size(&w, ROOT), store::given(&w, ROOT));
    assert_eq!(object::get(&w, ROOT, object::CHILD_COUNT), 0);
    w.check();
    // The ended job refuses everything but an end, which is done, and a
    // take-back of a base where it holds no piece, which succeeds.
    let mut m = w.clone();
    assert_eq!(op::run(&mut m, ROOT, t.a, Want::End), Ok(Unit::Done));
    assert_eq!(op::run(&mut m, ROOT, t.a, Want::Stop), Err(Error::Dying));
    assert_eq!(
        accounts::lend_pages(&mut m, ROOT, t.a, 1),
        Err(Error::Dying)
    );
}

#[test]
fn a_dying_job_refuses_gives_children_and_retypes() {
    let w = World::new();
    let t = tree(&w);
    let mut m = w.clone();
    // The first unit marks A dying.
    assert_eq!(op::run(&mut m, ROOT, t.a, Want::End), Ok(Unit::More));
    assert_eq!(
        accounts::lend_pages(&mut m, ROOT, t.b, 1),
        Err(Error::Dying)
    );
    assert_eq!(accounts::carve_pages(&mut m, t.b, 1), Err(Error::Dying));
    assert_eq!(w.retype(t.ua, ObjectType::Thread), Err(Error::Dying));
    assert_eq!(w.child_from(t.a, t.ua, 1), Err(Error::Dying));
    assert_eq!(op::run(&mut m, ROOT, t.b, Want::Stop), Err(Error::Dying));
    w.run(t.a, Want::End, 10_000).expect("end");
    w.check();
}

#[test]
fn deleting_a_jobs_last_capability_ends_it_through_its_zombie() {
    let w = World::new();
    let t = tree(&w);
    let cap =
        w.0.borrow()
            .jobs
            .iter()
            .find(|(j, _)| *j == t.a)
            .expect("A")
            .1;
    w.delete(cap);
    assert!(slot::is_empty(&w, cap));
    assert!(object::flags(&w, t.a) & object::ENDED != 0);
    assert!(w.0.borrow().threads.is_empty());
    assert!(
        w.0.borrow()
            .finished
            .iter()
            .any(|c| matches!(c, Cap::Zombie { kind: ZombieKind::Job, ptr, .. } if *ptr == t.a.0))
    );
    w.check();
}

#[test]
fn a_job_holding_its_own_last_capability_parks_its_zombie() {
    let w = World::new();
    let t = tree(&w);
    // A CNode in A's own memory holds the only capability to A.
    let cn = w.retype(t.ua, ObjectType::CNode(4)).expect("a CNode");
    let cnp = w.ptr(cn);
    let cap =
        w.0.borrow()
            .jobs
            .iter()
            .find(|(j, _)| *j == t.a)
            .expect("A")
            .1;
    let inside = SlotRef(cnp);
    kcap::ops::move_cap(&mut w.clone(), cap, inside).expect("move A's capability in");
    // Deleting the CNode's capability makes it a zombie that clears its
    // slots: A's last capability, whose zombie's drain is A's end, which
    // revokes the piece the CNode lies in.
    w.delete(cn);
    assert!(slot::is_empty(&w, cn));
    assert!(
        w.0.borrow().parks > 0,
        "the drain met A's own end and parked"
    );
    assert!(matches!(
        slot::cap(&w, SlotRef(t.a.0)),
        Cap::Zombie { kind: ZombieKind::Job, ptr, .. } if ptr == t.a.0
    ));
    // Nothing names A now, as in seL4's cycles: revoking the memory its
    // record lies in reaches its parked zombie, whose drain ends it.
    assert!(object::flags(&w, t.a) & object::ENDED == 0);
    let server = SlotRef(w.0.borrow().server);
    w.revoke(server);
    assert!(object::flags(&w, t.a) & object::ENDED != 0);
    assert!(
        slot::is_empty(&w, SlotRef(t.a.0)),
        "A's park slot is empty again"
    );
    assert_eq!(acc(&w, ROOT).free, store::given(&w, ROOT));
    w.check();
}

#[test]
fn a_chain_of_32_jobs_ends_from_the_top_and_from_outside() {
    for from_outside in [false, true] {
        let w = World::new();
        let mut m = w.clone();
        let top = w.root_child(1 << 20);
        let mut j = top;
        let mut last = top;
        for _ in 2..=MAX_DEPTH {
            let p = w.piece(j, Source::Lend, 12).expect("a piece");
            w.thread(j, p).ok();
            j = w.child_from(j, p, 1 << 20).expect("a child");
            last = j;
        }
        accounts::lend_pages(&mut m, ROOT, last, 3).expect("lend");
        let p = w.piece(last, Source::Lend, 13).expect("a piece");
        w.object(last, p, 3).expect("an object");
        if from_outside {
            // The root server revokes the untyped memory the top's record
            // came from: the top's capability's zombie drains its end.
            let server = SlotRef(w.0.borrow().server);
            w.revoke(server);
        } else {
            w.run(top, Want::End, 100_000).expect("end");
        }
        // The top's record lies in the root server's memory; the others'
        // lay in their parents' pieces, back with their givers as they
        // were, ended.
        assert!(object::flags(&w, top) & object::ENDED != 0);
        assert!(object::flags(&w, last) & object::ENDED != 0);
        assert_eq!(acc(&w, ROOT).bound_borrowed, 0);
        assert_eq!(acc(&w, ROOT).free, store::given(&w, ROOT));
        w.check();
    }
}

#[test]
fn an_end_moves_an_ancestors_walk_past_the_ended_job() {
    let w = World::new();
    let t = tree(&w);
    let mut m = w.clone();
    let ua = w.piece(t.a, Source::Lend, 13).expect("a piece");
    let c = w.child_from(t.a, ua, 10).expect("C, after B");
    let uc = w.piece(c, Source::Lend, 12).expect("C's piece");
    let tc = w.thread(c, uc).expect("C's thread");
    // A's stop walk reaches B, then B ends under it.
    let mut units = 0;
    while Job(object::get(&w, t.a, object::OP + 8)) != t.b {
        assert_eq!(op::run(&mut m, ROOT, t.a, Want::Stop), Ok(Unit::More));
        units += 1;
        assert!(units < 100);
    }
    w.run(t.b, Want::End, 10_000).expect("end B");
    assert_eq!(Job(object::get(&w, t.a, object::OP + 8)), c, "moved to C");
    w.run(t.a, Want::Stop, 100).expect("finish the stop");
    assert!(thread_stopped(&w, tc) && thread_stopped(&w, t.ta));
    w.check();
}

#[test]
fn an_end_drops_a_take_back_still_walking() {
    // A take-back still walking the piece's descendants is dropped by an
    // end: its first unit clears the piece's mark and starts the end.
    let w = World::new();
    let a = w.root_child(1000);
    let mut m = w.clone();
    let ut = w.piece(a, Source::Lend, 13).expect("a piece");
    let base = slot::cap(&w, ut).object().expect("a piece").0;
    let node = tree::find(&w, a, Which::Pieces(a), base);
    assert_eq!(
        op::run(&mut m, ROOT, a, Want::TakeBack(base)),
        Ok(Unit::More)
    );
    assert_eq!(op::kind(&w, a), op::TAKE_BACK);
    assert_eq!(piece::meta(&w, a, node), piece::TAKING);
    assert_eq!(op::run(&mut m, ROOT, a, Want::End), Ok(Unit::More));
    assert_eq!(op::kind(&w, a), op::END, "dropped, not helped");
    assert_eq!(piece::meta(&w, a, node), 0, "the mark is cleared");
    w.run(a, Want::End, 10_000).expect("end");
    assert_eq!(acc(&w, ROOT).free, store::given(&w, ROOT));
    w.check();
}

#[test]
fn an_end_helps_a_take_back_removing_its_piece() {
    // A take-back past its walk, revoking its piece's descendants, is
    // helped to its end before the end starts, and the piece's binding
    // unbinds once, back to the pool's untyped memory, its giver.
    for copies_n in [0usize, 3] {
        let w = World::new();
        let a = w.root_child(1000);
        let mut m = w.clone();
        let ut = w.piece(a, Source::Lend, 13).expect("a piece");
        let base = slot::cap(&w, ut).object().expect("a piece").0;
        let held = copies(&w, ut, copies_n);
        let borrowed = acc(&w, a).borrowed;
        // Run the take-back until it is past its walk: a descendant has
        // gone (REVOKE). Its last unit deletes the binding, so the piece
        // is still in the tree.
        let mut n = 0;
        loop {
            assert_eq!(
                op::run(&mut m, ROOT, a, Want::TakeBack(base)),
                Ok(Unit::More)
            );
            n += 1;
            assert!(n < 100, "the walk didn't end");
            if held.iter().any(|&s| slot::is_empty(&w, s)) {
                break;
            }
        }
        assert_ne!(tree::find(&w, a, Which::Pieces(a), base), kjob::NIL);
        assert_eq!(op::kind(&w, a), op::TAKE_BACK);
        // The end's units finish the take-back first.
        let mut kinds = vec![];
        loop {
            match op::run(&mut m, ROOT, a, Want::End) {
                Ok(Unit::Done) => break,
                Ok(Unit::More) => {}
                e => panic!("{e:?}"),
            }
            let k = op::kind(&w, a);
            if kinds.last() != Some(&k) {
                kinds.push(k);
            }
            if k == op::TAKE_BACK {
                assert_eq!(acc(&w, a).borrowed, borrowed, "returned early");
            }
            assert!(kinds.len() < 10 && n < 10_000);
            n += 1;
        }
        assert!(
            kinds.starts_with(&[op::TAKE_BACK, op::NONE]) || kinds.starts_with(&[op::NONE]),
            "the take-back ended before the end began: {kinds:?}"
        );
        assert!(kinds.contains(&op::END), "{kinds:?}");
        assert!(held.iter().all(|&s| slot::is_empty(&w, s)));
        assert!(object::flags(&w, a) & object::ENDED != 0);
        assert_eq!(acc(&w, ROOT).free, store::given(&w, ROOT));
        assert_eq!(acc(&w, ROOT).bound_borrowed, 0);
        assert_eq!(w.0.borrow().unbinds, 1, "the piece unbound twice");
        w.check();
    }
}

/// A chain of `n` untyped copies below the capability in `ut`, each a copy
/// of the one before, as a process makes them: an untyped capability with
/// children isn't copied. Returns their slots, `ut`'s first.
fn copies(w: &World, ut: SlotRef, n: usize) -> Vec<SlotRef> {
    let mut held = vec![ut];
    for _ in 0..n {
        let d = w.slot();
        let last = *held.last().expect("a capability");
        kcap::ops::copy(&mut w.clone(), last, d).expect("an untyped copy");
        held.push(d);
    }
    held
}

/// Moves every capability in `held` that is still there to a fresh slot.
fn move_all(w: &World, held: &mut [SlotRef]) {
    for s in held.iter_mut() {
        if !slot::is_empty(w, *s) {
            let d = w.slot();
            kcap::ops::move_cap(&mut w.clone(), *s, d).expect("a move");
            *s = d;
        }
    }
}

#[test]
fn an_end_drops_a_take_back_whose_walk_its_process_disturbs() {
    // A take-back walks the piece's descendants, and starts again when the
    // capability at its cursor moves. The kernel refuses copies, transfers
    // and moves from inside a piece being taken, so the walk ends; this
    // stands for a process that could still move them. An end drops a
    // walk in progress rather than help it, so it ends however the job's
    // process behaves (ADR 0058, rule 10).
    let w = World::new();
    let a = w.root_child(1000);
    let mut m = w.clone();
    let ut = w.piece(a, Source::Lend, 13).expect("a piece");
    let base = slot::cap(&w, ut).object().expect("a piece").0;
    let mut held = copies(&w, ut, 8);
    assert_eq!(
        op::run(&mut m, ROOT, a, Want::TakeBack(base)),
        Ok(Unit::More)
    );
    // Marked: the kernel's check refuses every copy, move and retype.
    for &s in &held {
        assert_eq!(
            kjob::piece::check_untyped(&w, &slot::cap(&w, s)),
            Err(Error::Busy)
        );
    }
    // Disturbed before every unit, the walk never ends.
    for _ in 0..50 {
        move_all(&w, &mut held);
        assert_eq!(
            op::run(&mut m, ROOT, a, Want::TakeBack(base)),
            Ok(Unit::More)
        );
    }
    // The end does, disturbed the same way.
    let mut n = 0;
    loop {
        move_all(&w, &mut held);
        n += 1;
        assert!(n < 1_000, "the end didn't end");
        match op::run(&mut m, ROOT, a, Want::End) {
            Ok(Unit::Done) => break,
            Ok(Unit::More) => {}
            e => panic!("{e:?}"),
        }
    }
    assert!(object::flags(&w, a) & object::ENDED != 0);
    assert!(held.iter().all(|&s| slot::is_empty(&w, s)));
    assert_eq!(acc(&w, ROOT).free, store::given(&w, ROOT));
    w.check();
}

#[test]
fn a_take_back_another_call_finished_reports_success() {
    // K23: a take-back's result doesn't depend on who finished it. Caller 1
    // starts taking back piece A; caller 2's take-back of piece B helps A's
    // to its end first, then does its own; caller 1's call, made again,
    // finds A already back and reports success.
    let w = World::new();
    let a = w.root_child(1000);
    let mut m = w.clone();
    let ua = w.piece(a, Source::Lend, 13).expect("piece A");
    let ub = w.piece(a, Source::Lend, 13).expect("piece B");
    let base = |s| slot::cap(&w, s).object().expect("a piece").0;
    let (ba, bb) = (base(ua), base(ub));
    assert_eq!(op::run(&mut m, ROOT, a, Want::TakeBack(ba)), Ok(Unit::More));
    w.run(a, Want::TakeBack(bb), 1_000).expect("caller 2");
    assert!(slot::is_empty(&w, ua) && slot::is_empty(&w, ub));
    assert_eq!(op::run(&mut m, ROOT, a, Want::TakeBack(ba)), Ok(Unit::Done));
    // A page-aligned base where the job holds no piece is already back;
    // one not page aligned, or a reserved piece, is invalid.
    assert_eq!(
        op::run(&mut m, ROOT, a, Want::TakeBack(0x1000)),
        Ok(Unit::Done)
    );
    assert_eq!(
        op::run(&mut m, ROOT, a, Want::TakeBack(0x1008)),
        Err(Error::Invalid)
    );
    let ur = w.piece(a, Source::Carve, 12).expect("a reserved piece");
    assert_eq!(
        op::run(&mut m, ROOT, a, Want::TakeBack(base(ur))),
        Err(Error::Invalid)
    );
    assert_eq!(acc(&w, a).borrowed, 0);
    w.check();
}

#[test]
fn an_end_counts_the_units_of_its_waiters() {
    // K22: a unit's cost counts the work it did: a memory-request waiter's
    // unit costs 2, as kvm's does, and the budget sees it.
    let w = World::new();
    let a = w.root_child(1000);
    let mut m = w.clone();
    w.0.borrow_mut().requests.insert(a, 3);
    let mut costs = vec![];
    loop {
        match op::run_units(&mut m, ROOT, a, Want::End).expect("a unit") {
            (Unit::Done, _) => break,
            (Unit::More, u) => costs.push(u),
        }
        assert!(costs.len() < 1_000);
    }
    assert_eq!(costs.iter().filter(|&&u| u == 2).count(), 3, "{costs:?}");
    assert!(costs.iter().all(|&u| u >= 1));
    w.check();
}

/// Moves the capability of `job` from the test's CNode into slot `i` of
/// the CNode whose capability is in `cn`.
fn hide(w: &World, job: Job, cn: SlotRef, i: u64) {
    let cap =
        w.0.borrow()
            .jobs
            .iter()
            .find(|(j, _)| *j == job)
            .expect("the job")
            .1;
    let inside = SlotRef(w.ptr(cn)).offset(i);
    kcap::ops::move_cap(&mut w.clone(), cap, inside).expect("a move");
}

#[test]
fn unrelated_jobs_ends_never_nest() {
    // Jobs Y1 to Y4, siblings, none an ancestor of another. Each of Y2 to
    // Y4 has its only capability in a CNode made from the memory of the
    // one before. Ending Y1 deletes Y2's last capability inside one of
    // Y1's units; Y2's end is deferred, not run there, and so on down the
    // chain, so no job's unit runs inside another's. The end of Y1 helps
    // the deferred ends before it reports.
    for len in [2usize, 4, 8] {
        let w = World::new();
        let ys: Vec<Job> = (0..len).map(|_| w.root_child(1000)).collect();
        let pieces: Vec<SlotRef> = ys
            .iter()
            .map(|&y| w.piece(y, Source::Lend, 14).expect("a piece"))
            .collect();
        for i in 1..len {
            let cn = w
                .retype(pieces[i - 1], ObjectType::CNode(4))
                .expect("a CNode");
            hide(&w, ys[i], cn, 3);
            // Something of each job to tear down.
            w.object(ys[i], pieces[i], 2).expect("an object");
        }
        w.check();
        w.run(ys[0], Want::End, 100_000).expect("the end");
        for &y in &ys {
            assert!(object::flags(&w, y) & object::ENDED != 0, "{y:?} lives");
        }
        assert_eq!(object::get(&w, ROOT, object::DEFERRED), 0);
        assert!(
            w.0.borrow().max_depth <= 1,
            "job units nested {} deep",
            w.0.borrow().max_depth
        );
        assert_eq!(acc(&w, ROOT).free, store::given(&w, ROOT));
        w.check();
    }
}

#[test]
fn a_parked_end_is_driven_by_the_next_job_call() {
    // A job whose only capability lies in its own memory, or in its child
    // B's: deleting it there makes its zombie inside its own end, which
    // parks. The end is on the list of deferred ends, so the next job call
    // anywhere drives it to its end, with no revocation of its record's
    // memory.
    for in_child in [false, true] {
        parked_end(in_child);
    }
}

fn parked_end(in_child: bool) {
    let w = World::new();
    let t = tree(&w);
    let ut = if in_child {
        w.piece(t.b, Source::Lend, 14).expect("a piece of B's")
    } else {
        t.ua
    };
    let cn = w.retype(ut, ObjectType::CNode(4)).expect("a CNode");
    hide(&w, t.a, cn, 0);
    w.delete(cn);
    assert!(slot::is_empty(&w, cn));
    assert_ne!(object::get(&w, ROOT, object::DEFERRED), 0);
    // An unrelated job's stop helps it first.
    let k = w.root_child(10);
    w.run(k, Want::Stop, 100_000).expect("a stop");
    // A has ended, and B with it: B's record lay in A's piece, back with
    // its giver as it was.
    assert!(object::flags(&w, t.a) & object::ENDED != 0);
    assert!(object::flags(&w, t.b) & object::ENDED != 0);
    assert!(slot::is_empty(&w, SlotRef(t.a.0)), "A's park slot");
    assert_eq!(object::get(&w, ROOT, object::DEFERRED), 0);
    assert_eq!(acc(&w, ROOT).free, store::given(&w, ROOT));
    w.check();
}

#[test]
fn a_jobs_park_slot_takes_no_foreign_capability() {
    // kcap's rule 5 never defers anything into a draining job zombie's
    // park slot: a job's only capability in slot 5 of a CNode in its own
    // memory, and slot 0 of that CNode holding a capability from outside
    // the job. Before C16's fix the end parked into a full park slot and
    // never ended.
    for (slot_a, foreign) in [(0u64, false), (5, false), (5, true), (9, true)] {
        let w = World::new();
        let t = tree(&w);
        let cn = w.retype(t.ua, ObjectType::CNode(4)).expect("a CNode");
        if foreign {
            let server = SlotRef(w.0.borrow().server);
            let e = w.retype(server, ObjectType::Endpoint).expect("an endpoint");
            let inside = SlotRef(w.ptr(cn));
            kcap::ops::move_cap(&mut w.clone(), e, inside).expect("a move");
        }
        hide(&w, t.a, cn, slot_a);
        let mut n = 0u64;
        let mut m = w.clone();
        let mut h = common::KHooks(w.clone());
        while !slot::is_empty(&w, cn) {
            kcap::delete::delete_unit(&mut m, &mut h, cn);
            n += 1;
            assert!(n < 100_000, "no progress: A's park slot holds {:x?}", {
                slot::cap(&w, SlotRef(t.a.0))
            });
        }
        // Whatever is left is driven by the next job call.
        let k = w.root_child(10);
        w.run(k, Want::Stop, 100_000).expect("a stop");
        assert!(object::flags(&w, t.a) & object::ENDED != 0);
        assert!(slot::is_empty(&w, SlotRef(t.a.0)), "A's park slot");
        w.check();
    }
}

/// A child X whose memory holds its parent Y's only capability, with X's
/// own only capability elsewhere. Y's end leaves X ended with nothing but
/// its zombie left, and Y's revocation moves that zombie into X's park
/// slot, inside Y's unit. X's end then finishes wherever its zombie is,
/// so the list of deferred ends empties and job calls elsewhere go on.
fn child_holds_parents_last_capability(x_cap_in_parent: bool) {
    let w = World::new();
    let t = tree(&w);
    // Y = A, X = B. A's only capability in a CNode made from B's piece.
    let pb = w.piece(t.b, Source::Lend, 14).expect("B's piece");
    let cn = w.retype(pb, ObjectType::CNode(4)).expect("a CNode");
    hide(&w, t.a, cn, 0);
    if x_cap_in_parent {
        // B's only capability in a CNode of A's memory, whose revocation
        // in A's end makes B's zombie there; then end A by its CNode.
        let cn2 = w.retype(t.ua, ObjectType::CNode(4)).expect("a CNode");
        hide(&w, t.b, cn2, 0);
        w.delete(cn);
    } else {
        // B's only capability in a CNode of the root server's memory,
        // deleted: B's end begins through its zombie.
        let server = SlotRef(w.0.borrow().server);
        let cn2 = w.retype(server, ObjectType::CNode(4)).expect("a CNode");
        hide(&w, t.b, cn2, 0);
        w.delete(cn2);
    }
    // An unrelated job's stop helps the deferred ends first.
    let k = w.root_child(10);
    w.run(k, Want::Stop, 100_000).expect("a stop");
    assert!(object::flags(&w, t.a) & object::ENDED != 0, "A lives");
    assert_eq!(object::get(&w, ROOT, object::DEFERRED), 0);
    assert!(slot::is_empty(&w, SlotRef(t.a.0)), "A's park slot");
    assert!(w.0.borrow().max_depth <= 1, "job units nested");
    // Every job call goes on.
    w.run(k, Want::Resume, 1_000).expect("a resume");
    w.run(k, Want::End, 10_000).expect("an end");
    assert_eq!(acc(&w, ROOT).free, store::given(&w, ROOT));
    w.check();
}

#[test]
fn a_child_holding_its_parents_last_capability_ends_with_it() {
    for x_cap_in_parent in [false, true] {
        child_holds_parents_last_capability(x_cap_in_parent);
    }
}

#[test]
fn a_take_back_whose_piece_a_revoke_removed_succeeds() {
    // K06, K23: a holder of the pool's giver revokes it while a take-back
    // of the piece is walking or revoking. The binding's unbind returns
    // the piece; the take-back's next unit finds its slot no longer holds
    // the piece it marked (`op::taking`), and reports success, as for a
    // piece another call took back. The pages return once.
    for revoking in [false, true] {
        let w = World::new();
        let a = w.root_child(1000);
        let mut m = w.clone();
        let g = w.giver(13);
        let ut = w.give(a, Source::Lend, g).expect("a piece");
        let base = slot::cap(&w, ut).object().expect("a piece").0;
        let held = copies(&w, ut, 3);
        assert_eq!(
            op::run(&mut m, ROOT, a, Want::TakeBack(base)),
            Ok(Unit::More)
        );
        if revoking {
            while !held.iter().any(|&s| slot::is_empty(&w, s)) {
                assert_eq!(
                    op::run(&mut m, ROOT, a, Want::TakeBack(base)),
                    Ok(Unit::More)
                );
            }
        }
        assert_eq!(op::kind(&w, a), op::TAKE_BACK);
        w.revoke_units(g, |w| w.check());
        assert!(held.iter().all(|&s| slot::is_empty(&w, s)));
        assert_eq!(
            op::run(&mut m, ROOT, a, Want::TakeBack(base)),
            Ok(Unit::Done)
        );
        assert_eq!(op::kind(&w, a), op::NONE);
        assert_eq!(acc(&w, a).borrowed, 0);
        assert_eq!(acc(&w, ROOT).bound_borrowed, 0);
        assert_eq!(w.0.borrow().unbinds, 1);
        w.check();
    }
}

#[test]
fn a_stale_take_back_never_reports_a_new_piece_at_its_base_back() {
    // The giver revoked and lent again before the take-back's next unit:
    // a new binding at the same base, in the same slot, whose mark is
    // clear (`piece::give` writes 0). The next call clears the stale
    // take-back, touching nothing; the kernel can't tell it from a new
    // call, so it starts a take-back of the new piece, and reports success
    // only once that piece is back (K23).
    let w = World::new();
    let a = w.root_child(1000);
    let mut m = w.clone();
    let g = w.giver(13);
    let ut = w.give(a, Source::Lend, g).expect("a piece");
    let base = slot::cap(&w, ut).object().expect("a piece").0;
    let node = tree::find(&w, a, Which::Pieces(a), base);
    assert_eq!(
        op::run(&mut m, ROOT, a, Want::TakeBack(base)),
        Ok(Unit::More)
    );
    w.revoke(g);
    let again = w.give(a, Source::Lend, g).expect("lent again");
    assert_eq!(tree::find(&w, a, Which::Pieces(a), base), node, "same slot");
    assert_eq!(piece::meta(&w, a, node), 0);
    assert_eq!(op::kind(&w, a), op::TAKE_BACK, "the stale take-back");
    assert_eq!(
        op::run(&mut m, ROOT, a, Want::TakeBack(base)),
        Ok(Unit::More),
        "a piece is at the base: no success yet"
    );
    assert!(!slot::is_empty(&w, again));
    assert_eq!(piece::meta(&w, a, node), piece::TAKING, "a new take-back");
    assert_eq!(acc(&w, a).borrowed, 2);
    w.check();
    w.run(a, Want::TakeBack(base), 100)
        .expect("the new piece's take-back");
    assert!(slot::is_empty(&w, again));
    assert_eq!(tree::find(&w, a, Which::Pieces(a), base), kjob::NIL);
    assert_eq!(acc(&w, a).borrowed, 0);
    assert_eq!(acc(&w, ROOT).bound_borrowed, 0);
    w.check();
}

#[test]
fn a_stale_take_back_spares_a_reused_slots_objects() {
    // A take-back stale in its revoking phase, which deletes below its
    // slot: a raw revoke removed its piece, the same giver was lent again
    // into the same slot at the same base, and the process made objects
    // from the new copy. No call acts on them for the stale take-back: a
    // stop clears it, touching nothing; a take-back of the base starts on
    // the new piece and finds it in use.
    let w = World::new();
    let a = w.root_child(1000);
    let mut m = w.clone();
    let g = w.giver(14);
    let ut = w.give(a, Source::Lend, g).expect("a piece");
    let base = slot::cap(&w, ut).object().expect("a piece").0;
    let node = tree::find(&w, a, Which::Pieces(a), base);
    let held = copies(&w, ut, 3);
    while !held.iter().any(|&s| slot::is_empty(&w, s)) {
        assert_eq!(
            op::run(&mut m, ROOT, a, Want::TakeBack(base)),
            Ok(Unit::More)
        );
    }
    w.revoke_units(g, |w| w.check());
    let again = w.give(a, Source::Lend, g).expect("lent again");
    assert_eq!(tree::find(&w, a, Which::Pieces(a), base), node, "same slot");
    let o = w.object(a, again, 0).expect("an object");
    let t = w.thread(a, again).expect("a thread");
    let ts = w.0.borrow().threads[&t];
    assert_eq!(op::kind(&w, a), op::TAKE_BACK, "the stale take-back");
    let (before, root_before) = (acc(&w, a), acc(&w, ROOT));
    w.run(a, Want::Stop, 100).expect("a stop");
    assert_eq!(op::kind(&w, a), op::NONE);
    assert!(!slot::is_empty(&w, again) && !slot::is_empty(&w, o) && !slot::is_empty(&w, ts));
    assert_eq!((acc(&w, a), acc(&w, ROOT)), (before, root_before));
    w.check();
    let r = (0..100)
        .map(|_| op::run(&mut m, ROOT, a, Want::TakeBack(base)))
        .find(|r| *r != Ok(Unit::More));
    assert_eq!(r, Some(Err(Error::Busy)));
    assert!(!slot::is_empty(&w, again) && !slot::is_empty(&w, o) && !slot::is_empty(&w, ts));
    assert_eq!((acc(&w, a), acc(&w, ROOT)), (before, root_before));
    assert_eq!(piece::meta(&w, a, node), 0, "unmarked");
    w.check();
    w.run(a, Want::End, 10_000).expect("end");
    assert_eq!(acc(&w, ROOT).bound_borrowed, 0);
    w.check();
}

#[test]
fn a_take_back_the_jobs_end_finished_reports_success() {
    // K23: a take-back revoking, then the job's end, which helps it to its
    // end before it marks the job dying. The take-back's call made again
    // succeeds, as for any piece already back, while the job is dying and
    // once it has ended; a take-back of a piece the dying job still holds
    // reports "job dying".
    let w = World::new();
    let a = w.root_child(1000);
    let mut m = w.clone();
    let ut = w.piece(a, Source::Lend, 13).expect("a piece");
    let base = slot::cap(&w, ut).object().expect("a piece").0;
    let other = w.piece(a, Source::Lend, 12).expect("another piece");
    let obase = slot::cap(&w, other).object().expect("a piece").0;
    w.object(a, other, 0).expect("an object");
    let held = copies(&w, ut, 3);
    while !held.iter().any(|&s| slot::is_empty(&w, s)) {
        assert_eq!(
            op::run(&mut m, ROOT, a, Want::TakeBack(base)),
            Ok(Unit::More)
        );
    }
    while !tree::dying(&w, a) {
        assert_eq!(op::run(&mut m, ROOT, a, Want::End), Ok(Unit::More));
    }
    assert_eq!(tree::find(&w, a, Which::Pieces(a), base), kjob::NIL);
    assert_ne!(tree::find(&w, a, Which::Pieces(a), obase), kjob::NIL);
    assert_eq!(
        op::run(&mut m, ROOT, a, Want::TakeBack(base)),
        Ok(Unit::Done)
    );
    assert_eq!(
        op::run(&mut m, ROOT, a, Want::TakeBack(obase)),
        Err(Error::Dying)
    );
    w.run(a, Want::End, 10_000).expect("end");
    assert!(object::flags(&w, a) & object::ENDED != 0);
    for b in [base, obase] {
        assert_eq!(op::run(&mut m, ROOT, a, Want::TakeBack(b)), Ok(Unit::Done));
    }
    // An ended job refuses everything else.
    assert_eq!(
        op::run(&mut m, ROOT, a, Want::TakeBack(base + 1)),
        Err(Error::Dying)
    );
    assert_eq!(op::run(&mut m, ROOT, a, Want::Stop), Err(Error::Dying));
    w.check();
}

#[test]
fn an_end_meets_pieces_a_revoke_removed() {
    // A revoke from above during an end removes some of the job's pieces;
    // the end's revocation finds their slots empty and moves on, and every
    // piece unbinds exactly once.
    let w = World::new();
    let a = w.root_child(1000);
    let mut m = w.clone();
    let gs: Vec<SlotRef> = (0..4).map(|_| w.giver(13)).collect();
    for (i, &g) in gs.iter().enumerate() {
        let src = if i % 2 == 0 {
            Source::Lend
        } else {
            Source::Carve
        };
        let ut = w.give(a, src, g).expect("a piece");
        w.object(a, ut, 1).expect("an object");
    }
    let mut n = 0;
    while n < 3 {
        assert_eq!(op::run(&mut m, ROOT, a, Want::End), Ok(Unit::More));
        n += 1;
    }
    for &g in &gs[1..3] {
        w.revoke_units(g, |w| w.check());
    }
    w.run(a, Want::End, 10_000).expect("end");
    assert!(object::flags(&w, a) & object::ENDED != 0);
    assert_eq!(w.0.borrow().unbinds, 4);
    let r = acc(&w, ROOT);
    assert_eq!((r.bound_reserved, r.bound_borrowed), (0, 0));
    assert_eq!(r.free, store::given(&w, ROOT));
    w.check();
}

#[test]
fn an_end_returns_each_reserved_piece_to_its_parents_piece_and_each_borrowed_to_the_pool() {
    // Kernel specification, "Ending a job": each binding's unbind moves
    // its pages back to its giver's job: a reserved piece to the parent's
    // reserved pieces and reservation, a borrowed one, or a root child's
    // reserved one, to the pool's untyped memory.
    let w = World::new();
    let server = SlotRef(w.0.borrow().server);
    let a = w.root_child(1000);
    let b = w.child_from(a, server, 100).expect("B");
    let ca = w.piece(a, Source::Carve, 15).expect("A's reserved piece");
    let g = w.split(ca, 13).expect("a giver in A's piece");
    let cb = w.give(b, Source::Carve, g).expect("B's reserved piece");
    let lb = w.piece(b, Source::Lend, 14).expect("B's borrowed piece");
    w.thread(b, cb).expect("B's thread");
    w.object(b, lb, 0).expect("B's object");
    let before = acc(&w, a);
    assert_eq!((before.piece_reserved, before.reserved), (6, 6));
    assert_eq!(acc(&w, ROOT).bound_borrowed, 4);
    w.run(b, Want::End, 10_000).expect("end B");
    let after = acc(&w, a);
    assert_eq!((after.piece_reserved, after.reserved), (8, 8));
    assert_eq!(after.subtree, 8);
    assert_eq!(acc(&w, ROOT).bound_borrowed, 0);
    assert_eq!(acc(&w, ROOT).bound_reserved, 8);
    // The giver in A's piece is A's untyped memory again, with no child.
    assert!(!kcap::mdb::has_children(&w, g));
    w.check();
    w.run(a, Want::End, 10_000).expect("end A");
    let r = acc(&w, ROOT);
    assert_eq!((r.bound_reserved, r.bound_borrowed), (0, 0));
    assert_eq!(r.free, store::given(&w, ROOT));
    assert_eq!(w.0.borrow().unbinds, 3);
    w.check();
}

#[test]
fn an_end_settles_a_take_back_before_reaping_the_record_it_named() {
    // A take-back revoking a piece bound in a piece record; a raw revoke
    // removes the piece, so its record is dead; then the end. The end
    // settles the take-back, which finds its slot empty, before it reaps
    // the job's dead records.
    let w = World::new();
    let a = w.root_child(1000);
    let mut m = w.clone();
    for _ in 0..8 {
        w.piece(a, Source::Lend, 12).expect("an inline piece");
    }
    let g = w.giver(13);
    let ut = w.give(a, Source::Lend, g).expect("a recorded piece");
    let base = slot::cap(&w, ut).object().expect("a piece").0;
    let node = tree::find(&w, a, Which::Pieces(a), base);
    assert!(!piece::is_inline(a, node));
    let held = copies(&w, ut, 3);
    while !held.iter().any(|&s| slot::is_empty(&w, s)) {
        assert_eq!(
            op::run(&mut m, ROOT, a, Want::TakeBack(base)),
            Ok(Unit::More)
        );
    }
    w.revoke_units(g, |w| w.check());
    assert_ne!(object::get(&w, a, object::DEAD), kjob::NIL, "a dead record");
    assert_eq!(op::kind(&w, a), op::TAKE_BACK);
    w.run(a, Want::End, 10_000).expect("end");
    assert!(object::flags(&w, a) & object::ENDED != 0);
    assert_eq!(w.0.borrow().unbinds, 9);
    let r = acc(&w, ROOT);
    assert_eq!((r.bound_reserved, r.bound_borrowed), (0, 0));
    assert_eq!(r.free, store::given(&w, ROOT));
    w.check();
}

#[test]
fn a_chain_of_32_jobs_with_nested_pieces_ends_and_revokes_from_the_top() {
    // Each job Jk borrows a one-page piece and makes J(k+1)'s record from
    // it, then gives its whole reserved copy, with nothing made from it,
    // as J(k+1)'s reserved piece: 32 reserved pieces nested along the
    // chain, two derivation levels a generation. A revoke of the top's
    // giver unbinds them deepest first, the jobs running on; the top's end
    // then returns everything.
    for revoke_first in [false, true] {
        let w = World::new();
        let top = w.root_child(1 << 20);
        let g = w.giver(12);
        let mut copy = w.give(top, Source::Carve, g).expect("the top's piece");
        let mut j = top;
        let mut chain = vec![top];
        for _ in 1..MAX_DEPTH {
            let b = w.piece(j, Source::Lend, 12).expect("a borrowed piece");
            let next = w.child_from(j, b, 1 << 20).expect("a child");
            copy = w.give(next, Source::Carve, copy).expect("a nested piece");
            j = next;
            chain.push(j);
        }
        assert_eq!(object::get(&w, j, object::DEPTH), MAX_DEPTH);
        assert_eq!(acc(&w, j).piece_reserved, 1);
        assert_eq!(acc(&w, top).piece_reserved, 0, "its piece is J1's");
        w.thread(j, copy).expect("the deepest job's thread");
        w.check();
        if revoke_first {
            let mut last = 0;
            let mut order = vec![];
            w.revoke_units(g, |w| {
                let n = w.0.borrow().unbinds;
                if n != last {
                    last = n;
                    order.push(chain.iter().rposition(|&c| acc(w, c).reserved == 1));
                    w.check();
                }
            });
            // The deepest unbinds first: after each, the deepest job still
            // holding a reserved page is one shallower.
            let want: Vec<Option<usize>> = (0..32usize).rev().map(|d| d.checked_sub(1)).collect();
            assert_eq!(order, want);
            assert!(chain.iter().all(|&c| !tree::dying(&w, c)));
            assert_eq!(acc(&w, ROOT).bound_reserved, 0);
        }
        w.run(top, Want::End, 1_000_000).expect("end");
        let r = acc(&w, ROOT);
        assert_eq!((r.bound_reserved, r.bound_borrowed), (0, 0));
        assert_eq!(r.free, store::given(&w, ROOT));
        assert_eq!(w.0.borrow().unbinds, 63);
        w.check();
    }
}
