// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! [`Drawn`] with a false entropy service: one that has nothing yet, one
//! whose answer gets lost, and one that started again. No restore goes
//! unnoticed.

#[path = "../../random/tests/common/mod.rs"]
mod common;

use aspis_key_sessions::{Drawn, now};
use aspis_keys::world::{ENTROPY_LIMIT, Entropy, EntropyError as E, Machine, Shortage, Time};
use aspis_session::{
    Kernel,
    testing::{Fault, Thread},
};
use common::{Asked, Drawn as Octets, View, World};

type Seam = Drawn<'static, Thread, View>;

fn drawn(w: &World) -> Seam {
    Drawn::new(&w.client.caller(), w.grant, w.view())
}

fn until(w: &World) -> Time {
    now(&w.client.caller()).after(ENTROPY_LIMIT)
}

const MACHINE: Machine = Machine {
    new_machines: 0,
    vm_generation: None,
};

/// The first request, whatever comes of it, brings the eventcount.
#[test]
fn the_eventcount_comes_with_the_first_request() {
    let w = World::new();
    w.c.restore();
    let mut s = drawn(&w);
    assert_eq!(s.restores(), None);
    assert_eq!(s.machine(until(&w)), Ok(MACHINE));
    assert_eq!(s.restores(), Some(1));
    w.c.restore();
    assert_eq!(s.restores(), Some(2), "without a request");
    w.c.new_machines.set(3);
    let machine = s.machine(until(&w)).unwrap();
    assert_eq!(machine.new_machines, 3);
    drop(s);
    w.check();

    // The gate is shut, and the request is refused.
    let w = World::new();
    let mut s = drawn(&w);
    assert!(s.generate(&mut [0; 32], until(&w)).is_err());
    assert_eq!(s.restores(), Some(0));
    drop(s);
    w.check();
}

/// It never waits for entropy: what isn't there yet is said at once, and the
/// octets are zeros.
#[test]
fn entropy_that_is_not_there_yet_is_a_refusal() {
    let w = World::new();
    let mut s = drawn(&w);
    let (physical, reseed) = (
        Err(E::NotYet(Shortage::Physical)),
        Err(E::NotYet(Shortage::Reseed)),
    );
    let began = w.node.now();
    let mut out = [9; 32];
    // The first seed.
    assert_eq!(s.generate(&mut out, until(&w)), physical);
    assert_eq!(out, [0; 32]);
    assert_eq!(s.generate_pr(&mut out, until(&w)), physical);
    assert_eq!(s.machine(until(&w)), Ok(MACHINE), "it says so all the same");
    w.c.open();
    assert_eq!(s.generate(&mut out, until(&w)), Ok(()));
    assert_eq!(Octets::of(&out).number, 1);
    // Physical entropy, for a long-lived key.
    out = [9; 32];
    assert_eq!(s.generate_pr(&mut out, until(&w)), physical);
    assert_eq!(out, [0; 32]);
    w.c.bits();
    assert_eq!(s.generate_pr(&mut out, until(&w)), Ok(()));
    assert_eq!(Octets::of(&out).number, 2);
    // The reseed after a restore.
    w.c.restore();
    assert_eq!(s.generate(&mut out, until(&w)), reseed);
    assert_eq!(s.generate_pr(&mut out, until(&w)), reseed);
    assert_eq!(s.restores(), Some(1));
    w.c.reseed();
    assert_eq!(s.generate(&mut out, until(&w)), Ok(()));
    assert_eq!(w.node.now(), began, "a refusal took time");
    // More than one answer may have.
    assert_eq!(s.generate(&mut [0; 513], until(&w)), Err(E::NoAnswer));
    drop(s);
    w.check();
}

/// Octets that a restore overtook come with an eventcount that moved.
#[test]
fn a_restore_during_the_request_shows() {
    let w = World::new();
    w.c.open();
    let mut s = drawn(&w);
    s.machine(until(&w)).unwrap();
    let before = s.restores();
    w.c.unsteady.set(true);
    let mut out = [0; 32];
    assert_eq!(s.generate(&mut out, until(&w)), Ok(()));
    assert!(s.restores() > before);
}

/// A service that doesn't answer costs no more than the limit, and a client's
/// hurry doesn't bound the request.
#[test]
fn a_request_has_its_own_limit() {
    let w = World::new();
    w.c.open();
    let mut s = drawn(&w);
    let hurry = Some(w.node.now() + 5);
    {
        let _serving = w.client.k.serve(hurry);
        w.c.takes.set(100);
        assert_eq!(s.generate(&mut [0; 32], until(&w)), Ok(()));
        assert_eq!(w.client.k.served_deadline(), hurry);
    }
    w.stops();
    let began = w.node.now();
    let mut out = [9; 32];
    assert_eq!(s.generate(&mut out, until(&w)), Err(E::NoAnswer));
    assert_eq!(out, [0; 32]);
    assert_eq!(s.machine(until(&w)), Err(E::NoAnswer));
    // 1,000 counts a second, and twice 5 s.
    assert!(w.node.now() - began <= 10_000);
    w.answers();
    assert_eq!(s.generate(&mut out, until(&w)), Ok(()));
    assert_eq!(s.restores(), Some(0));
}

/// The session of a run that ended is replaced, and with it the eventcount.
#[test]
fn a_service_that_started_again_is_found() {
    let w = World::new();
    w.c.open();
    let mut s = drawn(&w);
    s.machine(until(&w)).unwrap();
    w.starts_again();
    // The kernel says that the eventcount is gone.
    assert_eq!(s.restores(), None);
    let mut out = [0; 32];
    assert_eq!(s.generate(&mut out, until(&w)), Ok(()));
    assert_eq!(s.restores(), Some(0));
    w.starts_again();
    w.c.restore();
    assert_eq!(s.machine(until(&w)), Ok(MACHINE));
    assert_eq!(s.restores(), Some(1));
    drop(s);
    w.check();
}

/// Whatever gets lost, the octets are the service's or zeros, and the
/// eventcount is right or not known.
#[test]
fn a_lost_answer_leaves_no_octets() {
    for n in 0..8 {
        for fault in Fault::ALL {
            let w = World::new();
            w.c.open();
            w.c.restore();
            // Somebody else's request has it notice the restore.
            drawn(&w).machine(until(&w)).unwrap();
            w.c.reseed();
            let mut s = drawn(&w);
            w.client.k.fault((0..n).map(|_| None).chain([Some(fault)]));
            let mut out = [9; 32];
            let what = format!("{fault:?} at call {n}");
            match s.generate(&mut out, until(&w)) {
                Ok(()) => assert_ne!(Octets::of(&out).number, 0, "{what}"),
                Err(E::NoAnswer) => assert_eq!(out, [0; 32], "{what}"),
                e => panic!("{what}: {e:?}"),
            }
            let restores = s.restores();
            assert!(matches!(restores, Some(1) | None), "{what}: {restores:?}");
            w.client.k.no_faults();
            assert_eq!(s.generate(&mut out, until(&w)), Ok(()), "{what}");
            assert_eq!(s.restores(), Some(1), "{what}");
        }
    }
}

/// Without the eventcount nothing says how often there was a restore.
#[test]
fn an_eventcount_that_cannot_be_had_is_not_known() {
    let w = World::new();
    w.c.open();
    let view = w.view();
    let refuses = view.refuses.clone();
    let mut s: Seam = Drawn::new(&w.client.caller(), w.grant, view);
    refuses.set(true);
    let mut out = [0; 32];
    // However often, and whatever happens to the machine meanwhile.
    for _ in 0..3 {
        assert_eq!(s.generate(&mut out, until(&w)), Ok(()));
        assert_eq!(s.restores(), None);
    }
    w.c.restore();
    s.machine(until(&w)).unwrap();
    assert_eq!(s.restores(), None);
    w.c.reseed();
    refuses.set(false);
    assert_eq!(s.generate(&mut out, until(&w)), Ok(()));
    assert_eq!(s.restores(), Some(1));
    assert_eq!(w.c.count(Asked::Generate), 4);
    assert_eq!(format!("{s:?}"), "Drawn { .. }");
    drop(s);
    w.check();
}
