// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! One writer sends all that it may, for as long as anything is taken. The
//! others can still take access away, and so can the root.

mod common;

use aspis_authz::{
    Caller, SetError,
    error::WaitsFor,
    service::{Next, Phase},
    world::SECOND,
};
use common::{Bound, model::*, papers::*, records::*, sim::Cheap};

const DAY: u64 = 86_400 * SECOND;

/// Things of each tree that a writer can take away.
const THINGS: u64 = 160;
const WEEK: u32 = 3_000;

fn policy_at(n: u64) -> (aspis_tree::Path, Vec<u8>) {
    let name = format!("policy-{n}");
    (policy_path(&name), policy(&name, 10))
}

fn person_at(n: u64) -> (aspis_tree::Path, Vec<u8>) {
    (person_path(n), person_record(n, true))
}

fn certificate_at(n: u64) -> (aspis_tree::Path, Vec<u8>) {
    let week = WEEK + n as u32;
    let record = certificate(issuer(1), week, n);
    (certificate_path(issuer(1), week, n), record)
}

fn account_at(n: u64) -> (aspis_tree::Path, Vec<u8>) {
    person_at(1_000_000 + n)
}

type Thing = fn(u64) -> (aspis_tree::Path, Vec<u8>);

const WRITERS: [(Caller<'static>, Thing); 4] = [
    (POLICY, policy_at),
    (REGISTRY, person_at),
    (CA, certificate_at),
    (PROVIDER, account_at),
];

/// A realm in which each writer has written something.
fn peopled() -> Life<Cheap> {
    let mut life = Life::<Cheap>::founded(1, cheap(TREE));
    for (who, thing) in WRITERS {
        for part in 0..THINGS / 32 {
            let new = (part * 32..(part + 1) * 32).map(|n| {
                let (path, record) = thing(1 + n);
                Ask::put(path, record, None)
            });
            life.make(&who, &Asks::new(new));
        }
    }
    life.check();
    life
}

/// Sends a set until it is taken or refused for good. The service does its
/// own work meanwhile.
fn press(life: &mut Life<Cheap>, who: &Caller<'_>, set: &Asks) -> Result<(), SetError> {
    let mut bound = Bound::new(100_000, 60);
    loop {
        let done = life.send(who, set);
        let mut own = Bound::new(1_000, 60);
        while life.turn(|s| s.background()).well() == Next::Now {
            own.step();
        }
        match done {
            Ok(_) => return Ok(()),
            Err(SetError::NotNow(WaitsFor::RATE | WaitsFor::SWEEPS)) => {
                bound.step();
                life.machine.sim().now += 5 * SECOND;
            }
            Err(e) => return Err(e),
        }
    }
}

/// Sends sets of 64 changes, then of 8 and of 1, each until none is taken.
/// Gives how many changes were, and the last refusal.
fn press_on(
    life: &mut Life<Cheap>,
    who: &Caller<'_>,
    change: impl Fn(u64) -> Ask,
) -> (u64, SetError) {
    let mut n = 0;
    let mut last = None;
    for size in [64, 8, 1] {
        loop {
            assert!(n < 40_000, "it is never refused");
            match press(life, who, &Asks::new((n..n + size).map(&change))) {
                Ok(()) => n += size,
                Err(e) => {
                    last = Some(e);
                    break;
                }
            }
        }
    }
    (n, last.unwrap())
}

/// Each writer takes away what it wrote, by revoking and by deleting, and the
/// root does too.
fn everybody_can_take_away(life: &mut Life<Cheap>, but: u32) {
    for (who, thing) in WRITERS.iter().filter(|(who, _)| who.client != but) {
        let marks = (1..33).map(|n| Ask::Revoke(thing(n).0.octets().to_vec()));
        assert_eq!(press(life, who, &Asks::new(marks)), Ok(()), "{who:?}");
        let gone = (33..65).map(|n| {
            let (path, record) = thing(n);
            Ask::delete(path, &record)
        });
        assert_eq!(press(life, who, &Asks::new(gone)), Ok(()), "{who:?}");
        // One after another, as they come up.
        for n in 65..97 {
            let one = Asks::new([Ask::Revoke(thing(n).0.octets().to_vec())]);
            assert_eq!(press(life, who, &one), Ok(()), "{who:?}");
        }
    }
    let marks = (97..161).map(|n| {
        let (_, thing) = WRITERS[n as usize % WRITERS.len()];
        Ask::Revoke(thing(n).0.octets().to_vec())
    });
    life.machine.sim().signer = cheap(NEXT);
    let from = life.machine.look().today().unwrap();
    let certificate = tree_from(ROOT_CER, 2, NEXT, from - from % 86_400, 30);
    let done = life.new_key(&Asks::new(marks), certificate, EMPTY_CRL);
    assert_eq!(done, Ok(life.epoch));
    life.idle();
    life.machine.sim().now += 60 * SECOND;
    life.idle();
    assert_eq!(life.service.phase(), Phase::Serving);
    life.check();
    life.all_removed();
}

/// Markers stay for good, also those of what was never there.
fn marks_of_nothing(who: Caller<'static>, mark: impl Fn(u64) -> Vec<u8>) {
    let mut life = peopled();
    let (n, e) = press_on(&mut life, &who, |n| Ask::Revoke(mark(n)));
    println!("{n} markers, then {e:?}");
    assert_eq!(e, SetError::NoSpace);
    life.check();
    everybody_can_take_away(&mut life, 0);
}

#[test]
fn markers_of_people_who_never_were_leave_room() {
    marks_of_nothing(REGISTRY, |n| person_path(1_000 + n).octets().to_vec());
}

#[test]
fn markers_of_weeks_without_a_certificate_leave_room() {
    marks_of_nothing(CA, |n| week(issuer(1), 100_000 + n as u32));
}

/// Fills the log with new policies, with what is revoked and never was, and
/// then with the revocation of each of its own policies.
#[test]
fn a_full_log_leaves_room_for_the_others() {
    let mut life = peopled();
    let began = life.machine.look().now;
    let long = |n: u64| {
        let name = format!("long-{n}");
        (policy_path(&name), policy(&name, 1_950))
    };
    let (n, e) = press_on(&mut life, &POLICY, |n| {
        let (path, record) = long(n);
        Ask::put(path, record, None)
    });
    let took = life.machine.look().now - began;
    println!("{n} policies in {} s, then {e:?}", took / SECOND);
    assert_eq!(e, SetError::LogFull);
    assert!(took > DAY, "it took {} s", took / SECOND);
    life.check();
    let nothing = |n| Ask::Revoke(policy_path(&format!("never-{n}")).octets().to_vec());
    let (n, e) = press_on(&mut life, &POLICY, nothing);
    println!("{n} markers, then {e:?}");
    assert!(n < 64);
    // One at a time, its own policies use up its share long before the last.
    let policies = life.plain.records.len() as u64;
    let mut bound = Bound::new(4_000, 120);
    let (n, e) = (0..)
        .find_map(|n| {
            bound.step();
            let one = Asks::new([Ask::Revoke(long(n).0.octets().to_vec())]);
            press(&mut life, &POLICY, &one).err().map(|e| (n, e))
        })
        .unwrap();
    println!("{n} revocations, then {e:?}");
    assert_eq!(e, SetError::LogFull);
    assert!(n < policies / 2 + 500, "{n} of {policies}");
    life.check();
    everybody_can_take_away(&mut life, POLICY.client);
}
