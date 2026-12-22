// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What the root signed, and the dates in it: the genesis, a new key for the
//! tree, a newer CRL, the public files, and what an end of a certificate
//! does. Most certificates are the committed ones of aspis-x509's tests.

mod common;

use aspis_authz::{
    Composite, ReadError, Scheme, SetError,
    error::{WaitsFor, Why},
    limits::SMALL_LIMIT,
    service::Phase,
    world::{Note, SECOND},
};
use aspis_crypto::hash::sha3_256;
use aspis_interfaces::aspis::tree::v1::types::FileKind;
use aspis_tree::{Key, root::SignedRoot};
use common::{full::*, model::*, papers::*, records::*, sim::*};

const MS: u64 = SECOND / 1000;
const DAY: i64 = 86_400;

fn founded() -> Life<Cheap> {
    Life::founded(1, cheap(TREE))
}

fn new_person(n: u64) -> Asks {
    Asks::new([Ask::put(person_path(n), person_record(n, true), None)])
}

const fn invalid(why: Why, index: Option<u16>) -> SetError {
    SetError::Invalid { why, index }
}

/// The date is this many days after the committed certificates were made.
fn day<S: Scheme>(life: &Life<S>, days: i64) {
    let mut sim = life.machine.sim();
    let seconds = (sim.now / SECOND) as i64;
    sim.date = Some(MADE + days * DAY - seconds);
}

/// The whole of a public file, in parts.
fn file(life: &mut Life<Cheap>, kind: FileKind) -> Result<Vec<u8>, ReadError> {
    let mut out = Vec::new();
    for _ in 0..20 {
        let from = out.len() as u32;
        let part = life.turn(|s| s.file(&NETWORK, kind, from)).well()?;
        out.extend(part.part);
        if out.len() == part.length as usize {
            return Ok(out);
        }
    }
    panic!("a file without an end");
}

// ---- The genesis ---------------------------------------------------------

#[test]
fn a_realm_is_founded_with_all_its_files() {
    let mut life = Life::<Cheap>::new(1, cheap(TREE));
    let none = life.turn(|s| s.trust(&NETWORK)).well();
    assert_eq!(none, Err(ReadError::NotNow));
    let (set, files) = (genesis(), PublicFiles::all());
    let done = life.turn(|s| found(s, &CEREMONY, &set, &files)).well();
    assert_eq!(done, Ok(1));
    life.stored(&set);
    for _ in 0..2 {
        life.check();
        for (kind, octets) in &files.0 {
            assert_eq!(file(&mut life, *kind).as_ref(), Ok(octets), "{kind:?}");
        }
        let trust = life.turn(|s| s.trust(&NETWORK)).well().unwrap();
        assert_eq!(trust.certificate, TREE_CER);
        assert_eq!(trust.crl_number, 1);
        assert_eq!(trust.crl_length as usize, EMPTY_CRL.len());
        life.restart(true);
        life.recover();
    }
    let nobody = aspis_authz::Caller {
        role: aspis_interfaces::aspis::authz::v1::types::Role(0),
        ..NETWORK
    };
    let which = FileKind::CRL;
    let done = life.turn(|s| s.file(&nobody, which, 0)).well();
    assert_eq!(done, Err(ReadError::NotYours));
    let done = life.turn(|s| s.trust(&nobody)).well();
    assert_eq!(done, Err(ReadError::NotYours));
    for no in [0, 9, 200] {
        let done = file(&mut life, FileKind(no));
        assert_eq!(done, Err(ReadError::NoFile));
    }
    // Past a file's end there is nothing.
    let past = life.turn(|s| s.file(&NETWORK, which, 1 << 20)).well();
    assert!(past.is_ok_and(|a| a.part.is_empty()));
    // A file that the genesis didn't have.
    let mut life = founded();
    let done = file(&mut life, FileKind::NODE_CERTIFICATE);
    assert_eq!(done, Err(ReadError::NoFile));
}

#[test]
fn only_the_ceremony_founds_a_realm() {
    let mut life = Life::<Cheap>::new(1, cheap(TREE));
    let (set, files) = (genesis(), PublicFiles::least());
    for caller in [&ALL, &REPLICA, &NETWORK] {
        let done = life.turn(|s| found(s, caller, &set, &files)).well();
        assert_eq!(done, Err(SetError::NotYours));
        let done = life.turn(|s| replace_key(s, caller, &set, TREE_CER, EMPTY_CRL));
        assert_eq!(done.well(), Err(SetError::NotYours));
        let done = life.turn(|s| set_crl(s, caller, EMPTY_CRL)).well();
        assert_eq!(done, Err(SetError::NotYours));
    }
    // Nothing else of the ceremony's works before.
    let realm = SetError::NotNow(WaitsFor::REALM);
    assert_eq!(life.new_key(&set, TREE_CER, EMPTY_CRL), Err(realm));
    assert_eq!(life.new_crl(EMPTY_CRL), Err(realm));
}

/// Nobody can check a certificate without ASPIS's enterprise number, and it
/// has none. A program that isn't a test's founds no realm.
#[test]
fn without_a_number_there_is_no_realm() {
    let mut life = founded();
    life.restart(true);
    life.service = aspis_authz::Authz::new(life.machine.clone(), None);
    life.recover();
    // One that is there goes on.
    life.make(&REGISTRY, &new_person(1));
    let no = Err(invalid(Why::NO_NUMBER, None));
    assert_eq!(life.new_crl(crl(2)), no);
    assert_eq!(life.new_key(&Asks::default(), tree(2, NEXT), EMPTY_CRL), no);
    let mut life = Life::<Cheap>::new(1, cheap(TREE));
    life.service = aspis_authz::Authz::new(life.machine.clone(), None);
    life.idle();
    assert_eq!(life.turn(|s| genesis().found(s)).well(), no);
    assert_eq!(life.service.phase(), Phase::NoRealm);
}

#[test]
fn the_genesis_files_are_the_roots_and_all_there() {
    let mut damaged = TREE_CER.to_vec();
    *damaged.last_mut().unwrap() ^= 1;
    let (root, trees, list) = (Some(0), Some(1), Some(2));
    let of = PublicFiles::of;
    let least = PublicFiles::least;
    let without = |i: usize| {
        let mut files = least();
        files.0.remove(i);
        files
    };
    let with = |kind: u8, octets: &[u8]| {
        let mut files = least();
        files.0.push((FileKind(kind), octets.to_vec()));
        files
    };
    let foreign = tree_from(root_of(2_000), 1, TREE, MADE, 100);
    for (i, (files, why, index)) in [
        // Another realm's root, one that isn't a root's, and nothing.
        (
            of(OTHER_ROOT_CER, TREE_CER, EMPTY_CRL),
            Why::OTHER_REALM,
            root,
        ),
        (of(TREE_CER, TREE_CER, EMPTY_CRL), Why::CERTIFICATE, root),
        (of(&[1, 2, 3], TREE_CER, EMPTY_CRL), Why::CERTIFICATE, root),
        // The tree's isn't one, or isn't signed.
        (of(ROOT_CER, ROOT_CER, EMPTY_CRL), Why::CERTIFICATE, trees),
        (of(ROOT_CER, &damaged, EMPTY_CRL), Why::CERTIFICATE, trees),
        // A CRL that isn't one, isn't signed, or revokes the key.
        (of(ROOT_CER, TREE_CER, TREE_CER), Why::CRL, list),
        (
            of(ROOT_CER, TREE_CER, crl_from(2, MADE, 365, &[(1, TREE)])),
            Why::CRL,
            list,
        ),
        // The key service has another key.
        (of(ROOT_CER, tree(1, NEXT), EMPTY_CRL), Why::OTHER_KEY, None),
        // A kind that isn't known, one that is there twice, and none.
        (with(9, &[1]), Why::FILES, Some(3)),
        (with(0, &[1]), Why::FILES, Some(3)),
        (with(2, TREE_CER), Why::FILES, Some(3)),
        (without(0), Why::FILES, None),
        (without(1), Why::FILES, None),
        (without(2), Why::FILES, None),
        // Empty, and longer than a certificate may be.
        (with(3, &[]), Why::LENGTH, Some(3)),
        (with(3, &[1; 10_241]), Why::LENGTH, Some(3)),
    ]
    .into_iter()
    .enumerate()
    {
        let mut life = Life::<Cheap>::new(1, cheap(TREE));
        let set = genesis();
        let done = life.turn(|s| found(s, &CEREMONY, &set, &files)).well();
        assert_eq!(done, Err(invalid(why, index)), "case {i}");
        assert_eq!(life.service.phase(), Phase::NoRealm);
        life.check();
        // The right ones are taken after that.
        life.found();
    }
    // The same key and name under a certificate of the root's that has other
    // dates: it is the same root.
    let mut life = Life::<Cheap>::new(1, cheap(TREE));
    let (set, files) = (genesis(), of(ROOT_CER, foreign, EMPTY_CRL));
    let done = life.turn(|s| found(s, &CEREMONY, &set, &files)).well();
    assert_eq!(done, Ok(1));
}

fn root_of(days: i64) -> &'static [u8] {
    root(MADE, days)
}

#[test]
fn the_genesis_octets_are_used_up() {
    use aspis_interfaces::aspis::authz::v1::{
        methods::found::Request,
        types::{File, u1},
    };
    use idl_rt::view::{Bytes, Seq, Unknown};
    let set = genesis();
    let (changes, records) = (set.types(), set.records());
    let octets = [ROOT_CER, TREE_CER, EMPTY_CRL].concat();
    let file = |kind, len: usize| File {
        kind: u1::FileKind(kind),
        length: len as u32,
    };
    let (root, trees, list) = (ROOT_CER.len(), TREE_CER.len(), EMPTY_CRL.len());
    for (length, index) in [(list - 1, None), (list + 1, Some(2))] {
        let files = [file(1, root), file(2, trees), file(6, length)];
        let request = Request {
            realm: realm().octets(),
            changes: Seq::from(&changes[..]),
            records: Bytes::from(&records[..]),
            files: Seq::from(&files[..]),
            octets: Bytes::from(&octets[..]),
            actor: None,
            unknown_: Unknown::default(),
        };
        let mut life = Life::<Cheap>::new(1, cheap(TREE));
        let done = life.turn(|s| s.found(&CEREMONY, &request)).well();
        assert_eq!(done, Err(invalid(Why::LENGTH, index)));
    }
}

#[test]
fn a_genesis_only_brings_new_records() {
    let person = person_record(0, true);
    for bad in [
        Ask::Revoke(person_path(9).octets().to_vec()),
        Ask::delete(person_path(9), &person),
        Ask::put(person_path(9), person_record(9, true), Some(person)),
    ] {
        let mut life = Life::<Cheap>::new(1, cheap(TREE));
        let mut changes = genesis().changes;
        changes.push(bad.clone());
        let set = Asks::new(changes);
        let index = set.changes.iter().position(|c| *c == bad).unwrap();
        let done = life.turn(|s| set.found(s)).well();
        assert_eq!(done, Err(invalid(Why::GENESIS, Some(index as u16))));
    }
    // A name that isn't the certificates'.
    let mut life = Life::<Cheap>::new(1, cheap(TREE));
    let set = genesis();
    let files = PublicFiles::of(OTHER_ROOT_CER, TREE_CER, EMPTY_CRL);
    let done = life.turn(|s| found(s, &CEREMONY, &set, &files)).well();
    assert_eq!(done, Err(invalid(Why::OTHER_REALM, Some(0))));
}

/// Each of the genesis' calls fails, or the program ends there.
#[test]
fn a_genesis_is_whole_or_not_there_wherever_it_stops() {
    let mut life = Life::<Cheap>::new(1, cheap(TREE));
    life.machine.sim().all_well();
    life.found();
    let calls = life.machine.look().trace.clone();
    for (n, op) in calls.iter().copied().enumerate() {
        for fate in [
            Fate::Crash {
                done: true,
                power: false,
            },
            Fate::Crash {
                done: false,
                power: true,
            },
            Fate::Silent { done: true },
            Fate::Refused,
        ] {
            let mut life = Life::<Cheap>::new(1, cheap(TREE));
            life.machine.sim().reset(move |i, _| match i == n {
                true => fate,
                false => Fate::Well(MS),
            });
            let set = genesis();
            let done = life.turn(|s| set.found(s));
            let stored = life.settle(&set);
            if let Done::Well(done) = done {
                let end = match (op, fate) {
                    (Op::Date, _) => Ok(1),
                    (Op::Sign, _) => Err(SetError::Unsigned(1)),
                    (Op::PublicKey, _) => Err(SetError::NotNow(WaitsFor::KEY)),
                    (Op::Entropy, _) => Err(SetError::NotNow(WaitsFor::ENTROPY)),
                    (Op::Commit, Fate::Silent { .. }) => Err(SetError::Unfinished),
                    _ => Err(SetError::NotNow(WaitsFor::STORAGE)),
                };
                assert_eq!(done, end, "{op:?} {fate:?}");
            }
            life.machine.sim().all_well();
            life.idle();
            let want = if stored {
                Phase::Serving
            } else {
                Phase::NoRealm
            };
            assert_eq!(life.service.phase(), want, "{op:?} {fate:?}");
            life.check();
            if !stored {
                life.found();
                life.check();
            }
        }
    }
}

/// A try that ran out of time leaves nothing, and the next one is taken.
/// That it goes on with the signatures that were checked is `trust.rs`'s own
/// test in `src/`.
#[test]
fn a_slow_genesis_is_taken_at_the_next_try() {
    let mut life = Life::<Cheap>::new(1, cheap(TREE));
    // The key service needs so long that nothing can be written after it.
    let mut slow = true;
    life.machine.sim().reset(move |_, op| match op {
        Op::PublicKey if std::mem::take(&mut slow) => Fate::Well(9_900 * MS),
        Op::Date => Fate::Well(SMALL_LIMIT - MS),
        _ => Fate::Well(MS),
    });
    let set = genesis();
    let first = life.turn(|s| set.found(s)).well();
    assert_eq!(first, Err(SetError::NotNow(WaitsFor::TIME)));
    life.check();
    let second = life.turn(|s| set.found(s)).well();
    assert_eq!(second, Ok(1));
    life.stored(&set);
    life.check();
}

// ---- A new key ------------------------------------------------------------

#[test]
fn a_new_key_goes_on_with_the_tree() {
    let mut life = founded();
    life.make(&REGISTRY, &new_person(1));
    life.machine.sim().signer = cheap(NEXT);
    // It may change any tree, the realm's own record too.
    let old = realm_record(realm(), 365);
    let set = Asks::new([
        Ask::put(Key::Realm.path(), realm_record(realm(), 7), Some(old)),
        Ask::Revoke(person_path(1).octets().to_vec()),
        Ask::put(policy_path("a"), policy("a", 10), None),
    ]);
    assert_eq!(life.new_key(&set, tree(2, NEXT), crl(2)), Ok(3));
    life.check();
    let status = life.service.status();
    assert_eq!((status.epoch, status.signed_epoch), (3, 3));
    assert_eq!((status.generation, status.crl_number), (2, 2));
    assert_eq!(file(&mut life, FileKind::CRL).unwrap(), crl(2));
    let trust = life.turn(|s| s.trust(&NETWORK)).well().unwrap();
    assert_eq!(trust.certificate, tree(2, NEXT));
    life.make(&REGISTRY, &new_person(2));
    life.restart(true);
    life.recover();
    life.check();
    // And another, over the places of the first files.
    life.machine.sim().signer = cheap(LATER);
    assert_eq!(life.new_key(&new_person(3), tree(5, LATER), crl(2)), Ok(5));
    assert_eq!(life.new_crl(crl(4)), Ok(6));
    life.check();
    life.restart(true);
    life.recover();
    assert_eq!(life.service.status().generation, 5);
    assert_eq!(file(&mut life, FileKind::CRL).unwrap(), crl(4));
    life.check();
}

#[test]
fn a_new_key_is_newer_and_certified() {
    let mut life = founded();
    assert_eq!(life.new_crl(crl(7)), Ok(2));
    let before = life.machine.look().durable.clone();
    life.machine.sim().signer = cheap(NEXT);
    let nothing = Asks::default();
    let other = crl_from(7, MADE, 300, &[]);
    for (i, (certificate, list, why)) in [
        // The same certificate, and another of the same generation.
        (TREE_CER, crl(7), Why::NOT_NEWER),
        (tree(1, NEXT), crl(7), Why::NOT_NEWER),
        // An older CRL, and another one with the same number.
        (tree(2, NEXT), EMPTY_CRL, Why::NOT_NEWER),
        (tree(2, NEXT), other, Why::CRL),
        // One that revokes the new key.
        (
            tree(2, NEXT),
            crl_from(8, MADE, 365, &[(2, NEXT)]),
            Why::CRL,
        ),
        (ROOT_CER, crl(7), Why::CERTIFICATE),
        (tree(2, LATER), crl(7), Why::OTHER_KEY),
    ]
    .into_iter()
    .enumerate()
    {
        let done = life.new_key(&nothing, certificate, list);
        assert_eq!(done, Err(invalid(why, None)), "case {i}");
    }
    // An epoch that isn't next, and a change that may not be made.
    let late = life.new_key(&nothing.clone().next(9), tree(2, NEXT), crl(7));
    assert_eq!(late, Err(SetError::Moved(3)));
    let mark = Asks::new([Ask::Revoke(Key::Realm.path().octets().to_vec())]);
    let done = life.new_key(&mark, tree(2, NEXT), crl(7));
    assert_eq!(done, Err(invalid(Why::REALM_RECORD, Some(0))));
    // The realm keeps its name.
    let record = realm_record(realm(), 365);
    let mut renamed = record.clone();
    let at = record.windows(10).position(|w| w == b"realm.test").unwrap();
    renamed[at] = b'x';
    let set = Asks::new([Ask::put(Key::Realm.path(), renamed, Some(record))]);
    let done = life.new_key(&set, tree(2, NEXT), crl(7));
    assert_eq!(done, Err(invalid(Why::FIXED, Some(0))));
    let after = life.machine.look().durable.clone();
    assert!(before.keys().eq(after.keys()));
    // The same CRL again is no fault, and an old key's revocation neither.
    let revoked = crl_from(8, MADE, 365, &[(1, TREE)]);
    assert_eq!(life.new_key(&nothing, tree(2, NEXT), crl(7)), Ok(3));
    life.machine.sim().signer = cheap(LATER);
    assert_eq!(life.new_key(&nothing, tree(3, LATER), revoked), Ok(4));
    life.check();
}

/// The old key is gone, and its last epoch was never signed.
#[test]
fn a_new_key_follows_an_epoch_that_was_never_signed() {
    let mut life = founded();
    life.machine.sim().reset(|_, op| match op {
        Op::Sign => Fate::Refused,
        _ => Fate::Well(MS),
    });
    let set = new_person(1);
    assert_eq!(life.send(&REGISTRY, &set), Err(SetError::Unsigned(2)));
    assert!(life.settle(&set));
    // The service may start again in between.
    for restarts in [false, true] {
        if restarts {
            life.restart(true);
            life.machine.sim().signer = cheap(NEXT);
            let mut bound = common::Bound::new(100, 10);
            while life.service.phase() != Phase::Unsigned {
                bound.step();
                life.turn(|s| s.background());
            }
        }
        let waits = life.new_crl(crl(2));
        assert_eq!(waits, Err(SetError::NotNow(WaitsFor::SIGNATURE)));
    }
    life.machine.sim().all_well();
    let mark = Asks::new([Ask::Revoke(person_path(1).octets().to_vec())]);
    assert_eq!(life.new_key(&mark, tree(2, NEXT), crl(2)), Ok(3));
    life.check();
    let status = life.service.status();
    assert_eq!((status.signed_epoch, status.generation), (3, 2));
}

/// A new key on an epoch that was never signed may write over the last signed
/// tree, whose slots that epoch freed. Nobody reads that tree then, whether
/// the answer to the commit came or not.
#[test]
fn nobody_reads_a_signed_tree_that_was_written_over() {
    let lost = |done| Fate::Silent { done };
    for (commit, end) in [
        (Fate::Well(MS), SetError::Unsigned(0)),
        (lost(true), SetError::Unfinished),
        (lost(false), SetError::Unfinished),
    ] {
        let (mut life, policies) = full::<Cheap>(cheap(TREE));
        let unsigned = |mut commit: Option<Fate>| {
            move |_: usize, op| match op {
                Op::Sign => Fate::Refused,
                Op::Commit => commit.take().unwrap_or(Fate::Well(MS)),
                _ => Fate::Well(MS),
            }
        };
        life.machine.sim().reset(unsigned(None));
        let of = |n: u32| small(n * (policies / 200));
        let gone = (0..64).map(|n| Ask::delete(of(n).0, &of(n).1));
        let gone = Asks::new(gone);
        let next = life.next();
        assert_eq!(life.send(&POLICY, &gone), Err(SetError::Unsigned(next)));
        assert!(life.settle(&gone));
        let path = |n: u32| of(n).0.octets();
        let prove = |life: &mut Life<Cheap>, n| life.turn(|s| s.prove(&REPLICA, path(n))).well();
        assert_eq!(prove(&mut life, 1).unwrap().epoch, next - 1);

        life.machine.sim().signer = cheap(NEXT);
        life.machine.sim().reset(unsigned(Some(commit)));
        let marks = Asks::new((64..128).map(|n| Ask::Revoke(path(n).to_vec())));
        let key = tree(2, NEXT);
        let done = life.turn(|s| replace_key(s, &CEREMONY, &marks, key, EMPTY_CRL));
        let end = match end {
            SetError::Unsigned(_) => SetError::Unsigned(next + 1),
            end => end,
        };
        assert_eq!(done.well(), Err(end));
        let stored = life.settle(&marks);
        assert_eq!(stored, commit != lost(false));
        if !stored {
            life.machine.sim().signer = cheap(TREE);
        }
        let mut bound = common::Bound::new(100, 10);
        while life.service.phase() != Phase::Unsigned {
            bound.step();
            life.turn(|s| s.background()).well();
        }
        for n in 0..200 {
            assert_eq!(prove(&mut life, n), Err(ReadError::NotNow), "{end:?}");
            assert_eq!(life.service.phase(), Phase::Unsigned, "{end:?}");
        }
        life.recover();
        life.check();
        assert_eq!(prove(&mut life, 1).unwrap().epoch, life.epoch);
    }
}

/// A new key at each point where the program can end.
#[test]
fn a_new_key_is_whole_or_not_there_wherever_it_stops() {
    let ready = || {
        let mut life = founded();
        life.make(&REGISTRY, &new_person(1));
        life.machine.sim().signer = cheap(NEXT);
        life.machine.sim().all_well();
        life
    };
    let mut life = ready();
    let set = Asks::new([Ask::Revoke(person_path(1).octets().to_vec())]);
    assert_eq!(life.new_key(&set, tree(2, NEXT), crl(2)), Ok(3));
    let calls = life.machine.look().trace.len();
    for n in 0..calls {
        for power in [false, true] {
            let mut life = ready();
            life.machine.sim().reset(move |i, _| match i == n {
                true => Fate::Crash { done: true, power },
                false => Fate::Well(MS),
            });
            let end = life.turn(|s| replace_key(s, &CEREMONY, &set, tree(2, NEXT), crl(2)));
            assert!(matches!(end, Done::Crashed));
            let stored = life.settle(&set);
            life.machine.sim().all_well();
            if !stored {
                // The old key is back, since nothing says that it is gone.
                life.machine.sim().signer = cheap(TREE);
            }
            life.recover();
            life.check();
            let status = life.service.status();
            let want = if stored { (2, 2) } else { (1, 1) };
            assert_eq!((status.generation, status.crl_number), want, "call {n}");
            let list = if stored { crl(2) } else { EMPTY_CRL };
            assert_eq!(file(&mut life, FileKind::CRL).unwrap(), list);
        }
    }
}

// ---- A newer CRL ----------------------------------------------------------

#[test]
fn a_newer_crl_makes_an_epoch() {
    let mut life = founded();
    // The committed one, with three revocations.
    assert_eq!(life.new_crl(FULL_CRL), Ok(2));
    life.check();
    let newest = life.service.newest(&NETWORK).unwrap();
    assert_eq!((newest.crl_number, newest.current), (300, true));
    let entry = life.turn(|s| s.changes(&REPLICA, 2, 0)).well().unwrap();
    let hash = sha3_256(FULL_CRL);
    assert!(entry.part.windows(32).any(|w| w == hash));
    let revokes = crl_from(301, MADE, 365, &[(1, TREE)]);
    for (list, why) in [
        (FULL_CRL, Why::NOT_NEWER),
        (EMPTY_CRL, Why::NOT_NEWER),
        (revokes, Why::CRL),
        (ROOT_CER, Why::CRL),
    ] {
        assert_eq!(life.new_crl(list), Err(invalid(why, None)));
    }
    life.restart(true);
    life.recover();
    assert_eq!(life.service.status().crl_number, 300);
    assert_eq!(life.new_crl(crl(301)), Ok(3));
    life.check();
}

/// A public file that isn't the one that was accepted.
#[test]
fn a_damaged_file_stops_the_service() {
    let life = founded();
    let id = life.machine.look().durable_state().unwrap().ids.public;
    drop(life);
    for at in [100, 12_288 + 100, 98_304 + 100] {
        let mut life = founded();
        life.machine.sim().damage(&id, at);
        life.restart(true);
        life.idle();
        assert_eq!(life.service.phase(), Phase::Damaged, "{at}");
    }
}

// ---- Dates ----------------------------------------------------------------

/// The days on which the least of the three ends: the CRL after 365 days, the
/// tree's certificate after 1,096, the root's after 7,305.
#[test]
fn what_has_ended_stops_nothing_that_runs() {
    let mut life = founded();
    for (days, soon, expired) in [
        (14, false, false),
        (304, false, false),
        (306, true, false),
        (364, true, false),
        (366, false, true),
        (1_100, false, true),
        (7_400, false, true),
    ] {
        day(&life, days);
        life.restart(true);
        life.recover();
        life.check();
        let status = life.service.status();
        assert_eq!(
            (status.ends_soon, status.expired),
            (soon, expired),
            "{days}"
        );
        assert!(!status.undated);
        life.make(&REGISTRY, &new_person(days as u64));
    }
    let notes = &life.machine.look().notes;
    assert!(notes.contains(&Note::EndsSoon) && notes.contains(&Note::Expired));
}

/// The date goes on while the service runs, and it says so.
#[test]
fn an_end_is_seen_without_a_restart() {
    let mut life = founded();
    day(&life, 304);
    life.machine.sim().now += 3_600 * SECOND;
    life.idle();
    assert!(!life.service.status().ends_soon);
    let changes = life.machine.look().changes;
    life.machine.sim().now += 2 * 86_400 * SECOND;
    life.idle();
    assert!(life.service.status().ends_soon);
    assert!(life.machine.look().changes > changes);
    // A newer CRL ends it.
    assert_eq!(life.new_crl(crl_from(2, MADE + 300 * DAY, 365, &[])), Ok(2));
    assert!(!life.service.status().ends_soon);
}

/// What is new to the service is held to the real date.
#[test]
fn new_papers_hold_today() {
    // After a year the CRL that comes with the genesis has ended, and before
    // the first day nothing has begun.
    for (days, why, index) in [
        (366, Why::CRL, 2),
        (-1, Why::CERTIFICATE, 0),
        (1_100, Why::CERTIFICATE, 1),
        (7_400, Why::CERTIFICATE, 0),
    ] {
        let mut life = Life::<Cheap>::new(1, cheap(TREE));
        day(&life, days);
        let done = life.turn(|s| genesis().found(s)).well();
        assert_eq!(done, Err(invalid(why, Some(index))), "{days}");
    }
    let mut life = founded();
    day(&life, 400);
    let nothing = Asks::default();
    // The certificate that runs has not ended, and the new CRL has.
    let old = crl_from(2, MADE, 365, &[]);
    assert_eq!(life.new_crl(old), Err(invalid(Why::CRL, None)));
    let early = crl_from(2, MADE + 401 * DAY, 365, &[]);
    assert_eq!(life.new_crl(early), Err(invalid(Why::CRL, None)));
    life.machine.sim().signer = cheap(NEXT);
    let done = life.new_key(&nothing, tree(2, NEXT), EMPTY_CRL);
    assert_eq!(done, Err(invalid(Why::CERTIFICATE, None)));
    // The CRL that it has already isn't new, though it has ended.
    let good = tree_from(ROOT_CER, 2, NEXT, MADE + 399 * DAY, 365);
    assert_eq!(life.new_key(&nothing, good, EMPTY_CRL), Ok(2));
    life.check();
    assert!(life.service.status().expired);
}

/// The key that runs may have ended when a newer CRL comes.
#[test]
fn an_ended_certificate_takes_a_newer_crl() {
    for days in [1_100, 7_400] {
        let mut life = founded();
        day(&life, days);
        life.restart(true);
        life.recover();
        let list = crl_from(2, MADE + (days - 1) * DAY, 365, &[]);
        assert_eq!(life.new_crl(list), Ok(2));
        life.check();
        assert!(life.service.status().expired);
    }
}

/// A node without a clock takes the first day of what is new, and says that
/// nobody compared the dates.
#[test]
fn without_a_clock_the_dates_are_taken_as_they_are() {
    let mut life = Life::<Cheap>::new(1, cheap(TREE));
    assert!(!life.service.status().undated);
    life.machine.sim().date = None;
    life.found();
    let undated = |life: &Life<Cheap>| {
        let status = life.service.status();
        assert!(status.undated && !status.expired && !status.ends_soon);
    };
    undated(&life);
    let long_gone = crl_from(2, MADE - 900 * DAY, 30, &[]);
    assert_eq!(life.new_crl(long_gone), Ok(2));
    life.machine.sim().signer = cheap(NEXT);
    let old = tree_from(ROOT_CER, 2, NEXT, MADE + 10, 1);
    assert_eq!(life.new_key(&Asks::default(), old, crl(3)), Ok(3));
    // But not one whose dates the root's never touch.
    life.machine.sim().signer = cheap(LATER);
    let before = root(MADE + 500 * DAY, 100);
    let (set, files) = (genesis(), PublicFiles::of(before, old, EMPTY_CRL));
    let mut other = Life::<Cheap>::new(2, cheap(NEXT));
    other.machine.sim().date = None;
    let done = other.turn(|s| found(s, &CEREMONY, &set, &files)).well();
    assert_eq!(done, Err(invalid(Why::CERTIFICATE, Some(1))));
    life.restart(true);
    life.machine.sim().signer = cheap(NEXT);
    life.recover();
    undated(&life);
    // Once there is a date, it says what has ended.
    day(&life, 20);
    life.machine.sim().now += 60 * SECOND;
    life.idle();
    let status = life.service.status();
    assert!(status.expired && !status.undated);
}

// ---- With real signatures --------------------------------------------------

#[test]
fn a_genesis_and_a_new_key_with_real_signatures() {
    let mut life = Life::<Composite>::founded(1, real(TREE));
    let person = Asks::new([Ask::put(person_path(1), person_record(1, true), None)]);
    life.make(&REGISTRY, &person);
    let key = life.key(1);
    let newest = life.service.newest(&NETWORK).unwrap();
    let first = SignedRoot::decode(newest.root.unwrap()).unwrap();
    let first = first.verify(&realm(), &key).unwrap();
    life.machine.sim().signer = real(NEXT);
    let mark = Asks::new([Ask::Revoke(person_path(1).octets().to_vec())]);
    assert_eq!(life.new_key(&mark, tree(2, NEXT), crl(2)), Ok(3));
    life.check();
    let newest = life.service.newest(&NETWORK).unwrap();
    assert!(newest.current);
    let root = SignedRoot::decode(newest.root.unwrap()).unwrap();
    // Whoever followed the old key can go on, since the generation is higher.
    let next = root.verify(&realm(), &life.key(2)).unwrap();
    assert_eq!(next.body().epoch().get(), 3);
    assert_eq!(next.body().generation().get(), 2);
    assert_eq!(next.body().previous(), Some(&first.body().hash()));
    life.restart(true);
    life.recover();
    life.check();
}
