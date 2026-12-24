// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The most pages that a set changes, on a tree of 30,000 nodes whose free
//! slots are scattered; and what happens at the end of the room. How much of
//! the heap it takes is measured by `fuzz/gate/tests/authz_heap.rs`, where
//! there is an allocator that counts.

mod common;

use aspis_authz::{
    SetError,
    limits::*,
    service::Phase,
    world::{File, SECOND},
};
use common::{full::*, model::*, papers::*, records::*, sim::Cheap};

/// The pages of the last set, by what is in them.
struct Pages {
    nodes: usize,
    records: usize,
    log: usize,
    state: usize,
    all: usize,
}

/// Sends a set that must be taken, and counts the pages.
fn pages_of(life: &mut Life<Cheap>, who: &aspis_authz::Caller<'_>, set: &Asks) -> Pages {
    {
        let mut sim = life.machine.sim();
        sim.pages.clear();
        sim.most_pages = 0;
    }
    life.make(who, set);
    counted(life)
}

/// The pages of the last set, or of the last genesis.
fn counted(life: &Life<Cheap>) -> Pages {
    let sim = life.machine.look();
    let of = |file| sim.pages.get(&file).copied().unwrap_or(0);
    let segments = sim.pages.iter().map(|(file, n)| match file {
        File::Segment(_) => *n,
        _ => 0,
    });
    Pages {
        nodes: of(File::Nodes),
        records: of(File::Records),
        log: of(File::Links) + segments.sum::<usize>(),
        state: of(File::State),
        all: sim.most_pages,
    }
}

fn show(what: &str, p: &Pages) {
    println!(
        "{what}: {} pages: nodes {}, records {}, log {}, state {}",
        p.all, p.nodes, p.records, p.log, p.state
    );
    assert!(p.nodes <= NODE_PAGES as usize);
    assert!(p.records <= RECORD_PAGES as usize);
    assert!(p.log <= LOG_PAGES as usize);
    assert!(p.state <= aspis_authz::state::PAGES);
    assert!(p.all <= SET_PAGES as usize);
}

#[test]
fn the_largest_sets_on_a_nearly_full_tree() {
    let (mut life, policies) = full::<Cheap>(cheap(TREE));
    let used = life.service.state().unwrap().nodes.used();
    assert!(used.abs_diff(USED) < 64, "{used}");
    assert!(!life.service.status().log_filling);
    assert!(life.service.status().tree_filling);

    // 64 policies all over the tree, with as many octets as a call carries.
    let len = 131_072 / 64 - 40;
    let some = |i: u32| i * (policies / 64);
    let set = Asks::new((0..64).map(|i| {
        let (path, old) = small(some(i));
        Ask::put(path, longer(some(i), len), Some(old))
    }));
    let octets = set.records().len();
    assert!((126_000..=131_072).contains(&octets), "{octets}");
    show("64 records of 2 KB", &pages_of(&mut life, &POLICY, &set));
    life.check();

    // 64 deletions, each of which changes more than 30 nodes.
    let gone = |weeks: std::ops::Range<u32>| {
        Asks::new(weeks.map(|week| {
            let (path, record) = deep(week);
            Ask::delete(path, &record)
        }))
    };
    // A writer's have too few nodes, and the root's too few pages.
    let done = life.send(&CA, &gone(0..WEEKS));
    assert_eq!(done, Err(SetError::NoSpace));
    let signer = std::mem::replace(&mut life.machine.sim().signer, cheap(NEXT));
    let from = life.machine.look().today().unwrap();
    let certificate = tree_from(ROOT_CER, 2, NEXT, from - from % 86_400, 30);
    let done = life.new_key(&gone(0..WEEKS), certificate, EMPTY_CRL);
    assert_eq!(done, Err(SetError::Spread));
    life.machine.sim().signer = signer;
    life.check();
    // In halves they pass, as the errors say.
    for half in [0..WEEKS / 2, WEEKS / 2..WEEKS] {
        show("32 deep deletions", &pages_of(&mut life, &CA, &gone(half)));
        life.check();
    }
}

/// A genesis with so many changes and so many octets of records.
fn large_genesis(changes: usize, octets: usize) -> Asks {
    let mut all = genesis().changes;
    let own = Asks::new(all.clone()).records().len();
    let more = changes - all.len();
    let name = |n: usize| format!("policy-{n:02}");
    // What a policy's record has beside its text.
    let beside = policy(&name(0), 0).len();
    let texts = octets - own - more * beside;
    all.extend((0..more).map(|n| {
        let len = texts / more + usize::from(n < texts % more);
        Ask::put(policy_path(&name(n)), policy(&name(n), len), None)
    }));
    let set = Asks::new(all);
    assert_eq!((set.changes.len(), set.records().len()), (changes, octets));
    set
}

/// The genesis alone takes 96 changes. It is one commit too, on the simulated
/// disk, and has room in the pages that the sets above are measured by.
#[test]
fn the_genesis_has_96_changes_and_no_other_set_has() {
    let most = GENESIS_CHANGES;
    let refused = Err(SetError::Invalid {
        why: aspis_authz::error::Why::LENGTH,
        index: None,
    });
    let mut life = Life::<Cheap>::new(1, cheap(TREE));
    let set = large_genesis(most + 1, 65_536);
    assert_eq!(life.turn(|s| set.found(s)).well(), refused);
    assert_eq!(life.service.phase(), Phase::NoRealm);

    let set = large_genesis(most, 65_536);
    {
        let mut sim = life.machine.sim();
        sim.pages.clear();
        sim.most_pages = 0;
    }
    assert_eq!(life.turn(|s| set.found(s)).well(), Ok(1));
    life.stored(&set);
    let pages = counted(&life);
    show("a genesis of 96 changes", &pages);
    // Fewer than the other sets have, of each kind.
    assert!(pages.records <= 23 && pages.log <= 20 && pages.nodes <= 7);
    life.check();
    life.restart(true);
    life.recover();
    life.check();

    // One more than 64 is refused as before, by both of the other methods.
    let people = |n| (1..=n).map(|n| Ask::put(person_path(n), person_record(n, true), None));
    let many = Asks::new(people(CHANGES as u64 + 1));
    assert_eq!(life.send(&REGISTRY, &many), refused.map(|_: u64| (0, true)));
    life.machine.sim().signer = cheap(NEXT);
    let from = life.machine.look().today().unwrap();
    let certificate = tree_from(ROOT_CER, 2, NEXT, from - from % 86_400, 30);
    assert_eq!(life.new_key(&many, certificate, EMPTY_CRL), refused);
    let set = Asks::new(people(CHANGES as u64));
    assert_eq!(life.new_key(&set, certificate, EMPTY_CRL), Ok(life.epoch));
    life.check();
}

/// What is kept for revocations and deletions can't be used up by others.
#[test]
fn usual_sets_leave_room_for_revocations() {
    let (mut life, policies) = full::<Cheap>(cheap(TREE));
    let mut n = policies;
    let full = loop {
        let new = (n..n + 8).map(|n| {
            let (path, record) = small(n);
            Ask::put(path, record, None)
        });
        life.machine.sim().now += 30 * SECOND;
        match life.send(&POLICY, &Asks::new(new)) {
            Ok(_) => n += 8,
            Err(e) => break e,
        }
        assert!(n < policies + 2_000, "the tree never fills");
    };
    assert_eq!(full, SetError::NoSpace);
    let used = life.service.state().unwrap().nodes.used();
    assert!(used <= NODES - NODES_KEPT && used > NODES - NODES_KEPT - 300);
    life.check();
    let marks = (0..64).map(|n| Ask::Revoke(small(n * 7).0.octets().to_vec()));
    life.make(&POLICY, &Asks::new(marks));
    let gone = (0..64).map(|n| {
        let (path, record) = small(n * 7 + 1);
        Ask::delete(path, &record)
    });
    life.make(&POLICY, &Asks::new(gone));
    life.check();
    assert_eq!(life.service.phase(), Phase::Serving);
}

const LONG: usize = 7_900;

/// Sets of 16 long records each, and their deletion.
fn sixteen(n: u32) -> (Asks, Asks) {
    let name = |i| format!("{n}-{i}");
    let new = |i| Ask::put(policy_path(&name(i)), policy(&name(i), LONG), None);
    let gone = |i| Ask::delete(policy_path(&name(i)), &policy(&name(i), LONG));
    (Asks::new((0..16).map(new)), Asks::new((0..16).map(gone)))
}

/// Sends a set after so many days, and lets the service do its work.
fn after(life: &mut Life<Cheap>, days: u64, set: &Asks) -> Result<(), SetError> {
    life.machine.sim().now += days * 86_400 * SECOND + set.takes();
    let done = life.send(&POLICY, set);
    life.idle();
    done.map(|(_, changed)| assert!(changed))
}

fn keeps(life: &mut Life<Cheap>, days: u32) {
    let record = |days| realm_record(realm(), days);
    let old = record(life.plain.keeps() as u32);
    let set = [Ask::put(
        aspis_tree::Key::Realm.path(),
        record(days),
        Some(old),
    )];
    life.machine.sim().signer = cheap(NEXT);
    let from = life.machine.look().today().unwrap();
    let certificate = tree_from(ROOT_CER, 2, NEXT, from - from % 86_400, 30);
    let done = life.new_key(&Asks::new(set), certificate, EMPTY_CRL);
    assert_eq!(done, Ok(life.epoch));
}

/// The log keeps the records of every set, so it is full first, unless old
/// parts of it go.
#[test]
fn the_records_end_with_their_room() {
    let mut life = Life::<Cheap>::founded(1, cheap(TREE));
    keeps(&mut life, 7);
    let mut n = 0;
    let end = loop {
        match after(&mut life, 5, &sixteen(n).0) {
            Ok(()) => n += 1,
            Err(e) => break e,
        }
        assert!(n < 100, "the records never fill");
    };
    assert_eq!(end, SetError::NoSpace);
    let units = life.service.state().unwrap().records.used();
    let most = UNITS - UNITS_KEPT;
    assert!(units <= most && units > most - 600, "{units}");
    assert!(life.log.erased > 40);
    life.check();
    // What is freed is used again.
    assert_eq!(after(&mut life, 5, &sixteen(0).1), Ok(()));
    assert_eq!(after(&mut life, 5, &sixteen(0).0), Ok(()));
    life.check();
}

/// Usual sets fill the log, then only deletions pass, and then those don't
/// either. A new key with a shorter time ends that.
#[test]
fn the_log_ends_with_its_room_and_goes_on() {
    let mut life = Life::<Cheap>::founded(1, cheap(TREE));
    let mut n = 0;
    let mut warned = false;
    let end = loop {
        match after(&mut life, 0, &sixteen(n).0) {
            Ok(()) => n += 1,
            Err(e) => break e,
        }
        warned |= life.service.status().log_filling;
        assert!(n < 100, "the log never fills");
    };
    let contents = |life: &Life<Cheap>| life.service.state().unwrap().contents();
    assert_eq!(end, SetError::LogFull);
    assert!(warned);
    let most = LOG_USUAL.contents;
    assert!(contents(&life) > most - 131_072 && contents(&life) <= most);
    life.check();
    for n in 0..n {
        assert_eq!(after(&mut life, 0, &sixteen(n).1), Ok(()));
    }
    assert!(contents(&life) <= most + Share::Writers(0).room().contents);
    life.restart(true);
    life.recover();
    life.check();
    assert_eq!(after(&mut life, 0, &sixteen(0).0), Err(SetError::LogFull));
    keeps(&mut life, 7);
    assert_eq!(after(&mut life, 0, &sixteen(0).0), Err(SetError::LogFull));
    // The set that was refused brings the time to erase what is old.
    assert_eq!(after(&mut life, 8, &sixteen(0).0), Err(SetError::LogFull));
    assert!(!life.service.status().log_filling);
    assert_eq!(after(&mut life, 0, &sixteen(0).0), Ok(()));
    life.check();
}
