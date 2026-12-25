// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The service's own work: what a revocation cut off is swept, what has
//! expired is collected, and the log's oldest part is erased and folded; and
//! how far each kind of change may fill the log.
//!
//! **`Life::follow` reads each entry that the service makes of itself,** and
//! holds it to what it may do: nothing that hasn't expired is deleted, and
//! nothing is erased before its time.

mod common;

use aspis_authz::{
    SetError,
    error::{WaitsFor, Why},
    limits::*,
    service::Phase,
    state::Used,
    world::SECOND,
};
use aspis_tree::Key;
use common::{Bound, full::*, model::*, papers::*, records::*, sim::*};

const MS: u64 = SECOND / 1000;
const DAYS: u64 = 86_400 * SECOND;

fn founded() -> Life<Cheap> {
    Life::founded(1, cheap(TREE))
}

fn new_person(n: u64) -> Asks {
    Asks::new([Ask::put(person_path(n), person_record(n, true), None)])
}

fn gone(n: u64) -> Ask {
    Ask::Revoke(person_path(n).octets().to_vec())
}

/// The change of the realm's record that keeps the log for so many days.
fn keeps(life: &Life<Cheap>, days: u32) -> Asks {
    let old = realm_record(realm(), life.plain.keeps() as u32);
    let new = realm_record(realm(), days);
    Asks::new([Ask::put(Key::Realm.path(), new, Some(old))])
}

/// A new key with this set.
fn new_key(life: &mut Life<Cheap>, set: &Asks) -> Result<u64, SetError> {
    let was = std::mem::replace(&mut life.machine.sim().signer, cheap(NEXT));
    let generation = life.service.status().generation + 1;
    let from = life.machine.look().today().unwrap();
    let certificate = tree_from(ROOT_CER, generation, NEXT, from - from % 86_400, 90);
    let done = life.new_key(set, certificate, EMPTY_CRL);
    if done.is_err() {
        life.machine.sim().signer = was;
    }
    done
}

/// The realm keeps its log for so many days, under a new key.
fn keep(life: &mut Life<Cheap>, days: u32) {
    let set = keeps(life, days);
    new_key(life, &set).unwrap();
}

fn links(life: &Life<Cheap>) -> u64 {
    let realm = life.service.state().unwrap().realm.unwrap();
    realm.newest.number - realm.folded.number
}

// ---- The sweep ----------------------------------------------------------

/// Leaves and an older marker wait, until no more fit.
#[test]
fn no_more_revoked_branches_wait_than_there_is_room_for() {
    let mut life = founded();
    // A grant that is revoked, beside one that isn't.
    let mut n = 0;
    let head = Head::new(object(1), 1, 2);
    let of = |life: &Life<Cheap>, n| GrantAt::new(object(1), Place(1, n, 0, 0), life.next(), 0);
    let set = [
        head.put(None),
        of(&life, 1).put(None),
        of(&life, 2).put(None),
    ];
    let set = Asks::new(set).next(life.next());
    life.make(&POLICY, &set);
    let one = Asks::new([Ask::Revoke(Place(1, 1, 0, 0).branch(&object(1)))]);
    life.make(&POLICY, &one);
    // The other grant, and the marker of the first.
    let all = Asks::new([Ask::Revoke(generation(&object(1), 1))]);
    life.make(&POLICY, &all);
    let waits = |life: &Life<Cheap>| life.service.state().unwrap().sweeps.len();
    let most = Room::USUAL.sweeps;
    while waits(&life) < most {
        let some = (most - waits(&life)).min(64) as u64;
        let new =
            (n + 1..=n + some).map(|n| Ask::put(person_path(n), person_record(n, true), None));
        life.make(&REGISTRY, &Asks::new(new));
        life.make(&REGISTRY, &Asks::new((n + 1..=n + some).map(gone)));
        n += some;
        assert!(n < 2_000, "the table never fills");
    }
    life.check();
    let waiting = Err(SetError::NotNow(WaitsFor::SWEEPS));
    // What cuts nothing off goes on.
    let more = (5_001..=5_064).map(|n| Ask::put(person_path(n), person_record(n, true), None));
    life.make(&REGISTRY, &Asks::new(more));
    assert_eq!(life.send(&REGISTRY, &Asks::new([gone(5_001)])), waiting);
    // A new key can always bring a whole set, also on a restored disk, where
    // nothing is swept.
    let more = Asks::new((5_001..=5_064).map(gone));
    assert_eq!(new_key(&mut life, &more), Ok(life.epoch));
    assert_eq!(waits(&life), Room::ROOT.sweeps);
    life.check();
    life.make(&REGISTRY, &new_person(9_000));
    assert_eq!(life.send(&REGISTRY, &Asks::new([gone(9_000)])), waiting);
    // It is all swept, also after a restart, and the log says what it was.
    life.restart(true);
    life.recover();
    life.check();
    life.all_removed();
    // 64 more than fill the table, the two grants and the marker.
    assert_eq!(life.log.removed.len(), n as usize + 64 + 3);
    life.make(&REGISTRY, &Asks::new([gone(9_000)]));
    life.idle();
    life.check();
    life.all_removed();
}

/// Branches of many nodes, whose sweep the program's end interrupts.
#[test]
fn a_wide_revocation_is_swept_in_pieces() {
    let (mut life, _) = full::<Cheap>(cheap(TREE));
    let marks = (0..WEEKS).map(|n| Ask::Revoke(week(issuer(1), 3_000 + n)));
    let used = |life: &Life<Cheap>| life.service.state().unwrap().nodes.used();
    let before = used(&life);
    life.make(&CA, &Asks::new(marks));
    let mut bound = Bound::new(200, 60);
    let mut pieces = 0;
    while !life.service.state().unwrap().sweeps.is_empty() {
        bound.step();
        let was = used(&life);
        life.turn(|s| s.background()).well();
        let freed = was - used(&life);
        assert!(freed <= SWEEP_NODES as u32);
        if freed > 0 {
            pieces += 1;
            // The bitmaps, the rows, the branches and the header; and an
            // entry with a link.
            let pages = life.machine.look().most_pages;
            assert!(pages <= SET_PAGES as usize);
            if pieces % 5 == 0 {
                life.begin();
            }
        }
        assert!(life.service.state().unwrap().sweeps.len() <= SWEEPS);
    }
    // Each week has a branch above each two of its certificates.
    assert_eq!(pieces, (WEEKS * 61).div_ceil(SWEEP_NODES as u32));
    assert_eq!(used(&life), before - WEEKS * 60);
    life.check();
    life.all_removed();
}

/// Each piece of each kind, with one call that goes wrong. Whatever it was,
/// the work is done once in the end.
#[test]
fn upkeep_is_whole_or_not_there_wherever_it_stops() {
    let swept = || {
        let mut life = founded();
        life.make(&REGISTRY, &new_person(1));
        life.make(&REGISTRY, &Asks::new([gone(1)]));
        life
    };
    let expired = || {
        let mut life = founded();
        let head = Head::new(object(1), 1, 1);
        let mut grant = GrantAt::new(object(1), Place(1, 1, 0, 0), 2, 0);
        grant.expires = life.machine.look().today();
        let set = Asks::new([head.put(None), grant.put(None)]).next(2);
        life.make(&POLICY, &set);
        life.machine.sim().now += 2 * DAYS;
        life
    };
    let old = || {
        let mut life = founded();
        keep(&mut life, 7);
        life.machine.sim().now += 8 * DAYS;
        life
    };
    let folds = || {
        let mut life = founded();
        long_log(&mut life, 24_700, 20_000, 1 << 16);
        life.begin();
        life.make(&REGISTRY, &new_person(1));
        life
    };
    type Make<'a> = (
        &'a dyn Fn() -> Life<Cheap>,
        usize,
        &'a dyn Fn(&mut Life<Cheap>) -> bool,
    );
    let cases: [Make<'_>; 4] = [
        (&swept, 1, &|life| {
            life.all_removed();
            life.log.removed.len() == 1
        }),
        (&expired, 1, &|life| {
            life.collected.len() == 1 && life.plain.records.len() == 6
        }),
        (&old, 1, &|life| life.log.erased == 2),
        (&folds, 7, &|life| life.log.folded == 1_024),
    ];
    for (case, (make, step, is_done)) in cases.into_iter().enumerate() {
        let mut life = make();
        life.machine.sim().all_well();
        life.idle();
        assert!(is_done(&mut life), "case {case}");
        let calls = life.machine.look().trace.len();
        for n in (0..calls).step_by(step) {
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
                Fate::Silent { done: false },
                Fate::Refused,
            ] {
                let mut life = make();
                life.machine.sim().reset(move |i, _| match i == n {
                    true => fate,
                    false => Fate::Well(MS),
                });
                life.idle();
                life.check();
                // What failed is tried again in a minute, and a pass for what
                // has expired begins in an hour. A service that has just
                // begun waits a day until it relies on the date.
                life.machine.sim().all_well();
                for wait in [60, 3_600, 86_400] {
                    life.machine.sim().now += wait * SECOND;
                    life.idle();
                }
                life.check();
                assert!(is_done(&mut life), "case {case}, call {n}: {fate:?}");
                assert_eq!(life.service.phase(), Phase::Serving);
            }
        }
    }
}

// ---- Collection -----------------------------------------------------------

/// Expired grants go a day later, those beneath first, and none that
/// something beneath still needs.
#[test]
fn grants_go_a_day_after_they_expired() {
    let mut life = founded();
    let today = life.machine.look().today().unwrap();
    let day = 86_400;
    // When each grant ends, in days from now.
    let ends = [
        (Place(1, 1, 0, 0), Some(10)),
        (Place(1, 1, 1, 0), Some(9)),
        (Place(1, 1, 1, 1), Some(8)),
        // One beneath stays, so the two above it do.
        (Place(1, 2, 0, 0), Some(10)),
        (Place(1, 2, 1, 0), Some(10)),
        (Place(1, 2, 1, 1), None),
        (Place(1, 2, 2, 0), Some(10)),
        // A revoked one beneath keeps it too.
        (Place(1, 3, 0, 0), Some(10)),
        (Place(1, 3, 1, 0), Some(10)),
        (Place(1, 4, 0, 0), Some(30)),
        (Place(1, 5, 0, 0), None),
    ];
    let head = Head::new(object(1), 1, 5);
    let grants: Vec<GrantAt> = ends
        .iter()
        .map(|(place, end)| {
            let mut grant = GrantAt::new(object(1), *place, 2, 3 - place.depth());
            let beneath = |p: &Place| match place.depth() {
                1 => p.1 == place.1 && p.depth() == 2,
                2 => (p.1, p.2) == (place.1, place.2) && p.depth() == 3,
                _ => false,
            };
            grant.children = ends.iter().filter(|(p, _)| beneath(p)).count() as u16;
            grant.expires = end.map(|end| today + end * day);
            grant
        })
        .collect();
    let new = grants.iter().map(|g| g.put(None)).chain([head.put(None)]);
    life.make(&POLICY, &Asks::new(new).next(2));
    let mark = Asks::new([Ask::Revoke(Place(1, 3, 1, 0).branch(&object(1)))]);
    life.make(&POLICY, &mark);
    let left = |life: &mut Life<Cheap>, seconds: i64| {
        life.machine.sim().now = ((seconds) as u64) * SECOND;
        life.idle();
        life.check();
        let gone = std::mem::take(&mut life.collected);
        let gone = gone.iter().map(|path| {
            let at = grants.iter().position(|g| g.path() == *path);
            ends[at.unwrap()].0
        });
        gone.collect::<Vec<_>>()
    };
    let base = life.machine.look().today().unwrap() - today;
    assert!(base < 600);
    // A second before its day is over, nothing has gone.
    assert_eq!(left(&mut life, 9 * day - 1), []);
    // The passes are an hour apart.
    assert_eq!(left(&mut life, 9 * day + 3_600), [Place(1, 1, 1, 1)]);
    assert_eq!(left(&mut life, 10 * day + 7_200), [Place(1, 1, 1, 0)]);
    let next = [Place(1, 1, 0, 0), Place(1, 2, 2, 0)];
    assert_eq!(left(&mut life, 11 * day + 10_800), next);
    assert_eq!(left(&mut life, 100 * day), [Place(1, 4, 0, 0)]);
    assert_eq!(left(&mut life, 300 * day), []);
    // Its number isn't given again.
    let mut again = grants[0];
    again.epoch = life.next();
    let set = Asks::new([again.put(None)]).next(life.next());
    let done = life.send(&POLICY, &set);
    let wrong = SetError::Invalid {
        why: Why::INDEX,
        index: Some(0),
    };
    assert_eq!(done, Err(wrong));
}

/// Certificates go by whole weeks, in sets of 64, one a minute.
#[test]
fn certificates_go_by_whole_weeks() {
    const WEEK: i64 = 604_800;
    let mut life = founded();
    let today = life.machine.look().today().unwrap();
    let first = (today / WEEK) as u32 + 1;
    for week in [first, first + 1] {
        for part in 0..3 {
            let new = (0..50).map(|n| {
                let n = part * 50 + n;
                let record = certificate(issuer(1), week, n);
                Ask::put(certificate_path(issuer(1), week, n), record, None)
            });
            life.make(&CA, &Asks::new(new));
        }
    }
    let end = |week: u32| (i64::from(week) + 1) * WEEK + 86_400 - today;
    let at = |life: &mut Life<Cheap>, seconds: i64| {
        life.machine.sim().now = seconds as u64 * SECOND;
        life.idle();
        life.collected.len()
    };
    assert_eq!(at(&mut life, end(first) - 1), 0);
    // The date is asked for once a minute, and the pass is an hour away.
    let mut counts = Vec::new();
    for minute in 0..70 {
        let now = end(first) + minute * 60;
        let count = at(&mut life, now);
        if counts.last() != Some(&count) {
            counts.push(count);
        }
    }
    assert_eq!(counts, [0, 64, 128, 150]);
    life.check();
    assert_eq!(at(&mut life, end(first + 1) - 1), 150);
    for _ in 0..4 {
        let now = life.machine.look().now / SECOND + 3_600;
        at(&mut life, now as i64);
    }
    assert_eq!(life.collected.len(), 300);
    // The issuers' heads stay.
    assert!(life.plain.records.contains_key(&issuer_path(issuer(1))));
    life.check();
}

/// Without a date, nothing has expired and nothing is old.
#[test]
fn nothing_goes_without_a_date() {
    let mut life = founded();
    keep(&mut life, 7);
    let record = certificate(issuer(1), 2_900, 1);
    let set = [Ask::put(
        certificate_path(issuer(1), 2_900, 1),
        record,
        None,
    )];
    let date = life.machine.sim().date.take();
    life.make(&CA, &Asks::new(set));
    for _ in 0..5 {
        life.machine.sim().now += 100 * DAYS;
        life.idle();
    }
    assert_eq!((life.collected.len(), life.log.erased), (0, 0));
    // The certificate goes once there is a date. The entry that brought it
    // has none, so it counts from that deletion's, a week from now, which is
    // in a segment of its own since the first is old.
    life.machine.sim().date = date;
    life.machine.sim().now += 3_600 * SECOND;
    life.idle();
    assert_eq!((life.collected.len(), life.log.erased), (1, 0));
    life.machine.sim().now += 7 * DAYS;
    life.idle();
    assert_eq!(life.log.erased, 0);
    life.machine.sim().now += DAYS;
    life.idle();
    assert_eq!(life.log.erased, 3);
    life.check();
}

/// What the pass has found may have changed when the set is made. The rest
/// goes all the same.
#[test]
fn what_has_changed_since_is_left_out() {
    let mut life = founded();
    let today = life.machine.look().today().unwrap();
    let places: Vec<Place> = (1..=6).map(|n| Place(1, n, 0, 0)).collect();
    let grants: Vec<GrantAt> = places
        .iter()
        .map(|place| GrantAt {
            expires: Some(today),
            ..GrantAt::new(object(1), *place, 2, 1)
        })
        .collect();
    let head = Head::new(object(1), 1, 6);
    let new = grants.iter().map(|g| g.put(None)).chain([head.put(None)]);
    life.make(&POLICY, &Asks::new(new).next(2));
    life.machine.sim().now += 3 * DAYS;
    // The pass reads, and makes no set yet.
    let mut bound = Bound::new(10, 10);
    let reads = |life: &Life<Cheap>| {
        let sim = life.machine.look();
        let record = |op: &&Op| **op == Op::Read(aspis_authz::world::File::Records);
        sim.trace.iter().filter(record).count()
    };
    life.machine.sim().all_well();
    while reads(&life) < 6 {
        bound.step();
        life.turn(|s| s.background()).well();
    }
    assert_eq!(life.epoch, 2);
    // One lives longer now, one is revoked, one is deleted, and one has got
    // one beneath it.
    let longer = GrantAt {
        expires: None,
        ..grants[0]
    };
    let above = GrantAt {
        children: 1,
        ..grants[3]
    };
    let beneath = GrantAt::new(object(1), Place(1, 4, 1, 0), 3, 0);
    let set = Asks::new([
        longer.put(Some(&grants[0])),
        Ask::Revoke(places[1].branch(&object(1))),
        Ask::delete(grants[2].path(), &grants[2].octets()),
        above.put(Some(&grants[3])),
        beneath.put(None),
    ]);
    assert_eq!(life.send(&POLICY, &set.next(3)), Ok((3, true)));
    life.idle();
    let gone = [grants[4].path(), grants[5].path()];
    assert_eq!(life.collected, gone);
    life.check();
}

/// Deletions that lie so far apart that a whole set of them would change too
/// many pages are made in smaller ones.
#[test]
fn collection_goes_on_in_smaller_sets() {
    const DEEP: u64 = 31;
    let mut life = founded();
    let object = |i: u64, bit: Option<u64>| {
        let sequence = (i << 40) + bit.map_or(0, |bit| 1 << bit);
        id(sequence, aspis_object_id::Class::GENERAL)
    };
    let today = life.machine.look().today().unwrap();
    // Each grant lies beneath as many branches as its object has neighbors.
    for i in 1..=64 {
        let main = object(i, None);
        let epoch = life.next();
        let grant = GrantAt {
            expires: Some(today + 86_400),
            ..GrantAt::new(main, Place(1, 1, 0, 0), epoch, 0)
        };
        let heads = (0..DEEP).map(|bit| Head::new(object(i, Some(bit)), 1, 0).put(None));
        let new = [Head::new(main, 1, 1).put(None), grant.put(None)];
        life.make(&POLICY, &Asks::new(heads.chain(new)).next(epoch));
    }
    fill(&mut life);
    assert!(life.collected.is_empty());
    life.machine.sim().now += 3 * DAYS;
    let mut sets = Vec::new();
    for _ in 0..10 {
        life.idle();
        let gone = std::mem::take(&mut life.collected).len();
        if gone > 0 {
            sets.push(gone);
        }
        life.machine.sim().now += 60 * SECOND;
    }
    println!("{sets:?}");
    assert_eq!(sets.iter().sum::<usize>(), 64);
    assert!(sets.len() > 1 && sets.iter().all(|n| *n <= 32), "{sets:?}");
    life.check();
}

// ---- The log's end --------------------------------------------------------

#[test]
fn the_oldest_part_of_the_log_goes() {
    let mut life = founded();
    keep(&mut life, 7);
    life.make(&REGISTRY, &new_person(1));
    life.idle();
    let entry = |life: &mut Life<Cheap>, epoch| life.turn(|s| s.changes(&REPLICA, epoch, 0)).well();
    life.machine.sim().now += 7 * DAYS;
    life.idle();
    assert_eq!(life.log.erased, 0);
    assert!(entry(&mut life, 1).is_ok());
    life.machine.sim().now += DAYS;
    life.idle();
    assert_eq!((life.log.erased, life.log.newest), (3, 4));
    for epoch in 1..=3 {
        let gone = Err(aspis_authz::ReadError::Gone);
        assert_eq!(entry(&mut life, epoch), gone);
    }
    life.check();
    life.restart(true);
    life.recover();
    life.check();
    // An entry that says only what was erased stays, or there would be
    // another one each week for ever.
    for _ in 0..5 {
        life.machine.sim().now += 30 * DAYS;
        life.idle();
    }
    assert_eq!((life.log.erased, life.log.newest), (3, 4));
    // Until there is something else.
    life.make(&REGISTRY, &new_person(2));
    life.machine.sim().now += 60 * DAYS;
    life.idle();
    // Both go, and leave an entry each.
    assert_eq!((life.log.erased, life.log.newest), (5, 7));
    for _ in 0..3 {
        life.machine.sim().now += 60 * DAYS;
        life.idle();
        assert_eq!((life.log.erased, life.log.newest), (7, 8));
    }
    life.check();
}

/// Nothing goes early because the node's clock was wrong for a while.
#[test]
fn a_clock_that_was_set_back_erases_nothing() {
    let entry = |life: &mut Life<Cheap>, n| life.turn(|s| s.entry(n, true, 0)).well();
    let mut life = founded();
    life.make(&REGISTRY, &new_person(1));
    life.idle();
    life.machine.sim().wrong = -366 * 86_400;
    life.make(&REGISTRY, &new_person(2));
    life.idle();
    life.machine.sim().wrong = 0;
    // Days with nobody else, in each of which the service does its work.
    let day = |life: &mut Life<Cheap>| {
        life.machine.sim().now += DAYS;
        life.idle();
    };
    for _ in 0..360 {
        day(&mut life);
    }
    assert_eq!(life.log.erased, 0);
    assert!((1..=3).all(|n| entry(&mut life, n).is_ok()));
    // The last one counts from the next with a date that can be right. It is
    // in a segment of its own, since the first is old.
    life.make(&REGISTRY, &new_person(3));
    for _ in 0..360 {
        day(&mut life);
    }
    assert_eq!(life.log.erased, 0);
    for _ in 0..8 {
        day(&mut life);
    }
    assert_eq!(life.log.erased, 4);
    life.check();
}

/// Neither because it was ahead. And what was dated then goes too, a year
/// after somebody could see that it was wrong.
#[test]
fn a_clock_that_was_ahead_erases_nothing() {
    let mut life = founded();
    let today = life.machine.look().today().unwrap();
    // A grant that has not expired either.
    let mut grant = GrantAt::new(object(1), Place(1, 1, 0, 0), 2, 0);
    grant.expires = Some(today + 30 * 86_400);
    let head = Head::new(object(1), 1, 1).put(None);
    life.make(&POLICY, &Asks::new([head, grant.put(None)]).next(2));
    life.idle();
    life.machine.sim().wrong = 1_000 * 86_400;
    let hours = |life: &mut Life<Cheap>, hours| {
        for _ in 0..hours {
            life.machine.sim().now += 3_600 * SECOND;
            life.idle();
        }
    };
    hours(&mut life, 10);
    life.make(&REGISTRY, &new_person(2));
    hours(&mut life, 10);
    life.machine.sim().wrong = 0;
    hours(&mut life, 48);
    assert_eq!((life.log.erased, life.collected.len()), (0, 0));
    life.make(&REGISTRY, &new_person(3));
    for _ in 0..363 {
        hours(&mut life, 1);
        life.machine.sim().now += 23 * 3_600 * SECOND;
    }
    assert_eq!((life.log.erased, life.collected.len()), (0, 1));
    for _ in 0..5 {
        hours(&mut life, 24);
    }
    assert!(life.log.erased >= 3, "{}", life.log.erased);
    life.check();
}

/// A quiet realm that keeps its log for ever still has rows for segments.
#[test]
fn the_rows_for_segments_never_run_out() {
    let mut life = founded();
    keep(&mut life, 10_000);
    for n in 1..=100 {
        life.machine.sim().now += 31 * DAYS;
        life.make(&REGISTRY, &new_person(n));
        life.idle();
    }
    let state = life.service.state().unwrap();
    let rows = state.segments.iter().flatten().count();
    assert_eq!(rows, SEGMENTS - SEGMENTS_KEPT);
    assert_eq!(life.log.erased, 0);
    life.check();
}

/// The octets that an entry of this set takes, in a log that is long.
fn len_of(act: &dyn Fn(&mut Life<Cheap>)) -> u64 {
    let mut life = founded();
    let contents = |life: &Life<Cheap>| life.service.state().unwrap().contents();
    let before = contents(&life);
    act(&mut life);
    contents(&life) - before
}

/// How much is used of the shares, on the disk of a service that starts next.
fn uses(life: &mut Life<Cheap>, shares: [(u64, u64); SHARES]) {
    life.machine.sim().change_state(|state| {
        state.shares = shares.map(|(contents, links)| Used {
            contents: contents as u32,
            links: links as u32,
        });
    });
}

/// Usual sets fill the log up to their limit, to the last octet and to the
/// last link. Each other kind of change then has a share of its own, and the
/// root the rest.
#[test]
fn each_share_of_the_log_is_its_owners() {
    let usual = |life: &mut Life<Cheap>| life.send(&REGISTRY, &new_person(2)).map(|_| ());
    let person = |life: &mut Life<Cheap>| {
        let set = Asks::new([gone(0)]);
        life.send(&REGISTRY, &set).map(|_| ())
    };
    let grants = |life: &mut Life<Cheap>| {
        let set = Asks::new([Ask::Revoke(template_path(0).octets().to_vec())]);
        life.send(&POLICY, &set).map(|_| ())
    };
    let account = |life: &mut Life<Cheap>| {
        let set = Asks::new([gone(0)]);
        life.send(&PROVIDER, &set).map(|_| ())
    };
    let nothing = |life: &mut Life<Cheap>| {
        let set = Asks::new([gone(77)]);
        life.send(&REGISTRY, &set).map(|_| ())
    };
    let root = |life: &mut Life<Cheap>| life.new_crl(crl(2)).map(|_| ());
    type Act<'a> = &'a dyn Fn(&mut Life<Cheap>) -> Result<(), SetError>;
    // The links, the octets and what is used of each share before it, and
    // whether it fits.
    type Case<'a> = (Act<'a>, u64, u64, [(u64, u64); SHARES], bool);
    let full = Err(SetError::LogFull);
    let of = |act: Act<'_>| len_of(&|life| act(life).unwrap());
    let (end, more) = (LOG_USUAL, Share::Writers(0).room());
    let none = [(0, 0); SHARES];
    let all = (more.contents, more.links);
    // All the other writers' shares are used up.
    let others = |n: usize, used| {
        let mut shares = none;
        shares[..4].fill(all);
        shares[6] = all;
        shares[n] = used;
        shares
    };
    let mid = more.contents * 4;
    #[rustfmt::skip]
    let cases: [Case<'_>; 21] = [
        (&usual, end.links - 1, 1 << 20, none, true),
        (&usual, end.links, 1 << 20, none, false),
        (&usual, 1_000, end.contents - of(&usual), none, true),
        (&usual, 1_000, end.contents - of(&usual) + 1, none, false),
        // A marker of what never was takes nothing away.
        (&nothing, 1_000, end.contents - of(&nothing), none, true),
        (&nothing, 1_000, end.contents - of(&nothing) + 1, none, false),
        (&nothing, end.links, 1 << 20, none, false),
        // Each tree's writer has the same room, whatever the others used.
        (&person, 1_000, end.contents + mid, others(1, (more.contents - of(&person), 0)), true),
        (&person, 1_000, end.contents + mid, others(1, (more.contents - of(&person) + 1, 0)), false),
        (&person, end.links + 1_500, 1 << 20, others(1, (0, more.links - 1)), true),
        (&person, end.links + 1_500, 1 << 20, others(1, (0, more.links)), false),
        (&grants, 1_000, end.contents + mid, others(0, (more.contents - of(&grants), 0)), true),
        (&grants, 1_000, end.contents + mid, others(0, (more.contents - of(&grants) + 1, 0)), false),
        // The provider takes people away too, and not from the registry's.
        (&account, 1_000, end.contents + mid, others(6, (more.contents - of(&account), 0)), true),
        (&account, 1_000, end.contents + mid, others(6, (more.contents - of(&account) + 1, 0)), false),
        (&account, end.links + 1_500, 1 << 20, others(6, (0, more.links - 1)), true),
        (&account, end.links + 1_500, 1 << 20, others(6, (0, more.links)), false),
        (&root, LINKS - 1, 1 << 20, none, true),
        (&root, LINKS, 1 << 20, none, false),
        (&root, 1_000, CONTENTS - of(&root), none, true),
        (&root, 1_000, CONTENTS - of(&root) + 1, none, false),
    ];
    for (i, (act, links, octets, shares, fits)) in cases.into_iter().enumerate() {
        let mut life = founded();
        long_log(&mut life, links, links / 2, octets);
        uses(&mut life, shares);
        life.begin();
        assert!(life.service.status().log_filling);
        let want = if fits { Ok(()) } else { full };
        assert_eq!(act(&mut life), want, "case {i}");
        life.check();
        // Whoever has a share of its own goes on.
        if i < 7 {
            assert_eq!(person(&mut life), Ok(()), "case {i}");
        }
        life.check();
    }
}

/// What the shares have used is forgotten once the log has room for usual
/// sets again.
#[test]
fn a_share_comes_back_when_the_log_has_room() {
    let used = |life: &Life<Cheap>| life.service.state().unwrap().shares;
    let mut life = founded();
    let more = Share::Writers(1).room();
    long_log(&mut life, 1_000, 500, LOG_USUAL.contents + 100);
    let mut shares = [(0, 0); SHARES];
    shares[1] = (more.contents - 10, 7);
    uses(&mut life, shares);
    life.begin();
    // It hears the date.
    life.idle();
    let full = Err(SetError::LogFull);
    assert_eq!(life.send(&REGISTRY, &Asks::new([gone(0)])), full);
    // The links weren't past their usual part.
    assert_eq!(used(&life)[1].links, 7);
    // A year later the old part goes, and what is used with it.
    life.machine.sim().now += 367 * DAYS;
    life.idle();
    assert!(life.log.erased >= 500);
    life.make(&REGISTRY, &new_person(1));
    let done = life.send(&REGISTRY, &Asks::new([gone(0)]));
    assert_eq!(done, Ok((life.epoch, true)));
    assert_eq!(used(&life), [Used::default(); SHARES]);
    life.check();
}

/// The service's own work has shares too.
#[test]
fn sweeps_and_collection_leave_room_for_the_root() {
    let revoked = |mut life: Life<Cheap>| {
        for part in 0..5 {
            let all = || (1..=64).map(|n| part * 64 + n);
            let new = all().map(|n| Ask::put(person_path(n), person_record(n, true), None));
            life.make(&REGISTRY, &Asks::new(new));
            life.make(&REGISTRY, &Asks::new(all().map(gone)));
        }
        life
    };
    let waits = |life: &Life<Cheap>| life.service.state().unwrap().sweeps.len();
    let room = Share::Sweeps.room();
    let sweeps = |used| {
        let mut shares = [(0, 0); SHARES];
        shares[4] = used;
        shares
    };
    // The first piece fits, and then nothing does.
    let mut life = revoked(founded());
    let most = LOG_USUAL.links + 2_100;
    long_log(&mut life, most, 11, 1 << 20);
    uses(&mut life, sweeps((0, room.links - 1)));
    life.begin();
    let mut turns = Bound::new(10, 10);
    while waits(&life) == 320 {
        turns.step();
        life.turn(|s| s.background()).well();
    }
    assert_eq!((waits(&life), links(&life)), (64, most + 1));
    // Folding makes room, but not enough while the rest is there.
    life.idle();
    assert_eq!((waits(&life), life.log.folded), (64, 10));
    assert_eq!(life.new_crl(crl(2)), Ok(life.epoch));
    life.check();
    // 320 leaves in two pieces.
    let entries = 320 * 71;
    let mut life = revoked(founded());
    long_log(&mut life, 1_000, 11, LOG_USUAL.contents + 100);
    uses(&mut life, sweeps((room.contents - entries, 0)));
    life.begin();
    life.idle();
    assert_eq!(waits(&life), 64);
    assert_eq!(life.new_crl(crl(2)), Ok(life.epoch));
    // Once the old part is erased, the rest is swept.
    life.machine.sim().now += 400 * DAYS;
    life.idle();
    life.machine.sim().now += 60 * SECOND;
    life.idle();
    assert_eq!(waits(&life), 0);
    life.all_removed();
    life.check();
}

/// A log that is full of what a year must keep. A new key with a shorter time
/// makes room, and what was refused goes on.
#[test]
fn a_shorter_time_is_the_way_out_of_a_full_log() {
    let len = len_of(&|life| keep(life, 7));
    let mut life = founded();
    // To the last octet, and nearly to the last link.
    long_log(&mut life, LINKS - 1, 10, CONTENTS - len);
    life.begin();
    // It hears the date.
    life.idle();
    let full = Err(SetError::LogFull);
    assert_eq!(life.send(&REGISTRY, &new_person(1)), full);
    // Nothing is old enough yet.
    life.machine.sim().now += 20 * DAYS;
    life.idle();
    assert_eq!(life.log.erased, 10);
    assert_eq!(life.send(&REGISTRY, &new_person(1)), full);
    let set = keeps(&life, 7);
    assert_eq!(new_key(&mut life, &set), Ok(2));
    assert_eq!(life.service.state().unwrap().contents(), CONTENTS);
    assert_eq!(links(&life), LINKS);
    life.check();
    assert_eq!(life.new_crl(crl(2)), full.map(|_: (u64, bool)| 0));
    // Each of the old segments goes, and links with them.
    let mut bound = Bound::new(200, 60);
    let mut most = 0;
    while life.log.erased < LINKS - 1 {
        bound.step();
        let was = life.log.folded;
        life.turn(|s| s.background()).well();
        most = most.max(life.log.folded - was);
        life.check();
    }
    assert_eq!(most, FOLD);
    life.idle();
    assert!(links(&life) < LINKS / 4 * 3 && links(&life) > LINKS / 4 * 3 - FOLD);
    assert!(!life.service.status().log_filling);
    life.make(&REGISTRY, &new_person(1));
    life.check();
    life.restart(true);
    life.recover();
    life.check();
}

/// The ring of links goes round, and the chain holds from the fold.
#[test]
fn the_links_go_round() {
    let mut life = founded();
    // Two thirds of the way, all of it erased but the last.
    long_log(&mut life, LINKS - 10, LINKS - 20, 4_096);
    life.begin();
    // The newest epoch's own link is never folded, so another one comes first.
    assert_eq!(life.new_crl(crl(2)), Ok(2));
    life.idle();
    for n in 1..=40 {
        life.make(&REGISTRY, &new_person(n));
        life.idle();
    }
    assert!(life.log.newest > LINKS + 10);
    life.check();
    // Those that the test itself made have no entries to look at.
    life.seen.0.retain(|number, _| *number <= LINKS - 10);
    life.restart(true);
    life.recover();
    life.check();
    let folded = life.log.folded;
    assert!(folded > 8_000, "{folded}");
}

// ---- When none of it is done ------------------------------------------------

/// A restored disk is left as it is, and so is one whose epoch waits for its
/// signature.
#[test]
fn there_is_no_upkeep_but_in_serving() {
    let ready = || {
        let mut life = founded();
        keep(&mut life, 7);
        life.make(&REGISTRY, &new_person(1));
        life.make(&REGISTRY, &Asks::new([gone(1)]));
        life
    };
    let mut life = ready();
    life.machine.sim().moves(8, Some(authority(9)));
    life.restart(true);
    life.machine.sim().all_well();
    life.idle();
    life.machine.sim().now += 100 * DAYS;
    life.idle();
    assert_eq!(life.service.phase(), Phase::Restored);
    assert_eq!((life.log.newest, life.log.erased), (4, 0));
    // The new key ends that.
    assert_eq!(new_key(&mut life, &Asks::default()), Ok(5));
    life.idle();
    life.all_removed();
    life.check();

    let mut life = ready();
    life.machine.sim().reset(|_, op| match op {
        Op::Sign => Fate::Refused,
        _ => Fate::Well(MS),
    });
    assert!(life.send(&REGISTRY, &new_person(2)).is_err());
    assert!(life.settle(&new_person(2)));
    let mut bound = Bound::new(200, 10);
    let until = life.machine.look().now + 2 * DAYS;
    while bound_left(&life, until) {
        bound.step();
        life.turn(|s| s.background()).well();
        life.machine.sim().now += 3_600 * SECOND;
    }
    assert_eq!(life.service.phase(), Phase::Unsigned);
    assert_eq!(life.log.newest, 5);
    life.recover();
    life.all_removed();
    life.check();
}

fn bound_left(life: &Life<Cheap>, until: u64) -> bool {
    life.machine.look().now < until
}
