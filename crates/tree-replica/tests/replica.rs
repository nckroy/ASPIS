// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The copy of the tree, against a source that lies, forks, is late and moves
//! on.

mod common;

use std::collections::BTreeMap;

use aspis_tree::{Item, Key, Prefix, hash};
use aspis_tree_replica::{
    Bounds, Next, Pins, Problem, Replica, Roots, Seen, Time, Tree,
    replica::{FOLLOW, STARTS},
    source::Refused,
    tree::Held,
};
use aspis_x509::EnterpriseNumber;
use common::{
    BOUNDS, MS, SECOND, at,
    authz::{Rng, check::Plain, papers::*, records::*},
    model::*,
    papers::Papers,
    settle,
};

fn replica(model: &Model) -> Replica<Model> {
    bounded(model, BOUNDS)
}

fn bounded(model: &Model, bounds: Bounds) -> Replica<Model> {
    let pins = Pins {
        realm: realm(),
        domain: DOMAIN,
        root_certificate: ROOT_CER,
        seen: Seen::default(),
    };
    let number = Some(EnterpriseNumber::example());
    Replica::new(
        Roots::new(model.clone(), number, &pins, 1).unwrap(),
        bounds,
        1,
    )
}

fn epoch(replica: &Replica<Model>, now: Time) -> Option<u64> {
    replica.decide_on(now).ok().map(Tree::epoch)
}

/// The tree as a plain map, read in both of its ways.
fn plain(tree: &Tree) -> Plain {
    let mut out = Plain::default();
    let everything = Prefix::from_octets(0, [0; 33]).unwrap();
    for item in tree.items(everything, None) {
        match item.unwrap() {
            (Item::Leaf { path, record }, Some(octets)) => {
                assert_eq!(hash::record(octets), record.hash);
                assert_eq!(tree.get(&path), Ok(Held::Record(octets)));
                out.records.insert(path, octets.to_vec());
            }
            (Item::Marker { prefix, epoch }, None) => {
                let first = tree.get(prefix.first());
                assert_eq!(first, Ok(Held::Revoked { prefix, epoch }));
                out.markers.insert(prefix, epoch);
            }
            other => panic!("{other:?}"),
        }
    }
    out
}

/// It holds the tree and nothing else.
#[track_caller]
fn no_more_than_the_tree(tree: &Tree) {
    let plain = plain(tree);
    let items = plain.records.len() + plain.markers.len();
    let octets = plain.records.values().map(Vec::len).sum();
    let nodes = 2 * items - 1;
    assert_eq!(tree.size(), (nodes, plain.records.len(), octets));
}

/// People and policies that come, change and go.
#[derive(Default)]
struct Writer {
    people: BTreeMap<u64, bool>,
    revoked: Vec<u64>,
    policies: BTreeMap<u64, usize>,
}

impl Writer {
    fn set(&mut self, rng: &mut Rng) -> Asks {
        let mut changes = BTreeMap::new();
        for _ in 0..1 + rng.below(6) {
            let n = 1 + rng.below(60);
            let (path, record) = (person_path(n), |active| person_record(n, active));
            if self.revoked.contains(&n) || changes.contains_key(&path) {
                continue;
            }
            let was = self.people.get(&n).copied();
            let change = match (rng.below(10), was) {
                (0, _) => {
                    self.people.remove(&n);
                    self.revoked.push(n);
                    Ask::Revoke(path.octets().to_vec())
                }
                (1, Some(was)) => {
                    self.people.remove(&n);
                    Ask::delete(path, &record(was))
                }
                _ => {
                    let active = !was.unwrap_or(false);
                    self.people.insert(n, active);
                    Ask::put(path, record(active), was.map(record))
                }
            };
            changes.insert(path, change);
        }
        if rng.percent(30) {
            // Up to 5 octets past what `list` gives with its item.
            let n = rng.below(8);
            let name = format!("policy {n}");
            let was = self.policies.get(&n).map(|len| policy(&name, *len));
            let len = [10, 2_000, 9_000, 20_000][rng.below(4) as usize] + rng.below(50) as usize;
            self.policies.insert(n, len);
            let path = policy_path(&name);
            changes.insert(path, Ask::put(path, policy(&name, len), was));
        }
        Asks::new(changes.into_values())
    }
}

fn person(n: u64) -> Asks {
    Asks::new([Ask::put(person_path(n), person_record(n, true), None)])
}

#[test]
fn it_has_each_epoch_whichever_way_it_got_there() {
    for (seed, part) in [(1, 8_192), (2, 700), (3, 8_192), (4, 2_500)] {
        let model = Model::new(Papers::first());
        model.at().part = part;
        let mut rng = Rng::new(seed);
        let mut writer = Writer::default();
        let mut replica = replica(&model);
        let mut now = at(5);
        let (mut lists, mut followed) = (0, 0);
        for round in 0..24 {
            // Each epoch takes a real signature, so few rounds make many.
            let behind = match round {
                11 => FOLLOW,
                17 => FOLLOW + 1,
                _ => *rng.pick(&[1, 1, 1, 2, 5]).unwrap(),
            };
            for _ in 0..behind {
                let set = writer.set(&mut rng);
                model.at().make(&set);
            }
            if rng.percent(20) || round == 5 {
                let newest = model.at().epoch();
                model.at().erased = newest - if round == 5 { 0 } else { rng.below(behind + 1) };
            }
            model.at().calls.clear();
            replica.changed();
            let steps = settle(&mut replica, now);
            let calls = model.calls();
            assert!(calls.len() as u32 <= steps, "two calls in one step");
            let read = calls.iter().any(|call| matches!(call, Call::List));
            let gone = model.at().erased;
            let newest = model.at().epoch();
            let erased = gone + behind > newest;
            assert_eq!(read, erased || behind > FOLLOW || lists + followed == 0);
            lists += u32::from(read);
            followed += u32::from(!read);

            let tree = replica.decide_on(now).unwrap();
            assert_eq!(tree.epoch(), model.at().epoch());
            assert_eq!(tree.root().body(), &model.at().epochs.last().unwrap().body);
            assert_eq!(plain(tree), *model.at().plain());
            no_more_than_the_tree(tree);
            assert_eq!(replica.problem(), None);
            now = now.after(rng.below(20 * SECOND));
        }
        assert!(lists >= 3 && followed >= 10, "{lists} {followed}");
    }
}

/// A part of the tree, and going on after a place.
#[test]
fn a_part_of_the_tree_can_be_listed() {
    let model = Model::new(Papers::first());
    for n in 1..5 {
        model.at().make(&person(n));
    }
    let mut replica = replica(&model);
    settle(&mut replica, at(5));
    let tree = replica.decide_on(at(5)).unwrap();
    let people = Prefix::new(&person_path(0), 8).unwrap();
    let all: Vec<_> = tree.items(people, None).map(Result::unwrap).collect();
    assert_eq!(all.len(), 5);
    let rest = tree.items(people, Some(person_path(2)));
    assert_eq!(rest.map(Result::unwrap).collect::<Vec<_>>(), all[3..]);
    assert_eq!(tree.get(&person_path(9)), Ok(Held::Absent));
    assert_eq!((*tree.realm(), tree.staleness_s()), (realm(), 600));
}

/// **To the millisecond of the clock:** the realm's record says 600 s, and
/// they count from when the request went out.
#[test]
fn it_is_stale_at_its_bound() {
    let model = Model::new(Papers::first());
    let mut replica = replica(&model);
    let start = replica.decide_on(at(5)).err().unwrap();
    assert_eq!(start.retry_after_ms, 1_000);
    let mut now = at(5);
    while replica.next(now) == Next::Now || replica.next(now) <= Next::At(now) {
        replica.step(now);
        // Each call takes a while, and that makes it no younger.
        now = now.after(2 * SECOND);
    }
    assert!(now > at(10));
    assert_eq!(
        replica.decide_on(now).unwrap().stands_until(),
        Some(at(605))
    );
    // The service is gone.
    model.hook(|_, _, _| Fate::Refused(Refused::NotNow));
    let last = Time(at(605).0 - MS);
    let mut longest = 0;
    while now < last {
        assert_eq!(epoch(&replica, now), Some(1));
        now = now.after(100 * MS);
        replica.step(now);
        if let Next::At(next) = replica.next(now) {
            longest = longest.max(next.since(now));
        }
    }
    assert_eq!(epoch(&replica, last), Some(1));
    let stale = replica.decide_on(at(605)).err().unwrap();
    assert!((1_000..=30_000).contains(&stale.retry_after_ms));
    assert!((24 * SECOND..=30 * SECOND).contains(&longest));
    // It has asked some 20 to 30 times, no more often than every 24 s at the
    // end.
    assert!((20..=32).contains(&model.calls().len()));

    // An answer that isn't current makes it no younger either.
    model.all_well();
    model.at().make(&person(1));
    model.at().waiting = 1;
    replica.changed();
    settle(&mut replica, at(606));
    assert!(replica.decide_on(at(606)).is_err());
    model.at().waiting = 0;
    replica.changed();
    settle(&mut replica, at(607));
    assert_eq!(epoch(&replica, at(607)), Some(2));
}

/// Another setting of the realm's holds from the epoch on that brings it.
#[test]
fn the_realm_sets_the_bound() {
    let model = Model::new(Papers::first());
    let mut replica = replica(&model);
    settle(&mut replica, at(5));
    let path = Key::Realm.path();
    let was = realm_record(realm(), 365);
    let mut record = was.clone();
    // `staleness_s` is a `u32` of 600.
    let at_600 = record.windows(4).position(|w| *w == 600_u32.to_be_bytes());
    let from = at_600.unwrap();
    record[from..from + 4].copy_from_slice(&120_u32.to_be_bytes());
    let set = Asks::new([Ask::put(path, record, Some(was))]);
    model.at().replace(Papers::of(2, NEXT, 2), &set);
    replica.changed();
    settle(&mut replica, at(10));
    let tree = replica.decide_on(at(10)).unwrap();
    assert_eq!((tree.epoch(), tree.staleness_s()), (2, 120));
    assert_eq!(epoch(&replica, Time(at(130).0 - 1)), Some(2));
    assert_eq!(epoch(&replica, at(130)), None);
}

/// A tree whose root isn't the signed one is never shown, however it came.
#[test]
fn a_wrong_tree_is_never_used() {
    let model = Model::new(Papers::first());
    model.at().make(&person(1));
    let wrong = |call: Call| matches!(call, Call::List | Call::Changes(_));

    // From the start.
    model.hook(move |_, _, call| if wrong(call) { Fate::Wrong } else { Fate::Well });
    let mut replica = replica(&model);
    let mut now = at(5);
    for _ in 0..20 {
        settle(&mut replica, now);
        assert!(replica.decide_on(now).is_err());
        assert_eq!(replica.problem(), Some(Problem::WrongTree));
        now = now.after(10 * SECOND);
    }
    let tries = model.calls().iter().filter(|c| **c == Call::List).count();
    assert!((5..=20).contains(&tries), "{tries} tries in 200 s");
    model.all_well();
    settle(&mut replica, now.after(30 * SECOND));
    now = now.after(30 * SECOND);
    assert_eq!(epoch(&replica, now), Some(2));

    // Later: the changes are wrong, and then the whole tree is too. It keeps
    // the last good epoch, until that is too old.
    let was = model.at().plain().clone();
    model.at().make(&person(2));
    model.hook(move |_, _, call| if wrong(call) { Fate::Wrong } else { Fate::Well });
    replica.changed();
    settle(&mut replica, now);
    let calls = model.calls();
    assert_eq!(calls, [Call::Newest, Call::Changes(3), Call::List]);
    let tree = replica.decide_on(now).unwrap();
    assert_eq!((tree.epoch(), plain(tree)), (2, was));
    no_more_than_the_tree(tree);
    let mut later = now;
    while later < now.after(600 * SECOND) {
        assert_eq!(epoch(&replica, later), Some(2));
        later = later.after(5 * SECOND);
        settle(&mut replica, later);
    }
    // The newest root was confirmed all the time, and isn't this tree's.
    assert_eq!(epoch(&replica, later), None);
    // Only the changes are wrong: the whole tree helps.
    model.hook(|_, _, call| match call {
        Call::Changes(_) => Fate::Wrong,
        _ => Fate::Well,
    });
    later = later.after(30 * SECOND);
    settle(&mut replica, later);
    model.at().make(&person(3));
    replica.changed();
    settle(&mut replica, later);
    let tree = replica.decide_on(later).unwrap();
    assert_eq!(plain(tree), *model.at().plain());
    no_more_than_the_tree(tree);
}

/// A tree without the realm's own record says nothing of how old it may be.
#[test]
fn a_tree_of_no_realm_isnt_used() {
    let model = Model::new(Papers::first());
    let mut replica = replica(&model);
    settle(&mut replica, at(5));
    let mark = Ask::Revoke(Key::Realm.path().octets().to_vec());
    model.at().make(&Asks::new([mark]));
    replica.changed();
    settle(&mut replica, at(6));
    assert_eq!(epoch(&replica, at(6)), Some(1));
    assert_eq!(replica.problem(), Some(Problem::WrongTree));
}

/// The whole tree moves at each page. After 8 starts it waits, and goes on
/// using what it has.
#[test]
fn a_tree_that_always_moves_is_begun_eight_times() {
    let model = Model::new(Papers::first());
    model.at().part = 600;
    let mut replica = replica(&model);
    settle(&mut replica, at(5));
    assert_eq!(epoch(&replica, at(5)), Some(1));
    for n in 1..80 {
        model.at().make(&person(n));
    }
    let mut n = 100;
    model.hook(move |s, _, call| {
        if call == Call::List {
            n += 1;
            s.make(&person(n));
        }
        Fate::Well
    });
    replica.changed();
    settle(&mut replica, at(6));
    let lists = model.calls().iter().filter(|c| **c == Call::List).count();
    assert_eq!(lists as u32, STARTS);
    assert_eq!(epoch(&replica, at(6)), Some(1), "the last good one");
    let Next::At(next) = replica.next(at(6)) else {
        panic!("it goes on at once");
    };
    assert!((SECOND..=2 * SECOND).contains(&next.since(at(6))));
    // Once it has rest it gets there, without waiting for more.
    model.all_well();
    settle(&mut replica, next);
    assert_eq!(epoch(&replica, next), Some(model.at().epoch()));
}

/// By changes it gets on even if the service never rests.
#[test]
fn it_follows_a_source_that_never_rests() {
    let model = Model::new(Papers::first());
    let mut replica = replica(&model);
    settle(&mut replica, at(5));
    let mut n = 0;
    model.hook(move |s, number, _| {
        if number.is_multiple_of(2) {
            n += 1;
            s.make(&person(n));
        }
        Fate::Well
    });
    replica.changed();
    let mut seen = 1;
    for ms in 0..400 {
        // The eventcount advances with each epoch.
        let now = Time(at(6).0 + ms * MS);
        replica.changed();
        replica.step(now);
        let tree = replica.decide_on(now).unwrap();
        assert!(tree.epoch() >= seen);
        seen = tree.epoch();
        let made = &model.at().epochs[seen as usize - 1];
        assert_eq!(tree.root().body(), &made.body);
    }
    let behind = model.at().epoch() - seen;
    assert!(seen > 100 && behind < 100, "{seen}, {behind} behind");
}

/// As after a restore: there is no root. A program that starts gets no tree,
/// and one that runs gets no younger.
#[test]
fn without_a_root_there_is_no_tree() {
    let model = Model::new(Papers::first());
    let mut runs = replica(&model);
    settle(&mut runs, at(5));
    model.at().serves = false;
    let mut starts = replica(&model);
    for seconds in (6..620).step_by(7) {
        let now = at(seconds);
        settle(&mut starts, now);
        settle(&mut runs, now);
        assert!(starts.decide_on(now).is_err());
        assert_eq!(starts.problem(), Some(Problem::NoRoot));
        assert_eq!(epoch(&runs, now).is_some(), seconds < 605);
    }
    // A new generation ends it.
    model.at().serves = true;
    model.at().replace(Papers::of(2, NEXT, 2), &person(1));
    for replica in [&mut starts, &mut runs] {
        replica.changed();
        settle(replica, at(700));
        assert_eq!(epoch(replica, at(700)), Some(2));
    }
}

/// What was read under a key that signed two histories, or that was revoked,
/// is of no use from that moment on.
#[test]
fn a_fork_or_a_revoked_key_ends_the_use_at_once() {
    for revoked in [false, true] {
        let model = Model::new(Papers::first());
        model.at().make(&person(1));
        let mut replica = replica(&model);
        settle(&mut replica, at(5));
        if revoked {
            let list = crl_from(9, MADE, 90, &[(1, TREE)]);
            model.at().papers.crl = list.to_vec();
            model.at().papers.crl_number = 9;
        } else {
            model.at().fork();
        }
        replica.changed();
        settle(&mut replica, at(6));
        assert_eq!(epoch(&replica, at(6)), None);
        let problem = if revoked {
            Problem::Revoked
        } else {
            Problem::Fork
        };
        assert_eq!(replica.problem(), Some(problem));

        // A new generation's root alone doesn't bring the old tree back.
        let next = Papers {
            crl: crl_from(10, MADE, 90, &[(1, TREE)]).to_vec(),
            ..Papers::of(2, NEXT, 10)
        };
        model.at().replace(next, &person(2));
        model.hook(|_, _, call| match call {
            Call::List | Call::Changes(_) => Fate::Refused(Refused::NotNow),
            _ => Fate::Well,
        });
        replica.changed();
        settle(&mut replica, at(7));
        assert!(replica.roots().newest().is_some());
        assert_eq!(epoch(&replica, at(7)), None);
        model.all_well();
        settle(&mut replica, at(40));
        let tree = replica.decide_on(at(40)).unwrap();
        assert_eq!((tree.epoch(), plain(tree)), (3, model.at().plain().clone()));
        no_more_than_the_tree(tree);
    }
}

/// A thief of the key has signed epochs far ahead. The new generation comes
/// first, though its epoch is lower.
#[test]
fn a_new_generation_wins_over_a_thiefs_epochs() {
    let model = Model::new(Papers::first());
    for n in 1..30 {
        model.at().make(&person(n));
    }
    let mut replica = replica(&model);
    settle(&mut replica, at(5));
    assert_eq!(epoch(&replica, at(5)), Some(30));
    model.at().epochs.truncate(10);
    model.at().replace(Papers::of(2, NEXT, 2), &person(50));
    replica.changed();
    settle(&mut replica, at(6));
    let tree = replica.decide_on(at(6)).unwrap();
    assert_eq!(
        (tree.epoch(), plain(tree)),
        (11, model.at().plain().clone())
    );
}

/// A call that fails in the middle is made again, and nothing is read twice.
#[test]
fn it_goes_on_where_a_call_failed() {
    let model = Model::new(Papers::first());
    model.at().part = 700;
    let mut writer = Writer::default();
    let mut rng = Rng::new(9);
    for _ in 0..40 {
        let set = writer.set(&mut rng);
        model.at().make(&set);
    }
    let calls = |fails: bool| {
        // Every third call of a read. The papers are asked for as a whole.
        let mut read = 0;
        model.hook(move |_, _, call| {
            read += u32::from(matches!(call, Call::List | Call::Record));
            if fails && matches!(call, Call::List | Call::Record) && read % 3 == 1 {
                Fate::Refused(Refused::NotNow)
            } else {
                Fate::Well
            }
        });
        let mut replica = replica(&model);
        let mut now = at(5);
        let mut steps = 0;
        while replica.decide_on(now).is_err() {
            assert!(
                steps < 5_000,
                "{:?} {now:?} {:?}",
                replica.problem(),
                &model.calls()[4_900..]
            );
            replica.step(now);
            steps += 1;
            if let Next::At(next) = replica.next(now) {
                now = now.max(next);
            }
        }
        let tree = replica.decide_on(now).unwrap();
        assert_eq!(plain(tree), *model.at().plain());
        let reads = |call: &&Call| matches!(call, Call::List | Call::Record);
        model.calls().iter().filter(reads).count()
    };
    let (well, badly) = (calls(false), calls(true));
    assert!(well > 20);
    assert!(badly < well * 2, "{badly} calls and not {well}");
}

/// How many nodes and octets a tree takes.
fn takes(plain: &Plain) -> Bounds {
    Bounds {
        nodes: 2 * (plain.records.len() + plain.markers.len()) - 1,
        octets: plain.records.values().map(Vec::len).sum(),
    }
}

/// Bounds of which a tree is one node, or one octet, too large.
fn one_less(of: Bounds) -> [Bounds; 2] {
    let (nodes, octets) = (of.nodes - 1, of.octets - 1);
    [Bounds { nodes, ..of }, Bounds { octets, ..of }]
}

/// Steps for so long, and counts the calls of the tree.
fn tries(replica: &mut Replica<Model>, model: &Model, from: Time, seconds: u64) -> usize {
    model.all_well();
    for second in 0..seconds {
        settle(replica, from.after(second * SECOND));
    }
    let calls = model.calls();
    calls.iter().filter(|c| **c == Call::List).count()
}

#[test]
fn a_tree_past_the_bounds_isnt_read() {
    let model = Model::new(Papers::first());
    // Records in the page, and one that comes in parts.
    for n in 1..30 {
        model.at().make(&person(n));
    }
    let long = policy("long", 20_000);
    model
        .at()
        .make(&Asks::new([Ask::put(policy_path("long"), long, None)]));
    let size = takes(model.at().plain());

    let mut fits = bounded(&model, size);
    settle(&mut fits, at(5));
    assert_eq!((epoch(&fits, at(5)), fits.problem()), (Some(31), None));
    no_more_than_the_tree(fits.decide_on(at(5)).unwrap());

    for bounds in one_less(size) {
        let mut small = bounded(&model, bounds);
        settle(&mut small, at(5));
        assert!(small.decide_on(at(5)).is_err());
        assert_eq!(small.problem(), Some(Problem::TooLarge));
        // It tries again now and then, since the tree may get smaller.
        let lists = tries(&mut small, &model, at(6), 200);
        assert!((5..=15).contains(&lists), "{lists} in 200 s");
        assert_eq!(small.problem(), Some(Problem::TooLarge));
        assert!(small.decide_on(at(205)).is_err());
    }
}

#[test]
fn a_tree_that_grows_past_the_bounds_isnt_followed() {
    for past in 0..3 {
        let model = Model::new(Papers::first());
        for n in 1..10 {
            model.at().make(&person(n));
        }
        let was = model.at().plain().clone();
        // The next epoch adds a person, and the new tree would just fit, or
        // is one node or one octet too large.
        let next = {
            let mut next = was.clone();
            next.apply(&person(10), 11);
            takes(&next)
        };
        let bounds = [next, one_less(next)[0], one_less(next)[1]][past];
        let mut replica = bounded(&model, bounds);
        settle(&mut replica, at(5));
        assert_eq!(epoch(&replica, at(5)), Some(10));

        model.at().make(&person(10));
        model.all_well();
        replica.changed();
        settle(&mut replica, at(6));
        let calls = model.calls();
        // With the old tree's nodes beside the new ones there is no room, or
        // none for the record: so it reads the whole tree.
        assert_eq!(calls, [Call::Newest, Call::Changes(11), Call::List]);
        if past == 0 {
            assert_eq!(epoch(&replica, at(6)), Some(11));
            assert_eq!(replica.problem(), None);
            no_more_than_the_tree(replica.decide_on(at(6)).unwrap());
            continue;
        }
        let tree = replica.decide_on(at(6)).unwrap();
        assert_eq!((tree.epoch(), plain(tree)), (10, was.clone()));
        no_more_than_the_tree(tree);
        assert_eq!(replica.problem(), Some(Problem::TooLarge));
        // The old one stands until it is too old, and no longer.
        let lists = tries(&mut replica, &model, at(7), 590);
        assert!((15..=35).contains(&lists), "{lists} in 590 s");
        assert_eq!(epoch(&replica, at(604)), Some(10));
        assert_eq!(epoch(&replica, at(605)), None);
        // Something goes, and all is well again.
        model.at().make(&Asks::new([Ask::delete(
            person_path(1),
            &person_record(1, true),
        )]));
        replica.changed();
        settle(&mut replica, at(640));
        assert_eq!(epoch(&replica, at(640)), Some(12));
        assert_eq!(replica.problem(), None);
        no_more_than_the_tree(replica.decide_on(at(640)).unwrap());
    }
}

/// With room for a few more nodes and octets than the tree has, it follows.
#[test]
fn it_follows_within_the_bounds() {
    let model = Model::new(Papers::first());
    for n in 1..10 {
        model.at().make(&person(n));
    }
    let size = takes(model.at().plain());
    let bounds = Bounds {
        nodes: size.nodes + 40,
        octets: size.octets + 200,
    };
    let mut replica = bounded(&model, bounds);
    settle(&mut replica, at(5));
    model.all_well();
    for round in 0..50_u64 {
        // One record in another's place, so the tree's size stays.
        let was = round % 2 == 0;
        let (path, record) = (person_path(3), |active| person_record(3, active));
        let change = Ask::put(path, record(!was), Some(record(was)));
        model.at().make(&Asks::new([change]));
        replica.changed();
        let now = at(6 + round);
        settle(&mut replica, now);
        assert_eq!(epoch(&replica, now), Some(11 + round));
        no_more_than_the_tree(replica.decide_on(now).unwrap());
    }
    assert!(!model.calls().contains(&Call::List), "it read a whole tree");
}
