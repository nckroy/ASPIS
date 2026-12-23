// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Seeded nodes on which many things go wrong, one after another: 200 for
//! each change, times `CEREMONY_RUNS_SCALE` as the nightly workflow sets it.
//! What must hold after every run is in `node/watch.rs`.

mod common;
mod node;

use aspis_ceremony::{
    run::{End, Stop},
    world::{Network, SECOND},
};
use aspis_object_id::ObjectId;
use node::{
    Bound, Fate, HOUR, Node, Outcome, Rng, Service, keys,
    person::Person,
    sim,
    watch::{is_whole, realm},
};

/// The lives of each of the tests below, for each change.
const LIVES: u64 = 50;

fn scale() -> u64 {
    let scale = std::env::var("CEREMONY_RUNS_SCALE");
    scale.map_or(1, |scale| scale.parse().expect("a number"))
}

/// Some fault, of which few are as good as none.
fn fault(rng: &mut Rng) -> Fate {
    let done = rng.percent(50);
    match rng.below(12) {
        0 | 1 => Fate::Crash { done, power: true },
        2 => Fate::Crash { done, power: false },
        3..=5 => Fate::Lost { done },
        6..=8 => Fate::Fails(rng.below(10) as usize),
        9 => Fate::Restart(Service::Keys),
        10 => Fate::Restart(Service::Authz),
        _ => Fate::Resumed,
    }
}

/// Things go wrong at the services too, `often` times in 1,000.
fn trouble(node: &mut Node, rng: &mut Rng, often: u64) {
    let mut own = Rng::new(rng.next());
    node.fates = Box::new(move |_, _| match own.below(1_000) < often {
        true => fault(&mut own),
        false => Fate::Well,
    });
    let mut own = Rng::new(rng.next());
    node.files.sim().reset(move |_, op| {
        // A page that never comes ends the service. That is C30a's to test.
        let is_page = matches!(op, sim::Op::Read(_) | sim::Op::Write(_));
        if is_page || own.below(2_000) >= often {
            return sim::Fate::Well(own.below(20) * SECOND / 1000);
        }
        match own.below(4) {
            0 => sim::Fate::Refused,
            1 if matches!(op, sim::Op::Create(_) | sim::Op::Resize(_)) => sim::Fate::Full,
            _ => sim::Fate::Silent {
                done: own.percent(50),
            },
        }
    });
    let mut own = Rng::new(rng.next());
    node.machine.sim().trouble = Some(Box::new(move |_| {
        (own.below(2_000) < often).then(|| match own.below(3) {
            0 => keys::Trouble::Offline,
            1 => keys::Trouble::Restart,
            _ => keys::Trouble::Never {
                made: own.percent(50),
            },
        })
    }));
    if rng.percent(20) {
        let late = node.now() + rng.below(400) * SECOND;
        node.deaf_until.set(late);
    }
    let stores = !rng.percent(5);
    node.time.borrow_mut().stores(stores);
    if rng.percent(30) {
        let states = [
            Network::Off,
            Network::Trying,
            Network::NoAddress,
            Network::Disagree,
        ];
        let state = states[rng.below(4) as usize];
        let at = node.now() + rng.below(400) * SECOND;
        node.at(at, move |node| {
            let now = node.now();
            node.time.borrow_mut().says(state, now);
        });
        if rng.percent(50) {
            node.at(at + 60 * SECOND, |node| {
                let now = node.now();
                node.time.borrow_mut().agree(now);
            });
        }
    }
}

/// A node, whatever happens to it, and in the end a realm.
fn life(seed: u64) -> usize {
    let mut rng = Rng::new(seed);
    // A few nodes, so that some signatures are made already.
    let mut node = Node::new(rng.below(4));
    node.search = [1, 5, 40, 200][rng.below(4) as usize] * SECOND;
    node.latency = [1, 1, 50, 900][rng.below(4) as usize] * SECOND / 1000;
    node.settings.network_time = rng.percent(30);
    let ahead = [0, 0, 0, 0, HOUR, -HOUR, 900][rng.below(7) as usize];
    node.time.borrow_mut().ahead = Some(ahead);
    let mut person = Person::new();
    person.looks_at_the_clock = ahead != 0;
    person.is_there = ahead == 0;
    let often = [2, 5, 15, 40][rng.below(4) as usize];
    let mut first: Option<ObjectId> = None;
    let mut calls = 0;
    for _ in 0..rng.below(8) + 2 {
        if rng.percent(40) {
            node.boot();
        }
        if rng.percent(3) {
            node.become_a_copy();
            if let Some(realm) = first {
                return restored(&mut node, realm, calls);
            }
        }
        trouble(&mut node, &mut rng, often);
        let outcome = node.run();
        calls += node.calls.len();
        let there = realm(&node);
        assert!(first.is_none() || there == first, "the realm has changed");
        first = first.or(there);
        match outcome {
            Outcome::Over(End::Open(_)) => person.answer(&mut node),
            Outcome::Over(End::Stopped {
                why: Stop::Outside(_),
                ..
            }) => person.attend_to_time(&mut node),
            Outcome::Over(End::Stopped { .. }) if rng.percent(50) => node.boot(),
            _ => {}
        }
        if person.is_there && person.told_the_time() && rng.percent(80) {
            person.write_time(&mut node);
        }
    }
    // Now everything goes well.
    node.boot();
    node.time.borrow_mut().stores(true);
    node.latency = SECOND / 1000;
    let end = person.attend(&mut node);
    let found = match end {
        End::Founded { realm, .. } => {
            assert_eq!(first, None, "a second realm");
            realm
        }
        End::Stands { realm, .. } => realm,
        end => panic!("{end}\n{}", node.told()),
    };
    assert!(first.is_none_or(|first| first == found));
    is_whole(&mut node, &found);
    if rng.percent(50) {
        let mut renewing = Person::new().for_a_crl();
        renewing.looks_at_the_clock = person.looks_at_the_clock;
        renewing.is_there = person.is_there;
        calls += renewals(&mut node, &mut rng, often, renewing);
    }
    calls
}

/// The disk of a node with a realm was copied. The realm waits for a new key,
/// and nothing is changed.
fn restored(node: &mut Node, realm: ObjectId, calls: usize) -> usize {
    let end = node.run().end();
    let want = Stop::Restored(Some(realm));
    assert!(
        matches!(&end, End::Stopped { why, .. } if *why == want),
        "{end}"
    );
    assert!(!node.calls.iter().any(|call| call.changes()));
    calls + node.calls.len()
}

/// Sessions with a new revocation list, on the same terms.
fn renewals(node: &mut Node, rng: &mut Rng, often: u64, mut person: Person) -> usize {
    let there = realm(node).unwrap();
    node.settings.network_time = false;
    let mut calls = 0;
    let mut last = 1;
    for _ in 0..rng.below(4) + 1 {
        if rng.percent(40) {
            node.boot();
        }
        trouble(node, rng, often);
        match node.run() {
            Outcome::Over(End::Stands { .. }) => person.answer(node),
            Outcome::Over(End::Renewed { realm, number }) => {
                assert_eq!(realm, there);
                assert!(number > last, "{number} after {last}");
            }
            Outcome::Over(End::Stopped {
                why: Stop::Outside(_),
                ..
            }) => person.attend_to_time(node),
            _ if !person.is_there => {}
            _ => person.write_time(node),
        }
        calls += node.calls.len();
        assert_eq!(realm(node), Some(there));
        let number = node.files.look().durable_state().unwrap();
        let number = number.realm.unwrap().crl_number;
        assert!(number >= last, "the last list is newer");
        last = number;
    }
    node.boot();
    node.time.borrow_mut().stores(true);
    let end = person.attend(node);
    let End::Renewed { number, .. } = end else {
        panic!("{end}");
    };
    assert!(number > last);
    is_whole(node, &there);
    calls
}

fn lives(part: u64) {
    let count = LIVES * scale();
    // So long at most, on a machine that is far slower.
    let mut bound = Bound::new(count + 1, 200);
    let mut calls = 0;
    let from = part * 1_000_000;
    for seed in from..from + count {
        bound.step();
        let life = std::panic::catch_unwind(|| life(seed));
        calls += life.unwrap_or_else(|payload| {
            eprintln!("the life of seed {seed}");
            std::panic::resume_unwind(payload)
        });
    }
    println!(
        "{count} lives, {calls} calls, {} made",
        node::scheme::made()
    );
}

#[test]
fn a_first_quarter() {
    lives(1);
}

#[test]
fn a_second_quarter() {
    lives(2);
}

#[test]
fn a_third_quarter() {
    lives(3);
}

#[test]
fn a_last_quarter() {
    lives(4);
}
