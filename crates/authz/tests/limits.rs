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
    let done = life.send(&CA, &gone(0..WEEKS));
    assert_eq!(done, Err(SetError::Spread));
    life.check();
    // In halves it passes, as the error says.
    for half in [0..WEEKS / 2, WEEKS / 2..WEEKS] {
        show("32 deep deletions", &pages_of(&mut life, &CA, &gone(half)));
        life.check();
    }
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

/// The records' room ends first, and then the log's, since the log keeps the
/// records of every set.
#[test]
fn records_and_the_log_end_with_their_room() {
    let mut life = Life::<Cheap>::founded(1, cheap(TREE));
    let record = |n: u32, i: u32| policy(&format!("{n}-{i}"), 7_900);
    let path = |n: u32, i: u32| policy_path(&format!("{n}-{i}"));
    let new = |n| Asks::new((0..16).map(|i| Ask::put(path(n, i), record(n, i), None)));
    let gone = |n| Asks::new((0..16).map(|i| Ask::delete(path(n, i), &record(n, i))));
    // Sends a set at its writer's pace, and lets the service do its work.
    let send = |life: &mut Life<Cheap>, set: &Asks| {
        life.machine.sim().now += 30 * SECOND;
        let done = life.send(&POLICY, set);
        life.idle();
        done
    };
    let mut n = 0;
    let end = loop {
        match send(&mut life, &new(n)) {
            Ok(_) => n += 1,
            Err(e) => break e,
        }
        assert!(n < 100, "the records never fill");
    };
    assert_eq!(end, SetError::NoSpace);
    let units = life.service.state().unwrap().records.used();
    let most = UNITS - UNITS_KEPT;
    assert!(units <= most && units > most - 600, "{units}");
    life.check();
    // What is freed is used again, until the log is full.
    let mut turns = 0;
    let end = loop {
        assert_eq!(send(&mut life, &gone(turns)).map(|done| done.1), Ok(true));
        if let Err(e) = send(&mut life, &new(turns)) {
            break e;
        }
        turns += 1;
        assert!(turns < n, "the log never fills");
    };
    assert_eq!(end, SetError::LogFull);
    let contents = life.service.state().unwrap().contents();
    assert!(contents > CONTENTS - 131_072 && contents <= CONTENTS);
    assert!(life.service.status().log_filling);
    life.check();
    life.restart(true);
    life.recover();
    life.check();
}
