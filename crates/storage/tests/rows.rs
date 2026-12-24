// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Who gets a row of the open objects' table: seeded managers that open as
//! much as they can, and close again. Each that has a grant always gets its
//! three, whatever the others did before.

use std::collections::BTreeSet;

use aspis_object_id::ObjectId;
use aspis_storage::{
    open::{KEPT_EACH, MANAGERS, MOST_EACH, ROWS},
    serve::Refused,
    testing::{Whole, whole::Around},
};
use aspis_store::testing::{Rng, runs, samples};

const BLOCKS: u64 = 2048;
const STEPS: u64 = 300;

fn id(manager: u32, n: u64) -> ObjectId {
    samples::object(u64::from(manager) * 1_000 + n, [7; 5])
}

/// What each manager has open, by the managers' numbers from 1.
struct Managers {
    open: [BTreeSet<u64>; MANAGERS + 1],
    /// Those that have a grant.
    roles: [Option<u32>; MANAGERS],
}

impl Managers {
    fn all(&self) -> usize {
        self.open.iter().map(BTreeSet::len).sum()
    }

    /// What the managers with a grant haven't used of their three, but this
    /// one.
    fn kept(&self, but: u32) -> usize {
        let all: BTreeSet<u32> = self.roles.iter().flatten().copied().collect();
        let others = all.into_iter().filter(|m| *m != but);
        let left = |m: u32| KEPT_EACH.saturating_sub(self.open[m as usize].len());
        others.map(left).sum()
    }

    /// Whether this one may open one more.
    fn may(&self, manager: u32) -> bool {
        let has = self.open[manager as usize].len();
        let free = ROWS - self.all();
        has < MOST_EACH
            && free
                > if has < KEPT_EACH {
                    0
                } else {
                    self.kept(manager)
                }
    }

    fn opens(&mut self, w: &mut Whole<'_, '_>, manager: u32, n: u64) {
        if self.open[manager as usize].contains(&n) {
            return;
        }
        let should = self.may(manager);
        let is = w.turn(|s| s.open(id(manager, n), manager, 0));
        match is {
            Ok(_) => assert!(should, "{manager} has one of the others' rows"),
            Err(e) => assert!(!should && e == Refused::TooManyOpen, "{manager}: {e:?}"),
        }
        if should {
            self.open[manager as usize].insert(n);
        }
    }

    fn closes(&mut self, w: &mut Whole<'_, '_>, manager: u32) {
        if let Some(n) = self.open[manager as usize].pop_first() {
            w.turn(|s| s.close(id(manager, n), manager)).unwrap();
        }
    }
}

/// `grants`: how many managers have one. `change`: whether that changes.
fn seed(rng: &mut Rng, w: &mut Whole<'_, '_>, grants: usize, change: bool) -> u64 {
    let mut m = Managers {
        open: Default::default(),
        roles: core::array::from_fn(|i| (i < grants).then_some(i as u32 + 1)),
    };
    w.server.grants(&m.roles);
    let mut refused = 0;
    for _ in 0..STEPS {
        let manager = 1 + rng.below(grants as u64) as u32;
        let n = rng.below(20);
        if m.roles.contains(&Some(manager)) {
            match rng.below(4) {
                0 => m.closes(w, manager),
                _ => {
                    refused += u64::from(!m.may(manager));
                    m.opens(w, manager, n);
                }
            }
        }
        if change && rng.one_in(10) {
            // A grant ends or is made again. What its manager has open stays.
            let i = rng.below(grants as u64) as usize;
            m.roles[i] = m.roles[i].xor(Some(i as u32 + 1));
            w.server.grants(&m.roles);
        }
        if !change {
            // What this is all for. Every one can have its three now.
            assert!(ROWS - m.all() >= m.kept(0), "{:?}", m.open);
        }
    }
    if !change {
        for manager in 1..=grants as u32 {
            for n in 0..KEPT_EACH as u64 {
                if m.open[manager as usize].len() < KEPT_EACH {
                    m.opens(w, manager, n);
                }
            }
        }
        let all = 1..=grants;
        assert!(all.into_iter().all(|i| m.open[i].len() >= KEPT_EACH));
    }
    refused
}

#[test]
fn every_manager_gets_its_three_rows() {
    let mut refused = 0;
    for s in 0..runs(100) {
        // The seed shows with the panic.
        println!("seed {s}");
        aspis_store::testing::restart(s << 20);
        let mut rng = Rng::new(s);
        // Half of the seeds have all eight.
        let grants = [MANAGERS, 1 + rng.below(MANAGERS as u64) as usize][s as usize % 2];
        Around::new(s, BLOCKS, 8).run(|w| {
            for manager in 1..=MANAGERS as u32 {
                let ids: Vec<_> = (0..20).map(|n| id(manager, n)).collect();
                let mut storage = w.server.storage().unwrap();
                for set in ids.chunks(10) {
                    for id in set {
                        storage.store().create(*id, manager, 0).unwrap();
                    }
                    storage.store().commit(set).unwrap();
                }
            }
            refused += seed(&mut rng, w, grants, s % 3 == 2);
        });
    }
    println!("{refused} refused");
    assert!(refused > 1_000, "{refused}");
}

/// Two grants may have one role. That is one manager, with three rows.
#[test]
fn two_grants_of_one_manager_keep_three() {
    Around::new(1, BLOCKS, 8).run(|w| {
        let mut roles = [Some(2); MANAGERS];
        roles[MANAGERS - 1] = Some(1);
        roles[0] = None;
        w.server.grants(&roles);
        let open = (0..20).take_while(|n| w.turn(|s| s.create(id(1, *n), 1, 0, 0)).is_ok());
        assert_eq!(open.count(), MOST_EACH);
        let open = (0..20).take_while(|n| w.turn(|s| s.create(id(2, *n), 2, 0, 0)).is_ok());
        assert_eq!(open.count(), MOST_EACH);
    });
}
