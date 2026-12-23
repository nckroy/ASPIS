// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The persisted seed's exchange (ADR 0076, rule 11), against a model of
//! storage: one place on the disk, which a crash leaves with the old seed or
//! with the new one, and never with anything else. There is a crash at each
//! point of the exchange, in one boot after the other.

mod common;

use std::collections::BTreeSet;

use aspis_random::{DRAW, Heard, PersistedSeed, SEED_LEN, Service, Waits};
use aspis_session::testing::Thread;
use common::{Asked, Drawn, View, World};

/// The place of the seed in the store's root record.
#[derive(Default)]
struct Disk {
    seed: Option<[u8; SEED_LEN]>,
}

/// Where a boot ends without warning.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Crash {
    BeforeSubmit,
    AfterSubmit,
    AfterDraw,
    /// In the write, which the disk had not done yet, or had.
    WriteLost,
    WriteDone,
    /// Never: the boot ends with an orderly shutdown.
    None,
}

const ALL: [Crash; 6] = [
    Crash::BeforeSubmit,
    Crash::AfterSubmit,
    Crash::AfterDraw,
    Crash::WriteLost,
    Crash::WriteDone,
    Crash::None,
];

struct Storage<'w> {
    disk: &'w mut Disk,
    service: Service<'static, Thread, View>,
    source: PersistedSeed<'static, Thread>,
}

/// The boot is over.
struct Crashed;

impl Storage<'_> {
    /// Steps 1 and 2 of the exchange.
    fn exchange(&mut self, crash: Crash) -> Result<(), Crashed> {
        if crash == Crash::BeforeSubmit {
            return Err(Crashed);
        }
        if let Some(seed) = &self.disk.seed {
            let by = self.source.within(1_000);
            assert_eq!(self.source.submit(seed, by), Ok(Heard::Mixed));
        }
        if crash == Crash::AfterSubmit {
            return Err(Crashed);
        }
        self.rewrite(crash)
    }

    /// Step 2 alone.
    fn rewrite(&mut self, crash: Crash) -> Result<(), Crashed> {
        let mut seed = [0; SEED_LEN];
        let by = self.service.within(1_000);
        assert_eq!(self.service.generate(&mut seed, by), Ok(()));
        if matches!(crash, Crash::AfterDraw | Crash::WriteLost) {
            return Err(Crashed);
        }
        self.disk.seed = Some(seed);
        if crash == Crash::WriteDone {
            return Err(Crashed);
        }
        Ok(())
    }
}

/// One boot. It gives what the service was asked and got.
fn boot(number: u64, disk: &mut Disk, crash: Crash) -> (Vec<Asked>, Vec<Vec<u8>>) {
    let w = World::new();
    w.c.open();
    // No two boots draw the same.
    w.c.drawn.set(1_000 * number);
    let mut s = Storage {
        disk,
        service: w.service(DRAW),
        source: PersistedSeed::new(&w.client.caller(), w.grant, "storage"),
    };
    if s.exchange(crash).is_ok() {
        let first = s.disk.seed;
        let _ = s.rewrite(Crash::None);
        assert_ne!(s.disk.seed, first, "a shutdown changes the seed");
    }
    drop(s);
    w.check();
    (w.c.asked.borrow().clone(), w.c.seeds.borrow().clone())
}

/// A crash at each point, then at each point again: the next boot hands in
/// just what the disk has, before it draws, and every seed that is written
/// was drawn after the one before was mixed in.
#[test]
fn a_crash_at_each_point() {
    let mut number = 0;
    for first in ALL {
        for second in ALL {
            let mut disk = Disk::default();
            let mut given = BTreeSet::new();
            for crash in [first, second, Crash::None, Crash::None] {
                number += 1;
                let before = disk.seed;
                let (asked, seeds) = boot(number, &mut disk, crash);
                let context = format!("{first:?}, {second:?}, {crash:?}");
                let handed_in = before.is_some() && crash != Crash::BeforeSubmit;
                let want: Vec<_> = before.filter(|_| handed_in).into_iter().collect();
                assert_eq!(seeds, want, "{context}");
                if handed_in {
                    assert_eq!(asked[0], Asked::Submit, "{context}");
                }
                let new = matches!(crash, Crash::WriteDone | Crash::None);
                assert_eq!(disk.seed != before, new, "{context}");
                if new {
                    let seed = disk.seed.unwrap();
                    let drawn = Drawn::of(&seed);
                    assert_eq!(drawn.number / 1_000, number, "{context}");
                    assert_eq!(drawn.seeds, u64::from(handed_in), "{context}");
                    assert!(given.insert(seed), "a seed came twice: {context}");
                }
            }
        }
    }
}

/// The service takes one seed from a session. Another is dropped, and that
/// is no error.
#[test]
fn a_second_seed_is_dropped() {
    let w = World::new();
    w.c.open();
    let mut source = PersistedSeed::new(&w.client.caller(), w.grant, "storage");
    let by = source.within(1_000);
    assert_eq!(source.submit(&[1; SEED_LEN], by), Ok(Heard::Mixed));
    assert_eq!(source.submit(&[2; SEED_LEN], by), Ok(Heard::Dropped));
    drop(source);
    w.check();
}

/// After a restore the seed is written again, once the service has reseeded,
/// and with what it gives then.
#[test]
fn a_restore_writes_it_again() {
    let w = World::new();
    w.c.open();
    let mut s = w.service(DRAW);
    let by = s.within(60_000);
    s.wait_points(by).unwrap();
    let before = s.count(Waits::Reseed).unwrap();
    // A reseed without a restore doesn't count.
    w.c.reseed();
    let quiet = s.within(100);
    let late = Err(aspis_random::Error::NotYet(Waits::Reseed));
    assert_eq!(s.wait_past(Waits::Reseed, before, quiet), late);
    w.c.restore();
    let refused = s.generate(&mut [0; SEED_LEN], by);
    assert_eq!(refused, late);
    let c = w.c.clone();
    w.node.at(5_000, move || c.reseed());
    assert_eq!(s.wait_past(Waits::Reseed, before, by), Ok(()));
    assert_eq!(w.node.now(), 5_000);
    let mut seed = [0; SEED_LEN];
    assert_eq!(s.generate(&mut seed, by), Ok(()));
    assert_eq!(Drawn::of(&seed).restores, 1);
}
