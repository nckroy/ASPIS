// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Seeded runs of a small table with several collections and readers who
//! pull now and then. Every page is what a sorted model says. A reader that
//! has pulled everything has exactly the live members, whatever it slept
//! through; it is given no change twice, and is told `expired` only when a
//! tombstone went that it could have missed.
//!
//! `KSCHED_RUNS_SCALE` multiplies the runs, as for the other seeded tests.

#[path = "common/table.rs"]
mod table;

use std::collections::{BTreeMap, BTreeSet};

use aspis_manager::feed::{Cookie, Page, Signal, Watched, start};
use idl_rt::error::LocalError;
use table::{Batch, Entry, Table};

const RUNS: u64 = 2_000;
const STEPS: u64 = 200;
/// Few rows, so that tombstones are purged all the time.
const ROOM: usize = 12;
const KEYS: u64 = 8;
const READERS: usize = 4;

fn runs(n: u64) -> u64 {
    let scale = std::env::var("KSCHED_RUNS_SCALE").ok();
    n * scale.and_then(|s| s.parse().ok()).unwrap_or(1)
}

struct Rng(u64);

impl Rng {
    fn below(&mut self, n: u64) -> u64 {
        self.0 = self
            .0
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        (self.0 >> 33) % n
    }
}

struct Free;

impl Signal for Free {
    type Cap = ();
    fn copy(&self, (): &()) -> Result<(), LocalError> {
        Ok(())
    }
    fn advance(&self, (): &()) {}
}

/// A client with one watch, and what it knows from it.
struct Reader {
    collection: u64,
    cookie: Cookie,
    after: u64,
    /// How many tombstones had gone when it opened.
    purged: usize,
    view: BTreeMap<Vec<u8>, Option<[u8; 32]>>,
    /// The changes it was given.
    seen: BTreeSet<u64>,
}

struct World {
    rng: Rng,
    table: Table,
    slots: Watched<(), 3>,
    collections: u64,
    readers: Vec<Reader>,
    expired: u32,
    caught_up: u32,
}

impl World {
    fn new(seed: u64) -> World {
        let mut w = World {
            rng: Rng(seed),
            table: Table::starting_at(0, ROOM),
            slots: Watched::new([(); 3]),
            collections: 0,
            readers: Vec::new(),
            expired: 0,
            caught_up: 0,
        };
        let count = w.rng.below(1_000);
        w.start(count);
        for _ in 0..READERS {
            let c = w.rng.below(w.collections);
            let r = w.open(c, 0, BTreeMap::new());
            w.readers.push(r);
        }
        w
    }

    /// A manager starts, with nothing but its first two collections.
    fn start(&mut self, count: u64) {
        self.table = Table::starting_at(count, ROOM);
        self.collections = 2;
        self.table.make(0, false);
        self.table.make(1, false);
    }

    /// Opens a watch after a position that the reader has the view of.
    fn open(
        &mut self,
        collection: u64,
        after: u64,
        view: BTreeMap<Vec<u8>, Option<[u8; 32]>>,
    ) -> Reader {
        let t = &self.table;
        let s = start(t.rows(collection), &t.floors[&collection], Some(after)).unwrap();
        assert_eq!(s.position(), after);
        let mut raw = 0;
        let open = |c, ()| {
            raw = c;
            Ok(1)
        };
        self.slots.watch(&Free, collection, s, open).unwrap();
        Reader {
            collection,
            cookie: Cookie::from_raw(raw),
            after,
            purged: t.purged.len(),
            view,
            seen: BTreeSet::new(),
        }
    }

    /// The reader leaves its watch, and opens another from here.
    fn reopen(
        &mut self,
        i: usize,
        collection: u64,
        after: u64,
        view: BTreeMap<Vec<u8>, Option<[u8; 32]>>,
    ) {
        self.slots.ended(self.readers[i].cookie);
        self.readers[i] = self.open(collection, after, view);
    }

    /// One pull. True when the reader has everything.
    fn pull(&mut self, i: usize, credit: u32) -> bool {
        let r = &mut self.readers[i];
        assert_eq!(self.slots.collection(r.cookie), Some(r.collection));
        // Something went, since it was opened, that it hasn't been told of.
        // Its first pull from 0 is told all there is, so that misses
        // nothing yet. But its cookie can't be told, so the next one ends
        // it.
        let mut gone = self.table.purged[r.purged..].iter();
        let missed = gone.any(|(c, p)| *c == r.collection && *p > r.after);
        let batch = match self.table.pull(r.collection, r.cookie, r.after, credit) {
            Batch::Entries(e) => {
                assert!(!missed || r.after == 0, "it isn't told what it missed");
                e
            }
            Batch::Expired => {
                assert!(missed, "it missed nothing");
                self.expired += 1;
                let (c, after) = (r.collection, r.after);
                let t = &self.table;
                assert!(start(t.rows(c), &t.floors[&c], Some(after)).is_err());
                self.reopen(i, c, 0, BTreeMap::new());
                return false;
            }
        };
        assert!(batch.len() <= credit as usize);
        for e in batch {
            assert!(e.position() > r.after, "the entries go forward");
            r.after = e.position();
            if let Entry::Change {
                position,
                key,
                object,
                gone,
            } = e
            {
                assert!(r.seen.insert(position), "no change comes twice");
                if gone {
                    r.view.remove(&key);
                } else {
                    r.view.insert(key, object);
                }
            }
        }
        let all = r.after == self.table.last(r.collection);
        if all {
            assert_eq!(r.view, self.table.live(r.collection));
            self.caught_up += 1;
        }
        all
    }

    /// Reads a whole collection page by page, and checks it.
    fn list(&mut self, collection: u64) {
        let t = &self.table;
        let live: Vec<_> = t.live(collection).into_iter().collect();
        let limit = 1 + self.rng.below(4) as u32;
        let (mut got, mut after) = (Vec::new(), None);
        let mut page = Page::new();
        let mut left = 2 * ROOM;
        loop {
            assert!(left > 0, "the pages don't come to an end");
            left -= 1;
            let floor = &t.floors[&collection];
            page.fill(t.rows(collection), floor, after.as_deref(), Some(limit))
                .unwrap();
            let r = page.reply();
            assert_eq!(r.position, t.last(collection));
            got.extend(r.rows.iter().map(|r| (r.key.to_vec(), r.object)));
            assert_eq!(r.more, got.len() < live.len());
            if !r.more {
                break;
            }
            after = got.last().map(|(k, _)| k.clone());
        }
        assert_eq!(got, live);
    }

    fn step(&mut self) {
        let c = self.rng.below(self.collections);
        let key = [self.rng.below(KEYS) as u8; 3];
        let i = self.rng.below(READERS as u64) as usize;
        match self.rng.below(100) {
            0..35 => {
                let object = [self.rng.below(4) as u8; 32];
                self.table.put(c, &key, Some(object));
            }
            35..60 => {
                self.table.remove(c, &key);
            }
            60..88 => {
                let credit = 1 + self.rng.below(6) as u32;
                self.pull(i, credit);
            }
            88..93 => self.list(c),
            // Another collection, if there is a slot for it: the readers
            // have at most two others.
            93..95 => {
                let watched: BTreeSet<_> = self.readers.iter().map(|r| r.collection).collect();
                if watched.contains(&c) || watched.len() < 3 {
                    self.reopen(i, c, 0, BTreeMap::new());
                }
            }
            // The same watch again, from where it was.
            95..97 => {
                let r = &self.readers[i];
                let (c, after) = (r.collection, r.after);
                let t = &self.table;
                if start(t.rows(c), &t.floors[&c], Some(after)).is_ok() {
                    let view = if after == 0 {
                        BTreeMap::new()
                    } else {
                        r.view.clone()
                    };
                    self.reopen(i, c, after, view);
                } else {
                    let low = after < t.floors[&c].position();
                    assert!(low, "a position that was given is refused");
                }
            }
            97..99 => {
                if self.collections < 5 {
                    self.table.make(self.collections, true);
                    self.collections += 1;
                }
            }
            _ => self.restart(),
        }
    }

    /// The manager stops, and another starts: every stream is gone, and no
    /// reader can go on.
    fn restart(&mut self) {
        let count = self.table.positions.current() + 1 + self.rng.below(50);
        self.start(count);
        self.slots = Watched::new([(); 3]);
        self.table.make(2, true);
        self.collections = 3;
        for i in 0..READERS {
            let (c, after) = (self.readers[i].collection.min(2), self.readers[i].after);
            let t = &self.table;
            let r = start(t.rows(c), &t.floors[&c], Some(after));
            assert_eq!(r.is_ok(), after == 0);
            self.readers[i] = self.open(c, 0, BTreeMap::new());
        }
    }
}

#[test]
fn readers_end_up_with_what_is_there() {
    let (mut expired, mut caught_up) = (0, 0);
    for seed in 0..runs(RUNS) {
        let mut w = World::new(seed);
        for _ in 0..w.rng.below(STEPS) + 1 {
            w.step();
        }
        for i in 0..READERS {
            let mut left = 4 * ROOM;
            while !w.pull(i, 3) {
                assert!(left > 0, "seed {seed}: reader {i} is never done");
                left -= 1;
            }
        }
        expired += w.expired;
        caught_up += w.caught_up;
    }
    // The runs do reach both.
    assert!(expired > 1_000, "{expired}");
    assert!(caught_up > 10_000, "{caught_up}");
}

/// The runtime asks twice for a pull whose first entry didn't fit, so the
/// same pull gives the same answer.
#[test]
fn a_pull_changes_nothing() {
    let mut t = Table::starting_at(9, ROOM);
    t.make(0, false);
    t.put(0, b"a", None);
    let again = || t.pull(0, Cookie::from_raw(0), 9, 4);
    assert_eq!(again(), again());
}
