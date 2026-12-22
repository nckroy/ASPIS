// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A manager's rows for tests: one table that all collections share, in no
//! order. When a row is needed and none is free, the oldest tombstone of any
//! collection goes, as in the name service.

#![allow(dead_code, reason = "each test file uses a part")]

use std::collections::BTreeMap;

use aspis_interfaces::aspis::collection::v1::{consts::MAX_ROWS, types};
use aspis_manager::feed::{BATCH, Cookie, History, MemberKind, Page, Position, Row, pull};
use idl_rt::wire::{DecodeCx, Mode, decode_all};

use aspis_call::{
    stream::{BatchWriter, EndReason, StreamBatch, StreamEntry},
    streams::Pulled,
};

/// One row, with the collection it is in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Owned {
    pub collection: u64,
    pub key: Vec<u8>,
    pub object: Option<[u8; 32]>,
    pub position: u64,
    pub gone: bool,
}

#[derive(Debug)]
pub struct Table {
    pub rows: Vec<Owned>,
    pub histories: BTreeMap<u64, History>,
    pub positions: Position,
    /// How many rows it has room for.
    pub room: usize,
    /// Every tombstone that went, by collection and position.
    pub purged: Vec<(u64, u64)>,
}

impl Table {
    /// An empty table of a manager that starts at this virtual count.
    pub fn starting_at(count: u64, room: usize) -> Table {
        Table {
            rows: Vec::new(),
            histories: BTreeMap::new(),
            positions: Position::starting_at(count),
            room,
            purged: Vec::new(),
        }
    }

    /// Makes a collection. The first ones are there from the start.
    pub fn make(&mut self, collection: u64, later: bool) {
        if later {
            self.positions.next().unwrap();
        }
        let history = History::new(self.positions.current());
        assert!(self.histories.insert(collection, history).is_none());
    }

    pub fn rows(&self, collection: u64) -> impl Iterator<Item = Row<'_>> {
        let of = move |r: &&Owned| r.collection == collection;
        self.rows.iter().filter(of).map(|r| Row {
            key: &r.key,
            object: r.object,
            kind: MemberKind::OBJECT,
            position: r.position,
            gone: r.gone,
        })
    }

    /// Adds a member, or changes it. False when the table is full of live
    /// rows.
    pub fn put(&mut self, collection: u64, key: &[u8], object: Option<[u8; 32]>) -> bool {
        let at = self.find(collection, key);
        if at.is_none() && self.rows.len() == self.room && !self.purge() {
            return false;
        }
        let new = Owned {
            collection,
            key: key.into(),
            object,
            position: self.change(collection),
            gone: false,
        };
        match at {
            Some(i) => self.rows[i] = new,
            None => self.rows.push(new),
        }
        true
    }

    /// Removes a member, which leaves a tombstone.
    pub fn remove(&mut self, collection: u64, key: &[u8]) -> bool {
        let Some(i) = self.find(collection, key).filter(|i| !self.rows[*i].gone) else {
            return false;
        };
        self.rows[i].gone = true;
        self.rows[i].position = self.change(collection);
        true
    }

    fn change(&mut self, collection: u64) -> u64 {
        let position = self.positions.next().unwrap();
        let history = self.histories.get_mut(&collection).unwrap();
        history.changed(position);
        position
    }

    /// Takes the oldest tombstone of the whole table.
    pub fn purge(&mut self) -> bool {
        let gone = self.rows.iter().enumerate().filter(|(_, r)| r.gone);
        let Some((i, _)) = gone.min_by_key(|(_, r)| r.position) else {
            return false;
        };
        let r = self.rows.swap_remove(i);
        self.histories
            .get_mut(&r.collection)
            .unwrap()
            .purge(r.position);
        self.purged.push((r.collection, r.position));
        true
    }

    fn find(&self, collection: u64, key: &[u8]) -> Option<usize> {
        let same = |r: &Owned| r.collection == collection && r.key == key;
        self.rows.iter().position(same)
    }

    /// The live members, by key, as whoever lists them has to see them.
    pub fn live(&self, collection: u64) -> BTreeMap<Vec<u8>, Option<[u8; 32]>> {
        let live = self.rows(collection).filter(|r| !r.gone);
        live.map(|r| (r.key.to_vec(), r.object)).collect()
    }

    /// The position of the last change, or the collection's first one. Not
    /// from the feed.
    pub fn last(&self, collection: u64) -> u64 {
        let floor = self.histories[&collection].floor();
        self.rows(collection)
            .map(|r| r.position)
            .chain([floor])
            .max()
            .unwrap()
    }

    /// One pull, with room for a message and this credit. A manager with an
    /// index by position gives only the rows that the answer can hold and one
    /// more, and has to come to the same.
    pub fn pull(&self, collection: u64, cookie: Cookie, after: u64, credit: u32) -> Batch {
        let history = &self.histories[&collection];
        let all = answer(self.rows(collection), history, cookie, after, credit);
        let mut index: Vec<_> = self.rows(collection).collect();
        index.retain(|r| r.position > after);
        index.sort_by_key(|r| r.position);
        index.truncate(BATCH + 1);
        let indexed = answer(index.into_iter(), history, cookie, after, credit);
        assert_eq!(indexed, all, "an index gives another answer");
        all
    }

    /// Fills a page. The same goes for an index by key.
    pub fn fill(&self, page: &mut Page, collection: u64, after: Option<&[u8]>, limit: Option<u32>) {
        let history = &self.histories[&collection];
        page.fill(self.rows(collection), history, after, limit)
            .unwrap();
        let mut index: Vec<_> = self.rows(collection).collect();
        index.retain(|r| !r.gone && after.is_none_or(|k| r.key > k));
        index.sort_by_key(|r| r.key);
        index.truncate(MAX_ROWS as usize + 1);
        let mut indexed = Page::new();
        indexed
            .fill(index.into_iter(), history, after, limit)
            .unwrap();
        assert_eq!(indexed.reply(), page.reply(), "an index gives another page");
    }
}

fn answer<'r>(
    rows: impl Iterator<Item = Row<'r>>,
    history: &History,
    cookie: Cookie,
    after: u64,
    credit: u32,
) -> Batch {
    let mut buf = [0; 952];
    let mut w = BatchWriter::with_credit(&mut buf, credit).unwrap();
    match pull(rows, history, cookie, after, &mut w) {
        Pulled::Batch => {
            let n = w.finish().unwrap();
            Batch::Entries(read(&StreamBatch::decode(&buf[..n]).unwrap()))
        }
        Pulled::End(why) => {
            assert_eq!(why, EndReason::EXPIRED);
            Batch::Expired
        }
        Pulled::Error(e) => panic!("{e:?}"),
    }
}

/// A pull's answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Batch {
    Entries(Vec<Entry>),
    Expired,
}

impl Batch {
    pub fn entries(self) -> Vec<Entry> {
        match self {
            Batch::Entries(e) => e,
            Batch::Expired => panic!("the stream expired"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Entry {
    Change {
        position: u64,
        key: Vec<u8>,
        object: Option<[u8; 32]>,
        gone: bool,
    },
    /// Nothing more up to here.
    Mark(u64),
}

impl Entry {
    pub fn position(&self) -> u64 {
        match self {
            Entry::Change { position, .. } | Entry::Mark(position) => *position,
        }
    }
}

/// Reads a batch's entries, as a client does.
pub fn read(batch: &StreamBatch<'_>) -> Vec<Entry> {
    let entry = |e| match e {
        StreamEntry::Item { position, item } => {
            let mut cx = DecodeCx::new(0, Mode::Strict, 0);
            let c = decode_all(item, &mut cx, types::Change::decode).unwrap();
            assert_eq!(c.kind, MemberKind::OBJECT);
            Entry::Change {
                position,
                key: c.key.to_vec(),
                object: c.object,
                gone: c.gone,
            }
        }
        StreamEntry::Progress { position } => Entry::Mark(position),
        StreamEntry::Lost { .. } => panic!("a lossless stream loses nothing"),
    };
    batch.iter().map(entry).collect()
}

/// The positions of a pull's entries.
pub fn positions(entries: &[Entry]) -> Vec<u64> {
    entries.iter().map(Entry::position).collect()
}
