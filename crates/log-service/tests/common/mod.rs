// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A node with servers whose time is simulated, and a storage in plain
//! memory. [`client`] is a client of the log service, and [`disk`] has the
//! storage over the object store's simulated disk.

#![allow(dead_code)]

pub mod client;
pub mod disk;

use std::{
    collections::{BTreeMap, BTreeSet},
    sync::{Arc, atomic::AtomicU64},
};

use aspis_interfaces::aspis::log::v1::types::Written;
use aspis_log::{Date, Level, Ring, Words, events::Event, record, ring};
use aspis_log_service::{
    Entry, Failed, From, KernelLine, Node, REMEMBERED, Said, Service, Setup, Storage,
    form::{Half, Layout, PAGE, Page, Rows, WRITERS},
    limits,
    names::Names,
    view::{self, Cursor, Ends, Index, Pages, UNREADABLE},
};
use aspis_object_id::{ObjectId, Uuid, well_known};
use idl_rt::view::{Str, Unknown};

/// The node counts milliseconds.
pub const FREQUENCY: u32 = 1_000;
pub const SETUP: Setup = Setup {
    frequency: FREQUENCY,
    name: "log-service",
};
/// 2026-12-23 00:00 UTC.
pub const TODAY: i64 = 1_798_000_000;
pub const DAY: u64 = 86_400_000;

pub const AUTHORITY: Uuid = uuid(1);
pub const SECOND: Uuid = uuid(2);

pub const fn uuid(n: u8) -> Uuid {
    Uuid::from_octets([1, 2, 3, 4, 5, 6, 0x87, 8, 0x89, 10, 11, 12, 13, 14, 15, n])
}

pub fn log_id(authority: Uuid) -> ObjectId {
    well_known::node_log(authority).unwrap()
}

/// Shared words that a ring can own.
#[derive(Clone)]
pub struct Shared(Arc<Vec<AtomicU64>>);

impl Shared {
    pub fn new(words: usize) -> Shared {
        Shared(Arc::new((0..words).map(|_| AtomicU64::new(0)).collect()))
    }
}

impl Words for Shared {
    fn count(&self) -> usize {
        self.0.len()
    }
    fn load(&self, at: usize) -> u64 {
        self.0[..].load(at)
    }
    fn load_acquire(&self, at: usize) -> u64 {
        self.0[..].load_acquire(at)
    }
    fn store(&self, at: usize, to: u64) {
        self.0[..].store(at, to);
    }
    fn store_release(&self, at: usize, to: u64) {
        self.0[..].store_release(at, to);
    }
    fn claim(&self, at: usize, from: u64, to: u64) -> bool {
        self.0[..].claim(at, from, to)
    }
    fn add(&self, at: usize, n: u64) {
        self.0[..].add(at, n);
    }
}

/// A server with its ring.
pub struct Server {
    pub name: String,
    pub has_ring: bool,
    pub never_sooner: bool,
    pub gives_date: bool,
    pub mapped: bool,
    pub run: u16,
    pub words: Shared,
    pub counters: Shared,
    ring: Ring<Shared>,
}

impl Server {
    pub fn new(name: &str) -> Server {
        // The root server's is larger, so that its lines last until the log
        // service starts.
        let slots = if name == "root" {
            ring::ROOT_SLOTS
        } else {
            ring::SLOTS
        };
        let words = Shared::new(slots * ring::WORDS / ring::SLOTS);
        let server = Server {
            name: name.to_owned(),
            has_ring: true,
            never_sooner: false,
            gives_date: false,
            mapped: true,
            run: 1,
            ring: Ring::new(words.clone()),
            words,
            counters: Shared::new(512),
        };
        assert!(server.ring.start());
        server
    }

    /// Its next run, in the same ring.
    pub fn again(&mut self) {
        self.run += 1;
        self.ring = Ring::new(self.words.clone());
        assert!(self.ring.start());
    }

    pub fn write(&self, written: &Written<'_>) {
        let mut octets = [0; ring::RECORD];
        let length = record::encode(written, &mut octets).unwrap();
        self.ring.push(&octets[..length]).unwrap();
    }

    pub fn say(&self, at: u64, level: Level, text: &str) {
        self.write(&line(at, level, self.run, text));
    }
}

pub fn line(at: u64, level: Level, run: u16, text: &str) -> Written<'_> {
    Written {
        at,
        level,
        run,
        text: Str::Borrowed(text),
        event: None,
        date: None,
        call: None,
        unknown_: Unknown::default(),
    }
}

/// A line of the kernel's ring.
#[derive(Clone)]
pub struct Said1 {
    pub from: From,
    pub number: u64,
    pub at: u64,
    pub level: Level,
    pub text: String,
    pub lost: u32,
}

/// The node.
pub struct Fake {
    pub now: u64,
    pub servers: Vec<Server>,
    pub kernel: Vec<Said1>,
    at: usize,
    pub keep: [u8; REMEMBERED],
    pub said: Vec<String>,
    pub changes: u32,
    pub stop: bool,
}

impl Fake {
    /// The root server, and these.
    pub fn new(names: &[&str]) -> Fake {
        let all = ["root"].iter().chain(names);
        Fake {
            now: 5_000,
            servers: all.map(|n| Server::new(n)).collect(),
            kernel: Vec::new(),
            at: 0,
            keep: [0; REMEMBERED],
            said: Vec::new(),
            changes: 0,
            stop: false,
        }
    }

    /// The node starts again: nothing but the disk is left.
    pub fn reboot(&mut self) {
        self.said.clear();
        let old = std::mem::take(&mut self.servers);
        for s in old {
            let mut new = Server::new(&s.name);
            (new.has_ring, new.never_sooner) = (s.has_ring, s.never_sooner);
            new.gives_date = s.gives_date;
            self.servers.push(new);
        }
        self.now = 5_000;
        self.kernel.clear();
        self.at = 0;
        self.keep = [0x5a; REMEMBERED];
    }

    pub fn server(&mut self, name: &str) -> &mut Server {
        self.servers.iter_mut().find(|s| s.name == name).unwrap()
    }

    pub fn say(&mut self, name: &str, level: Level, text: &str) {
        let now = self.now;
        self.server(name).say(now, level, text);
    }

    /// An event of the root server's.
    pub fn event(&mut self, event: &Event<'_>) {
        let text = event.to_string();
        let mut written = line(self.now, Level::NOTICE, 1, &text);
        written.event = Some(event.number());
        self.servers[0].write(&written);
    }

    /// A date in a server's ring.
    pub fn date(&mut self, name: &str, seconds: i64) {
        let mut written = line(self.now, Level::INFO, 1, "the date is sure");
        written.date = Some(Date { seconds, nanos: 0 });
        self.server(name).write(&written);
    }

    pub fn kernel(&mut self, from: From, level: Level, text: &str) {
        self.kernel_after(0, from, level, text);
    }

    /// A line before which so many were overwritten.
    pub fn kernel_after(&mut self, lost: u32, from: From, level: Level, text: &str) {
        let last = self.kernel.last().map_or(0, |l| l.number);
        self.kernel.push(Said1 {
            from,
            number: last + 1 + u64::from(lost),
            at: self.now,
            level,
            text: text.to_owned(),
            lost,
        });
    }
}

impl Node for Fake {
    type Words = Shared;

    fn now(&self) -> u64 {
        self.now
    }
    fn stop_asked(&self) -> bool {
        self.stop
    }
    fn entry(&self, n: usize) -> Option<Entry<'_>> {
        self.servers.get(n).map(|s| Entry {
            name: &s.name,
            has_ring: s.has_ring,
            never_sooner: s.never_sooner,
            gives_date: s.gives_date,
        })
    }
    fn ring(&self, n: usize) -> Option<&Shared> {
        let server = self.servers.get(n)?;
        (server.mapped && server.has_ring).then_some(&server.words)
    }
    fn counters(&self, n: usize) -> Option<&Shared> {
        let server = self.servers.get(n)?;
        (server.mapped && server.has_ring).then_some(&server.counters)
    }
    fn kernel(&mut self) -> Option<KernelLine<'_>> {
        let line = self.kernel.get(self.at)?;
        self.at += 1;
        Some(KernelLine {
            from: line.from,
            number: line.number,
            at: line.at,
            level: line.level,
            lost: line.lost,
            text: &line.text,
        })
    }
    fn kernel_again(&mut self) {
        self.at = 0;
    }
    fn recall(&self) -> [u8; REMEMBERED] {
        self.keep
    }
    fn remember(&mut self, what: &[u8; REMEMBERED]) {
        self.keep = *what;
    }
    fn say(&mut self, said: Said<'_>) {
        self.said.push(format!("{said:?}"));
        assert!(self.said.len() < 10_000, "it says the same for ever");
    }
    fn changed(&mut self) {
        self.changes += 1;
    }
}

/// What a commit was.
#[derive(Clone, Debug)]
pub struct Commit {
    pub at: u64,
    pub pages: u32,
}

/// What both storages count.
#[derive(Default, Clone, Debug)]
pub struct Seen {
    /// The node's time, which the test sets.
    pub now: u64,
    pub commits: Vec<Commit>,
    /// The pages written since the last commit.
    pub pages: Vec<u32>,
    pub reads: u64,
}

impl Seen {
    pub fn write(&mut self, page: u32) {
        if !self.pages.contains(&page) {
            self.pages.push(page);
        }
    }

    pub fn commit(&mut self) {
        self.commits.push(Commit {
            at: self.now,
            pages: self.pages.len() as u32,
        });
        self.pages.clear();
    }
}

type Object = Vec<Option<Box<Page>>>;

/// A storage in plain memory: what is changed, and what is committed.
#[derive(Clone, Default)]
pub struct Plain {
    pub authorities: [Option<Uuid>; 2],
    pub volume: u64,
    /// How many pages fit.
    pub room: u32,
    pub live: BTreeMap<ObjectId, Object>,
    pub durable: BTreeMap<ObjectId, Object>,
    /// The pages that were changed since they were committed.
    pub changed: BTreeSet<(ObjectId, usize)>,
    pub seen: Seen,
    /// The next commits fail so, the first one first.
    pub fail: Vec<Failed>,
    /// Every write fails so, and every read.
    pub fail_write: Option<Failed>,
    pub fail_read: Option<Failed>,
    /// Growing fails so.
    pub fail_resize: Option<Failed>,
    /// These pages can't be read until they are written anew, and why. It is
    /// their own fault if nothing is said.
    pub bad: BTreeSet<u32>,
    pub bad_why: Option<Failed>,
}

impl Plain {
    pub fn new() -> Plain {
        Plain {
            authorities: [Some(AUTHORITY), None],
            volume: 512 << 20,
            room: 100_000,
            ..Plain::default()
        }
    }

    /// Everything that wasn't committed is lost.
    pub fn crash(&mut self) {
        self.live = self.durable.clone();
        self.changed.clear();
        self.seen.pages.clear();
    }

    pub fn page(&mut self, authority: Uuid, page: u32) -> &mut Page {
        self.changed.insert((log_id(authority), page as usize));
        let object = self.live.get_mut(&log_id(authority)).unwrap();
        object[page as usize].get_or_insert_with(|| Box::new([0; PAGE]))
    }
}

impl Storage for Plain {
    fn authorities(&mut self) -> Result<[Option<Uuid>; 2], Failed> {
        Ok(self.authorities)
    }
    fn volume(&mut self) -> Result<u64, Failed> {
        Ok(self.volume)
    }
    fn open(&mut self, object: ObjectId) -> Result<Option<u32>, Failed> {
        Ok(self.live.get(&object).map(|o| o.len() as u32))
    }
    fn create(&mut self, object: ObjectId, pages: u32) -> Result<(), Failed> {
        assert!(
            self.live.contains_key(&object) || !self.durable.contains_key(&object),
            "its deletion isn't committed"
        );
        let used: usize = self.live.values().map(Vec::len).sum();
        if used as u32 + pages > self.room {
            return Err(Failed::NoRoom);
        }
        let all = (0..pages as usize).map(|page| (object, page));
        self.changed.extend(all);
        let old = self.live.insert(object, vec![None; pages as usize]);
        assert!(old.is_none(), "it is there already");
        Ok(())
    }
    fn resize(&mut self, object: ObjectId, pages: u32) -> Result<(), Failed> {
        if let Some(why) = self.fail_resize {
            return Err(why);
        }
        let used: usize = self.live.values().map(Vec::len).sum();
        let its = self.live.get_mut(&object).ok_or(Failed::Refused)?;
        assert!(pages as usize >= its.len(), "it gets shorter");
        if used + pages as usize - its.len() > self.room as usize {
            return Err(Failed::NoRoom);
        }
        its.resize(pages as usize, None);
        Ok(())
    }
    fn delete(&mut self, object: ObjectId) -> Result<(), Failed> {
        self.live.remove(&object);
        Ok(())
    }
    fn gone(&mut self, object: ObjectId, _: u32) -> Result<(), Failed> {
        if !self.fail.is_empty() {
            return Err(self.fail.remove(0));
        }
        if !self.live.contains_key(&object) {
            self.durable.remove(&object);
            self.changed.retain(|(o, _)| *o != object);
        }
        Ok(())
    }
    fn read(&mut self, object: ObjectId, page: u32, into: &mut Page) -> Result<(), Failed> {
        self.seen.reads += 1;
        if let Some(why) = self.fail_read {
            return Err(why);
        }
        if self.bad.contains(&page) {
            return Err(self.bad_why.unwrap_or(Failed::Unreadable));
        }
        let pages = self.live.get(&object).ok_or(Failed::Refused)?;
        match pages.get(page as usize).ok_or(Failed::Refused)? {
            Some(from) => *into = **from,
            None => into.fill(0),
        }
        Ok(())
    }
    fn write(&mut self, object: ObjectId, page: u32, from: &Page) -> Result<(), Failed> {
        if let Some(why) = self.fail_write {
            return Err(why);
        }
        let pages = self.live.get_mut(&object).ok_or(Failed::Refused)?;
        let to = pages.get_mut(page as usize).ok_or(Failed::Refused)?;
        *to = Some(Box::new(*from));
        self.changed.insert((object, page as usize));
        self.bad.remove(&page);
        self.seen.write(page);
        Ok(())
    }
    fn commit(&mut self, objects: &[ObjectId], _: u32) -> Result<(), Failed> {
        if !self.fail.is_empty() {
            return Err(self.fail.remove(0));
        }
        self.seen.commit();
        for id in objects {
            let live = self.live.get(id).expect("it is there");
            let durable = self.durable.entry(*id).or_default();
            durable.resize(live.len(), None);
            // An object of 650,000 pages isn't copied each time.
            for (_, page) in self.changed.iter().filter(|(o, _)| o == id) {
                durable[*page].clone_from(&live[*page]);
            }
        }
        self.changed.retain(|(o, _)| !objects.contains(o));
        Ok(())
    }
}

/// An object of a storage, to read.
pub struct Of<'a, S>(pub &'a mut S, pub ObjectId);

impl<S: Storage> Pages for Of<'_, S> {
    type Error = Failed;
    fn page(&mut self, page: u32, into: &mut Page) -> Result<(), Failed> {
        match self.0.read(self.1, page, into) {
            Err(Failed::Unreadable) => {
                into.fill(UNREADABLE);
                Ok(())
            }
            other => other,
        }
    }
}

/// A kept line, printed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Kept {
    pub writer: String,
    pub boot: u32,
    pub sequence: u64,
    pub at: u64,
    pub observed: u64,
    pub repeated: u32,
    pub lost: u32,
    pub level: u8,
    pub event: Option<u32>,
    pub text: String,
}

/// Reads everything that the object has, as a tool on another computer
/// would: with the reading half alone.
pub fn all<S: Storage>(storage: &mut S, authority: Uuid) -> Vec<Kept> {
    let mut of = Of(storage, log_id(authority));
    let mut buf = [0; PAGE];
    let index = Index::read(&mut of, &mut buf).unwrap().expect("its form");
    let stretches = view::stretches(&mut of, &index.layout, &mut buf).unwrap();
    let mut kept = Vec::new();
    for writer in 0..WRITERS {
        let name = index.names.get(writer).unwrap_or("?").to_owned();
        let halves = view::halves(&mut of, &index, &stretches, writer, &mut buf);
        kept.extend(lines(&mut of, halves.unwrap(), &name));
    }
    kept
}

pub fn lines<P: Pages<Error = Failed>>(
    pages: &mut P,
    halves: [(Rows<'_>, Ends); 2],
    name: &str,
) -> Vec<Kept> {
    let (mut kept, mut cursor) = (Vec::new(), Cursor::default());
    let mut buffers = Box::new([[0; PAGE]; 2]);
    // Each call but the last gets on, by at least a line or 16 pages.
    for _ in 0..100_000 {
        let more = view::lines(
            pages,
            halves,
            &mut cursor,
            limits::READ_LOOKS,
            &mut buffers,
            |l| {
                assert!(kept.len() < 1_000_000, "the reader comes to no end");
                kept.push(Kept {
                    writer: name.to_owned(),
                    boot: l.key.boot,
                    sequence: l.key.sequence,
                    at: l.written.at,
                    observed: l.key.observed,
                    repeated: l.repeated,
                    lost: l.lost,
                    level: l.written.level.0,
                    event: l.written.event,
                    text: l.written.text.to_string(),
                });
                true
            },
        );
        if !more.unwrap() {
            return kept;
        }
    }
    panic!("the reader comes to no end");
}

/// The texts of one writer.
pub fn texts<S: Storage>(storage: &mut S, writer: &str) -> Vec<String> {
    let all = all(storage, AUTHORITY);
    let of = all.into_iter().filter(|k| k.writer == writer);
    of.map(|k| k.text).collect()
}

pub fn names<S: Storage>(storage: &mut S, authority: Uuid) -> Names {
    let mut buf = [0; PAGE];
    let index = Index::read(&mut Of(storage, log_id(authority)), &mut buf);
    index.unwrap().unwrap().names
}

/// The log service, with a node and a storage.
pub struct Rig<S> {
    pub node: Fake,
    pub storage: S,
    pub service: Box<Service>,
    /// What the service is told at each start.
    pub days: Option<u32>,
}

/// A storage that is told the time, so that it can note when a commit came.
pub trait Told: Storage {
    fn tell(&mut self, now: u64);
}

impl Told for Plain {
    fn tell(&mut self, now: u64) {
        self.seen.now = now;
    }
}

/// A log service that is told to keep records for 30 days, as in a realm
/// whose administrators never set another number.
pub fn service() -> Box<Service> {
    let mut service = Box::new(Service::new(SETUP));
    assert!(service.keep_for(limits::KEEP_DAYS));
    service
}

/// The first page of a writer's in each place of the object, with the number
/// of them: its ring, and its part of each stretch.
pub fn places(layout: &Layout, writer: usize, half: Half) -> Vec<(u32, u32)> {
    let spans = match half {
        Half::Recent => vec![layout.recent(writer)],
        Half::Day => (0..layout.stretches() as usize)
            .map(|place| layout.day(writer, place, None))
            .collect(),
    };
    spans.iter().map(|s| (s.first, s.count)).collect()
}

/// Whether a page of the object is one of a writer's.
pub fn is_of(layout: &Layout, writer: usize, half: Half, page: u32) -> bool {
    let places = places(layout, writer, half);
    places
        .iter()
        .any(|(first, n)| (*first..first + n).contains(&page))
}

impl<S: Told> Rig<S> {
    pub fn new(names: &[&str], storage: S) -> Rig<S> {
        Rig {
            node: Fake::new(names),
            storage,
            service: service(),
            days: Some(limits::KEEP_DAYS),
        }
    }

    /// One whose service is told these days, or none.
    pub fn with_days(names: &[&str], storage: S, days: Option<u32>) -> Rig<S> {
        let mut rig = Rig::new(names, storage);
        rig.days = days;
        rig.restart();
        rig
    }

    /// The administrators set another number.
    pub fn keep_for(&mut self, days: u32) {
        self.days = Some(days);
        assert!(self.service.keep_for(days));
    }

    /// One round, and then the time until the next.
    pub fn round(&mut self) {
        self.storage.tell(self.node.now);
        let wait = self.service.round(&mut self.node, &mut self.storage);
        self.node.now += wait;
    }

    /// Rounds for so many milliseconds.
    pub fn run(&mut self, ms: u64) {
        let end = self.node.now + ms;
        let mut free = 0;
        while self.node.now < end {
            let before = self.node.now;
            self.round();
            // Only the steps of the start take no time.
            free = if self.node.now == before { free + 1 } else { 0 };
            assert!(free < 100, "the time stands still");
        }
    }

    /// The date is read, and then it stands for a day. After that old records
    /// are erased by it, even if it is much later than the boots before.
    pub fn stands(&mut self) {
        self.run(1_500);
        self.node.now += DAY;
    }

    /// Rounds until the log is open.
    pub fn opens(&mut self) {
        for _ in 0..100 {
            if self.service.object().is_some() {
                return;
            }
            self.round();
        }
        panic!("it doesn't open");
    }

    /// The program ends, and starts again.
    pub fn restart(&mut self) {
        *self.service = Service::new(SETUP);
        if let Some(days) = self.days {
            assert!(self.service.keep_for(days));
        }
    }

    /// The whole node starts again.
    pub fn reboot(&mut self) {
        self.restart();
        self.node.reboot();
    }

    pub fn stop(&mut self) -> aspis_log_service::Stopped {
        self.storage.tell(self.node.now);
        self.service.stop(&mut self.node, &mut self.storage)
    }
}
