// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The orderly end.

mod common;

use aspis_log::{Level, events::Event};
use aspis_log_service::{Failed, From, Storage, form, form::Page, limits};
use aspis_object_id::{ObjectId, Uuid};
use common::*;

/// A storage whose commits take time, which the node's clock shows.
struct Slow {
    plain: Plain,
    clock: std::rc::Rc<std::cell::Cell<u64>>,
    ms: u64,
}

impl Storage for Slow {
    fn authorities(&mut self) -> Result<[Option<Uuid>; 2], Failed> {
        self.plain.authorities()
    }
    fn volume(&mut self) -> Result<u64, Failed> {
        self.plain.volume()
    }
    fn open(&mut self, object: ObjectId) -> Result<Option<u32>, Failed> {
        self.plain.open(object)
    }
    fn create(&mut self, object: ObjectId, pages: u32) -> Result<(), Failed> {
        self.plain.create(object, pages)
    }
    fn delete(&mut self, object: ObjectId) -> Result<(), Failed> {
        self.plain.delete(object)
    }
    fn read(&mut self, object: ObjectId, page: u32, into: &mut Page) -> Result<(), Failed> {
        self.plain.read(object, page, into)
    }
    fn write(&mut self, object: ObjectId, page: u32, from: &Page) -> Result<(), Failed> {
        self.plain.write(object, page, from)
    }
    fn commit(&mut self, objects: &[ObjectId], within_ms: u32) -> Result<(), Failed> {
        let took = self.ms.min(within_ms.into());
        self.clock.set(self.clock.get() + took);
        if took < self.ms {
            return Err(Failed::NoAnswer);
        }
        self.plain.commit(objects, within_ms)
    }
}

/// The node with a clock that the storage moves.
struct Timed {
    fake: Fake,
    clock: std::rc::Rc<std::cell::Cell<u64>>,
}

impl aspis_log_service::Node for Timed {
    type Words = Shared;
    fn now(&self) -> u64 {
        self.clock.get()
    }
    fn entry(&self, n: usize) -> Option<aspis_log_service::Entry<'_>> {
        self.fake.entry(n)
    }
    fn ring(&self, n: usize) -> Option<&Shared> {
        self.fake.ring(n)
    }
    fn counters(&self, n: usize) -> Option<&Shared> {
        self.fake.counters(n)
    }
    fn kernel(&mut self) -> Option<aspis_log_service::KernelLine<'_>> {
        aspis_log_service::Node::kernel(&mut self.fake)
    }
    fn kernel_again(&mut self) {
        self.fake.kernel_again();
    }
    fn recall(&self) -> [u8; 16] {
        self.fake.recall()
    }
    fn remember(&mut self, what: &[u8; 16]) {
        self.fake.remember(what);
    }
    fn say(&mut self, said: aspis_log_service::Said<'_>) {
        aspis_log_service::Node::say(&mut self.fake, said);
    }
    fn changed(&mut self) {}
}

/// 38 writers that said so many long lines each since the last round, and
/// commits of so many milliseconds.
fn full(ms: u64, lines: usize) -> (aspis_log_service::Stopped, u64, Vec<Kept>, Vec<Commit>) {
    let names: Vec<_> = (0..form::PLACES).map(|i| format!("s{i}")).collect();
    let names: Vec<_> = names.iter().map(|n| &n[..]).collect();
    let clock = std::rc::Rc::new(std::cell::Cell::new(5_000));
    let mut node = Timed {
        fake: Fake::new(&names),
        clock: clock.clone(),
    };
    let mut storage = Slow {
        plain: Plain::new(),
        clock: clock.clone(),
        ms: 0,
    };
    let mut service = service();
    for _ in 0..200 {
        let wait = service.round(&mut node, &mut storage);
        clock.set(clock.get() + wait);
    }
    node.fake.now = clock.get();
    let long = "x".repeat(300);
    for i in 0..lines {
        for name in &names {
            node.fake.say(name, Level::INFO, &format!("{i} {long}"));
        }
        node.fake
            .kernel(From::Kernel, Level::INFO, &format!("{i} {long}"));
        node.fake.say("root", Level::INFO, &format!("{i} {long}"));
    }
    node.fake.say("s7", Level::WARNING, "the last warning");
    node.fake.event(&Event::Ending { what: "power off" });
    storage.ms = ms;
    storage.plain.seen.commits.clear();
    let start = clock.get();
    let stopped = service.stop(&mut node, &mut storage);
    let took = clock.get() - start;
    storage.plain.crash();
    let kept = all(&mut storage.plain, AUTHORITY);
    let commits = storage.plain.seen.commits.clone();
    let mark = names_mark(&mut storage.plain);
    assert_eq!(mark, stopped.marked.then(|| (1, "power off".to_owned())));
    (stopped, took, kept, commits)
}

fn names_mark(storage: &mut Plain) -> Option<(u32, String)> {
    let names = common::names(storage, AUTHORITY);
    names.mark.map(|(b, w)| (b, w.as_str().to_owned()))
}

#[test]
fn everybodys_last_lines_are_stored() {
    // About a page for each, as if all had waited for a commit.
    let (stopped, took, _, _) = full(150, 9);
    println!("38 writers with a page: {stopped:?}, {took} ms");
    assert!(stopped.marked && stopped.left == 0);
    assert!(stopped.commits <= 6, "{stopped:?}");
    // And full rings.
    let (stopped, took, kept, commits) = full(150, 64);
    println!("38 writers with a full ring: {stopped:?}, {took} ms");
    assert!(stopped.marked && stopped.left == 0);
    assert!(commits.iter().all(|c| c.pages <= 8), "{commits:?}");
    assert_eq!(commits.len() as u32, stopped.commits);
    assert!(took <= limits::STOP_MS, "{took} ms");
    let newest = |name: &str| {
        let of = kept.iter().filter(|k| k.writer == name);
        of.max_by_key(|k| k.sequence).unwrap().text.clone()
    };
    assert_eq!(newest("root"), "ending: power off");
    assert!(newest("kernel").starts_with("63 "));
    assert_eq!(newest("s7"), "the last warning");
}

/// It begins no commit that it might not finish, and the mark comes first.
#[test]
fn a_slow_storage_gets_what_it_can_take() {
    for ms in [400, 700, 1_000, 1_900, 2_900] {
        let (stopped, took, _, commits) = full(ms, 64);
        assert!(stopped.marked, "{ms}");
        assert!(took <= limits::STOP_MS, "{ms}: {took} ms");
        assert!(stopped.left > 0, "{ms}: {commits:?}");
        assert!(commits[0].pages <= 8);
    }
    // It takes longer than one commit may.
    let (stopped, took, _, _) = full(3_500, 64);
    assert!(!stopped.marked);
    assert!(took <= limits::STOP_MS, "{took} ms");
}

/// What a server said since the last round is read, and what no commit took
/// yet is stored.
#[test]
fn stop_reads_once_more() {
    let mut rig = Rig::new(&["names"], Plain::new());
    rig.run(20_000);
    rig.node.say("names", Level::INFO, "early");
    rig.run(1_000);
    rig.node.say("names", Level::INFO, "late");
    rig.node.event(&Event::Ending {
        what: "start again",
    });
    let stopped = rig.stop();
    assert_eq!((stopped.commits, stopped.left), (1, 0));
    rig.storage.crash();
    assert_eq!(texts(&mut rig.storage, "names"), ["early", "late"]);
    let mark = names_mark(&mut rig.storage);
    assert_eq!(mark, Some((1, "start again".to_owned())));
}

/// The root server's ring is full, so that its last line, which says what
/// kind of end this is, is found only after the first commit.
#[test]
fn the_kind_of_the_end_is_found_behind_many_lines() {
    let mut rig = Rig::new(&["names"], Plain::new());
    rig.run(20_000);
    let long = "y".repeat(300);
    for i in 0..60 {
        rig.node.say("root", Level::INFO, &format!("{i} {long}"));
    }
    rig.node.event(&Event::Ending { what: "power off" });
    let stopped = rig.stop();
    assert!(stopped.marked);
    let mark = names_mark(&mut rig.storage);
    assert_eq!(mark, Some((1, "power off".to_owned())), "{stopped:?}");
}

#[test]
fn a_stop_whose_storage_fails_comes_to_an_end() {
    for why in [Failed::Refused, Failed::Offline, Failed::NoRoom] {
        let mut rig = Rig::new(&["names"], Plain::new());
        rig.run(20_000);
        rig.node.say("names", Level::INFO, "late");
        rig.storage.fail = vec![why; 10_000];
        let stopped = rig.stop();
        assert!(!stopped.marked && stopped.left == 1, "{stopped:?}");
    }
    // Without an object there is nothing to do.
    let mut storage = Plain::new();
    storage.authorities = [None, None];
    let mut rig = Rig::new(&["names"], storage);
    rig.run(20_000);
    assert_eq!(rig.stop().commits, 0);
}
