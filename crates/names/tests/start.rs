// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The start of the name service over a store, in pieces: how the root is
//! found, when it is made and when it never is, the bounds of the search, and
//! what a client is told meanwhile (ADR 0078, rule 11). `stored_disk` has the
//! crashes.

#[path = "common/place.rs"]
#[allow(dead_code)]
mod place;

use std::{cell::Cell, collections::BTreeSet, rc::Rc};

use aspis_interfaces::aspis::directory::record::v1::types::Target;
use aspis_interfaces::aspis::{
    base::v1 as base, collection::v1 as collection, directory::v1 as directory,
};
use aspis_names::{
    server::{self, NETWORK_ROLE},
    start::{
        ASK_AGAIN_MS, Authority, CALLS, MESSAGES, OBJECTS, REST_MS, SEARCH_MS, STALLED_MS, Start,
        TRIES, TRY_AGAIN_MS, Told, Why,
    },
    stored::{NotDone, PAGE},
    testing::stored::{
        Fault, Faults, Gap, Memory, directory as id, dump, entry, minted, node, written,
    },
    tree::{DirId, Refused, Tree, make_root},
};
use aspis_object_id::{Class, Uuid, well_known};
use aspis_session::{Turn, testing::Op};
use idl_rt::meta::InterfaceMeta;
use place::{Allows, At, Client, GROUPS, MOST, Place, T, service};

const COUNT: u64 = 5_000;
const ID: [u8; 32] = [7; 32];
const ALL: [&InterfaceMeta; 3] = [&directory::META, &collection::META, &base::META];
/// More pieces than any start here takes, but for those of the bounds.
const MOST_PIECES: usize = 200;

fn all() -> Vec<Allows<'static>> {
    ALL.iter().map(|m| (*m, None)).collect()
}

fn err<T>(e: &str) -> Result<T, String> {
    Err(e.to_owned())
}

/// What the key service says.
#[derive(Clone, Default)]
struct Keys {
    node: Rc<Cell<Option<Uuid>>>,
    asked: Rc<Cell<u32>>,
}

impl Keys {
    fn with(node: Uuid) -> Keys {
        let k = Keys::default();
        k.node.set(Some(node));
        k
    }
}

impl Authority for Keys {
    fn node(&mut self) -> Option<Uuid> {
        self.asked.set(self.asked.get() + 1);
        self.node.get()
    }
}

/// A service that has just started, and its start.
struct Run {
    p: Place<Memory>,
    start: Start,
    keys: Keys,
    faults: Rc<Faults>,
}

impl Run {
    fn over(m: Memory, keys: Keys) -> Run {
        let tree: &'static mut Tree = Box::leak(Box::new(Tree::VACANT));
        tree.start_waiting(COUNT);
        let faults = m.faults.clone();
        Run {
            p: Place::over(tree, m),
            start: Start::new(T),
            keys,
            faults,
        }
    }

    /// Makes the next piece, when it is due.
    fn piece(&mut self) -> Told {
        let due = self.start.due().expect("a start that isn't over");
        let now = self.p.node.now();
        self.p.node.pass(due.saturating_sub(now));
        let mut service = self.p.service.borrow_mut();
        service.go_on(&mut self.start, &mut self.keys)
    }

    /// Goes on until the start is over, and says what was told.
    fn finish(&mut self) -> Vec<Told> {
        let mut all = Vec::new();
        for _ in 0..MOST_PIECES {
            if self.start.due().is_none() {
                return all;
            }
            let told = self.piece();
            if told != Told::Nothing {
                all.push(told);
            }
        }
        panic!("a start without an end: {all:?}");
    }

    fn check(&self) -> Result<(), Refused> {
        self.p.service.borrow().tree().check(DirId::ROOT)
    }

    /// What the store has now.
    fn store(self) -> Memory {
        self.p.service.borrow().backing().clone()
    }
}

/// A store with `/a`, `/a/b` and `/o`, whose root has its mark.
fn sample() -> Memory {
    let mut m = Memory::new();
    make_root(&mut m, &id(0)).unwrap();
    let mut t: Box<Tree> = Box::new(Tree::VACANT);
    t.start_stored(&mut m, COUNT, &node(), &id(0));
    t.with(&mut m).make_directory(DirId::ROOT, b"a").unwrap();
    let a = t.find(&id(100)).unwrap();
    t.with(&mut m).make_directory(a, b"b").unwrap();
    t.with(&mut m).link(DirId::ROOT, b"o", &ID).unwrap();
    m.restart();
    m
}

// ---- The root -------------------------------------------------------------------

/// An empty store gets a root, once: the next start finds it, and what was
/// made in it.
#[test]
fn a_root_is_made_once() {
    let mut run = Run::over(Memory::new(), Keys::with(node()));
    let told = run.finish();
    let ready = |directories, others| Told::Ready {
        directories,
        others,
    };
    assert_eq!(
        told,
        [Told::Authority(node()), Told::Made(id(100)), ready(1, 0)]
    );
    let c = run.p.client(MOST);
    let mut root = c.directory(MOST);
    root.make_directory(&"d").unwrap();
    root.link(&"o", ID).unwrap();
    let before = dump(run.p.service.borrow().tree());
    let mut m = run.store();
    assert_eq!((m.marked(), m.objects()), (vec![id(100)], 2));
    for _ in 0..3 {
        m.restart();
        let mut run = Run::over(m, Keys::with(node()));
        assert_eq!(
            run.finish(),
            [Told::Authority(node()), Told::Found(id(100)), ready(2, 0)]
        );
        assert_eq!(dump(run.p.service.borrow().tree()), before);
        m = run.store();
        assert_eq!(m.faults.commits.get(), 0, "a start commits nothing");
    }
}

/// Where there is anything at all but no root, or more than one, none is made
/// and `/` is damaged. That is for good, so nobody is told to come back.
#[test]
fn no_root_is_made_beside_anything() {
    let page = || written(None, 9, 5, &[]);
    let unmarked = {
        let mut m = sample();
        m.set_mark(&id(0), false);
        m
    };
    let mut two = sample();
    two.set(id(7), page());
    two.set_mark(&id(7), true);
    // Not a directory's object, whatever its mark says.
    let mut strange = Memory::new();
    strange.set(ID, page());
    strange.set_mark(&ID, true);
    for (m, why) in [
        (unmarked, Why::NoneMarked { objects: 3 }),
        (two, Why::Marked { roots: 2 }),
        (strange, Why::NoneMarked { objects: 1 }),
    ] {
        let objects = m.objects();
        let mut run = Run::over(m, Keys::with(node()));
        assert_eq!(run.finish().last(), Some(&Told::GaveUp(why)));
        assert_eq!(run.start.strange().is_some(), objects == 1);
        assert_eq!(run.check(), Err(Refused::Damaged));
        assert!(!run.p.service.borrow().tree().is_ready());
        let c = run.p.client(MOST);
        let mut root = c.directory(MOST);
        let from = run.p.node.now();
        assert_eq!(root.walk("a"), err("damaged"));
        assert_eq!(root.make_directory(&"a"), err("damaged"));
        let mut l = c.collection();
        assert_eq!(l.watch(None).map(drop), err("internal"));
        // A bind by its ID, with a grant for it and with one that names none.
        for (names, asks) in [(None, Some(id(0))), (Some(id(0)), None)] {
            let c = run.p.client_with(None, names, &all());
            for meta in ALL {
                assert_eq!(c.bind_as(meta, asks, None).err(), Some("internal"));
            }
        }
        // One for `//` binds no ID, and the service is as it was.
        let net = run.p.client_with(Some(NETWORK_ROLE), None, &all());
        let r = net.bind_as(&directory::META, Some(id(0)), None);
        assert_eq!(r.err(), Some("no_such_object"));
        assert_eq!(net.directory(&GROUPS).walk(""), Ok(At::Directory));
        let me = run.p.client_with(None, None, &all());
        me.bind_as(&base::META, Some(service()), None).unwrap();
        assert_eq!(run.p.node.now(), from, "nobody waited");
        // Nor does it end itself, which would help nobody.
        assert!(!run.p.service.borrow().must_end());
        let m = run.store();
        assert_eq!((m.objects(), m.faults.commits.get()), (objects, 0));
    }
}

/// An object that no entry leads to is counted, and stays. So does one that
/// is no directory.
#[test]
fn what_no_entry_leads_to_stays() {
    let mut m = sample();
    m.set(id(50), written(Some(id(0)), 9, 5, &[]));
    m.set(ID, vec![[0; PAGE]]);
    let mut run = Run::over(m.clone(), Keys::with(node()));
    let told = run.finish();
    let mut ready = Told::Ready {
        directories: 3,
        others: 2,
    };
    assert_eq!(told.last(), Some(&ready));
    assert_eq!(run.start.strange(), Some(&ID));
    assert_eq!(run.store().objects(), 5);
    // An entry whose object isn't there leads to none, and hides none.
    m.remove(&id(101));
    let mut run = Run::over(m, Keys::with(node()));
    let told = run.finish();
    assert_eq!(told.last(), Some(&ready));
    // The root's object, if two entries say that they lead to it, is one.
    let mut m = sample();
    let entries = [("x", 0), ("y", 50)];
    let entries =
        entries.map(|(n, to)| entry(n, 6 + u64::from(to == 50), Target::Directory(id(to))));
    m.set(id(100), written(Some(id(0)), 60, 5, &entries));
    let mut run = Run::over(m, Keys::with(node()));
    let told = run.finish();
    // `/`, `a`, and these two. What `a` led to has no entry now.
    ready = Told::Ready {
        directories: 4,
        others: 1,
    };
    assert_eq!(told.last(), Some(&ready), "{told:?}");
}

/// The root's page may be damaged. Its mark isn't in the page, so it is still
/// the root, and no other is made.
#[test]
fn a_damaged_root_is_the_root() {
    let mut m = sample();
    let mut pages = m.get(&id(0)).unwrap();
    // The form's number.
    pages[0][2] ^= 1;
    m.set(id(0), pages);
    let mut run = Run::over(m, Keys::with(node()));
    let told = run.finish();
    assert_eq!(told[1], Told::Found(id(0)));
    assert_eq!(told[2], Told::Unusable(DirId::ROOT, Refused::Damaged));
    let ready = Told::Ready {
        directories: 1,
        others: 2,
    };
    assert_eq!(told[3], ready);
    let c = run.p.client(MOST);
    assert_eq!(c.directory(MOST).walk("a"), err("damaged"));
    assert_eq!(run.store().marked(), [id(0)]);
}

/// What the last run left without a commit is gone before it counts: a root
/// that it was making, a directory, a removal and a change.
#[test]
fn what_nobody_committed_counts_for_nothing() {
    // The last run ended at each call of the making.
    for call in 0..4 {
        let mut m = Memory::new();
        m.faults.from(call, Fault::Fails);
        make_root(&mut m, &id(9)).unwrap_err();
        m.crash_of_the_manager();
        assert_eq!(m.uncommitted().is_empty(), call == 0, "{call}");
        let mut run = Run::over(m, Keys::with(node()));
        assert_eq!(run.finish()[1], Told::Made(id(100)), "{call}");
        assert_eq!(run.store().marked(), [id(100)]);
    }
    type Change = fn(&mut Tree, &mut Memory) -> Result<(), Refused>;
    let changes: [Change; 3] = [
        |t, m| t.with(m).make_directory(DirId::ROOT, b"n").map(drop),
        |t, m| {
            let a = t.find(&id(100)).unwrap();
            t.with(m).unlink(a, b"b", true).map(drop)
        },
        |t, m| t.with(m).rename(DirId::ROOT, b"o", b"a/o").map(drop),
    ];
    let mut left = 0;
    for change in changes {
        // Each call of the change and all after it fail, so nothing can be
        // reverted either.
        for call in 0..20 {
            let mut m = sample();
            let mut t: Box<Tree> = Box::new(Tree::VACANT);
            t.start_stored(&mut m, COUNT, &node(), &id(0));
            let before = dump(&t);
            m.faults.from(call, Fault::Fails);
            if change(&mut t, &mut m).is_ok() {
                assert!(call > 3);
                break;
            }
            left += usize::from(!m.uncommitted().is_empty());
            m.crash_of_the_manager();
            let mut run = Run::over(m, Keys::with(node()));
            let told = run.finish();
            let ready = Told::Ready {
                directories: 3,
                others: 0,
            };
            assert_eq!(told.last(), Some(&ready), "{call}");
            assert_eq!(dump(run.p.service.borrow().tree()), before, "{call}");
        }
    }
    assert!(left > 9, "{left}");
}

// ---- Bounds, and what fails -------------------------------------------------------

/// A search ends after so many calls, so much time or so many objects.
#[test]
fn a_search_ends() {
    // One object a call, and some thousands of them.
    let many = |n: u64| {
        let mut m = Memory::new();
        for i in 0..n {
            m.set(id(i), vec![[0; PAGE]]);
        }
        m
    };
    let last = |mut run: Run, most: u32| {
        for pieces in 0..=most {
            if let Told::GaveUp(why) = run.piece() {
                // More calls or more time may help another time, and then `/`
                // isn't ready. Nothing helps with too many objects.
                let again = matches!(why, Why::Calls | Why::Time);
                let rest = T.counts(REST_MS * 1_000_000);
                let due = again.then_some(run.p.node.now() + rest);
                assert_eq!(run.start.due(), due);
                let e = if again {
                    Refused::NotReady
                } else {
                    Refused::Damaged
                };
                assert_eq!(run.check(), Err(e));
                assert_eq!(run.p.service.borrow().backing().marked(), [[0; 32]; 0]);
                return (why, pieces);
            }
        }
        panic!("no end");
    };
    // A piece for the authority, one for each call, and one that gives up.
    let mut m = many(u64::from(CALLS) / 2 + 5);
    m.listed = 0;
    let run = Run::over(m, Keys::with(node()));
    assert_eq!(last(run, CALLS + 2), (Why::Calls, CALLS + 1));
    let m = many(u64::from(OBJECTS) + 1);
    let run = Run::over(m, Keys::with(node()));
    assert_eq!(last(run, CALLS), (Why::Objects, 65));
    // As many as it takes is no end.
    let m = many(OBJECTS.into());
    let run = Run::over(m, Keys::with(node()));
    let objects = OBJECTS;
    assert_eq!(last(run, CALLS), (Why::NoneMarked { objects }, 64));
    // A store that always fails is asked every 5 s, until the time is over.
    let m = many(1);
    m.faults.from(0, Fault::Fails);
    let run = Run::over(m, Keys::with(node()));
    let tries = (SEARCH_MS / TRY_AGAIN_MS) as u32;
    assert_eq!(last(run, CALLS), (Why::Time, tries + 1));
}

/// A search that took too long isn't the last: the next one comes after a
/// rest, and finds what is there. The cause is told once.
#[test]
fn a_search_comes_again() {
    let mut run = Run::over(sample(), Keys::with(node()));
    run.faults.from(0, Fault::Fails);
    let from = run.p.node.now();
    let mut told = Vec::new();
    while run.p.node.now() < from + T.counts((3 * REST_MS + 2 * SEARCH_MS) * 1_000_000) {
        assert!(told.len() < 2_000);
        told.push(run.piece());
        assert_eq!(run.check(), Err(Refused::NotReady));
    }
    told.retain(|t| *t != Told::Nothing);
    let gave_up = Told::GaveUp(Why::Time);
    assert_eq!(told, [Told::Authority(node()), Told::SearchFailed, gave_up]);
    run.faults.end();
    assert_eq!(run.finish()[0], Told::Found(id(0)));
    assert_eq!(run.check(), Ok(()));
}

/// Each call of a start fails once, in each way. The search begins anew, a
/// directory is read again, and all is there in the end. Nothing is ever
/// made.
#[test]
fn a_call_that_fails_is_made_again() {
    let (mut searches, mut reads) = (0, 0);
    for fault in [Fault::Fails, Fault::Busy] {
        for call in 0..100 {
            let m = sample();
            let mut run = Run::over(m, Keys::with(node()));
            run.piece();
            let began = run.p.node.now();
            run.faults.after(call, fault);
            let told = run.finish();
            if run.faults.end() {
                assert!(call > 12, "a start of {call} calls");
                break;
            }
            // One that was late in the middle of a directory took its time.
            let waited = run.p.node.now() - began;
            let late = waited == 0 && fault == Fault::Busy;
            assert!(
                late || waited == T.counts(TRY_AGAIN_MS * 1_000_000),
                "{call}"
            );
            let slow = told.contains(&Told::Slow);
            assert_eq!(slow, fault == Fault::Busy, "{call}: {told:?}");
            let found = told.iter().position(|t| *t == Told::Found(id(0)));
            let failed = told
                .iter()
                .position(|t| matches!(t, Told::SearchFailed | Told::Slow));
            *if failed.is_some_and(|f| Some(f) < found) {
                &mut searches
            } else {
                &mut reads
            } += 1;
            assert!(told.contains(&Told::Found(id(0))));
            let ready = Told::Ready {
                directories: 3,
                others: 0,
            };
            assert_eq!(told.last(), Some(&ready), "{call}");
            assert_eq!(run.p.service.borrow().tree().unusable().count(), 0);
        }
    }
    assert!(searches > 6 && reads > 6, "{searches} {reads}");
}

/// A directory at which the store goes on failing gets three tries, and the
/// others are read all the same.
#[test]
fn three_tries_for_a_directory() {
    let mut run = Run::over(sample(), Keys::with(node()));
    // The authority, the search, and `/`, whose children come next.
    for _ in 0..3 {
        run.piece();
    }
    let began = run.p.node.now();
    run.faults.from(0, Fault::Fails);
    for i in 1..TRIES {
        assert_eq!(run.piece(), Told::Nothing);
        assert_eq!(run.start.due().unwrap(), began + u64::from(i) * 5_000);
        assert_eq!(run.check(), Err(Refused::NotReady));
    }
    let Told::Unusable(dir, Refused::StorageFailed) = run.piece() else {
        panic!("three tries, and no end");
    };
    let told = run.piece();
    // What is below it isn't known.
    let ready = Told::Ready {
        directories: 2,
        others: 1,
    };
    assert_eq!(told, ready);
    let service = run.p.service.clone();
    assert_eq!(
        service.borrow().tree().check(dir),
        Err(Refused::StorageFailed)
    );
    let c = run.p.client(MOST);
    let mut root = c.directory(MOST);
    assert_eq!(root.walk("a"), err("storage_failed"));
    assert_eq!(root.walk("o"), Ok(At::Object(ID)));
    // It is looked at from time to time. The run goes on until it can be read.
    for _ in 0..5 {
        let from = run.p.node.now();
        assert_eq!(run.piece(), Told::Nothing);
        assert_eq!(run.p.node.now() - from, T.counts(REST_MS * 1_000_000));
        assert!(!run.p.service.borrow().must_end());
        assert_eq!(root.walk("o"), Ok(At::Object(ID)));
    }
    run.faults.end();
    assert_eq!(run.piece(), Told::ReadAgain(dir));
    assert_eq!(run.start.due(), None);
    assert!(run.p.service.borrow().must_end());
    let mut m = run.store();
    m.restart();
    let mut run = Run::over(m, Keys::with(node()));
    let told = run.finish();
    let ready = Told::Ready {
        directories: 3,
        others: 0,
    };
    assert_eq!(told.last(), Some(&ready));
}

/// A store without time hasn't failed: a directory is waited for as long as
/// it gets on, and for ten minutes when it doesn't.
#[test]
fn a_store_that_is_slow() {
    // One page a piece, or none for almost as long as it may be.
    for calls in [1, 0] {
        let mut run = Run::over(sample(), Keys::with(node()));
        while run.piece() != Told::Found(id(0)) {}
        let mut told = Vec::new();
        let end = if calls == 0 {
            STALLED_MS / TRY_AGAIN_MS
        } else {
            40
        };
        for _ in 0..end {
            // A directory needs a revert, its count, its header and a page.
            run.faults.from(if calls == 0 { 0 } else { 3 }, Fault::Busy);
            told.push(run.piece());
            if run.start.due().is_none() {
                break;
            }
        }
        told.retain(|t| *t != Told::Nothing);
        run.faults.end();
        let ready = Told::Ready {
            directories: 3,
            others: 0,
        };
        match calls {
            0 => assert_eq!(told, [Told::Slow]),
            _ => assert_eq!(told, [Told::Slow, ready]),
        }
        let told = run.finish();
        assert_eq!(told.last().or(Some(&ready)), Some(&ready));
        assert_eq!(run.p.service.borrow().tree().unusable().count(), 0);
    }
    // No longer than that.
    let mut run = Run::over(sample(), Keys::with(node()));
    while run.piece() != Told::Found(id(0)) {}
    let from = run.p.node.now();
    run.faults.from(0, Fault::Busy);
    let mut told = Told::Nothing;
    for _ in 0..200 {
        told = run.piece();
        if !matches!(told, Told::Nothing | Told::Slow) {
            break;
        }
    }
    assert_eq!(told, Told::Unusable(DirId::ROOT, Refused::StorageFailed));
    let waited = run.p.node.now() - from;
    assert_eq!(waited, T.counts(STALLED_MS * 1_000_000));
}

/// What a search can't look at doesn't keep the root away: an object that
/// can't be, and a list that ends too early. Without a root none is made.
#[test]
fn a_search_that_sees_the_root_alone() {
    // The list, a revert and a look at each of three.
    for (at, unread) in [(1, 0), (2, 0), (3, 100), (4, 100), (5, 101), (6, 101)] {
        let mut run = Run::over(sample(), Keys::with(node()));
        run.piece();
        run.faults.after(at, Fault::Fails);
        let mut told = vec![run.piece()];
        for _ in 1..TRIES {
            // The same call of the object. The look comes after its revert.
            run.faults.after(u64::from(at % 2 == 0), Fault::Fails);
            told.push(run.piece());
        }
        assert!(!run.faults.end());
        assert_eq!(told[..], [Told::SearchFailed, Told::Nothing, Told::Nothing]);
        if unread == 0 {
            // That was the root. The others say nothing of it.
            let told = run.finish();
            assert!(told.contains(&Told::Found(id(0))), "{at}: {told:?}");
        } else {
            let told = run.finish();
            assert_eq!(told[0], Told::FoundIncomplete(id(0)), "{at}");
        }
        let service = run.p.service.borrow();
        assert_eq!(service.tree().stored(), 3);
        assert_eq!(service.tree().unusable().count(), 0);
        assert_eq!(service.backing().marked(), [id(0)]);
    }
    // The first list has the root, and the next ones fail.
    let mut m = sample();
    m.listed = 1;
    for two in [false, true] {
        if two {
            m.set_mark(&id(100), true);
        }
        let mut run = Run::over(m.clone(), Keys::with(node()));
        run.piece();
        let mut told = Vec::new();
        for _ in 0..TRIES {
            assert_eq!(run.piece(), Told::Nothing);
            if two {
                assert_eq!(run.piece(), Told::Nothing);
            }
            run.faults.after(0, Fault::Fails);
            told.push(run.piece());
            if run.start.due().is_none() {
                break;
            }
        }
        if two {
            // More than one is too many, whatever else there is.
            assert_eq!(told, [Told::GaveUp(Why::Marked { roots: 2 })]);
            assert_eq!(run.check(), Err(Refused::Damaged));
            continue;
        }
        let found = Told::FoundIncomplete(id(0));
        assert_eq!(told, [Told::SearchFailed, Told::Nothing, found]);
        run.finish();
        assert_eq!(run.check(), Ok(()));
    }
    // One that is seen again in a new search is the same one, and another one
    // is another.
    for (two, last) in [(false, Told::Found(id(0))), (true, Told::Nothing)] {
        let mut m = sample();
        m.listed = 1;
        m.set_mark(&id(101), two);
        let mut run = Run::over(m, Keys::with(node()));
        run.piece();
        run.piece();
        run.faults.after(0, Fault::Fails);
        run.piece();
        let told = run.finish();
        let last = if two {
            Told::GaveUp(Why::Marked { roots: 2 })
        } else {
            last
        };
        assert_eq!(told[0], last);
    }
}

/// Damage to the store's list of objects, which a search can't get past or
/// steps over. It is made three times. Then the one root that it saw is used,
/// and without one `/` is damaged. No root is ever made in such a run.
#[test]
fn a_list_with_something_missing() {
    let gap = |from, searches| Gap {
        from: id(from),
        to: None,
        searches,
    };
    let lasts = u32::MAX;
    let unmarked = || {
        let mut m = sample();
        m.set_mark(&id(0), false);
        m
    };
    let more = |mut m: Memory| {
        m.set(id(150), written(Some(id(0)), 9, 5, &[]));
        m
    };
    let two = || {
        let mut m = sample();
        m.set_mark(&id(100), true);
        m
    };
    let incomplete = Told::FoundIncomplete(id(0));
    let damaged = Told::GaveUp(Why::Damaged);
    let marked = Told::GaveUp(Why::Marked { roots: 2 });
    let over = |to| Gap {
        to: Some(id(to)),
        ..gap(100, lasts)
    };
    // The store, its damage, the searches, and what comes of them.
    let rows = [
        // The root comes first.
        (sample(), gap(100, lasts), 3, incomplete),
        (sample(), gap(200, lasts), 3, incomplete),
        // It doesn't, or nobody knows.
        (sample(), gap(0, lasts), 3, damaged),
        (unmarked(), gap(101, lasts), 3, damaged),
        (unmarked(), gap(200, lasts), 3, damaged),
        (Memory::new(), gap(0, lasts), 3, damaged),
        // The server goes on after it. The answer that says that something is
        // missing isn't the last.
        (more(sample()), over(101), 3, incomplete),
        (more(unmarked()), over(101), 3, damaged),
        // More than one root before the damage is too many at once.
        (two(), gap(101, lasts), 1, marked),
        // Something was wrong once.
        (sample(), gap(0, 1), 2, Told::Found(id(0))),
        (sample(), gap(100, 2), 3, Told::Found(id(0))),
        // A store that lists nothing now had something missing.
        (Memory::new(), gap(0, 1), 2, damaged),
        (
            unmarked(),
            gap(0, 1),
            2,
            Told::GaveUp(Why::NoneMarked { objects: 3 }),
        ),
    ];
    for (mut m, gap, searches, end) in rows {
        for listed in [1, 16] {
            m.listed = listed;
            let mut run = Run::over(m.clone(), Keys::with(node()));
            run.faults.gap.set(Some(gap));
            let from = run.p.node.now();
            let told = run.finish();
            let what = format!("{gap:?}, {listed} a call: {told:?}");
            let failed = &[Told::SearchFailed][..usize::from(searches > 1)];
            assert_eq!(told[0], Told::Authority(node()), "{what}");
            assert_eq!(&told[1..=failed.len()], failed, "{what}");
            assert_eq!(told[1 + failed.len()], end, "{what}");
            let waited = (searches - 1) * T.counts(TRY_AGAIN_MS * 1_000_000);
            assert_eq!(run.p.node.now() - from, waited, "{what}");
            let gave_up = matches!(end, Told::GaveUp(_));
            let check = if gave_up {
                Err(Refused::Damaged)
            } else {
                Ok(())
            };
            assert_eq!(run.check(), check, "{what}");
            assert!(!run.p.service.borrow().must_end());
            let stored = run.p.service.borrow().tree().stored();
            assert_eq!(stored, if gave_up { 0 } else { 3 }, "{what}");
            let after = run.store();
            assert_eq!(after.faults.commits.get(), 0, "{what}");
            assert_eq!((after.marked(), after.objects()), (m.marked(), m.objects()));
        }
    }
}

/// A root behind the damage stays the only one, however often the service
/// starts, and is there once the damage is gone. A device that fails is no
/// damage: it is asked for as long as it takes.
#[test]
fn a_root_behind_the_damage() {
    let mut m = sample();
    let searches = u32::MAX;
    let (from, to) = (id(0), None);
    for _ in 0..3 {
        m.restart();
        let mut run = Run::over(m, Keys::with(node()));
        run.faults.gap.set(Some(Gap { from, to, searches }));
        assert_eq!(run.finish().last(), Some(&Told::GaveUp(Why::Damaged)));
        let c = run.p.client(MOST);
        let from = run.p.node.now();
        assert_eq!(c.directory(MOST).make_directory(&"x"), err("damaged"));
        assert_eq!(run.p.node.now(), from, "nobody waits for it");
        m = run.store();
        assert_eq!(m.marked(), [id(0)]);
        assert_eq!(m.objects(), 3);
    }
    m.restart();
    let mut run = Run::over(m, Keys::with(node()));
    // The list fails, and then has a gap once: that is one of three.
    run.faults.gap.set(Some(Gap {
        from,
        to,
        searches: 1,
    }));
    run.piece();
    for _ in 0..2 * TRIES {
        run.faults.after(0, Fault::Fails);
        run.piece();
        assert_eq!(run.check(), Err(Refused::NotReady));
    }
    assert_eq!(run.finish()[0], Told::Found(id(0)));
    assert_eq!(run.check(), Ok(()));
}

/// A root that can't be made is tried again with the same ID, as often as it
/// takes, and told of once. One of which nobody knows ends the program.
#[test]
fn a_root_that_isnt_made() {
    for (fault, why) in [
        (Fault::Fails, NotDone::Failed),
        (Fault::NoSpace, NotDone::NoSpace),
        (Fault::Busy, NotDone::Busy),
    ] {
        // The number, then the object, its page, its mark and the commit.
        for call in 0..5 {
            let mut run = Run::over(Memory::new(), Keys::with(node()));
            run.piece();
            for i in 0..4 {
                // The search, which finds nothing.
                assert_eq!(run.piece(), Told::Nothing);
                // Once there is an ID, no other is asked for.
                let first_call = u64::from(i > 0 && call > 0);
                run.faults.after(call - first_call, fault);
                let told = run.piece();
                let first = match (call, fault) {
                    (0, Fault::NoSpace) => NotDone::Failed,
                    _ => why,
                };
                let first = Told::NotMade(first);
                assert_eq!(told, if i == 0 { first } else { Told::Nothing });
                assert!(!run.faults.end());
            }
            assert_eq!(run.finish()[0], Told::Made(id(100)), "{call}");
            assert_eq!(run.store().marked(), [id(100)]);
        }
    }
    for made in [false, true] {
        for fault in [Fault::Unknown { made }, Fault::Stops { made }] {
            let mut run = Run::over(Memory::new(), Keys::with(node()));
            run.piece();
            run.piece();
            run.faults.after(4, fault);
            assert_eq!(run.finish(), [Told::Unsure]);
            assert!(run.p.service.borrow().must_end());
            assert_eq!(run.check(), Err(Refused::NotReady));
            // The next run finds it, or makes it: there is one.
            let mut m = run.store();
            m.restart();
            assert_eq!(m.marked().len(), usize::from(made));
            let mut run = Run::over(m, Keys::with(node()));
            let told = run.finish();
            let root = id(100 + u64::from(!made));
            let want = if made {
                Told::Found(root)
            } else {
                Told::Made(root)
            };
            assert_eq!(told[1], want);
            assert_eq!(run.store().marked(), [root]);
        }
    }
}

// ---- The authority --------------------------------------------------------------

/// Without one the service asks every 2 s and does nothing else. One that
/// comes late is as good.
#[test]
fn an_authority_that_comes_late() {
    let mut run = Run::over(sample(), Keys::default());
    let began = run.p.node.now();
    assert_eq!(run.piece(), Told::NoAuthority);
    for _ in 1..100 {
        assert_eq!(run.piece(), Told::Nothing);
    }
    let asked = run.keys.asked.get();
    assert_eq!(asked, 100);
    assert_eq!(
        run.p.node.now() - began,
        99 * T.counts(ASK_AGAIN_MS * 1_000_000)
    );
    assert_eq!(run.faults.calls.get(), 0, "the store is asked for nothing");
    run.keys.node.set(Some(node()));
    assert_eq!(run.finish()[0], Told::Authority(node()));
    assert_eq!(run.check(), Ok(()));
    assert_eq!(run.keys.asked.get(), 101, "and nobody is asked again");
}

/// After a new authority, once or three times, every name is where it was and
/// every directory has its ID. `0xf001` is `/` under the newest alone.
#[test]
fn a_new_authority_loses_nothing() {
    let mut m = sample();
    let mut before = None;
    for n in 0..4_u8 {
        let node = Uuid::v8_from_hash(&[0x23 + n; 16]);
        m.restart();
        let mut run = Run::over(m, Keys::with(node));
        let told = run.finish();
        assert_eq!(told[..2], [Told::Authority(node), Told::Found(id(0))]);
        assert_eq!(run.p.service.borrow().tree().unusable().count(), 0);
        let now = dump(run.p.service.borrow().tree());
        assert_eq!(*before.get_or_insert(now.clone()), now, "{n}");
        for of in 0..4_u8 {
            let of_node = Uuid::v8_from_hash(&[0x23 + of; 16]);
            let own = well_known::root_directory(of_node).unwrap().octets();
            let found = run.p.service.borrow().tree().find(&own);
            assert_eq!(found, (of == n).then_some(DirId::ROOT));
        }
        m = run.store();
    }
}

// ---- What a client gets ------------------------------------------------------------

/// How far a start is.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Stage {
    NoAuthority,
    Finding,
    Reading,
    Making,
    Ready,
}

fn at(stage: Stage) -> Run {
    let m = match stage {
        Stage::Making => Memory::new(),
        _ => sample(),
    };
    let mut run = Run::over(m, Keys::with(node()));
    let pieces = match stage {
        Stage::NoAuthority => 0,
        Stage::Finding => 1,
        Stage::Reading => 3,
        Stage::Making => 2,
        Stage::Ready => {
            run.finish();
            0
        }
    };
    for _ in 0..pieces {
        run.piece();
    }
    run
}

/// Who may bind what, before the directories are read and after. An ID is
/// refused for now, whether or not there is such a directory, and never with
/// `no_such_object`, unless the grant is for another.
#[test]
fn a_bind_before_the_names_are_read() {
    let own = well_known::root_directory(node()).unwrap().octets();
    let foreign = well_known::root_directory(Uuid::v8_from_hash(&[9; 16]));
    let foreign = foreign.unwrap().octets();
    let (none, later) = (Some("no_such_object"), Some("overloaded"));
    let refused = Some("bind_refused");
    let me = Some(service());
    let network = Some(NETWORK_ROLE);
    let (root, a, nothing) = (Some(id(0)), Some(id(100)), Some(id(77)));
    // The role and the object of the grant, and the ID that is asked for.
    // Then the answers for `aspis.directory`, before and after.
    let rows = [
        (None, None, None, None, None),
        (network, None, None, None, None),
        (None, None, root, later, None),
        (None, None, Some(own), later, None),
        (None, None, Some(foreign), later, none),
        // A grant for `/` alone never binds what is below. That says nothing
        // before the names are read either.
        (None, None, a, later, none),
        (None, None, nothing, later, none),
        // One for `//` binds no ID, now or later.
        (network, None, root, none, none),
        (network, None, nothing, none, none),
        (None, root, None, later, None),
        (None, root, root, later, None),
        (None, a, None, later, None),
        (None, a, a, later, None),
        (None, nothing, None, later, none),
        (None, Some(own), None, later, None),
        // It asks for another than its grant names.
        (None, a, root, none, none),
        (None, a, nothing, none, none),
        // The service is no directory.
        (None, None, me, none, none),
        (None, me, None, refused, refused),
    ];
    for stage in [
        Stage::NoAuthority,
        Stage::Finding,
        Stage::Reading,
        Stage::Ready,
    ] {
        for (role, names, asks, before, after) in rows {
            let run = at(stage);
            let c = run.p.client_with(role, names, &all());
            let is_own = |id: Option<[u8; 32]>| [Some(own), Some(foreign)].contains(&id);
            let nobodys = stage == Stage::NoAuthority && is_own(names.or(asks));
            let want = match stage {
                Stage::Ready => after,
                _ if nobodys => none,
                _ => before,
            };
            let what = format!("{stage:?} {role:?} {names:?} {asks:?}");
            let from = run.p.node.now();
            let r = c.bind_as(&directory::META, asks, None);
            assert_eq!(r.err(), want, "{what}");
            // The client was told when to come back, and its runtime did.
            let waited = run.p.node.now() - from;
            assert_eq!(waited >= 6_000, want == later, "{what}: {waited}");
            // The two others are as good, but that without an ID `/` has no
            // `aspis.base`.
            let r = c.bind_as(&collection::META, asks, None);
            assert_eq!(r.err(), want, "{what}");
            if names.or(asks) != me && names.or(asks).is_some() {
                assert_eq!(c.bind_as(&base::META, asks, None).err(), want, "{what}");
            }
        }
    }
}

/// Every method of a session on `/`.
fn methods(c: &Client, d: &mut place::Dir) -> Vec<Result<(), String>> {
    let mut all = vec![
        d.walk("").map(drop),
        d.walk("a").map(drop),
        d.open("a").map(drop),
        d.collection("a").map(drop),
        d.collection("").map(drop),
        d.link(&"x", ID),
        d.link_symbolic(&"y", &"x"),
        d.link_variant(&"z", &"$(ARCH)"),
        d.make_directory(&"n"),
        d.rename(&"x", &"a/x"),
        d.unlink(&"y", false),
    ];
    let mut l = c.collection();
    all.push(l.page(None, None).map(drop).map_err(Into::into));
    all.push(l.watch(None).map(drop));
    all
}

/// Before the names are read every method on `/` is refused, and says that it
/// may work later. `//`, the service itself and the root server's question
/// work. The sessions of before are good afterward.
#[test]
fn a_call_before_the_names_are_read() {
    for stage in [
        Stage::NoAuthority,
        Stage::Finding,
        Stage::Reading,
        Stage::Making,
    ] {
        let mut run = at(stage);
        let c = run.p.client(MOST);
        let mut root = c.directory(MOST);
        let (before, from) = (run.faults.calls.get(), run.p.node.now());
        let answers = methods(&c, &mut root);
        // Each was told to come back after 2 s, and its runtime did so three
        // times.
        let waited = run.p.node.now() - from;
        assert_eq!(waited, 6_000 * answers.len() as u64, "{stage:?}");
        let (own, plain) = answers.split_at(answers.len() - 2);
        assert!(
            own.iter().all(|r| *r == err("not_ready")),
            "{stage:?}: {own:?}"
        );
        assert!(plain.iter().all(|r| *r == err("overloaded")), "{plain:?}");
        assert_eq!(
            run.faults.calls.get(),
            before,
            "nothing was asked of the store"
        );
        let net = run.p.client_with(Some(NETWORK_ROLE), None, &all());
        let mut top = net.directory(&GROUPS);
        assert_eq!(top.walk(""), Ok(At::Directory));
        assert_eq!(top.walk("x"), err("no_such_entry 0"));
        assert_eq!(top.make_directory(&"x"), err("not_supported"));
        let mut watching = net.collection();
        let (stream, mut after) = watching.watch(None).unwrap();
        let me = run.p.client_with(None, None, &all());
        let _ = me.base();
        let _ = me.bind_as(&base::META, Some(service()), None).unwrap();
        run.finish();
        if stage == Stage::Making {
            root.make_directory(&"a").unwrap();
        }
        let answers = methods(&c, &mut root);
        assert!(answers.iter().all(Result::is_ok), "{stage:?}: {answers:?}");
        // Nothing was missed on `//`, which never changes.
        assert_eq!(watching.drain(stream, &mut after), Ok(vec![]));
        let answer = run.p.lifecycle();
        drop(answer);
    }
}

/// Between any two pieces a client calls. It is refused until the last, and
/// what it asks for changes nothing of the start.
#[test]
fn a_client_between_any_two_pieces() {
    let mut run = Run::over(sample(), Keys::with(node()));
    let c = run.p.client(MOST);
    let mut root = c.directory(MOST);
    let mut pieces = 0;
    while run.start.due().is_some() {
        assert!(pieces < MOST_PIECES);
        assert_eq!(root.walk("a/b"), err("not_ready"), "{pieces}");
        assert_eq!(root.link(&"new", ID), err("not_ready"), "{pieces}");
        run.piece();
        pieces += 1;
    }
    // The authority, the search, three directories and the end.
    assert_eq!(pieces, 6);
    assert_eq!(root.walk("a/b"), Ok(At::Stored(id(101))));
    root.link(&"new", ID).unwrap();
}

/// A client that calls all the time doesn't keep the start from going on: a
/// piece comes after 32 messages. And who calls doesn't wait for the start.
#[test]
fn a_piece_after_so_many_messages() {
    let mut run = Run::over(sample(), Keys::with(node()));
    let c = run.p.client(MOST);
    let mut root = c.directory(MOST);
    c.process.k.take_ops();
    root.walk("a").unwrap_err();
    let ops = c.process.k.take_ops();
    let sent = ops.iter().find_map(|o| match o {
        Op::Call(s) => Some(s.clone()),
        _ => None,
    });
    let octets = sent.unwrap().octets;
    let on = aspis_rt::slots::CSlot {
        address: ops_session(&ops),
        ..c.process.k.slot(1)
    };
    // It is `[readonly]`, so each copy of it runs.
    let posted: Vec<_> = (0..200).map(|_| c.process.k.post(on, &octets)).collect();
    let answered = || {
        posted
            .iter()
            .filter(|p| c.process.k.ended(**p).is_some())
            .count()
    };
    let mut buf = [0; 960];
    let (mut messages, mut between) = (0_u32, BTreeSet::new());
    let (names, service) = (run.p.names.clone(), run.p.service.clone());
    for _ in 0..200 {
        let (turn, told) = server::turn(
            &mut names.borrow_mut(),
            &mut *service.borrow_mut(),
            &mut run.start,
            &mut run.keys,
            &mut buf,
        );
        assert_eq!(turn, Turn::Message);
        messages += 1;
        if told != Told::Nothing {
            between.insert(messages);
        }
        if run.start.due().is_none() {
            break;
        }
    }
    let each = u32::from(MESSAGES);
    assert_eq!(messages, 6 * each, "six pieces");
    assert_eq!(between, BTreeSet::from([each, 2 * each, 6 * each]));
    assert_eq!(answered(), messages as usize);
    // Nobody calls, and the pieces come by themselves.
    let mut run = Run::over(sample(), Keys::default());
    let (names, service) = (run.p.names.clone(), run.p.service.clone());
    for i in 0..20 {
        if i == 10 {
            run.keys.node.set(Some(node()));
        }
        let (turn, _) = server::turn(
            &mut names.borrow_mut(),
            &mut *service.borrow_mut(),
            &mut run.start,
            &mut run.keys,
            &mut buf,
        );
        assert_eq!(turn, Turn::TimedOut);
        if run.start.due().is_none() {
            assert_eq!(i, 15);
            break;
        }
    }
    assert_eq!(run.check(), Ok(()));
}

/// The store fails at a directory long after the start. It is looked at once
/// the service has rested, though nobody calls, and the run ends when it can
/// be read.
#[test]
fn a_directory_that_fails_in_mid_run() {
    let mut run = Run::over(sample(), Keys::with(node()));
    run.finish();
    let c = run.p.client(MOST);
    let mut a = c.directory(MOST);
    c.process.k.take_ops();
    a.walk("a").unwrap();
    let ops = c.process.k.take_ops();
    let walk = ops.iter().find_map(|o| match o {
        Op::Call(s) => Some(s.octets.clone()),
        _ => None,
    });
    let on = aspis_rt::slots::CSlot {
        address: ops_session(&ops),
        ..c.process.k.slot(1)
    };
    let (names, service) = (run.p.names.clone(), run.p.service.clone());
    let turn = |run: &mut Run| {
        server::turn(
            &mut names.borrow_mut(),
            &mut *service.borrow_mut(),
            &mut run.start,
            &mut run.keys,
            &mut [0; 960],
        )
    };
    c.process.k.post(on, walk.as_ref().unwrap());
    assert_eq!(turn(&mut run), (Turn::Message, Told::Nothing));
    assert_eq!(run.start.due(), None, "nothing is wrong");

    run.faults.from(0, Fault::Fails);
    assert_eq!(a.link(&"new", ID), err("storage_failed"));
    assert_eq!(run.check(), Err(Refused::StorageFailed));
    c.process.k.post(on, walk.as_ref().unwrap());
    let from = run.p.node.now();
    assert_eq!(turn(&mut run), (Turn::Message, Told::Nothing));
    let rest = T.counts(REST_MS * 1_000_000);
    assert_eq!(run.start.due(), Some(from + rest));
    // It still can't be read, and then it can.
    for n in 1..=3 {
        assert_eq!(turn(&mut run), (Turn::TimedOut, Told::Nothing));
        assert_eq!(run.p.node.now(), from + n * rest);
        assert!(!run.p.service.borrow().must_end());
    }
    run.faults.end();
    let told = Told::ReadAgain(DirId::ROOT);
    assert_eq!(turn(&mut run), (Turn::TimedOut, told));
    assert!(run.p.service.borrow().must_end());
}

/// The slot that the last call was made on.
fn ops_session(ops: &[Op]) -> u64 {
    let mut calls = ops.iter().rev().filter_map(|o| match o {
        Op::Call(s) => Some(s.on),
        _ => None,
    });
    calls.next().unwrap()
}

/// A directory whose entry comes first is read first, piece by piece, and one
/// whose object is missing is damaged alone.
#[test]
fn a_missing_directory_is_damaged() {
    let mut m = Memory::new();
    let entries = [
        entry("z", 5, Target::Directory(id(1))),
        entry("a", 6, Target::Directory(id(2))),
        entry("f", 7, Target::Object(minted(Class::FILE, 1))),
    ];
    m.set(id(0), written(None, 9, 5, &entries));
    m.set_mark(&id(0), true);
    m.set(id(2), written(Some(id(0)), 9, 5, &[]));
    // The first is missing, so it is damaged, and the other isn't.
    let mut run = Run::over(m, Keys::with(node()));
    let told = run.finish();
    let Told::Unusable(d, Refused::Damaged) = told[2] else {
        panic!("{told:?}");
    };
    let service = run.p.service.clone();
    assert_eq!(service.borrow().tree().id(d), Some(id(1)));
    let ready = Told::Ready {
        directories: 3,
        others: 0,
    };
    assert_eq!(told[3], ready);
    let c = run.p.client(MOST);
    assert_eq!(c.directory(MOST).walk("a"), Ok(At::Stored(id(2))));
}
