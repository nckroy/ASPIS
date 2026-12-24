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
        ASK_AGAIN_MS, Authority, CALLS, MESSAGES, OBJECTS, SEARCH_MS, Start, TRIES, TRY_AGAIN_MS,
        Told, Why,
    },
    stored::{NotDone, PAGE},
    testing::stored::{Fault, Faults, Memory, directory as id, dump, entry, minted, node, written},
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
/// and `/` stays away.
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
        assert_eq!(run.check(), Err(Refused::NotReady));
        let c = run.p.client(MOST);
        let mut root = c.directory(MOST);
        assert_eq!(root.walk("a"), err("not_ready"));
        assert_eq!(root.make_directory(&"a"), err("not_ready"));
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
    let mut run = Run::over(m, Keys::with(node()));
    let told = run.finish();
    let ready = Told::Ready {
        directories: 3,
        others: 2,
    };
    assert_eq!(told.last(), Some(&ready));
    assert_eq!(run.start.strange(), Some(&ID));
    assert_eq!(run.store().objects(), 5);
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
                assert_eq!(run.start.due(), None);
                assert_eq!(run.check(), Err(Refused::NotReady));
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
            let waited = run.p.node.now() - began;
            assert_eq!(waited, T.counts(TRY_AGAIN_MS * 1_000_000), "{call}");
            let failed = told.contains(&Told::SearchFailed);
            *if failed { &mut searches } else { &mut reads } += 1;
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
    run.faults.end();
    let told = run.finish();
    // What is below it isn't known.
    let ready = Told::Ready {
        directories: 2,
        others: 1,
    };
    assert_eq!(told, [ready]);
    let service = run.p.service.clone();
    assert_eq!(
        service.borrow().tree().check(dir),
        Err(Refused::StorageFailed)
    );
    let c = run.p.client(MOST);
    let mut root = c.directory(MOST);
    assert_eq!(root.walk("a"), err("storage_failed"));
    assert_eq!(root.walk("o"), Ok(At::Object(ID)));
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
