// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A node's stored directories through the storage server's own logic, on the
//! fake kernel and its simulated disk (ADR 0078, rule 11): changes against a
//! plain model, calls that fail or come late in every way, a disk that is
//! full, and crashes.
//!
//! No loop here waits: time passes only when a call waits or the test says
//! so, and each loop has a count. `KSCHED_RUNS_SCALE` multiplies the seeded
//! runs.

#[path = "../../random/tests/common/mod.rs"]
mod entropy;
#[path = "common/place.rs"]
#[allow(dead_code)]
mod place;
#[path = "../../storage/tests/common/site.rs"]
mod site;
#[path = "common/storage.rs"]
mod storage;

use std::{
    cell::{Cell, RefCell},
    collections::{BTreeMap, BTreeSet},
    rc::Rc,
};

use aspis_interfaces::aspis::lifecycle::v1::methods::alive;
use aspis_names::{
    kept::{
        self, CHANGE_MS, COMMIT_MS, Kept, LONGEST_TURN_MS, NoNumbers, Randoms, Storage, Trouble,
        Why,
        clients::{Drawn, Sequence, Store},
        serve::{News, serve},
    },
    start::{self, Authority, Start, Told},
    stored::{Backing, IN_PAGE, LISTED, Listed, MARK, MARKED, OWN_PAGES, PAGE, SLOTS},
    testing::stored::{Dump, dump, minted, node},
    tree::{Changed, Changes, DirId, Found, Refused, Tree},
};
use aspis_object_id::{Class, ObjectId, Uuid};
use aspis_session::testing::{Fault, Op, Thread};
use aspis_store::{
    Block, BlockDevice,
    testing::{
        disk::Loss,
        objects::engine,
        rig::forget_frames,
        scan::{self, Kind},
    },
};
use place::{At, MOST, NOW, Place, Process, T, u};
use storage::{BLOCKS, Bits, World};

const ROOT: DirId = DirId::ROOT;
const COUNT: u64 = 5_000;
type Id = [u8; 32];
/// The most pages of a directory, its header's among them.
const LARGEST: u32 = 1 + (SLOTS / IN_PAGE) as u32;

fn object(n: u64) -> Id {
    minted(Class::FILE, n)
}

// ---- A store that fails or is late -------------------------------------------------

/// What happens at a call of the store.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Happens {
    /// It fails like this, and the storage server did it or didn't.
    Fails { why: Why, done: bool },
    /// It waits for so long, in milliseconds, before the server has it.
    Before(u64),
    /// Or after that.
    After(u64),
}

/// The calls of a [`Faulty`] store.
#[derive(Default)]
struct Plan {
    /// At which of the next calls, and whether at each one after it too.
    next: Cell<Option<(u32, Happens, bool)>>,
    calls: Cell<u32>,
    /// The commits that the server had, and those whose answer never came.
    commits: Cell<u32>,
    unanswered: Cell<u32>,
    /// Each object whose revert didn't work, until one does or it can't.
    owed: RefCell<Vec<Id>>,
    /// Objects of which no page is read, and why.
    unreadable: RefCell<Vec<(Id, Why)>>,
    /// Those that storage never reverts, whatever else it does.
    stuck: RefCell<Vec<Id>>,
}

impl Plan {
    fn after(&self, calls: u32, what: Happens) {
        self.next.set(Some((calls, what, false)));
    }

    fn from(&self, calls: u32, what: Happens) {
        self.next.set(Some((calls, what, true)));
    }

    /// Whether what was planned never came.
    fn end(&self) -> bool {
        self.next.take().is_some()
    }

    fn call(&self) -> Option<Happens> {
        self.calls.set(self.calls.get() + 1);
        let (n, what, lasts) = self.next.get()?;
        if n > 0 {
            self.next.set(Some((n - 1, what, lasts)));
            return None;
        }
        if !lasts {
            self.next.set(None);
        }
        Some(what)
    }
}

/// The client of the storage server, with a plan of what fails.
struct Faulty {
    of: Store<'static, Thread>,
    node: aspis_session::testing::Node,
    plan: Rc<Plan>,
}

impl Faulty {
    fn call<R>(
        &mut self,
        by: u64,
        call: impl FnOnce(&mut Store<'static, Thread>) -> Result<R, Why>,
    ) -> Result<R, Why> {
        assert!(self.node.now() < by, "a call without time");
        let wait = |ms: u64| {
            let late = self.node.now() + ms >= by;
            let to = if late { by } else { self.node.now() + ms };
            self.node.pass(to - self.node.now());
            late
        };
        match self.plan.call() {
            None => call(&mut self.of),
            Some(Happens::Before(ms)) if wait(ms) => Err(Why::Undelivered),
            Some(Happens::Before(_)) => call(&mut self.of),
            Some(Happens::After(ms)) => {
                let r = call(&mut self.of);
                if wait(ms) { Err(Why::Unsure) } else { r }
            }
            Some(Happens::Fails { why, done }) => {
                if done {
                    let _ = call(&mut self.of);
                }
                Err(why)
            }
        }
    }
}

impl Storage for Faulty {
    fn read_page(
        &mut self,
        object: &Id,
        page: u32,
        into: &mut [u8; PAGE],
        by: u64,
    ) -> Result<u64, Why> {
        let bad = self.plan.unreadable.borrow();
        if let Some((_, why)) = bad.iter().find(|(id, _)| id == object) {
            return Err(*why);
        }
        drop(bad);
        self.call(by, |s| s.read_page(object, page, into, by))
    }

    fn write_page(&mut self, object: &Id, page: u32, data: &[u8], by: u64) -> Result<(), Why> {
        self.call(by, |s| s.write_page(object, page, data, by))
    }

    fn create(&mut self, object: &Id, size: u64, by: u64) -> Result<(), Why> {
        self.call(by, |s| s.create(object, size, by))
    }

    fn resize(&mut self, object: &Id, size: u64, by: u64) -> Result<(), Why> {
        self.call(by, |s| s.resize(object, size, by))
    }

    fn delete(&mut self, object: &Id, by: u64) -> Result<(), Why> {
        self.call(by, |s| s.delete(object, by))
    }

    fn revert(&mut self, object: &Id, by: u64) -> Result<(), Why> {
        let stuck = self.plan.stuck.borrow().contains(object);
        let r = match stuck {
            true => Err(Why::Failed),
            false => self.call(by, |s| s.revert(object, by)),
        };
        let mut owed = self.plan.owed.borrow_mut();
        owed.retain(|o| o != object);
        if matches!(r, Err(Why::Busy | Why::Undelivered | Why::Unsure)) {
            owed.push(*object);
        }
        r
    }

    fn commit(&mut self, objects: &[Id], by: u64) -> Result<(), Why> {
        // Nothing that waits to be reverted goes along with another change,
        // and nothing that can't be is ever committed.
        assert!(self.plan.owed.borrow().is_empty());
        let stuck = self.plan.stuck.borrow();
        assert!(!objects.iter().any(|o| stuck.contains(o)));
        drop(stuck);
        assert!(by - self.node.now() >= COMMIT_MS, "too late for a commit");
        let plan = self.plan.clone();
        let r = self.call(by, |s| {
            plan.commits.set(plan.commits.get() + 1);
            s.commit(objects, by)
        });
        if matches!(r, Err(Why::Unsure | Why::Failed)) {
            self.plan.unanswered.set(self.plan.unanswered.get() + 1);
        }
        r
    }

    fn set_attribute(
        &mut self,
        object: &Id,
        attribute: u32,
        value: &[u8],
        by: u64,
    ) -> Result<(), Why> {
        self.call(by, |s| s.set_attribute(object, attribute, value, by))
    }

    fn has_attribute(
        &mut self,
        object: &Id,
        attribute: u32,
        value: &[u8],
        by: u64,
    ) -> Result<bool, Why> {
        self.call(by, |s| s.has_attribute(object, attribute, value, by))
    }

    fn objects(
        &mut self,
        from_start: bool,
        found: &mut [Id; LISTED],
        by: u64,
    ) -> Result<Listed, Why> {
        self.call(by, |s| s.objects(from_start, found, by))
    }
}

type Failing = Kept<Faulty, Sequence<'static, Thread>, Bits, Thread>;

// ---- The name service --------------------------------------------------------------

struct Known(Uuid);

impl Authority for Known {
    fn node(&mut self) -> Option<Uuid> {
        Some(self.0)
    }
}

/// A run of the name service: its process, its store and its tree.
struct Run {
    p: Process,
    kept: Failing,
    tree: Box<Tree>,
    plan: Rc<Plan>,
    bits: Bits,
}

/// Goes through a start to its end, and says what was told.
fn start<B: aspis_names::stored::Search>(
    w: &World,
    tree: &mut Tree,
    store: &mut B,
    node: Uuid,
) -> Vec<Told> {
    let mut start = Start::new(T);
    tree.start_waiting(COUNT);
    let mut all = Vec::new();
    for _ in 0..200 {
        let Some(due) = start.due() else {
            return all;
        };
        w.node.pass(due.saturating_sub(w.node.now()));
        let told = start.piece(tree, store, &mut Known(node), || w.node.now());
        if told != Told::Nothing {
            all.push(told);
        }
    }
    panic!("a start without an end: {all:?}");
}

impl Run {
    /// A run whose directories aren't read yet.
    fn waiting(w: &World) -> Run {
        let p = Process::new(&w.node, || Some(*b"names000"));
        let (plan, bits): (Rc<Plan>, Bits) = Default::default();
        let (store, numbers, given) = w.parts(&p, bits.clone());
        let faulty = Faulty {
            of: store,
            node: w.node.clone(),
            plan: plan.clone(),
        };
        Run {
            kept: Kept::new(faulty, numbers, given, p.k.clone(), T),
            tree: Box::new(Tree::VACANT),
            p,
            plan,
            bits,
        }
    }

    fn new(w: &World) -> Run {
        let mut run = Run::waiting(w);
        let told = run.start(w);
        assert!(matches!(told.last(), Some(Told::Ready { .. })), "{told:?}");
        run
    }

    fn start(&mut self, w: &World) -> Vec<Told> {
        start(w, &mut self.tree, &mut self.kept, node())
    }

    fn with(&mut self) -> Changes<'_, Failing> {
        self.tree.with(&mut self.kept)
    }

    fn at(&self, path: &str) -> DirId {
        match self.tree.walk(ROOT, path.as_bytes()).unwrap().found {
            Found::Directory(d) => d,
            other => panic!("{path}: {other:?}"),
        }
    }

    fn ends(&self) -> [DirId; 2] {
        [self.at("d"), self.at("d/e")]
    }

    /// The tree is what the next run finds, and nothing in it is damaged.
    fn is_stored(&self, w: &World, what: &str) {
        assert_eq!(dump(&Run::new(w).tree), dump(&self.tree), "{what}");
    }
}

fn world() -> World {
    let w = World::new();
    w.add_authority(&node());
    w
}

type Do = fn(&mut Changes<'_, Failing>, [DirId; 2]) -> Result<Changed, Refused>;

/// Each kind of change to a stored directory, from [`sample`], whose `/d` and
/// `/d/e` it gets: `stored.rs`'s, and one for which a directory grows.
const KINDS: [(&str, Do); 10] = [
    ("link", |t, [d, _]| t.link(d, b"new", &object(9))),
    ("grow", |t, [_, e]| t.link(e, b"new", &object(9))),
    ("symbolic", |t, [d, _]| {
        t.link_symbolic(d, b"new", b"../x/../y")
    }),
    ("make", |t, [_, e]| t.make_directory(e, b"new")),
    ("unlink", |t, [d, _]| t.unlink(d, b"f", false)),
    ("remove", |t, [_, e]| t.unlink(e, b"empty", true)),
    ("rename", |t, [d, _]| t.rename(d, b"f", b"g")),
    ("move-an-object", |t, [d, _]| t.rename(d, b"f", b"e/g")),
    ("move-a-directory", |t, _| {
        t.rename(ROOT, b"d/e/full", b"top")
    }),
    ("rename-a-directory", |t, [_, e]| {
        t.rename(e, b"full", b"fuller")
    }),
];

/// `/d` with an object and a link, and `/d/e` with four entries, so that a
/// fifth needs another page.
fn sample(w: &World) -> Run {
    let mut run = Run::new(w);
    let mut t = run.with();
    t.make_directory(ROOT, b"d").unwrap();
    let d = run.at("d");
    let mut t = run.with();
    t.make_directory(d, b"e").unwrap();
    t.link(d, b"f", &object(1)).unwrap();
    t.link_symbolic(d, b"s", b"f").unwrap();
    let e = run.at("d/e");
    let mut t = run.with();
    t.make_directory(e, b"empty").unwrap();
    t.make_directory(e, b"full").unwrap();
    t.link(e, b"a", &object(2)).unwrap();
    t.link(e, b"b", &object(2)).unwrap();
    let full = run.at("d/e/full");
    run.with().link(full, b"x", &object(3)).unwrap();
    run
}

// ---- What works ------------------------------------------------------------------

/// Every kind of change is one commit, and there after a restart. The storage
/// server has nothing to complain of, and no object is left open.
#[test]
fn every_kind_of_change_is_kept() {
    for (name, change) in KINDS {
        let w = world();
        let mut run = sample(&w);
        let commits = run.plan.commits.get();
        let of = run.ends();
        change(&mut run.with(), of).unwrap();
        assert_eq!(run.plan.commits.get(), commits + 1, "{name}");
        run.is_stored(&w, name);
        // A new directory's ID is one of the node's.
        if name == "make" {
            let id = ObjectId::from_octets(run.tree.id(run.at("d/e/new")).unwrap());
            assert_eq!(id.authority(), node());
            assert_eq!(id.class(), Class::DIRECTORY);
        }
        assert_eq!(w.lines.borrow().len(), 0, "{:?}", w.lines);
    }
}

/// The numbers come in blocks of 64, each ID has random bits of its own, and
/// the rest of a block goes with the run.
#[test]
fn ids_are_made_when_they_are_needed() {
    let w = world();
    let mut run = Run::new(&w);
    let root = ObjectId::from_octets(run.tree.id(ROOT).unwrap());
    let mut last = root.sequence();
    let first = last;
    for n in 0..63 {
        let name = format!("{n}");
        // Each in the last, since a directory has 256 slots and all of them
        // together 64 directories: this one goes again.
        run.with().make_directory(ROOT, name.as_bytes()).unwrap();
        let id = ObjectId::from_octets(run.tree.id(run.at(&name)).unwrap());
        assert_eq!(id.sequence(), last + 1);
        last += 1;
        run.with().unlink(ROOT, name.as_bytes(), true).unwrap();
        assert_eq!(run.bits.drawn.get(), n + 2, "never ahead");
    }
    assert_eq!(last, first + 63, "one block");
    drop(run);
    let mut run = Run::new(&w);
    assert_eq!(
        run.bits.drawn.get(),
        0,
        "a start that finds its root draws none"
    );
    run.with().make_directory(ROOT, b"d").unwrap();
    let id = ObjectId::from_octets(run.tree.id(run.at("d")).unwrap());
    assert_eq!(id.sequence(), first + 64);
}

/// Without a number, or without random bits, there is no new directory, and
/// all else goes on. The log has the cause once.
#[test]
fn a_directory_needs_an_id() {
    // A node whose counter nobody added: a fault of the key service.
    let w = World::new();
    let mut run = Run::waiting(&w);
    let mut start = Start::new(T);
    run.tree.start_waiting(COUNT);
    let mut told = Vec::new();
    for i in 0..10 {
        let due = start.due().unwrap();
        w.node.pass(due.saturating_sub(w.node.now()));
        let now = || w.node.now();
        told.push(start.piece(&mut run.tree, &mut run.kept, &mut Known(node()), now));
        let none = Trouble::Numbers(NoNumbers::NoSuchAuthority);
        assert_eq!(run.kept.trouble(), (i == 2).then_some(none), "{i}");
    }
    // It goes on once there is one.
    w.add_authority(&node());
    for _ in 0..10 {
        if let Some(due) = start.due() {
            w.node.pass(due.saturating_sub(w.node.now()));
            let now = || w.node.now();
            told.push(start.piece(&mut run.tree, &mut run.kept, &mut Known(node()), now));
        }
    }
    assert_eq!(start.due(), None, "{told:?}");
    assert!(told.iter().any(|t| matches!(t, Told::Made(_))));

    // One draw that fails is made again, and two are the end.
    let from = w.node.now();
    run.bits.fail.set(1);
    run.with().make_directory(ROOT, b"a").unwrap();
    assert_eq!(w.node.now() - from, kept::RANDOM_MS);
    run.bits.fail.set(2);
    let r = run.with().make_directory(ROOT, b"b");
    assert_eq!(r, Err(Refused::NotReady));
    assert_eq!(run.kept.trouble(), Some(Trouble::Randoms));
    run.with().link(ROOT, b"o", &object(1)).unwrap();
    run.bits.fail.set(2);
    run.with().make_directory(ROOT, b"b").unwrap_err();
    assert_eq!(run.kept.trouble(), None, "it was told");
    run.with().make_directory(ROOT, b"b").unwrap();
    run.is_stored(&w, "in the end");
}

/// A change without time for its commit, whose revert has none either, has two
/// causes. Both are told, each once in a run.
#[test]
fn each_cause_of_a_change_is_told() {
    let (_w, mut run) = sampled();
    let [d, _] = run.ends();
    for told in [&[Trouble::Late, Trouble::Owed][..], &[]] {
        // Two writes leave less than a commit takes, and then the revert has
        // no time either.
        run.plan.from(0, Happens::Before(17_000));
        let r = run.with().link(d, b"n", &object(5));
        assert_eq!(r, Err(Refused::NotReady));
        let all: Vec<_> = std::iter::from_fn(|| run.kept.trouble()).collect();
        assert_eq!(all, told);
        // Another change makes what is owed.
        run.plan.end();
        run.with().link(d, b"n", &object(5)).unwrap();
        run.with().unlink(d, b"n", false).unwrap();
        assert_eq!(run.kept.owed().count(), 0);
    }
    assert_eq!(run.kept.trouble(), None);
}

/// The random bits come from the entropy service, five octets for each ID and
/// by a call of its own. None come before the service has its first seed, or
/// when it doesn't answer, and then no draw takes longer than it may.
#[test]
fn random_bits_are_the_entropy_services() {
    let w = entropy::World::new();
    let caller = w.client.caller();
    let mut drawn = Drawn::new(&caller, w.grant);
    let by = |ms| w.node.now() + ms;
    assert_eq!(drawn.draw(by(5_000)), None);
    w.c.open();
    let from = w.c.count(entropy::Asked::Generate);
    for _ in 0..3 {
        assert!(drawn.draw(by(5_000)).is_some());
    }
    assert_eq!(w.c.count(entropy::Asked::Generate) - from, 3);
    // A request that this thread serves lends its deadline to no draw.
    let serving = aspis_session::Kernel::serve(&w.client.k, Some(w.node.now() + 1));
    w.c.takes.set(50);
    assert!(drawn.draw(by(5_000)).is_some());
    drop(serving);
    w.stops();
    let end = by(5_000);
    assert_eq!(drawn.draw(end), None);
    assert_eq!(w.node.now(), end);
    // It binds again when its session is over.
    w.answers();
    w.ends_sessions();
    assert!(drawn.draw(by(5_000)).is_some());
}

/// A search takes as many calls as there are objects for, and finds each one
/// and no other manager's.
#[test]
fn a_search_of_many_objects() {
    let w = world();
    let mut run = Run::new(&w);
    for n in 0..40 {
        run.with()
            .make_directory(ROOT, format!("{n}").as_bytes())
            .unwrap();
        // Another manager has some in between.
        w.store(|s| {
            let id = ObjectId::from_octets(object(n));
            s.create(id, kept::MANAGER + 1, 0).unwrap();
            s.commit(&[id]).unwrap();
        });
    }
    let mut next = Run::waiting(&w);
    let told = next.start(&w);
    let ready = Told::Ready {
        directories: 41,
        others: 0,
    };
    assert_eq!(told.last(), Some(&ready));
    assert_eq!(dump(&next.tree), dump(&run.tree));
}

/// The count of an object's pages comes with its first page. Whoever writes
/// into the buffer after that reads the page anew.
#[test]
fn the_buffer_has_a_page_until_it_is_given_away() {
    let (_w, mut run) = sampled();
    let id = run.tree.id(run.at("d")).unwrap();
    run.kept.begin().unwrap();
    assert_eq!(run.kept.pages(&id), Ok(2));
    let calls = run.plan.calls.get();
    run.kept.read(&id, 0).unwrap();
    assert_eq!(run.plan.calls.get(), calls, "it was there");
    let first = run.kept.buffer().to_vec();
    run.kept.buffer().fill(7);
    run.kept.read(&id, 0).unwrap();
    assert!(run.kept.buffer() == first);
    run.kept.read(&id, 1).unwrap();
    run.kept.read(&id, 0).unwrap();
    assert!(run.kept.buffer() == first);
    assert_eq!(run.kept.pages(&object(50)), Ok(0), "there is none");
}

// ---- Seeded changes against a plain model ------------------------------------------

const RUNS: u64 = 6;
const STEPS: u32 = 400;
const NAMES: [&str; 3] = ["a", "bb", "c.d"];

#[derive(Debug, Clone, Copy, PartialEq)]
enum What {
    Directory,
    Object(u64),
    Link,
}

/// What is at each path. The root isn't one.
type Model = BTreeMap<String, What>;

fn parent(path: &str) -> Option<&str> {
    path.rsplit_once('/').map(|(p, _)| p)
}

fn is_directory(m: &Model, path: Option<&str>) -> bool {
    path.is_none_or(|p| m.get(p) == Some(&What::Directory))
}

/// Whether there is room for a new entry there.
fn is_free(m: &Model, path: &str) -> bool {
    is_directory(m, parent(path)) && !m.contains_key(path)
}

fn below<'m>(m: &'m Model, path: &str) -> Vec<&'m String> {
    let start = format!("{path}/");
    m.keys().filter(|k| k.starts_with(&start)).collect()
}

fn read(run: &Run) -> Model {
    let mut m = Model::new();
    let of = |path: &str| {
        let w = run.tree.walk(ROOT, path.as_bytes()).ok()?;
        Some(match w.found {
            Found::Directory(_) => What::Directory,
            Found::Object(id) => {
                What::Object(ObjectId::from_octets(*id).sequence() - ObjectId::FIRST_MINTED)
            }
            _ => What::Link,
        })
    };
    let mut paths: Vec<String> = NAMES.iter().map(|n| (*n).to_owned()).collect();
    while let Some(p) = paths.pop() {
        if let Some(what) = of(&p) {
            if what == What::Directory && p.matches('/').count() < 16 {
                paths.extend(NAMES.iter().map(|n| format!("{p}/{n}")));
            }
            m.insert(p, what);
        }
    }
    m
}

#[test]
fn seeded_changes_against_a_model() {
    let scale = std::env::var("KSCHED_RUNS_SCALE").ok();
    let scale: u64 = scale.and_then(|s| s.parse().ok()).unwrap_or(1);
    let (mut made, mut refused, mut failed, mut lost) = (0, 0, 0, 0);
    for seed in 0..RUNS * scale {
        let mut rng = Rng(seed);
        let w = world();
        let mut run = Run::new(&w);
        let mut m = Model::new();
        for step in 0..STEPS {
            let what = format!("seed {seed}, step {step}");
            match rng.below(30) {
                0 => {
                    drop(run);
                    run = Run::new(&w);
                    assert_eq!(read(&run), m, "{what}");
                    continue;
                }
                // Something goes wrong in one of the next calls.
                1..=4 => run.plan.after(rng.below(6) as u32, any(&mut rng)),
                _ => {}
            }
            let mut path = || {
                let depth = rng.below(3);
                let mut p = NAMES[rng.below(3) as usize].to_owned();
                for _ in 0..depth {
                    p = format!("{p}/{}", NAMES[rng.below(3) as usize]);
                }
                p
            };
            let (mut p, q) = (path(), path());
            let before = m.clone();
            let kind = rng.below(10);
            // What goes or moves is there, more often than not.
            if kind > 5 && !m.is_empty() && !rng.below(4).is_multiple_of(4) {
                let n = rng.below(m.len() as u64) as usize;
                p = m.keys().nth(n).unwrap().clone();
            }
            let works = match kind {
                0..=2 => is_free(&m, &p) && m.insert(p.clone(), What::Directory).is_none(),
                3 | 4 => is_free(&m, &p) && m.insert(p.clone(), What::Object(0)).is_none(),
                5 => is_free(&m, &p) && m.insert(p.clone(), What::Link).is_none(),
                6 => {
                    let there = m.get(&p).is_some_and(|w| *w != What::Directory);
                    there && m.remove(&p).is_some()
                }
                7 => {
                    let there = m.get(&p) == Some(&What::Directory) && below(&m, &p).is_empty();
                    there && m.remove(&p).is_some()
                }
                _ => {
                    let inside = q.starts_with(&format!("{p}/"));
                    let works = m.contains_key(&p) && is_free(&m, &q) && !inside;
                    if works {
                        let mut all: Vec<String> = below(&m, &p).into_iter().cloned().collect();
                        all.push(p.clone());
                        for from in all {
                            let to = format!("{q}{}", &from[p.len()..]);
                            let what = m.remove(&from).unwrap();
                            m.insert(to, what);
                        }
                    }
                    works
                }
            };
            // A directory that isn't there can't have a name in it.
            let unanswered = run.plan.unanswered.get();
            let (dir, name) = match parent(&p) {
                Some(d) => match run.tree.walk(ROOT, d.as_bytes()).map(|w| w.found) {
                    Ok(Found::Directory(at)) => (at, &p[d.len() + 1..]),
                    _ => {
                        if kind < 8 {
                            assert!(!works, "{what}");
                            continue;
                        }
                        (ROOT, "")
                    }
                },
                None => (ROOT, &p[..]),
            };
            let name = name.as_bytes();
            let mut t = run.with();
            let r = match kind {
                0..=2 => t.make_directory(dir, name),
                3 | 4 => t.link(dir, name, &object(0)),
                5 => t.link_symbolic(dir, name, b"x"),
                6 => t.unlink(dir, name, false),
                7 => t.unlink(dir, name, true),
                _ => t.rename(ROOT, p.as_bytes(), q.as_bytes()),
            };
            let unknown = run.plan.unanswered.get() > unanswered;
            assert_eq!(run.tree.is_unsure(), unknown, "{what}: {r:?}");
            match r {
                Ok(_) => {
                    assert!(works, "{what}");
                    made += 1;
                }
                Err(Refused::NotReady | Refused::StorageFailed | Refused::Full) => {
                    failed += 1;
                    if unknown {
                        // It ends itself, and the next run knows.
                        drop(run);
                        run = Run::new(&w);
                        let now = read(&run);
                        assert!(now == m || now == before, "{what}");
                        m = now;
                    } else {
                        m = before;
                    }
                }
                Err(e) => {
                    assert!(!works, "{what}: {e:?} for {kind} of {p} {q}");
                    refused += 1;
                }
            }
            // A revert that was owed failed for good. Its directory is of no
            // use to this run, and the next one reads what is true.
            let causes: Vec<_> = std::iter::from_fn(|| run.kept.trouble()).collect();
            let has_lost = causes.contains(&Trouble::Lost);
            let mut all = m.iter().filter(|(_, w)| **w == What::Directory);
            let fails = run.tree.check(ROOT).is_err()
                || all.any(|(p, _)| run.tree.walk(ROOT, p.as_bytes()).is_err());
            assert!(has_lost || !fails, "{what}");
            if has_lost {
                lost += 1;
                drop(run);
                run = Run::new(&w);
                assert_eq!(read(&run), m, "{what}");
            }
            if step % 10 == 0 || !run.tree.is_ready() {
                assert_eq!(read(&run), m, "{what}");
            }
        }
        run.plan.end();
        assert_eq!(read(&run), m, "seed {seed}");
        run.is_stored(&w, "in the end");
    }
    println!("{made} made, {refused} refused, {failed} failed, {lost} lost");
    assert!(made > 200 && refused > 100 && failed > 20);
}

/// SplitMix64.
struct Rng(u64);

impl Rng {
    fn below(&mut self, n: u64) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ z >> 30).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ z >> 27).wrapping_mul(0x94d0_49bb_1331_11eb);
        (z ^ z >> 31) % n
    }
}

fn any(rng: &mut Rng) -> Happens {
    match rng.below(4) {
        0 => Happens::Before(1_000 * rng.below(80)),
        1 => Happens::After(1_000 * rng.below(80)),
        _ => {
            let (why, done) = WAYS[rng.below(WAYS.len() as u64) as usize];
            Happens::Fails { why, done }
        }
    }
}

// ---- Each call fails --------------------------------------------------------------

/// The ways in which a call can fail, and whether it was done all the same.
/// The storage server stops for good in none of these, since it is there for
/// the next one: [`Why::Offline`] has a test of its own.
const WAYS: [(Why, bool); 9] = [
    (Why::NoSpace, false),
    (Why::Busy, false),
    (Why::Undelivered, false),
    (Why::Unsure, false),
    (Why::Unsure, true),
    (Why::Failed, false),
    (Why::Failed, true),
    (Why::NoSuchObject, false),
    (Why::Refused, false),
];

/// A node with [`sample`].
fn sampled() -> (World, Run) {
    let w = world();
    let run = sample(&w);
    (w, run)
}

/// The same anew. A run goes before its node.
fn again(w: &mut World, run: &mut Run) {
    let (new, sample) = sampled();
    *run = sample;
    *w = new;
}

/// Each call of each kind of change fails once, in each way. The client is
/// told what it may do, memory and store agree, and the same change works
/// then. Only a commit of which nobody knows ends the service.
#[test]
fn a_call_that_fails_in_every_way() {
    let (mut calls, mut unknown) = (0, [0; 2]);
    for (name, change) in KINDS {
        let (mut w, mut run) = sampled();
        let count = {
            let (_w, mut run) = sampled();
            let (of, from) = (run.ends(), run.plan.calls.get());
            change(&mut run.with(), of).unwrap();
            run.plan.calls.get() - from
        };
        assert!((3..=8).contains(&count), "{name}: {count} calls");
        for (n, (why, done)) in (0..count).flat_map(|n| WAYS.map(|way| (n, way))) {
            let what = format!("{name}, call {n}, {why:?}, {done}");
            let (of, before) = (run.ends(), dump(&run.tree));
            run.plan.after(n, Happens::Fails { why, done });
            let e = change(&mut run.with(), of).unwrap_err();
            assert!(!run.plan.end(), "{what}: nothing failed");
            calls += 1;
            if n + 1 == count && matches!(why, Why::Unsure | Why::Failed) {
                assert_eq!(e, Refused::StorageFailed, "{what}");
                assert!(run.tree.is_unsure(), "{what}");
                run = Run::new(&w);
                assert_eq!(dump(&run.tree) != before, done, "{what}");
                unknown[usize::from(done)] += 1;
                if done {
                    again(&mut w, &mut run);
                }
                continue;
            }
            let want = match why {
                Why::NoSpace => Refused::Full,
                Why::Busy | Why::Undelivered | Why::Unsure => Refused::NotReady,
                _ => Refused::StorageFailed,
            };
            assert_eq!(e, want, "{what}");
            assert!(!run.tree.is_unsure(), "{what}");
            assert_eq!(dump(&run.tree), before, "{what}");
            assert_eq!(run.kept.owed().count(), 0, "{what}");
        }
        run.is_stored(&w, name);
        let of = run.ends();
        change(&mut run.with(), of).unwrap();
        run.is_stored(&w, name);
    }
    assert_eq!(unknown, [2 * KINDS.len(), 2 * KINDS.len()]);
    assert!(calls > 350, "{calls}");
}

/// Each message of each kind of change goes wrong on the way, as the kernel
/// has it. What the client makes of that is right: a commit that was
/// delivered may be there, and any other is not.
#[test]
fn a_message_that_goes_wrong() {
    let ways = [
        Fault::Refuse,
        Fault::TimeOutBefore,
        Fault::TimeOutAfter,
        Fault::CancelBefore,
        Fault::CancelAfter,
        Fault::Exit,
        Fault::Unreadable,
        Fault::Unknown,
    ];
    // `aspis.store/1` has it as method 5.
    let commit = |o: &Op| matches!(o, Op::Call(s) if s.method() == 5);
    let (mut sent, mut unknown) = (0, 0);
    for (name, change) in KINDS {
        for way in ways {
            let (w, mut run) = sampled();
            for n in 0..40 {
                assert!(n < 39, "{name}: a change of so many messages");
                let what = format!("{name}, message {n}, {way:?}");
                let (of, before) = (run.ends(), dump(&run.tree));
                run.p.k.take_ops();
                run.p.k.fault((0..n).map(|_| None).chain([Some(way)]));
                let r = change(&mut run.with(), of);
                let met = {
                    let ops = run.p.k.take_ops();
                    let all = ops
                        .iter()
                        .filter(|o| matches!(o, Op::Call(_) | Op::Send(_)));
                    let all: Vec<_> = all.collect();
                    let was_commit = all.get(n).copied().is_some_and(commit);
                    (all.len() > n).then_some(was_commit)
                };
                run.p.k.no_faults();
                let Some(at_commit) = met else {
                    r.unwrap();
                    break;
                };
                sent += 1;
                if r.is_ok() {
                    // It was no call of the change's, but the close of what
                    // came with one.
                    assert!(!at_commit && name == "make", "{what}");
                    run.with().unlink(of[1], b"new", true).unwrap();
                    run.is_stored(&w, &what);
                    continue;
                }
                assert_eq!(run.tree.is_unsure(), run.plan.unanswered.get() > 0);
                if run.tree.is_unsure() {
                    assert!(at_commit, "{what}");
                    unknown += 1;
                    run = Run::new(&w);
                    if dump(&run.tree) != before {
                        break;
                    }
                    continue;
                }
                let delivered = !matches!(
                    way,
                    Fault::Refuse | Fault::TimeOutBefore | Fault::CancelBefore
                );
                assert!(!(at_commit && delivered), "{what}: {r:?}");
                // It may work later, but where the kernel refuses to send.
                let want = match way {
                    Fault::Refuse => Refused::StorageFailed,
                    _ => Refused::NotReady,
                };
                assert_eq!(r, Err(want), "{what}");
                assert_eq!(dump(&run.tree), before, "{what}");
                // Its revert may be owed, and the next change makes it.
                run.with().link(ROOT, b"z", &object(5)).unwrap();
                run.with().unlink(ROOT, b"z", false).unwrap();
                run.is_stored(&w, &what);
            }
        }
    }
    println!("{sent} messages went wrong, {unknown} commits are unknown");
    assert!(sent > 300 && unknown > 30);
}

/// A volume that takes no change until storage starts again: what there is
/// can be read, and nothing is owed. The run doesn't end for it.
#[test]
fn a_volume_that_is_offline() {
    for (name, change) in KINDS {
        for flush in [false, true] {
            let (w, mut run) = sampled();
            let (of, before) = (run.ends(), dump(&run.tree));
            w.disk().fault(|d| match flush {
                true => d.fail_flush(0, true),
                false => d.fail_write(0, true),
            });
            // The volume stops in it, and may have made it.
            let r = change(&mut run.with(), of);
            assert_eq!(r, Err(Refused::StorageFailed), "{name}");
            let unsure = run.tree.is_unsure();
            assert_eq!(unsure, run.plan.unanswered.get() > 0, "{name}");
            if !unsure {
                assert_eq!(dump(&run.tree), before, "{name}");
            }
            // The next one is refused, and not unknown.
            let r = run.with().link(ROOT, b"later", &object(5));
            assert_eq!(r, Err(Refused::StorageFailed), "{name}");
            let unanswered = run.plan.unanswered.get();
            assert_eq!(unanswered, u32::from(unsure), "{name}");
            assert_eq!(run.kept.owed().count(), 0, "{name}");
            // The disk works again, storage starts, and so do the names.
            let image = w.disk().sim(|d| {
                d.mend();
                d.crash(d.events(), Loss::None)
            });
            let w = World::after(image, 1);
            let run = Run::new(&w);
            assert!(unsure || dump(&run.tree) == before, "{name}");
        }
    }
}

// ---- A storage server that is late ---------------------------------------------------

/// Each call of each kind of change waits, before the storage server has it
/// or after. No turn is longer than 52 s, only a commit that was delivered
/// ends the service, and what couldn't be reverted is before the next change.
#[test]
fn a_storage_server_that_answers_late() {
    let (mut late, mut owed, mut unknown) = (0, 0, 0);
    for (name, change) in KINDS {
        for wait in [5_000, 45_000, 55_000, 70_000] {
            for (what, lasts) in [
                (Happens::Before(wait), false),
                (Happens::After(wait), false),
                (Happens::Before(wait), true),
                (Happens::After(wait), true),
            ] {
                let (mut w, mut run) = sampled();
                for n in 0..12 {
                    assert!(n < 11, "{name}: a change of so many calls");
                    let is = format!("{name}, {what:?} from call {n}, {lasts}");
                    let (of, before) = (run.ends(), dump(&run.tree));
                    match lasts {
                        true => run.plan.from(n, what),
                        false => run.plan.after(n, what),
                    }
                    let (from, calls) = (w.node.now(), run.plan.calls.get());
                    let commits = run.plan.commits.get();
                    let r = change(&mut run.with(), of);
                    let took = w.node.now() - from;
                    assert!(took <= CHANGE_MS && CHANGE_MS < LONGEST_TURN_MS, "{is}");
                    let met = run.plan.calls.get() - calls > n;
                    run.plan.end();
                    if !met {
                        r.unwrap();
                        break;
                    }
                    late += 1;
                    let sent = run.plan.commits.get() > commits;
                    let unsure = run.plan.unanswered.replace(0) > 0;
                    assert_eq!(run.tree.is_unsure(), unsure, "{is}");
                    assert!(!unsure || sent && r.is_err(), "{is}");
                    if unsure {
                        unknown += 1;
                        assert!(took >= CHANGE_MS, "{is}");
                    } else if r.is_err() {
                        assert_eq!(r, Err(Refused::NotReady), "{is}");
                        assert_eq!(dump(&run.tree), before, "{is}");
                        owed += run.kept.owed().count();
                        // Another change, with other objects in it.
                        run.with().link(ROOT, b"z", &object(5)).unwrap();
                        assert_eq!(run.kept.owed().count(), 0, "{is}");
                        run.is_stored(&w, &is);
                        run.with().unlink(ROOT, b"z", false).unwrap();
                        run.is_stored(&w, &is);
                        continue;
                    }
                    again(&mut w, &mut run);
                }
            }
        }
    }
    println!("{late} were late, {owed} reverts owed, {unknown} commits unknown");
    assert!(late > 500 && owed > 50 && unknown > 30);
}

/// Storage is in another manager's commit when the name service starts, for
/// longer than one piece of the start may take. The start waits for it, says
/// so once, and finds what is there. A bind of which no answer came is made
/// anew too.
#[test]
fn a_storage_server_that_is_late_for_the_bind() {
    let (w, run) = sampled();
    let before = dump(&run.tree);
    drop(run);
    for way in [
        Fault::TimeOutBefore,
        Fault::TimeOutAfter,
        Fault::CancelBefore,
        Fault::CancelAfter,
    ] {
        for times in [1, 3] {
            let mut run = Run::waiting(&w);
            run.p.k.fault([Some(way)].repeat(times));
            run.tree.start_waiting(COUNT);
            let mut begun = Start::new(T);
            let mut told = Vec::new();
            for _ in 0..100 {
                let from = w.node.now().max(begun.due().unwrap());
                told.push(piece(&w, &mut begun, &mut run));
                assert!(w.node.now() - from <= CHANGE_MS, "a piece that is too long");
                if matches!(told.last(), Some(Told::Ready { .. })) {
                    break;
                }
            }
            told.retain(|t| *t != Told::Nothing);
            let [Told::Authority(_), Told::Slow, Told::Found(_), last] = told[..] else {
                panic!("{way:?}, {times}: {told:?}");
            };
            assert!(matches!(last, Told::Ready { .. }), "{told:?}");
            assert_eq!(dump(&run.tree), before);
        }
    }
    // A refusal is told of, and `/` isn't ready. The service goes on.
    let mut run = Run::waiting(&w);
    run.p.k.fault([Some(Fault::Refuse)]);
    let told = run.start(&w);
    assert!(told.contains(&Told::SearchFailed), "{told:?}");
    assert_eq!(dump(&run.tree), before);
}

/// While the storage server has no time for a revert, no change is made, and
/// each is refused in 50 s. Reading goes on.
#[test]
fn a_revert_that_is_owed_for_long() {
    let (w, mut run) = sampled();
    let [d, e] = run.ends();
    run.plan.from(1, Happens::Before(60_000));
    let r = run.with().rename(d, b"f", b"e/g");
    assert_eq!(r, Err(Refused::NotReady));
    assert_eq!(run.kept.owed().count(), 2);
    assert_eq!(run.kept.trouble(), Some(Trouble::Owed));
    for _ in 0..5 {
        let (from, calls) = (w.node.now(), run.plan.calls.get());
        let r = run.with().link(e, b"new", &object(5));
        assert_eq!(r, Err(Refused::NotReady));
        assert_eq!(w.node.now() - from, CHANGE_MS);
        assert_eq!(run.plan.calls.get() - calls, 1, "one revert, and no more");
        assert_eq!(run.kept.owed().count(), 2);
        assert_eq!(run.kept.trouble(), None);
        assert!(run.tree.walk(d, b"e/a").is_ok());
    }
    run.plan.end();
    run.with().link(e, b"new", &object(5)).unwrap();
    assert_eq!(run.kept.owed().count(), 0);
    run.is_stored(&w, "in the end");
}

/// A client in a hurry, whose request has passed its deadline long before
/// storage has done what it was asked, leaves no commit unknown.
#[test]
fn a_clients_deadline_is_its_own() {
    let w = world();
    let plan: Rc<Plan> = Rc::default();
    let p = served(&w, &plan);
    let mut begun = Start::new(T);
    for _ in 0..20 {
        if let Some(due) = begun.due() {
            w.node.pass(due.saturating_sub(w.node.now()));
            p.service.borrow_mut().go_on(&mut begun, &mut Known(node()));
        }
    }
    assert_eq!(begun.due(), None);
    let c = p.client(MOST);
    let mut root = c.directory(MOST);
    root.make_directory(&"d").unwrap();
    // Every call takes 2 s, and the client has 3.
    plan.from(0, Happens::Before(2_000));
    p.server.k.take_ops();
    let from = w.node.now();
    let r = root.link_within(3_000, &"late", object(1));
    assert_eq!(r, Err("deadline_passed"));
    let ops = p.server.k.take_ops();
    let calls = ops.iter().filter_map(|o| match o {
        Op::Call(s) => Some(s.deadline.unwrap()),
        _ => None,
    });
    let calls: Vec<u64> = calls.collect();
    assert!(calls.len() >= 3);
    assert!(
        calls.iter().all(|d| *d == from + CHANGE_MS),
        "{calls:?} {from}"
    );
    plan.end();
    assert!(!p.service.borrow().must_end());
    assert_eq!(root.walk("late"), Ok(At::Object(object(1))));
}

// ---- The loop of the program ---------------------------------------------------------

/// The authority that the node may have.
struct Asked(Option<Uuid>);

impl Authority for Asked {
    fn node(&mut self) -> Option<Uuid> {
        self.0
    }
}

type Stored = Kept<Faulty, Sequence<'static, Thread>, Bits, Thread>;

/// The service over the node's store, with a tree that waits for its start.
fn served(w: &World, plan: &Rc<Plan>) -> Place<Stored> {
    let tree: &'static mut Tree = Box::leak(Box::new(Tree::VACANT));
    tree.start_waiting(COUNT);
    Place::on(w.node.clone(), tree, |p| {
        let (of, numbers, bits) = w.parts(p, Bits::default());
        let faulty = Faulty {
            of,
            node: w.node.clone(),
            plan: plan.clone(),
        };
        Kept::new(faulty, numbers, bits, p.k.clone(), T)
    })
}

/// The endpoint is gone at the receive after `n` more.
fn gone_after(k: &Thread, n: u32) {
    let of = k.clone();
    let next = move || {
        if n == 0 {
            return Some(Fault::Gone);
        }
        gone_after(&of, n - 1);
        None
    };
    k.before(|o| matches!(o, Op::Recv), next);
}

/// What the loop tells in so many turns.
fn news(w: &World, node: Option<Uuid>, turns: u32) -> Vec<News> {
    let p = served(w, &Rc::default());
    gone_after(&p.server.k, turns);
    let mut all = Vec::new();
    let end = serve(
        &mut p.names.borrow_mut(),
        &mut *p.service.borrow_mut(),
        &mut Asked(node),
        T,
        |n| all.push(n),
    );
    assert!(end.is_some(), "{all:?}");
    all
}

/// What the root server asks is no use of the service, nor is a bind. A
/// client's first call is.
#[test]
fn the_first_call_of_a_client_is_told_apart() {
    let w = world();
    let p = served(&w, &Rc::default());
    let is_used = || p.service.borrow().is_used();
    let mut root = p.lifecycle();
    root.alive(&NOW, alive::Request { unknown_: u() }).unwrap();
    let c = p.client(MOST);
    let mut root = c.directory(MOST);
    assert!(!is_used());
    root.walk("d").unwrap_err();
    assert!(is_used());
}

/// The loop runs a hundred turns, and says each thing once.
#[test]
fn the_loop_tells_each_thing_once() {
    use News::{Start, Strange, Trouble as Bad};
    let w = world();
    assert_eq!(news(&w, None, 100), [Start(Told::NoAuthority)]);
    // The root is made in the first run, and found in the next.
    let all = news(&w, Some(node()), 100);
    let ready = Start(Told::Ready {
        directories: 1,
        others: 0,
    });
    let [Start(Told::Authority(_)), Start(Told::Made(root)), last] = all[..] else {
        panic!("{all:?}");
    };
    assert_eq!(last, ready);
    let all = news(&w, Some(node()), 100);
    let known = Start(Told::Authority(node()));
    assert_eq!(all, [known, Start(Told::Found(root)), ready]);
    // Storage never has numbers for the root, and is asked again and again.
    let all = news(&World::new(), Some(node()), 100);
    let [first, Start(Told::NotMade(_)), Bad(cause)] = all[..] else {
        panic!("{all:?}");
    };
    assert_eq!(first, known);
    assert_eq!(cause, Trouble::Numbers(NoNumbers::NoSuchAuthority));
    // An object of the service's that is no directory.
    let w = world();
    w.store(|s| {
        let of = ObjectId::from_octets(object(1));
        s.create(of, kept::MANAGER, 0).unwrap();
        s.commit(&[of]).unwrap();
    });
    let all = news(&w, Some(node()), 100);
    let [first, Start(Told::GaveUp(_)), Strange] = all[..] else {
        panic!("{all:?}");
    };
    assert_eq!(first, known);
}

/// Nobody knows whether a commit was made. The loop ends, once the message
/// that it took has its answer, and takes no other.
#[test]
fn the_loop_ends_after_an_answer() {
    let w = world();
    let plan: Rc<Plan> = Rc::default();
    let p = served(&w, &plan);
    let mut begun = Start::new(T);
    for _ in 0..20 {
        if let Some(due) = begun.due() {
            w.node.pass(due.saturating_sub(w.node.now()));
            let mut service = p.service.borrow_mut();
            service.go_on(&mut begun, &mut Known(node()));
        }
    }
    assert_eq!(begun.due(), None);
    let c = p.client(MOST);
    let mut root = c.directory(MOST);
    c.process.k.take_ops();
    root.walk("d").unwrap_err();
    // It is `[readonly]`, so each copy of it runs.
    let ops = c.process.k.take_ops();
    let walk = ops.iter().find_map(|o| match o {
        Op::Call(s) => Some(s),
        _ => None,
    });
    let walk = walk.unwrap();
    let on = aspis_rt::slots::CSlot {
        address: walk.on,
        ..c.process.k.slot(1)
    };
    for unknown in [false, true] {
        if unknown {
            let done = Happens::Fails {
                why: Why::Unsure,
                done: true,
            };
            // One of a change's calls is its commit. Another that fails is
            // made good, or the change is refused.
            for call in 0..20 {
                if !p.service.borrow().must_end() {
                    plan.after(call, done);
                    let _ = root.link(&format!("o{call}"), object(1));
                }
            }
            plan.end();
        }
        assert_eq!(p.service.borrow().must_end(), unknown);
        let posted = [(); 2].map(|()| c.process.k.post(on, &walk.octets));
        gone_after(&p.server.k, 5);
        let mut told = Vec::new();
        let end = serve(
            &mut p.names.borrow_mut(),
            &mut *p.service.borrow_mut(),
            &mut Asked(None),
            T,
            |n| told.push(n),
        );
        p.server.k.no_faults();
        // That a client has an answer, once for all of them.
        let used = told.iter().filter(|n| **n == News::Used).count();
        assert_eq!(used, 1, "{told:?}");
        let answered = posted.map(|m| c.process.k.ended(m).is_some());
        assert_eq!(end.is_none(), unknown);
        assert_eq!(answered, [true, !unknown]);
    }
}

// ---- A disk that is full -------------------------------------------------------------

/// Another manager takes all that is left of the volume.
fn fill(w: &World) {
    w.store(|s| {
        let other = ObjectId::from_octets(object(77));
        s.create(other, kept::MANAGER + 1, 0).unwrap();
        let mut size = 0;
        for bit in (0..12).rev() {
            let more = size + (PAGE as u64) * (1 << bit);
            if s.resize(other, more).is_ok() {
                size = more;
            }
        }
        assert!(size > 100 * PAGE as u64 && size < BLOCKS * PAGE as u64);
        s.commit(&[other]).unwrap();
    });
}

/// On a full disk whatever needs room is refused and changes nothing. A
/// removal works, and each change that needs no more pages than there are.
#[test]
fn a_full_disk() {
    let mut refused = Vec::new();
    for (name, change) in KINDS {
        let (w, mut run) = sampled();
        fill(&w);
        let (of, before) = (run.ends(), dump(&run.tree));
        match change(&mut run.with(), of) {
            Ok(_) => assert_ne!(dump(&run.tree), before, "{name}"),
            Err(e) => {
                assert_eq!(e, Refused::Full, "{name}");
                assert_eq!(dump(&run.tree), before, "{name}");
                refused.push(name);
            }
        }
        assert!(!run.tree.is_unsure());
        assert_eq!(run.kept.owed().count(), 0);
        run.is_stored(&w, name);
        // With what the other gives back it works.
        if refused.last() == Some(&name) {
            w.store(|s| {
                let other = ObjectId::from_octets(object(77));
                s.delete(other).unwrap();
                s.commit(&[other]).unwrap();
            });
            change(&mut run.with(), of).unwrap();
            run.is_stored(&w, name);
        }
    }
    // The page that a directory grows by is what there is no room for, or the
    // new object. A new name takes a slot beside the old one's.
    let grow = ["grow", "make", "move-an-object", "rename-a-directory"];
    assert_eq!(refused, grow);
}

// ---- Crashes -----------------------------------------------------------------------

/// The node loses its power at each write and flush of a first start and of
/// the change after it. The next start finds the one root, or makes it if
/// none was there, and what was answered is there.
#[test]
fn a_power_cut_in_a_first_start() {
    let w = world();
    w.disk().sim(|d| d.settle());
    let mut run = Run::new(&w);
    let made = w.disk().sim(|d| d.events());
    run.with().make_directory(ROOT, b"d").unwrap();
    let (events, root) = (w.disk().sim(|d| d.events()), run.tree.id(ROOT));
    let mut seen = [0; 2];
    for point in 0..=events {
        for loss in [Loss::All, Loss::None, Loss::Random(point as u64)] {
            let what = format!("{point} of {events}, {loss:?}");
            let image = w.disk().sim(|d| d.crash(point, loss));
            let w = World::after(image, 1);
            let mut run = Run::waiting(&w);
            let told = run.start(&w);
            let found = match told[1] {
                Told::Found(id) => {
                    assert_eq!(Some(id), root, "{what}");
                    true
                }
                Told::Made(_) => false,
                ref t => panic!("{what}: {t:?}"),
            };
            assert!(found || point < made, "{what}");
            seen[usize::from(found)] += 1;
            assert!(matches!(told[2], Told::Ready { others: 0, .. }), "{what}");
            assert!(point < events || run.tree.walk(ROOT, b"d").is_ok());
            // One object has the mark, and it is the name service's.
            let marked = w.store(|s| {
                let (mut after, mut n) = (None, 0);
                while let Some((id, _)) = s.next_owner(after).unwrap() {
                    let mut value = [0; 512];
                    let is = s.attribute(id, MARK, &mut value) == Ok(Some(&MARKED[..]));
                    n += u32::from(is);
                    after = Some(id);
                }
                n
            });
            assert_eq!(marked, 1, "{what}");
        }
    }
    assert!(seen[0] > 9 && seen[1] > 9, "{seen:?}");
}

/// The name service ends at each message of a change, and its next run has
/// the old directories or the new ones, whatever the last left uncommitted.
#[test]
fn a_run_that_ends_in_a_change() {
    for (name, change) in KINDS {
        let (w, mut run) = sampled();
        for n in 0..12 {
            assert!(n < 11, "{name}: a change of so many calls");
            let (of, before) = (run.ends(), dump(&run.tree));
            // Nothing works from here on, so nothing is taken back.
            let calls = run.plan.calls.get();
            let why = Why::Undelivered;
            run.plan.from(n, Happens::Fails { why, done: false });
            let r = change(&mut run.with(), of);
            let met = run.plan.calls.get() - calls > n;
            if !met {
                r.unwrap();
                run.is_stored(&w, name);
                break;
            }
            run = Run::new(&w);
            assert_eq!(dump(&run.tree), before, "{name}, {n}");
        }
    }
}

/// A new authority loses nothing. New directories have it in their IDs, and
/// the old ones keep theirs. Their numbers come from its own counter, in the
/// next run and in the same one.
#[test]
fn a_new_authority() {
    let first = |id: ObjectId| id.sequence() == ObjectId::FIRST_MINTED;
    let of = |run: &Run, path| ObjectId::from_octets(run.tree.id(run.at(path)).unwrap());
    for same_run in [false, true] {
        let (w, mut run) = sampled();
        assert!(!first(of(&run, "d")), "the old counter has begun");
        let old: Dump = dump(&run.tree);
        let new = Uuid::v8_from_hash(&[0x77; 16]);
        if !same_run {
            run = Run::waiting(&w);
        }
        let told = start(&w, &mut run.tree, &mut run.kept, new);
        assert_eq!(told[0], Told::Authority(new));
        assert!(matches!(told[1], Told::Found(_)));
        assert_eq!(dump(&run.tree), old);
        // Without the new counter there is no ID, though the old one is there
        // and the last run had numbers left.
        let r = run.with().make_directory(ROOT, b"n");
        assert_eq!(r, Err(Refused::NotReady), "{same_run}");
        let none = Trouble::Numbers(NoNumbers::NoSuchAuthority);
        assert_eq!(run.kept.trouble(), Some(none));
        w.add_authority(&new);
        run.with().make_directory(ROOT, b"n").unwrap();
        assert_eq!(of(&run, "n").authority(), new);
        assert!(first(of(&run, "n")));
        assert_eq!(of(&run, "d").authority(), node());
    }
}

// ---- What fails for good, and what is only slow ---------------------------------

/// Makes one piece of a start, when it is due.
fn piece(w: &World, begun: &mut Start, run: &mut Run) -> Told {
    let due = begun.due().expect("a start that isn't over");
    w.node.pass(due.saturating_sub(w.node.now()));
    let now = || w.node.now();
    begun.piece(&mut run.tree, &mut run.kept, &mut Known(node()), now)
}

/// Goes on with a start until every directory is read or passed over.
fn until_ready(w: &World, begun: &mut Start, run: &mut Run) -> Vec<Told> {
    let mut all = Vec::new();
    for _ in 0..500 {
        let told = piece(w, begun, run);
        if told != Told::Nothing {
            all.push(told);
        }
        if matches!(all.last(), Some(Told::Ready { .. })) {
            return all;
        }
    }
    panic!("a start without an end: {all:?}");
}

/// An object that storage never reverts takes its own directory away, and no
/// other. It is the same whether that is known at once or only when the
/// revert that was owed is made.
#[test]
fn a_revert_that_never_works() {
    for owed in [false, true] {
        let (w, mut run) = sampled();
        let [d, e] = run.ends();
        let id = run.tree.id(d).unwrap();
        let failed = Err(Refused::StorageFailed);
        if owed {
            // Storage has no time at first.
            run.plan.from(1, Happens::Before(60_000));
        } else {
            run.plan.stuck.borrow_mut().push(id);
            // The first call that writes, after a commit that can't be one.
            let why = Why::NoSpace;
            run.plan.after(2, Happens::Fails { why, done: false });
        }
        run.with().rename(d, b"f", b"e/g").unwrap_err();
        run.plan.end();
        if owed {
            assert_eq!(run.kept.owed().count(), 2);
            assert_eq!(run.kept.trouble(), Some(Trouble::Owed));
            assert_eq!(run.tree.check(d), Ok(()), "it may still work");
            run.plan.stuck.borrow_mut().push(id);
            // The first change that comes finds out, and is of that directory.
            assert_eq!(
                run.with().link(d, b"n", &object(5)),
                Err(Refused::StorageFailed)
            );
        }
        assert_eq!(run.kept.owed().count(), 0);
        assert_eq!(run.kept.trouble(), Some(Trouble::Lost));
        assert_eq!(run.tree.check(d), failed);
        assert!(!run.tree.is_unsure());
        // The others go on, and what they had is there.
        for at in [ROOT, e] {
            run.with().link(at, b"new", &object(5)).unwrap();
            run.with().make_directory(at, b"newer").unwrap();
        }
        assert!(run.tree.walk(e, b"a").is_ok());
        // The next run reads it as it was committed.
        let next = Run::new(&w);
        assert!(next.tree.walk(ROOT, b"d/f").is_ok());
        assert!(next.tree.walk(ROOT, b"d/e/newer").is_ok());
        assert!(next.tree.walk(ROOT, b"d/e/g").is_err());
    }
}

/// The same when a change that has nothing to do with it is the first to
/// find out.
#[test]
fn another_change_finds_out() {
    let (_w, mut run) = sampled();
    let [d, e] = run.ends();
    run.plan.from(1, Happens::Before(60_000));
    run.with().rename(d, b"f", b"e/g").unwrap_err();
    run.plan.end();
    let id = run.tree.id(d).unwrap();
    run.plan.stuck.borrow_mut().push(id);
    run.with().link(e, b"new", &object(5)).unwrap();
    assert_eq!(run.tree.check(d), Err(Refused::StorageFailed));
    // Nor is a new directory made in it.
    let drawn = run.bits.drawn.get();
    let r = run.with().make_directory(d, b"n");
    assert_eq!(r, Err(Refused::StorageFailed));
    assert_eq!(run.bits.drawn.get(), drawn, "no number for nothing");
}

/// A start reads all but the directory that can't be reverted, and that one
/// as soon as it can be: in the next run, for which this one ends.
#[test]
fn a_start_beside_a_revert_that_never_works() {
    let (w, run) = sampled();
    let id = run.tree.id(run.at("d/e/full")).unwrap();
    let directories = dump(&run.tree).len();
    let mut run = Run::waiting(&w);
    run.plan.stuck.borrow_mut().push(id);
    run.tree.start_waiting(COUNT);
    let mut begun = Start::new(T);
    let told = until_ready(&w, &mut begun, &mut run);
    let full = run.tree.find(&id).unwrap();
    let failed = Refused::StorageFailed;
    assert!(told.contains(&Told::Unusable(full, failed)), "{told:?}");
    assert_eq!(run.tree.unusable().count(), 1);
    // The others change. A new entry takes the place of one that went, since
    // nobody knows how many this one has (ADR 0078, rule 11).
    let r = run.with().link(ROOT, b"new", &object(5));
    assert_eq!(r, Err(Refused::Full));
    let d = run.at("d");
    run.with().unlink(d, b"f", false).unwrap();
    run.with().link(ROOT, b"new", &object(5)).unwrap();
    // Its search passed it over, and had the root.
    assert!(told.iter().any(|t| matches!(t, Told::FoundIncomplete(_))));
    for _ in 0..3 {
        assert_eq!(piece(&w, &mut begun, &mut run), Told::Nothing);
    }
    run.plan.stuck.borrow_mut().clear();
    assert_eq!(piece(&w, &mut begun, &mut run), Told::ReadAgain(full));
    let next = Run::new(&w);
    assert_eq!(next.tree.unusable().count(), 0);
    assert!(next.tree.walk(ROOT, b"new").is_ok());
    assert!(next.tree.walk(ROOT, b"d/e/full/x").is_ok());
    assert_eq!(dump(&next.tree).len(), directories);
}

/// A node of the store's tree with other managers' objects alone is damaged,
/// so every search ends there with something missing. The root was seen before
/// it, and all names are there. When it wasn't, `/` is damaged and no root is
/// made.
#[test]
fn a_damaged_node_of_another_managers() {
    let (w, run) = sampled();
    let before = dump(&run.tree);
    drop(run);
    w.store(|s| {
        for n in 0..100 {
            let id = ObjectId::from_octets(object(1_000 + n));
            s.create(id, kept::MANAGER + 1, 0).unwrap();
            for attribute in 0..14 {
                s.set_attribute(id, 256 + attribute, &[7; 512]).unwrap();
            }
            s.commit(&[id]).unwrap();
        }
        s.checkpoint().unwrap();
    });
    let volume = aspis_store::format::Volume {
        uuid: Uuid::from_octets([1; 16]),
        blocks: BLOCKS,
    };
    let (image, nodes) = w.disk().sim(|d| {
        let written = scan::writes(d, &aspis_store::testing::KEY, &volume);
        let nodes = written.iter().filter(|(kind, _)| *kind == Kind::Node);
        let nodes: BTreeSet<u64> = nodes.map(|(_, n)| n.address).collect();
        (d.crash(d.events(), Loss::None), nodes)
    });
    let (mut incomplete, mut whole, mut without) = (0, 0, 0);
    for node in nodes.into_iter().rev().step_by(3) {
        let w = World::after(image.clone(), 1);
        w.disk().sim(|d| d.write(node, &Block([5; PAGE])).unwrap());
        let mut run = Run::waiting(&w);
        run.tree.start_waiting(COUNT);
        let mut begun = Start::new(T);
        let told: Vec<_> = (0..40)
            .map_while(|_| begun.due().map(|_| piece(&w, &mut begun, &mut run)))
            .take_while(|t| !matches!(t, Told::Ready { .. }))
            .collect();
        assert!(!told.iter().any(|t| matches!(t, Told::Made(_))), "{told:?}");
        if told.iter().any(|t| matches!(t, Told::FoundIncomplete(_))) {
            incomplete += u32::from(dump(&run.tree) == before);
        } else if told.iter().any(|t| matches!(t, Told::Found(_))) {
            whole += 1;
        } else {
            assert_eq!(
                told.last(),
                Some(&Told::GaveUp(start::Why::Damaged)),
                "{told:?}"
            );
            assert_eq!(run.tree.check(ROOT), Err(Refused::Damaged));
            without += 1;
        }
        assert_eq!(run.plan.commits.get(), 0);
    }
    println!("{incomplete} without the end, {whole} whole, {without} without a root");
    assert!(
        incomplete > 20 && whole > 0 && without > 0,
        "{incomplete} {whole} {without}"
    );
}

/// Any one node of the store's tree is damaged, when the name service's own
/// directories are in all of them. Those behind it are `damaged` at once, and
/// the start waits for none of them. All others are there as they were, or `/`
/// is damaged itself, and no root is made.
#[test]
fn a_damaged_node_of_its_own() {
    let (w, mut run) = sampled();
    for n in 0..45 {
        let name = format!("n{n}");
        run.with().make_directory(ROOT, name.as_bytes()).unwrap();
        let d = run.at(&name);
        for l in 0..6 {
            let link = format!("a-link-{l}");
            run.with().link(d, link.as_bytes(), &object(l)).unwrap();
        }
    }
    let before = dump(&run.tree);
    drop(run);
    w.store(|s| s.checkpoint().unwrap());
    let volume = aspis_store::format::Volume {
        uuid: Uuid::from_octets([1; 16]),
        blocks: BLOCKS,
    };
    let (image, nodes) = w.disk().sim(|d| {
        let written = scan::writes(d, &aspis_store::testing::KEY, &volume);
        let nodes = written.iter().filter(|(kind, _)| *kind == Kind::Node);
        let nodes: BTreeSet<u64> = nodes.map(|(_, n)| n.address).collect();
        (d.crash(d.events(), Loss::None), nodes)
    });
    let (mut sound, mut some, mut none) = (0, 0, 0);
    for node in nodes {
        let w = World::after(image.clone(), 1);
        // Nothing that the mount read is kept.
        w.store(|s| forget_frames(engine(s)).unwrap());
        w.disk().sim(|d| d.write(node, &Block([5; PAGE])).unwrap());
        let mut run = Run::waiting(&w);
        let from = w.node.now();
        run.tree.start_waiting(COUNT);
        let mut begun = Start::new(T);
        let mut told = Vec::new();
        for _ in 0..200 {
            if begun.due().is_none() || matches!(told.last(), Some(Told::Ready { .. })) {
                break;
            }
            told.push(piece(&w, &mut begun, &mut run));
        }
        let what = format!("node {node}: {told:?}");
        assert!(!told.iter().any(|t| matches!(t, Told::Made(_))), "{what}");
        assert_eq!(run.plan.commits.get(), 0, "{what}");
        // The searches rest twice, and nothing else does.
        let took = w.node.now() - from;
        assert!(took <= 2 * start::TRY_AGAIN_MS + 100, "{took} ms, {what}");
        assert_eq!(begun.due(), None, "nothing is looked at again: {what}");
        if run.tree.check(ROOT) == Err(Refused::Damaged) {
            none += 1;
            continue;
        }
        assert_eq!(run.tree.check(ROOT), Ok(()), "{what}");
        let after = dump(&run.tree);
        let mut damaged = 0;
        for (path, was) in &before {
            let name = path.escape_ascii();
            match after.get(path) {
                Some(Err(e)) => {
                    assert_eq!(*e, Refused::Damaged, "{name}, {what}");
                    damaged += 1;
                }
                Some(is) => assert_eq!(is, was, "{name}, {what}"),
                // Below a damaged one, whose entries nobody can read.
                None => assert!(path.starts_with(b"d/"), "{name}, {what}"),
            }
        }
        assert_eq!(run.tree.unusable().count(), damaged, "{what}");
        match damaged {
            0 => sound += 1,
            _ => some += 1,
        }
    }
    println!("{sound} without harm, {some} with damaged directories, {none} without a root");
    assert!(sound > 0 && some > 5 && none > 0, "{sound} {some} {none}");
}

/// A device that fails hides damage. Once it works, the run ends for that
/// directory as for a sound one, and the next run knows that it is damaged and
/// never looks at it again.
#[test]
fn damage_behind_a_failure() {
    let (w, run) = sampled();
    let id = run.tree.id(run.at("d/e/full")).unwrap();
    let waiting = |why| {
        let run = Run::waiting(&w);
        run.plan.stuck.borrow_mut().push(id);
        run.plan.unreadable.borrow_mut().push((id, why));
        run
    };
    let starts = |run: &mut Run| {
        run.tree.start_waiting(COUNT);
        let mut begun = Start::new(T);
        let told = until_ready(&w, &mut begun, run);
        (begun, told, run.tree.find(&id).unwrap())
    };
    let mut run = waiting(Why::Failed);
    let (mut begun, told, full) = starts(&mut run);
    let is = |why| Told::Unusable(full, why);
    assert!(told.contains(&is(Refused::StorageFailed)), "{told:?}");
    assert_eq!(piece(&w, &mut begun, &mut run), Told::Nothing);
    run.plan.unreadable.replace(vec![(id, Why::Damaged)]);
    assert_eq!(piece(&w, &mut begun, &mut run), Told::ReadAgain(full));

    let mut next = waiting(Why::Damaged);
    let (begun, told, full) = starts(&mut next);
    let is = Told::Unusable(full, Refused::Damaged);
    assert!(told.contains(&is), "{told:?}");
    assert_eq!(begun.due(), None, "nothing is left to look at");
}

/// A storage server that answers each call within its time, but slowly, keeps
/// no directory away, though none can be read in one turn.
#[test]
fn a_large_directory_from_a_slow_store() {
    let (w, mut run) = sampled();
    let d = run.at("d");
    for n in 0..240 {
        let name = format!("{n}");
        run.with().link(d, name.as_bytes(), &object(n)).unwrap();
    }
    let before = dump(&run.tree);
    let calls = {
        let run = Run::new(&w);
        run.plan.calls.get()
    };
    assert!(calls > 70, "{calls}");
    for ms in [800, 3_000, 20_000] {
        let mut run = Run::waiting(&w);
        run.plan.from(0, Happens::Before(ms));
        run.tree.start_waiting(COUNT);
        let mut begun = Start::new(T);
        let mut told = Vec::new();
        for _ in 0..500 {
            let from = w.node.now().max(begun.due().unwrap());
            told.push(piece(&w, &mut begun, &mut run));
            assert!(w.node.now() - from <= CHANGE_MS, "a piece that is too long");
            if matches!(told.last(), Some(Told::Ready { .. })) {
                break;
            }
        }
        told.retain(|t| *t != Told::Nothing);
        assert_eq!(told.len(), 4, "{told:?}");
        assert!(told.contains(&Told::Slow));
        assert_eq!(run.tree.unusable().count(), 0, "{ms}");
        assert_eq!(dump(&run.tree), before, "{ms}");
        // No page twice, but for the call that had no time.
        assert!(run.plan.calls.get() < 2 * calls, "{}", run.plan.calls.get());
        run.plan.end();
        assert_eq!(run.kept.owed().count(), 0);
    }
    run.with().link(d, b"new", &object(5)).unwrap();
}

/// A directory whose first page can't be read counts as the largest, since
/// nobody knows how many pages it has.
#[test]
fn an_unknown_size_is_the_largest() {
    let (w, mut run) = sampled();
    let full = run.at("d/e/full");
    for n in 0..40 {
        let name = format!("{n}");
        run.with().link(full, name.as_bytes(), &object(n)).unwrap();
    }
    let (id, known) = (run.tree.id(full).unwrap(), run.tree.shared_pages());
    assert!(known > 0);
    for why in [Why::Damaged, Why::Failed] {
        let mut run = Run::waiting(&w);
        run.plan.unreadable.borrow_mut().push((id, why));
        run.tree.start_waiting(COUNT);
        until_ready(&w, &mut Start::new(T), &mut run);
        assert_eq!(run.tree.unusable().count(), 1);
        assert_eq!(run.tree.shared_pages(), LARGEST - OWN_PAGES, "{why:?}");
    }
    assert!(LARGEST - OWN_PAGES > known);
}
