// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Seeded runs of a small stored tree against a plain model, with restarts
//! and a store that fails (ADR 0078, rule 11).
//!
//! The model is a sorted map from paths to what is there, and it says what
//! each change does. Readers follow each directory's changes, stop at any
//! time, and go on after a restart from where they were. One that may go on
//! then knows all there is, and one that may not is told.
//!
//! `random` has the paths' and the refusals' finer points: a stored tree
//! takes them from the same code.
//!
//! A second test has scripts, as the fuzz target `names-stored` has. There
//! the tree goes on after a commit of which nobody knows whether it was made,
//! where the model starts it again, and some stores have more than it holds.
//! It starts again at any time, also on a store that was damaged at rest.
//!
//! `KSCHED_RUNS_SCALE` multiplies the runs, as for the other seeded tests.

use std::collections::BTreeMap;

use aspis_interfaces::aspis::directory::record::v1::types::Target;
use aspis_manager::feed::{MemberKind, start};
use aspis_names::{
    testing::stored::{
        Fault, Memory, Script, agrees, directory, dump, entry, minted, node, read_again, written,
    },
    tree::{DirId, Found, Refused, Tree, make_root},
};
use aspis_object_id::Class;

const RUNS: u64 = 300;
const STEPS: u64 = 250;
const ROWS: usize = 24;
const DIRS: usize = 6;
const LINKS: usize = 4;
/// Fewer than there are rows, so that both run out.
const HERE: usize = 8;
const ROOT: DirId = DirId::ROOT;

type Small = Tree<ROWS, DIRS, LINKS, HERE>;
type Id = [u8; 32];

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

    fn of<'x, T>(&mut self, v: &'x [T]) -> &'x T {
        &v[self.below(v.len() as u64) as usize]
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum What {
    Object(Id),
    Directory(Id),
    Link(MemberKind, Vec<u8>),
}

/// What is there, by its path, name by name.
type There = BTreeMap<Vec<&'static str>, What>;

const NAMES: [&str; 12] = ["a", "b", "c", "d", "e", "f", "g", "h", "i", "j", "k", "l"];

#[derive(Debug, Clone)]
enum Do {
    Link(Id),
    To(MemberKind, &'static [u8]),
    Make,
    Unlink(bool),
    /// To a name in this directory.
    Rename(Vec<&'static str>, &'static str),
}

/// What a reader knows of a directory.
#[derive(Debug, Default, Clone)]
struct Reader {
    of: Id,
    after: u64,
    knows: BTreeMap<Vec<u8>, (u8, Option<Id>)>,
}

/// What a tree says of the paths in the model's order.
fn paths(t: &Small) -> There {
    let mut all = There::new();
    let mut left = vec![(Vec::new(), ROOT)];
    while let Some((path, d)) = left.pop() {
        assert!(all.len() <= ROWS);
        let Some((rows, _)) = t.feed(d) else { continue };
        for r in rows.filter(|r| !r.gone) {
            let name = NAMES.iter().find(|n| n.as_bytes() == r.key).unwrap();
            let mut at = path.clone();
            at.push(*name);
            let what = match t.walk(d, r.key).unwrap().found {
                Found::Object(id) => What::Object(*id),
                Found::Link { kind, target } => What::Link(kind, target.to_vec()),
                Found::Directory(d) => {
                    left.push((at.clone(), d));
                    What::Directory(t.id(d).unwrap())
                }
            };
            all.insert(at, what);
        }
    }
    all
}

fn of(t: &Small, path: &[&str]) -> DirId {
    match t.walk(ROOT, path.join("/").as_bytes()).unwrap().found {
        Found::Directory(d) => d,
        other => panic!("{path:?}: {other:?}"),
    }
}

struct World {
    rng: Rng,
    store: Memory,
    tree: Box<Small>,
    there: There,
    readers: Vec<Reader>,
    seen: BTreeMap<String, u32>,
}

impl World {
    fn new(seed: u64) -> World {
        let mut store = Memory::new();
        make_root(&mut store, &directory(0)).unwrap();
        let mut w = World {
            rng: Rng(seed),
            store,
            tree: Box::new(Tree::VACANT),
            there: There::new(),
            readers: Vec::new(),
            seen: BTreeMap::new(),
        };
        w.start();
        w
    }

    fn start(&mut self) {
        // The clock may say anything after a restart.
        let count = self.rng.below(2_000);
        self.tree
            .start_stored(&mut self.store, count, &node(), &directory(0));
        assert_eq!(self.tree.unusable().count(), 0);
        assert_eq!(paths(&self.tree), self.there);
    }

    fn saw(&mut self, what: impl Into<String>) {
        *self.seen.entry(what.into()).or_default() += 1;
    }

    fn directories(&self) -> Vec<Vec<&'static str>> {
        let is = |(p, w): (&Vec<&'static str>, &What)| match w {
            What::Directory(_) => Some(p.clone()),
            _ => None,
        };
        let below = self.there.iter().filter_map(is);
        core::iter::once(Vec::new()).chain(below).collect()
    }

    fn children(there: &There, dir: &[&str]) -> usize {
        let is = |p: &&Vec<&str>| p.len() == dir.len() + 1 && p.starts_with(dir);
        there.keys().filter(is).count()
    }

    /// Whether an entry of this name may be made in a directory: none has it,
    /// and there is a row and a slot, if tombstones give theirs.
    fn room(&self, dir: &[&'static str], name: &'static str) -> Result<(), Refused> {
        let mut at = dir.to_vec();
        at.push(name);
        if self.there.contains_key(&at) {
            return Err(Refused::EntryExists);
        }
        let (mut rows, _) = self.tree.feed(of(&self.tree, dir)).unwrap();
        let own = rows.any(|r| r.key == name.as_bytes());
        let full = self.there.len() == ROWS || Self::children(&self.there, dir) == HERE;
        if full && !own {
            return Err(Refused::Full);
        }
        Ok(())
    }

    /// What a change does to the model.
    fn expect(&self, dir: &[&'static str], name: &'static str, c: &Do) -> Result<There, Refused> {
        let mut there = self.there.clone();
        let mut at = dir.to_vec();
        at.push(name);
        let consumed = 0;
        let in_to = false;
        match c {
            Do::Link(id) => {
                self.room(dir, name)?;
                there.insert(at, What::Object(*id));
            }
            Do::To(kind, target) => {
                if !there.contains_key(&at) {
                    let link = |w: &&What| matches!(w, What::Link(..));
                    if there.values().filter(link).count() == LINKS {
                        return Err(Refused::Limit { maximum: LINKS });
                    }
                }
                self.room(dir, name)?;
                there.insert(at, What::Link(*kind, target.to_vec()));
            }
            Do::Make => {
                if !there.contains_key(&at) && self.directories().len() + 1 == DIRS {
                    return Err(Refused::Limit { maximum: DIRS });
                }
                self.room(dir, name)?;
                // Its ID is the tree's to say.
                there.insert(at, What::Directory([0; 32]));
            }
            Do::Unlink(directory) => match there.get(&at) {
                None => return Err(Refused::NoSuchEntry { consumed, in_to }),
                Some(What::Directory(_)) if !directory => return Err(Refused::IsADirectory),
                Some(What::Directory(_)) if Self::children(&there, &at) > 0 => {
                    return Err(Refused::NotEmpty);
                }
                Some(What::Directory(_)) => drop(there.remove(&at)),
                Some(_) if *directory => {
                    let consumed = name.len();
                    return Err(Refused::NotADirectory { consumed, in_to });
                }
                Some(_) => drop(there.remove(&at)),
            },
            Do::Rename(to, as_) => {
                let Some(what) = there.get(&at) else {
                    let consumed = dir.join("/").len();
                    return Err(Refused::NoSuchEntry { consumed, in_to });
                };
                if matches!(what, What::Directory(_)) && to.starts_with(&at) {
                    return Err(Refused::InsideItself);
                }
                self.room(to, as_)?;
                let mut new = to.clone();
                new.push(*as_);
                let moves = there.keys().filter(|p| p.starts_with(&at)).cloned();
                for p in moves.collect::<Vec<_>>() {
                    let what = there.remove(&p).unwrap();
                    let p = [&new[..], &p[at.len()..]].concat();
                    there.insert(p, what);
                }
            }
        }
        Ok(there)
    }

    fn change(&mut self) {
        let dirs = self.directories();
        let dir = self.rng.of(&dirs).clone();
        let name = *self.rng.of(&NAMES);
        let c = match self.rng.below(16) {
            0..=2 => Do::Link(minted(Class::FILE, self.rng.below(50))),
            3 => Do::To(MemberKind::SYMBOLIC_LINK, b"../x"),
            4 => Do::To(MemberKind::VARIANT_LINK, b"$(ARCH)"),
            5 | 6 => Do::Make,
            7..=9 => {
                let mut at = dir.clone();
                at.push(name);
                let is = matches!(self.there.get(&at), Some(What::Directory(_)));
                Do::Unlink(is ^ (self.rng.below(8) == 0))
            }
            _ => Do::Rename(self.rng.of(&dirs).clone(), self.rng.of(&NAMES)),
        };
        let want = self.expect(&dir, name, &c);
        let fault = match self.rng.below(40) {
            0 | 1 => Some(Fault::Fails),
            2 => Some(Fault::NoSpace),
            3 => Some(Fault::Stops { made: false }),
            4 => Some(Fault::Stops { made: true }),
            5 => Some(Fault::Unknown { made: false }),
            6 => Some(Fault::Unknown { made: true }),
            _ => None,
        };
        if let Some(f) = fault {
            self.store.faults.after(self.rng.below(9), f);
        }
        let before = dump(&self.tree);
        let d = of(&self.tree, &dir);
        let mut t = self.tree.with(&mut self.store);
        let name = name.as_bytes();
        let got = match &c {
            Do::Link(id) => t.link(d, name, id),
            Do::To(MemberKind::SYMBOLIC_LINK, target) => t.link_symbolic(d, name, target),
            Do::To(_, target) => t.link_variant(d, name, target),
            Do::Make => t.make_directory(d, name),
            Do::Unlink(directory) => t.unlink(d, name, *directory),
            Do::Rename(to, as_) => {
                let path = |dir: &[&str], name: &str| [dir, &[name]].concat().join("/");
                let from = path(&dir, str::from_utf8(name).unwrap());
                t.rename(ROOT, from.as_bytes(), path(to, as_).as_bytes())
            }
        };
        let failed = fault.is_some() && !self.store.faults.end();
        let after = dump(&self.tree);
        let stored: Box<Small> = read_again(&self.store, 0);
        match got {
            Ok(_) => {
                self.saw(format!("{c:?}").split(['(', ' ']).next().unwrap());
                let now = paths(&self.tree);
                let ids = |t: &There| -> Vec<_> {
                    let plain = |w: &What| match w {
                        What::Directory(_) => What::Directory([0; 32]),
                        w => w.clone(),
                    };
                    t.iter().map(|(p, w)| (p.clone(), plain(w))).collect()
                };
                assert_eq!(ids(&now), ids(&want.unwrap()), "{c:?}");
                // No directory has another ID than before.
                for (p, w) in &now {
                    if let (What::Directory(id), false) = (w, matches!(c, Do::Rename(..))) {
                        let was = self.there.get(p);
                        assert!(was.is_none_or(|w| *w == What::Directory(*id)));
                    }
                }
                self.there = now;
            }
            Err(e) if !failed => {
                self.saw(format!("{e:?}").split([' ', '{']).next().unwrap());
                assert_eq!(want.map(drop), Err(e), "{c:?}");
                assert_eq!(after, before);
            }
            Err(e) => {
                assert!([Refused::StorageFailed, Refused::Full].contains(&e));
                if self.tree.unusable().next().is_none() {
                    self.saw("failed");
                    assert_eq!(after, before);
                } else {
                    self.saw("unknown");
                    // The store has the old tree or the new one.
                    let now = paths(&stored);
                    let made = now != self.there;
                    let all = [Fault::Stops { made: true }, Fault::Unknown { made: true }];
                    assert_eq!(made, fault.is_some_and(|f| all.contains(&f)));
                    if made {
                        assert_eq!(now.len(), want.unwrap().len());
                    }
                    self.there = now;
                }
            }
        }
        agrees(&after, &dump(&stored)).unwrap_or_else(|e| panic!("{c:?}, {got:?}: {e}"));
        match fault {
            Some(Fault::Stops { .. }) if failed => {
                self.store.restart();
                self.start();
            }
            // The store goes on, with what it has.
            Some(Fault::Unknown { .. }) if failed => {
                self.store.crash_of_the_manager();
                self.start();
            }
            _ => {}
        }
        self.store.faults.end();
    }

    /// A reader goes on, if it may, and then knows all.
    fn read(&mut self) {
        if self.readers.len() < 8 && self.rng.below(3) == 0 {
            let dirs = self.directories();
            let dir = of(&self.tree, self.rng.of(&dirs));
            self.readers.push(Reader {
                of: self.tree.id(dir).unwrap(),
                ..Reader::default()
            });
        }
        if self.readers.is_empty() {
            return;
        }
        let i = self.rng.below(self.readers.len() as u64) as usize;
        let mut r = self.readers.swap_remove(i);
        let Some(d) = self.tree.find(&r.of) else {
            return self.saw("reader of none");
        };
        let history = *self.tree.feed(d).unwrap().1;
        // 0 is everything there is.
        if r.after > 0 && start(&history, Some(r.after)).is_err() {
            self.saw("reader expired");
            r = Reader {
                of: r.of,
                ..Reader::default()
            };
        } else if r.after > 0 {
            self.saw("reader resumed");
        }
        let (rows, _) = self.tree.feed(d).unwrap();
        let last = history.last();
        for row in rows.filter(|row| row.position > r.after) {
            if row.gone {
                r.knows.remove(row.key);
            } else {
                r.knows.insert(row.key.to_vec(), (row.kind.0, row.object));
            }
        }
        assert!(last >= r.after, "a position went back");
        r.after = last;
        let (rows, _) = self.tree.feed(d).unwrap();
        let live = rows.filter(|r| !r.gone);
        let live: BTreeMap<_, _> = live
            .map(|r| (r.key.to_vec(), (r.kind.0, r.object)))
            .collect();
        assert_eq!(r.knows, live, "a reader missed a change");
        self.readers.push(r);
    }

    fn step(&mut self) {
        match self.rng.below(24) {
            0 => {
                // The manager's end, or the whole node's.
                match self.rng.below(2) {
                    0 => self.store.restart(),
                    _ => self.store.crash_of_the_manager(),
                }
                self.start();
                self.saw("restart");
            }
            1..=5 => self.read(),
            _ => self.change(),
        }
    }
}

#[test]
fn a_stored_tree_is_a_map_of_paths() {
    let mut seen: BTreeMap<String, u32> = BTreeMap::new();
    for seed in 0..runs(RUNS) {
        let mut w = World::new(seed);
        for _ in 0..STEPS {
            w.step();
        }
        for (k, n) in w.seen {
            *seen.entry(k).or_default() += n;
        }
    }
    println!("{seen:?}");
    for k in [
        "Link",
        "To",
        "Make",
        "Unlink",
        "Rename",
        "EntryExists",
        "Full",
        "InsideItself",
        "IsADirectory",
        "Limit",
        "NoSuchEntry",
        "NotADirectory",
        "NotEmpty",
        "failed",
        "unknown",
        "restart",
        "reader expired",
        "reader of none",
        "reader resumed",
    ] {
        assert!(seen.get(k).is_some_and(|n| *n > 5), "{k}: {seen:?}");
    }
}

/// A store of up to four directories, each with some entries of each kind.
/// The next one is in one of those before it.
fn some_store(rng: &mut Rng) -> Script {
    const COUNT: usize = 4;
    let mut rows: [Vec<_>; COUNT] = Default::default();
    let mut above = [None; COUNT];
    let mut position = 10;
    let mut next = |rng: &mut Rng, dir: &mut Vec<_>, target| {
        position += 1 + rng.below(3);
        let Some(name) = NAMES.get(dir.len()) else {
            return false;
        };
        dir.push(entry(name, position, target));
        true
    };
    // An honest one is empty, and what comes later is made in it.
    let more = if rng.below(2) == 0 { 0 } else { 9 };
    let count = if more == 0 { 1 } else { COUNT };
    for (n, above) in above.iter_mut().enumerate().take(count).skip(1) {
        let parent = rng.below(n as u64) as usize;
        let d = Target::Directory(directory(n as u64));
        if next(rng, &mut rows[parent], d) {
            *above = Some(directory(parent as u64));
        }
    }
    for dir in &mut rows {
        for _ in 0..rng.below(1 + more as u64) {
            let target = match rng.below(8) {
                0 => Target::SymbolicLink((&b"../t"[..]).into()),
                // Nothing is stored of it, so it is damaged.
                1 => Target::Directory(directory(10 + rng.below(1_000))),
                n => Target::Object(minted(Class::FILE, n)),
            };
            next(rng, dir, target);
        }
    }
    let all = rows.iter().zip(above).take(count);
    Script {
        objects: all.map(|(r, up)| written(up, 80, 5, r)).collect(),
        changes: Vec::new(),
    }
}

/// [`Script::check`] says what holds of each: what was acknowledged is there
/// at the next start, whatever else the store may have.
#[test]
fn what_is_acknowledged_can_be_read_again() {
    let mut seen: BTreeMap<&str, u32> = BTreeMap::new();
    for seed in 0..runs(1_500) {
        let mut rng = Rng(seed);
        let mut s = some_store(&mut rng);
        let mut hurt = [0; 3];
        // Some mostly remove, which is how a store that is too large gets
        // smaller.
        let what = if seed % 3 == 0 { 5 } else { 4 };
        for _ in 0..40 {
            let often = rng.below(2) == 0;
            let mut c = [(); 4].map(|()| rng.below(256) as u8);
            c[0] = if often { what } else { c[0] & 7 };
            if rng.below(6) == 0 {
                // Most often at the commit, of which nobody then knows.
                c[0] |= 0x10;
                c[3] = (4 + rng.below(2) as u8) << 4 | rng.below(8) as u8;
            }
            match rng.below(16) {
                0 | 1 => c[0] |= 0x20,
                // In an entry, or in the header. Sometimes what was damaged
                // last is whole again.
                2 | 3 => {
                    c[0] |= 0x40;
                    c[3] = rng.below(64) as u8;
                    hurt = [c[1], c[2], c[3]];
                }
                4 => {
                    c[0] |= 0x40;
                    c[1..].copy_from_slice(&hurt);
                }
                _ => {}
            }
            s.changes.push(c);
        }
        let run = std::panic::catch_unwind(|| s.check());
        let kinds = run.unwrap_or_else(|e| {
            eprintln!("seed {seed}: {:?}", s.changes);
            std::panic::resume_unwind(e)
        });
        for k in kinds {
            *seen.entry(k).or_default() += 1;
        }
    }
    println!("{seen:?}");
    for k in [
        "made",
        "damaged",
        "storage-failed",
        "directory-full",
        "limit-reached",
        "started-again",
        "too-large",
    ] {
        assert!(seen.get(k).is_some_and(|n| *n > 50), "{k}: {seen:?}");
    }
}
