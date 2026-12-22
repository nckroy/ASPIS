// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Seeded runs of a small tree against a plain model: a sorted map from
//! whole paths to what is there. Each answer is the model's, a refusal
//! leaves the tables as they were, and after every change each directory has
//! the model's rows, tombstones and floor.
//!
//! The tables are small, so that a run meets every bound: 24 rows, 6
//! directories and 4 links.
//!
//! `KSCHED_RUNS_SCALE` multiplies the runs, as for the other seeded tests.

use std::collections::BTreeMap;

use aspis_manager::feed::MemberKind;
use aspis_names::{
    name::{BadTarget, check_variant_target, is_entry_name, is_symbolic_target, is_walk_path},
    tree::{Changed, DirId, Found, Refused, Tree},
};

const RUNS: u64 = 2_000;
const STEPS: u64 = 300;
const ROWS: usize = 24;
const DIRS: usize = 6;
const LINKS: usize = 4;

type Small = Tree<ROWS, DIRS, LINKS>;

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

fn no_entry(consumed: usize) -> Refused {
    let in_to = false;
    Refused::NoSuchEntry { consumed, in_to }
}

fn no_directory(consumed: usize) -> Refused {
    let in_to = false;
    Refused::NotADirectory { consumed, in_to }
}

/// A path from the root, name by name.
type Path = Vec<Vec<u8>>;

#[derive(Debug, Clone, PartialEq, Eq)]
enum What {
    Object([u8; 32]),
    Directory(DirId),
    Link(MemberKind, Vec<u8>),
}

impl What {
    fn kind(&self) -> MemberKind {
        match self {
            What::Object(_) => MemberKind::OBJECT,
            What::Directory(_) => MemberKind::COLLECTION,
            What::Link(k, _) => *k,
        }
    }

    fn object(&self) -> Option<[u8; 32]> {
        match self {
            What::Object(id) => Some(*id),
            _ => None,
        }
    }
}

/// A row, as a directory's feed shows it.
type Row<'r> = (&'r [u8], Option<[u8; 32]>, MemberKind, u64, bool);

#[derive(Debug)]
struct Model {
    there: BTreeMap<Path, (What, u64)>,
    /// The tombstones, by directory and name.
    gone: BTreeMap<(DirId, Vec<u8>), (What, u64)>,
    floors: BTreeMap<DirId, u64>,
    position: u64,
    purges: u32,
}

impl Model {
    fn new(count: u64) -> Model {
        let count = count.max(1);
        Model {
            there: BTreeMap::new(),
            gone: BTreeMap::new(),
            floors: [(DirId::ROOT, count), (DirId::NETWORK, count)].into(),
            position: count,
            purges: 0,
        }
    }

    fn id(&self, dir: &[Vec<u8>]) -> DirId {
        match self.there.get(dir) {
            None if dir.is_empty() => DirId::ROOT,
            Some((What::Directory(d), _)) => *d,
            other => panic!("{dir:?} is {other:?}"),
        }
    }

    /// The live entries of a directory.
    fn below<'m>(&'m self, dir: &'m Path) -> impl Iterator<Item = (&'m Path, &'m (What, u64))> {
        let of = move |(p, _): &(&Path, _)| p.len() == dir.len() + 1 && p.starts_with(dir);
        self.there.iter().filter(of)
    }

    /// The rows of every directory, in the order of their names.
    fn rows(&self) -> BTreeMap<DirId, Vec<Row<'_>>> {
        let mut all: BTreeMap<DirId, Vec<Row<'_>>> = BTreeMap::new();
        all.insert(DirId::ROOT, Vec::new());
        for (p, (w, at)) in &self.there {
            let (name, dir) = p.split_last().unwrap();
            if let What::Directory(d) = w {
                all.entry(*d).or_default();
            }
            let dir = all.entry(self.id(dir)).or_default();
            dir.push((name, w.object(), w.kind(), *at, false));
        }
        for ((d, name), (w, at)) in &self.gone {
            let dir = all.get_mut(d).expect("a tombstone of no directory");
            dir.push((name, w.object(), w.kind(), *at, true));
        }
        all.values_mut().for_each(|v| v.sort_by_key(|r| r.0));
        all
    }

    /// What a path from a directory leads to, with the octets up to there.
    fn walk(&self, dir: &Path, path: &[u8]) -> Result<(Path, Option<What>, usize), Refused> {
        if !is_walk_path(path) {
            return Err(Refused::InvalidPath);
        }
        let mut at = dir.clone();
        let mut consumed = 0;
        let mut what = None;
        if path.is_empty() {
            return Ok((at, what, consumed));
        }
        for (i, name) in path.split(|c| *c == b'/').enumerate() {
            match what {
                Some(What::Link(..)) => break,
                Some(What::Object(_)) => return Err(no_directory(consumed)),
                _ => {}
            }
            at.push(name.to_vec());
            let Some((w, _)) = self.there.get(&at) else {
                return Err(no_entry(consumed));
            };
            what = Some(w.clone());
            consumed += name.len() + usize::from(i > 0);
        }
        Ok((at, what, consumed))
    }

    fn parent(&self, dir: &Path, path: &[u8]) -> Result<(Path, Vec<u8>), Refused> {
        let mut names: Vec<_> = path.split(|c| *c == b'/').collect();
        let name = names.pop().unwrap().to_vec();
        let (at, what, consumed) = self.walk(dir, &names.join(&b'/'))?;
        match what {
            None | Some(What::Directory(_)) => Ok((at, name)),
            Some(_) => Err(no_directory(consumed)),
        }
    }

    /// Whether there is a row for this name.
    fn room(&self, dir: DirId, name: &[u8]) -> Result<(), Refused> {
        let own = self.gone.contains_key(&(dir, name.to_vec()));
        if own || self.there.len() < ROWS {
            Ok(())
        } else {
            Err(Refused::Full)
        }
    }

    /// Takes a row, and the next position.
    fn take(&mut self, dir: DirId, name: &[u8]) -> u64 {
        let own = self.gone.remove(&(dir, name.to_vec())).is_some();
        if !own && self.there.len() + self.gone.len() == ROWS {
            let oldest = self.gone.iter().min_by_key(|(_, (_, at))| *at);
            let (key, (_, at)) = oldest.map(|(k, w)| (k.clone(), w.clone())).unwrap();
            self.gone.remove(&key);
            let floor = self.floors.get_mut(&key.0).unwrap();
            *floor = at.max(*floor);
            self.purges += 1;
        }
        self.position += 1;
        self.position
    }

    fn directories(&self) -> usize {
        self.floors.len()
    }

    fn links(&self) -> usize {
        let link = |(w, _): &&(What, u64)| matches!(w, What::Link(..));
        self.there.values().filter(link).count()
    }

    /// Whether a new entry may be made.
    fn may_make(&self, dir: &Path, name: &[u8], what: &New) -> Result<(), Refused> {
        match what {
            New::Link(MemberKind::SYMBOLIC_LINK, t) if !is_symbolic_target(t) => {
                return Err(Refused::InvalidPath);
            }
            New::Link(MemberKind::VARIANT_LINK, t) => {
                check_variant_target(t).map_err(|e| match e {
                    BadTarget::Form => Refused::InvalidPath,
                    BadTarget::Variable => Refused::UnknownVariable,
                })?;
            }
            _ => {}
        }
        if !is_entry_name(name) {
            return Err(Refused::InvalidPath);
        }
        let mut at = dir.clone();
        at.push(name.to_vec());
        if self.there.contains_key(&at) {
            return Err(Refused::EntryExists);
        }
        match what {
            New::Link(..) if self.links() == LINKS => Err(Refused::Limit { maximum: LINKS }),
            New::Directory if self.directories() == DIRS => Err(Refused::Limit { maximum: DIRS }),
            _ => self.room(self.id(dir), name),
        }
    }

    fn may_unlink(&self, dir: &Path, name: &[u8], directory: bool) -> Result<(), Refused> {
        if !is_entry_name(name) {
            return Err(Refused::InvalidPath);
        }
        let mut at = dir.clone();
        at.push(name.to_vec());
        match self.there.get(&at) {
            None => Err(no_entry(0)),
            Some((What::Directory(_), _)) if !directory => Err(Refused::IsADirectory),
            Some((What::Directory(_), _)) if self.below(&at).count() > 0 => Err(Refused::NotEmpty),
            Some((What::Directory(_), _)) => Ok(()),
            Some(_) if directory => Err(no_directory(name.len())),
            Some(_) => Ok(()),
        }
    }

    /// Where a rename goes from and to.
    fn may_rename(&self, dir: &Path, from: &[u8], to: &[u8]) -> Result<(Path, Path), Refused> {
        let good = |p: &[u8]| !p.is_empty() && is_walk_path(p);
        if !good(from) || !good(to) {
            return Err(Refused::InvalidPath);
        }
        let (mut old, name) = self.parent(dir, from)?;
        old.push(name.clone());
        let Some((what, _)) = self.there.get(&old) else {
            let consumed = from.len() - name.len();
            return Err(no_entry(consumed.saturating_sub(1)));
        };
        let (above, name) = self.parent(dir, to).map_err(|e| match e {
            Refused::NoSuchEntry { consumed, .. } => Refused::NoSuchEntry {
                consumed,
                in_to: true,
            },
            Refused::NotADirectory { consumed, .. } => Refused::NotADirectory {
                consumed,
                in_to: true,
            },
            other => other,
        })?;
        if matches!(what, What::Directory(_)) && above.starts_with(&old) {
            return Err(Refused::InsideItself);
        }
        let mut new = above.clone();
        new.push(name.clone());
        if self.there.contains_key(&new) {
            return Err(Refused::EntryExists);
        }
        self.room(self.id(&above), &name)?;
        Ok((old, new))
    }

    fn bury(&mut self, dir: DirId, name: Vec<u8>, what: What) {
        self.position += 1;
        self.gone.insert((dir, name), (what, self.position));
    }

    fn unlink(&mut self, dir: &Path, name: &[u8]) -> Vec<DirId> {
        let mut at = dir.clone();
        at.push(name.to_vec());
        let id = self.id(dir);
        let (what, _) = self.there.remove(&at).unwrap();
        self.bury(id, name.to_vec(), what.clone());
        let mut touched = vec![id];
        if let What::Directory(d) = what {
            self.gone.retain(|(of, _), _| *of != d);
            self.floors.remove(&d);
            touched.push(d);
        }
        touched
    }

    fn rename(&mut self, old: &Path, new: &Path) -> Vec<DirId> {
        let split = |p: &Path| {
            let (name, dir) = p.split_last().unwrap();
            (dir.to_vec(), name.clone())
        };
        let ((from, name), (to, as_)) = (split(old), split(new));
        let (from, to) = (self.id(&from), self.id(&to));
        let position = self.take(to, &as_);
        let what = self.there[old].0.clone();
        // Everything below it has another path from now on.
        let moves = self.there.keys().filter(|p| p.starts_with(old));
        let moves: Vec<_> = moves.cloned().collect();
        for p in moves {
            let e = self.there.remove(&p).unwrap();
            let mut q = new.clone();
            q.extend(p[old.len()..].iter().cloned());
            self.there.insert(q, e);
        }
        self.there.get_mut(new).unwrap().1 = position;
        self.bury(from, name, what);
        vec![from, to]
    }
}

/// What a new entry is to be.
#[derive(Debug)]
enum New {
    Object([u8; 32]),
    Directory,
    Link(MemberKind, Vec<u8>),
}

const NAMES: [&str; 7] = ["a", "b", "c", "dd", "e", "f.g", "h"];
const TARGETS: [&str; 6] = ["", "/x", "$(ARCH)/x", "$(HOME)", "$x", "../y"];

struct World {
    rng: Rng,
    tree: Box<Small>,
    /// A tree that does only what the model allows. So as long as the two
    /// are equal, what was refused changed nothing.
    twin: Box<Small>,
    model: Model,
    /// Every directory there ever was, and isn't any more.
    past: Vec<DirId>,
    /// How often each answer came.
    seen: BTreeMap<String, u32>,
}

impl World {
    fn new(seed: u64) -> World {
        let mut rng = Rng(seed);
        let count = rng.below(3) * 1_000;
        let mut trees = [(); 2].map(|()| Box::new(Small::VACANT));
        trees.iter_mut().for_each(|t| t.start(count));
        let [tree, twin] = trees;
        World {
            rng,
            tree,
            twin,
            model: Model::new(count),
            past: Vec::new(),
            seen: BTreeMap::new(),
        }
    }

    fn name(&mut self) -> Vec<u8> {
        match self.rng.below(60) {
            0 => b"..".to_vec(),
            1 => Vec::new(),
            2 => vec![b'n'; 256],
            3 => b"a/b".to_vec(),
            4 => vec![b'n'; 255],
            _ => self.rng.of(&NAMES).as_bytes().to_vec(),
        }
    }

    /// A path of a few names, half the time to something that is there.
    fn path(&mut self, dir: &Path) -> Vec<u8> {
        if self.rng.below(2) == 0 {
            let below = |p: &&Path| p.len() > dir.len() && p.starts_with(dir);
            let all: Vec<_> = self.model.there.keys().filter(below).collect();
            if !all.is_empty() {
                let mut p = self.rng.of(&all)[dir.len()..].to_vec();
                if self.rng.below(3) == 0 {
                    p.push(self.name());
                }
                return p.join(&b'/');
            }
        }
        let n = self.rng.below(4);
        let names: Vec<_> = (0..n).map(|_| self.name()).collect();
        names.join(&b'/')
    }

    fn dirs(&self) -> Vec<Path> {
        let is =
            |(p, (w, _)): (&Path, &(What, u64))| matches!(w, What::Directory(_)).then(|| p.clone());
        let below = self.model.there.iter().filter_map(is);
        core::iter::once(Path::new()).chain(below).collect()
    }

    fn count(&mut self, e: &Refused) {
        let name = format!("{e:?}");
        let name = name.split([' ', '{']).next().unwrap().to_owned();
        let name = match e {
            Refused::NoSuchEntry { in_to: true, .. }
            | Refused::NotADirectory { in_to: true, .. } => format!("{name} in to"),
            _ => name,
        };
        let name = match e {
            Refused::Limit { maximum } => format!("{name}{maximum}"),
            _ => name,
        };
        *self.seen.entry(name).or_default() += 1;
    }

    /// Does a change to the tree. It must come out as the model says, and
    /// then the twin does it too. True when it was made.
    fn change(
        &mut self,
        want: Result<(), Refused>,
        f: impl Fn(&mut Small) -> Result<Changed, Refused>,
    ) -> Option<Vec<DirId>> {
        let got = f(&mut self.tree);
        assert_eq!(got.map(|_| ()), want);
        match got {
            Ok(c) => {
                assert_eq!(f(&mut self.twin), Ok(c));
                Some(c.iter().collect())
            }
            Err(e) => {
                self.count(&e);
                None
            }
        }
    }

    fn step(&mut self, growing: bool) {
        // A directory that is gone answers nothing, whoever has its row.
        if !self.past.is_empty() && self.rng.below(20) == 0 {
            let d = *self.rng.of(&self.past);
            let name = self.name();
            assert_eq!(self.tree.walk(d, &name), Err(Refused::Gone));
            assert_eq!(self.tree.make_directory(d, &name), Err(Refused::Gone));
            assert_eq!(self.tree.unlink(d, &name, true), Err(Refused::Gone));
            assert!(self.tree.feed(d).is_none());
            self.count(&Refused::Gone);
            return;
        }
        let dirs = self.dirs();
        let dir = self.rng.of(&dirs).clone();
        let id = self.model.id(&dir);
        match self.rng.below(if growing { 14 } else { 20 }) {
            0 | 1 => self.walk(&dir, id),
            2..=10 => self.make(&dir, id),
            11..=13 => {
                let (from, to) = (self.path(&dir), self.path(&dir));
                let ends = self.model.may_rename(&dir, &from, &to);
                let want = ends.as_ref().map(|_| ()).map_err(|e| *e);
                let did = self.change(want, |t| t.rename(id, &from, &to));
                if let (Some(touched), Ok((old, new))) = (did, ends) {
                    assert_eq!(self.model.rename(&old, &new), touched);
                }
            }
            _ => {
                let name = self.name();
                let mut at = dir.clone();
                at.push(name.clone());
                let is = self.model.there.get(&at);
                let is = matches!(is, Some((What::Directory(_), _)));
                let directory = is ^ (self.rng.below(6) == 0);
                let want = self.model.may_unlink(&dir, &name, directory);
                if let Some(touched) = self.change(want, |t| t.unlink(id, &name, directory)) {
                    assert_eq!(self.model.unlink(&dir, &name), touched);
                    self.past.extend(touched.get(1));
                }
            }
        }
    }

    fn walk(&mut self, dir: &Path, id: DirId) {
        let path = self.path(dir);
        let want = self.model.walk(dir, &path);
        let got = self.tree.walk(id, &path);
        let got = match &got {
            Ok(w) => {
                let what = match w.found {
                    Found::Directory(d) => What::Directory(d),
                    Found::Object(id) => What::Object(*id),
                    Found::Link { kind, target } => What::Link(kind, target.to_vec()),
                };
                Ok((what, w.consumed))
            }
            Err(e) => Err(*e),
        };
        let want = want.map(|(_, w, n)| (w.unwrap_or(What::Directory(id)), n));
        assert_eq!(got, want, "{path:?}");
        if let Err(e) = got {
            self.count(&e);
        }
    }

    fn make(&mut self, dir: &Path, id: DirId) {
        let name = self.name();
        let new = match self.rng.below(8) {
            0 | 1 => New::Directory,
            2 => New::Link(MemberKind::SYMBOLIC_LINK, self.target()),
            3 => New::Link(MemberKind::VARIANT_LINK, self.target()),
            // Its last octet is its class, which isn't a directory's.
            n => New::Object([n as u8; 32]),
        };
        let want = self.model.may_make(dir, &name, &new);
        let did = self.change(want, |t| match &new {
            New::Object(o) => t.link(id, &name, o),
            New::Directory => t.make_directory(id, &name),
            New::Link(MemberKind::SYMBOLIC_LINK, target) => t.link_symbolic(id, &name, target),
            New::Link(_, target) => t.link_variant(id, &name, target),
        });
        let Some(touched) = did else {
            return;
        };
        assert_eq!(touched, [id]);
        let position = self.model.take(id, &name);
        let what = match new {
            New::Object(o) => What::Object(o),
            New::Link(kind, target) => What::Link(kind, target),
            New::Directory => {
                let Found::Directory(d) = self.tree.walk(id, &name).unwrap().found else {
                    panic!("no directory");
                };
                assert!(!self.past.contains(&d), "a number came back");
                assert_eq!(self.model.floors.insert(d, position), None);
                What::Directory(d)
            }
        };
        let mut at = dir.clone();
        at.push(name);
        self.model.there.insert(at, (what, position));
    }

    fn target(&mut self) -> Vec<u8> {
        self.rng.of(&TARGETS).as_bytes().to_vec()
    }

    /// After a change, each directory is looked at. After anything else, the
    /// tree is what it was.
    fn check(&self, changed: bool) {
        assert!(
            *self.tree == *self.twin,
            "what was refused changed something"
        );
        if !changed {
            return;
        }
        let rows = self.model.rows();
        assert_eq!(rows.len() + 1, self.model.directories());
        for dir in self.dirs() {
            let id = self.model.id(&dir);
            let want = &rows[&id];
            let (rows, history) = self.tree.feed(id).unwrap();
            let mut got: Vec<Row<'_>> = rows
                .map(|r| (r.key, r.object, r.kind, r.position, r.gone))
                .collect();
            got.sort_by_key(|r| r.0);
            assert_eq!(got, *want, "{dir:?}");
            let floor = self.model.floors[&id];
            assert_eq!(history.floor(), floor);
            // A purge raises the floor to a change that has no row now.
            let last = want.iter().map(|r| r.3).fold(floor, u64::max);
            assert_eq!(history.last(), last);
            let live = want.iter().filter(|r| !r.4).count();
            assert_eq!(self.tree.len(id), Some(live as u32));
            let above = (0..dir.len()).rev().map(|n| self.model.id(&dir[..n]));
            assert!(self.tree.ancestors(id).eq(above));
        }
    }
}

#[test]
fn the_tree_is_a_map_of_paths() {
    let mut seen: BTreeMap<String, u32> = BTreeMap::new();
    let mut purges = 0;
    for seed in 0..runs(RUNS) {
        let mut w = World::new(seed);
        for step in 0..STEPS {
            // It fills, then empties, and so on.
            let before = w.model.position;
            w.step(step / 50 % 2 == 0);
            w.check(w.model.position != before);
        }
        purges += w.model.purges;
        for (k, n) in w.seen {
            *seen.entry(k).or_default() += n;
        }
    }
    println!("{seen:?}, {purges} purges");
    assert!(purges > 1_000);
    for name in [
        "Gone",
        "NoSuchEntry",
        "NoSuchEntry in to",
        "NotADirectory",
        "NotADirectory in to",
        "InvalidPath",
        "EntryExists",
        "NotEmpty",
        "IsADirectory",
        "Full",
        "InsideItself",
        "UnknownVariable",
        "Limit4",
        "Limit6",
    ] {
        assert!(seen.get(name).is_some_and(|n| *n > 100), "{name}: {seen:?}");
    }
}
