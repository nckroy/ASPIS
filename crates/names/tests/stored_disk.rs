// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Stored directories on the store of ADR 0077 and its simulated disk: a
//! crash at every write and flush of every kind of change leaves the old tree
//! or the new one, and so does a read, a write or a flush that fails
//! (ADR 0078, rule 11).
//!
//! `KSCHED_RUNS_SCALE` multiplies the seeded runs.

#[path = "common/volume.rs"]
mod volume;

use std::cell::Cell;

use aspis_call::limits::Timing;
use aspis_names::{
    name::MAX_TARGET,
    start::{Authority, Start, Told},
    stored::{Backing, SLOTS},
    testing::stored::{Dump, agrees, directory, dump, minted, node},
    tree::{Changed, DirId, Found, Refused, Tree, make_root},
};
use aspis_object_id::{Class, Uuid};
use aspis_store::{
    memory::MIN_FRAMES,
    testing::{Loss, Rng, Room, SimDisk, runs},
};
use volume::{BLOCKS, Volume, empty, left};

const ROOT: DirId = DirId::ROOT;
const COUNT: u64 = 5_000;

type Small = Tree<48, 12, 6, 16>;

fn object(n: u64) -> [u8; 32] {
    minted(Class::FILE, n)
}

fn started<const E: usize, const D: usize, const L: usize, const S: usize>(
    v: &mut Volume<'_>,
) -> Box<Tree<E, D, L, S>> {
    let mut t = Box::new(Tree::VACANT);
    t.start_stored(v, COUNT, &node(), &directory(0));
    t
}

/// A change, whose paths all start at `/`.
#[derive(Debug, Clone)]
enum Do {
    Link(String, u64),
    Symbolic(String),
    Variant(String),
    Make(String),
    Unlink(String),
    Remove(String),
    Rename(String, String),
}

impl Do {
    fn split(t: &Small, path: &str) -> Result<(DirId, String), Refused> {
        let (dir, name) = path.rsplit_once('/').unwrap_or(("", path));
        match t.walk(ROOT, dir.as_bytes())?.found {
            Found::Directory(d) => Ok((d, name.into())),
            _ => Err(Refused::Gone),
        }
    }

    fn on(&self, t: &mut Small, b: &mut impl Backing) -> Result<Changed, Refused> {
        if let Do::Rename(from, to) = self {
            return t.with(b).rename(ROOT, from.as_bytes(), to.as_bytes());
        }
        let (Do::Link(p, _)
        | Do::Symbolic(p)
        | Do::Variant(p)
        | Do::Make(p)
        | Do::Unlink(p)
        | Do::Remove(p)
        | Do::Rename(p, _)) = self;
        let (dir, name) = Do::split(t, p)?;
        let (mut t, name) = (t.with(b), name.as_bytes());
        match self {
            Do::Link(_, n) => t.link(dir, name, &object(*n)),
            Do::Symbolic(_) => t.link_symbolic(dir, name, &[b't'; MAX_TARGET]),
            Do::Variant(_) => t.link_variant(dir, name, b"/$(SYSTYPE)/$(ARCH)"),
            Do::Make(_) => t.make_directory(dir, name),
            Do::Unlink(_) => t.unlink(dir, name, false),
            _ => t.unlink(dir, name, true),
        }
    }
}

/// Every kind of change, and what makes it possible. 16 slots are 5 pages, so
/// `/d` grows, and at its last slot purges.
fn script() -> Vec<Do> {
    let s = String::from;
    let mut all = vec![
        Do::Make(s("d")),
        Do::Link(s("d/f"), 1),
        Do::Symbolic(s("d/s")),
        Do::Variant(s("d/v")),
        Do::Make(s("d/e")),
        Do::Link(s("d/e/x"), 2),
        Do::Rename(s("d/f"), s("d/g")),
        Do::Rename(s("d/g"), s("d/f")),
        Do::Rename(s("d/f"), s("d/e/f")),
        Do::Rename(s("d/e"), s("e")),
        Do::Rename(s("e"), s("top")),
        Do::Unlink(s("d/s")),
        Do::Unlink(s("top/f")),
        Do::Make(s("top/empty")),
        Do::Remove(s("top/empty")),
        Do::Make(s("top/empty")),
    ];
    all.extend((0..14).map(|i| Do::Link(format!("d/n{i}"), i)));
    all
}

/// What a disk went through, with the tree after each change.
struct Run {
    disk: SimDisk,
    /// When the commit began and returned, and the tree after it.
    after: Vec<(usize, usize, Dump)>,
}

/// Makes these changes on a new volume. The journal starts after `start` of
/// them.
fn run(room: &mut Room, start: usize, changes: &[Do]) -> Run {
    let mut disk = empty(room);
    let mut after = Vec::new();
    {
        let mut v = Volume::mount(&mut disk, room, 100);
        make_root(&mut v, &directory(0)).unwrap();
        let mut t: Box<Small> = started(&mut v);
        for (i, c) in changes.iter().enumerate() {
            if i == start {
                v.disk().settle();
                after.push((0, 0, dump(&t)));
            }
            v.commits.clear();
            let before = dump(&t);
            let r = c.on(&mut t, &mut v);
            assert_eq!(v.commits.len(), usize::from(r.is_ok()), "{c:?}: {r:?}");
            match v.commits.first() {
                Some(&(begun, returned)) if i >= start => {
                    after.push((begun, returned, dump(&t)));
                }
                Some(_) => {}
                None => assert_eq!(dump(&t), before),
            }
        }
        assert!(!v.offline());
    }
    Run { disk, after }
}

impl Run {
    /// Mounts what every crash can leave, and reads the tree. It has to be
    /// the last one whose commit had returned, or that of the commit under
    /// way. How many crashes there were, and how many had the latter.
    fn crash_everywhere(&self, room: &mut Room, losses: &[Loss]) -> (usize, usize) {
        let (mut crashes, mut under_way) = (0, 0);
        let mut points = self.disk.crashes();
        // It ends: each turn goes on to the journal's next event.
        loop {
            let point = points.point();
            let returned = self.after.iter().rposition(|a| a.1 <= point).unwrap();
            let next = self.after.get(returned + 1).filter(|a| a.0 < point);
            for loss in losses {
                let mut disk = left(points.image(*loss));
                let mut v = Volume::mount(&mut disk, room, 1_000);
                let read = dump(&*started::<48, 12, 6, 16>(&mut v));
                crashes += 1;
                let old = agrees(&self.after[returned].2, &read);
                if let Err(e) = old {
                    let new = next.map(|n| agrees(&n.2, &read));
                    assert_eq!(new, Some(Ok(())), "{point}, {loss:?}: {e}");
                    under_way += 1;
                }
                // Neither tree has a directory that can't be used.
                assert!(read.values().all(Result::is_ok));
            }
            if !points.advance() {
                return (crashes, under_way);
            }
        }
    }
}

const LOSSES: [Loss; 4] = [Loss::All, Loss::None, Loss::AllButLast, Loss::Random(1)];

#[test]
fn a_crash_at_any_write_of_every_kind_of_change() {
    let mut room = Room::new(BLOCKS, MIN_FRAMES);
    let run = run(&mut room, 0, &script());
    assert_eq!(run.after.len(), script().len() + 1, "one was refused");
    let events = run.disk.events();
    let (crashes, under_way) = run.crash_everywhere(&mut room, &LOSSES);
    assert_eq!(crashes, 4 * (events + 1));
    assert!(under_way > 20, "{under_way} of {crashes}");
}

const NAMES: [&str; 5] = ["a", "b", "c", "d", "ee"];

/// A change of names from a few, one in three of them below another.
fn any(rng: &mut Rng) -> Do {
    let mut path = || {
        let mut p = String::new();
        for _ in 0..rng.below(3) {
            p.push_str(NAMES[rng.below(5) as usize]);
            p.push('/');
        }
        p + NAMES[rng.below(5) as usize]
    };
    let (p, to) = (path(), path());
    match rng.below(12) {
        0..=2 => Do::Make(p),
        3 | 4 => Do::Link(p, rng.below(100)),
        5 => Do::Symbolic(p),
        6 => Do::Variant(p),
        7 => Do::Unlink(p),
        8 => Do::Remove(p),
        _ => Do::Rename(p, to),
    }
}

#[test]
fn a_crash_at_any_write_of_seeded_changes() {
    let mut room = Room::new(BLOCKS, MIN_FRAMES);
    let (mut commits, mut under_way) = (0, 0);
    for seed in 0..runs(4) {
        let mut rng = Rng::new(seed);
        let changes: Vec<Do> = (0..200).map(|_| any(&mut rng)).collect();
        let run = run(&mut room, 60, &changes);
        commits += run.after.len() - 1;
        let losses = [Loss::None, Loss::Random(seed), Loss::Random(seed + 1_000)];
        under_way += run.crash_everywhere(&mut room, &losses).1;
    }
    assert!(commits > 40 && under_way > 15, "{commits}, {under_way}");
}

/// Each read, write and flush of each change fails, once or from then on.
///
/// - The tree is as it was, or the directories of the change can't be used.
/// - A mount then finds the old tree or the new one.
#[test]
fn a_disk_that_fails() {
    let mut room = Room::new(BLOCKS, MIN_FRAMES);
    let mut twin = Room::new(BLOCKS, MIN_FRAMES);
    let changes = script();
    let (mut unknown, mut refused, mut made) = (0, 0, [0; 2]);
    // The first of each kind, by its place in the script.
    for i in [1, 2, 4, 6, 8, 9, 11, 14, 29] {
        let start = run(&mut room, i, &changes[..=i]);
        let (before, after) = (&start.after[0].2, &start.after[1].2);
        let image = start.disk.crash(0, Loss::All);
        // How many calls the change has.
        let calls = {
            let mut disk = left(image.clone());
            let mut v = Volume::mount(&mut disk, &mut room, 500);
            let mut t: Box<Small> = started(&mut v);
            let from = v.disk().calls();
            changes[i].on(&mut t, &mut v).unwrap();
            let to = v.disk().calls();
            [to.0 - from.0, to.1 - from.1, to.2 - from.2]
        };
        assert!(calls[1] > 0 && calls[2] > 0, "{:?}: {calls:?}", changes[i]);
        for (which, count) in calls.into_iter().enumerate() {
            for (n, lasts) in (0..count).flat_map(|n| [(n, false), (n, true)]) {
                let what = format!("{:?}: {which} {n} {lasts}", changes[i]);
                let mut disk = left(image.clone());
                let result;
                {
                    let mut v = Volume::mount(&mut disk, &mut room, 500);
                    let mut t: Box<Small> = started(&mut v);
                    match which {
                        0 => v.disk().fail_read(n, lasts),
                        1 => v.disk().fail_write(n, lasts),
                        _ => v.disk().fail_flush(n, lasts),
                    }
                    result = changes[i].on(&mut t, &mut v);
                    v.disk().mend();
                    let broken: Vec<_> = t.unusable().collect();
                    match result {
                        // The commit was done, and what failed came after.
                        Ok(_) => assert!(broken.is_empty(), "{what}"),
                        Err(e) => {
                            assert_eq!(e, Refused::StorageFailed, "{what}");
                            refused += 1;
                            unknown += usize::from(!broken.is_empty());
                            if broken.is_empty() {
                                assert_eq!(dump(&t), *before, "{what}");
                            }
                            if !v.offline() {
                                assert!(broken.is_empty(), "{what}");
                                changes[i].on(&mut t, &mut v).unwrap();
                            }
                        }
                    }
                }
                let retried = result.is_err();
                for loss in LOSSES {
                    let mut disk = left(disk.crash(disk.events(), loss));
                    let mut v = Volume::mount(&mut disk, &mut twin, 1_000);
                    let read = dump(&*started::<48, 12, 6, 16>(&mut v));
                    // The new directory's ID is another one now.
                    let is = |d: &Dump| {
                        d.keys().eq(read.keys())
                            && d.iter().all(|(k, l)| {
                                let (l, r) = (l.as_ref().unwrap(), read[k].as_ref().unwrap());
                                l.last == r.last && l.members.keys().eq(r.members.keys())
                            })
                    };
                    let new = is(after);
                    assert!(new || (retried && is(before)), "{what}, {loss:?}");
                    made[usize::from(new)] += 1;
                }
            }
        }
    }
    println!("{refused} refused, {unknown} of them unknown, then {made:?}");
    assert!(unknown > 10 && refused > unknown && made[0] > 10 && made[1] > 10);
}

/// A crash while a directory of 256 slots gives up its oldest tombstone.
#[test]
fn a_crash_at_the_last_slot() {
    let mut room = Room::new(BLOCKS, MIN_FRAMES);
    let mut disk = empty(&mut room);
    let mut dumps = Vec::new();
    let mut commits = Vec::new();
    {
        let mut v = Volume::mount(&mut disk, &mut room, 100);
        make_root(&mut v, &directory(0)).unwrap();
        let mut t: Box<Tree> = started(&mut v);
        let name = |i: usize| format!("n{i}").into_bytes();
        for i in 0..SLOTS {
            t.with(&mut v).link(ROOT, &name(i), &object(1)).unwrap();
        }
        for i in 0..56 {
            t.with(&mut v).unlink(ROOT, &name(i), false).unwrap();
        }
        v.disk().settle();
        v.commits.clear();
        dumps.push(dump(&t));
        t.with(&mut v).link(ROOT, b"one more", &object(2)).unwrap();
        dumps.push(dump(&t));
        commits.extend(v.commits.first().copied());
    }
    let (begun, returned) = commits[0];
    let mut points = disk.crashes();
    let mut seen = [0; 2];
    loop {
        let point = points.point();
        for loss in LOSSES {
            let mut disk = left(points.image(loss));
            let mut v = Volume::mount(&mut disk, &mut room, 1_000);
            let read = dump(&*started::<512, 64, 64, 256>(&mut v));
            let which = dumps.iter().position(|d| *d == read).expect("neither");
            assert!(which == 1 || point < returned, "it was lost");
            assert!(which == 0 || point > begun, "it was early");
            seen[which] += 1;
        }
        if !points.advance() {
            break;
        }
    }
    assert!(seen[0] > 4 && seen[1] > 4, "{seen:?}");
}

// ---- The first start -----------------------------------------------------------

/// The node's authority, which is there from the start.
struct Known;

impl Authority for Known {
    fn node(&mut self) -> Option<Uuid> {
        Some(node())
    }
}

/// A start in its pieces, to its end: whether it made the root.
fn begin(v: &mut Volume<'_>, t: &mut Small) -> bool {
    let now = Cell::new(0);
    let mut start = Start::new(Timing::at(1_000));
    t.start_waiting(COUNT);
    let mut made = None;
    for _ in 0..40 {
        let Some(due) = start.due() else {
            return made.expect("a root");
        };
        now.set(due.max(now.get()));
        match start.piece(t, v, &mut Known, || now.get()) {
            Told::Made(_) => made = Some(true),
            Told::Found(_) => made = Some(false),
            Told::Nothing | Told::Authority(_) | Told::Ready { .. } => {}
            other => panic!("{other:?}"),
        }
    }
    panic!("a start without an end");
}

/// What a start does on a disk that a crash left, and then a change: the
/// disk with its journal, whether the root was made, and when.
struct First {
    disk: SimDisk,
    made: bool,
    /// When the root's commit returned, and the change's.
    done: [usize; 2],
}

fn first(room: &mut Room, mut disk: SimDisk, next: u64) -> First {
    let made;
    let done;
    {
        let mut v = Volume::mount(&mut disk, room, next);
        v.disk().settle();
        let mut t: Box<Small> = Box::new(Tree::VACANT);
        made = begin(&mut v, &mut t);
        let root = v.disk().events();
        if t.walk(ROOT, b"d").is_err() {
            Do::Make("d".into()).on(&mut t, &mut v).unwrap();
        }
        done = [root, v.disk().events()];
        assert_eq!(dump(&t).len(), 2);
    }
    First { disk, made, done }
}

/// A crash at each operation of a first start, and at each of the start after
/// that. There is never more than one root, one that is there is never made
/// again, and none is empty that had a name.
#[test]
fn a_crash_at_any_write_of_a_first_start() {
    let mut room = Room::new(BLOCKS, MIN_FRAMES);
    let start = {
        let disk = empty(&mut room);
        first(&mut room, disk, 100)
    };
    assert!(start.made);
    let (mut seen, mut again) = ([0; 2], [0; 2]);
    let mut points = start.disk.crashes();
    loop {
        let point = points.point();
        for loss in LOSSES {
            let second = first(&mut room, left(points.image(loss)), 200);
            // One that was acknowledged is found.
            assert!(!second.made || point < start.done[0], "{point} {loss:?}");
            seen[usize::from(second.made)] += 1;
            // Not each of them, since all of them take long.
            if point % 3 != 0 || loss == Loss::AllButLast {
                continue;
            }
            let mut points = second.disk.crashes();
            loop {
                let mut disk = left(points.image(loss));
                let third = {
                    let mut v = Volume::mount(&mut disk, &mut room, 300);
                    let mut t: Box<Small> = Box::new(Tree::VACANT);
                    let made = begin(&mut v, &mut t);
                    let found = t.walk(ROOT, b"d").is_ok();
                    // What was answered is there.
                    assert!(found || points.point() < second.done[1]);
                    made
                };
                assert!(!third || (second.made && points.point() < second.done[0]));
                again[usize::from(third)] += 1;
                if !points.advance() {
                    break;
                }
            }
        }
        if !points.advance() {
            break;
        }
    }
    println!("{seen:?}, then {again:?}");
    assert!(
        seen.iter().chain(&again).all(|n| *n > 5),
        "{seen:?} {again:?}"
    );
}
