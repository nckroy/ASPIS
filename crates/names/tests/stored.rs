// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Stored directories over a store in memory: what is kept, what is read
//! again, what bad pages do, and that a change that fails is no change
//! (ADR 0078, rule 11). `stored_disk` has the real store.

use aspis_interfaces::aspis::directory::record::v1::types::{Entry, Target};
use aspis_manager::feed::{MemberKind, start};
use aspis_names::{
    stored::{IN_PAGE, OWN_PAGES, PAGE, PAGES, SHARED_PAGES, SLOT, SLOTS},
    testing::stored::{
        Fault, Memory, Page, agrees, directory, dump, entry, minted, node, put_entry, put_header,
        read_again, written,
    },
    tree::{Changed, Changes, DirId, Found, Refused, Tree, make_root},
};
use aspis_object_id::{Class, Uuid, well_known};

const ROOT: DirId = DirId::ROOT;
const COUNT: u64 = 5_000;
type Id = [u8; 32];

/// An object that is no directory.
fn object(n: u64) -> Id {
    minted(Class::FILE, n)
}

fn started(m: &mut Memory) -> Box<Tree> {
    let mut t = Box::new(Tree::VACANT);
    t.start_stored(m, COUNT, &node(), &directory(0));
    t
}

/// A store with an empty root, and its tree.
fn fresh() -> (Memory, Box<Tree>) {
    let mut m = Memory::new();
    make_root(&mut m, &directory(0)).unwrap();
    let t = started(&mut m);
    (m, t)
}

fn at<const E: usize, const D: usize, const L: usize, const S: usize>(
    t: &Tree<E, D, L, S>,
    path: &str,
) -> DirId {
    match t.walk(ROOT, path.as_bytes()).unwrap().found {
        Found::Directory(d) => d,
        other => panic!("{path}: {other:?}"),
    }
}

/// A change to a tree.
type Do = fn(&mut Changes<'_, Memory>, [DirId; 2]) -> Result<Changed, Refused>;

/// Each kind of change, from [`sample`], whose directories `/d` and `/d/e`
/// it gets. How many objects its commit has comes with it.
const KINDS: [(&str, usize, Do); 12] = [
    ("link", 1, |t, [d, _]| t.link(d, b"new", &object(9))),
    ("symbolic", 1, |t, [d, _]| {
        t.link_symbolic(d, b"new", b"../x/../y")
    }),
    ("variant", 1, |t, [d, _]| {
        t.link_variant(d, b"new", b"bin.$(ARCH)")
    }),
    ("make", 2, |t, [_, e]| t.make_directory(e, b"new")),
    ("unlink", 1, |t, [d, _]| t.unlink(d, b"f", false)),
    ("unlink-link", 1, |t, [d, _]| t.unlink(d, b"s", false)),
    ("remove", 2, |t, [_, e]| t.unlink(e, b"empty", true)),
    ("rename", 1, |t, [d, _]| t.rename(d, b"f", b"g")),
    ("rename-over-a-tombstone", 1, |t, [d, _]| {
        t.rename(d, b"f", b"was")
    }),
    ("move-an-object", 2, |t, [d, _]| t.rename(d, b"f", b"e/g")),
    ("move-a-directory", 3, |t, _| {
        t.rename(ROOT, b"d/e/full", b"top")
    }),
    ("rename-a-directory", 2, |t, [_, e]| {
        t.rename(e, b"full", b"fuller")
    }),
];

/// `/d` with an object, two links and a tombstone, and `/d/e` with an empty
/// directory and one that has an entry.
fn sample() -> (Memory, Box<Tree>) {
    let (mut m, mut t) = fresh();
    let t_ = &mut t;
    t_.with(&mut m).make_directory(ROOT, b"d").unwrap();
    let d = at(t_, "d");
    t_.with(&mut m).make_directory(d, b"e").unwrap();
    let e = at(t_, "d/e");
    t_.with(&mut m).link(d, b"f", &object(1)).unwrap();
    t_.with(&mut m).link_symbolic(d, b"s", b"f").unwrap();
    t_.with(&mut m)
        .link_variant(d, b"v", b"$(SYSTYPE)/x")
        .unwrap();
    t_.with(&mut m).link(d, b"was", &object(2)).unwrap();
    t_.with(&mut m).unlink(d, b"was", false).unwrap();
    t_.with(&mut m).make_directory(e, b"empty").unwrap();
    t_.with(&mut m).make_directory(e, b"full").unwrap();
    let full = at(t_, "d/e/full");
    t_.with(&mut m).link(full, b"x", &object(3)).unwrap();
    (m, t)
}

fn ends(t: &Tree) -> [DirId; 2] {
    [at(t, "d"), at(t, "d/e")]
}

/// What a store has committed says what the tree does, neither more nor less.
fn same(t: &Tree, m: &Memory) {
    assert_eq!(dump(t), dump::<512, 64, 64, 256>(&read_again(m, COUNT)));
}

#[test]
fn every_kind_of_change_is_there_after_a_restart() {
    for (name, objects, change) in KINDS {
        let (mut m, mut t) = sample();
        same(&t, &m);
        let (before, commits) = (dump(&t), m.faults.commits.get());
        let of = ends(&t);
        change(&mut t.with(&mut m), of).unwrap_or_else(|e| panic!("{name}: {e:?}"));
        assert_ne!(dump(&t), before, "{name}");
        same(&t, &m);
        assert_eq!(m.faults.commits.get(), commits + 1, "{name}: one commit");
        assert!(objects <= 3 && m.uncommitted().is_empty(), "{name}");
        // The tree that was read goes on as the first one would have.
        let mut u = started(&mut m);
        let of = ends(&u);
        let _ = u.with(&mut m).link(of[1], b"more", &object(4)).unwrap();
        same(&u, &m);
    }
}

/// Every call of every kind of change fails, in every way.
///
/// - What surely wasn't done leaves the tree as it was, on the disk too, and
///   the same change then works.
/// - What may have been done breaks the directories of that change, and no
///   other.
#[test]
fn a_change_that_fails_is_no_change() {
    let mut unknown = 0;
    for (name, objects, change) in KINDS {
        let calls = {
            let (mut m, mut t) = sample();
            let (of, before) = (ends(&t), m.faults.calls.get());
            change(&mut t.with(&mut m), of).unwrap();
            m.faults.calls.get() - before
        };
        assert!((2..=11).contains(&calls), "{name}: {calls} calls");
        for call in 0..calls {
            for fault in [
                Fault::Fails,
                Fault::NoSpace,
                Fault::Stops { made: false },
                Fault::Stops { made: true },
            ] {
                let what = format!("{name}, {fault:?} in call {call}");
                let (mut m, mut t) = sample();
                let (of, before) = (ends(&t), dump(&t));
                m.faults.after(call, fault);
                let e = change(&mut t.with(&mut m), of).unwrap_err();
                assert!(!m.faults.end(), "{what}: nothing failed");
                // An ID that couldn't be made is no lack of room.
                let full = fault == Fault::NoSpace && !(name == "make" && call == 0);
                let want = if full {
                    Refused::Full
                } else {
                    Refused::StorageFailed
                };
                assert_eq!(e, want, "{what}");
                let after = dump(&t);
                let commit = call + 1 == calls;
                if let (true, Fault::Stops { made }) = (commit, fault) {
                    unknown += 1;
                    let broken = t.unusable().map(|(d, why)| {
                        assert_eq!(why, Refused::StorageFailed);
                        d
                    });
                    let broken: Vec<_> = broken.collect();
                    // A directory that was to be made isn't there.
                    let most = objects - usize::from(name == "make");
                    assert_eq!(broken.len(), most, "{what}");
                    for d in &broken {
                        let r = t.with(&mut m).link(*d, b"later", &object(5));
                        assert_eq!(r, Err(Refused::StorageFailed), "{what}");
                        assert_eq!(t.walk(*d, b""), Err(Refused::StorageFailed));
                        assert!(t.feed(*d).is_none() && t.len(*d).is_none());
                    }
                    for (path, d) in &before {
                        let now = after.get(path);
                        assert!(
                            now.is_none_or(|n| n == d || *n == Err(Refused::StorageFailed)),
                            "{what}"
                        );
                    }
                    // The next start tells which it was.
                    let u = read_again::<512, 64, 64, 256>(&m, COUNT);
                    assert_eq!(dump(&u) != before, made, "{what}");
                    continue;
                }
                assert_eq!(after, before, "{what}");
                same(&t, &m);
                if let Fault::Stops { .. } = fault {
                    // It can still be read, but takes no change.
                    let r = change(&mut t.with(&mut m), of);
                    assert_eq!(r, Err(Refused::StorageFailed), "{what}");
                    assert_eq!(dump(&t), before, "{what}");
                    continue;
                }
                assert!(m.uncommitted().is_empty(), "{what}");
                change(&mut t.with(&mut m), of).unwrap_or_else(|e| panic!("{what}: {e:?}"));
                same(&t, &m);
            }
        }
    }
    assert_eq!(unknown, 2 * KINDS.len());
}

/// When neither the change nor taking it back works, a later commit might
/// take half of it along. So the directory fails too, and the client is told
/// so, whatever had kept the change from being made.
#[test]
fn what_cannot_be_reverted_fails() {
    for fault in [Fault::Fails, Fault::NoSpace] {
        cannot_be_reverted(fault);
    }
}

fn cannot_be_reverted(fault: Fault) {
    let (mut m, mut t) = sample();
    let [d, e] = ends(&t);
    m.faults.from(1, fault);
    let r = t.with(&mut m).link(d, b"new", &object(9));
    assert_eq!(r, Err(Refused::StorageFailed));
    m.faults.end();
    let broken: Vec<_> = t.unusable().collect();
    assert_eq!(broken, [(d, Refused::StorageFailed)]);
    assert_eq!(m.uncommitted(), [t.id(d).unwrap()]);
    // What is in it, by a session of its own, goes on.
    t.with(&mut m).link(e, b"new", &object(9)).unwrap();
    assert_eq!(t.with(&mut m).unlink(ROOT, b"d", true), r);
    assert_eq!(t.with(&mut m).rename(ROOT, b"d", b"b"), r);
    // A manager that starts again on the same store drops it.
    m.crash_of_the_manager();
    let u = started(&mut m);
    assert_eq!(u.unusable().count(), 0);
    assert!(m.uncommitted().is_empty());
    let d = at(&u, "d");
    assert!(u.walk(d, b"new").is_err());
    assert!(u.walk(d, b"e/new").is_ok());
}

/// When nobody knows whether a commit was made, the disk may have its
/// positions. The store may go on all the same, and no later change gets one
/// of them: a reader who had seen it would never be told of that change.
#[test]
fn a_position_that_may_be_stored_isnt_given_again() {
    for (name, _, change) in KINDS {
        for made in [false, true] {
            let what = format!("{name}, {made}");
            // How many positions this change takes, and which is the last.
            let (mut m, mut t) = sample();
            let of = ends(&t);
            change(&mut t.with(&mut m), of).unwrap();
            let positions = |t: &Tree| {
                let all = dump(t).into_values().filter_map(Result::ok);
                all.map(|d| d.last).max().unwrap()
            };
            let last = positions(&t);

            let (mut m, mut t) = sample();
            let calls = {
                let (mut m, mut t) = sample();
                let from = m.faults.calls.get();
                change(&mut t.with(&mut m), of).unwrap();
                m.faults.calls.get() - from
            };
            assert!(positions(&t) < last, "{what}");
            m.faults.after(calls - 1, Fault::Unknown { made });
            let r = change(&mut t.with(&mut m), of);
            assert_eq!(r, Err(Refused::StorageFailed), "{what}");
            let broken = t.unusable().count();
            assert!(broken > 0, "{what}");
            // `/other` is in none of its directories but the root, which a
            // moved directory goes to. The network root takes no change.
            let other = [ROOT, of[0], of[1]];
            let other = other.into_iter().find(|d| t.check(*d).is_ok()).unwrap();
            t.with(&mut m).link(other, b"other", &object(9)).unwrap();
            let next = t.feed(other).unwrap().1.last();
            assert_eq!(next, last + 1, "{what}");
            // The next start has all of the change or none, and the later
            // one, and goes on above both.
            let u = read_again::<512, 64, 64, 256>(&m, COUNT);
            assert_eq!(u.unusable().count(), 0, "{what}");
            assert_eq!(positions(&u), next, "{what}");
            let (_, whole) = sample();
            let of_change = |d: &Tree| dump(d).values().flatten().any(|d| d.last == last);
            assert!(!of_change(&whole));
            assert_eq!(of_change(&u), made, "{what}");
        }
    }
}

/// A tree of few rows, for what fills it.
type Few = Tree<12, 6, 3, 16>;

fn few(m: &mut Memory) -> Box<Few> {
    let mut t: Box<Few> = Box::new(Tree::VACANT);
    t.start_stored(m, COUNT, &node(), &directory(0));
    t
}

/// Makes entries of one kind until the tree refuses one, and says how many it
/// made and what it said. A name that is there is passed over.
fn fill(t: &mut Few, m: &mut Memory, dir: DirId, kind: usize) -> (usize, Refused) {
    let mut made = 0;
    for n in 0.. {
        match put(t, m, dir, kind, &format!("{kind}{n}")) {
            Ok(()) => made += 1,
            Err(Refused::EntryExists) => {}
            Err(e) => return (made, e),
        }
    }
    unreachable!()
}

/// An object, a link or a directory.
fn put(t: &mut Few, m: &mut Memory, dir: DirId, kind: usize, name: &str) -> Result<(), Refused> {
    let (mut t, name) = (t.with(m), name.as_bytes());
    match kind {
        0 => t.link(dir, name, &ID),
        1 => t.link_symbolic(dir, name, b"x"),
        _ => t.make_directory(dir, name),
    }
    .map(drop)
}

/// What a tree without room for more of each kind says.
const NO_ROOM: [Refused; 3] = [
    Refused::Full,
    Refused::Limit { maximum: 3 },
    Refused::Limit { maximum: 6 },
];

/// When nobody knows whether an entry was made, its rows stay free. Else what
/// others make in the meantime is acknowledged, and the next start finds more
/// than the tables hold: a sound directory is then damaged, with all that is
/// below it.
#[test]
fn an_entry_that_may_be_stored_keeps_its_rows() {
    for (kind, full) in NO_ROOM.into_iter().enumerate() {
        for made in [false, true] {
            let what = format!("kind {kind}, made: {made}");
            let mut m = Memory::new();
            make_root(&mut m, &directory(0)).unwrap();
            let mut t = few(&mut m);
            for name in [b"a", b"b"] {
                t.with(&mut m).make_directory(ROOT, name).unwrap();
            }
            let [a, b] = ["a", "b"].map(|p| at(&t, p));
            // How many fit in all, and in how many calls one is made.
            let (most, calls) = {
                let (mut m, mut t) = (m.clone(), few(&mut m.clone()));
                let from = m.faults.calls.get();
                put(&mut t, &mut m, a, kind, "it").unwrap();
                let calls = m.faults.calls.get() - from;
                (1 + fill(&mut t, &mut m, b, kind).0, calls)
            };
            m.faults.after(calls - 1, Fault::Unknown { made });
            let r = put(&mut t, &mut m, a, kind, "it");
            assert_eq!(r, Err(Refused::StorageFailed), "{what}");
            assert_eq!(t.check(a), Err(Refused::StorageFailed), "{what}");

            let filled = fill(&mut t, &mut m, b, kind);
            assert_eq!(filled, (most - 1, full), "{what}");
            // A rename takes no row more, and a removal gives one.
            let mut c = t.with(&mut m);
            let first = format!("{kind}0");
            c.rename(b, first.as_bytes(), b"new").unwrap();
            c.unlink(b, b"new", kind == 2).unwrap();
            put(&mut t, &mut m, b, kind, "again").unwrap();
            assert_eq!(put(&mut t, &mut m, b, kind, "more"), Err(full), "{what}");

            agrees(&dump(&t), &dump(&read_again::<12, 6, 3, 16>(&m, COUNT))).unwrap();
            m.crash_of_the_manager();
            let mut t = few(&mut m);
            assert_eq!(t.unusable().count(), 0, "{what}");
            let b = at(&t, "b");
            assert_eq!(t.len(b), Some(most as u32 - 1), "{what}");
            // Now it is known.
            let left = fill(&mut t, &mut m, b, kind);
            assert_eq!(left, (usize::from(!made), full), "{what}");
        }
    }
}

/// A directory that couldn't be read has some of the rows at the next start.
/// So nothing new is made meanwhile, but in the place of what goes.
#[test]
fn a_directory_that_wasnt_read_keeps_its_rows() {
    for (kind, full) in NO_ROOM.into_iter().enumerate() {
        let mut m = Memory::new();
        make_root(&mut m, &directory(0)).unwrap();
        let mut t = few(&mut m);
        for name in [b"a", b"b"] {
            t.with(&mut m).make_directory(ROOT, name).unwrap();
        }
        let [a, b] = ["a", "b"].map(|p| at(&t, p));
        put(&mut t, &mut m, b, kind, "was").unwrap();
        fill(&mut t, &mut m, a, kind);
        // Three calls for each directory, and one more for each page of
        // slots. The root has one: these are the first of `/a`.
        m.faults.after(4, Fault::Fails);
        let mut t = few(&mut m);
        assert!(!m.faults.end());
        assert_eq!(t.walk(ROOT, b"a"), Err(Refused::StorageFailed));
        let b = at(&t, "b");
        assert_eq!(put(&mut t, &mut m, b, kind, "new"), Err(full));
        t.with(&mut m).rename(ROOT, b"b/was", b"was").unwrap();
        assert_eq!(put(&mut t, &mut m, b, kind, "new"), Err(full));
        t.with(&mut m).unlink(ROOT, b"was", kind == 2).unwrap();
        put(&mut t, &mut m, b, kind, "new").unwrap();
        assert_eq!(put(&mut t, &mut m, b, kind, "more"), Err(full));
        agrees(&dump(&t), &dump(&read_again::<12, 6, 3, 16>(&m, COUNT))).unwrap();
        assert_eq!(few(&mut m).unusable().count(), 0, "kind {kind}");
    }
}

/// Damage at rest harms the directory that it is in, and no other, at any
/// start after it. Its rows are others' from then on, and a directory that
/// can't be used takes none, however much its record has before it is wrong.
/// So the store never has more than the tables hold.
#[test]
fn a_damaged_directory_leaves_the_others_theirs() {
    for (kind, full) in NO_ROOM.into_iter().enumerate() {
        let mut m = Memory::new();
        make_root(&mut m, &directory(0)).unwrap();
        let mut t = few(&mut m);
        for name in [b"a", b"b"] {
            t.with(&mut m).make_directory(ROOT, name).unwrap();
        }
        let b = at(&t, "b");
        // What is good comes first, and is more than will be free.
        for n in ["0", "1"] {
            put(&mut t, &mut m, b, kind, n).unwrap();
        }
        put(&mut t, &mut m, b, 0, "2").unwrap();
        let id = t.id(b).unwrap();
        let whole = m.get(&id).unwrap();
        let mut bad = whole.clone();
        bad[1][2 * SLOT + 5] ^= 0xff;
        m.set(id, bad);

        let damaged = |t: &Few| {
            let broken: Vec<_> = t.unusable().map(|(d, why)| (t.id(d), why)).collect();
            assert_eq!(broken, [(Some(id), Refused::Damaged)], "kind {kind}");
            assert!(!t.is_too_large(), "kind {kind}");
        };
        let mut t = few(&mut m);
        damaged(&t);
        let a = at(&t, "a");
        assert_eq!(fill(&mut t, &mut m, a, kind).1, full);
        for n in 0..3 {
            let before = dump(&t);
            t = few(&mut m);
            damaged(&t);
            agrees(&before, &dump(&t)).unwrap();
            // Every kind of change is still made.
            let a = at(&t, "a");
            let mut c = t.with(&mut m);
            let gone = if n == 0 {
                format!("{kind}0")
            } else {
                format!("again{}", n - 1)
            };
            c.unlink(a, gone.as_bytes(), kind == 2).unwrap();
            let (from, to) = (["1", "x0", "x1"][n], format!("x{n}"));
            let from = if n == 0 {
                format!("{kind}1")
            } else {
                from.into()
            };
            c.rename(a, from.as_bytes(), to.as_bytes()).unwrap();
            put(&mut t, &mut m, a, kind, &format!("again{n}")).unwrap();
            assert_eq!(put(&mut t, &mut m, a, kind, "more"), Err(full));
        }
    }
}

/// `/y` names the directory of `/z/y`, which only another manager could have
/// written. `/z/y` is the right one. It can't move to where the other is:
/// `/` would have it twice, and be damaged at the next start.
#[test]
fn a_shared_directory_doesnt_move_beside_itself() {
    let mut m = Memory::new();
    let rows = [("y", 7), ("z", 8)].map(|(n, i)| entry(n, 11 + i, Target::Directory(directory(i))));
    m.set(directory(0), written(None, 30, 1, &rows));
    let y = [entry("y", 11, Target::Directory(directory(7)))];
    m.set(directory(8), written(Some(directory(0)), 30, 1, &y));
    m.set(directory(7), written(Some(directory(8)), 30, 1, &[]));
    let mut t = few(&mut m);
    let r = t.with(&mut m).rename(ROOT, b"z/y", b"x");
    assert_eq!(few(&mut m).check(ROOT), Ok(()), "after {r:?}");
    assert_eq!(r, Err(Refused::Damaged));
    // Anywhere else it does.
    t.with(&mut m).rename(ROOT, b"z/y", b"z/x").unwrap();
    agrees(&dump(&t), &dump(&few(&mut m))).unwrap();
}

/// A store whose `/a`, `/b` and `/c` have so many objects, and after them so
/// many directories.
fn three(rows: [(usize, usize); 3]) -> Memory {
    let mut m = Memory::new();
    let top = [("a", 1), ("b", 2), ("c", 3)];
    let top = top.map(|(n, i)| entry(n, 10 + i, Target::Directory(directory(i))));
    m.set(directory(0), written(None, 40, 1, &top));
    for (i, (objects, dirs)) in (1..).zip(rows) {
        let names: Vec<_> = (0..objects + dirs).map(|n| format!("n{n}")).collect();
        let below = |n: usize| directory(i * 10 + n as u64);
        let of = |(n, name): (usize, &'_ String)| Entry {
            name: name.as_bytes().to_vec().leak()[..].into(),
            ..entry(
                "",
                20 + n as u64,
                match n < objects {
                    true => Target::Object(ID),
                    false => Target::Directory(below(n)),
                },
            )
        };
        let rows: Vec<_> = names.iter().enumerate().map(of).collect();
        m.set(directory(i), written(Some(directory(0)), 40, 1, &rows));
        for n in objects..objects + dirs {
            m.set(below(n), written(Some(directory(i)), 40, 1, &[]));
        }
    }
    m
}

/// A store that has more than the tables hold is read, and makes and moves
/// nothing. It gets smaller by each removal that leaves every directory that
/// can be used its rows. Here `/b` finds none. Once `/a`, which is read before
/// it, has less, `/b` would fit, and `/c`, which was sound, would not.
#[test]
fn a_store_that_is_too_large_gets_smaller() {
    type Steps<'s> = &'s [(&'s str, &'s str, bool)];
    let cases: [([(usize, usize); 3], Steps<'_>); 4] = [
        // Of 12 rows the root has 3, and `/b` finds 6 for its 7.
        (
            [(3, 0), (7, 0), (3, 0)],
            &[
                ("a", "n0", false),
                ("c", "n0", true),
                ("a", "n0", false),
                ("c", "n1", true),
                ("c", "n2", true),
                ("a", "n0", true),
            ],
        ),
        // It finds 4 for its 6, so `/a` may have one less before that.
        (
            [(5, 0), (6, 0), (2, 0)],
            &[
                ("a", "n0", true),
                ("a", "n1", false),
                ("c", "n1", true),
                ("a", "n1", false),
                ("c", "n0", true),
                ("a", "n1", true),
            ],
        ),
        // One row for its 2 directories.
        (
            [(0, 0), (0, 2), (0, 1)],
            &[("", "a", false), ("c", "n0", true), ("", "a", true)],
        ),
        // Nobody knows what those have, and `/c` has something.
        (
            [(0, 0), (0, 2), (1, 0)],
            &[("", "a", false), ("c", "n0", true), ("", "a", true)],
        ),
    ];
    for (rows, steps) in cases {
        let mut m = three(rows);
        let mut t = few(&mut m);
        let broken: Vec<_> = t.unusable().map(|(d, why)| (t.id(d), why)).collect();
        assert_eq!(broken, [(Some(directory(2)), Refused::Damaged)], "{rows:?}");
        for (path, name, made) in steps {
            let what = format!("{rows:?}, {path}/{name}");
            assert!(few(&mut m).is_too_large(), "{what}");
            let c = at(&t, "c");
            let (before, commits) = (dump(&t), m.faults.commits.get());
            let mut w = t.with(&mut m);
            for r in [
                w.rename(ROOT, b"c", b"d"),
                w.link(c, b"new", &ID),
                w.link_symbolic(c, b"new", b"x"),
                w.link_variant(c, b"new", b"x"),
                w.make_directory(c, b"new"),
            ] {
                assert_eq!(r, Err(Refused::Full), "{what}");
            }
            let dir = at(&t, path);
            let is = t.walk(dir, name.as_bytes()).unwrap().found;
            let is = matches!(is, Found::Directory(_));
            let r = t.with(&mut m).unlink(dir, name.as_bytes(), is);
            if *made {
                r.unwrap();
            } else {
                assert_eq!(r, Err(Refused::Full), "{what}");
                assert_eq!((dump(&t), m.faults.commits.get()), (before, commits));
            }
            agrees(&dump(&t), &dump(&few(&mut m))).unwrap_or_else(|e| panic!("{what}: {e}"));
        }
        assert!(t.is_too_large(), "until it starts again");
        let mut t = few(&mut m);
        assert_eq!(t.unusable().count(), 0, "{rows:?}");
        let b = at(&t, "b");
        t.with(&mut m).unlink(b, b"n0", rows[1].1 > 0).unwrap();
        t.with(&mut m).link(b, b"new", &ID).unwrap();
    }
}

/// Directories are read in the order of their slots, whichever rows they got.
/// `/a/x` gets the row of the oldest tombstone, which `/d` has, and `/a/y`
/// the next one's, which is before it in the table. Without `/d` it is the
/// other way round. One of the two has no room, and has to stay the same one.
#[test]
fn the_order_of_reading_is_the_records() {
    let mut m = Memory::new();
    let object = |n, p| entry(n, p, Target::Object(ID));
    let below = |n, p, i| entry(n, p, Target::Directory(directory(i)));
    let gone = |n, p| Entry {
        gone: true,
        ..object(n, p)
    };
    let mut top = vec![gone("g", 5), below("d", 10, 1), below("a", 11, 2)];
    top.extend((12..).zip(["o", "p", "q", "r"]).map(|(p, n)| object(n, p)));
    top.extend((20..).zip(["s", "t", "u", "v"]).map(|(p, n)| gone(n, p)));
    m.set(directory(0), written(None, 40, 1, &top));
    let root = Some(directory(0));
    m.set(directory(1), written(root, 40, 1, &[gone("t", 4)]));
    let a = [below("x", 30, 3), below("y", 31, 4)];
    m.set(directory(2), written(root, 40, 1, &a));
    let three = [object("0", 32), object("1", 33), object("2", 34)];
    for i in [3, 4] {
        m.set(directory(i), written(Some(directory(2)), 40, 1, &three));
    }
    // 12 rows: 6 for `/`, 2 for `/a`, and 4 for 2 times 3.
    let start = |m: &mut Memory| {
        let mut t: Box<Tree<12, 8, 3, 16>> = Box::new(Tree::VACANT);
        t.start_stored(m, COUNT, &node(), &directory(0));
        assert!(t.is_too_large());
        assert!(t.walk(ROOT, b"a/x/0").is_ok());
        assert_eq!(t.walk(ROOT, b"a/y"), Err(Refused::Damaged));
        t
    };
    let mut t = start(&mut m);
    t.with(&mut m).unlink(ROOT, b"d", true).unwrap();
    agrees(&dump(&t), &dump(&start(&mut m))).unwrap();
}

/// When nobody knows whether such a removal was made, there is no other until
/// the next start: what it frees may be what was missing.
#[test]
fn a_removal_that_nobody_knows_of_is_the_last() {
    for made in [false, true] {
        let mut m = three([(5, 0), (6, 0), (2, 0)]);
        let mut t = few(&mut m);
        let [a, c] = ["a", "c"].map(|p| at(&t, p));
        let calls = {
            let (mut m, mut t) = (m.clone(), few(&mut m.clone()));
            let from = m.faults.calls.get();
            t.with(&mut m).unlink(a, b"n0", false).unwrap();
            m.faults.calls.get() - from
        };
        m.faults.after(calls - 1, Fault::Unknown { made });
        let r = t.with(&mut m).unlink(a, b"n0", false);
        assert_eq!(r, Err(Refused::StorageFailed));
        assert_eq!(t.with(&mut m).unlink(c, b"n0", false), Err(Refused::Full));
        m.crash_of_the_manager();
        let mut t = few(&mut m);
        let [a, c] = ["a", "c"].map(|p| at(&t, p));
        assert_eq!((t.len(a), t.len(c)), (Some(5 - u32::from(made)), Some(2)));
        let r = t.with(&mut m).unlink(a, b"n1", false).map(drop);
        assert_eq!(r, if made { Err(Refused::Full) } else { Ok(()) });
    }
}

/// A directory that was damaged, and can be read again after others took its
/// rows. Then the store is too large, and gets smaller.
#[test]
fn a_directory_that_comes_back_may_find_no_room() {
    for (kind, full) in NO_ROOM.into_iter().enumerate() {
        let mut m = Memory::new();
        make_root(&mut m, &directory(0)).unwrap();
        let mut t = few(&mut m);
        for name in [b"a", b"b"] {
            t.with(&mut m).make_directory(ROOT, name).unwrap();
        }
        let b = at(&t, "b");
        for n in ["0", "1"] {
            put(&mut t, &mut m, b, kind, n).unwrap();
        }
        let id = t.id(b).unwrap();
        // The start reads `/b` after `/` and `/a`: three calls each, and the
        // one page of slots that `/` has.
        m.faults.after(3 + 1 + 3 + 2, Fault::Damaged);
        let mut t = few(&mut m);
        assert!(!m.faults.end());
        let broken: Vec<_> = t.unusable().map(|(d, why)| (t.id(d), why)).collect();
        assert_eq!(broken, [(Some(id), Refused::Damaged)], "kind {kind}");
        let a = at(&t, "a");
        let (made, e) = fill(&mut t, &mut m, a, kind);
        assert_eq!(e, full);

        let mut t = few(&mut m);
        assert!(t.is_too_large(), "kind {kind}");
        let a = at(&t, "a");
        assert_eq!(t.len(a), Some(made as u32));
        for n in 0..2 {
            let mut c = t.with(&mut m);
            let r = c.link(a, b"new", &ID);
            assert_eq!(r, Err(Refused::Full), "kind {kind}");
            c.unlink(a, format!("{kind}{n}").as_bytes(), kind == 2)
                .unwrap();
            let u = few(&mut m);
            agrees(&dump(&t), &dump(&u)).unwrap();
            assert_eq!(u.is_too_large(), n == 0, "kind {kind}");
        }
        let t = few(&mut m);
        assert_eq!(t.unusable().count(), 0, "kind {kind}");
        assert_eq!(t.len(at(&t, "b")), Some(2));
    }
}

/// Whether a directory is damaged depends on its record, and not on how many
/// rows there are for it. Each page is read once, but where two entries may
/// be the same.
#[test]
fn a_record_is_as_wrong_without_rows() {
    let objects = |all: &[(&'static str, u64)]| -> Vec<Entry<'static>> {
        let of = |(n, p): &(&'static str, u64)| entry(n, *p, Target::Object(ID));
        all.iter().map(of).collect()
    };
    let six = [("a", 10), ("b", 11), ("c", 12), ("d", 13), ("e", 14)];
    let six = |last| [&six[..], &[last]].concat();
    let below = |e: &mut Entry<'_>, n| e.target = Target::Directory(directory(n));
    let sound = objects(&six(("f", 15)));
    let mut children = sound.clone();
    children[4..].iter_mut().for_each(|e| below(e, 9));
    let mut others = sound.clone();
    (8..10).zip(&mut others[4..]).for_each(|(n, e)| below(e, n));
    // The first tombstone gives its row to `d`, before its name comes again.
    let mut was = objects(&[("a", 10), ("b", 11), ("c", 12), ("d", 13), ("a", 14)]);
    was[..2].iter_mut().for_each(|e| e.gone = true);
    let mut bad = written(Some(directory(0)), 40, 5, &sound);
    bad[2][2 * SLOT - 1] = 1;
    let cases = [
        ("sound", written(Some(directory(0)), 40, 5, &sound), true, 3),
        (
            "directories",
            written(Some(directory(0)), 40, 5, &others),
            true,
            3,
        ),
        ("an octet", bad, false, 3),
        (
            "a name twice",
            written(Some(directory(0)), 40, 5, &objects(&six(("e", 15)))),
            false,
            5,
        ),
        (
            "a name twice, once with a row",
            written(Some(directory(0)), 40, 5, &objects(&six(("b", 15)))),
            false,
            5,
        ),
        (
            "a position twice",
            written(Some(directory(0)), 40, 5, &objects(&six(("f", 14)))),
            false,
            3,
        ),
        (
            "a directory twice",
            written(Some(directory(0)), 40, 5, &children),
            false,
            5,
        ),
        (
            "a name that is and was",
            written(Some(directory(0)), 40, 5, &was),
            false,
            5,
        ),
    ];
    for (name, pages, is_sound, reads) in cases {
        let mut m = Memory::new();
        let a = [entry("a", 10, Target::Directory(directory(1)))];
        m.set(directory(0), written(None, 12, 1, &a));
        m.set(directory(1), pages);
        let mut t: Box<Tree<4, 4, 2, 16>> = Box::new(Tree::VACANT);
        t.start_stored(&mut m, COUNT, &node(), &directory(0));
        assert_eq!(t.walk(ROOT, b"a"), Err(Refused::Damaged), "{name}");
        assert_eq!(t.is_too_large(), is_sound, "{name}");
        assert_eq!(m.faults.reads.get(), 2 + reads, "{name}");
        // And with room for all.
        assert_eq!(started(&mut m).walk(ROOT, b"a").is_ok(), is_sound, "{name}");
    }
}

/// A new directory gets an ID of its own, or isn't made.
#[test]
fn an_id_is_checked() {
    let (mut m, mut t) = fresh();
    m.faults.after(0, Fault::Fails);
    let r = t.with(&mut m).make_directory(ROOT, b"a");
    assert_eq!(r, Err(Refused::StorageFailed));
    assert_eq!(t.unusable().count(), 0);
    t.with(&mut m).make_directory(ROOT, b"a").unwrap();
    assert_eq!(t.id(at(&t, "a")), Some(directory(100)));
    // A store that gives one again.
    let mut twice = Memory::new();
    make_root(&mut twice, &directory(100)).unwrap();
    let mut t: Box<Tree> = Box::new(Tree::VACANT);
    t.start_stored(&mut twice, COUNT, &node(), &directory(100));
    let r = t.with(&mut twice).make_directory(ROOT, b"a");
    assert_eq!(r, Err(Refused::StorageFailed));
    assert_eq!(t.len(ROOT), Some(0));
    t.with(&mut twice).make_directory(ROOT, b"a").unwrap();
}

#[test]
fn a_root_is_made_once_and_missed_after() {
    let mut m = Memory::new();
    let t = started(&mut m);
    assert_eq!(t.check(ROOT), Err(Refused::Damaged));
    assert_eq!(t.id(ROOT), Some(directory(0)));
    assert_eq!(m.objects(), 0, "a start makes nothing");
    // The network root is there all the same.
    assert_eq!(
        (t.len(DirId::NETWORK), t.id(DirId::NETWORK)),
        (Some(0), None)
    );
    for (call, fault, e) in [
        (0, Fault::NoSpace, Refused::Full),
        (1, Fault::Fails, Refused::StorageFailed),
        (2, Fault::Fails, Refused::StorageFailed),
    ] {
        m.faults.after(call, fault);
        assert_eq!(make_root(&mut m, &directory(0)), Err(e));
        assert!(m.objects() == 0 && m.uncommitted().is_empty());
    }
    make_root(&mut m, &directory(0)).unwrap();
    assert_eq!(started(&mut m).len(ROOT), Some(0));
    let mut stops = Memory::new();
    stops.faults.after(2, Fault::Stops { made: true });
    let r = make_root(&mut stops, &directory(0));
    assert_eq!(r, Err(Refused::StorageFailed));
}

/// Volatile and stored trees tell their directories' IDs, and a stored one
/// is found by its own.
#[test]
fn a_stored_directory_has_an_id() {
    let own = well_known::root_directory(node()).unwrap().octets();
    let mut v: Box<Tree> = Box::new(Tree::VACANT);
    v.start(COUNT);
    v.make_directory(ROOT, b"a").unwrap();
    assert_eq!((v.id(ROOT), v.id(at(&v, "a"))), (None, None));
    for id in [own, [0; 32], directory(0)] {
        assert_eq!(v.find(&id), None);
    }
    let (_, t) = sample();
    let d = at(&t, "d");
    assert_eq!(t.find(&directory(0)), Some(ROOT));
    assert_eq!(t.find(&own), Some(ROOT));
    assert_eq!(t.find(&t.id(d).unwrap()), Some(d));
    let other = Uuid::from_octets([1; 16]);
    let others = well_known::root_directory(other).map(|r| r.octets());
    for id in [[0; 32], directory(999), others.unwrap_or([9; 32])] {
        assert_eq!(t.find(&id), None);
    }
    // Its row says it too, and so does its tombstone.
    let (mut m, mut t) = sample();
    let [_, e] = ends(&t);
    let gone = t.id(at(&t, "d/e/empty"));
    t.with(&mut m).unlink(e, b"empty", true).unwrap();
    for t in [t, started(&mut m)] {
        let (rows, _) = t.feed(at(&t, "d/e")).unwrap();
        let row = rows.into_iter().find(|r| r.key == b"empty").unwrap();
        assert!(row.gone && row.kind == MemberKind::COLLECTION);
        assert_eq!(row.object, gone);
    }
}

/// KT-11: an ID that means this node's own object, and another one's after
/// the node has a new authority, is never kept: neither at `link` nor when
/// it is read.
#[test]
fn the_nodes_own_names_are_never_stored() {
    let own = [
        well_known::node_object(node()).unwrap().octets(),
        well_known::root_directory(node()).unwrap().octets(),
    ];
    let other = Uuid::v8_from_hash(&[0x24; 16]);
    let others = well_known::node_object(other).unwrap().octets();
    let (mut m, mut t) = sample();
    let before = dump(&t);
    for id in own {
        let r = t.with(&mut m).link(ROOT, b"n", &id);
        assert_eq!(r, Err(Refused::NotStorable));
        assert_eq!(dump(&t), before);
        // Nothing keeps it from a volatile directory, but its class.
        let mut v: Box<Tree> = Box::new(Tree::VACANT);
        v.start(COUNT);
        let r = v.link(ROOT, b"n", &id).map(drop);
        let directory = id == own[1];
        assert_eq!(r.err(), directory.then_some(Refused::IsADirectory));
    }
    t.with(&mut m).link(ROOT, b"n", &others).unwrap();
    same(&t, &m);

    // The same pages, read by the node whose authority that is.
    let mut u: Box<Tree> = Box::new(Tree::VACANT);
    u.start_stored(&mut m, COUNT, &other, &directory(0));
    assert_eq!(u.check(ROOT), Err(Refused::Damaged));
    // And pages that somebody else wrote, one entry live and one gone.
    for id in own {
        for gone in [false, true] {
            for of_directory in [false, true] {
                let target = match of_directory {
                    true => Target::Directory(id),
                    false => Target::Object(id),
                };
                let e = Entry {
                    gone,
                    ..entry("n", 7, target)
                };
                let mut m = Memory::new();
                m.set(directory(0), written(None, 9, 1, &[e]));
                assert_eq!(started(&mut m).check(ROOT), Err(Refused::Damaged));
            }
        }
    }
}

/// 200 live entries and 56 tombstones fill the 256 slots. One entry more
/// takes the place of the oldest tombstone, and the floor goes up in the same
/// commit. 256 live ones are the end.
#[test]
fn a_directory_at_its_last_slot() {
    let (mut m, mut t) = fresh();
    t.with(&mut m).make_directory(ROOT, b"d").unwrap();
    let d = at(&t, "d");
    let name = |i: usize| format!("n{i:03}").into_bytes();
    for i in 0..SLOTS {
        t.with(&mut m).link(d, &name(i), &object(i as u64)).unwrap();
    }
    let id = t.id(d).unwrap();
    assert_eq!(m.get(&id).unwrap().len(), PAGES as usize);
    assert_eq!(PAGES, 65);
    let r = t.with(&mut m).link(d, b"one more", &ID);
    assert_eq!(r, Err(Refused::Full));
    // Other directories have room.
    t.with(&mut m).link(ROOT, b"one more", &ID).unwrap();
    for i in 0..56 {
        t.with(&mut m).unlink(d, &name(i * 4), false).unwrap();
    }
    assert_eq!(t.len(d), Some(200));
    let (rows, history) = t.feed(d).unwrap();
    let gone: Vec<u64> = rows.filter(|r| r.gone).map(|r| r.position).collect();
    let (oldest, floor) = (*gone.iter().min().unwrap(), history.floor());
    assert!(gone.len() == 56 && floor < oldest);
    same(&t, &m);

    // It fails first, and nothing is purged.
    let before = dump(&t);
    m.faults.after(2, Fault::Fails);
    let r = t.with(&mut m).link(d, b"one more", &ID);
    assert_eq!((r, dump(&t)), (Err(Refused::StorageFailed), before));
    same(&t, &m);

    let commits = m.faults.commits.get();
    t.with(&mut m).link(d, b"one more", &ID).unwrap();
    assert_eq!(m.faults.commits.get(), commits + 1);
    let (rows, history) = t.feed(d).unwrap();
    assert_eq!(rows.count(), SLOTS);
    assert_eq!((history.floor(), t.len(d)), (oldest, Some(201)));
    assert_eq!(m.get(&id).unwrap().len(), PAGES as usize);
    same(&t, &m);
    // A rename within it takes its new place first.
    t.with(&mut m).rename(d, b"n001", b"other").unwrap();
    same(&t, &m);
    // And a name that has a tombstone takes that one, whatever its age.
    let floor = t.feed(d).unwrap().1.floor();
    t.with(&mut m).link(d, &name(220), &ID).unwrap();
    assert_eq!(t.feed(d).unwrap().1.floor(), floor);
    same(&t, &m);
}
const ID: Id = [7; 32];

/// An object of 65 pages is read whole, and one of 66 is no directory.
#[test]
fn a_directory_has_65_pages_at_most() {
    for (pages, sound) in [(1, true), (64, true), (65, true), (66, false), (0, false)] {
        let mut m = Memory::new();
        let mut all = written(None, 9, 1, &[]);
        all.resize(pages, [0; PAGE]);
        if pages > 1 {
            let e = entry("last", 9, Target::Object(ID));
            put_entry(all.last_mut().unwrap(), IN_PAGE - 1, &e);
        }
        m.set(directory(0), all);
        let t = started(&mut m);
        let want = if sound { Ok(()) } else { Err(Refused::Damaged) };
        assert_eq!(t.check(ROOT), want, "{pages} pages");
        assert_eq!(m.faults.reads.get(), if sound { pages as u64 } else { 0 });
        assert_eq!(t.walk(ROOT, b"last").is_ok(), sound && pages > 1);
    }
}

/// `/a` and `/b`, each with the entry `x`, by hand. `f` spoils `/a`'s pages.
fn two(f: impl FnOnce(&mut Vec<Page>)) -> (Memory, Box<Tree>) {
    let mut m = Memory::new();
    let dirs = [("a", 1), ("b", 2)];
    let rows = dirs.map(|(n, i)| entry(n, 10 + i, Target::Directory(directory(i))));
    m.set(directory(0), written(None, 12, 1, &rows));
    let x = [entry("x", 20, Target::Object(ID))];
    let mut a = written(Some(directory(0)), 20, 5, &x);
    m.set(directory(2), a.clone());
    f(&mut a);
    m.set(directory(1), a);
    let t = started(&mut m);
    (m, t)
}

/// Whatever is wrong with a directory's pages, it alone is damaged. It keeps
/// its entry and its ID, and nobody writes to it.
#[test]
fn bad_pages_damage_one_directory() {
    let parent = Some(directory(0));
    let x = |position| entry("x", position, Target::Object(ID));
    let (_, t) = two(|_| {});
    assert_eq!(t.unusable().count(), 0);
    type Spoil = Box<dyn Fn(&mut Vec<Page>)>;
    let with = |entries: Vec<Entry<'static>>| -> Spoil {
        Box::new(move |p| *p = written(parent, 20, 5, &entries))
    };
    let header = |of: Option<Id>, highest: u64, floor: u64| -> Spoil {
        Box::new(move |p| put_header(&mut p[0], of, highest, floor))
    };
    let octet = |page: usize, at: usize, to: u8| -> Spoil {
        Box::new(move |p| {
            assert_ne!(p[page][at], to);
            p[page][at] = to;
        })
    };
    let gone = |mut e: Entry<'static>| {
        e.gone = true;
        e
    };
    let cases: Vec<(&str, Spoil)> = vec![
        ("no object's pages", Box::new(|p| p.clear())),
        ("no header", Box::new(|p| p[0] = [0; PAGE])),
        ("another form", octet(0, 3, 9)),
        ("a header's length", octet(0, 1, 9)),
        ("past the header", octet(0, PAGE - 1, 1)),
        ("a top", header(None, 20, 5)),
        ("another parent", header(Some(directory(2)), 20, 5)),
        ("no last position", header(parent, 0, 0)),
        ("a position past them all", header(parent, 1 << 63, 5)),
        ("no floor", header(parent, 20, 0)),
        ("a floor above the last", header(parent, 20, 21)),
        ("an entry after the last", header(parent, 19, 5)),
        ("an entry's length", octet(1, 1, 200)),
        ("past an entry", octet(1, SLOT - 1, 1)),
        ("no entry, but not zeros", octet(1, 2 * SLOT - 1, 1)),
        ("no name", with(vec![entry("", 9, Target::Object(ID))])),
        ("a bad name", with(vec![entry("..", 9, Target::Object(ID))])),
        ("position 0", with(vec![x(0)])),
        (
            "a name twice",
            with(vec![x(9), entry("x", 10, Target::Object(object(1)))]),
        ),
        (
            "a name that is and was",
            with(vec![x(9), gone(entry("x", 10, Target::Object(ID)))]),
        ),
        (
            "a position twice",
            with(vec![x(9), entry("y", 9, Target::Object(ID))]),
        ),
        (
            "a directory as an object",
            with(vec![entry("y", 9, Target::Object(directory(7)))]),
        ),
        (
            "an object as a directory",
            with(vec![entry("y", 9, Target::Directory(object(7)))]),
        ),
        (
            "a directory twice",
            with(vec![
                entry("y", 9, Target::Directory(directory(7))),
                entry("z", 10, Target::Directory(directory(7))),
            ]),
        ),
        (
            "an empty link",
            with(vec![entry("y", 9, Target::SymbolicLink((&b""[..]).into()))]),
        ),
        (
            "an unknown variable",
            with(vec![entry(
                "y",
                9,
                Target::VariantLink((&b"$(HOME)"[..]).into()),
            )]),
        ),
        (
            "a gone link's target",
            with(vec![gone(entry(
                "y",
                9,
                Target::SymbolicLink((&b"t"[..]).into()),
            ))]),
        ),
    ];
    for (name, spoil) in cases {
        let (mut m, mut t) = two(spoil);
        let a = t.find(&directory(1)).unwrap();
        let broken: Vec<_> = t.unusable().collect();
        assert_eq!(broken, [(a, Refused::Damaged)], "{name}");
        assert_eq!(t.walk(ROOT, b"a"), Err(Refused::Damaged), "{name}");
        assert_eq!(t.walk(ROOT, b"a/x"), Err(Refused::Damaged), "{name}");
        assert_eq!(t.walk(ROOT, b"b/x").unwrap().found, Found::Object(&ID));
        let was = m.get(&directory(1));
        let mut c = t.with(&mut m);
        for r in [
            c.unlink(ROOT, b"a", true),
            c.rename(ROOT, b"a", b"c"),
            c.rename(ROOT, b"b", b"a/c"),
            c.link(a, b"y", &ID),
            c.make_directory(a, b"y"),
        ] {
            assert_eq!(r, Err(Refused::Damaged), "{name}");
        }
        assert_eq!(c.unlink(ROOT, b"a", false), Err(Refused::IsADirectory));
        c.link(ROOT, b"c", &ID).unwrap();
        assert_eq!(m.get(&directory(1)), was, "{name}");
        let (rows, _) = t.feed(ROOT).unwrap();
        let row = rows.into_iter().find(|r| r.key == b"a").unwrap();
        assert_eq!(row.object, Some(directory(1)), "{name}");
    }
}

/// An object that isn't there, and one that two directories name.
#[test]
fn a_directory_that_is_missing_or_shared() {
    let mut m = Memory::new();
    let y = [entry("y", 11, Target::Directory(directory(7)))];
    m.set(directory(0), written(None, 12, 1, &y));
    let t = started(&mut m);
    assert_eq!(t.walk(ROOT, b"y"), Err(Refused::Damaged));
    assert_eq!(t.unusable().count(), 1);

    // `/y` and `/z/y` are one: its header says which of them is right.
    let rows = [("y", 7), ("z", 8)].map(|(n, i)| entry(n, 11 + i, Target::Directory(directory(i))));
    m.set(directory(0), written(None, 30, 1, &rows));
    m.set(directory(8), written(Some(directory(0)), 30, 1, &y));
    m.set(directory(7), written(Some(directory(8)), 30, 1, &[]));
    let t = started(&mut m);
    assert_eq!(t.walk(ROOT, b"y"), Err(Refused::Damaged));
    let y = at(&t, "z/y");
    assert_eq!(t.find(&directory(7)), Some(y));

    // A directory within itself ends the search too: the second one is no
    // child of the first's.
    let me = [entry("y", 11, Target::Directory(directory(7)))];
    m.set(directory(0), written(None, 30, 1, &me));
    m.set(directory(7), written(Some(directory(0)), 30, 1, &me));
    let t = started(&mut m);
    assert!(t.walk(ROOT, b"y").is_ok());
    assert_eq!(t.walk(ROOT, b"y/y"), Err(Refused::Damaged));
}

/// A read that fails says nothing of the pages. The directory answers so,
/// and the next start may read it.
#[test]
fn a_read_that_fails_is_no_damage() {
    let (mut m, t) = sample();
    let whole = dump(&t);
    let from = m.faults.calls.get();
    started(&mut m);
    let calls = m.faults.calls.get() - from;
    for call in 0..calls {
        for (fault, why) in [
            (Fault::Fails, Refused::StorageFailed),
            (Fault::Damaged, Refused::Damaged),
        ] {
            m.faults.after(call, fault);
            let t = started(&mut m);
            assert!(!m.faults.end());
            let broken: Vec<_> = t.unusable().map(|(_, w)| w).collect();
            assert_eq!(broken.len(), 1, "call {call}");
            // A revert knows of no pages.
            assert!(broken[0] == why || broken[0] == Refused::StorageFailed);
            for (path, d) in dump(&t) {
                assert!(d.is_err() || whole[&path] == d, "call {call}");
            }
        }
    }
    assert_eq!(dump(&started(&mut m)), whole);
}

/// Everything there is fits, and what is more damages the directory that it
/// is in. The tables give nothing up in silence but tombstones.
#[test]
fn more_than_the_tables_hold() {
    type Little = Tree<8, 4, 2, 16>;
    let read = |m: &mut Memory| {
        let mut t: Box<Little> = Box::new(Tree::VACANT);
        t.start_stored(m, COUNT, &node(), &directory(0));
        t
    };
    let names: Vec<String> = (0..16).map(|i| format!("n{i}")).collect();
    let objects = |n: usize, from: u64| -> Vec<Entry<'_>> {
        let of = |(i, name): (usize, &'_ String)| Entry {
            name: name.as_bytes().to_vec().leak()[..].into(),
            position: from + i as u64,
            gone: false,
            target: Target::Object(ID),
        };
        names.iter().take(n).enumerate().map(of).collect()
    };
    // Rows.
    for (n, sound) in [(8, true), (9, false)] {
        let mut m = Memory::new();
        m.set(directory(0), written(None, 40, 1, &objects(n, 10)));
        assert_eq!(read(&mut m).check(ROOT).is_ok(), sound, "{n} entries");
    }
    // Tombstones go first, the oldest first, whichever directory has them.
    let mut m = Memory::new();
    let mut top = objects(6, 10);
    top[1..].iter_mut().for_each(|e| e.gone = true);
    top[0].target = Target::Directory(directory(1));
    m.set(directory(0), written(None, 40, 1, &top));
    let parent = Some(directory(0));
    m.set(directory(1), written(parent, 40, 1, &objects(6, 20)));
    let t = read(&mut m);
    let (rows, h) = t.feed(ROOT).unwrap();
    let left: Vec<u64> = rows.map(|r| r.position).collect();
    assert_eq!((left.len(), h.floor()), (2, 14));
    assert!(left.contains(&10) && left.contains(&15));
    assert_eq!(t.len(t.find(&directory(1)).unwrap()), Some(6));
    // One that is the oldest itself isn't taken.
    let mut below = objects(8, 5);
    below[0].gone = true;
    below[0].target = Target::Object(object(1));
    m.set(directory(1), written(parent, 40, 1, &below));
    let t = read(&mut m);
    let d = t.find(&directory(1)).unwrap();
    assert_eq!((t.len(d), t.feed(d).unwrap().1.floor()), (Some(7), 5));
    assert_eq!(t.feed(ROOT).unwrap().1.floor(), 15);
    // Directories: two roots, and two more.
    for (n, sound) in [(2, true), (3, false)] {
        let mut rows = objects(n, 10);
        for (i, e) in rows.iter_mut().enumerate() {
            e.target = Target::Directory(directory(1 + i as u64));
        }
        m.set(directory(0), written(None, 40, 1, &rows));
        assert_eq!(read(&mut m).check(ROOT).is_ok(), sound, "{n} directories");
    }
    // Links, and what a damaged directory had taken is free again.
    let link = |e: &mut Entry<'_>| e.target = Target::SymbolicLink((&b"t"[..]).into());
    let mut top = objects(2, 10);
    top[0].target = Target::Directory(directory(1));
    top[1].target = Target::Directory(directory(2));
    m.set(directory(0), written(None, 40, 1, &top));
    for (n, sound) in [(3, false), (2, true)] {
        let mut rows = objects(6, 20);
        rows[..n].iter_mut().for_each(link);
        m.set(directory(1), written(parent, 40, 1, &rows));
        let mut rows = objects(6 - 6 * usize::from(sound), 20);
        rows.iter_mut().take(2).for_each(link);
        m.set(directory(2), written(parent, 40, 1, &rows));
        let t = read(&mut m);
        assert_eq!(t.walk(ROOT, b"n0").is_ok(), sound, "{n} links");
        assert!(t.walk(ROOT, b"n1").is_ok(), "{n} links before");
    }
}

/// Positions go on across a restart, whatever the clock says, and a reader
/// that comes back gets what it missed or starts again.
#[test]
fn positions_go_on() {
    let (mut m, mut t) = sample();
    let [d, _] = ends(&t);
    let last = t.feed(d).unwrap().1.last();
    t.with(&mut m).link(ROOT, b"late", &ID).unwrap();
    let highest = t.feed(ROOT).unwrap().1.last();
    for count in [0, 1, highest, highest + 1_000] {
        let mut m = m.clone();
        m.restart();
        let mut u: Box<Tree> = Box::new(Tree::VACANT);
        u.start_stored(&mut m, count, &node(), &directory(0));
        let d = at(&u, "d");
        // Nothing changed: the reader is where it was.
        let h = u.feed(d).unwrap().1;
        assert_eq!(start(h, Some(last)).unwrap().position(), last);
        let first = start(h, Some(h.floor())).unwrap();
        assert_eq!(first.position(), h.floor());
        assert!(start(h, Some(h.floor() - 1)).is_err());
        // `/late` had a higher position than anything of `/d`. No new one is
        // at or below it.
        u.with(&mut m).link(d, b"new", &ID).unwrap();
        let (rows, _) = u.feed(d).unwrap();
        let new: Vec<_> = rows.filter(|r| r.position > last).collect();
        assert_eq!((new.len(), new[0].key), (1, &b"new"[..]));
        assert_eq!(new[0].position, count.max(highest) + 1);
        // A volatile directory's readers start again.
        let n = u.feed(DirId::NETWORK).unwrap().1;
        assert_eq!(n.last(), count.max(highest));
    }
}

/// `/evil` and `/good`, each with the entry `x`, where `/evil` has this last
/// position, which nobody honest wrote.
fn far(highest: u64) -> (Memory, Box<Tree>) {
    let mut m = Memory::new();
    let dirs = [("evil", 1), ("good", 2)];
    let rows = dirs.map(|(n, i)| entry(n, 10 + i, Target::Directory(directory(i))));
    m.set(directory(0), written(None, 12, 1, &rows));
    let x = [entry("x", 20, Target::Object(ID))];
    for (i, last) in [(1, highest), (2, 20)] {
        m.set(directory(i), written(Some(directory(0)), last, 1, &x));
    }
    let t = started(&mut m);
    assert_eq!(t.unusable().count(), 0, "{highest:#x}");
    (m, t)
}

/// A position far ahead uses up its own directory's, and no other's: what is
/// acknowledged can be read again, and the rest of the tree goes on.
#[test]
fn a_position_far_ahead_is_one_directorys() {
    const END: u64 = 1 << 63;
    for highest in [END - 1, END - 2, END - 3, END / 2, END / 2 - 1, END / 2 - 2] {
        let what = format!("{highest:#x}");
        let (mut m, mut t) = far(highest);
        // Several starts, each with changes everywhere.
        for i in 0..3 {
            let [evil, good] = ["evil", "good"].map(|p| at(&t, p));
            let name = |s: &str| format!("{s}{i}").into_bytes();
            let mut c = t.with(&mut m);
            c.link(good, &name("y"), &ID).unwrap();
            c.link(ROOT, &name("y"), &ID).unwrap();
            c.make_directory(ROOT, &name("d")).unwrap();
            c.rename(ROOT, &name("y"), &[b"good/", &name("z")[..]].concat())
                .unwrap();
            c.unlink(good, &name("y"), false).unwrap();
            same(&t, &m);
            // `/evil` takes changes as long as it has positions.
            let last = t.feed(evil).unwrap().1.last();
            let before = dump(&t);
            let r = t.with(&mut m).link(evil, &name("e"), &ID);
            if last < END - 1 {
                r.unwrap();
                assert!(t.feed(evil).unwrap().1.last() > last);
            } else {
                assert_eq!(r, Err(Refused::Full), "{what}");
                assert_eq!(dump(&t), before);
            }
            same(&t, &m);
            t = started(&mut m);
            assert_eq!(t.unusable().count(), 0, "{what}, start {i}");
            assert_eq!(dump(&t), dump(&read_again::<512, 64, 64, 256>(&m, COUNT)));
        }
    }
}

/// What moves out of such a directory, or into it, takes no position along.
#[test]
fn a_position_far_ahead_doesnt_spread() {
    const END: u64 = 1 << 63;
    let last = |t: &Tree, p: &str| t.feed(at(t, p)).unwrap().1.last();
    let (mut m, mut t) = far(END - 3);
    t.with(&mut m).rename(ROOT, b"evil/x", b"good/z").unwrap();
    assert_eq!((last(&t, "evil"), last(&t, "good")), (END - 2, COUNT + 1));
    t.with(&mut m).rename(ROOT, b"good/z", b"evil/x").unwrap();
    assert_eq!((last(&t, "evil"), last(&t, "good")), (END - 1, COUNT + 4));
    same(&t, &m);
    // It has none left for either way, nor for a removal in it.
    let before = dump(&t);
    let evil = at(&t, "evil");
    let mut c = t.with(&mut m);
    for r in [
        c.rename(ROOT, b"evil/x", b"good/z"),
        c.rename(ROOT, b"good/x", b"evil/z"),
        c.rename(ROOT, b"evil/x", b"evil/z"),
        c.unlink(evil, b"x", false),
        c.make_directory(evil, b"z"),
    ] {
        assert_eq!(r, Err(Refused::Full));
    }
    assert_eq!(dump(&t), before);
    // Itself, it moves, and what is below it stays.
    t.with(&mut m).rename(ROOT, b"evil", b"good/evil").unwrap();
    assert_eq!(last(&t, "good/evil"), END - 1);
    assert_eq!(last(&t, "good"), COUNT + 5);
    same(&t, &m);
    // A rename within one takes two, in their order.
    let (mut m, mut t) = far(END - 3);
    t.with(&mut m).rename(ROOT, b"evil/x", b"evil/z").unwrap();
    let evil = at(&t, "evil");
    let rows = t.feed(evil).unwrap().0;
    let mut rows: Vec<_> = rows.map(|r| (r.position, r.key.to_vec(), r.gone)).collect();
    rows.sort();
    let want = [
        (END - 2, b"z".to_vec(), false),
        (END - 1, b"x".to_vec(), true),
    ];
    assert_eq!(rows, want);
    same(&t, &m);
    let (mut m, mut t) = far(END - 2);
    let r = t.with(&mut m).rename(ROOT, b"evil/x", b"evil/z");
    assert_eq!(r, Err(Refused::Full), "one is too few");
    same(&t, &m);
}

/// A tombstone whose row another directory's entry took is still on
/// the disk, and does no harm there.
#[test]
fn a_tombstone_in_memory_alone_goes() {
    type Little = Tree<4, 4, 2, 16>;
    let mut m = Memory::new();
    make_root(&mut m, &directory(0)).unwrap();
    let mut t: Box<Little> = Box::new(Tree::VACANT);
    t.start_stored(&mut m, COUNT, &node(), &directory(0));
    let mut c = t.with(&mut m);
    c.make_directory(ROOT, b"d").unwrap();
    c.link(ROOT, b"a", &ID).unwrap();
    c.link(ROOT, b"b", &ID).unwrap();
    c.unlink(ROOT, b"a", false).unwrap();
    c.unlink(ROOT, b"b", false).unwrap();
    let d = at(&t, "d");
    // The fourth row, and then the oldest tombstone's.
    for name in [b"x", b"y"] {
        t.with(&mut m).link(d, name, &ID).unwrap();
    }
    let (wrote, read) = (dump(&t), read_again::<4, 4, 2, 16>(&m, COUNT));
    agrees(&wrote, &dump(&read)).unwrap();
    let gone = |t: &Little| t.feed(ROOT).unwrap().0.filter(|r| r.gone).count();
    assert_eq!((gone(&t), gone(&read)), (1, 1));
    // Its slot is taken again before that of the one that is left, and its
    // name again before both.
    t.with(&mut m).unlink(d, b"x", false).unwrap();
    t.with(&mut m).link(ROOT, b"a", &object(1)).unwrap();
    let read = read_again::<4, 4, 2, 16>(&m, COUNT);
    agrees(&dump(&t), &dump(&read)).unwrap();
    assert_eq!(read.unusable().count(), 0);
}

// ---- A store that is busy ------------------------------------------------------

/// A change for which the store has no time surely wasn't made, at whichever
/// of its calls, and the client may try again. That holds too when the revert
/// has to wait: it is made before the next change, so no commit takes along
/// what was left, and no directory fails.
#[test]
fn a_change_that_the_store_has_no_time_for() {
    for (name, _, change) in KINDS {
        for lasts in [false, true] {
            for call in 0..20 {
                assert!(call < 19, "{name}: a change of so many calls");
                let (mut m, mut t) = sample();
                let before = dump(&t);
                match lasts {
                    false => m.faults.after(call, Fault::Busy),
                    true => m.faults.from(call, Fault::Busy),
                }
                let of = ends(&t);
                let r = change(&mut t.with(&mut m), of);
                if m.faults.end() && !lasts {
                    r.unwrap();
                    break;
                }
                let what = format!("{name}, call {call}, {lasts}");
                if r.is_ok() {
                    // It was over before.
                    assert!(call > 2, "{what}");
                    break;
                }
                assert_eq!(r, Err(Refused::NotReady), "{what}");
                assert_eq!(dump(&t), before, "{what}");
                assert!(m.uncommitted().is_empty(), "{what}");
                assert!(!t.is_unsure());
                same(&t, &m);
                // Another change comes first, and then the same one.
                let _ = t.with(&mut m).link(ROOT, b"other", &object(8)).unwrap();
                same(&t, &m);
                change(&mut t.with(&mut m), of).unwrap();
                same(&t, &m);
            }
        }
    }
}

/// Only a commit of which nobody knows says that the program has to end.
#[test]
fn only_an_unknown_commit_leaves_a_tree_unsure() {
    let all = [
        (Fault::Fails, false),
        (Fault::NoSpace, false),
        (Fault::Busy, false),
        (Fault::Stops { made: true }, true),
        (Fault::Unknown { made: true }, true),
        (Fault::Unknown { made: false }, true),
    ];
    for (fault, unsure) in all {
        // Two pages of the one directory, and the commit.
        for call in 0..3 {
            let (mut m, mut t) = sample();
            assert!(!t.is_unsure());
            m.faults.after(call, fault);
            t.with(&mut m).link(ROOT, b"n", &object(9)).unwrap_err();
            assert_eq!(t.is_unsure(), unsure && call == 2, "{fault:?} in {call}");
            // The next start knows again.
            m.restart();
            t.start_stored(&mut m, COUNT, &node(), &directory(0));
            assert!(!t.is_unsure() && t.is_ready());
        }
    }
}

// ---- The bound on pages --------------------------------------------------------

/// How many pages a directory's object has in the store.
fn pages_of(t: &Tree, m: &Memory, dir: DirId) -> u32 {
    m.get(&t.id(dir).unwrap()).unwrap().len() as u32
}

/// The pages of all of them above two each.
fn shared(t: &Tree, m: &Memory, dirs: &[DirId]) -> u32 {
    let of = |d: &DirId| pages_of(t, m, *d).saturating_sub(OWN_PAGES);
    of(&ROOT) + dirs.iter().map(of).sum::<u32>()
}

/// Links objects until none fits, and says how many did.
fn fill_up(t: &mut Tree, m: &mut Memory, dir: DirId) -> usize {
    for n in 0..=SLOTS {
        let name = format!("{n}");
        match t.with(m).link(dir, name.as_bytes(), &object(n as u64)) {
            Ok(_) => {}
            Err(e) => {
                assert_eq!(e, Refused::Full);
                return n;
            }
        }
    }
    panic!("more entries than slots");
}

fn empty_out(t: &mut Tree, m: &mut Memory, dir: DirId, entries: usize) {
    for n in 0..entries {
        let name = format!("{n}");
        t.with(m).unlink(dir, name.as_bytes(), false).unwrap();
    }
}

/// One client that fills and empties directories in turn uses the shared
/// pages up, and nothing else. Every other directory still takes four
/// entries, a new one can be made, and one that is removed gives its pages
/// back.
#[test]
fn directories_share_their_pages() {
    let (mut m, mut t) = fresh();
    let mut dirs = Vec::new();
    let mut last = 0;
    // Each full one takes 63 of the 896: 14 of them. The root has three for
    // its 15 entries, and the last of the 15 gets the 11 that are left.
    for n in 0..15 {
        let name = format!("d{n}");
        t.with(&mut m)
            .make_directory(ROOT, name.as_bytes())
            .unwrap();
        let d = at(&t, &name);
        dirs.push(d);
        let entries = fill_up(&mut t, &mut m, d);
        assert_eq!(entries, if n < 14 { SLOTS } else { 48 }, "{n}");
        assert_eq!(pages_of(&t, &m, d) as usize, 1 + entries / IN_PAGE);
        if n < 14 {
            empty_out(&mut t, &mut m, d, entries);
            assert_eq!(pages_of(&t, &m, d), PAGES, "emptying gives nothing back");
        }
        last = entries;
    }
    assert_eq!(pages_of(&t, &m, ROOT), 5);
    assert!(shared(&t, &m, &dirs) <= SHARED_PAGES);
    assert_eq!(shared(&t, &m, &dirs), 14 * 63 + 11 + 3);
    let full = *dirs.last().unwrap();
    let before = dump(&t);
    assert_eq!(
        t.with(&mut m).link(full, b"n", &object(9)),
        Err(Refused::Full)
    );
    assert_eq!(dump(&t), before);
    same(&t, &m);
    // One that goes gives its slot to the next, though the tombstone is young.
    t.with(&mut m).unlink(full, b"0", false).unwrap();
    t.with(&mut m).link(full, b"n", &object(9)).unwrap();
    assert_eq!(
        t.with(&mut m).link(full, b"o", &object(9)),
        Err(Refused::Full)
    );
    // The ones that were emptied take as many as they have slots.
    t.with(&mut m).link(dirs[0], b"n", &object(9)).unwrap();
    // New ones take four each. The root has one slot left, so one of the old
    // ones holds them.
    for n in 0..20 {
        let name = format!("e{n}");
        t.with(&mut m)
            .make_directory(dirs[1], name.as_bytes())
            .unwrap();
        let d = at(&t, &format!("d1/{name}"));
        assert_eq!(fill_up(&mut t, &mut m, d), IN_PAGE);
        assert_eq!(pages_of(&t, &m, d), OWN_PAGES);
        dirs.push(d);
    }
    assert_eq!(shared(&t, &m, &dirs), SHARED_PAGES);
    same(&t, &m);
    // What is read again has the same bound.
    let mut u = started(&mut m);
    assert_eq!(
        u.with(&mut m).link(full, b"o", &object(9)),
        Err(Refused::Full)
    );
    // One goes, and its 63 pages can be had.
    t.with(&mut m).unlink(ROOT, b"d2", true).unwrap();
    dirs.remove(2);
    assert_eq!(shared(&t, &m, &dirs), SHARED_PAGES - 63);
    let name = format!("{last}");
    t.with(&mut m)
        .link(full, name.as_bytes(), &object(9))
        .unwrap();
    assert_eq!(pages_of(&t, &m, full), 14);
    same(&t, &m);
}

/// A store with more pages than that is read, also where its directories are
/// damaged. They take entries in the pages they have, and don't grow.
#[test]
fn a_store_with_more_pages_is_read() {
    let mut m = Memory::new();
    let names: Vec<String> = (0..20).map(|n| format!("d{n:02}")).collect();
    let entries: Vec<_> = names
        .iter()
        .zip(1..)
        .map(|(name, n)| entry(name, 5 + n, Target::Directory(directory(n))))
        .collect();
    m.set(directory(0), written(None, 80, 5, &entries));
    for n in 1..=20 {
        let mut pages = vec![[0; PAGE]; PAGES as usize];
        put_header(&mut pages[0], Some(directory(0)), 9, 5);
        if n > 10 {
            // Not the header's form.
            pages[0][2] ^= 1;
        }
        m.set(directory(n), pages);
    }
    let small = {
        let mut pages = written(Some(directory(1)), 9, 5, &[]);
        pages.truncate(1);
        pages
    };
    m.set(directory(21), small);
    let mut pages = m.get(&directory(1)).unwrap();
    put_entry(
        &mut pages[1],
        0,
        &entry("s", 7, Target::Directory(directory(21))),
    );
    m.set(directory(1), pages);
    let mut t = started(&mut m);
    assert_eq!(t.unusable().count(), 10);
    let s = at(&t, "d00/s");
    // It has no page of slots yet, and may have one.
    assert_eq!(fill_up(&mut t, &mut m, s), IN_PAGE);
    let d = at(&t, "d00");
    assert_eq!(fill_up(&mut t, &mut m, d), SLOTS - 1);
    assert_eq!(pages_of(&t, &m, ROOT), 6);
    // The root has 20 of 20, so it can't take another.
    assert_eq!(
        t.with(&mut m).link(ROOT, b"n", &object(9)),
        Err(Refused::Full)
    );
    same(&t, &m);
    // Ten of the sound ones go, and it can, but for the damaged ones' pages.
    for name in names.iter().take(10).skip(1) {
        t.with(&mut m).unlink(ROOT, name.as_bytes(), true).unwrap();
    }
    t.with(&mut m).link(ROOT, b"n", &object(9)).unwrap();
}
