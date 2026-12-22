// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The directory tree: where paths lead, what each change refuses, and how
//! far its tables go (ADR 0078, rules 5, 7 and 11).

use aspis_manager::feed::{MemberKind, start};
use aspis_names::tree::{DIRECTORIES, DirId, ENTRIES, Found, LINKS, Refused, Tree, Walked};
use aspis_object_id::{Class, Uuid, well_known};

const COUNT: u64 = 5_000;
const ROOT: DirId = DirId::ROOT;
/// An ID of no class that matters here.
const ID: [u8; 32] = [7; 32];

fn tree() -> Box<Tree> {
    let mut t = Box::new(Tree::VACANT);
    t.start(COUNT);
    t
}

/// The directory a path leads to.
fn at(t: &Tree, path: &str) -> DirId {
    match t.walk(ROOT, path.as_bytes()).unwrap().found {
        Found::Directory(d) => d,
        other => panic!("{path}: {other:?}"),
    }
}

fn mkdir(t: &mut Tree, dir: DirId, name: &str) -> DirId {
    t.make_directory(dir, name.as_bytes()).unwrap();
    match t.walk(dir, name.as_bytes()).unwrap().found {
        Found::Directory(d) => d,
        other => panic!("{other:?}"),
    }
}

/// `/a/b/c`, with an object, a symbolic link and a variant link in `/a`.
fn sample() -> Box<Tree> {
    let mut t = tree();
    let a = mkdir(&mut t, ROOT, "a");
    let b = mkdir(&mut t, a, "b");
    mkdir(&mut t, b, "c");
    t.link(a, b"obj", &ID).unwrap();
    t.link_symbolic(a, b"sym", b"/x/../y").unwrap();
    t.link_variant(a, b"var", b"bin.$(ARCH)").unwrap();
    t
}

/// The names in a directory, live or gone, with their positions.
fn rows(t: &Tree, d: DirId) -> Vec<(String, u64, bool)> {
    let (rows, _) = t.feed(d).unwrap();
    let mut v: Vec<_> = rows
        .map(|r| {
            let key = String::from_utf8_lossy(r.key).into_owned();
            (key, r.position, r.gone)
        })
        .collect();
    v.sort();
    v
}

fn floor(t: &Tree, d: DirId) -> u64 {
    t.history(d).unwrap().floor()
}

fn no_entry(consumed: usize) -> Refused {
    let in_to = false;
    Refused::NoSuchEntry { consumed, in_to }
}

fn no_directory(consumed: usize) -> Refused {
    let in_to = false;
    Refused::NotADirectory { consumed, in_to }
}

fn no_directory_in_to(consumed: usize) -> Refused {
    let in_to = true;
    Refused::NotADirectory { consumed, in_to }
}

#[test]
fn a_path_leads_as_far_as_it_can() {
    let t = sample();
    let a = at(&t, "a");
    let link = |kind, target: &'static str, consumed| {
        let target = target.as_bytes();
        let found = Found::Link { kind, target };
        Ok(Walked { found, consumed })
    };
    let dir = |d, consumed| {
        let found = Found::Directory(d);
        Ok(Walked { found, consumed })
    };
    let object = Ok(Walked {
        found: Found::Object(&ID),
        consumed: 5,
    });
    let (symbolic, variant) = (MemberKind::SYMBOLIC_LINK, MemberKind::VARIANT_LINK);
    for (from, path, want) in [
        (ROOT, "", dir(ROOT, 0)),
        (a, "", dir(a, 0)),
        (ROOT, "a", dir(a, 1)),
        (ROOT, "a/b/c", dir(at(&t, "a/b/c"), 5)),
        (a, "b/c", dir(at(&t, "a/b/c"), 3)),
        (ROOT, "a/obj", object),
        // A link stops the walk wherever it is, and what is past it is the
        // client's.
        (ROOT, "a/sym", link(symbolic, "/x/../y", 5)),
        (ROOT, "a/sym/b/c", link(symbolic, "/x/../y", 5)),
        (ROOT, "a/var/b", link(variant, "bin.$(ARCH)", 5)),
        (ROOT, "x", Err(no_entry(0))),
        (ROOT, "x/y", Err(no_entry(0))),
        (ROOT, "a/x/b", Err(no_entry(1))),
        (ROOT, "a/b/c/d/e", Err(no_entry(5))),
        (ROOT, "a/obj/x", Err(no_directory(5))),
        // A session never gets above its directory.
        (a, "a", Err(no_entry(0))),
        (a, "..", Err(Refused::InvalidPath)),
        (ROOT, "a/../a", Err(Refused::InvalidPath)),
        (ROOT, "/a", Err(Refused::InvalidPath)),
        (ROOT, "a//b", Err(Refused::InvalidPath)),
        (ROOT, "a/", Err(Refused::InvalidPath)),
        (ROOT, "a\0", Err(Refused::InvalidPath)),
        (DirId::NETWORK, "a", Err(no_entry(0))),
        (DirId::from_raw(0), "", Err(Refused::Gone)),
        (DirId::from_raw(u64::MAX), "", Err(Refused::Gone)),
    ] {
        assert_eq!(t.walk(from, path.as_bytes()), want, "{path:?}");
    }
}

#[test]
fn each_change_says_why_it_is_refused() {
    let mut t = sample();
    let twin = sample();
    let a = at(&t, "a");
    let directory = a_directorys_id();
    let long = [b'n'; 256];
    let far = [b't'; 401];
    let got = [
        (t.link(ROOT, b"a", &ID), Refused::EntryExists),
        (t.link(a, b"sym", &ID), Refused::EntryExists),
        (t.link(a, b"x/y", &ID), Refused::InvalidPath),
        (t.link(a, b"", &ID), Refused::InvalidPath),
        (t.link(a, b"..", &ID), Refused::InvalidPath),
        (t.link(a, &long, &ID), Refused::InvalidPath),
        (t.link(a, b"x", &directory), Refused::IsADirectory),
        (t.link_symbolic(a, b"x", b""), Refused::InvalidPath),
        (t.link_symbolic(a, b"x", &far), Refused::InvalidPath),
        (t.link_symbolic(a, b"b", b"y"), Refused::EntryExists),
        (
            t.link_variant(a, b"x", b"$(HOME)"),
            Refused::UnknownVariable,
        ),
        (t.link_variant(a, b"x", b"$HOME"), Refused::InvalidPath),
        (t.link_variant(a, b"b", b"y"), Refused::EntryExists),
        (t.make_directory(a, b"b"), Refused::EntryExists),
        (t.make_directory(a, b"."), Refused::InvalidPath),
        (t.unlink(a, b"x", false), no_entry(0)),
        (t.unlink(a, b"x", true), no_entry(0)),
        (t.unlink(a, b"b", false), Refused::IsADirectory),
        (t.unlink(a, b"b", true), Refused::NotEmpty),
        (t.unlink(a, b"obj", true), no_directory(3)),
        (t.unlink(a, b"sym", true), no_directory(3)),
        (t.unlink(a, b"b/c", true), Refused::InvalidPath),
        (t.rename(ROOT, b"", b"x"), Refused::InvalidPath),
        (t.rename(ROOT, b"a", b""), Refused::InvalidPath),
        (t.rename(ROOT, b"a", b"b/.."), Refused::InvalidPath),
        (t.rename(ROOT, b"x", b"y/z"), no_entry(0)),
        (t.rename(ROOT, b"a/x", b"y"), no_entry(1)),
        (t.rename(ROOT, b"a/b/x", b"y"), no_entry(3)),
        (t.rename(ROOT, b"a/x/b", b"y"), no_entry(1)),
        (
            t.rename(ROOT, b"a/obj", b"y/z"),
            Refused::NoSuchEntry {
                consumed: 0,
                in_to: true,
            },
        ),
        // A link on the way isn't followed, nor is an object a directory.
        (t.rename(ROOT, b"a/sym/b", b"y"), no_directory(5)),
        (t.rename(ROOT, b"a/obj", b"a/var/b"), no_directory_in_to(5)),
        (t.rename(ROOT, b"a/sym", b"a/obj/b"), no_directory_in_to(5)),
        // Nothing is replaced, not even by itself.
        (t.rename(ROOT, b"a/obj", b"a/sym"), Refused::EntryExists),
        (t.rename(ROOT, b"a/obj", b"a/obj"), Refused::EntryExists),
        (t.rename(ROOT, b"a", b"a"), Refused::EntryExists),
        (t.rename(ROOT, b"a", b"a/z"), Refused::InsideItself),
        (t.rename(ROOT, b"a", b"a/b/c/z"), Refused::InsideItself),
        (t.rename(ROOT, b"a/b", b"a/b/c"), Refused::InsideItself),
    ];
    for (i, (r, why)) in got.into_iter().enumerate() {
        assert_eq!(r, Err(why), "case {i}");
    }
    assert!(*t == *twin, "a refused change changed something");
}

/// An ID of the class `directory`: the node's root directory under a made-up
/// authority.
fn a_directorys_id() -> [u8; 32] {
    let mut authority = [0x11; 16];
    (authority[6], authority[8]) = (0x81, 0x91);
    let id = well_known::root_directory(Uuid::from_octets(authority)).unwrap();
    assert_eq!(id.class(), Class::DIRECTORY);
    id.octets()
}

#[test]
fn the_network_root_takes_no_change() {
    let mut t = sample();
    let n = DirId::NETWORK;
    let twin = sample();
    for r in [
        t.link(n, b"x", &ID),
        t.link_symbolic(n, b"x", b"y"),
        t.link_variant(n, b"x", b"$(HOME)"),
        t.make_directory(n, b".."),
        t.unlink(n, b"x", false),
        t.rename(n, b"x", b"y"),
    ] {
        assert_eq!(r, Err(Refused::Fixed));
    }
    assert_eq!(t.len(n), Some(0));
    assert_eq!(rows(&t, n), []);
    assert!(*t == *twin);
}

#[test]
fn a_tree_that_hasnt_started_has_nothing() {
    let mut t: Box<Tree> = Box::new(Tree::VACANT);
    assert_eq!(t.walk(ROOT, b""), Err(Refused::Gone));
    assert_eq!(t.link(ROOT, b"x", &ID), Err(Refused::Gone));
    assert_eq!(t.len(DirId::from_raw(0)), None);
    assert!(t.feed(ROOT).is_none());
    // One that starts again is as new, whatever it was.
    let mut u = sample();
    u.start(COUNT);
    t.start(COUNT);
    assert!(*t == *u);
}

/// Each directory's number is its own, and says nothing once it is gone,
/// though the next directory has its row.
#[test]
fn a_removed_directory_never_comes_back() {
    let mut t = tree();
    let old = mkdir(&mut t, ROOT, "d");
    t.link(old, b"x", &ID).unwrap();
    t.unlink(old, b"x", false).unwrap();
    assert_eq!(rows(&t, old).len(), 1);
    let c = t.unlink(ROOT, b"d", true).unwrap();
    assert!(c.iter().eq([ROOT, old]));
    let new = mkdir(&mut t, ROOT, "d");
    assert_ne!(new, old);
    assert_eq!(new.raw() as u32, old.raw() as u32, "the row is used again");
    assert_eq!(t.walk(old, b""), Err(Refused::Gone));
    assert_eq!(t.link(old, b"x", &ID), Err(Refused::Gone));
    assert_eq!(t.unlink(old, b"x", false), Err(Refused::Gone));
    assert_eq!(t.rename(old, b"x", b"y"), Err(Refused::Gone));
    assert!(t.feed(old).is_none());
    // Its tombstones went with it.
    assert_eq!(rows(&t, new), []);
    // The name has one row, which its tombstone had.
    assert_eq!(rows(&t, ROOT), [("d".into(), COUNT + 5, false)]);
    assert_eq!(t.len(ROOT), Some(1));
}

#[test]
fn a_directory_moves_with_all_that_is_in_it() {
    let mut t = sample();
    let (a, b, c) = (at(&t, "a"), at(&t, "a/b"), at(&t, "a/b/c"));
    assert!(t.ancestors(c).eq([b, a, ROOT]));
    assert_eq!(t.ancestors(ROOT).count(), 0);
    t.link(c, b"deep", &ID).unwrap();
    let new = mkdir(&mut t, ROOT, "new");
    let changed = t.rename(ROOT, b"a/b", b"new/bb").unwrap();
    assert!(changed.iter().eq([a, new]));
    assert_eq!(at(&t, "new/bb"), b);
    assert_eq!(at(&t, "new/bb/c"), c);
    assert!(t.ancestors(c).eq([b, new, ROOT]));
    let deep = t.walk(b, b"c/deep").unwrap();
    assert_eq!(deep.found, Found::Object(&ID));
    assert_eq!(t.walk(ROOT, b"a/b"), Err(no_entry(1)));
    // The new place comes before the old one's end.
    let of = |d, name: &str| {
        let r = rows(&t, d).into_iter().find(|r| r.0 == name).unwrap();
        (r.1, r.2)
    };
    let (p, gone) = of(new, "bb");
    assert!(!gone);
    assert_eq!(of(a, "b"), (p + 1, true));
    // A link moves with its text, and its old place's end leaves it alone.
    t.rename(ROOT, b"a/sym", b"new/sym").unwrap();
    t.link_symbolic(a, b"sym", b"other").unwrap();
    let w = t.walk(ROOT, b"new/sym").unwrap();
    let kind = MemberKind::SYMBOLIC_LINK;
    let target = &b"/x/../y"[..];
    assert_eq!(w.found, Found::Link { kind, target });
    // Within one directory it is two changes of the one.
    let changed = t.rename(a, b"sym", b"sum").unwrap();
    assert!(changed.iter().eq([a, a]));
    // Back to a name that is a tombstone.
    t.rename(ROOT, b"new/bb", b"a/b").unwrap();
    assert_eq!(at(&t, "a/b/c"), c);
}

/// As deep as there are directories: the climb of a rename reaches the root,
/// and no further.
#[test]
fn a_chain_of_every_directory() {
    let mut t = tree();
    let mut chain = vec![ROOT];
    for _ in 0..DIRECTORIES - 2 {
        let last = *chain.last().unwrap();
        chain.push(mkdir(&mut t, last, "d"));
    }
    let last = *chain.last().unwrap();
    assert_eq!(
        t.make_directory(last, b"d"),
        Err(Refused::Limit { maximum: 64 })
    );
    let above: Vec<_> = t.ancestors(last).collect();
    assert_eq!(above.len(), DIRECTORIES - 2);
    assert!(above.iter().rev().eq(&chain[..chain.len() - 1]));
    let whole = vec!["d"; DIRECTORIES - 2].join("/");
    assert_eq!(at(&t, &whole), last);
    let below = format!("{whole}/x");
    let r = t.rename(ROOT, b"d", below.as_bytes());
    assert_eq!(r, Err(Refused::InsideItself));
    // One more name in the path than there are directories, and the most
    // that a path has.
    let r = t.walk(ROOT, format!("{below}/y").as_bytes());
    assert_eq!(r, Err(no_entry(whole.len())));
    let r = t.walk(ROOT, format!("{below}/y/z").as_bytes());
    assert_eq!(r, Err(Refused::InvalidPath));
}

#[test]
fn a_full_table_says_so_and_a_free_row_is_enough() {
    let mut t = tree();
    let d = mkdir(&mut t, ROOT, "d");
    let name = |i: usize| format!("n{i}").into_bytes();
    for i in 0..ENTRIES - 1 {
        t.link(if i % 2 == 0 { d } else { ROOT }, &name(i), &ID)
            .unwrap();
    }
    assert_eq!(t.link(d, b"x", &ID), Err(Refused::Full));
    assert_eq!(t.link_symbolic(d, b"x", b"y"), Err(Refused::Full));
    assert_eq!(t.make_directory(d, b"x"), Err(Refused::Full));
    // That a name is taken is said first.
    assert_eq!(t.make_directory(d, &name(0)), Err(Refused::EntryExists));
    // A rename needs a row for the new place while the old one is there.
    assert_eq!(t.rename(d, &name(0), b"x"), Err(Refused::Full));
    t.unlink(d, &name(0), false).unwrap();
    // The one row left is a tombstone, which goes for the next.
    assert_eq!(floor(&t, d), COUNT + 1);
    t.rename(ROOT, &name(1), b"x").unwrap();
    assert_eq!(floor(&t, d), COUNT + ENTRIES as u64 + 1);
    assert_eq!(floor(&t, ROOT), COUNT);
    assert_eq!(t.len(d), Some(255));
    assert_eq!(t.len(ROOT), Some(256));
}

#[test]
fn links_have_a_table_of_their_own() {
    let mut t = tree();
    let name = |i: usize| format!("l{i}").into_bytes();
    let longest = [b't'; 400];
    for i in 0..LINKS {
        if i % 2 == 0 {
            t.link_symbolic(ROOT, &name(i), &longest).unwrap();
        } else {
            t.link_variant(ROOT, &name(i), b"$(NODE)").unwrap();
        }
    }
    let limit = Err(Refused::Limit { maximum: LINKS });
    assert_eq!(t.link_symbolic(ROOT, b"x", b"y"), limit);
    assert_eq!(t.link_variant(ROOT, b"x", b"y"), limit);
    assert_eq!(
        t.link_variant(ROOT, &name(0), b"y"),
        Err(Refused::EntryExists)
    );
    // A row comes free with its link, and holds nothing of the old target.
    t.unlink(ROOT, &name(0), false).unwrap();
    t.link_variant(ROOT, b"x", b"y").unwrap();
    let w = t.walk(ROOT, b"x").unwrap();
    let kind = MemberKind::VARIANT_LINK;
    let target = &b"y"[..];
    assert_eq!(w.found, Found::Link { kind, target });
    let w = t.walk(ROOT, &name(2)).unwrap();
    let kind = MemberKind::SYMBOLIC_LINK;
    let target = &longest[..];
    assert_eq!(w.found, Found::Link { kind, target });
}

/// Many names that came and went never keep a new one out, and only the
/// readers of a directory that lost a tombstone start again.
#[test]
fn tombstones_give_way() {
    let mut t = tree();
    let dirs: Vec<_> = (0..8)
        .map(|i| mkdir(&mut t, ROOT, &format!("d{i}")))
        .collect();
    let before = COUNT + 8;
    for d in &dirs {
        for i in 0..64 {
            let name = format!("n{i}").into_bytes();
            t.link(*d, &name, &ID).unwrap();
            t.unlink(*d, &name, false).unwrap();
        }
    }
    // Of 512 rows, 8 are the directories: 8 of the first one's tombstones,
    // the oldest, went.
    let went = |t: &Tree| {
        let told = |d: &&DirId| start(t.history(**d).unwrap(), Some(before)).is_err();
        dirs.iter().filter(told).copied().collect::<Vec<_>>()
    };
    assert_eq!(went(&t), [dirs[0]]);
    assert_eq!(rows(&t, dirs[0]).len(), 56);
    assert_eq!(rows(&t, dirs[1]).len(), 64);
    t.link(dirs[7], b"new", &ID).unwrap();
    assert_eq!(rows(&t, dirs[0]).len(), 55);
    assert_eq!(went(&t), [dirs[0]]);
    // A name that comes back takes its own tombstone's place, and nobody
    // loses anything.
    let floors: Vec<_> = dirs.iter().map(|d| floor(&t, *d)).collect();
    t.link(dirs[3], b"n5", &ID).unwrap();
    assert!(dirs.iter().map(|d| floor(&t, *d)).eq(floors));
    assert_eq!(rows(&t, dirs[3]).len(), 64);
}

/// Positions of a later run are above those of an earlier one, and so is
/// each floor, that of a directory made later too.
#[test]
fn an_older_runs_position_is_too_old() {
    let old = sample();
    let last = |t: &Tree, d| start(t.history(d).unwrap(), None).unwrap().position();
    let held = [last(&old, ROOT), last(&old, at(&old, "a"))];
    let mut new = Box::new(Tree::VACANT);
    new.start(COUNT + 1_000);
    let a = mkdir(&mut new, ROOT, "a");
    for (d, position) in [(ROOT, held[0]), (a, held[1])] {
        assert!(start(new.history(d).unwrap(), Some(position)).is_err());
    }
    // A count of 0 gives no position 0, which would mean everything.
    new.start(0);
    assert_eq!(floor(&new, ROOT), 1);
}
