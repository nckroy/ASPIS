// SPDX-FileCopyrightText: 2026-2027 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What the name service does for a server that checks people (ADR 0078, rules
//! 6 and 7): a session that rests on somebody's right goes down one name at a
//! time and knows each directory by its ID, the client's paths lead through all
//! the same, and whoever has to know where the directories are hears of each
//! change before anybody else.

#[path = "common/place.rs"]
#[allow(dead_code)]
mod place;

use std::{cell::RefCell, collections::BTreeMap, rc::Rc};

use aspis_names::{
    client::{From, Namespace},
    resolve::Variables,
    server::{Follow, Stored},
    testing::stored::{Fault, Memory, directory as id, node},
    tree::{Tree, make_root},
};
use aspis_object_id::well_known;
use aspis_session::{Until, testing::Node};
use place::{At, Dir, GROUPS, MOST, Place};

const ID: [u8; 32] = [7; 32];

fn err<T>(e: &str) -> Result<T, String> {
    Err(e.to_owned())
}

fn root_id() -> [u8; 32] {
    well_known::root_directory(node()).unwrap().octets()
}

/// Each directory with what it is in and whether it can be used.
type Heard = BTreeMap<[u8; 32], (Option<[u8; 32]>, bool)>;

/// Whoever follows: how often it was told, what it heard last, and how often
/// somebody was woken by then.
#[derive(Default)]
struct Ear {
    heard: RefCell<Vec<(Heard, u64)>>,
    bells: RefCell<Option<Box<dyn Fn() -> u64>>>,
}

impl std::fmt::Debug for Ear {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Ear")
    }
}

impl Follow for Ear {
    fn follow(&self, all: &mut dyn Iterator<Item = Stored>) {
        let all = all.map(|s| (s.id, (s.parent, s.usable))).collect();
        let bells = self.bells.borrow().as_ref().map_or(0, |b| b());
        self.heard.borrow_mut().push((all, bells));
    }
}

fn followed() -> (
    Place<Memory>,
    &'static Ear,
    Rc<aspis_names::testing::stored::Faults>,
) {
    let ear: &'static Ear = Box::leak(Box::default());
    let mut m = Memory::new();
    make_root(&mut m, &id(0)).unwrap();
    let tree: &'static mut Tree = Box::leak(Box::new(Tree::VACANT));
    tree.start_stored(&mut m, 5_000, &node(), &id(0));
    let faults = m.faults.clone();
    let place = Place::made(Node::new(), tree, |_| m, |d| d.followed_by(ear));
    (place, ear, faults)
}

/// `/a/b/c` with an object in it, a link in `/a`, and an object in `/`.
fn fill(root: &mut Dir) {
    root.make_directory(&"a").unwrap();
    root.open("a").unwrap().make_directory(&"b").unwrap();
    root.open("a/b").unwrap().make_directory(&"c").unwrap();
    root.open("a/b/c").unwrap().link(&"x", ID).unwrap();
    root.open("a").unwrap().link_symbolic(&"s", &"b/c").unwrap();
    root.link(&"o", ID).unwrap();
}

fn stored(root: &mut Dir, path: &str) -> [u8; 32] {
    match root.walk(path).unwrap() {
        At::Stored(id) => id,
        other => panic!("{path}: {other:?}"),
    }
}

/// A path stops at the first directory on the way, in every method that takes
/// one, and says how far it came. What it opens is a session of the same kind.
#[test]
fn it_goes_down_one_name_at_a_time() {
    let (p, ..) = followed();
    let c = p.client(MOST);
    let mut all = c.directory(MOST);
    fill(&mut all);
    let [a, b, c_] = ["a", "a/b", "a/b/c"].map(|path| stored(&mut all, path));

    let (_somebody, mut d) = p.somebody(root_id(), &GROUPS);
    // The root is the node's own, whatever ID it is stored under.
    assert_eq!(d.walk(""), Ok(At::Stored(root_id())));
    assert_eq!(all.walk(""), Ok(At::Stored(id(0))));
    assert_eq!(d.open("").unwrap().id, Some(root_id()));
    assert_eq!(d.walk("a"), Ok(At::Stored(a)));
    for path in ["a/b", "a/b/c/x", "a/none/x", "a/s"] {
        assert_eq!(d.walk(path), Ok(At::Elsewhere(a, 1)), "{path}");
        let opened = d.open_as(path, aspis_interfaces::aspis::directory::v1::ID, 1, 0);
        assert_eq!(opened.unwrap().err(), Some(At::Elsewhere(a, 1)), "{path}");
        let listed = d.list(path, 0).unwrap().err();
        assert_eq!(listed, Some(At::Elsewhere(a, 1)), "{path}");
    }
    // What isn't there, and what is no directory, is as it is for others.
    for path in ["none", "none/x", "o/x", "o/x/y", "a//b", "/a", "a/"] {
        assert_eq!(d.walk(path), all.walk(path), "{path}");
    }

    let mut there = d.open("a").unwrap();
    assert_eq!(there.id, Some(a));
    assert_eq!(there.walk("b/c"), Ok(At::Elsewhere(b, 1)));
    assert!(matches!(there.walk("s/x"), Ok(At::Link(_, to, 1)) if to == b"b/c"));
    let mut there = there.open("b").unwrap().open("c").unwrap();
    assert_eq!(there.id, Some(c_));
    assert_eq!(there.walk("x"), Ok(At::Object(ID)));
    assert_eq!(
        there.collection("").unwrap().page(None, None).unwrap().0,
        ["x"]
    );

    // Two names in one directory, and no path.
    for (from, to) in [
        ("a/b", "z"),
        ("o", "a/o"),
        ("a/b/c", "a/b/d"),
        ("none/x", "y"),
    ] {
        assert_eq!(d.rename(&from, &to), err("method_not_granted"), "{from}");
    }
    d.rename(&"o", &"p").unwrap();
    assert_eq!(all.walk("p"), Ok(At::Object(ID)));

    // Its directory goes, and moves.
    all.rename(&"a/b/c", &"c").unwrap();
    assert_eq!(there.walk("x"), Ok(At::Object(ID)));
    all.open("c").unwrap().unlink(&"x", false).unwrap();
    all.unlink(&"c", true).unwrap();
    assert_eq!(there.walk(""), err("no_such_object"));
}

/// The client goes on by itself, so a program that has a [`Namespace`] says the
/// same paths on either kind of session.
#[test]
fn the_clients_paths_lead_through() {
    let (p, ..) = followed();
    let c = p.client(MOST);
    let mut all = c.directory(MOST);
    fill(&mut all);
    let [a, b] = ["a", "a/b"].map(|path| stored(&mut all, path));
    let (somebody, d) = p.somebody(root_id(), MOST);
    let caller = somebody.process.caller();
    let mut both = [d.of.channel, c.directory(MOST).of.channel].map(|session| {
        let names: Namespace<'_, _, 1> = Namespace::given(&caller, session, Variables::default());
        names
    });
    for (path, follow) in [
        ("/a", true),
        ("/a/b", true),
        ("/a/b/c", true),
        ("/a/b/c/x", true),
        ("/a/s", false),
        ("/a/s", true),
        ("/a/s/x", true),
        ("/a/none/x", true),
        ("/a/b/none", true),
        ("/a/b/c/x/y", true),
        ("/a/b/c/none/y", true),
        ("/none", true),
    ] {
        let [one, other] = both.each_mut().map(|names| {
            let found = names.walk(path.as_bytes(), From::Table, follow, Until::Never);
            found.map(|f| (f.object, f.path.to_vec()))
        });
        assert_eq!(one, other, "{path}");
    }
    let [names, _] = &mut both;
    let mut opened = names.open(b"/a/s", From::Table, Until::Never).unwrap();
    // From a directory that is open, and not from the root.
    let found = names.walk(b"x", From::Open(&mut opened), true, Until::Never);
    assert_eq!(found.unwrap().object, Some(ID));
    let _ = (a, b);
}

/// Whoever follows hears of a change once it is stored and before those who
/// watch, or the client, and of nothing that isn't stored. It hears of every
/// directory, by the IDs for everybody outside.
#[test]
fn whoever_follows_hears_first() {
    let (p, ear, faults) = followed();
    let c = p.client(MOST);
    let mut root = c.directory(MOST);
    fill(&mut root);
    let [a, b, c_] = ["a", "a/b", "a/b/c"].map(|path| stored(&mut root, path));
    let last = |ear: &Ear| ear.heard.borrow().last().unwrap().0.clone();
    let want = Heard::from([
        (root_id(), (None, true)),
        (a, (Some(root_id()), true)),
        (b, (Some(a), true)),
        (c_, (Some(b), true)),
    ]);
    assert_eq!(last(ear), want);

    *ear.bells.borrow_mut() = Some(Box::new(p.bells()));
    let count = p.bells();
    let watcher = p.client(&["lookup", "list"]);
    let mut there = watcher.directory(&["lookup", "list"]);
    let mut list = there.collection("").unwrap();
    list.watch(None).unwrap();
    type Change = fn(&mut Dir) -> Result<(), String>;
    // Each with whether it moves or makes a directory. One that only names an
    // object leaves all directories where they are, and what is said of them.
    let changes: [(Change, bool); 6] = [
        (|d| d.make_directory(&"new"), true),
        (|d| d.link(&"x", ID), false),
        (|d| d.rename(&"a/b", &"b"), true),
        (|d| d.rename(&"new", &"b/new"), true),
        (|d| d.unlink(&"x", false), false),
        (|d| d.rename(&"b", &"a/b"), true),
    ];
    for (i, (change, of_directories)) in changes.into_iter().enumerate() {
        let (woken, told) = (count(), ear.heard.borrow().len());
        faults.after(0, Fault::Fails);
        assert_eq!(change(&mut root), err("storage_failed"), "{i}");
        assert!(!faults.end());
        // It may have broken something, so whoever follows hears how it is.
        let was = last(ear);
        assert_eq!(change(&mut root), Ok(()), "{i}");
        let heard = ear.heard.borrow();
        let (now, by_then) = heard.last().unwrap();
        assert!(heard.len() > told, "{i}");
        assert_eq!(*now != was, of_directories, "{i}");
        assert_eq!(*by_then, woken, "{i}: somebody was woken before");
        assert!(count() > woken, "{i}");
    }
    // Reading tells nobody anything, and neither does a refusal.
    let told = ear.heard.borrow().len();
    root.walk("a/b").unwrap();
    assert_eq!(root.unlink(&"a", true), err("not_empty"));
    assert_eq!(ear.heard.borrow().len(), told);
}
