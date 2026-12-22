// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The name service over stored directories: the IDs that its answers give,
//! who may bind one by its ID, `aspis.base`, the errors of a store, and that
//! nobody who watches is told of a change before it is stored (ADR 0078,
//! rules 7 and 11; ADR 0014, rule 5).

#[path = "common/place.rs"]
#[allow(dead_code)]
mod place;

use std::{
    cell::{Cell, RefCell},
    rc::Rc,
};

use aspis_call::stream::EndReason;
use aspis_interfaces::aspis::{
    base::v1::{self as base, methods as asking},
    collection::v1 as collection,
    directory::v1 as directory,
};
use aspis_names::{
    server::NETWORK_ROLE,
    testing::stored::{Fault, Faults, Memory, directory as id, dump, minted, node, read_again},
    tree::{DirId, Refused, Tree, make_root},
};
use aspis_object_id::{Class, Uuid, well_known};
use idl_rt::{meta::InterfaceMeta, wire::Reader};
use place::{Allows, At, Client, Dir, GROUPS, MOST, NOW, Place, service, u};

const COUNT: u64 = 5_000;
/// An object of no class that matters here.
const ID: [u8; 32] = [7; 32];
const ALL: [&InterfaceMeta; 3] = [&directory::META, &collection::META, &base::META];

fn all() -> Vec<Allows<'static>> {
    ALL.iter().map(|m| (*m, None)).collect()
}

fn err<T>(e: &str) -> Result<T, String> {
    Err(e.to_owned())
}

type Stored = Place<Memory>;

/// A service over this store.
fn over(mut m: Memory) -> (Stored, Rc<Faults>) {
    let tree: &'static mut Tree = Box::leak(Box::new(Tree::VACANT));
    tree.start_stored(&mut m, COUNT, &node(), &id(0));
    let faults = m.faults.clone();
    (Place::over(tree, m), faults)
}

fn empty() -> Memory {
    let mut m = Memory::new();
    make_root(&mut m, &id(0)).unwrap();
    m
}

/// `/a` and `/b` with `/a/x`, by a client.
fn sample() -> (Stored, Rc<Faults>, Client, Dir) {
    let (p, faults) = over(empty());
    let c = p.client(MOST);
    let mut root = c.directory(MOST);
    root.make_directory(&"a").unwrap();
    root.make_directory(&"b").unwrap();
    root.open("a").unwrap().link(&"x", ID).unwrap();
    (p, faults, c, root)
}

fn own(n: fn(Uuid) -> Option<aspis_object_id::ObjectId>) -> [u8; 32] {
    n(node()).unwrap().octets()
}

/// Every answer about a stored directory gives its ID, and it is the same
/// one everywhere.
#[test]
fn answers_give_the_id() {
    let (_p, _, _c, mut root) = sample();
    let (a, b) = (id(100), id(101));
    assert_eq!(root.walk(""), Ok(At::Stored(id(0))));
    assert_eq!(root.walk("a"), Ok(At::Stored(a)));
    assert_eq!(root.walk("a/x"), Ok(At::Object(ID)));
    assert_eq!(root.open("a").unwrap().id, Some(a));
    assert_eq!(root.open("b").unwrap().id, Some(b));
    // A moved one keeps it.
    root.rename(&"b", &"a/c").unwrap();
    assert_eq!(root.walk("a/c"), Ok(At::Stored(b)));
    let mut l = root.collection("a").unwrap();
    let req = collection::methods::list::Request {
        after_key: None,
        limit: None,
        unknown_: u(),
    };
    let page = l.of.list(&NOW, req).unwrap();
    let rows = page.rows.iter().map(|r| (r.key.to_vec(), r.object));
    let rows: Vec<_> = rows.collect();
    assert_eq!(rows, [(b"c".to_vec(), Some(b)), (b"x".to_vec(), Some(ID))]);
}

/// Who may bind a directory by its ID: the holder of a grant that names it,
/// and of `/`, by either of its IDs, the holder of a grant for `/`. A grant
/// for `/` reaches what is below by a session alone, and one for `//` never.
#[test]
fn a_bind_names_a_directory_with_a_grant_for_it() {
    let root = own(well_known::root_directory);
    let other = {
        let other = Uuid::v8_from_hash(&[0x24; 16]);
        well_known::root_directory(other).unwrap().octets()
    };
    let (none, refused) = (Some("no_such_object"), Some("bind_refused"));
    let (a, b) = (Some(id(100)), Some(id(101)));
    let me = Some(service());
    for (role, names, asks, want) in [
        (None, None, None, [None, None, none]),
        (None, None, Some(id(0)), [None; 3]),
        (None, None, Some(root), [None; 3]),
        (None, None, a, [none; 3]),
        (None, None, Some(other), [none; 3]),
        (None, None, Some(id(77)), [none; 3]),
        (Some(NETWORK_ROLE), None, a, [none; 3]),
        (Some(NETWORK_ROLE), None, Some(id(0)), [none; 3]),
        (Some(NETWORK_ROLE), None, Some(root), [none; 3]),
        (None, a, None, [None; 3]),
        (None, a, a, [None; 3]),
        (None, a, b, [none; 3]),
        (None, a, Some(id(0)), [none; 3]),
        (None, Some(root), None, [None; 3]),
        (None, Some(id(77)), None, [none; 3]),
        (None, Some(other), None, [none; 3]),
        (None, None, me, [none, none, None]),
        (None, me, None, [refused, refused, None]),
    ] {
        let (p, _, _c, _root) = sample();
        let c = p.client_with(role, names, &all());
        for (i, want) in ALL.into_iter().zip(want) {
            let what = format!("{role:?} {names:?} {asks:?} {}", i.name);
            let r = c.bind_as(i, asks, None);
            assert_eq!(r.as_ref().err(), want.as_ref(), "{what}");
            if let Ok(s) = r
                && i.id == directory::ID
            {
                // It is the one that was meant.
                let there = c.dir(s).walk("x").is_ok();
                assert_eq!(there, names == a, "{what}");
            }
        }
    }
    // A volatile service has none of these.
    let p = Place::new();
    for (names, asks) in [(None, Some(root)), (Some(id(0)), None)] {
        let c = p.client_with(None, names, &all());
        for i in ALL {
            assert_eq!(c.bind_as(i, asks, None).err(), none);
        }
    }
}

/// `entries` of a directory's attributes.
fn entries(attributes: &[u8]) -> u32 {
    let mut r = Reader::new(attributes);
    let n = r.u32().unwrap();
    // The struct's tail, which has no field yet.
    assert_eq!((r.u32().unwrap(), attributes.len()), (0, 8));
    n
}

#[test]
fn a_stored_directory_describes_itself() {
    let (p, faults, _c, mut root) = sample();
    let c = p.client_with(None, Some(id(100)), &all());
    let at_top = p.client_with(None, None, &all());
    let on = |c: &Client, asks: Option<[u8; 32]>| {
        let channel = c.bind_as(&base::META, asks, None).unwrap();
        let mut b = base::Client { channel };
        for (interface, minor) in [
            (base::ID, Some(base::MINOR)),
            (collection::ID, Some(collection::MINOR)),
            (directory::ID, Some(directory::MINOR)),
            ([9; 32], None),
        ] {
            let req = base::types::InterfaceReq {
                interface,
                major: 1,
                min_minor: 0,
            };
            let req = asking::supports::Request { req, unknown_: u() };
            assert_eq!(b.supports(&NOW, req).unwrap().minor, minor);
        }
        let r = b.describe(&NOW, asking::describe::Request { unknown_: u() });
        let i = r.unwrap().info;
        assert_eq!(i.class, Class::DIRECTORY.0);
        assert_eq!(i.r#type, Some(well_known::directory_type().octets()));
        assert!(i.publisher.is_none() && i.catalog_entry.is_none());
        let served = i.interfaces.iter().map(|v| (v.interface, v.major));
        let mut served: Vec<_> = served.collect();
        served.sort();
        let mut want = [(base::ID, 1), (collection::ID, 1), (directory::ID, 1)];
        want.sort();
        assert_eq!(served, want);
        (i.object, i.attributes.map(|a| entries(&a)))
    };
    assert_eq!(on(&c, None), (id(100), Some(1)));
    // The root says its own ID, by whichever it was named.
    let top = own(well_known::root_directory);
    assert_eq!(on(&at_top, Some(top)), (id(0), Some(2)));
    root.open("a").unwrap().link(&"y", ID).unwrap();
    assert_eq!(on(&c, None), (id(100), Some(2)));
    // One whose storage failed still says what it is, but not how much it
    // has.
    faults.after(2, Fault::Stops { made: false });
    let e = root.open("a").unwrap().link(&"z", ID);
    assert_eq!(e, err("storage_failed"));
    assert_eq!(on(&c, None), (id(100), None));
}

/// When a commit starts, nobody has been woken: not by any kind of change,
/// and not in any of its directories. When it is done, they are.
#[test]
fn nobody_is_told_before_the_commit() {
    let mut m = empty();
    let asked: Rc<Cell<Option<u64>>> = Rc::default();
    type Bells = Rc<RefCell<Option<Box<dyn Fn() -> u64>>>>;
    let bells: Bells = Rc::default();
    {
        let (asked, bells) = (asked.clone(), bells.clone());
        m.at_commit = Some(Rc::new(move || {
            asked.set(bells.borrow().as_ref().map(|b| b()));
        }));
    }
    let (p, faults) = over(m);
    let c = p.client(MOST);
    let mut root = c.directory(MOST);
    for d in ["d", "e"] {
        root.make_directory(&d).unwrap();
    }
    root.open("d").unwrap().link(&"x", ID).unwrap();
    *bells.borrow_mut() = Some(Box::new(p.bells()));
    let count = p.bells();
    // Somebody watches each of the three. A client may have two streams.
    let mut lists = Vec::new();
    for d in ["", "d", "e"] {
        let watcher = p.client(&["lookup", "list"]);
        let mut there = watcher.directory(&["lookup", "list"]);
        let mut l = there.collection(d).unwrap();
        let (stream, after) = l.watch(None).unwrap();
        lists.push((l, stream, after));
    }
    type Change = fn(&mut Dir) -> Result<(), String>;
    // How often the three are woken. A rename wakes the directory it leaves
    // and the one it goes to, though they may be one.
    let changes: [(u64, Change); 9] = [
        (1, |d| d.link(&"o", ID)),
        (1, |d| d.link_symbolic(&"s", &"x")),
        (1, |d| d.link_variant(&"v", &"x")),
        (1, |d| d.make_directory(&"new")),
        (1, |d| d.unlink(&"s", false)),
        (1, |d| d.unlink(&"new", true)),
        (2, |d| d.rename(&"o", &"p")),
        (2, |d| d.rename(&"d/x", &"e/x")),
        (2, |d| d.rename(&"e", &"d/e")),
    ];
    for (i, (dirs, change)) in changes.into_iter().enumerate() {
        let before = count();
        // Each call of the store fails once, the commit last, and nobody is
        // told. Then none does.
        let mut each = 0..20;
        let calls = loop {
            let call = each.next().expect("a change of so many calls");
            faults.after(call, Fault::Fails);
            let (r, at_commit) = (change(&mut root), asked.take());
            if faults.end() {
                assert_eq!(r, Ok(()), "change {i}");
                asked.set(at_commit);
                break call;
            }
            assert_eq!(r, err("storage_failed"), "change {i}, call {call}");
            assert_eq!(count(), before, "change {i}, call {call}");
        };
        assert!(calls >= 3, "change {i}: two pages and a commit");
        assert_eq!(asked.take(), Some(before), "change {i}: told too soon");
        assert_eq!(count(), before + dirs, "change {i}");
    }
    for (l, stream, after) in &mut lists {
        assert!(!l.drain(*stream, after).unwrap().is_empty());
    }
}

/// A damaged directory answers so to each method that has an error for it,
/// and the others go on.
#[test]
fn a_damaged_directory() {
    let mut m = empty();
    {
        let mut t: Box<Tree> = Box::new(Tree::VACANT);
        t.start_stored(&mut m, COUNT, &node(), &id(0));
        let mut c = t.with(&mut m);
        c.make_directory(DirId::ROOT, b"a").unwrap();
        c.make_directory(DirId::ROOT, b"b").unwrap();
        c.link(DirId::ROOT, b"o", &ID).unwrap();
    }
    let mut pages = m.get(&id(100)).unwrap();
    pages[0][9] ^= 1;
    m.set(id(100), pages);
    let (p, _) = over(m);
    let c = p.client(MOST);
    let mut root = c.directory(MOST);
    assert_eq!(root.walk("a"), err("damaged"));
    assert_eq!(root.walk("a/x"), err("damaged"));
    assert_eq!(root.open("a").err(), Some("damaged".into()));
    assert_eq!(root.collection("a").err(), Some("damaged".into()));
    assert_eq!(root.unlink(&"a", true), err("damaged"));
    assert_eq!(root.rename(&"a", &"c"), err("damaged"));
    assert_eq!(root.rename(&"o", &"a/o"), err("damaged"));
    assert_eq!(root.walk("b"), Ok(At::Stored(id(101))));
    // Its entry is there for whoever lists.
    let names = root.collection("").unwrap().page(None, Some(8)).unwrap().0;
    assert_eq!(names, ["a", "b", "o"]);
    // By its ID, it says what it is, and answers nothing else.
    let c = p.client_with(None, Some(id(100)), &all());
    let mut d = c.directory(&GROUPS);
    for r in [
        d.walk("").map(drop),
        d.open("").map(drop),
        d.link(&"x", ID),
        d.link_symbolic(&"x", &"y"),
        d.link_variant(&"x", &"y"),
        d.make_directory(&"x"),
        d.unlink(&"x", false),
        d.rename(&"x", &"y"),
        d.mount(&"x", ID),
    ] {
        assert_eq!(r, err("damaged"));
    }
    let mut l = c.collection();
    assert_eq!(l.page(None, None), Err("internal"));
    assert_eq!(l.watch(None), err("internal"));
    let channel = c.bind_as(&base::META, None, None).unwrap();
    let mut b = base::Client { channel };
    let r = b.describe(&NOW, asking::describe::Request { unknown_: u() });
    let i = r.unwrap().info;
    assert_eq!((i.object, i.attributes.is_none()), (id(100), true));
}

/// Nobody knows whether a commit was made. Its directories say so from then
/// on, and those who watch them are woken, to find their streams at an end.
/// The next start has the change or hasn't, and all goes on.
#[test]
fn a_commit_that_nobody_can_speak_for() {
    for made in [false, true] {
        let (p, faults, c, mut root) = sample();
        let mut a = root.open("a").unwrap();
        let mut on_b = root.collection("b").unwrap();
        let mut on_a = root.collection("a").unwrap();
        let other = p.client(MOST);
        let mut on_top = other.collection();
        let (s_a, mut from_a) = on_a.watch(None).unwrap();
        let (s_b, mut from_b) = on_b.watch(None).unwrap();
        let (s_top, mut from_top) = on_top.watch(None).unwrap();
        let count = p.bells();
        let before = count();
        // The call after a change's two writes of one directory.
        faults.after(2, Fault::Stops { made });
        assert_eq!(a.link(&"y", ID), err("storage_failed"));
        assert_eq!(count(), before + 1, "those of `/a`, and no others");
        for r in [
            a.walk("x").map(drop),
            root.walk("a/x").map(drop),
            root.open("a").map(drop),
            a.link(&"z", ID),
            root.unlink(&"a", true),
        ] {
            assert_eq!(r, err("storage_failed"));
        }
        assert_eq!(on_a.page(None, None), Err("internal"));
        assert_eq!(on_a.pull(s_a, &mut from_a), Err(EndReason::CLOSED));
        // The others can be read, but their changes surely aren't made.
        assert_eq!(on_b.pull(s_b, &mut from_b), Ok(vec![]));
        assert_eq!(on_top.pull(s_top, &mut from_top), Ok(vec![]));
        assert_eq!(root.walk("b"), Ok(At::Stored(id(101))));
        assert_eq!(root.link(&"o", ID), err("storage_failed"));
        assert_eq!(root.walk("o"), err("no_such_entry 0"));
        assert_eq!(p.entries(), 2);
        drop(c);
    }
}

/// When a change can't be taken back either, its directory is broken. The
/// client learns that, whatever had failed first, and those who watch are
/// woken to find their streams at an end.
#[test]
fn a_change_that_cannot_be_taken_back() {
    for fault in [Fault::Fails, Fault::NoSpace] {
        let (p, faults, _c, mut root) = sample();
        let mut a = root.open("a").unwrap();
        let mut on_a = root.collection("a").unwrap();
        let (stream, mut from) = on_a.watch(None).unwrap();
        let count = p.bells();
        let before = count();
        faults.from(2, fault);
        assert_eq!(a.link(&"y", ID), err("storage_failed"), "{fault:?}");
        faults.end();
        assert_eq!(count(), before + 1, "{fault:?}");
        assert_eq!(a.walk("x"), err("storage_failed"), "{fault:?}");
        let r = on_a.pull(stream, &mut from);
        assert_eq!(r, Err(EndReason::CLOSED), "{fault:?}");
        // The others go on.
        root.open("b").unwrap().link(&"y", ID).unwrap();
    }
}

/// Each method's errors, as its interface declares them.
fn declared(method: &str) -> Vec<String> {
    let idl = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../interfaces/aspis/directory/v1.idl"
    );
    let idl = std::fs::read_to_string(idl).unwrap();
    let (_, of) = idl.split_once(&format!(" {method}(")).expect("a method");
    let (_, of) = of.split_once("error(").unwrap();
    let (list, _) = of.split_once(")").unwrap();
    list.split(',').map(|e| e.trim().to_owned()).collect()
}

/// Whatever a store does, each method answers with an error that it
/// declares. A removal needs room too.
#[test]
fn every_answer_is_declared() {
    type Change = fn(&mut Dir) -> Result<(), String>;
    let changes: [(&str, Change); 7] = [
        ("link", |d| d.link(&"new", ID)),
        ("link_symbolic", |d| d.link_symbolic(&"new", &"x")),
        ("link_variant", |d| d.link_variant(&"new", &"x")),
        ("make_directory", |d| d.make_directory(&"new")),
        ("unlink", |d| d.unlink(&"o", false)),
        ("unlink", |d| d.unlink(&"e", true)),
        ("rename", |d| d.rename(&"o", &"a/o")),
    ];
    let mut full = 0;
    for (method, change) in changes {
        let declared = declared(method);
        assert!(declared.contains(&"storage_failed".to_owned()), "{method}");
        for fault in [
            Fault::Fails,
            Fault::NoSpace,
            Fault::Stops { made: true },
            Fault::Unknown { made: false },
        ] {
            for lasts in [false, true] {
                for call in 0..12 {
                    let (_p, faults, _c, mut root) = sample();
                    root.link(&"o", ID).unwrap();
                    root.make_directory(&"e").unwrap();
                    match lasts {
                        false => faults.after(call, fault),
                        true => faults.from(call, fault),
                    }
                    let r = change(&mut root);
                    let Err(e) = r else {
                        assert!(call > 2, "{method}: {fault:?} in call {call}");
                        break;
                    };
                    assert!(declared.contains(&e), "{method}: {e}, {fault:?} in {call}");
                    full += u32::from(e == "directory_full");
                }
            }
        }
    }
    assert!(full > 0);
}

/// `not_storable` for the node's own IDs, before that one of them is a
/// directory's; and a store without room is `directory_full`.
#[test]
fn what_a_store_refuses() {
    let (_p, faults, _c, mut root) = sample();
    for n in [well_known::node_object, well_known::root_directory] {
        assert_eq!(root.link(&"n", own(n)), err("not_storable"));
    }
    assert_eq!(root.link(&"n", id(50)), err("is_a_directory"));
    root.link(&"n", service()).unwrap();
    faults.after(0, Fault::NoSpace);
    assert_eq!(root.link(&"m", ID), err("directory_full"));
    assert_eq!(root.walk("m"), err("no_such_entry 0"));
    root.link(&"m", ID).unwrap();
    // A removal is written too, so it needs room, and is refused without it.
    faults.after(2, Fault::NoSpace);
    assert_eq!(root.unlink(&"m", false), err("directory_full"));
    assert_eq!(root.walk("m"), Ok(At::Object(ID)));
    root.unlink(&"m", false).unwrap();
    // A volatile service keeps an ID of the node's own as long as it lasts.
    let p = Place::new();
    let c = p.client(MOST);
    let mut root = c.directory(MOST);
    root.link(&"n", own(well_known::node_object)).unwrap();
}

/// A client that comes back after a restart goes on from where it was, or is
/// told to start again.
#[test]
fn a_reader_comes_back() {
    let mut m = empty();
    let mut t: Box<Tree> = Box::new(Tree::VACANT);
    t.start_stored(&mut m, COUNT, &node(), &id(0));
    let mut c = t.with(&mut m);
    c.make_directory(DirId::ROOT, b"d").unwrap();
    c.link(DirId::ROOT, b"x", &minted(Class::FILE, 1)).unwrap();
    let here = t.feed(DirId::ROOT).unwrap().1.last();
    let mut c = t.with(&mut m);
    c.unlink(DirId::ROOT, b"x", false).unwrap();
    c.link(DirId::ROOT, b"y", &ID).unwrap();
    assert_eq!(dump(&read_again::<512, 64, 64, 256>(&m, 1)), dump(&t));
    assert_eq!(t.check(DirId::ROOT), Ok::<(), Refused>(()));
    m.restart();
    let (p, _) = over(m);
    let c = p.client(MOST);
    let mut l = c.collection();
    let (stream, mut after) = l.watch(Some(here)).unwrap();
    let missed = l.drain(stream, &mut after).unwrap();
    let want = [("x", 1, true), ("y", 1, false)].map(|(n, k, g)| (n.to_owned(), k, g));
    assert_eq!(missed, want);
    // The root's floor is still where it was made.
    l.watch(Some(1)).unwrap();
}
