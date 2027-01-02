// SPDX-FileCopyrightText: 2026-2027 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The name service on `aspis-session`'s loop and its fake kernel: what each
//! method does and refuses, who may do what, and what becomes of sessions and
//! streams when a directory goes (ADR 0078; ADR 0079).

#[path = "common/place.rs"]
mod place;

use std::{cell::RefCell, rc::Rc};

use aspis_call::{
    badge::Badge,
    limits::{Tables, Timing, check},
    session::Lookup,
    stream::EndReason,
};
use aspis_interfaces::aspis::{
    base::v1::{self as base, methods as asking},
    collection::v1 as collection,
    directory::v1 as directory,
    lifecycle::v1::{
        self as lifecycle,
        methods::{alive, stop},
    },
};
use aspis_names::{
    name::MAX_PATH,
    server::{LIMITS, NETWORK_ROLE, Names, SERVED, TRUSTED_ROLE, WATCHED},
    tree::DIRECTORIES,
};
use aspis_session::{
    Rt, Session, Until,
    stream::{Pull, Pulled},
    testing::{Fault, Op},
};
use idl_rt::channel::{CapOps as _, Deadline};
use place::{At, Dir, GROUPS, List, MOST, Member, NOW, Place, members, service, u};

/// An object of no class that matters here.
const ID: [u8; 32] = [7; 32];

fn names(v: &[&str]) -> Vec<String> {
    v.iter().map(|s| (*s).to_owned()).collect()
}

fn member(name: &str, kind: u8, gone: bool) -> Member {
    (name.to_owned(), kind, gone)
}

fn err<T>(e: &str) -> Result<T, String> {
    Err(e.to_owned())
}

/// The limits hold together for the four interfaces, no message of theirs
/// needs a buffer, and the server fits the stack of the thread that starts
/// it, twice.
#[test]
fn the_server_is_small() {
    let tables = Tables {
        grants: 8,
        accounts: 10,
        badges: 72,
        streams: 20,
        cells: 30,
        marks: 0,
    };
    assert_eq!(Tables::for_limits(&LIMITS), Some(tables));
    check(&LIMITS, &Timing::at(24_000_000), &tables, &SERVED).unwrap();
    for m in SERVED.iter().flat_map(|s| s.meta.methods) {
        assert!(!m.request.may_spill && !m.reply.unwrap().may_spill);
    }
    let size = size_of::<Names<'static, Rt>>();
    println!("the server takes {size} octets");
    assert!(size <= 64 << 10, "{size}");
    // All the streams of all clients can be on directories of their own.
    let most = usize::from(LIMITS.grants) * usize::from(LIMITS.streams.max);
    assert!(WATCHED >= most, "{most} streams, and {WATCHED} slots");
}

/// The root server's questions, on a session that no bind gives: whether the
/// service still takes calls, and the one before a shutdown stops it.
#[test]
fn the_root_server_asks_and_nobody_else() {
    let p = Place::new();
    let mut root = p.lifecycle();
    root.alive(&NOW, alive::Request { unknown_: u() }).unwrap();
    root.stop(&NOW, stop::Request { unknown_: u() }).unwrap();
    // It answers again after it was to stop, and serves its clients.
    root.alive(&NOW, alive::Request { unknown_: u() }).unwrap();
    // The checks refuse a manifest with such a grant. It would be of no use.
    for object in [None, Some(service())] {
        let c = p.client_with(None, object, &[(&lifecycle::META, None)]);
        let got = c.bind_as(&lifecycle::META, object, None).err();
        assert!(got.is_some(), "a client may ask the service to stop");
    }
    let mut d = p.client(MOST).directory(MOST);
    d.make_directory(&"bin").unwrap();
}

/// Two clients: one makes and moves things, the other looks and lists.
#[test]
fn two_clients_share_a_tree() {
    let p = Place::new();
    let (a, b) = (p.client(MOST), p.client(&["lookup", "list"]));
    let mut a = a.directory(MOST);
    let mut root = b.directory(&["lookup", "list"]);
    a.make_directory(&"bin").unwrap();
    a.make_directory(&"tmp").unwrap();
    a.link(&"bin/x", ID).unwrap_err();
    a.link(&"self", ID).unwrap();
    let mut bin = a.open("bin").unwrap();
    bin.link(&"sh", ID).unwrap();
    bin.link_symbolic(&"bash", &"sh").unwrap();
    bin.link_variant(&"cc", &"/$(SYSTYPE)/$(ARCH)/cc").unwrap();

    assert_eq!(root.walk(""), Ok(At::Directory));
    assert_eq!(root.walk("bin"), Ok(At::Directory));
    assert_eq!(root.walk("bin/sh"), Ok(At::Object(ID)));
    let bash = At::Link(3, b"sh".to_vec(), 8);
    assert_eq!(root.walk("bin/bash"), Ok(bash.clone()));
    let cc = At::Link(4, b"/$(SYSTYPE)/$(ARCH)/cc".to_vec(), 6);
    assert_eq!(root.walk("bin/cc/lib"), Ok(cc.clone()));
    assert_eq!(root.walk("bin/zsh"), err("no_such_entry 3"));
    assert_eq!(root.walk("bin/sh/x"), err("not_a_directory 6"));
    assert_eq!(root.walk("bin/.."), err("invalid_path"));
    // A session is on its directory, and reaches nothing above it.
    let mut there = root.open("bin").unwrap();
    assert_eq!(there.walk("sh"), Ok(At::Object(ID)));
    assert_eq!(there.walk("bin"), err("no_such_entry 0"));
    // An open ends where a walk does.
    let open = |d: &mut Dir, path: &str| {
        let r = d.open_as(path, directory::ID, 1, 0);
        r.map(|r| r.map(drop))
    };
    assert_eq!(open(&mut root, "bin/bash/x"), Ok(Err(bash.clone())));
    assert_eq!(open(&mut root, "bin/sh"), err("not_a_directory 6"));
    assert_eq!(open(&mut root, "x"), err("no_such_entry 0"));
    assert_eq!(open(&mut root, "/bin"), err("invalid_path"));
    assert_eq!(root.list("bin/bash", 0).unwrap().err(), Some(bash));
    assert_eq!(root.list("bin/cc/x", 0).unwrap().err(), Some(cc));
    assert_eq!(
        root.collection("self").err(),
        Some("not_a_directory 4".into())
    );

    // Pages, in the order of the keys, the other client's changes too.
    let mut l = root.collection("bin").unwrap();
    let (page, more, position) = l.page(None, None).unwrap();
    assert_eq!((page, more), (names(&["bash", "cc", "sh"]), false));
    a.rename(&"bin/cc", &"bin/c89").unwrap();
    a.rename(&"self", &"bin/a").unwrap();
    let (page, more, now) = l.page(None, None).unwrap();
    assert_eq!((page, more), (names(&["a", "bash", "c89"]), true));
    assert!(now > position);
    let (page, more, _) = l.page(Some("c89"), Some(8)).unwrap();
    assert_eq!((page, more), (names(&["sh"]), false));
    assert_eq!(l.page(None, Some(0)).unwrap().0, names(&[]));

    // Both kinds of removal, and what each refuses.
    assert_eq!(a.unlink(&"bin", true), err("not_empty"));
    assert_eq!(a.unlink(&"bin", false), err("is_a_directory"));
    assert_eq!(bin.unlink(&"sh", true), err("not_a_directory 2"));
    assert_eq!(bin.unlink(&"zsh", false), err("no_such_entry 0"));
    assert_eq!(bin.link(&"sh", ID), err("entry_exists"));
    assert_eq!(bin.link_variant(&"v", &"$(HOME)"), err("unknown_variable"));
    assert_eq!(bin.link_symbolic(&"v", &""), err("invalid_path"));
    // A symbolic link that looks like a variant one is kept as it is.
    bin.link_symbolic(&"s", &"$(HOME)").unwrap();
    assert_eq!(there.walk("s"), Ok(At::Link(3, b"$(HOME)".to_vec(), 1)));
    assert_eq!(a.rename(&"bin", &"bin/x"), err("inside_itself"));
    assert_eq!(a.rename(&"bin", &"tmp"), err("entry_exists"));
    // A rename says which of its paths went wrong, and `from` comes first.
    for (from, to, e) in [
        ("bin/sh/x", "y", "not_a_directory 6"),
        ("bin/s/x", "bin/sh/y", "not_a_directory 5"),
        ("bin/sh", "bin/sh/y", "not_a_directory 6 of to"),
        ("bin/sh", "bin/s/y", "not_a_directory 5 of to"),
        ("zz/x", "q/y", "no_such_entry 0"),
        ("bin/zz", "q/y", "no_such_entry 3"),
        ("bin/sh", "zz/y", "no_such_entry 0 of to"),
        ("bin/sh", "bin/zz/y", "no_such_entry 3 of to"),
    ] {
        assert_eq!(a.rename(&from, &to), err(e), "{from} to {to}");
    }
    for name in ["a", "bash", "c89", "sh", "s"] {
        bin.unlink(&name, false).unwrap();
    }
    a.unlink(&"bin", true).unwrap();
    assert_eq!(root.walk("bin"), err("no_such_entry 0"));
    assert_eq!(p.entries(), 1);
}

/// Calls each of the ten methods, and says which the session has. None of
/// them changes the tree.
fn methods(d: &mut Dir) -> [bool; 10] {
    let has = |r: Result<(), String>| match r {
        Err(e) if e == "method_not_granted" => false,
        Ok(()) => true,
        // It ran, as far as its refusal.
        Err(e) => {
            assert!(["invalid_path", "not_supported"].contains(&&*e), "{e}");
            true
        }
    };
    let bad = &"..";
    [
        has(d.walk("").map(drop)),
        has(d.open("").map(drop)),
        has(d.collection("").map(drop)),
        has(d.link(bad, ID)),
        has(d.link_symbolic(bad, &"x")),
        has(d.link_variant(bad, &"x")),
        has(d.make_directory(bad)),
        has(d.unlink(bad, false)),
        has(d.rename(bad, bad)),
        has(d.mount(bad, ID)),
    ]
}

/// For each set of groups, a session has the methods of its groups, and one
/// that it opens has exactly the same.
#[test]
fn an_open_never_widens() {
    for set in 0..16_usize {
        let p = Place::new();
        let maker = p.client(MOST);
        maker.directory(MOST).make_directory(&"d").unwrap();
        let has: Vec<&str> = GROUPS
            .iter()
            .enumerate()
            .filter(|(i, _)| set >> i & 1 != 0)
            .map(|(_, g)| *g)
            .collect();
        // The grant allows more, so it isn't what holds the new session.
        let c = p.client(&GROUPS);
        if set == 0 {
            // A session without a method is of no use, and isn't made.
            let r = c.bind_as(&directory::META, None, Some(&has));
            assert_eq!(r.err(), Some("no_such_object"));
            continue;
        }
        let of = |g: &str| has.contains(&g);
        let (lookup, list, change, mount) = (of("lookup"), of("list"), of("change"), of("mount"));
        let want = [
            lookup, lookup, list, change, change, change, change, change, change, mount,
        ];
        let mut d = c.directory(&has);
        assert_eq!(methods(&mut d), want, "{has:?}");
        if lookup {
            let mut below = d.open("d").unwrap();
            assert_eq!(methods(&mut below), want, "{has:?}, opened");
            // Nor does the next.
            let mut again = below.open("").unwrap();
            assert_eq!(methods(&mut again), want, "{has:?}, opened twice");
        } else {
            assert_eq!(d.open("d").err(), Some("method_not_granted".into()));
        }
        // A grant with these groups gives no more to a bind for others.
        let narrow = p.client(&has);
        for g in GROUPS {
            let r = narrow.bind_as(&directory::META, None, Some(&[g]));
            assert_eq!(r.is_ok(), of(g), "{g} from {has:?}");
        }
    }
}

/// Without `lookup`, a session lists or changes its own directory alone.
/// Whatever path goes below it is refused in the same way, so its answer
/// doesn't say what is there (ADR 0078, rule 6).
#[test]
fn nobody_goes_down_without_lookup() {
    let p = Place::new();
    let mut maker = p.client(MOST).directory(MOST);
    maker.make_directory(&"a").unwrap();
    maker.make_directory(&"a/b").unwrap_err();
    let mut a = maker.open("a").unwrap();
    a.make_directory(&"b").unwrap();
    a.link_symbolic(&"s", &"//secret/target").unwrap();
    a.open("b").unwrap().link(&"hidden", ID).unwrap();
    maker.link(&"mine", ID).unwrap();
    let paths = [
        "a",
        "a/b",
        "a/s",
        "a/zz",
        "zz",
        "a/b/hidden",
        "mine",
        "..",
        "/a",
    ];

    let no = "method_not_granted".to_owned();
    let mut lists = p.client(&["list"]).directory(&["list"]);
    for path in paths {
        assert_eq!(lists.list(path, 0).err(), Some(no.clone()), "{path}");
        assert_eq!(lists.walk(path), Err(no.clone()));
    }
    let mut own = lists.collection("").unwrap();
    let (page, ..) = own.page(None, None).unwrap();
    assert_eq!(page, names(&["a", "mine"]));

    let mut changes = p.client(&["change"]).directory(&["change"]);
    for path in paths.into_iter().filter(|p| p.contains('/')) {
        assert_eq!(changes.rename(&path, &"x"), Err(no.clone()), "{path}");
        assert_eq!(changes.rename(&"mine", &path), Err(no.clone()), "{path}");
        assert_eq!(changes.rename(&"nothing", &path), Err(no.clone()));
    }
    changes.rename(&"mine", &"x").unwrap();
    changes.rename(&"x", &"mine").unwrap();
    assert_eq!(changes.rename(&"x", &"y"), err("no_such_entry 0"));

    // With `lookup`, each goes where it may.
    let mut both = p.client(MOST).directory(&["lookup", "list"]);
    let (page, ..) = both.collection("a/b").unwrap().page(None, None).unwrap();
    assert_eq!(page, names(&["hidden"]));
    let link = At::Link(3, b"//secret/target".to_vec(), 3);
    assert_eq!(both.list("a/s", 0).unwrap().err(), Some(link));
    let mut moves = p.client(MOST).directory(&["lookup", "change"]);
    moves.rename(&"a/b/hidden", &"x").unwrap();
    assert_eq!(both.walk("x"), Ok(At::Object(ID)));
}

/// `open` serves one interface, and says so before it looks at the path: a
/// client that may only look names up can neither list nor describe by it.
#[test]
fn an_open_gives_no_other_interface() {
    let p = Place::new();
    let c = p.client_with(None, None, &[(&directory::META, Some(&["lookup"]))]);
    let mut d = c.directory(&["lookup"]);
    for (i, major) in [
        (collection::ID, collection::MAJOR),
        (base::ID, base::MAJOR),
        (ID, 1),
        ([0; 32], 9),
    ] {
        for path in ["", "nothing", ".."] {
            let r = d.open_as(path, i, major, 0).err();
            assert_eq!(r, Some("no_such_interface".into()), "{path:?}");
        }
    }
    for (major, minor) in [(0, 0), (2, 0), (1, 1), (1, u16::MAX)] {
        let r = d.open_as("..", directory::ID, major, minor).err();
        assert_eq!(r, Some("version_unsupported".into()));
    }
    assert_eq!(d.collection("").err(), Some("method_not_granted".into()));
    // Nor does its grant bind one of them.
    for (i, object) in [(&collection::META, None), (&base::META, Some(service()))] {
        assert_eq!(c.bind_as(i, object, None).err(), Some("no_such_object"));
    }
    let mut l = p.client(MOST).directory(MOST);
    let r = l.list("..", 1).err();
    assert_eq!(r, Some("version_unsupported".into()));
}

/// Which object a bind gets, by its grant's role and what it names.
#[test]
fn a_bind_gets_what_its_role_says() {
    let all = [
        (&directory::META, None),
        (&collection::META, None),
        (&base::META, None),
    ];
    let (none, refused) = (Some("no_such_object"), Some("bind_refused"));
    let me = Some(service());
    // The grant's role and object, what the bind names, and then what comes
    // of a bind for each interface.
    for (role, names, asks, want) in [
        (None, None, None, [None, None, none]),
        (Some(NETWORK_ROLE), None, None, [None, None, none]),
        (Some(0), None, None, [none; 3]),
        (Some(TRUSTED_ROLE), None, None, [None, None, none]),
        (Some(TRUSTED_ROLE), None, me, [none, none, None]),
        (Some(3), None, None, [none; 3]),
        (None, None, me, [none, none, None]),
        (Some(NETWORK_ROLE), None, me, [none, none, None]),
        (None, None, Some(ID), [none; 3]),
        (None, me, None, [refused, refused, None]),
        (None, me, me, [refused, refused, None]),
        (None, Some(ID), None, [none; 3]),
    ] {
        let p = Place::new();
        let maker = p.client(MOST);
        maker.directory(MOST).link(&"x", ID).unwrap();
        let c = p.client_with(role, names, &all);
        for ((i, _), want) in all.into_iter().zip(want) {
            let r = c.bind_as(i, asks, None);
            assert_eq!(
                r.as_ref().err(),
                want.as_ref(),
                "{role:?} {names:?} {asks:?}"
            );
            // Which root it is shows in what it has.
            if let Ok(s) = r
                && i.id == directory::ID
            {
                let there = c.dir(s).walk("x");
                let root = role != Some(NETWORK_ROLE);
                assert_eq!(there.is_ok(), root);
            }
        }
    }
}

/// `//` is there and empty, and takes no change from anyone (ADR 0078, rule
/// 1, before there is a realm).
#[test]
fn the_network_root_is_empty() {
    let p = Place::new();
    let c = p.client_with(
        Some(NETWORK_ROLE),
        None,
        &[(&directory::META, None), (&collection::META, None)],
    );
    let mut n = c.directory(&GROUPS);
    assert_eq!(n.walk(""), Ok(At::Directory));
    assert_eq!(n.walk("example.org"), err("no_such_entry 0"));
    let no = err("not_supported");
    assert_eq!(n.link(&"x", ID), no);
    assert_eq!(n.link_symbolic(&"x", &"y"), no);
    assert_eq!(n.link_variant(&"x", &"y"), no);
    assert_eq!(n.make_directory(&"x"), no);
    assert_eq!(n.unlink(&"x", false), no);
    assert_eq!(n.rename(&"x", &"y"), no);
    assert_eq!(n.mount(&"x", ID), no);
    // So does the same directory, opened on itself.
    assert_eq!(n.open("").unwrap().make_directory(&"x"), no);
    let mut l = c.collection();
    assert_eq!(l.page(None, None).unwrap().0, names(&[]));
    let (stream, mut after) = l.watch(Some(0)).unwrap();
    assert_eq!(l.drain(stream, &mut after), Ok(vec![]));
}

/// A shared mount is C39's (ADR 0078, rule 12).
#[test]
fn nobody_mounts() {
    let p = Place::new();
    let mut d = p.client(&GROUPS).directory(&GROUPS);
    for name in ["x", ".."] {
        assert_eq!(d.mount(&name, ID), err("not_supported"));
    }
    assert_eq!(p.entries(), 0);
}

/// The service's own object serves `aspis.base` and nothing else, and says
/// so.
#[test]
fn the_service_describes_itself() {
    let p = Place::new();
    let c = p.client_with(None, None, &[(&base::META, None)]);
    let mut b = c.base();
    let r = b.describe(&NOW, asking::describe::Request { unknown_: u() });
    let i = r.unwrap().info;
    assert_eq!((i.object, i.class), (service(), service_class()));
    assert!(i.r#type.is_none() && i.publisher.is_none() && i.attributes.is_none());
    let served: Vec<_> = i
        .interfaces
        .iter()
        .map(|v| (v.interface, v.major))
        .collect();
    assert_eq!(served, [(base::ID, base::MAJOR)]);
    for (interface, minor) in [(base::ID, Some(0)), (directory::ID, None)] {
        let req = base::types::InterfaceReq {
            interface,
            major: 1,
            min_minor: 0,
        };
        let req = asking::supports::Request { req, unknown_: u() };
        assert_eq!(b.supports(&NOW, req).unwrap().minor, minor);
    }
}

fn service_class() -> u16 {
    aspis_object_id::Class::NODE_SERVICE.0
}

/// A directory goes while one client waits for its changes, and another has
/// it open. The one wakes, and its stream ends. Each session of it is
/// refused, and the next directory, which has its row, is nobody's by
/// mistake.
#[test]
fn a_directory_goes_while_it_is_watched() {
    let p = Place::new();
    let (a, b) = (p.client(MOST), p.client(MOST));
    let maker = Rc::new(RefCell::new(a.directory(MOST)));
    maker.borrow_mut().make_directory(&"d").unwrap();
    maker
        .borrow_mut()
        .open("d")
        .unwrap()
        .link(&"x", ID)
        .unwrap();
    let mut root = b.directory(MOST);
    let mut held = root.open("d").unwrap();
    let mut listed = root.collection("d").unwrap();
    let mut l = root.collection("d").unwrap();
    let mut other = root.collection("d").unwrap();
    let (stream, start) = l.watch(Some(0)).unwrap();
    let (quiet, mut after) = other.watch(None).unwrap();
    assert_eq!(p.free_watches(), WATCHED - 1);

    let now = p.node.now();
    let m = maker.clone();
    p.node.at(now + 100, move || {
        let mut m = m.borrow_mut();
        m.open("d").unwrap().unlink(&"x", false).unwrap();
        m.unlink(&"d", true).unwrap();
    });
    {
        let limit = Until::At(now + 10_000);
        let mut pull = Pull::new(&mut l.of.channel, stream, start, 16);
        match pull.next(limit).unwrap() {
            Pulled::Batch(b) => assert_eq!(members(b.iter()), [member("x", 1, false)]),
            other => panic!("{other:?}"),
        }
        // What was in it is gone with it: only the end is told.
        match pull.next(limit).unwrap() {
            Pulled::End(e) => assert_eq!(e.reason, EndReason::CLOSED),
            other => panic!("{other:?}"),
        }
        assert_eq!(p.node.now(), now + 100, "it was woken, and didn't wait");
    }
    // The other stream keeps its slot until it is pulled.
    assert_eq!((p.streams(), p.free_watches()), (1, WATCHED - 1));

    maker.borrow_mut().make_directory(&"d").unwrap();
    let mut new = root.open("d").unwrap();
    new.link(&"y", ID).unwrap();
    let gone = err("no_such_object");
    assert_eq!(held.walk(""), err("no_such_object"));
    assert_eq!(held.walk("y"), err("no_such_object"));
    assert_eq!(held.open("").err(), Some("no_such_object".into()));
    assert_eq!(held.collection("").err(), Some("no_such_object".into()));
    assert_eq!(held.link(&"z", ID), gone);
    assert_eq!(held.link_symbolic(&"z", &"y"), gone);
    assert_eq!(held.link_variant(&"z", &"y"), gone);
    assert_eq!(held.make_directory(&"z"), gone);
    assert_eq!(held.unlink(&"y", false), gone);
    assert_eq!(held.rename(&"y", &"z"), gone);
    assert_eq!(listed.page(None, None), Err("no_such_object"));
    assert_eq!(listed.watch(Some(0)), err("no_such_object"));
    // Its name leads to the new one, and so does nothing else.
    let mut on_new = root.collection("d").unwrap();
    let (s, mut from) = on_new.watch(Some(0)).unwrap();
    assert_eq!(p.free_watches(), WATCHED - 2);
    assert_eq!(on_new.drain(s, &mut from), Ok(vec![member("y", 1, false)]));
    assert_eq!(other.pull(quiet, &mut after), Err(EndReason::CLOSED));
    assert_eq!((p.streams(), p.free_watches()), (1, WATCHED - 1));
    assert_eq!(new.walk("y"), Ok(At::Object(ID)));
}

/// Each kind of change wakes whoever waits on the directory, at once: a
/// reader that had to pull now and then to find it would be told nothing in
/// between.
#[test]
fn every_change_wakes_who_waits() {
    type Change = fn(&mut Dir) -> Result<(), String>;
    let changes: [(&str, Change, &str, Vec<Member>); 9] = [
        (
            "link",
            |d| d.link(&"o", ID),
            "",
            vec![member("o", 1, false)],
        ),
        (
            "link_symbolic",
            |d| d.link_symbolic(&"s", &"x"),
            "",
            vec![member("s", 3, false)],
        ),
        (
            "link_variant",
            |d| d.link_variant(&"v", &"x"),
            "",
            vec![member("v", 4, false)],
        ),
        (
            "make_directory",
            |d| d.make_directory(&"new"),
            "",
            vec![member("new", 2, false)],
        ),
        (
            "unlink",
            |d| d.unlink(&"s", false),
            "",
            vec![member("s", 3, true)],
        ),
        (
            "unlink a directory",
            |d| d.unlink(&"new", true),
            "",
            vec![member("new", 2, true)],
        ),
        (
            "rename here",
            |d| d.rename(&"o", &"p"),
            "",
            vec![member("p", 1, false), member("o", 1, true)],
        ),
        (
            "rename, where it was",
            |d| d.rename(&"d/x", &"e/x"),
            "d",
            vec![member("x", 1, true)],
        ),
        (
            "rename, where it goes",
            |d| d.rename(&"e/x", &"d/x"),
            "d",
            vec![member("x", 1, false)],
        ),
    ];
    let p = Place::new();
    let (a, b) = (p.client(MOST), p.client(MOST));
    let maker = Rc::new(RefCell::new(a.directory(MOST)));
    for name in ["d", "e"] {
        maker.borrow_mut().make_directory(&name).unwrap();
    }
    let mut d = maker.borrow_mut().open("d").unwrap();
    d.link(&"x", ID).unwrap();
    let mut root = b.directory(MOST);
    for (what, change, of, want) in changes {
        let mut l = root.collection(of).unwrap();
        let (stream, start) = l.watch(None).unwrap();
        let now = p.node.now();
        let m = maker.clone();
        p.node
            .at(now + 100, move || change(&mut m.borrow_mut()).unwrap());
        let mut pull = Pull::new(&mut l.of.channel, stream, start, 16);
        match pull.next(Until::At(now + 5_000)) {
            Ok(Pulled::Batch(b)) => assert_eq!(members(b.iter()), want, "{what}"),
            other => panic!("{what}: {other:?}"),
        }
        assert_eq!(p.node.now(), now + 100, "{what}: it slept on");
    }
}

/// A client reads a directory that another changes, and has what is there.
#[test]
fn a_watcher_follows_the_changes() {
    let p = Place::new();
    let (a, b) = (p.client(MOST), p.client(MOST));
    let mut maker = a.directory(MOST);
    let many: Vec<String> = (0..40).map(|i| format!("n{i:02}")).collect();
    for n in &many {
        maker.link(n, ID).unwrap();
    }
    let mut l = b.collection();
    let (s, mut after) = l.watch(Some(0)).unwrap();
    let all = l.drain(s, &mut after).unwrap();
    assert!(all.iter().map(|m| &m.0).eq(&many));
    maker.unlink(&"n03", false).unwrap();
    maker.make_directory(&"dir").unwrap();
    maker.link_symbolic(&"sym", &"x").unwrap();
    maker.link_variant(&"n03", &"x").unwrap();
    maker.rename(&"n04", &"m04").unwrap();
    let want = [
        member("dir", 2, false),
        member("sym", 3, false),
        // The name that came back is told once, as it is now.
        member("n03", 4, false),
        member("m04", 1, false),
        member("n04", 1, true),
    ];
    assert_eq!(l.drain(s, &mut after).unwrap(), want);
    assert_eq!(l.pull(s, &mut after), Ok(vec![]));
    // From where it is, on another stream, it misses nothing.
    let (again, start) = l.watch(Some(after)).unwrap();
    assert_eq!(start, after);
    maker.unlink(&"sym", false).unwrap();
    let mut from = start;
    let gone = vec![member("sym", 3, true)];
    assert_eq!(l.drain(again, &mut from), Ok(gone.clone()));
    assert_eq!(l.drain(s, &mut after), Ok(gone));
    l.of.channel.stream_close(s);
    // And one that opens with nothing starts now.
    let (last, mut from) = l.watch(None).unwrap();
    assert_eq!(l.drain(last, &mut from), Ok(vec![]));
}

/// Makes this many directories in the root.
fn make(p: &Place, d: &mut Dir, n: usize) -> Vec<String> {
    let v: Vec<String> = (0..n).map(|i| format!("d{i}")).collect();
    for name in &v {
        d.make_directory(name).unwrap();
    }
    assert_eq!(p.entries() as usize, n);
    v
}

/// Whatever the others watch, each client opens as many streams as it may
/// have: seven of the eight hold all of theirs, on directories of their own,
/// and the last still gets both of its. Nothing is made for a watch or lost
/// by one.
#[test]
fn nobody_keeps_another_from_watching() {
    let p = Place::new();
    let each = usize::from(LIMITS.streams.max);
    let clients: Vec<_> = (0..LIMITS.grants).map(|_| p.client(MOST)).collect();
    let mut of: Vec<Dir> = clients.iter().map(|c| c.directory(MOST)).collect();
    let dirs = make(&p, &mut of[0], WATCHED + 1);
    let mut open: Vec<(List, u32)> = Vec::new();
    for (i, d) in dirs[..WATCHED].iter().enumerate() {
        let mut l = of[i / each].collection(d).unwrap();
        let (s, _) = l.watch(None).unwrap();
        open.push((l, s));
        assert_eq!((p.streams(), p.free_watches()), (i + 1, WATCHED - i - 1));
    }
    let kept = p.kept();
    // One more is over the client's own limit, and it is told so, whether
    // there is a slot left or not. No slot is taken for it, nor is a copy
    // left behind.
    let mut more = of[7].collection(&dirs[WATCHED]).unwrap();
    let with = p.kept();
    assert_eq!(more.watch(Some(0)), err("resource_limit"));
    assert_eq!((p.streams(), p.kept()), (WATCHED, with));
    let (mut other, stream) = open.remove(2);
    other.of.channel.stream_close(stream);
    assert_eq!(p.free_watches(), 1);
    let with = p.kept();
    assert_eq!(more.watch(Some(0)), err("resource_limit"));
    assert_eq!((p.free_watches(), p.kept()), (1, with));
    let (stream, _) = other.watch(None).unwrap();
    open.insert(2, (other, stream));
    // Two streams on one directory have one slot, which comes free with the
    // last of them.
    let (mut last, stream) = open.pop().unwrap();
    last.of.channel.stream_close(stream);
    assert_eq!(p.free_watches(), 1);
    let mut shared = of[7].collection(&dirs[0]).unwrap();
    let (second, _) = shared.watch(None).unwrap();
    assert_eq!((p.streams(), p.free_watches()), (WATCHED, 1));
    let (mut first, stream) = open.remove(0);
    first.of.channel.stream_close(stream);
    assert_eq!(p.free_watches(), 1);
    shared.of.channel.stream_close(second);
    assert_eq!(p.free_watches(), 2);
    more.watch(Some(0)).unwrap();
    assert_eq!(p.free_watches(), 1);
    drop((more, shared, first, last, open));
    assert_eq!((p.streams(), p.free_watches()), (0, WATCHED));
    assert!(p.kept() < kept);
}

/// The kernel doesn't copy the eventcount: the watch is refused, and nothing
/// is kept for it, however often it happens. The next one opens.
#[test]
fn a_copy_that_fails_keeps_nothing() {
    let p = Place::new();
    let mut l = p.client(MOST).collection();
    let kept = p.kept();
    let copies = |op: &Op| matches!(op, Op::Copy { .. });
    for _ in 0..3 {
        p.server.k.before(copies, || Some(Fault::Refuse));
        let req = collection::methods::watch::Request {
            after: Some(0),
            unknown_: u(),
        };
        let e = l.of.watch(&NOW, req).map(|o| o.id).unwrap_err();
        assert_eq!(e.rpc().unwrap().name(), Some("internal"));
        assert_eq!((p.streams(), p.free_watches()), (0, WATCHED));
        assert_eq!(p.kept(), kept, "a slot was lost");
    }
    l.watch(Some(0)).unwrap();
    assert_eq!((p.streams(), p.free_watches()), (1, WATCHED - 1));
}

/// A session from `open` or `open_collection` is the same client's, so it
/// has its label.
#[test]
fn an_opened_session_keeps_the_label() {
    let p = Place::new();
    let c = p.client(MOST);
    let mut d = c.directory(MOST);
    let mut below = d.open("").unwrap();
    let again = below.open("").unwrap();
    let l = below.collection("").unwrap();
    for cap in [
        d.of.channel.cap(),
        below.of.channel.cap(),
        again.of.channel.cap(),
        l.of.channel.cap(),
    ] {
        let badge = Badge(c.process.k.holds(*cap).unwrap().badge);
        let mut names = p.names.borrow_mut();
        let sessions = names.split().0.registry();
        let Lookup::Session(id) = sessions.lookup(badge) else {
            panic!("{badge:?} is no session's");
        };
        assert_eq!(sessions.session(id).unwrap().label.as_str(), "client");
    }
}

/// Watches that come and go leave everything as it was.
#[test]
fn watches_come_and_go() {
    let p = Place::new();
    let mut maker = p.client(MOST).directory(MOST);
    let dirs = make(&p, &mut maker, 3);
    let c = p.client(MOST);
    let mut root = c.directory(MOST);
    let mut l: Vec<List> = dirs.iter().map(|d| root.collection(d).unwrap()).collect();
    let kept = p.kept();
    for i in 0..1_000 {
        let l = &mut l[i % 3];
        let (s, _) = l.watch(Some(0)).unwrap();
        l.of.channel.stream_close(s);
        assert_eq!((p.free_watches(), p.kept()), (WATCHED, kept));
    }
}

/// A position that nobody gave, or that is from before a purge or a restart,
/// opens nothing.
#[test]
fn a_bad_position_opens_nothing() {
    let p = Place::at(5_000);
    let c = p.client(MOST);
    let mut root = c.directory(MOST);
    root.make_directory(&"d").unwrap();
    root.link(&"x", ID).unwrap();
    let (mut l, mut below) = (c.collection(), root.collection("d").unwrap());
    let kept = p.kept();
    for (after, want) in [
        (1, err("stream_expired 5000")),
        (4_999, err("stream_expired 5000")),
        (5_003, err("stream_expired 5000")),
        (u64::MAX, err("stream_expired 5000")),
        (5_000, Ok(5_000)),
        (5_002, Ok(5_002)),
        (0, Ok(0)),
    ] {
        let r = l.watch(Some(after)).map(|(s, start)| {
            l.of.channel.stream_close(s);
            start
        });
        assert_eq!(r, want, "{after}");
        assert_eq!(
            (p.streams(), p.free_watches(), p.kept()),
            (0, WATCHED, kept)
        );
    }
    assert_eq!(l.watch(None).map(|w| w.1), Ok(5_002));
    // A directory that was made later starts at its making.
    assert_eq!(below.watch(Some(5_000)), err("stream_expired 5001"));
    assert_eq!(below.watch(None).map(|w| w.1), Ok(5_001));

    // The next run of the service starts at a later count. What a client
    // holds of the last one is too old, for a directory of the same name too.
    let p = Place::at(6_000);
    let c = p.client(MOST);
    let mut root = c.directory(MOST);
    root.make_directory(&"d").unwrap();
    assert_eq!(
        c.collection().watch(Some(5_002)),
        err("stream_expired 6000")
    );
    let mut below = root.collection("d").unwrap();
    assert_eq!(below.watch(Some(5_001)), err("stream_expired 6001"));
}

/// Directories in the next test.
const BUSY: usize = 8;

/// 64 names come and go in each of eight watched directories, more than the
/// table has rows for. A new name still finds one, and only those who watch
/// the directory that lost a tombstone start again.
#[test]
fn only_who_lost_something_starts_again() {
    let p = Place::new();
    let mut maker = p.client(MOST).directory(MOST);
    // Each may have two streams.
    let mut roots = [(); BUSY / 2].map(|()| p.client(MOST).directory(MOST));
    let mut watchers = Vec::new();
    for i in 0..BUSY {
        let name = format!("d{i}");
        maker.make_directory(&name).unwrap();
        let mut l = roots[i / 2].collection(&name).unwrap();
        let (s, after) = l.watch(None).unwrap();
        watchers.push((l, s, after));
    }
    for i in 0..BUSY {
        let mut d = maker.open(format!("d{i}")).unwrap();
        for n in 0..64 {
            d.link(&format!("n{n}"), ID).unwrap();
            d.unlink(&format!("n{n}"), false).unwrap();
        }
    }
    maker.open("d7").unwrap().link(&"new", ID).unwrap();
    for (i, (l, s, after)) in watchers.iter_mut().enumerate() {
        let got = l.drain(*s, after);
        if i == 0 {
            assert_eq!(got, Err(EndReason::EXPIRED));
        } else {
            let got = got.unwrap();
            assert_eq!(got.iter().filter(|m| m.2).count(), 64, "d{i}");
            assert_eq!(got.len(), if i == 7 { 65 } else { 64 });
        }
    }
    // It reads the directory again, and goes on.
    let (l, ..) = &mut watchers[0];
    let (s, mut after) = l.watch(Some(0)).unwrap();
    l.drain(s, &mut after).unwrap();
    maker.open("d0").unwrap().link(&"back", ID).unwrap();
    assert_eq!(l.drain(s, &mut after), Ok(vec![member("back", 1, false)]));
}

/// Names, paths and targets at each limit, and one past it. One octet too
/// many never reaches the service.
#[test]
fn everything_at_its_limit() {
    let p = Place::new();
    let c = p.client(MOST);
    let mut d = c.directory(MOST);
    let long = |n: usize| "n".repeat(n);
    d.link(&long(255), ID).unwrap();
    assert_eq!(d.walk(long(255)), Ok(At::Object(ID)));
    assert_eq!(d.walk(long(256)), err("invalid_path"));
    let over = |r: Result<(), String>| assert_eq!(r, err("malformed"));
    over(d.link(&long(256), ID));
    over(d.make_directory(&long(256)));
    over(d.unlink(&long(256), false));
    d.link_symbolic(&"s", &long(400)).unwrap();
    d.link_variant(&"v", &long(400)).unwrap();
    let link = |kind, n| Ok(At::Link(kind, long(400).into_bytes(), n));
    assert_eq!(d.walk("s"), link(3, 1));
    assert_eq!(d.walk("v/x"), link(4, 1));
    over(d.link_symbolic(&"t", &long(401)));
    over(d.link_variant(&"t", &long(401)));

    // A path of 512 octets and one of 513.
    let (one, two) = (long(255), "m".repeat(255));
    d.make_directory(&two).unwrap();
    let path = format!("{two}/{one}/");
    assert_eq!(path.len(), MAX_PATH);
    assert_eq!(d.walk(&path), err("invalid_path"));
    let mut below = d.open(&two).unwrap();
    below.make_directory(&long(254)).unwrap();
    below.open(long(254)).unwrap().link(&"x", ID).unwrap();
    let path = format!("{two}/{}/x", long(254));
    assert_eq!(path.len(), MAX_PATH);
    assert_eq!(d.walk(&path), Ok(At::Object(ID)));
    assert_eq!(d.walk(format!("{path}y")), err("malformed"));

    // 320 octets for each path of a rename.
    let to = format!("{two}/{}", "k".repeat(64));
    assert_eq!(to.len(), 320);
    d.rename(&"s", &to).unwrap();
    d.rename(&to, &"s").unwrap();
    over(d.rename(&"s", &format!("{to}k")));
    over(d.rename(&format!("{to}k"), &"s"));

    // 64 names, and one more. No tree is that deep: the names run out first.
    let names = |n: usize| vec!["a"; n].join("/");
    assert_eq!(d.walk(names(64)), err("no_such_entry 0"));
    assert_eq!(d.walk(names(65)), err("invalid_path"));

    // As many directories as there may be: two roots and two so far.
    for i in 4..DIRECTORIES {
        d.make_directory(&format!("d{i}")).unwrap();
    }
    assert_eq!(d.make_directory(&"more"), err("limit_reached 64"));
    // As many links: two so far.
    for i in 2..64 {
        d.link_symbolic(&format!("l{i}"), &"x").unwrap();
    }
    assert_eq!(d.link_variant(&"more", &"x"), err("limit_reached 64"));
    // And as many rows for entries, whoever has them.
    let used = |p: &Place| {
        let service = p.service.borrow();
        let t = service.tree();
        let root = aspis_names::tree::DirId::ROOT;
        t.len(root).unwrap() + 2
    };
    for i in used(&p)..512 {
        d.link(&format!("o{i}"), ID).unwrap();
    }
    assert_eq!(d.link(&"more", ID), err("directory_full"));
    assert_eq!(below.link(&"more", ID), err("directory_full"));
    assert_eq!(d.rename(&"l2", &"more"), err("directory_full"));
    d.unlink(&"l2", false).unwrap();
    below.link(&"more", ID).unwrap();
}

/// A client that opens sessions without end stops at its own limit, and
/// takes nothing from another.
#[test]
fn a_client_opens_so_many() {
    let p = Place::new();
    let (a, b) = (p.client(MOST), p.client(MOST));
    let mut d = a.directory(MOST);
    d.make_directory(&"d").unwrap();
    let mut held = Vec::new();
    for _ in 1..LIMITS.badges.max {
        held.push(d.open("d").unwrap());
    }
    let kept = p.kept();
    assert_eq!(d.open("d").err(), Some("resource_limit".into()));
    assert_eq!(d.collection("d").err(), Some("resource_limit".into()));
    assert_eq!(p.kept(), kept);
    b.directory(MOST).open("d").unwrap();
    held.pop();
    d.open("d").unwrap();
}

/// Whatever the clients did, the server has all its slots back once their
/// sessions are closed, but for those of the grants.
#[test]
fn nothing_is_lost() {
    let p = Place::new();
    let c = p.client(MOST);
    let before = p.kept();
    let mut d = c.directory(MOST);
    d.make_directory(&"d").unwrap();
    let mut held = Vec::new();
    for _ in 0..3 {
        held.push(d.open("d").unwrap());
    }
    let mut l = d.collection("d").unwrap();
    l.watch(Some(0)).unwrap();
    // An answer that the client never got keeps a session until the client
    // asks again or its badge goes.
    assert!(p.kept() > before);
    drop((d, held, l));
    assert_eq!((p.kept(), p.streams()), (before, 0));
    assert_eq!(p.node.lost(), 0);
}

/// The desktop manager lends each program a copy of its session of `/`, and
/// closes it when the program has ended or the person logs out. Whatever the
/// program had opened goes with it, however far down and however it got there.
#[test]
fn what_a_borrower_opened_ends_with_its_copy() {
    let p = Place::new();
    let c = p.client(MOST);
    let mut mine = c.directory(MOST);
    mine.make_directory(&"a").unwrap();
    mine.open("a").unwrap().make_directory(&"b").unwrap();
    mine.open("a/b").unwrap().make_directory(&"c").unwrap();
    let own = mine.open("a").unwrap();
    let kept = p.kept();

    let lend = |mine: &mut Dir| {
        let cap = *mine.of.channel.cap();
        let copy = mine.of.channel.dup(&cap, Deadline::At(5_000)).unwrap();
        c.dir(Session::new(&c.process.caller(), copy, directory::MINOR))
    };
    let mut lent = lend(&mut mine);
    let mut other = lend(&mut mine);
    // The way down: each directory is closed once the next one is open.
    let mut a = lent.open("a").unwrap();
    let mut b = a.open("b").unwrap();
    drop(a);
    let mut c_ = b.open("c").unwrap();
    drop(b);
    let mut list = lent.collection("a").unwrap();
    assert!(c_.walk("").is_ok());
    assert!(list.page(None, None).is_ok());
    let mut others = other.open("a").unwrap();

    drop(lent);
    // The server revokes a badge that has ended, so not even the capabilities
    // are left.
    let k = &c.process.k;
    assert!(k.holds(*c_.of.channel.cap()).is_none());
    assert!(k.holds(*list.of.channel.cap()).is_none());
    // Nothing else ended.
    assert!(others.walk("b").is_ok());
    assert!(mine.walk("a").is_ok());
    drop((c_, list, others, other));
    assert_eq!(p.kept(), kept);
    drop(own);
}

/// A program copies its loan, and opens directories on that copy. All of it is gone
/// once the desktop manager has closed what it lent, and the next person's programs
/// get as much as the first's. All of them are on one account.
#[test]
fn a_borrowers_copies_leave_nothing_for_the_next_login() {
    let p = Place::new();
    let c = p.client(MOST);
    c.directory(MOST).make_directory(&"a").unwrap();
    let before = p.kept();
    let copy_of = |d: &mut Dir| {
        let cap = *d.of.channel.cap();
        let copy = d.of.channel.dup(&cap, Deadline::At(5_000));
        copy.map(|copy| c.dir(Session::new(&c.process.caller(), copy, directory::MINOR)))
    };
    for _ in 0..3 {
        let mut mine = c.directory(MOST);
        let mut lent = copy_of(&mut mine).unwrap();
        let mut own = copy_of(&mut lent).unwrap();
        let mut second = copy_of(&mut own).unwrap();
        let opened = [own.open("a"), second.open("a"), own.open("a")].map(Result::unwrap);
        // A session has no more badges than that.
        assert_eq!(LIMITS.badges_per_session, 4);
        assert!(copy_of(&mut mine).is_err());
        drop(lent);
        drop(mine);
        for d in [&own, &second, &opened[0], &opened[1], &opened[2]] {
            assert!(c.process.k.holds(*d.of.channel.cap()).is_none());
        }
        // The program never closes anything itself.
        assert_eq!(p.kept(), before);
        drop((own, second, opened));
    }
}
