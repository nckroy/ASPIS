// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The path resolver on POSIX's cases (ADR 0078, rules 4, 8, 9, 10 and 12):
//! what each path leads to, in which session it was asked for, and each
//! refusal. Every case also goes through the slow resolver
//! ([`World::check`]).

use aspis_names::resolve::{
    Answer, End, Error, MAX_CALLS, MAX_LINKS, On, Origin, Resolver, Step, Variables,
};
use aspis_names::testing::{NODE, REALM, What, World, run};
use aspis_startup_block::Systype;

/// A tree under `/` and one under `/tmp`:
///
/// - `/a/b/c` directories, `/a/file` an object, `/etc` a directory;
/// - `/a/up` links to `..`, `/a/down` to `b/c`, `/a/top` to `/etc`,
///   `/l` to `tmp/x`, `/dir` to `a/b/` and `/net` to `//realm/x`;
/// - in `/tmp`'s tree: `x` a directory with `y` in it, and `back`, a link to
///   `../a`.
fn world() -> (World, Numbers) {
    let mut w = World::new();
    let a = w.directory(0, "a");
    let b = w.directory(a, "b");
    let c = w.directory(b, "c");
    let etc = w.directory(0, "etc");
    w.add(a, b"file", What::Object);
    w.symbolic(a, "up", "..");
    w.symbolic(a, "down", "b/c");
    w.symbolic(a, "top", "/etc");
    w.symbolic(0, "l", "tmp/x");
    w.symbolic(0, "dir", "a/b/");
    w.symbolic(0, "net", "//realm/x");
    // No name leads to the second tree's top but the table.
    let tmp = w.directory(c, "of-tmp");
    let x = w.directory(tmp, "x");
    let y = w.directory(x, "y");
    w.symbolic(tmp, "back", "../a");
    let n = Numbers {
        a,
        b,
        c,
        etc,
        tmp,
        x,
        y,
    };
    w.prefix("/", 0);
    w.prefix("/tmp", n.tmp);
    (w, n)
}

struct Numbers {
    a: usize,
    b: usize,
    c: usize,
    etc: usize,
    tmp: usize,
    x: usize,
    y: usize,
}

/// The directory that a path leads to, by its number and resolved path, and
/// who was asked for it.
#[track_caller]
fn leads(w: &World, path: &str, to: usize, resolved: &str, on: On) {
    let (r, calls) = w.check(path.as_bytes());
    let (end, number, at) = r.unwrap_or_else(|e| panic!("{path}: {e:?}, {calls:?}"));
    assert_eq!((end, number), (End::Directory, Some(to)), "{path}");
    assert_eq!(String::from_utf8_lossy(&at), resolved, "{path}");
    let last = calls.last().expect("a call");
    assert_eq!((last.0, last.2), (on, true), "{path}: {calls:?}");
}

#[track_caller]
fn refused(w: &World, path: &str, why: Error) -> usize {
    let (r, calls) = w.check(path.as_bytes());
    assert_eq!(r.map(|r| r.2), Err(why), "{path}");
    calls.len()
}

const ROOT: On = On::Prefix(0);
const TMP: On = On::Prefix(1);

#[test]
fn links_and_dots() {
    let (w, n) = world();
    for (path, to, resolved) in [
        ("/", 0, "/"),
        ("/a", n.a, "/a"),
        ("/a/b/c", n.c, "/a/b/c"),
        // `.`, doubled slashes and a last one.
        ("/./a//b/./c/", n.c, "/a/b/c"),
        ("/a/.", n.a, "/a"),
        // `..`, at the root too.
        ("/a/..", 0, "/"),
        ("/..", 0, "/"),
        ("/../..", 0, "/"),
        ("/../a", n.a, "/a"),
        ("/a/b/../b/c/../../b", n.b, "/a/b"),
        // A link in the middle, and one at the end.
        ("/a/down/..", n.b, "/a/b"),
        ("/a/down", n.c, "/a/b/c"),
        ("/dir/c", n.c, "/a/b/c"),
        ("/dir", n.b, "/a/b"),
        ("/a/up/etc", n.etc, "/etc"),
        ("/a/up", 0, "/"),
        ("/a/top", n.etc, "/etc"),
        // `..` after a link is of where it led, not of where it is.
        ("/a/top/..", 0, "/"),
        ("/a/top/../a/b", n.b, "/a/b"),
        ("/dir/../b", n.b, "/a/b"),
    ] {
        leads(&w, path, to, resolved, ROOT);
    }
    // An object, and what may not follow one.
    let (r, _) = w.check(b"/dir/../file");
    assert_eq!(r, Ok((End::Object, None, b"/a/file".to_vec())));
    for path in [
        "/a/file/",
        "/a/file/.",
        "/a/file/x",
        "/a/file/..",
        "/a/file/../b",
    ] {
        refused(&w, path, Error::NotADirectory);
    }
    for path in ["", "/x", "/a/x/..", "/x/../a", "/a/b/c/d/e"] {
        refused(&w, path, Error::NoSuchName);
    }
}

/// A link at the path's end is the caller's to follow, but for one with a
/// slash after it.
#[test]
fn a_last_link() {
    let (mut w, n) = world();
    w.follow = false;
    for (path, at) in [
        ("/a/down", "/a/down"),
        ("/a/up/a/top", "/a/top"),
        ("/net", "/net"),
    ] {
        let (r, _) = w.check(path.as_bytes());
        assert_eq!(r, Ok((End::Link, None, at.as_bytes().to_vec())), "{path}");
    }
    leads(&w, "/a/down/", n.c, "/a/b/c", ROOT);
    leads(&w, "/a/down/.", n.c, "/a/b/c", ROOT);
    leads(&w, "/a/down/..", n.b, "/a/b", ROOT);
    // The slash is about what the link leads to, too.
    w.symbolic(0, "slash", "a/file/");
    w.symbolic(0, "plain", "a/file");
    refused(&w, "/slash/", Error::NotADirectory);
    refused(&w, "/plain/", Error::NotADirectory);
    w.follow = true;
    refused(&w, "/slash", Error::NotADirectory);
    assert!(matches!(w.check(b"/plain").0, Ok((End::Object, ..))));
}

/// The longest prefix is chosen at every turn, not at the start alone.
#[test]
fn the_table_is_read_at_every_turn() {
    let (w, n) = world();
    leads(&w, "/tmp", n.tmp, "/tmp", TMP);
    leads(&w, "/tmp/x/y", n.y, "/tmp/x/y", TMP);
    leads(&w, "/a/../tmp/x", n.x, "/tmp/x", TMP);
    leads(&w, "/l", n.x, "/tmp/x", TMP);
    leads(&w, "/l/y", n.y, "/tmp/x/y", TMP);
    leads(&w, "/tmp/../etc", n.etc, "/etc", ROOT);
    leads(&w, "/tmp/back/b", n.b, "/a/b", ROOT);
    leads(&w, "/tmp/..", 0, "/", ROOT);
    leads(&w, "/tmp/../tmp", n.tmp, "/tmp", TMP);
    // The names on the way to a prefix need not be there, and what the tree
    // above has in its place isn't seen.
    let mut w = w;
    w.prefix("/no/such/way", n.b);
    leads(&w, "/no/such/way/c", n.c, "/no/such/way/c", On::Prefix(2));
    leads(
        &w,
        "/no/such/way/../way/c",
        n.c,
        "/no/such/way/c",
        On::Prefix(2),
    );
    refused(&w, "/no/such/way/..", Error::NoSuchName);
    refused(&w, "/no/../a", Error::NoSuchName);

    // Of three that cover it, the longest, whatever their order.
    let (mut w, n) = world();
    w.table.clear();
    w.prefix("/tmp/x", n.y);
    w.prefix("/", 0);
    w.prefix("/tmp", n.tmp);
    leads(&w, "/tmp/x", n.y, "/tmp/x", On::Prefix(0));
    leads(&w, "/tmp/x/..", n.tmp, "/tmp", On::Prefix(2));
    leads(&w, "/tmp/x/../..", 0, "/", On::Prefix(1));
}

/// What no prefix covers has no name, and nobody is asked for it.
#[test]
fn what_no_prefix_covers() {
    let (mut w, n) = world();
    w.table.remove(0);
    leads(&w, "/tmp/x", n.x, "/tmp/x", On::Prefix(0));
    assert_eq!(refused(&w, "/tmp/../etc", Error::NoSuchName), 0);
    assert_eq!(refused(&w, "/tmp/..", Error::NoSuchName), 0);
    assert_eq!(refused(&w, "/", Error::NoSuchName), 0);
    leads(&w, "/tmp/../tmp/x", n.x, "/tmp/x", On::Prefix(0));
    // A prefix is whole names: `/tmp` doesn't cover `/tmpx`.
    assert_eq!(refused(&w, "/tmpx", Error::NoSuchName), 0);
    assert_eq!(refused(&w, "/tmpx/x", Error::NoSuchName), 0);
    assert_eq!(refused(&w, "/tm", Error::NoSuchName), 0);
    w.table.clear();
    assert_eq!(refused(&w, "/", Error::NoSuchName), 0);

    // Nor does it beside one that does.
    let (mut w, _) = world();
    let tmpx = w.directory(0, "tmpx");
    let below = w.directory(tmpx, "x");
    leads(&w, "/tmpx", tmpx, "/tmpx", ROOT);
    leads(&w, "/tmpx/x", below, "/tmpx/x", ROOT);
}

/// `//` is a root of its own (ADR 0078, rules 1 and 8).
#[test]
fn the_network_root() {
    let (mut w, n) = world();
    assert_eq!(refused(&w, "//realm/x", Error::NoSuchName), 0);
    assert_eq!(refused(&w, "//", Error::NoSuchName), 0);
    assert_eq!(refused(&w, "//..", Error::NoSuchName), 0);
    // The link itself is in `/`: its target isn't.
    assert_eq!(refused(&w, "/net", Error::NoSuchName), 1);
    // Three slashes and more are one.
    leads(&w, "///a", n.a, "/a", ROOT);
    leads(&w, "////a//b", n.b, "/a/b", ROOT);
    leads(&w, "///tmp/x", n.x, "/tmp/x", TMP);

    let network = w.directory(n.etc, "network");
    let realm = w.directory(network, "realm");
    let x = w.directory(realm, "x");
    w.prefix("//", network);
    let on = On::Prefix(2);
    leads(&w, "//", network, "//", on);
    leads(&w, "//..", network, "//", on);
    leads(&w, "//realm/../..", network, "//", on);
    leads(&w, "//realm", realm, "//realm", on);
    leads(&w, "//../realm/x", x, "//realm/x", on);
    leads(&w, "/net", x, "//realm/x", on);
    leads(&w, "/net/..", realm, "//realm", on);
    refused(&w, "//a", Error::NoSuchName);
    refused(&w, "/realm", Error::NoSuchName);
    // A longer one under it.
    w.prefix("//realm/x", n.c);
    leads(&w, "//realm/x", n.c, "//realm/x", On::Prefix(3));
    leads(&w, "//realm/x/..", realm, "//realm", on);
    w.symbolic(realm, "three", "///a");
    leads(&w, "//realm/three", n.a, "/a", ROOT);
}

/// A path from an open directory, which covers what is below it.
#[test]
fn from_an_open_directory() {
    let (mut w, n) = world();
    refused(&w, "a", Error::NoStart);
    refused(&w, ".", Error::NoStart);
    w.start = Some((b"/a".to_vec(), n.a));
    leads(&w, "b/c", n.c, "/a/b/c", On::Start);
    leads(&w, ".", n.a, "/a", On::Start);
    leads(&w, "./", n.a, "/a", On::Start);
    leads(&w, "b/..", n.a, "/a", On::Start);
    leads(&w, "down/..", n.b, "/a/b", On::Start);
    leads(&w, "..", 0, "/", ROOT);
    leads(&w, "../etc", n.etc, "/etc", ROOT);
    leads(&w, "../tmp/x", n.x, "/tmp/x", TMP);
    leads(&w, "../../..", 0, "/", ROOT);
    leads(&w, "top", n.etc, "/etc", ROOT);
    // An absolute path is the table's.
    leads(&w, "/a/b", n.b, "/a/b", ROOT);
    leads(&w, "/etc/../a/b", n.b, "/a/b", ROOT);
    // At the same path as a prefix, it is chosen, whatever it is: the open
    // directory is the one that the caller has.
    w.start = Some((b"/tmp".to_vec(), n.b));
    leads(&w, "c", n.c, "/tmp/c", On::Start);
    refused(&w, "/tmp/c", Error::NoSuchName);
    leads(&w, "/tmp/x", n.x, "/tmp/x", TMP);
    // A prefix that is longer goes before it.
    w.start = Some((b"/".to_vec(), 0));
    leads(&w, "tmp/x", n.x, "/tmp/x", TMP);
    leads(&w, "a", n.a, "/a", On::Start);
    // Without a table, what is above it has no name.
    w.table.clear();
    w.start = Some((b"/a".to_vec(), n.a));
    leads(&w, "b", n.b, "/a/b", On::Start);
    assert_eq!(refused(&w, "..", Error::NoSuchName), 0);
    assert_eq!(refused(&w, "top", Error::NoSuchName), 1);
    // Its own path has to be clean.
    for start in ["", "a", "/a/", "/a/..", "///"] {
        w.start = Some((start.into(), n.a));
        assert_eq!(refused(&w, "b", Error::InvalidPath), 0);
        assert_eq!(refused(&w, "/b", Error::InvalidPath), 0);
    }
}

/// Somebody renamed the open directory, and made another in its place. A name
/// that doesn't go down from the open one is what the name says now: an
/// absolute path, a link to one, and a path that left it by `..` (ADR 0078,
/// rules 8 and 9).
#[test]
fn an_open_directory_that_was_renamed() {
    let mut w = World::new();
    w.prefix("/", 0);
    let old = w.directory(0, "old");
    let old_f = w.directory(old, "f");
    let new = w.directory(0, "a");
    let new_f = w.directory(new, "f");
    let d = w.directory(old, "d");
    w.symbolic(old, "absolute", "/a/f");
    w.symbolic(old, "relative", "f");
    w.symbolic(old, "up", "../a/f");
    w.variant(old, "variant", "/a/f");
    // Opened as `/a`, and it is the caller's still.
    w.start = Some((b"/a".to_vec(), old));
    for path in ["f", "relative", "d/../f", "./f/."] {
        leads(&w, path, old_f, "/a/f", On::Start);
    }
    for path in [
        "/a/f",
        "/a/../a/f",
        "absolute",
        "variant",
        "up",
        "../a/f",
        "d/../../a/f",
        "../../a/f",
    ] {
        leads(&w, path, new_f, "/a/f", ROOT);
    }
    // Once it is left, it doesn't come back.
    leads(&w, "absolute/..", new, "/a", ROOT);
    // `..` at the root leaves nothing.
    w.start = Some((b"/".to_vec(), old));
    leads(&w, "../d", d, "/d", On::Start);
    leads(&w, "d/../../f", old_f, "/f", On::Start);
    // Without a table, there is nothing but what is below it.
    w.table.clear();
    w.start = Some((b"/a".to_vec(), old));
    leads(&w, "f", old_f, "/a/f", On::Start);
    for (path, calls) in [("/a/f", 0), ("../a/f", 0), ("absolute", 1), ("up", 1)] {
        assert_eq!(refused(&w, path, Error::NoSuchName), calls, "{path}");
    }
}

/// Beneath a directory, nothing leaves it (ADR 0078, rule 8).
#[test]
fn beneath() {
    let (mut w, n) = world();
    w.start = Some((b"/a".to_vec(), n.a));
    w.beneath = true;
    leads(&w, "b/c", n.c, "/a/b/c", On::Start);
    leads(&w, "b/..", n.a, "/a", On::Start);
    leads(&w, "down/../c", n.c, "/a/b/c", On::Start);
    leads(&w, ".", n.a, "/a", On::Start);
    // Out by the path, by a link's `..` and by a link from the root.
    assert_eq!(refused(&w, "..", Error::Escapes), 0);
    assert_eq!(refused(&w, "../a/b", Error::Escapes), 0);
    refused(&w, "b/../..", Error::Escapes);
    refused(&w, "b/../../a", Error::Escapes);
    refused(&w, "up", Error::Escapes);
    refused(&w, "up/a", Error::Escapes);
    refused(&w, "top", Error::Escapes);
    w.symbolic(n.a, "network", "//realm");
    refused(&w, "network", Error::Escapes);
    // Even to itself.
    w.symbolic(n.a, "self", "/a");
    refused(&w, "self", Error::Escapes);
    assert_eq!(refused(&w, "/a/b", Error::Escapes), 0);
    assert_eq!(refused(&w, "/", Error::Escapes), 0);
    // The table isn't read, not for a longer prefix either.
    w.prefix("/a/b", n.x);
    leads(&w, "b", n.b, "/a/b", On::Start);
    // At a root, where `..` would otherwise stay.
    w.start = Some((b"/".to_vec(), 0));
    refused(&w, "..", Error::Escapes);
    refused(&w, "a/../..", Error::Escapes);
    leads(&w, "a/..", 0, "/", On::Start);
}

/// Forty links, and not one more (ADR 0078, rule 4).
#[test]
fn forty_links() {
    let mut w = World::new();
    w.prefix("/", 0);
    let mut end = 0;
    w.symbolic(0, "l0", ".");
    for i in 1..=50 {
        w.symbolic(0, &format!("l{i}"), &format!("l{}", i - 1));
        end = i;
    }
    assert_eq!((end, MAX_LINKS), (50, 40));
    let (r, calls) = w.check(b"/l39");
    assert_eq!(r, Ok((End::Directory, Some(0), b"/".to_vec())));
    assert_eq!(calls.len(), 41);
    assert_eq!(refused(&w, "/l40", Error::TooManyLinks), 41);
    // One after the other, in one path.
    let forty = "/l0".repeat(40);
    leads(&w, &forty, 0, "/", ROOT);
    refused(&w, &format!("{forty}/l0"), Error::TooManyLinks);
    // The last one isn't followed, so it doesn't count.
    w.follow = false;
    let (r, _) = w.check(b"/l40");
    assert_eq!(r, Ok((End::Link, None, b"/l40".to_vec())));
    let (r, _) = w.check(format!("{forty}/l0").as_bytes());
    assert!(matches!(r, Ok((End::Link, ..))));
    // A loop ends.
    w.follow = true;
    w.symbolic(0, "loop", "loop");
    w.symbolic(0, "more", "more/x/..");
    refused(&w, "/loop", Error::TooManyLinks);
    refused(&w, "/more", Error::TooManyLinks);
}

/// The variables of a variant link (ADR 0078, rule 9).
#[test]
fn variant_links() {
    let mut w = World::new();
    w.prefix("/", 0);
    let bin = |w: &mut World, name: &str| w.directory(0, name);
    let posix = bin(&mut w, "bin.posix");
    let native = bin(&mut w, "bin.native");
    let arch = bin(&mut w, "aarch64");
    let node = bin(&mut w, std::str::from_utf8(NODE).unwrap());
    let realm = bin(&mut w, std::str::from_utf8(REALM).unwrap());
    w.variant(0, "bin", "bin.$(SYSTYPE)");
    w.variant(0, "arch", "/$(ARCH)/");
    w.variant(0, "node", "$(NODE)");
    w.variant(0, "realm", "x/../$(REALM)/.");
    w.variant(0, "all", "$(ARCH)$(SYSTYPE)-$(ARCH)");
    w.directory(0, "x");
    let all = bin(&mut w, "aarch64posix-aarch64");
    // Without its value, a variable leads nowhere.
    for path in ["/bin", "/all", "/node", "/realm"] {
        assert_eq!(refused(&w, path, Error::UnsetVariable), 1);
    }
    leads(&w, "/arch", arch, "/aarch64", ROOT);
    w.systype = Some(Systype::Native);
    leads(&w, "/bin", native, "/bin.native", ROOT);
    w.systype = Some(Systype::Posix);
    leads(&w, "/bin", posix, "/bin.posix", ROOT);
    leads(&w, "/bin/../arch", arch, "/aarch64", ROOT);
    leads(&w, "/all", all, "/aarch64posix-aarch64", ROOT);
    (w.node, w.realm) = (true, true);
    leads(&w, "/node", node, "/node-1", ROOT);
    leads(&w, "/realm", realm, "/example.org", ROOT);
    // A symbolic link has none: its target is only octets.
    w.symbolic(0, "plain", "$(ARCH)");
    refused(&w, "/plain", Error::NoSuchName);
    let named = bin(&mut w, "$(ARCH)");
    leads(&w, "/plain", named, "/$(ARCH)", ROOT);
    // No manager keeps such a target.
    w.variant(0, "bad", "$(HOME)");
    w.variant(0, "worse", "a$");
    refused(&w, "/bad", Error::BadAnswer);
    refused(&w, "/worse", Error::BadAnswer);
    // Neither kind is filled in or read when it isn't followed.
    w.follow = false;
    assert!(matches!(w.check(b"/bad").0, Ok((End::Link, ..))));
}

/// The bounds on names, paths and calls.
#[test]
fn bounds() {
    let mut w = World::new();
    w.prefix("/", 0);
    let long = "n".repeat(255);
    let a = w.directory(0, &long);
    w.directory(a, &long);
    // 512 octets, "/" and two names with a "/" between: 1 + 255 + 1 + 255.
    let path = format!("/{long}/{long}");
    assert_eq!(path.len(), 512);
    let (r, _) = w.check(path.as_bytes());
    assert_eq!(r.expect("fits").2.len(), 512);
    refused(&w, &format!("/{long}x"), Error::TooLong);
    refused(&w, &format!("{path}/x"), Error::TooLong);
    refused(&w, &format!("/{long}/x/{long}"), Error::TooLong);
    // `.` and what is doubled don't count.
    let padded = format!("{}/.{path}{}", "/".repeat(600), "/.".repeat(600));
    let (r, _) = w.check(padded.as_bytes());
    assert_eq!(r.expect("fits").2.len(), 512);
    // So does the `/` between an open directory's path and the rest, and what
    // is too long is so before a call.
    let mut deep = World::new();
    let open = deep.directory(0, "o");
    let mut d = deep.directory(open, &"n".repeat(250));
    d = deep.directory(d, &"n".repeat(250));
    deep.directory(d, "seven77");
    deep.directory(d, "eight888");
    for (start, beneath) in [("/o", false), ("/o", true), ("//o", false)] {
        deep.start = Some((start.into(), open));
        deep.beneath = beneath;
        for name in ["seven77", "eight888"] {
            let path = format!("{0}/{0}/{name}", "n".repeat(250));
            let whole = start.len() + 1 + path.len();
            if whole <= 512 {
                let (r, _) = deep.check(path.as_bytes());
                assert_eq!(r.expect("fits").2.len(), whole);
            } else {
                assert!(whole <= 514 && path.len() + start.len() <= 513);
                assert_eq!(refused(&deep, &path, Error::TooLong), 0);
            }
        }
    }
    // At a root there is none.
    deep.start = Some((b"/".to_vec(), 0));
    let path = format!("o/{0}/{0}/seven77", "n".repeat(250));
    let (r, _) = deep.check(path.as_bytes());
    assert_eq!(r.expect("fits").2.len(), path.len() + 1);
    // A link's target counts with what is left.
    w.symbolic(0, "link", &long);
    let (r, _) = w.check(format!("/link/{long}").as_bytes());
    assert!(r.is_ok());
    refused(&w, &format!("/link/{long}/x"), Error::TooLong);
    refused(&w, "/a\0", Error::InvalidPath);
    w.symbolic(0, "zero", "a\0");
    refused(&w, "/zero", Error::InvalidPath);

    // 64 names are one call's.
    let mut w = World::new();
    w.prefix("/", 0);
    let mut d = 0;
    let mut half = 0;
    for i in 1..=65 {
        d = w.directory(d, "a");
        half = if i == 32 { d } else { half };
    }
    let names = |n: usize| "/a".repeat(n);
    assert_eq!(w.check(names(64).as_bytes()).1.len(), 1);
    assert_eq!(refused(&w, &names(65), Error::TooLong), 0);
    // Nearer to it, a prefix takes more.
    w.prefix(&names(20), {
        let mut d = 0;
        for _ in 0..20 {
            d = match w.get(d, b"a") {
                Some(What::Directory(n)) => *n,
                other => panic!("{other:?}"),
            };
        }
        d
    });
    leads(&w, &names(65), d, &names(65), On::Prefix(1));
    leads(&w, &names(32), half, &names(32), On::Prefix(1));

    // 128 calls: `a/..` takes one of them.
    let mut w = World::new();
    w.prefix("/", 0);
    w.directory(0, "a");
    let pairs = |n: usize| "/a/..".repeat(n);
    let calls = w.check(pairs(100).as_bytes()).1.len();
    assert_eq!(calls, 101);
    w.symbolic(0, "more", &format!(".{}", pairs(50)));
    let (r, calls) = w.check(format!("{}/more", pairs(76)).as_bytes());
    // 76, the link, 50, and the last.
    assert!(r.is_ok());
    assert_eq!((calls.len(), MAX_CALLS), (128, 128));
    let path = format!("{}/more", pairs(77));
    assert_eq!(refused(&w, &path, Error::TooManyCalls), 128);
}

/// A manager that answers what it wasn't asked is found out, and an object
/// that another manager serves is as far as it goes yet.
#[test]
fn answers_that_dont_fit() {
    let table: [&[u8]; 1] = [b"/"];
    let begin = |path: &str| {
        let v = Variables::default();
        Resolver::new(path.as_bytes(), Origin::Table, &table, v, true).unwrap()
    };
    let link = |consumed| Answer::Link {
        variant: false,
        target: b"x",
        consumed,
    };
    let mut r = begin("/ab/cd");
    assert_eq!(
        r.answer(Answer::Directory),
        Err(Error::BadAnswer),
        "unasked"
    );
    let path: &[u8] = b"ab/cd";
    assert_eq!(r.step(), Ok(Step::Last { on: ROOT, path }));
    assert_eq!(r.step(), Ok(Step::Last { on: ROOT, path }), "kept");
    // Not at a name's end, or not in the path at all.
    for consumed in [0, 1, 3, 4, 6, 7, 513, usize::MAX] {
        let mut r = begin("/ab/cd");
        r.step().unwrap();
        assert_eq!(
            r.answer(link(consumed)),
            Err(Error::BadAnswer),
            "{consumed}"
        );
    }
    for (consumed, next) in [(2, &b"x/cd"[..]), (5, b"ab/x")] {
        let mut r = begin("/ab/cd");
        r.step().unwrap();
        assert_eq!(r.answer(link(consumed)), Ok(None));
        assert_eq!(
            r.step(),
            Ok(Step::Last {
                on: ROOT,
                path: next
            })
        );
        assert_eq!(r.links(), 1);
    }
    // The root itself is no link.
    let mut r = begin("/");
    assert_eq!(
        r.step(),
        Ok(Step::Last {
            on: ROOT,
            path: b""
        })
    );
    assert_eq!(r.answer(link(0)), Err(Error::BadAnswer));
    let mut r = begin("/ab");
    r.step().unwrap();
    let empty = Answer::Link {
        variant: false,
        target: b"",
        consumed: 2,
    };
    assert_eq!(r.answer(empty), Err(Error::BadAnswer));

    let (mut w, n) = world();
    w.add(n.a, b"mount", What::Elsewhere);
    refused(&w, "/a/mount", Error::Elsewhere);
    refused(&w, "/a/mount/x", Error::Elsewhere);
}

/// A script says the same world again, and its path.
#[test]
fn a_script_is_its_world() {
    let mut w = World::new();
    let a = w.directory(0, "a");
    w.directory(a, "tmp");
    w.add(a, b"b", What::Object);
    w.add(a, b"c", What::Elsewhere);
    w.symbolic(0, "l", "a/tmp");
    w.variant(a, "posix", "/$(ARCH)");
    w.add(a, &aspis_names::testing::long_name(5), What::Object);
    w.prefix("/", 0);
    w.prefix("/tmp", a);
    w.systype = Some(Systype::Posix);
    w.realm = true;
    for start in [None, Some((b"/a/b".to_vec(), a))] {
        for beneath in [false, true] {
            w.start = start.clone();
            w.beneath = beneath && start.is_some();
            for follow in [false, true] {
                w.follow = follow;
                let script = w.write(b"/l/..");
                assert_eq!(World::read(&script), (w.clone(), b"/l/..".to_vec()));
            }
        }
    }
    // Anything is one.
    for script in [&[][..], &[0xff; 3], &[0xff; 700]] {
        let _ = run(script);
    }
}
