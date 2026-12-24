// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Makes a tree, and finds its way in it: links, a variant link on `SYSTYPE`,
//! `..` from one prefix of its namespace into another, a rename, a directory's
//! pages and its changes, and what the service refuses. It says what `walk`,
//! `open` and the close of what `open` gave take.
//!
//! `calls` in its environment is how often it makes each of those three, and
//! `root.names-a.calls` can change it for a run. It is ready once all of this
//! is right. Then it makes and removes [`TICK`] by turns, `ticks` times, so
//! that `b` has something to watch.

use aspis_call::stream::StreamEntry;
use aspis_interfaces::aspis::{
    collection::v1::{methods as listing, types::MemberKind},
    directory::v1::methods,
};
use aspis_names::client::{Failed, From, Namespace};
use aspis_names::resolve::{End, Error};
use aspis_session::{Pull, Rt, stream::Pulled};
use aspis_startup_block::Systype;
use idl_rt::view::{Bytes, Str};

use super::{
    Came, Dir, HERE, List, TICK, Times, came, change, change_opts, link, list, make_directory, u,
    unlink, watch,
};
use crate::{Process, limit, opts, sleep_ms, stay};

const GROUPS: &[Str<'static>] = &[
    Str::Borrowed("lookup"),
    Str::Borrowed("list"),
    Str::Borrowed("change"),
];

/// Two objects. The service never asks what an ID is.
const SHELL: [u8; 32] = [0x51; 32];
const COMPILER: [u8; 32] = [0x52; 32];

/// How long it waits between two changes of [`TICK`].
const TICK_MS: u64 = 250;

type Names<'a> = Namespace<'a, Rt>;

/// Where a path leads, and the ID that is there.
fn walk(
    names: &mut Names<'_>,
    path: &[u8],
    follow: bool,
) -> Result<(End, Option<[u8; 32]>), Failed> {
    let found = names.walk(path, From::Table, follow, limit())?;
    Ok((found.end, found.object))
}

/// A link that no manager reads, or with `variant` one that it does.
pub fn link_to(d: &mut Dir<'_>, variant: bool, name: &[u8], target: &[u8]) -> Came {
    let (name, target, unknown_) = (Bytes::Borrowed(name), Bytes::Borrowed(target), u());
    if variant {
        let req = methods::link_variant::Request {
            name,
            target,
            unknown_,
        };
        return came(d.link_variant(&change_opts(), req));
    }
    let req = methods::link_symbolic::Request {
        name,
        target,
        unknown_,
    };
    came(d.link_symbolic(&change_opts(), req))
}

pub fn rename(d: &mut Dir<'_>, from: &[u8], to: &[u8]) -> Came {
    let (from, to, unknown_) = (Bytes::Borrowed(from), Bytes::Borrowed(to), u());
    came(d.rename(
        &change_opts(),
        methods::rename::Request { from, to, unknown_ },
    ))
}

/// `/bin`, with a program, a symbolic link to it, and a variant link into
/// `/native`, and what each path leads to.
fn make_tree(names: &mut Names<'_>, root: &mut Dir<'_>) {
    for name in [&b"bin"[..], b"native"] {
        assert_eq!(make_directory(root, name), Ok(()));
    }
    for (dir, name, object) in [
        (&b"/bin"[..], &b"sh"[..], SHELL),
        (b"/native", b"cc", COMPILER),
    ] {
        match names.open(dir, From::Table, limit()) {
            Ok(mut d) => assert_eq!(link(&mut d.client, name, object), Ok(())),
            Err(e) => panic!("open {}: {e:?}", dir.escape_ascii()),
        }
    }
    let mut bin = match names.open(b"/bin", From::Table, limit()) {
        Ok(d) => d.client,
        Err(e) => panic!("open /bin: {e:?}"),
    };
    assert_eq!(link_to(&mut bin, false, b"bash", b"sh"), Ok(()));
    assert_eq!(link_to(&mut bin, true, b"cc", b"/$(SYSTYPE)/cc"), Ok(()));
    let unknown = link_to(&mut bin, true, b"home", b"/$(HOME)");
    assert_eq!(unknown, Err("unknown_variable"));

    let (shell, compiler) = (Some(SHELL), Some(COMPILER));
    assert_eq!(walk(names, b"/bin/bash", true), Ok((End::Object, shell)));
    assert_eq!(walk(names, b"/bin/bash", false), Ok((End::Link, None)));
    assert_eq!(walk(names, b"/bin/cc", true), Ok((End::Object, compiler)));
    // `/self` is no entry. Only the table of prefixes has it, which is read
    // again after `..`.
    let through = names.walk(b"/bin/../self/bin/sh", From::Table, true, limit());
    match through {
        Ok(f) => assert_eq!((f.object, &*f.path), (shell, &b"/self/bin/sh"[..])),
        Err(e) => panic!("through /self: {e:?}"),
    }
}

/// What the service refuses, each with its own error.
fn refusals(names: &mut Names<'_>, root: &mut Dir<'_>) {
    assert_eq!(make_directory(root, HERE), Err("entry_exists"));
    assert_eq!(make_directory(root, b".."), Err("invalid_path"));
    assert_eq!(unlink(root, b"bin", true), Err("not_empty"));
    assert_eq!(unlink(root, b"bin", false), Err("is_a_directory"));
    assert_eq!(rename(root, b"bin", b"bin/x"), Err("inside_itself"));
    let path = |e| Err(Failed::Path(e));
    let below = walk(names, b"/bin/sh/x", true);
    assert_eq!(below, path(Error::NotADirectory));
    let nothing = walk(names, b"/made-by-nobody", true);
    assert_eq!(nothing, path(Error::NoSuchName));
    // The one group that its grant doesn't have.
    let (name, object, unknown_) = (Bytes::Borrowed(b"m"), SHELL, u());
    let mount = methods::mount::Request {
        name,
        object,
        unknown_,
    };
    let mounted = came(root.mount(&opts(), mount));
    assert_eq!(mounted, Err("method_not_granted"));
}

/// Checks a page of `/bin`, the keys after `after`.
fn page(l: &mut List<'_>, after: Option<&[u8]>, want: &[&[u8]], more: bool) {
    let req = listing::list::Request {
        after_key: after.map(Bytes::Borrowed),
        limit: Some(2),
        unknown_: u(),
    };
    let r = match l.list(&opts(), req) {
        Ok(r) => r,
        Err(e) => panic!("list: {e:?}"),
    };
    assert!(
        r.rows
            .iter()
            .map(|r| r.key)
            .eq(want.iter().map(|k| Bytes::Borrowed(k)))
    );
    assert_eq!(r.more, more);
}

/// `/bin`'s changes since it was made, in the order of their positions. A
/// rename is two of them.
fn changes(l: &mut List<'_>) {
    let want: [(&[u8], MemberKind, bool); 4] = [
        (b"bash", MemberKind::SYMBOLIC_LINK, false),
        (b"cc", MemberKind::VARIANT_LINK, false),
        (b"sh", MemberKind::OBJECT, true),
        (b"zsh", MemberKind::OBJECT, false),
    ];
    let (mut seen, mut last) = (0, 0);
    let (id, start) = watch(l, Some(0));
    let mut stream = Pull::new(&mut l.channel, id, start, 8);
    // Each batch has one at least.
    for _ in 0..want.len() {
        if seen == want.len() {
            break;
        }
        let batch = match stream.next(limit()) {
            Ok(Pulled::Batch(b)) => b,
            other => panic!("/bin's changes: {other:?}"),
        };
        for e in batch.iter() {
            let StreamEntry::Item { position, item } = e else {
                continue;
            };
            let c = change(item);
            assert!(position > last, "{position} after {last}");
            last = position;
            // The two of the rename are one step of the tree, in either order.
            let there = want.iter().any(|&(key, kind, gone)| {
                c.key == Bytes::Borrowed(key) && (c.kind, c.gone) == (kind, gone)
            });
            assert!(there, "{c:?}");
            seen += 1;
        }
    }
    assert_eq!(seen, want.len());
}

/// What the three calls take that every program makes most.
fn measure(p: &Process<'_, '_>, names: &mut Names<'_>, calls: u64) {
    let (mut walks, mut opens, mut closes) = (Times::new(), Times::new(), Times::new());
    for _ in 0..calls {
        let found = walks.of(|| walk(names, b"/here", true));
        assert_eq!(found, Ok((End::Directory, None)));
    }
    walks.say(p, "walk");
    for _ in 0..calls {
        let there = match opens.of(|| names.open(b"/here", From::Table, limit())) {
            Ok(d) => d,
            Err(e) => panic!("open: {e:?}"),
        };
        assert_eq!(&*there.path, b"/here");
        closes.of(|| drop(there));
    }
    opens.say(p, "open");
    closes.say(p, "close");
}

pub fn run(p: &mut Process<'_, '_>) -> ! {
    p.name = p.text("NAME");
    let (calls, ticks) = (p.number("calls"), p.number("ticks"));
    assert_eq!(p.start.systype(), Some(Systype::Native), "the manifest's");
    let Some(mut names) = Namespace::new(p.start, p.caller, p.name, GROUPS) else {
        panic!("its namespace names a capability that isn't there");
    };
    let mut root = match names.open(b"/", From::Table, limit()) {
        Ok(d) => d.client,
        Err(e) => panic!("open /: {e:?}"),
    };
    // The crowd goes on until this is there, so it comes first.
    assert_eq!(make_directory(&mut root, HERE), Ok(()));

    make_tree(&mut names, &mut root);
    refusals(&mut names, &mut root);
    assert_eq!(rename(&mut root, b"bin/sh", b"bin/zsh"), Ok(()));
    let lost = walk(&mut names, b"/bin/bash", true);
    assert_eq!(lost, Err(Failed::Path(Error::NoSuchName)));
    match list(&mut root, p.caller, b"bin") {
        Ok(mut l) => {
            page(&mut l, None, &[b"bash", b"cc"], true);
            page(&mut l, Some(b"cc"), &[b"zsh"], false);
            changes(&mut l);
        }
        Err(e) => panic!("open_collection: {e}"),
    }
    measure(p, &mut names, calls);
    say!(p, "the name service answered as it should");
    p.ready();

    for n in 0..ticks {
        let r = match n % 2 {
            0 => make_directory(&mut root, TICK),
            _ => unlink(&mut root, TICK, true),
        };
        assert_eq!(r, Ok(()), "tick {n}");
        sleep_ms(TICK_MS);
    }
    stay()
}
