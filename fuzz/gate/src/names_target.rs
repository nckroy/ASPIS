// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The namespace's target (C23): `names-resolve`, for the client's path
//! resolver, which reads what other processes put in directories (ADR 0078,
//! rules 4, 8, 9, 10 and 12; ADR 0068, rules 1, 4 and 5).
//!
//! **An input** is a script of `aspis_names::testing`: a small tree of
//! directories, objects and links, a table of prefixes, a start, and a path.
//!
//! **What is checked:**
//!
//! - The resolver ends within its bounds of 40 links and 128 calls, and asks
//!   only for paths that a manager takes ([`World::resolve`]).
//! - It says what the slow resolver says, which goes one name at a time over
//!   lists ([`World::compare`]).
//! - Beneath a directory, it asks nobody else, and ends below it.
//! - [`aspis_names::name`]'s functions say of the path, of each link's
//!   target and of each prefix what grammars/namespace.abnf says
//!   ([`check_names`]).

use aspis_names::{
    name::{BadTarget, check_variant_target, is_entry_name, is_node_name, is_walk_path},
    resolve::{End, Error},
    testing::{NAMES, What, World, long_name},
};
use aspis_startup_block::Systype;

use crate::{oracle::grammar_accepts, seeds};

/// The longest input. A path has at most 512 octets, and a tree with every
/// entry a link of 255 takes 16 KiB. Shorter trees reach all that those do.
pub const NAMES_MAX: usize = 4096;

/// The grammar that the names have.
const GRAMMAR: &str = "namespace";

kinds! {
    /// The kinds `names-resolve` reaches: the forms that a text of the
    /// script has, what the path led to, and every error.
    pub const NAMES_KINDS = [
        "entry-name",
        "walk-path",
        "variant-target",
        "unknown-variable",
        "node-name",
    ];
    /// What a path led to.
    pub fn end_kind(e: End) {
        End::Directory => "directory",
        End::Object => "object",
        End::Link => "link",
    }
    /// An error's name, which is the crate's ([`Error::name`]).
    pub fn names_kind(e: Error) {
        Error::NoSuchName => "no-such-name",
        Error::NotADirectory => "not-a-directory",
        Error::NoStart => "no-start",
        Error::Escapes => "escapes",
        Error::InvalidPath => "invalid-path",
        Error::TooLong => "too-long",
        Error::TooManyLinks => "too-many-links",
        Error::TooManyCalls => "too-many-calls",
        Error::UnsetVariable => "unset-variable",
        Error::Elsewhere => "elsewhere",
        Error::BadAnswer => "bad-answer",
    }
}

/// The functions that [`check_names`] holds to the grammar.
#[derive(Clone, Copy)]
pub struct Forms {
    pub entry: fn(&[u8]) -> bool,
    pub walk: fn(&[u8]) -> bool,
    pub variant: fn(&[u8]) -> Result<(), BadTarget>,
    pub node: fn(&[u8]) -> bool,
}

/// The crate's.
pub const FORMS: Forms = Forms {
    entry: is_entry_name,
    walk: is_walk_path,
    variant: check_variant_target,
    node: is_node_name,
};

/// Whether a text is in the form of a UUID, 8-4-4-4-12 hexadecimal digits,
/// which no node may be named. The grammar can't say so.
fn is_uuid(text: &[u8]) -> bool {
    text.len() == 36
        && text.iter().enumerate().all(|(i, c)| match i {
            8 | 13 | 18 | 23 => *c == b'-',
            _ => c.is_ascii_hexdigit(),
        })
}

/// Holds the functions to the grammar on one text, and gives the forms that
/// it has.
pub fn check_names(text: &[u8], f: Forms) -> Vec<&'static str> {
    let accepts = |rule: &str| grammar_accepts(GRAMMAR, rule, text);
    let mut kinds = Vec::new();
    let mut is = |rule: &'static str, ours: bool, theirs: bool| {
        assert_eq!(ours, theirs, "{rule} on {:?}", text.escape_ascii());
        if ours {
            kinds.push(rule);
        }
    };
    is("entry-name", (f.entry)(text), accepts("entry-name"));
    is("walk-path", (f.walk)(text), accepts("walk-path"));
    let target = (f.variant)(text);
    is("variant-target", target.is_ok(), accepts("variant-target"));
    let node = accepts("node-name") && !is_uuid(text);
    is("node-name", (f.node)(text), node);
    if target == Err(BadTarget::Variable) {
        kinds.push("unknown-variable");
    }
    kinds
}

/// `names-resolve`'s entry.
pub fn names_resolve(data: &[u8]) {
    names_resolve_kinds(data);
}

/// The kinds that an input reaches.
pub fn names_resolve_kinds(data: &[u8]) -> Vec<&'static str> {
    let (world, path) = World::read(data);
    let mut kinds = check_names(&path, FORMS);
    for e in &world.entries {
        if let What::Link { target, .. } = &e.what {
            kinds.extend(check_names(target, FORMS));
        }
    }
    for (prefix, _) in &world.table {
        kinds.extend(check_names(prefix, FORMS));
    }
    kinds.push(match world.check(&path).0 {
        Ok((end, _, _)) => end_kind(end),
        Err(e) => names_kind(e),
    });
    kinds.sort_unstable();
    kinds.dedup();
    kinds
}

/// The tree of the seeds: `/a/b` and `/etc`, `/a/tmp` which the prefix
/// `/tmp` leads to, an object, another manager's directory, and links of
/// every kind.
fn world() -> World {
    let mut w = World::new();
    let a = w.directory(0, "a");
    w.directory(a, "b");
    w.directory(0, "etc");
    let tmp = w.directory(a, "tmp");
    w.directory(tmp, "c");
    w.add(tmp, b"b", What::Object);
    w.add(tmp, b"etc", What::Elsewhere);
    w.symbolic(0, "l", "tmp/c");
    w.symbolic(a, "l", "../etc");
    w.symbolic(tmp, "l", "l");
    w.symbolic(a, "c", "//a");
    w.variant(0, "c", "a/../$(SYSTYPE)");
    w.variant(0, "...", "$(ARCH)$(NODE).$(REALM)");
    w.variant(a, "etc", "$(HOME)");
    w.variant(a, "...", "$");
    w.directory(0, "posix");
    w.add(a, &long_name(2), What::Directory(0));
    w.prefix("/", 0);
    w.prefix("/tmp", tmp);
    w
}

/// `names-resolve`'s generated seeds: paths of every end and every error,
/// from the table, from a directory and beneath one; and the texts of
/// grammars/namespace.vectors, as paths.
pub fn names_resolve_seeds() -> Vec<(String, Vec<u8>)> {
    let sound = world();
    let long = long_name(2);
    let two = [&b"/"[..], &long, b"/", &long, b"/", &long].concat();
    let seventy = "/a/..".repeat(3) + &"/b".repeat(70);
    let paths: &[(&str, &[u8])] = &[
        ("root", b"/"),
        ("directory", b"/a/b/"),
        ("dots", b"/./a//b/../../etc/."),
        ("above-the-root", b"/../../a"),
        ("network", b"//a"),
        ("three-slashes", b"///a"),
        ("object", b"/tmp/b"),
        ("not-a-directory", b"/tmp/b/c"),
        ("elsewhere", b"/tmp/etc/c"),
        ("no-such-name", b"/b"),
        ("empty", b""),
        ("no-start", b"a/b"),
        ("link-into-a-prefix", b"/l"),
        ("into-a-prefix", b"/a/../tmp/c"),
        ("out-of-a-prefix", b"/tmp/../etc"),
        ("not-in-a-prefix", b"/tmpx"),
        ("link-up", b"/a/l/.."),
        ("link-to-the-network", b"/a/c"),
        ("too-many-links", b"/tmp/l"),
        ("variant", b"/c"),
        ("variables", b"/..."),
        ("unknown-variable", b"/a/etc"),
        ("bad-target", b"/a/..."),
        ("too-long", &two),
        ("too-many-names", seventy.as_bytes()),
        ("zero-octet", b"/a\0"),
    ];
    let mut out: Vec<(String, Vec<u8>)> = Vec::new();
    let mut seed = |name: &str, w: &World, path: &[u8]| out.push((name.into(), w.write(path)));
    for (name, path) in paths {
        seed(name, &sound, path);
    }

    let mut w = sound.clone();
    (w.systype, w.node, w.realm) = (Some(Systype::Posix), true, true);
    seed("variant-posix", &w, b"/c");
    seed("variables-set", &w, b"/...");
    w.systype = Some(Systype::Native);
    seed("variant-native", &w, b"/c");
    w.follow = false;
    seed("last-link", &w, b"/a/../l");
    seed("last-link-slash", &w, b"/l/");

    let mut w = sound.clone();
    w.table.remove(0);
    seed("without-a-root", &w, b"/tmp/../etc");
    w.table.clear();
    seed("without-a-table", &w, b"/a");

    let mut w = sound.clone();
    w.prefix("//", 1);
    w.prefix("//a/b", 2);
    seed("network-table", &w, b"/a/c/../a/b/..");

    // Directory 1 is `/a`.
    let mut w = sound.clone();
    w.start = Some((b"/a".to_vec(), 1));
    seed("open", &w, b"b/../l");
    seed("open-up", &w, b"../tmp/c");
    seed("open-up-and-back", &w, b"../a/b");
    seed("open-absolute", &w, b"/a/b");
    // `/a`, a `/` and 510 octets: one too many.
    let one_more = [&long[..], b"/", &long[1..]].concat();
    seed("open-too-long", &w, &one_more);
    w.beneath = true;
    seed("beneath", &w, b"b/../tmp/c");
    for (name, path) in [
        ("escapes", &b"b/../.."[..]),
        ("escapes-by-a-link", b"l"),
        ("escapes-from-the-root", b"/a/b"),
        ("escapes-to-the-network", b"c"),
    ] {
        seed(name, &w, path);
    }
    w.start = Some((b"/a/".to_vec(), 1));
    seed("unclean-start", &w, b"b");

    // 40 links, one more, and more calls than 128.
    let mut w = World::new();
    w.prefix("/", 0);
    w.directory(0, "a");
    w.symbolic(0, "l", ".");
    w.symbolic(0, "b", &"/a/..".repeat(51)[1..]);
    seed("forty-links", &w, "/l".repeat(40).as_bytes());
    seed("forty-one-links", &w, "/l".repeat(41).as_bytes());
    seed("too-many-calls", &w, b"/b/b/b");
    // The dearest script: a loop of long links, in a full tree and table,
    // which takes the slow resolver 4,000 turns.
    let mut w = World::new();
    let mut at = w.directory(0, "a");
    w.symbolic(0, "c", &("a/../".repeat(50) + "c"));
    for i in 0..60 {
        at = match i % 5 {
            4 => w.directory(at, "a"),
            n => {
                w.add(at, NAMES[n + 1], What::Object);
                at
            }
        };
    }
    for prefix in ["/", "/b", "/c/a", "/l", "/tmp", "/etc", "//", "//a"] {
        w.prefix(prefix, 0);
    }
    seed("long-loop", &w, b"/c");

    // The grammar's own texts: names, paths, targets and node names.
    let vectors = seeds::octets_of(GRAMMAR).into_iter();
    out.extend(vectors.map(|(name, text)| (name, sound.write(&text))));
    out
}

/// The names of the scripts' entries, for the dictionary.
pub fn entry_names() -> Vec<Vec<u8>> {
    NAMES.iter().map(|n| n.to_vec()).collect()
}
