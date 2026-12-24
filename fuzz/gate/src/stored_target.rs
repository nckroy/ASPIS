// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The stored directories' target (C23): `names-stored`, for what the name
//! service reads from a store that somebody else may have written (ADR 0078,
//! rules 7 and 11; ADR 0068, rules 1, 4 and 5).
//!
//! **An input** is a script of `aspis_names::testing::stored`: the pages of
//! up to four objects, and changes to the tree that they make, some of which
//! the store fails.
//!
//! **What is checked** ([`Script::check`]):
//!
//! - The start ends, and reads each page of each directory once. It reads two
//!   again only to compare entries that may be the same.
//! - A directory is damaged exactly if it is so in a tree with room for all.
//!   One that is sound and has no room makes the store too large.
//! - What it accepts it writes back the same. Only a tombstone that is at or
//!   below its directory's floor, or that the tables have no row for, is left
//!   out ([`same`](aspis_names::testing::stored::same)).
//! - After each change, the store has what the tree has. After one that was
//!   refused, both have what they had
//!   ([`agrees`](aspis_names::testing::stored::agrees)). A store without time
//!   for a change leaves nothing behind that a later commit takes along.
//! - A store that fits still does after any changes, damage and restarts,
//!   unless what was damaged can be read again.

use aspis_interfaces::aspis::directory::record::v1::types::{Entry, Target};
use aspis_names::testing::stored::{
    KINDS, NAMES, Page, Script, directory, entry, minted, node, put_entry, put_header, written,
};
use aspis_object_id::{Class, well_known};

/// The longest input. A slot of a script takes up to 730 octets with a target
/// of 400 and a name of 255, and most take 80. The tree has 24 rows.
pub const STORED_MAX: usize = 8192;

/// What a script reaches ([`Script::check`]).
pub const STORED_KINDS: &[&str] = &KINDS;

/// The changes that a script can make, by the low bits of their first octet.
pub const STORED_CHANGES: &[u8] = &[LINK, SYMBOLIC, VARIANT, MAKE, UNLINK, RENAME, OWN];
const LINK: u8 = 0;
const SYMBOLIC: u8 = 2;
const VARIANT: u8 = 3;
const MAKE: u8 = 4;
const UNLINK: u8 = 5;
const RENAME: u8 = 6;
const OWN: u8 = 7;
/// With this bit, the store fails at a call.
const FAILS: u8 = 0x10;
/// With this one, the tree starts again before the change.
pub const RESTARTS: u8 = 0x20;
/// With this one too, and one bit of the store is another by then.
pub const DAMAGES: u8 = 0x40;

/// `names-stored`'s entry.
pub fn names_stored(data: &[u8]) {
    names_stored_kinds(data);
}

/// The kinds that an input reaches.
pub fn names_stored_kinds(data: &[u8]) -> Vec<&'static str> {
    Script::read(data).check()
}

fn object(n: u64) -> Target<'static> {
    Target::Object(minted(Class::FILE, n))
}

fn gone(e: Entry<'_>) -> Entry<'_> {
    Entry { gone: true, ..e }
}

const NODE_NAMES: [&str; 20] = [
    "a", "b", "c", "dd", "x.y", "f0", "f1", "f2", "f3", "f4", "f5", "f6", "f7", "f8", "f9", "g0",
    "g1", "g2", "g3", "g4",
];

/// `n` objects, whose names come in that order, from this position on.
fn objects(n: usize, from: u64) -> Vec<Entry<'static>> {
    let all = NODE_NAMES.iter().take(n).enumerate();
    all.map(|(i, name)| entry(name, from + i as u64, object(i as u64)))
        .collect()
}

/// `/` with an entry of every kind and a tombstone, `/dd` with an object and
/// the directory `/dd/c`, and that one, empty.
fn sound() -> Script {
    let top = [
        entry("a", 10, object(1)),
        entry("b", 11, Target::SymbolicLink((&b"../t"[..]).into())),
        entry("c", 12, Target::VariantLink((&b"$(ARCH)/t"[..]).into())),
        entry("dd", 13, Target::Directory(directory(1))),
        gone(entry("x.y", 14, object(2))),
    ];
    let below = [
        entry("a", 20, object(3)),
        entry("c", 21, Target::Directory(directory(2))),
    ];
    Script {
        objects: vec![
            written(None, 14, 5, &top),
            written(Some(directory(0)), 21, 13, &below),
            written(Some(directory(1)), 21, 21, &[]),
        ],
        changes: Vec::new(),
    }
}

/// `names-stored`'s generated seeds: sound stores, each way that a page is
/// bad, tables that are full, and every kind of change and refusal.
pub fn names_stored_seeds() -> Vec<(String, Vec<u8>)> {
    let mut out: Vec<(String, Vec<u8>)> = Vec::new();
    let mut seed = |name: &str, s: &Script| out.push((name.into(), s.write()));
    seed("sound", &sound());
    let root = |pages: Vec<Page>| Script {
        objects: vec![pages],
        changes: Vec::new(),
    };
    seed("empty", &root(written(None, 1, 1, &[])));
    seed("no-root", &root(Vec::new()));
    seed("no-header", &root(vec![[0; 4096]]));

    // Bad pages of `/dd`, while the rest is sound.
    let parent = Some(directory(0));
    let own = |n: u8| {
        let id = match n {
            0 => well_known::node_object(node()),
            _ => well_known::root_directory(node()),
        };
        id.expect("the node's own").octets()
    };
    let bad: Vec<(&str, Vec<Page>)> = vec![
        ("another-parent", written(Some(directory(3)), 21, 13, &[])),
        ("a-second-top", written(None, 21, 13, &[])),
        ("floor-above-last", written(parent, 21, 22, &[])),
        ("no-positions-left", written(parent, u64::MAX, 1, &[])),
        ("later-than-last", written(parent, 9, 1, &objects(2, 9))),
        ("no-position", written(parent, 9, 1, &objects(1, 0))),
        (
            "bad-name",
            written(parent, 9, 1, &[entry("..", 9, object(1))]),
        ),
        (
            "name-twice",
            written(
                parent,
                9,
                1,
                &[entry("a", 8, object(1)), entry("a", 9, object(2))],
            ),
        ),
        (
            "own-object",
            written(parent, 9, 1, &[entry("a", 9, Target::Object(own(0)))]),
        ),
        (
            "own-root",
            written(parent, 9, 1, &[entry("a", 9, Target::Directory(own(1)))]),
        ),
        (
            "directory-twice",
            written(
                parent,
                9,
                1,
                &[
                    entry("a", 8, Target::Directory(directory(2))),
                    entry("b", 9, Target::Directory(directory(2))),
                ],
            ),
        ),
        (
            "within-itself",
            written(
                parent,
                9,
                1,
                &[entry("a", 9, Target::Directory(directory(1)))],
            ),
        ),
        (
            "bad-variable",
            written(
                parent,
                9,
                1,
                &[entry("a", 9, Target::VariantLink((&b"$(HOME)"[..]).into()))],
            ),
        ),
        ("too-many-pages", vec![written(parent, 9, 1, &[])[0]; 6]),
        ("missing", Vec::new()),
    ];
    for (name, pages) in bad {
        let mut s = sound();
        s.objects[1] = pages;
        seed(name, &s);
    }
    let mut s = sound();
    put_entry(&mut s.objects[1][1], 3, &entry("b", 21, object(1)));
    seed("position-twice", &s);
    s = sound();
    s.objects[1][1][1023] = 1;
    seed("past-an-entry", &s);
    s = sound();
    put_header(&mut s.objects[0][0], None, 14, 14);
    seed("gone-below-the-floor", &s);

    // Full: the slots of one directory, with and without tombstones, the
    // rows, the directories and the links.
    let full = |n: usize, dead: usize| {
        let mut all = objects(n, 10);
        all.iter_mut().take(dead).for_each(|e| e.gone = true);
        written(None, 40, 5, &all)
    };
    let more = vec![[LINK, 0, 4, 9], [LINK, 0, 5, 9]];
    for (name, dead) in [("sixteen", 0), ("sixteen-with-tombstones", 5)] {
        let mut s = root(full(16, dead));
        s.changes = vec![[LINK, 0, 5, 9]];
        s.changes.extend(&more);
        seed(name, &s);
    }
    for (name, dead) in [("rows", 0), ("rows-with-tombstones", 3)] {
        let mut s = sound();
        let mut top = objects(12, 10);
        top.iter_mut()
            .skip(1)
            .take(dead)
            .for_each(|e| e.gone = true);
        top[0].target = Target::Directory(directory(1));
        s.objects = vec![
            written(None, 40, 5, &top),
            written(parent, 40, 5, &objects(13, 20)),
        ];
        s.changes = more.clone();
        seed(name, &s);
        s.objects[1] = written(parent, 40, 5, &objects(12, 20));
        seed(&format!("{name}-exactly"), &s);
    }

    // Changes. The root is directory 0, `/dd` 1 and `/dd/c` 2, and the names
    // are those of `NAMES`: a, b, c, dd, x.y and a long one.
    let long = NAMES.len() as u8 - 1;
    let changes: &[(&str, &[[u8; 4]])] = &[
        ("link", &[[LINK, 0, long, 1]]),
        ("link-over-a-tombstone", &[[LINK, 0, 4, 1]]),
        ("links", &[[SYMBOLIC, 1, 1, 0], [VARIANT, 2, 0, 0]]),
        (
            "too-many-links",
            &[[SYMBOLIC, 1, 1, 0], [VARIANT, 2, 0, 0], [SYMBOLIC, 2, 1, 0]],
        ),
        ("make", &[[MAKE, 2, 0, 0], [LINK, 3, 0, 1]]),
        ("too-many-directories", &[[MAKE, 2, 0, 0], [MAKE, 2, 1, 0]]),
        ("unlink", &[[UNLINK, 0, 0, 0], [UNLINK, 0, 1, 0]]),
        (
            "remove",
            &[[UNLINK, 1, 2, 1], [UNLINK, 1, 0, 0], [UNLINK, 0, 3, 1]],
        ),
        ("rename", &[[RENAME, 0, 0, 4]]),
        (
            "move-a-directory",
            &[[RENAME, 1, 2, 4], [RENAME, 0, 0x72, 1]],
        ),
        ("move-into-another", &[[RENAME, 0, 0x72, 1]]),
        ("own-ids", &[[OWN, 0, long, 0]]),
        (
            "refused",
            &[
                [LINK, 0, 0, 1],
                [UNLINK, 0, 4, 0],
                [UNLINK, 0, 3, 1],
                [UNLINK, 0, 3, 0],
                [UNLINK, 0, 0, 1],
                [RENAME, 0, 0x75, 1],
            ],
        ),
        ("inside-itself", &[[RENAME, 0, 0x75, 4]]),
        (
            "fails",
            &[
                [LINK | FAILS, 0, long, 0x00],
                [LINK | FAILS, 0, long, 0x01],
                [LINK | FAILS, 0, long, 0x02],
                [LINK | FAILS, 0, long, 0x12],
                [MAKE | FAILS, 1, 0x05, 0x03],
                [LINK, 0, long, 0],
            ],
        ),
        (
            "stops-before",
            &[[LINK | FAILS, 0, long, 0x22], [LINK, 1, 1, 0]],
        ),
        (
            "stops-after",
            &[[LINK | FAILS, 0, long, 0x32], [LINK, 1, 1, 0]],
        ),
        (
            "unknown-and-not-made",
            &[[LINK | FAILS, 0, long, 0x42], [LINK, 1, 1, 0]],
        ),
        (
            "unknown-and-made",
            &[[LINK | FAILS, 0, long, 0x52], [LINK, 1, 1, 0]],
        ),
        // Once, and then for good, so that its revert is owed too.
        (
            "busy",
            &[
                [LINK | FAILS, 0, long, 0x60],
                [MAKE | FAILS, 1, 0x05, 0x63],
                [LINK, 0, long, 0],
            ],
        ),
        (
            "busy-from-there-on",
            &[
                [LINK | FAILS, 0, long, 0x71],
                [RENAME | FAILS, 1, 2, 0x72],
                [LINK, 0, long, 0],
            ],
        ),
        (
            "stops-while-it-writes",
            &[[LINK | FAILS, 0, long, 0x21], [LINK, 0, 4, 0]],
        ),
    ];
    for (name, changes) in changes {
        let mut s = sound();
        s.changes = changes.to_vec();
        seed(name, &s);
    }
    // `/b` has two links, and an object whose slot is damaged: the third one
    // of the first page, in the store's third object. `/` and `/a` take all
    // four rows of links, so at the next start the links of `/b` have none
    // when what is wrong is still to come. Then `/b` can be read again.
    let damage = [DAMAGES | SYMBOLIC, 2, 0x21, 5];
    let mut s = root(written(None, 1, 1, &[]));
    s.changes = vec![
        [MAKE, 0, 0, 0],
        [MAKE, 0, 1, 0],
        [SYMBOLIC, 2, 0, 0],
        [SYMBOLIC, 2, 1, 0],
        [LINK, 2, 2, 1],
        damage,
        [SYMBOLIC, 1, 0, 0],
        [SYMBOLIC, 1, 1, 0],
        [SYMBOLIC, 1, 2, 0],
        [RESTARTS | UNLINK, 1, 0, 0],
        [SYMBOLIC, 1, 0, 0],
    ];
    seed("damaged-and-then-full", &s);
    s.changes.extend([
        damage,
        [UNLINK, 1, 0, 0],
        [UNLINK, 1, 1, 0],
        [RESTARTS | LINK, 2, 4, 1],
    ]);
    seed("damaged-and-whole-again", &s);
    // `/dd` is far ahead of all others, with one position left.
    let mut s = sound();
    put_header(&mut s.objects[1][0], parent, (1 << 63) - 2, 13);
    s.changes = vec![
        [LINK, 0, long, 1],
        [RENAME, 1, 0, 4],
        [LINK, 1, 1, 0],
        [UNLINK, 1, 0, 0],
        [MAKE, 2, 0, 0],
    ];
    seed("far-ahead", &s);
    out
}

/// The octets of sound records that a script puts together, for the
/// dictionary: the first page of a directory, and a slot of each kind.
pub fn record_parts() -> Vec<Vec<u8>> {
    let s = sound();
    let part = |octets: &[u8]| {
        let len = 2 + usize::from(u16::from_be_bytes([octets[0], octets[1]]));
        octets[..len.min(64)].to_vec()
    };
    let headers = s.objects.iter().map(|o| part(&o[0]));
    let slots = s.objects[0][1..].iter();
    let slots = slots.flat_map(|p| p.as_chunks::<1024>().0);
    let slots = slots.filter(|slot| slot[1] != 0).map(|slot| part(slot));
    headers.chain(slots).collect()
}
