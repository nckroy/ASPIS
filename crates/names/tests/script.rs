// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The script of the boot test's client `kept`
//! (`programs/test-entry/src/names/script.rs`), on the name service's own
//! tree: each change can be made after the one before it, what is there then is
//! what the script says, and no two of its trees are the same. So the number
//! that a run finds on a node says how many changes were made.

#[path = "../../../programs/test-entry/src/names/script.rs"]
mod script;

use aspis_names::stored::IN_PAGE;
use aspis_names::tree::{DirId, Found, Tree};
use script::{BEFORE, Change, MOST, Path, ROUND, TARGET, Tree as Said, What, change};

/// Some rounds, among them those where the round's number gets a digit more.
const LAST: u32 = BEFORE + 102 * ROUND;

fn make(t: &mut Tree, c: Change) {
    let root = DirId::ROOT;
    let made = match &c {
        Change::Rename(from, to) => t.rename(root, from.octets(), to.octets()),
        Change::Make(p, what) | Change::Remove(p, what) => {
            let (dir, name) = p.split();
            let Found::Directory(dir) = t.walk(root, dir.octets()).unwrap().found else {
                panic!("{dir:?} is no directory");
            };
            match (&c, what) {
                (Change::Remove(..), what) => t.unlink(dir, name, *what == What::Directory),
                (_, What::Directory) => t.make_directory(dir, name),
                (_, What::Object(id)) => t.link(dir, name, id),
                (_, What::Link) => t.link_symbolic(dir, name, TARGET),
            }
        }
    };
    made.unwrap_or_else(|e| panic!("{c:?}: {e:?}"));
}

/// What is in a directory of the service's tree, and below it.
fn read(t: &Tree, dir: DirId, path: &[u8], all: &mut Said) {
    let (rows, _) = t.feed(dir).unwrap();
    for name in rows.filter(|r| !r.gone).map(|r| r.key.to_vec()) {
        let slash: &[u8] = if path.is_empty() { b"" } else { b"/" };
        let there = Path::new(&[path, slash, &name]).unwrap();
        let found = t.walk(DirId::ROOT, there.octets()).unwrap().found;
        let (what, below) = match found {
            Found::Directory(d) => (What::Directory, Some(d)),
            Found::Object(id) => (What::Object(*id), None),
            Found::Link { target, .. } => {
                assert_eq!(target, TARGET);
                (What::Link, None)
            }
        };
        assert!(all.add(there, what));
        if let Some(d) = below {
            read(t, d, there.octets(), all);
        }
    }
}

#[test]
fn the_script_is_what_the_service_makes_of_it() {
    let mut t = Box::new(Tree::VACANT);
    t.start(5_000);
    let mut most = 0;
    for n in 0..=LAST {
        if n > 0 {
            make(&mut t, change(n));
        }
        let mut there = Said::EMPTY;
        read(&t, DirId::ROOT, b"", &mut there);
        most = most.max(there.entries().count());
        // The one number whose tree this is.
        assert_eq!(there.number(), Some(n), "{there:?}");
        let same = |m: &u32| {
            let said = Said::after(*m);
            said.entries().count() == there.entries().count()
                && said.entries().all(|e| there.entries().any(|o| o == e))
        };
        let near = n.saturating_sub(3 * ROUND)..n + 3 * ROUND;
        assert_eq!(near.filter(same).collect::<Vec<_>>(), [n]);
    }
    // There is room for one more than that, so a tree with a name too many is
    // told apart.
    assert!(most < MOST, "{most}");
}

/// A tree that lost a name isn't the one after that change, nor the one after
/// the next, unless that is what the next change does. One with another
/// round's objects is none at all.
#[test]
fn a_tree_that_lost_something_has_another_number() {
    for n in 1..=BEFORE + 2 * ROUND {
        let whole = Said::after(n);
        for gone in 0..whole.entries().count() {
            let mut t = Said::EMPTY;
            for (_, (p, w)) in whole.entries().enumerate().filter(|(i, _)| *i != gone) {
                assert!(t.add(*p, *w));
            }
            let lost = whole.entries().nth(gone).map(|(p, _)| *p);
            let next = match change(n + 1) {
                Change::Remove(p, _) if Some(p) == lost => Some(n + 1),
                _ => None,
            };
            let number = t.number();
            assert!(number != Some(n), "{n} without {lost:?}");
            assert_eq!(number.filter(|m| *m == n + 1), next, "{n} without {lost:?}");
        }
        let mut t = Said::EMPTY;
        for (p, w) in whole.entries() {
            let w = match w {
                What::Object(id) => What::Object(id.map(|o| o ^ 1)),
                w => *w,
            };
            assert!(t.add(*p, w));
        }
        let has = whole.entries().any(|(_, w)| matches!(w, What::Object(_)));
        assert_eq!(t.number().is_none(), has, "{n}");
    }
}

/// The directory of a round takes a page more than a new one has.
#[test]
fn a_directory_of_the_script_has_two_pages() {
    let most = (0..=BEFORE + ROUND).map(|n| {
        let t = Said::after(n);
        t.entries()
            .filter(|(p, _)| p.octets().starts_with(b"d/") && p.octets().len() < 6)
            .count()
    });
    assert!(most.max().unwrap() > IN_PAGE);
}
