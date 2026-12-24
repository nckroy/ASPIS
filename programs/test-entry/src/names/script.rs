// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The changes that `kept` makes, in a fixed order without an end, and what
//! is there after each. So a run that finds a tree can say how many changes
//! it has seen, and nobody has to remember that for it.
//!
//! - **Change 1** makes `/last`, and **change 2** links `last/x0` in it.
//! - After that come rounds of [`ROUND`] changes. Each makes a directory with
//!   five entries, which is one more than a page of its object holds,
//!   renames an entry and a directory into others, and removes all of it. In
//!   its middle `last/x7` becomes `last/x8`, which says how many rounds there
//!   were.
//!
//! No two of these trees are the same. `crates/names/tests/script.rs` holds
//! that, and makes the changes on the name service's own tree.

/// The changes of a round, and those before the first.
pub const ROUND: u32 = 15;
pub const BEFORE: u32 = 2;
/// Of a round, the one that renames `last/x`.
const TURN: u32 = 9;

/// The most entries that are there at once: those of `/last` and of the
/// round.
pub const MOST: usize = 10;
/// The longest path, `last/x` and ten digits.
const LONGEST: usize = 16;

pub type Id = [u8; 32];

/// The target of the round's link, an entry beside it.
pub const TARGET: &[u8] = b"a";

/// A path from the root, without the first `/`.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Path {
    octets: [u8; LONGEST],
    len: usize,
}

impl Path {
    /// None if it is longer than any of the script's.
    pub fn new(parts: &[&[u8]]) -> Option<Path> {
        let (mut octets, mut len) = ([0; LONGEST], 0);
        for part in parts {
            let to = octets.get_mut(len..len + part.len())?;
            to.copy_from_slice(part);
            len += part.len();
        }
        Some(Path { octets, len })
    }

    pub fn octets(&self) -> &[u8] {
        self.octets.get(..self.len).unwrap_or(&[])
    }

    /// The path of the directory that it is in, and its name there. Only a
    /// rename takes a path of more than one name.
    pub fn split(&self) -> (Path, &[u8]) {
        let octets = self.octets();
        let slash = octets.iter().rposition(|o| *o == b'/');
        let (dir, name) = match slash.and_then(|n| octets.split_at_checked(n)) {
            Some((dir, name)) => (dir, name.get(1..).unwrap_or(&[])),
            None => (&[][..], octets),
        };
        (at(dir), name)
    }

    /// It with `to` in place of `from`, if it is that or below it.
    fn moved(self, from: &Path, to: &Path) -> Path {
        match self.octets().strip_prefix(from.octets()) {
            Some(rest) if rest.is_empty() || rest.starts_with(b"/") => {
                Path::new(&[to.octets(), rest]).unwrap_or(self)
            }
            _ => self,
        }
    }
}

impl core::fmt::Debug for Path {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "/{}", self.octets().escape_ascii())
    }
}

fn at(path: &[u8]) -> Path {
    match Path::new(&[path]) {
        Some(p) => p,
        None => panic!("a path of the script is too long"),
    }
}

/// `last/x` and this number.
fn last(round: u32) -> Path {
    let (mut digits, mut from, mut left) = ([0; 10], 10, round);
    loop {
        from -= 1;
        if let Some(d) = digits.get_mut(from) {
            *d = b'0' + (left % 10) as u8;
        }
        left /= 10;
        if left == 0 {
            break;
        }
    }
    let digits = digits.get(from..).unwrap_or(&[]);
    match Path::new(&[b"last/x", digits]) {
        Some(p) => p,
        None => panic!("a round has too many digits"),
    }
}

/// The number in `last/x7`.
fn round_of(path: &Path) -> Option<u32> {
    let digits = path.octets().strip_prefix(b"last/x")?;
    core::str::from_utf8(digits).ok()?.parse().ok()
}

/// An object of a round, which no manager has. The name service never asks.
fn object(round: u32, which: u8) -> Id {
    let mut id = [0x51; 32];
    for (to, from) in id.iter_mut().zip(round.to_be_bytes()) {
        *to = from;
    }
    id[4] = which;
    id
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum What {
    Directory,
    Object(Id),
    /// A symbolic link to [`TARGET`].
    Link,
}

/// One change. [`Path::split`] says in which directory it is made, but for a
/// rename, which is made in the root.
#[derive(Clone, Copy, Debug)]
pub enum Change {
    Make(Path, What),
    Rename(Path, Path),
    /// Also a directory, which is empty then.
    Remove(Path, What),
}

/// Change `n`, from 1.
pub fn change(n: u32) -> Change {
    use What::{Directory, Link, Object};
    let Some(k) = n.checked_sub(BEFORE + 1) else {
        return match n {
            1 => Change::Make(at(b"last"), Directory),
            _ => Change::Make(last(0), Object(object(0, 0))),
        };
    };
    let round = k / ROUND + 1;
    let of = |which| Object(object(round, which));
    match k % ROUND + 1 {
        1 => Change::Make(at(b"d"), Directory),
        2 => Change::Make(at(b"d/a"), of(1)),
        3 => Change::Make(at(b"d/b"), of(2)),
        4 => Change::Make(at(b"d/sub"), Directory),
        5 => Change::Make(at(b"d/s"), Link),
        6 => Change::Make(at(b"d/c"), of(3)),
        7 => Change::Rename(at(b"d/a"), at(b"d/sub/a")),
        8 => Change::Rename(at(b"d/sub"), at(b"moved")),
        TURN => Change::Rename(last(round - 1), last(round)),
        10 => Change::Remove(at(b"moved/a"), of(1)),
        11 => Change::Remove(at(b"d/b"), of(2)),
        12 => Change::Remove(at(b"d/s"), Link),
        13 => Change::Remove(at(b"d/c"), of(3)),
        // Before `moved`, or an empty `d` would be there twice.
        14 => Change::Remove(at(b"d"), Directory),
        _ => Change::Remove(at(b"moved"), Directory),
    }
}

/// A tree: what is at which path, in no order.
#[derive(Clone, Copy, Debug)]
pub struct Tree {
    entries: [Option<(Path, What)>; MOST],
}

impl Tree {
    pub const EMPTY: Tree = Tree {
        entries: [None; MOST],
    };

    /// False if there are too many.
    pub fn add(&mut self, path: Path, what: What) -> bool {
        match self.entries.iter_mut().find(|e| e.is_none()) {
            Some(place) => {
                *place = Some((path, what));
                true
            }
            None => false,
        }
    }

    pub fn entries(&self) -> impl Iterator<Item = &(Path, What)> {
        self.entries.iter().flatten()
    }

    fn apply(&mut self, c: Change) {
        match c {
            Change::Make(path, what) => {
                self.add(path, what);
            }
            Change::Rename(from, to) => {
                for (path, _) in self.entries.iter_mut().flatten() {
                    *path = path.moved(&from, &to);
                }
            }
            Change::Remove(path, _) => {
                for e in &mut self.entries {
                    e.take_if(|(p, _)| *p == path);
                }
            }
        }
    }

    /// The tree after the first `n` changes.
    pub fn after(n: u32) -> Tree {
        let mut tree = Tree::EMPTY;
        // Between two rounds nothing is there but `/last` and its entry.
        let rounds = n.saturating_sub(BEFORE) / ROUND;
        let done = match rounds {
            0 => 0,
            rounds => {
                tree.add(at(b"last"), What::Directory);
                tree.add(last(rounds), What::Object(object(0, 0)));
                BEFORE + rounds * ROUND
            }
        };
        for n in done + 1..=n {
            tree.apply(change(n));
        }
        tree
    }

    /// Whether both have the same entries.
    fn is(&self, other: &Tree) -> bool {
        let there = |e| other.entries().any(|o| o == e);
        self.entries().count() == other.entries().count() && self.entries().all(there)
    }

    /// After how many changes this tree is there. None if there is no such
    /// number.
    pub fn number(&self) -> Option<u32> {
        let turned = self.entries().find_map(|(p, _)| round_of(p));
        // The first changes, or those from the turn of that round to the turn
        // of the next.
        let (from, to) = match turned {
            None => (0, BEFORE),
            Some(0) => (BEFORE, BEFORE + TURN),
            Some(round) => {
                let first = (round - 1).checked_mul(ROUND)?;
                let first = first.checked_add(BEFORE + TURN)?;
                (first, first.checked_add(ROUND)?)
            }
        };
        (from..to).find(|&n| self.is(&Tree::after(n)))
    }
}
