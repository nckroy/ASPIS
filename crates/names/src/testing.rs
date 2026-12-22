// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What the tests and the fuzz gate share: a small world to resolve paths
//! in, and a second resolver to hold [`Resolver`] to. It needs std, and
//! panics when what it checks is wrong. No product crate turns it on.
//!
//! [`World`] has a tree, a table of prefixes and a start, and answers the
//! resolver's calls as a manager does ([`World::serve`]). [`World::slow`]
//! resolves a path in it another way: over lists of names, one name at a
//! time, and with no calls. [`World::check`] runs both and compares them.
//!
//! **A script** ([`World::read`], [`World::write`]) is a world and a path as
//! octets, the input of the fuzz target `names-resolve`:
//!
//! - an octet of flags: bits 0 and 1 the start (1 an open directory, 2
//!   beneath one, else the table alone), bit 2 whether a last link is
//!   followed, bits 3 and 4 `SYSTYPE` (1 `native`, 2 `posix`, else none),
//!   bit 5 whether `NODE` has a value and bit 6 whether `REALM` has;
//! - the number of entries, modulo 64, and each: its directory, modulo those
//!   there are by then; its name, a place in [`NAMES`], or with bit 7 one of
//!   255 octets; what it is ([`What`]), modulo 8, where 0 and 1 are
//!   directories, 2 an object, 3 and 4 symbolic links, 5 and 6 variant links
//!   and 7 another manager's; and a link's target, an octet of its length
//!   and as many octets. An entry whose name is taken is left out;
//! - the number of prefixes, modulo 9, and each: its directory, its length
//!   and its octets. One that no table can have is left out;
//! - with a start, its directory, its path's length and its octets;
//! - and the path, all that is left.
//!
//! What a script lacks at its end reads as zeros.
//!
//! With `server`, `stored` has the same for directories that are stored: a
//! store in memory, and the script of the fuzz target `names-stored`.

extern crate std;

#[cfg(feature = "server")]
pub mod stored;

use std::collections::VecDeque;
use std::vec::Vec;

use aspis_startup_block::namespace::{is_clean_path, is_prefix};
use aspis_startup_block::{MAX_PREFIXES, Systype};

use crate::name::{MAX_COMPONENTS, MAX_NAME, MAX_PATH, check_variant_target, is_walk_path};
use crate::resolve::{
    ARCH, Answer, End, Error, MAX_CALLS, MAX_LINKS, On, Origin, Resolver, Step, Variables,
};

/// The names a script's entries have.
pub const NAMES: [&[u8]; 8] = [b"a", b"b", b"c", b"l", b"tmp", b"etc", b"...", b"posix"];

/// The values of `NODE` and `REALM`, when a world gives them.
pub const NODE: &[u8] = b"node-1";
pub const REALM: &[u8] = b"example.org";

/// Most entries of a script's tree.
const MAX_ENTRIES: usize = 64;

/// What an entry is.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum What {
    /// The directory of this number.
    Directory(usize),
    Object,
    Link {
        variant: bool,
        target: Vec<u8>,
    },
    Elsewhere,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    /// The number of the directory it is in.
    pub parent: usize,
    pub name: Vec<u8>,
    pub what: What,
}

/// A tree, whose directory 0 is its top, and how a process sees it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct World {
    pub entries: Vec<Entry>,
    directories: usize,
    /// The prefixes, each with its directory.
    pub table: Vec<(Vec<u8>, usize)>,
    /// The open directory, by its path and its number.
    pub start: Option<(Vec<u8>, usize)>,
    pub beneath: bool,
    pub follow: bool,
    pub systype: Option<Systype>,
    pub node: bool,
    pub realm: bool,
}

/// A manager's answer to one `walk`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Reply<'w> {
    Directory(usize),
    /// Something that is no directory, and where its name ends in the path.
    At(&'w What, usize),
    NoSuchEntry,
    NotADirectory,
}

/// Where a path led: what is there, its directory's number if it is one, and
/// its resolved path.
pub type Outcome = Result<(End, Option<usize>, Vec<u8>), Error>;

/// One call that a resolution made: to whom, with which path, and whether it
/// was the caller's own.
pub type Call = (On, Vec<u8>, bool);

impl World {
    /// A world with an empty tree and no table.
    pub fn new() -> World {
        World {
            directories: 1,
            follow: true,
            ..World::default()
        }
    }

    /// Makes an entry, and returns the number of its directory if it is one.
    /// None too when the name is taken. A new directory's number in `what`
    /// is ignored.
    pub fn add(&mut self, parent: usize, name: &[u8], mut what: What) -> Option<usize> {
        if self.get(parent, name).is_some() {
            return None;
        }
        let mut made = None;
        if let What::Directory(n) = &mut what {
            *n = self.directories;
            made = Some(*n);
            self.directories += 1;
        }
        self.entries.push(Entry {
            parent,
            name: name.to_vec(),
            what,
        });
        made
    }

    /// Makes a directory.
    pub fn directory(&mut self, parent: usize, name: &str) -> usize {
        self.add(parent, name.as_bytes(), What::Directory(0))
            .expect("a new name")
    }

    /// Makes a symbolic link.
    pub fn symbolic(&mut self, parent: usize, name: &str, target: &str) {
        let target = target.as_bytes().to_vec();
        self.add(
            parent,
            name.as_bytes(),
            What::Link {
                variant: false,
                target,
            },
        );
    }

    /// Makes a variant link.
    pub fn variant(&mut self, parent: usize, name: &str, target: &str) {
        let target = target.as_bytes().to_vec();
        self.add(
            parent,
            name.as_bytes(),
            What::Link {
                variant: true,
                target,
            },
        );
    }

    /// Gives the table a prefix.
    pub fn prefix(&mut self, path: &str, directory: usize) {
        self.table.push((path.as_bytes().to_vec(), directory));
    }

    pub fn get(&self, parent: usize, name: &[u8]) -> Option<&What> {
        let is = |e: &&Entry| e.parent == parent && e.name == name;
        self.entries.iter().find(is).map(|e| &e.what)
    }

    /// Answers a call for a path from a directory, as a manager does: it
    /// stops at the first thing that is no directory.
    pub fn serve(&self, mut directory: usize, path: &[u8]) -> Reply<'_> {
        let mut end = 0;
        let names = path.split(|c| *c == b'/').filter(|_| !path.is_empty());
        for (i, name) in names.enumerate() {
            end += usize::from(i > 0) + name.len();
            match self.get(directory, name) {
                None => return Reply::NoSuchEntry,
                Some(What::Directory(d)) => directory = *d,
                Some(What::Object) if end < path.len() => return Reply::NotADirectory,
                Some(what) => return Reply::At(what, end),
            }
        }
        Reply::Directory(directory)
    }

    fn variables(&self) -> Variables<'static> {
        Variables {
            systype: self.systype,
            node: self.node.then_some(NODE),
            realm: self.realm.then_some(REALM),
        }
    }

    fn origin(&self) -> Origin<'_> {
        match &self.start {
            None => Origin::Table,
            Some((path, _)) if self.beneath => Origin::Beneath(path),
            Some((path, _)) => Origin::Open(path),
        }
    }

    /// Resolves `path` with [`Resolver`], and checks each of its steps. What
    /// it returns has the calls that it made, too.
    pub fn resolve(&self, path: &[u8]) -> (Outcome, Vec<Call>) {
        let mut calls = Vec::new();
        let r = self.resolve_with(path, &mut calls);
        (r, calls)
    }

    fn resolve_with(&self, path: &[u8], calls: &mut Vec<Call>) -> Outcome {
        let table: Vec<&[u8]> = self.table.iter().map(|(p, _)| &p[..]).collect();
        let (origin, variables) = (self.origin(), self.variables());
        let mut r = Resolver::new(path, origin, &table, variables, self.follow)?;
        loop {
            let (on, path, last) = match r.step()? {
                Step::Walk { on, path } => (on, path.to_vec(), false),
                Step::Last { on, path } => (on, path.to_vec(), true),
            };
            assert!(is_walk_path(&path), "{path:?} is no manager's");
            let again = match r.step() {
                Ok(Step::Walk { on, path }) => (on, path.to_vec(), false),
                Ok(Step::Last { on, path }) => (on, path.to_vec(), true),
                Err(e) => panic!("{e:?} for a step that was given"),
            };
            assert_eq!(again, (on, path.clone(), last), "a step isn't kept");
            calls.push((on, path.clone(), last));
            assert!(calls.len() <= MAX_CALLS, "too many calls");
            let (prefix, directory) = match on {
                On::Prefix(i) => &self.table[i],
                On::Start => self.start.as_ref().expect("a start"),
            };
            assert!(!self.beneath || on == On::Start, "it left the start");
            assert!(is_clean_path(r.path()), "{:?}", r.path());
            assert!(within(prefix, r.path()), "not the prefix's");

            let mut number = None;
            let answer = match self.serve(*directory, &path) {
                Reply::NoSuchEntry => return Err(Error::NoSuchName),
                Reply::NotADirectory => return Err(Error::NotADirectory),
                Reply::Directory(n) => {
                    number = Some(n);
                    Answer::Directory
                }
                Reply::At(What::Link { variant, target }, consumed) => Answer::Link {
                    variant: *variant,
                    target,
                    consumed,
                },
                Reply::At(What::Object, _) => Answer::Object,
                Reply::At(_, _) => Answer::Elsewhere,
            };
            let done = r.answer(answer)?;
            assert!(r.links() <= MAX_LINKS, "too many links");
            if let Some(end) = done {
                assert!(last, "an end before the last call");
                return Ok((end, number, r.path().to_vec()));
            }
        }
    }

    /// Resolves `path` another way. What it returns has the most names that
    /// were in hand at once, and how many turns it took.
    pub fn slow(&self, path: &[u8]) -> (Outcome, usize, usize) {
        let mut slow = Slow {
            world: self,
            at: Vec::new(),
            network: false,
            within: None,
            left: VecDeque::new(),
            directory: ends_as_directory(path),
            links: 0,
            most: 0,
            turns: 0,
        };
        let outcome = slow.run(path);
        (outcome, slow.most, slow.turns)
    }

    /// Resolves `path` both ways, and compares them. The slow way has no
    /// calls, so it knows neither their bound nor the 64 names that one
    /// takes: a refusal for those has to be a fair one.
    pub fn check(&self, path: &[u8]) -> (Outcome, Vec<Call>) {
        let (fast, calls) = self.resolve(path);
        self.compare(path, &fast, &calls);
        (fast, calls)
    }

    /// Compares what a resolver made of `path`, and with which calls, with
    /// what the slow one makes of it.
    pub fn compare(&self, path: &[u8], fast: &Outcome, calls: &[Call]) {
        let (slow, most, turns) = self.slow(path);
        let fair = match fast {
            Err(Error::TooLong) => most > MAX_COMPONENTS,
            Err(Error::TooManyCalls) => turns > MAX_CALLS,
            _ => false,
        };
        if *fast != slow && !fair {
            panic!("{path:?} in {self:?}:\n {fast:?} with {calls:?}\n {slow:?} the slow way");
        }
        if let (Some((start, _)), Ok((_, _, at)), true) = (&self.start, fast, self.beneath) {
            assert!(within(start, at), "{at:?} isn't beneath {start:?}");
        }
    }

    /// The world and the path of a script.
    pub fn read(script: &[u8]) -> (World, Vec<u8>) {
        let mut rest = script.iter().copied();
        let mut next = || rest.next().unwrap_or(0);
        let flags = next();
        let mut w = World {
            follow: flags & 4 != 0,
            systype: match flags >> 3 & 3 {
                1 => Some(Systype::Native),
                2 => Some(Systype::Posix),
                _ => None,
            },
            node: flags & 32 != 0,
            realm: flags & 64 != 0,
            ..World::new()
        };
        for _ in 0..usize::from(next()) % MAX_ENTRIES {
            let parent = usize::from(next()) % w.directories;
            let name = next();
            let name = match name & 128 {
                0 => NAMES[usize::from(name) % NAMES.len()].to_vec(),
                _ => long_name(name),
            };
            let what = match next() % 8 {
                0 | 1 => What::Directory(0),
                2 => What::Object,
                kind @ 3..=6 => What::Link {
                    variant: kind > 4,
                    target: text(&mut next),
                },
                _ => What::Elsewhere,
            };
            w.add(parent, &name, what);
        }
        for _ in 0..usize::from(next()) % (MAX_PREFIXES + 1) {
            let directory = usize::from(next()) % w.directories;
            let path = text(&mut next);
            if is_prefix(&path) && w.table.iter().all(|(p, _)| *p != path) {
                w.table.push((path, directory));
            }
        }
        if matches!(flags & 3, 1 | 2) {
            let directory = usize::from(next()) % w.directories;
            w.start = Some((text(&mut next), directory));
            w.beneath = flags & 3 == 2;
        }
        (w, rest.collect())
    }

    /// The script of this world and `path`.
    pub fn write(&self, path: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        let octet = |n: usize| u8::try_from(n).expect("a script's number");
        let text = |out: &mut Vec<u8>, t: &[u8]| {
            out.push(octet(t.len()));
            out.extend_from_slice(t);
        };
        let start = match (&self.start, self.beneath) {
            (None, _) => 0,
            (Some(_), false) => 1,
            (Some(_), true) => 2,
        };
        let systype = match self.systype {
            None => 0,
            Some(Systype::Native) => 1,
            Some(Systype::Posix) => 2,
        };
        let bit = |on: bool, bit: u8| if on { bit } else { 0 };
        let flags = start | bit(self.follow, 4) | systype << 3;
        out.push(flags | bit(self.node, 32) | bit(self.realm, 64));
        out.push(octet(self.entries.len()));
        for e in &self.entries {
            out.push(octet(e.parent));
            let known = NAMES.iter().position(|n| *n == e.name);
            out.push(known.map_or_else(|| 128 | (e.name[0] - b'a'), octet));
            match &e.what {
                What::Directory(_) => out.push(0),
                What::Object => out.push(2),
                What::Link { variant, target } => {
                    out.push(if *variant { 5 } else { 3 });
                    text(&mut out, target);
                }
                What::Elsewhere => out.push(7),
            }
        }
        out.push(octet(self.table.len()));
        for (path, directory) in &self.table {
            out.push(octet(*directory));
            text(&mut out, path);
        }
        if let Some((path, directory)) = &self.start {
            out.push(octet(*directory));
            text(&mut out, path);
        }
        out.extend_from_slice(path);
        out
    }
}

/// A name of 255 octets. Its first is `n`'s low bits, a letter.
pub fn long_name(n: u8) -> Vec<u8> {
    let mut name = std::vec![b'n'; MAX_NAME];
    name[0] = b'a' + n % 16;
    name
}

/// A length and as many octets.
fn text(next: &mut impl FnMut() -> u8) -> Vec<u8> {
    let len = next();
    (0..len).map(|_| next()).collect()
}

/// Runs a script: both resolvers, compared ([`World::check`]).
pub fn run(script: &[u8]) -> Result<End, Error> {
    let (world, path) = World::read(script);
    world.check(&path).0.map(|(end, _, _)| end)
}

/// The names of a text, without its empty ones and `.`.
fn names(text: &[u8]) -> impl DoubleEndedIterator<Item = Vec<u8>> + '_ {
    let all = text.split(|c| *c == b'/').map(<[u8]>::to_vec);
    all.filter(|n| !n.is_empty() && n != b".")
}

/// Whether a text's end says that a directory is there.
fn ends_as_directory(text: &[u8]) -> bool {
    [&b"/"[..], b"/.", b"/.."].iter().any(|e| text.ends_with(e)) || text == b"." || text == b".."
}

/// Whether a text is under the network root.
fn is_network(text: &[u8]) -> bool {
    text.iter().take_while(|c| **c == b'/').count() == 2
}

/// Whether `path` is `prefix` or below it, by their names.
fn within(prefix: &[u8], path: &[u8]) -> bool {
    let (p, all): (Vec<_>, Vec<_>) = (names(prefix).collect(), names(path).collect());
    is_network(prefix) == is_network(path) && all.starts_with(&p)
}

/// The octets of names with one `/` between two.
fn length<'n>(names: impl Iterator<Item = &'n Vec<u8>>) -> usize {
    names.map(|n| n.len() + 1).sum::<usize>().saturating_sub(1)
}

/// The slow resolver: one name at a time, over lists.
struct Slow<'w> {
    world: &'w World,
    /// The names resolved so far, and their root.
    at: Vec<Vec<u8>>,
    network: bool,
    /// How many names the open directory's path has, as long as this path
    /// goes down from it.
    within: Option<usize>,
    left: VecDeque<Vec<u8>>,
    directory: bool,
    links: usize,
    most: usize,
    turns: usize,
}

impl Slow<'_> {
    fn path(&self) -> Vec<u8> {
        let root: &[u8] = if self.network { b"//" } else { b"/" };
        [root, &self.at.join(&b'/')].concat()
    }

    /// The bound on what is resolved and what is left, as one path.
    fn fits(&self) -> Result<(), Error> {
        let root = 1 + usize::from(self.network);
        if root + length(self.at.iter().chain(&self.left)) > MAX_PATH {
            return Err(Error::TooLong);
        }
        Ok(())
    }

    /// The longest prefix that covers what is resolved and the names up to
    /// the next `..`: how many names it has, and its directory.
    fn prefix(&self) -> Option<(usize, usize)> {
        let ahead = self.left.iter().take_while(|n| *n != b"..");
        let all: Vec<&Vec<u8>> = self.at.iter().chain(ahead).collect();
        let start = self.world.start.iter().filter(|_| self.within.is_some());
        let table = self.world.table.iter().filter(|_| !self.world.beneath);
        let mut found: Option<(usize, usize)> = None;
        for (path, directory) in start.chain(table) {
            let p: Vec<_> = names(path).collect();
            let covers = is_network(path) == self.network
                && p.len() <= all.len()
                && p.iter().zip(&all).all(|(a, b)| a == *b);
            if covers && found.is_none_or(|(n, _)| p.len() > n) {
                found = Some((p.len(), *directory));
            }
        }
        found
    }

    fn run(&mut self, path: &[u8]) -> Outcome {
        if path.is_empty() {
            return Err(Error::NoSuchName);
        }
        if let Some((start, _)) = &self.world.start
            && !is_clean_path(start)
        {
            return Err(Error::InvalidPath);
        }
        match (path[0] == b'/', &self.world.start) {
            (true, Some(_)) if self.world.beneath => return Err(Error::Escapes),
            (true, _) => self.network = is_network(path),
            (false, None) => return Err(Error::NoStart),
            (false, Some((start, _))) => {
                self.network = is_network(start);
                self.at = names(start).collect();
                self.within = Some(self.at.len());
            }
        }
        self.before(path)?;
        self.fits()?;
        loop {
            self.turns += 1;
            if self.left.front().is_some_and(|n| n == b"..") {
                self.left.pop_front();
                if self.world.beneath && self.within == Some(self.at.len()) {
                    return Err(Error::Escapes);
                }
                self.at.pop();
                self.within = self.within.filter(|n| *n <= self.at.len());
                continue;
            }
            let ahead = self.left.iter().take_while(|n| *n != b"..").count();
            self.most = self.most.max(self.at.len() + ahead);
            let (n, mut directory) = self.prefix().ok_or(Error::NoSuchName)?;
            if n > self.at.len() {
                self.at.extend(self.left.pop_front());
                while self.at.len() < n {
                    self.at.extend(self.left.pop_front());
                }
                continue;
            }
            // Down from the prefix to where the path is, which nobody has
            // looked at if a ".." led here.
            let mut link = None;
            for i in n..self.at.len() {
                match self.world.get(directory, &self.at[i]) {
                    None => return Err(Error::NoSuchName),
                    Some(What::Directory(d)) => directory = *d,
                    Some(What::Object) => return Err(Error::NotADirectory),
                    Some(What::Elsewhere) => return Err(Error::Elsewhere),
                    Some(What::Link { variant, target }) => {
                        link = Some((i, *variant, target));
                        break;
                    }
                }
            }
            if let Some((i, variant, target)) = link {
                self.link(i, variant, target)?;
                continue;
            }
            let Some(name) = self.left.pop_front() else {
                return Ok((End::Directory, Some(directory), self.path()));
            };
            let what = self.world.get(directory, &name);
            self.at.push(name);
            let last = self.left.is_empty();
            match what {
                None => return Err(Error::NoSuchName),
                Some(What::Directory(_)) => {}
                Some(What::Object) if last && !self.directory => {
                    return Ok((End::Object, None, self.path()));
                }
                Some(What::Object) => return Err(Error::NotADirectory),
                Some(What::Elsewhere) => return Err(Error::Elsewhere),
                Some(What::Link { variant, target }) => {
                    let sound = !target.is_empty();
                    if sound && last && !self.world.follow && !self.directory {
                        return Ok((End::Link, None, self.path()));
                    }
                    self.link(self.at.len() - 1, *variant, target)?;
                }
            }
        }
    }

    /// Goes on from the link that is name `i` of the path.
    fn link(&mut self, i: usize, variant: bool, target: &[u8]) -> Result<(), Error> {
        if target.is_empty() {
            return Err(Error::BadAnswer);
        }
        if self.links == MAX_LINKS {
            return Err(Error::TooManyLinks);
        }
        self.links += 1;
        let target = match variant {
            true => self.fill(target)?,
            false => target.to_vec(),
        };
        let after = self.at.split_off(i + 1);
        self.at.pop();
        if after.is_empty() && self.left.is_empty() {
            self.directory |= ends_as_directory(&target);
        }
        for name in after.into_iter().rev() {
            self.left.push_front(name);
        }
        self.before(&target)?;
        if target[0] == b'/' {
            if self.world.beneath {
                return Err(Error::Escapes);
            }
            self.at.clear();
            self.within = None;
            self.network = is_network(&target);
        }
        self.fits()
    }

    /// Puts a text's names before what is left.
    fn before(&mut self, text: &[u8]) -> Result<(), Error> {
        if text.contains(&0) {
            return Err(Error::InvalidPath);
        }
        for name in names(text).rev() {
            self.left.push_front(name);
        }
        let long = self.left.iter().any(|n| n.len() > MAX_NAME);
        if long || length(self.left.iter()) > MAX_PATH {
            return Err(Error::TooLong);
        }
        Ok(())
    }

    /// A variant link's target with its variables' values.
    fn fill(&self, target: &[u8]) -> Result<Vec<u8>, Error> {
        if check_variant_target(target).is_err() {
            return Err(Error::BadAnswer);
        }
        let v = self.world.variables();
        let values = [
            (&b"$(SYSTYPE)"[..], v.systype.map(|s| s.text().as_bytes())),
            (b"$(ARCH)", Some(ARCH)),
            (b"$(NODE)", v.node),
            (b"$(REALM)", v.realm),
        ];
        let mut out = Vec::new();
        let mut rest = target;
        while let Some(c) = rest.first() {
            let named = values.iter().find(|(name, _)| rest.starts_with(name));
            if let Some((name, value)) = named {
                out.extend_from_slice(value.ok_or(Error::UnsetVariable)?);
                rest = &rest[name.len()..];
            } else {
                out.push(*c);
                rest = &rest[1..];
            }
            if out.len() > MAX_PATH {
                return Err(Error::TooLong);
            }
        }
        Ok(out)
    }
}
