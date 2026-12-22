// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The client's side of a path (ADR 0078, rules 4, 8, 9, 10 and 12): which
//! session to ask, what for, and how to go on after a link.
//!
//! [`Resolver`] makes no call. Its caller asks it for the next [`Step`],
//! makes that call, and gives it the [`Answer`], until there is an [`End`] or
//! an [`Error`]. So the host tests drive it with a tree of their own, and the
//! same code runs on the node.
//!
//! **What it holds** is one absolute path and what is left of the caller's.
//! The first is resolved so far, with every link in it filled in, and names a
//! directory. So the `..` that drops its last name is POSIX's physical one
//! (rule 8): the directory a link led to, and not the one the link is in.
//!
//! **The table is read again at every turn.** The longest prefix that covers
//! the path as it is by then says which session goes on (rule 10). A `..` or
//! a link can lead into another prefix, or out of one. The table is the
//! process's own view: what no prefix covers has no name, and nothing is
//! sent for it.
//!
//! **Roots.** A path with exactly two leading slashes is under `//`, the
//! network root. With one, or with three and more, it is under `/`, as POSIX
//! allows. Neither root covers the other: a table with `/` alone gives no
//! way to `//`. `..` stops at both.
//!
//! **Three starts** ([`Origin`]). A path that begins with `/` starts at its
//! root, whatever the start is. Any other needs an open directory. That one
//! counts as one more prefix, at its own path, and goes before a prefix of
//! the table that is no longer. Beneath a directory, it is the only one, and
//! what would leave it is refused, as Linux's `RESOLVE_BENEATH` does.
//!
//! **An open directory counts only until the path leaves it:** by a `..`
//! above it, or by a link to an absolute path. For an absolute path it never
//! counts. From then on the table alone says what a name is. The directory
//! may have been renamed since it was opened, and another made in its place.
//! An absolute name is then the other's, as with POSIX's `openat`.
//!
//! **Bounds.** At most [`MAX_LINKS`] links and [`MAX_CALLS`] calls, and
//! [`MAX_PATH`] octets for what is resolved and what is left together, with
//! the `/` between them. What is too long is refused before a call is made
//! for it. The caller has to give the calls their deadline: one for all of
//! them.

use aspis_startup_block::Systype;
use aspis_startup_block::namespace::is_clean_path;

use crate::name::{MAX_COMPONENTS, MAX_NAME, MAX_PATH, check_variant_target};

/// The most links one resolution follows: Linux's limit (rule 4).
pub const MAX_LINKS: usize = 40;
/// The most calls one resolution makes. Links alone take no more than
/// [`MAX_LINKS`] and one: the rest is for `..`.
pub const MAX_CALLS: usize = 128;

/// The value of `ARCH` in variant links, on every node (rule 9).
pub const ARCH: &[u8] = b"aarch64";

/// The values of the variables in variant links (rule 9), from the process's
/// spawner and never from its environment. A link that names one without a
/// value leads nowhere.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Variables<'a> {
    pub systype: Option<Systype>,
    /// The node's friendly name, and its realm's domain. Nothing gives them
    /// yet: a node has neither until it belongs to a realm.
    pub node: Option<&'a [u8]>,
    pub realm: Option<&'a [u8]>,
}

impl Variables<'_> {
    fn get(&self, name: &[u8]) -> Option<&[u8]> {
        match name {
            b"SYSTYPE" => self.systype.map(|s| s.text().as_bytes()),
            b"ARCH" => Some(ARCH),
            b"NODE" => self.node,
            b"REALM" => self.realm,
            _ => None,
        }
    }
}

/// Where a path that doesn't begin with `/` starts, and what else covers one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Origin<'a> {
    /// Nowhere: only an absolute path resolves.
    Table,
    /// At an open directory, by its own resolved path ([`Resolver::path`]).
    Open(&'a [u8]),
    /// The same, and the path may not leave it.
    Beneath(&'a [u8]),
}

/// Which session a call goes to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum On {
    /// That of the table's prefix at this place.
    Prefix(usize),
    /// The open directory's.
    Start,
}

/// The next call. Its path has the form that `aspis.directory` takes
/// ([`is_walk_path`](crate::name::is_walk_path)), and may be empty.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Step<'r> {
    /// A `walk`, since the path goes on after this part of it.
    Walk { on: On, path: &'r [u8] },
    /// The caller's own call, `walk`, `open` or another that goes down a
    /// path: it reaches the path's end.
    Last { on: On, path: &'r [u8] },
}

/// What the call's path led to. A refusal of the server's isn't one: it ends
/// the resolution, and the caller has it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Answer<'a> {
    Directory,
    /// An entry that is neither a directory nor a link.
    Object,
    Link {
        /// Whether its target has variables.
        variant: bool,
        target: &'a [u8],
        /// The octets of the step's path up to the end of the link's name.
        consumed: usize,
    },
    /// An object that another manager serves.
    Elsewhere,
}

/// What the whole path led to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum End {
    Directory,
    Object,
    /// A link that wasn't to be followed.
    Link,
}

/// Why a path has no end.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Error {
    /// No prefix covers the path, or it is empty.
    NoSuchName,
    /// A part of the path that has to be a directory isn't one: what more
    /// follows, or a `/` at the path's end.
    NotADirectory,
    /// A path that doesn't begin with `/`, and no directory to start at.
    NoStart,
    /// The path leaves the directory that it has to stay beneath.
    Escapes,
    /// It has a zero octet, or the start's isn't clean.
    InvalidPath,
    /// A name of more than 255 octets, more than 64 names for one session,
    /// or more than 512 octets in all.
    TooLong,
    /// The 41st link, POSIX's `ELOOP`.
    TooManyLinks,
    /// The 129th call.
    TooManyCalls,
    /// A link names a variable that has no value.
    UnsetVariable,
    /// Another manager serves what is there, and the process can't ask it
    /// yet (C39).
    Elsewhere,
    /// The answer doesn't fit the call.
    BadAnswer,
}

impl Error {
    /// Every one, for the tests' and the fuzz gate's tables.
    pub const ALL: [Error; 11] = [
        Error::NoSuchName,
        Error::NotADirectory,
        Error::NoStart,
        Error::Escapes,
        Error::InvalidPath,
        Error::TooLong,
        Error::TooManyLinks,
        Error::TooManyCalls,
        Error::UnsetVariable,
        Error::Elsewhere,
        Error::BadAnswer,
    ];

    /// Its name, in kebab case.
    pub const fn name(self) -> &'static str {
        match self {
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
}

/// What is left of the path: names with one `/` between two, `..` among them
/// and `.` not. It lies at the buffer's end, since links' targets go in front
/// of it.
struct Left {
    octets: [u8; MAX_PATH],
    /// Where it starts.
    at: usize,
}

impl Left {
    const NONE: Left = Left {
        octets: [0; MAX_PATH],
        at: MAX_PATH,
    };

    fn get(&self) -> &[u8] {
        self.octets.get(self.at..).unwrap_or(&[])
    }

    fn is_empty(&self) -> bool {
        self.at >= MAX_PATH
    }

    /// Puts the names of `text` in front, without its `.` and doubled
    /// slashes.
    fn push(&mut self, text: &[u8]) -> Result<(), Error> {
        if text.contains(&0) {
            return Err(Error::InvalidPath);
        }
        for name in text.rsplit(|c| *c == b'/') {
            if matches!(name, b"" | b".") {
                continue;
            }
            if name.len() > MAX_NAME {
                return Err(Error::TooLong);
            }
            if !self.is_empty() {
                self.put(b"/")?;
            }
            self.put(name)?;
        }
        Ok(())
    }

    fn put(&mut self, octets: &[u8]) -> Result<(), Error> {
        let at = self.at.checked_sub(octets.len()).ok_or(Error::TooLong)?;
        let to = self.octets.get_mut(at..self.at).ok_or(Error::TooLong)?;
        to.copy_from_slice(octets);
        self.at = at;
        Ok(())
    }

    /// Takes the first `n` octets, and the `/` after them.
    fn take(&mut self, n: usize) {
        self.at = MAX_PATH.min(self.at + n + 1);
    }
}

/// The step that waits for its answer.
#[derive(Clone, Copy)]
struct Asked {
    on: On,
    /// Where the call's path starts in the resolver's own.
    from: usize,
    last: bool,
}

/// One resolution of one path. It takes about 1.2 KiB.
pub struct Resolver<'a> {
    table: &'a [&'a [u8]],
    /// The table alone, once the path has left an open directory.
    origin: Origin<'a>,
    variables: Variables<'a>,
    /// Whether a link at the path's end is followed.
    follow: bool,
    /// The path: what is resolved, up to `resolved`, and what the step that
    /// was asked for adds, up to `end`.
    octets: [u8; MAX_PATH],
    resolved: usize,
    end: usize,
    left: Left,
    /// The path's end has to be a directory.
    directory: bool,
    links: usize,
    calls: usize,
    asked: Option<Asked>,
}

impl<'a> Resolver<'a> {
    /// The resolution of `path`. `table` has the paths of the process's
    /// prefixes, at most 8 and each clean; the calls name them by their place
    /// in it ([`On::Prefix`]). `follow` says whether a link at the path's own
    /// end is followed: one with a `/` after it always is.
    pub fn new(
        path: &[u8],
        origin: Origin<'a>,
        table: &'a [&'a [u8]],
        variables: Variables<'a>,
        follow: bool,
    ) -> Result<Self, Error> {
        let mut r = Resolver {
            table,
            origin,
            variables,
            follow,
            octets: [0; MAX_PATH],
            resolved: 0,
            end: 0,
            left: Left::NONE,
            directory: is_directory_form(path),
            links: 0,
            calls: 0,
            asked: None,
        };
        if path.is_empty() {
            return Err(Error::NoSuchName);
        }
        let absolute = path.starts_with(b"/");
        let start = match origin {
            Origin::Open(start) | Origin::Beneath(start) if !is_clean_path(start) => {
                return Err(Error::InvalidPath);
            }
            Origin::Beneath(_) if absolute => return Err(Error::Escapes),
            Origin::Table if !absolute => return Err(Error::NoStart),
            Origin::Open(start) | Origin::Beneath(start) if !absolute => start,
            _ => {
                r.origin = Origin::Table;
                root(path)
            }
        };
        let to = r.octets.get_mut(..start.len()).ok_or(Error::TooLong)?;
        to.copy_from_slice(start);
        (r.resolved, r.end) = (start.len(), start.len());
        r.left.push(path)?;
        r.fits()?;
        Ok(r)
    }

    /// The path, resolved: once there is an [`End`], that of what is there.
    /// So it is what a later resolution from an opened directory starts at.
    pub fn path(&self) -> &[u8] {
        self.octets.get(..self.end).unwrap_or(&[])
    }

    /// How many links were followed.
    pub fn links(&self) -> usize {
        self.links
    }

    /// The next call. Until it is answered, the same one again.
    pub fn step(&mut self) -> Result<Step<'_>, Error> {
        let asked = loop {
            if let Some(asked) = self.asked {
                break asked;
            }
            self.turn()?;
        };
        let path = self.octets.get(asked.from..self.end).unwrap_or(&[]);
        let on = asked.on;
        Ok(match asked.last {
            true => Step::Last { on, path },
            false => Step::Walk { on, path },
        })
    }

    /// What the call led to. None: the path goes on.
    pub fn answer(&mut self, answer: Answer<'_>) -> Result<Option<End>, Error> {
        let asked = self.asked.take().ok_or(Error::BadAnswer)?;
        match answer {
            Answer::Directory if asked.last => Ok(Some(End::Directory)),
            Answer::Directory => {
                self.resolved = self.end;
                Ok(None)
            }
            Answer::Object if asked.last && !self.directory => Ok(Some(End::Object)),
            Answer::Object => Err(Error::NotADirectory),
            Answer::Elsewhere => Err(Error::Elsewhere),
            Answer::Link {
                variant,
                target,
                consumed,
            } => {
                let end = asked.from.saturating_add(consumed);
                let sound = consumed > 0
                    && match self.path().get(end..) {
                        Some(after) => matches!(after, [] | [b'/', ..]),
                        None => false,
                    };
                if !sound || target.is_empty() {
                    return Err(Error::BadAnswer);
                }
                if asked.last && end == self.end && !self.follow && !self.directory {
                    return Ok(Some(End::Link));
                }
                self.link(variant, target, end)?;
                Ok(None)
            }
        }
    }

    /// One turn: takes every `..` that comes next, and the names up to the
    /// one after, and chooses who is asked for them.
    fn turn(&mut self) -> Result<(), Error> {
        while matches!(self.left.get(), b".." | [b'.', b'.', b'/', ..]) {
            self.left.take(2);
            self.up()?;
        }
        let left = self.left.get();
        let mut names = 0;
        for name in left.split(|c| *c == b'/').take_while(|n| *n != b"..") {
            names += usize::from(names > 0) + name.len();
        }
        let base = self.resolved;
        self.end = base;
        if names > 0 {
            let slash = usize::from(base > root(self.path()).len());
            let to = self
                .octets
                .get_mut(base..base + slash + names)
                .ok_or(Error::TooLong)?;
            let (between, to) = to.split_at_mut_checked(slash).ok_or(Error::TooLong)?;
            between.fill(b'/');
            to.copy_from_slice(left.get(..names).unwrap_or(&[]));
            self.end = base + slash + names;
            self.left.take(names);
        }

        let (on, prefix) = self.choose().ok_or(Error::NoSuchName)?;
        // A longer prefix is a directory by itself, whatever is in its place
        // in the directory above it.
        self.resolved = self.resolved.max(prefix);
        let from = self.end.min(match self.path().get(prefix) {
            Some(b'/') => prefix + 1,
            _ => prefix,
        });
        let last = self.left.is_empty();
        let path = self.octets.get(from..self.end).unwrap_or(&[]);
        if path.is_empty() && !last {
            // The prefix itself, and there is more to come.
            return Ok(());
        }
        if path.split(|c| *c == b'/').count() > MAX_COMPONENTS {
            return Err(Error::TooLong);
        }
        if self.calls == MAX_CALLS {
            return Err(Error::TooManyCalls);
        }
        self.calls += 1;
        self.asked = Some(Asked { on, from, last });
        Ok(())
    }

    /// Drops the last name of what is resolved.
    fn up(&mut self) -> Result<(), Error> {
        if let Origin::Beneath(start) = self.origin
            && self.resolved <= start.len()
        {
            return Err(Error::Escapes);
        }
        self.resolved = self.parent(self.resolved);
        if let Origin::Open(start) = self.origin
            && self.resolved < start.len()
        {
            self.origin = Origin::Table;
        }
        Ok(())
    }

    /// Where the parent of the first `n` octets of the path ends: at its
    /// root, at least.
    fn parent(&self, n: usize) -> usize {
        let path = self.octets.get(..n).unwrap_or(&[]);
        let slash = path.iter().rposition(|c| *c == b'/').unwrap_or(0);
        slash.max(root(path).len())
    }

    /// The longest prefix that covers the path, and its length.
    fn choose(&self) -> Option<(On, usize)> {
        let path = self.path();
        let start = match self.origin {
            Origin::Table => None,
            Origin::Open(start) | Origin::Beneath(start) => Some(start),
        };
        let table = match self.origin {
            Origin::Beneath(_) => &[],
            _ => self.table,
        };
        let table = table.iter().enumerate().map(|(i, p)| (On::Prefix(i), *p));
        // Of two that are equally long, the later one is chosen.
        table
            .chain(start.map(|p| (On::Start, p)))
            .filter(|(_, p)| covers(p, path))
            .map(|(on, p)| (on, p.len()))
            .max_by_key(|(_, len)| *len)
    }

    /// Goes on from a link, whose name ends at `end` of the path.
    fn link(&mut self, variant: bool, target: &[u8], end: usize) -> Result<(), Error> {
        if self.links == MAX_LINKS {
            return Err(Error::TooManyLinks);
        }
        self.links += 1;
        let mut filled = [0; MAX_PATH];
        let target = match variant {
            true => fill(target, &self.variables, &mut filled)?,
            false => target,
        };
        let after = self.octets.get(end..self.end).unwrap_or(&[]);
        if after.is_empty() && self.left.is_empty() {
            self.directory |= is_directory_form(target);
        }
        self.left.push(after)?;
        self.left.push(target)?;
        self.resolved = self.parent(end);
        if target.starts_with(b"/") {
            if matches!(self.origin, Origin::Beneath(_)) {
                return Err(Error::Escapes);
            }
            self.origin = Origin::Table;
            let root = root(target);
            for (to, c) in self.octets.iter_mut().zip(root) {
                *to = *c;
            }
            self.resolved = root.len();
        }
        self.end = self.resolved;
        self.fits()
    }

    /// Whether what is resolved and what is left fit in a path, with the `/`
    /// between them.
    fn fits(&self) -> Result<(), Error> {
        let (path, left) = (self.octets.get(..self.resolved), self.left.get());
        let slash = !left.is_empty() && self.resolved > root(path.unwrap_or(&[])).len();
        match self.resolved + usize::from(slash) + left.len() <= MAX_PATH {
            true => Ok(()),
            false => Err(Error::TooLong),
        }
    }
}

/// The root of a path that begins with `/`: `//` for exactly two slashes, and
/// `/` for any other number (the module's docs).
fn root(path: &[u8]) -> &'static [u8] {
    match path {
        [b'/', b'/', b'/', ..] => b"/",
        [b'/', b'/', ..] => b"//",
        _ => b"/",
    }
}

/// Whether a path's form says that it leads to a directory: nothing, `.` or
/// `..` comes after its last `/`.
fn is_directory_form(path: &[u8]) -> bool {
    let last = path.rsplit(|c| *c == b'/').next();
    matches!(last, None | Some(b"" | b"." | b".."))
}

/// Whether `path` is `prefix` or below it. Both are clean.
fn covers(prefix: &[u8], path: &[u8]) -> bool {
    root(prefix) == root(path)
        && path
            .strip_prefix(prefix)
            .is_some_and(|rest| matches!(rest, [] | [b'/', ..]) || prefix == root(path))
}

/// Writes a variant link's target into `out`, with its variables filled in.
fn fill<'o>(
    target: &[u8],
    variables: &Variables<'_>,
    out: &'o mut [u8; MAX_PATH],
) -> Result<&'o [u8], Error> {
    // The manager checked it when the link was made.
    check_variant_target(target).map_err(|_| Error::BadAnswer)?;
    let mut n = 0;
    let mut put = |text: &[u8]| {
        let to = out.get_mut(n..n + text.len()).ok_or(Error::TooLong)?;
        to.copy_from_slice(text);
        n += text.len();
        Ok(())
    };
    let mut parts = target.split(|c| *c == b'$');
    put(parts.next().unwrap_or(&[]))?;
    for part in parts {
        // The form is "(", a name, ")" and more.
        let end = part.iter().position(|c| *c == b')');
        let name = end.and_then(|end| part.get(1..end));
        let value = name.and_then(|name| variables.get(name));
        put(value.ok_or(Error::UnsetVariable)?)?;
        put(end.and_then(|end| part.get(end + 1..)).unwrap_or(&[]))?;
    }
    Ok(out.get(..n).unwrap_or(&[]))
}
