// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The whole tree in memory, kept up to date.
//!
//! **It follows by changes when it can.** Up to [`FOLLOW`] epochs behind, it
//! reads what each epoch changed and applies it. Further behind, or if the
//! service no longer has a change, or if the root that it works out isn't the
//! signed one, it reads the whole tree. Either way **it uses an epoch only
//! after it has worked out the root itself,** and until then it keeps the last
//! good one.
//!
//! What it aims at doesn't move while it reads: it gets to the root that was
//! the newest when it began, and then begins again. So a service that never
//! stops changing can't keep it from ever getting anywhere. Only the whole
//! tree has to be read again when the epoch moves, since the service lists the
//! newest one alone. After [`STARTS`] of those it waits.

use alloc::{boxed::Box, collections::VecDeque, vec::Vec};

use aspis_interfaces::aspis::{
    audit::v1::{
        MINOR as AUDIT,
        types::{What, u1 as logged},
    },
    tree::v1::{MINOR, types::Item as Listed},
};
use aspis_tree::{
    Builder, Change, Hash, Item, Link, Path, Prefix, RECORD_MAX, Was, apply, root::VerifiedRoot,
};
use idl_rt::{
    view::{Bytes, Seq},
    wire::{DecodeCx, Mode, Reader, decode_all},
};

use crate::{
    octets::from_array,
    pace::{Next, Pace, Stale},
    roots::{Problem, Roots, add},
    source::{Refused, Time, World},
    store::{Bounds, Store},
    tree::Tree,
};

/// The most epochs behind for which it reads the changes of each.
pub const FOLLOW: u64 = 64;
/// How often it begins with the whole tree before it waits.
pub const STARTS: u32 = 8;
/// The longest `what` of an epoch: 64 changes and 131,072 octets of records.
/// The genesis has 96 and half of the octets.
const WHAT: u32 = 144 * 1024;
/// The longest page of `list` (`aspis.tree`'s `max_part`).
const PAGE: usize = 8_192;

/// The root that it is getting to.
struct Target {
    root: VerifiedRoot,
    confirmed: Option<Time>,
    era: u32,
}

/// What it is doing.
enum Work {
    Idle,
    Following(Box<Following>),
    Reading(Box<Reading>),
}

/// Applying one epoch after another to the last good tree.
struct Following {
    target: Target,
    /// The tree of the last epoch that was applied. Its root isn't checked.
    top: Option<Link>,
    epoch: u64,
    /// The changes of the next one, as far as they are here.
    what: Vec<u8>,
    length: Option<u32>,
}

/// Reading the whole tree of one epoch.
struct Reading {
    target: Target,
    store: Store,
    builder: Builder,
    after: Option<[u8; Path::LEN]>,
    /// Whether there may be more pages.
    more: bool,
    /// The rest of the page.
    items: VecDeque<Got>,
    /// The record that the first of them lacks, as far as it is here.
    record: Vec<u8>,
}

/// An item of a page.
enum Got {
    Leaf {
        path: Path,
        length: u32,
        record: Option<Vec<u8>>,
    },
    Marker {
        prefix: Prefix,
        epoch: u64,
    },
}

/// Why a piece of work ends.
enum Stop {
    /// The source didn't answer. The same call can be made again.
    Later,
    /// The epoch moved while the whole tree was read.
    Moved,
    /// It can't be finished this way.
    Bad(Problem),
}

impl From<Problem> for Stop {
    fn from(problem: Problem) -> Self {
        Self::Bad(problem)
    }
}

/// A copy of the realm's tree.
pub struct Replica<W> {
    roots: Roots<W>,
    bounds: Bounds,
    /// The last good epoch.
    tree: Option<Tree>,
    work: Work,
    /// The changes won't do, so the whole tree is read next.
    whole: bool,
    starts: u32,
    pace: Pace,
    /// Whether the last step was the roots'. Each of the two gets its turn.
    asked: bool,
    problem: Option<Problem>,
}

impl<W: World> Replica<W> {
    /// A replica that has read nothing, and will keep no more than `bounds`.
    /// `seed` is any number that differs between replicas.
    pub fn new(roots: Roots<W>, bounds: Bounds, seed: u64) -> Self {
        Self {
            roots,
            bounds,
            tree: None,
            work: Work::Idle,
            whole: false,
            starts: 0,
            pace: Pace::new(!seed),
            asked: false,
            problem: None,
        }
    }

    // ---- What it knows ---------------------------------------------------

    /// **The tree to decide from,** or that nothing may be decided now.
    ///
    /// Whoever keeps a decision asks again before using it, or keeps it no
    /// longer than [`Tree::stands_until`].
    pub fn decide_on(&self, now: Time) -> Result<&Tree, Stale> {
        let good = |tree: &&Tree| {
            // A fork or a revoked key ends the use of all that was read
            // before.
            let trusted = tree.era == self.roots.era() && self.roots.newest().is_some();
            trusted && tree.is_fresh(now)
        };
        self.tree
            .as_ref()
            .filter(good)
            .ok_or_else(|| self.next(now).stale(now))
    }

    /// Whom it trusts, and what it knows of the newest root.
    pub const fn roots(&self) -> &Roots<W> {
        &self.roots
    }

    /// The same, to change it.
    pub const fn roots_mut(&mut self) -> &mut Roots<W> {
        &mut self.roots
    }

    /// What was last wrong with the root, or else with the tree.
    pub fn problem(&self) -> Option<Problem> {
        self.roots.problem().or(self.problem)
    }

    // ---- What it does ----------------------------------------------------

    /// The service's eventcount has advanced, so it is asked at once.
    pub fn changed(&mut self) {
        self.roots.changed();
    }

    /// When to call [`Self::step`] again.
    pub fn next(&self, now: Time) -> Next {
        let roots = self.roots.next();
        if !self.has_work() {
            roots
        } else if self.pace.is_due(now) {
            Next::Now
        } else {
            roots.min(Next::At(self.pace.at))
        }
    }

    /// Does what is due at this time, with at most one call.
    pub fn step(&mut self, now: Time) -> Next {
        let work = self.has_work() && self.pace.is_due(now);
        if self.roots.is_due(now) && !(work && self.asked) {
            self.asked = true;
            self.roots.step(now);
            self.confirm();
        } else if work {
            self.asked = false;
            self.work(now);
        }
        self.next(now)
    }

    /// Whether the newest root is of another tree than the one that is here.
    fn has_work(&self) -> bool {
        let Some(newest) = self.roots.newest() else {
            return false;
        };
        let has = |tree: &Tree| tree.root.hash() == newest.hash() && tree.era == self.roots.era();
        !self.tree.as_ref().is_some_and(has)
    }

    /// What the roots have confirmed is so of the tree with that root too.
    fn confirm(&mut self) {
        let (Some(newest), at) = (self.roots.newest(), self.roots.confirmed()) else {
            return;
        };
        let era = self.roots.era();
        if let Some(tree) = &mut self.tree
            && tree.root.hash() == newest.hash()
            && tree.era == era
        {
            tree.confirmed = at;
        }
        let target = match &mut self.work {
            Work::Idle => return,
            Work::Following(f) => &mut f.target,
            Work::Reading(r) => &mut r.target,
        };
        if target.root.hash() == newest.hash() && target.era == era {
            target.confirmed = at;
        }
    }

    /// One piece of the work.
    fn work(&mut self, now: Time) {
        let work = match core::mem::replace(&mut self.work, Work::Idle) {
            Work::Idle => self.begin(),
            Work::Following(f) if f.target.era != self.roots.era() => {
                self.undo();
                self.begin()
            }
            Work::Reading(r) if r.target.era != self.roots.era() => self.begin(),
            work => work,
        };
        let stopped = match work {
            Work::Idle => return,
            Work::Following(mut f) => match self.follow(&mut f) {
                Ok(true) => None,
                Ok(false) => return self.work = Work::Following(f),
                Err(Stop::Later) => {
                    self.work = Work::Following(f);
                    Some(Stop::Later)
                }
                Err(stop) => {
                    // The whole tree comes next, at once.
                    self.undo();
                    self.whole = true;
                    if let Stop::Bad(problem) = stop {
                        self.problem = Some(problem);
                    }
                    return;
                }
            },
            Work::Reading(mut r) => match self.read(&mut r) {
                Ok(false) => return self.work = Work::Reading(r),
                Ok(true) => self.finish(*r).err().map(Stop::Bad),
                Err(Stop::Later) => {
                    self.work = Work::Reading(r);
                    Some(Stop::Later)
                }
                Err(stop) => Some(stop),
            },
        };
        match stopped {
            None => {
                (self.whole, self.starts, self.problem) = (false, 0, None);
                self.pace.done(now, 0);
            }
            Some(Stop::Moved) if self.starts < STARTS => self.roots.changed(),
            Some(stop) => {
                self.problem = Some(match stop {
                    Stop::Later | Stop::Moved => Problem::NoAnswer,
                    Stop::Bad(problem) => problem,
                });
                self.starts = 0;
                self.pace.failed(now);
            }
        }
    }

    /// Chooses how to get to the newest root.
    fn begin(&mut self) -> Work {
        let Some(root) = self.roots.newest() else {
            return Work::Idle;
        };
        let target = Target {
            root: *root,
            confirmed: self.roots.confirmed(),
            era: self.roots.era(),
        };
        let epoch = root.body().epoch().get();
        if let Some(tree) = &self.tree
            && !self.whole
            && (1..=FOLLOW).contains(&epoch.saturating_sub(tree.epoch()))
        {
            return Work::Following(Box::new(Following {
                target,
                top: tree.top,
                epoch: tree.epoch(),
                what: Vec::new(),
                length: None,
            }));
        }
        self.starts += 1;
        Work::Reading(Box::new(Reading {
            target,
            store: Store::new(self.bounds),
            builder: Builder::new(),
            after: None,
            more: true,
            items: VecDeque::new(),
            record: Vec::new(),
        }))
    }

    /// Drops what the last epochs' changes put into the tree's store.
    fn undo(&mut self) {
        if let Some(tree) = &mut self.tree {
            tree.store.undo();
        }
    }

    // ---- By changes ------------------------------------------------------

    /// Gets a part of an epoch's changes, and applies them if that was the
    /// last. True once the target is reached and is the tree.
    fn follow(&mut self, f: &mut Following) -> Result<bool, Stop> {
        let tree = self.tree.as_mut().ok_or(Problem::WrongTree)?;
        let epoch = f.epoch + 1;
        let from = f.what.len() as u32;
        let part = self.roots.w.changes(epoch, from).map_err(|e| match e {
            Refused::NotNow => Stop::Later,
            // It has the epoch that it signed, unless it is broken or has
            // erased it.
            _ => Stop::Moved,
        })?;
        if !add(&mut f.what, &mut f.length, part, WHAT)? {
            return Ok(false);
        }
        f.top = replay(&mut tree.store, f.top, epoch, &f.what)?;
        (f.epoch, f.length) = (epoch, None);
        f.what.clear();
        if epoch < f.target.root.body().epoch().get() {
            return Ok(false);
        }
        let old = self.tree.take().ok_or(Problem::WrongTree)?;
        match self.become_tree(old.store, f.top, &f.target) {
            Ok(()) => Ok(true),
            Err(store) => {
                // The last good epoch is still in there.
                self.tree = Some(Tree {
                    store: *store,
                    ..old
                });
                Err(Problem::WrongTree.into())
            }
        }
    }

    /// Uses this tree from now on, if it is the target's. If not, gives the
    /// store back.
    fn become_tree(
        &mut self,
        store: Store,
        top: Option<Link>,
        target: &Target,
    ) -> Result<(), Box<Store>> {
        let Some((_, domain)) = self.roots.realm() else {
            return Err(Box::new(store));
        };
        let domain = domain.as_str();
        let mut tree = Tree::new(
            store,
            top,
            target.root,
            domain,
            target.confirmed,
            target.era,
        )?;
        tree.store.keep();
        self.tree = Some(tree);
        Ok(())
    }

    // ---- The whole tree --------------------------------------------------

    /// Adds the items that are here, then gets a page or a part of a record.
    /// True once nothing is left to get.
    fn read(&mut self, r: &mut Reading) -> Result<bool, Stop> {
        let epoch = r.target.root.body().epoch().get();
        let failed = |e| match e {
            Refused::NotNow => Stop::Later,
            Refused::Moved(_) => Stop::Moved,
            Refused::Gone | Refused::Absent => Stop::Bad(Problem::WrongTree),
        };
        match r.items.front() {
            Some(&Got::Leaf {
                path,
                length,
                record: None,
            }) => {
                let from = r.record.len() as u32;
                let part = self.roots.w.record(epoch, &path, from).map_err(failed)?;
                if add(&mut r.record, &mut Some(length), part, RECORD_MAX as u32)?
                    && let Some(Got::Leaf { record, .. }) = r.items.front_mut()
                {
                    *record = Some(core::mem::take(&mut r.record));
                }
            }
            _ => {
                let page = self.roots.w.list(epoch, r.after).map_err(failed)?;
                let empty = page.items.is_empty();
                if page.items.len() > PAGE || (page.more && empty) {
                    return Err(Problem::Malformed.into());
                }
                r.items = items(&page.items)?;
                r.more = page.more;
            }
        }
        // A record that isn't here yet is the next step's.
        while let Some(item) = r.items.pop_front_if(|item| item.is_whole()) {
            let (item, place) = match item {
                Got::Leaf { path, record, .. } => {
                    let record = r.store.record(record.unwrap_or_default());
                    let record = record.map_err(|_| wrong(&r.store))?;
                    (Item::Leaf { path, record }, path)
                }
                Got::Marker { prefix, epoch } => (Item::Marker { prefix, epoch }, *prefix.first()),
            };
            // The builder refuses an item that doesn't come after the last, so
            // a list that goes round in circles ends here.
            let pushed = r.builder.push(&mut r.store, &item);
            pushed.map_err(|_| wrong(&r.store))?;
            r.after = Some(place.octets());
        }
        Ok(r.items.is_empty() && !r.more)
    }

    fn finish(&mut self, r: Reading) -> Result<(), Problem> {
        let mut store = r.store;
        let top = r.builder.finish(&mut store);
        let top = top.map_err(|_| wrong(&store))?;
        self.become_tree(store, top, &r.target)
            .map_err(|_| Problem::WrongTree)
    }
}

impl Got {
    fn is_whole(&self) -> bool {
        !matches!(self, Self::Leaf { record: None, .. })
    }
}

/// The items of a page.
fn items(octets: &[u8]) -> Result<VecDeque<Got>, Problem> {
    let mut out = VecDeque::new();
    let mut rest = Reader::new(octets);
    // Each item takes octets, so this ends.
    while !rest.is_empty() {
        let mut cx = DecodeCx::new(MINOR, Mode::Tolerant, 0);
        let item = Listed::decode(&mut rest, &mut cx).map_err(|_| Problem::Malformed)?;
        out.push_back(match item {
            Listed::Leaf(leaf) => Got::Leaf {
                path: Path::from_octets(from_array(&leaf.path)).ok_or(Problem::Malformed)?,
                length: leaf.length,
                record: leaf.record.map(|record| record.to_vec()),
            },
            Listed::Marker(marker) => Got::Marker {
                prefix: prefix(&marker.prefix).ok_or(Problem::Malformed)?,
                epoch: marker.epoch,
            },
            _ => return Err(Problem::Malformed),
        });
    }
    Ok(out)
}

/// The prefix with these octets.
fn prefix(octets: &Bytes<'_>) -> Option<Prefix> {
    let mut path = [0; Path::LEN];
    path.get_mut(..octets.len())?.copy_from_slice(octets);
    Prefix::from_octets(octets.len() as u16 * 8, path)
}

/// Applies what an epoch changed.
fn replay(
    store: &mut Store,
    top: Option<Link>,
    epoch: u64,
    what: &[u8],
) -> Result<Option<Link>, Problem> {
    let mut cx = DecodeCx::new(AUDIT, Mode::Tolerant, 0);
    let what = decode_all(what, &mut cx, What::decode).map_err(|_| Problem::Malformed)?;
    let none = (Seq::default(), Bytes::default());
    let (of, (changes, records)) = match what {
        What::ChangeSet(set) => (set.epoch, (set.changes, set.records)),
        What::NewKey(key) => (key.epoch, (key.changes, key.records)),
        // It changes nothing in the tree.
        What::NewCrl(crl) => (crl.epoch, none),
        _ => return Err(Problem::Malformed),
    };
    if of != epoch {
        return Err(Problem::Malformed);
    }
    let mut rest = &records[..];
    let mut batch = Vec::new();
    for change in changes.iter() {
        batch.push(match change {
            logged::Change::Put(put) => {
                let (record, more) = rest
                    .split_at_checked(put.length as usize)
                    .ok_or(Problem::Malformed)?;
                rest = more;
                Change::Put {
                    path: Path::from_octets(from_array(&put.path)).ok_or(Problem::Malformed)?,
                    record: match store.record(record.to_vec()) {
                        Ok(record) => record,
                        Err(_) => return Err(wrong(store)),
                    },
                    was: match &put.was {
                        Some(was) => Was::Record(Hash::from_octets(from_array(was))),
                        None => Was::Absent,
                    },
                }
            }
            logged::Change::Delete(gone) => Change::Delete {
                path: Path::from_octets(from_array(&gone.path)).ok_or(Problem::Malformed)?,
                was: Was::Record(Hash::from_octets(from_array(&gone.was))),
            },
            logged::Change::Revoke(branch) => Change::Revoke {
                prefix: prefix(&branch.prefix).ok_or(Problem::Malformed)?,
            },
            _ => return Err(Problem::Malformed),
        });
    }
    if !rest.is_empty() {
        return Err(Problem::Malformed);
    }
    apply(store, top, epoch, &batch).map_err(|_| wrong(store))
}

/// Why a tree couldn't be put into the store.
fn wrong(store: &Store) -> Problem {
    if store.is_full() {
        Problem::TooLarge
    } else {
        Problem::WrongTree
    }
}
