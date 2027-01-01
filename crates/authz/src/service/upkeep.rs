// SPDX-FileCopyrightText: 2026-2027 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The service's own work, in pieces of a turn each (ADR 0091, rules 9
//! and 10):
//!
//! - **The sweep** frees what a revocation cut off, and writes into the log
//!   what that was. The branches still to sweep are in the state, so a crash
//!   loses none.
//! - **Collection** deletes grants and certificates a day after they expired,
//!   as sets of changes like any other. It needs the date.
//! - **Erasure** deletes a segment of the log once its newest entry is older
//!   than the realm wants to keep, and folds the oldest links when room for
//!   links runs out. It needs the date to erase, and not to fold.
//!
//! None of it is done but in [`Phase::Serving`]. **What needs the date waits
//! until it has gone on evenly for a day** ([`DATE_HOLDS`]), since nothing
//! brings back what is gone.

use alloc::vec::Vec;

use aspis_interfaces::aspis::audit::v1::types::{
    Erased, Point as LoggedPoint, Removed, RemovedItem, RemovedLeaf, RemovedMarker, What,
    u1::Role as LoggedRole,
};
use aspis_interfaces::aspis::authz::v1::types::Role;
use aspis_tree::{
    Cursor, Hash, Item, Key, Path, Prefix, Sweep, Swept,
    record::{self, Entry},
};
use idl_rt::view::Seq;

use super::{
    Authz, Next,
    set::{Drawn, Purpose, who},
};
use crate::{
    disk::{Disk, NewNodes, Trouble, free_record},
    error::{SetError, WaitsFor},
    limits::*,
    log::{ERASED, Segment},
    octets::array,
    rules::{Stop, trouble},
    scheme::Scheme,
    set::{Asked, Caller, Set, Writer, prefix_octets},
    state::{Point, State},
    world::{File, Time, World},
};

/// Who asks for what the service does of itself.
const SERVICE: Caller<'static> = Caller {
    client: 0,
    role: Role(0),
    label: "",
};

/// Seconds in a week, by which certificates go.
const WEEK: i64 = 7 * DAY;

/// How far the work has come. None of it is stored: a start begins it anew.
pub(super) struct Upkeep {
    /// When a sweep may be tried again.
    sweep_at: Time,
    /// When to look at the log's oldest segment and links again.
    pub erase_at: Time,
    /// `keep_log_days` of the realm's record, once it was read.
    keep: Option<u32>,
    collect: Collect,
}

impl Default for Upkeep {
    fn default() -> Self {
        Self {
            sweep_at: Time(0),
            erase_at: Time(0),
            keep: None,
            collect: Collect::default(),
        }
    }
}

const GRANTS: u8 = 1;
const CERTIFICATES: u8 = 4;

/// A pass over the grants and the certificates, for what has expired.
struct Collect {
    /// The tree that the pass is in, and the last path of the last item.
    tree: u8,
    after: Option<Path>,
    /// Expired grants, each beneath the one before, of which the pass hasn't
    /// seen all that is beneath them yet.
    open: Vec<Open>,
    /// What can be deleted, with each grant after those beneath it. At most
    /// a set of it, and a few.
    ready: Vec<(Path, Hash)>,
    /// The pass has seen everything, and only `ready` is left of it.
    over: bool,
    /// Most deletions in the next set.
    most: usize,
    /// When the next piece of the pass, and the next set, may come.
    pass_at: Time,
    set_at: Time,
}

impl Default for Collect {
    fn default() -> Self {
        Self {
            tree: GRANTS,
            after: None,
            open: Vec::new(),
            ready: Vec::new(),
            over: false,
            most: CHANGES,
            pass_at: Time(0),
            set_at: Time(0),
        }
    }
}

struct Open {
    path: Path,
    record: Hash,
    under: Prefix,
    /// Something beneath it stays, so it stays too.
    stays: bool,
}

impl Collect {
    /// Whether the next thing is a set.
    const fn has_a_set(&self) -> bool {
        self.ready.len() >= self.most || (self.over && !self.ready.is_empty())
    }

    /// When there is something to do.
    const fn at(&self) -> Time {
        if self.has_a_set() {
            self.set_at
        } else {
            self.pass_at
        }
    }

    /// Closes the grants that this place isn't beneath, or all of them.
    fn close(&mut self, place: Option<&Path>) {
        while let Some(last) = self.open.last() {
            if place.is_some_and(|place| last.under.covers(place)) {
                return;
            }
            if !last.stays {
                self.ready.push((last.path, last.record));
            }
            self.open.pop();
        }
    }

    /// The pass comes to this item. `expired` says of a grant or a
    /// certificate whether it goes, and gives its branch and its hash.
    fn meet(&mut self, item: &Item, expired: Option<Expired>) {
        let place = item.place();
        self.close(Some(place.first()));
        match (item, expired) {
            (Item::Leaf { path, record }, Some(Expired::Grant(under))) => self.open.push(Open {
                path: *path,
                record: record.hash,
                under,
                stays: false,
            }),
            (Item::Leaf { path, record }, Some(Expired::Certificate)) => {
                self.ready.push((*path, record.hash));
            }
            // A marker under a grant keeps it: only a revocation of the whole
            // branch may take both.
            _ => self.open.iter_mut().for_each(|open| open.stays = true),
        }
        self.after = Some(place.last());
    }

    /// The pass has reached the end of a tree.
    fn end_tree(&mut self) {
        self.close(None);
        self.after = None;
        if self.tree == GRANTS {
            self.tree = CERTIFICATES;
        } else {
            self.tree = GRANTS;
            self.over = true;
        }
    }

    /// A pass whose every deletion was made or refused is done.
    fn end_pass(&mut self, now: Time) {
        if self.over && self.ready.is_empty() {
            self.over = false;
            self.pass_at = now.after(PASS_AGAIN);
        }
    }
}

enum Expired {
    /// With the branch of all that is beneath it, and it.
    Grant(Prefix),
    Certificate,
}

impl<W: World, S: Scheme> Authz<W, S> {
    pub(super) fn sweeps(&self, now: Time) -> bool {
        let waits = self.state.as_ref().is_some_and(|s| !s.sweeps.is_empty());
        waits && self.upkeep.sweep_at <= now
    }

    /// Without a date that can be relied on nothing has expired.
    pub(super) fn collects(&self, now: Time) -> bool {
        self.sure_of_today(now).is_some() && self.upkeep.collect.at() <= now
    }

    /// When there is something to do again, if no message brings it earlier.
    pub(super) fn next_upkeep(&self, now: Time) -> Time {
        let mut next = self.upkeep.erase_at;
        if self.state.as_ref().is_some_and(|s| !s.sweeps.is_empty()) {
            next = next.min(self.upkeep.sweep_at);
        }
        if self.sure_of_today(now).is_some() {
            next = next.min(self.upkeep.collect.at());
        }
        next
    }

    /// A commit that makes no epoch: `work` writes, changes the state, and
    /// gives the files that it changed beside the state.
    fn apart(
        &mut self,
        turn: Turn,
        work: impl FnOnce(&mut Disk<'_, W>, &mut State, &Drawn) -> Result<Vec<File>, Stop>,
    ) -> Result<(), SetError> {
        let was = self.status();
        self.revert(turn).map_err(|e| self.refused(e))?;
        let sizes = self.sizes.clone();
        let Some(old) = self.state.take() else {
            return Err(SetError::NotNow(WaitsFor::START));
        };
        let mut state = old.clone();
        let mut disk = self.disk(turn);
        let done = Drawn::draw(&mut disk).and_then(|drawn| {
            let mut files = work(&mut disk, &mut state, &drawn)?;
            for (page, octets) in state.pages(Some(&old)) {
                disk.put(File::State, page * PAGE as u64, &octets[..])?;
            }
            files.push(File::State);
            Ok(files)
        });
        self.state = Some(old);
        let files = match done {
            Ok(files) => files,
            Err(stop) => {
                self.sizes = sizes;
                return Err(self.stopped(stop));
            }
        };
        self.commit_in_time(turn, &files, sizes)?;
        self.state = Some(state);
        self.tell(&was);
        Ok(())
    }

    /// When to try again what didn't work.
    fn later(&mut self) -> Time {
        self.w.now().after(UPKEEP_AGAIN)
    }

    // ---- The sweep -------------------------------------------------------

    pub(super) fn sweep(&mut self, turn: Turn) -> Next {
        if self.apart(turn, sweep).is_err() {
            self.upkeep.sweep_at = self.later();
        }
        Next::Now
    }

    // ---- Collection ------------------------------------------------------

    pub(super) fn collect(&mut self, turn: Turn) -> Next {
        if self.upkeep.collect.has_a_set() {
            self.delete_expired(turn);
        } else if let Err(e) = self.look_for_expired(turn) {
            self.refused(e);
            self.upkeep.collect.pass_at = self.later();
        }
        Next::Now
    }

    /// One more piece of the pass. It writes nothing.
    fn look_for_expired(&mut self, turn: Turn) -> Result<(), Trouble> {
        let now = self.w.now();
        let Some(today) = self.sure_of_today(now) else {
            return Ok(());
        };
        let top = self.state.as_ref().and_then(|s| s.realm?.top);
        let mut collect = core::mem::take(&mut self.upkeep.collect);
        let done = self.pass(turn, top, today, &mut collect);
        collect.end_pass(self.w.now());
        self.upkeep.collect = collect;
        done
    }

    fn pass(
        &mut self,
        turn: Turn,
        top: Option<aspis_tree::Link>,
        today: i64,
        collect: &mut Collect,
    ) -> Result<(), Trouble> {
        let mut disk = self.disk(turn);
        let mut cursor = None;
        while disk.reads < COLLECT_NODES && !collect.over && !collect.has_a_set() {
            if turn.is_half(disk.w.now()) {
                break;
            }
            let cursor = match &mut cursor {
                Some(cursor) => cursor,
                none => {
                    let under = Path::new(collect.tree, [0; 32]);
                    let under = under.and_then(|path| Prefix::new(&path, 8));
                    let under = under.ok_or(Trouble::Damaged("a tree's number"))?;
                    none.insert(Cursor::new(top, under, collect.after))
                }
            };
            let Some(item) = cursor.next(&mut disk).map_err(trouble)? else {
                collect.end_tree();
                break;
            };
            let expired = expired(&mut disk, &item, today)?;
            collect.meet(&item, expired);
        }
        Ok(())
    }

    /// Deletes some of what has expired, as one set.
    fn delete_expired(&mut self, turn: Turn) {
        let collect = &self.upkeep.collect;
        let some = collect.ready.iter().take(collect.most);
        let mut changes: Vec<Asked<'_>> = some
            .filter_map(|(path, was)| {
                Some(Asked::Delete {
                    path: *path,
                    key: Key::parse(path)?,
                    was: *was,
                })
            })
            .collect();
        let count = changes.len();
        changes.sort_by_key(Asked::place);
        let set = Set {
            changes,
            records: &[],
            next: None,
            actor: None,
        };
        let writer = Writer::Service;
        let done = self.make(turn, &SERVICE, &set, writer, &Purpose::Next);
        let now = self.w.now();
        let collect = &mut self.upkeep.collect;
        match done {
            // Sets that change nothing don't come up, and would be done too.
            Ok(_) | Err(SetError::Unsigned(_)) => {
                collect.ready.drain(..count);
                collect.most = CHANGES;
                collect.set_at = now.after(COLLECT_AGAIN);
            }
            // The tree has changed since the pass saw it.
            Err(
                SetError::Conflict(i)
                | SetError::Covered(i)
                | SetError::Invalid { index: Some(i), .. },
            ) => {
                let gone = set.changes.get(usize::from(i)).map(Asked::place);
                collect
                    .ready
                    .retain(|(path, _)| gone != Some(Prefix::whole(path)));
            }
            // One deletion always passes, unless the volume is full.
            Err(SetError::Spread) => collect.most = (count / 2).max(1),
            Err(SetError::NoSpace) if count > 1 => collect.most = count / 2,
            Err(_) => collect.set_at = now.after(UPKEEP_AGAIN),
        }
        collect.end_pass(now);
    }

    // ---- The log's end ---------------------------------------------------

    pub(super) fn erase(&mut self, turn: Turn) -> Next {
        match self.erase_some(turn) {
            Ok(true) => {}
            Ok(false) | Err(_) => self.upkeep.erase_at = self.later(),
        }
        Next::Now
    }

    /// Erases the oldest segment, if it is old enough, and folds links, if
    /// there are too many. Says whether it did either.
    fn erase_some(&mut self, turn: Turn) -> Result<bool, SetError> {
        let now = self.w.now();
        let today = self.sure_of_today(now);
        if let Some(today) = today
            && self.state().is_some_and(|s| s.is_ahead(today))
        {
            // The clock was wrong when they were written. No entry says so,
            // since the log itself stays as it is.
            self.apart(turn, |_, state, _| {
                state.not_ahead(today);
                Ok(Vec::new())
            })?;
            return Ok(true);
        }
        let state = self.state.take();
        let read = match &state {
            Some(state) => self.oldest(turn, state, today),
            None => Ok((None, None)),
        };
        self.state = state;
        let (oldest, fold) = read.map_err(|e| self.refused(e))?;
        if oldest.is_none() && fold.is_none() {
            return Ok(false);
        }
        self.apart(turn, |disk, state, drawn| {
            let epoch = state.epoch();
            // Its room counts as free for the entry that says so.
            let erased = oldest.map(|(row, segment)| {
                if let Some(place) = state.segments.get_mut(usize::from(row)) {
                    *place = None;
                }
                (row, segment)
            });
            if let (Some(realm), Some(fold)) = (&mut state.realm, fold) {
                realm.folded = fold;
            }
            let what = What::Erased(Erased {
                first: erased.map_or(0, |(_, s)| s.first),
                last: erased.map_or(0, |(_, s)| s.last),
                folded: fold.as_ref().map(|fold| LoggedPoint {
                    number: fold.number,
                    hash: array(fold.hash.as_octets()),
                }),
                unknown_: Default::default(),
            });
            let row = erased.map(|(row, _)| row);
            let mut files = log(disk, state, drawn, &what, epoch, row, Share::Root)?;
            if let Some(row) = row {
                let until = disk.until()?;
                *disk.dirty = true;
                disk.w
                    .delete(File::Segment(row), until)
                    .map_err(Trouble::from)?;
                disk.sizes.forget(row);
                files.push(File::Segment(row));
            }
            Ok(files)
        })?;
        Ok(true)
    }

    /// The oldest segment, open, if it may be erased, and the link up to
    /// which all may be folded, if that is needed.
    #[allow(clippy::type_complexity)]
    fn oldest(
        &mut self,
        turn: Turn,
        state: &State,
        today: Option<i64>,
    ) -> Result<(Option<(u8, Segment)>, Option<Point>), Trouble> {
        let Some(realm) = &state.realm else {
            return Ok((None, None));
        };
        let known = self.upkeep.keep;
        let mut disk = self.disk(turn);
        let keep = match known {
            Some(keep) => keep,
            None => disk.settings(realm)?.keep_log_days,
        };
        let mut old = today.and_then(|today| state.old_segment(today, keep));
        if let Some((row, segment)) = &old {
            // An entry that says what was erased, and nothing else in the whole
            // log: erasing it would only leave another one.
            if segment.first == realm.newest.number && disk.link(segment.first)?.kind == ERASED {
                old = None;
            } else {
                disk.open_segment(*row, segment)?;
            }
        }
        let fold = match state.foldable(old.map(|(row, _)| row)) {
            Some(number) => Some(Point {
                number,
                hash: disk.link(number)?.link,
            }),
            None => None,
        };
        self.upkeep.keep = Some(keep);
        Ok((old, fold))
    }
}

/// Whether an item goes: a grant a day after it expired, and a certificate a
/// day after the end of the week in which it did.
fn expired<W: World>(
    disk: &mut Disk<'_, W>,
    item: &Item,
    today: i64,
) -> Result<Option<Expired>, Trouble> {
    let Item::Leaf { path, record } = item else {
        return Ok(None);
    };
    let is_over = |end: i64| end.saturating_add(DAY) <= today;
    Ok(match Key::parse(path) {
        Some(Key::Grant { levels, .. }) => {
            let octets = disk.record(record)?;
            let expires = match record::decode(&octets) {
                Ok(Entry::Grant(grant)) => grant.expires.map(|date| date.seconds),
                _ => return Err(Trouble::Damaged("a grant")),
            };
            // The octets before the levels, and those of the levels in use.
            let bits = (26 + 1 + 2 * u16::from(levels.depth())) * 8;
            let under = Prefix::new(path, bits);
            under
                .filter(|_| expires.is_some_and(is_over))
                .map(Expired::Grant)
        }
        Some(Key::Certificate { week, .. }) => {
            let end = (i64::from(week.get()) + 1) * WEEK;
            is_over(end).then_some(Expired::Certificate)
        }
        _ => None,
    })
}

/// Frees some of what was cut off, and says in the log what it was.
fn sweep<W: World>(
    disk: &mut Disk<'_, W>,
    state: &mut State,
    drawn: &Drawn,
) -> Result<Vec<File>, Stop> {
    let turn = disk.turn;
    let mut sweep = Sweep::new(core::mem::take(&mut state.sweeps));
    let mut items = Vec::new();
    let mut nodes = NewNodes::new(disk, &mut state.nodes, 0);
    for n in 0..SWEEP_NODES {
        if n > 0 && turn.is_half(nodes.disk.w.now()) {
            break;
        }
        match sweep.step(&mut nodes).map_err(trouble)? {
            Some(Swept::Item(item)) => items.push(item),
            Some(Swept::Branch) => {}
            None => break,
        }
    }
    nodes.finish()?;
    for item in &items {
        if let Item::Leaf { record, .. } = item {
            free_record(&mut state.records, record)?;
        }
    }
    state.sweeps.extend(sweep.left());
    if state.sweeps.len() > SWEEPS {
        // What each set may add leaves enough.
        return Err(Trouble::Full.into());
    }
    if items.is_empty() {
        return Ok(Vec::new());
    }
    let items: Vec<RemovedItem<'_>> = items
        .iter()
        .map(|item| match item {
            Item::Leaf { path, record } => RemovedItem::Leaf(RemovedLeaf {
                path: array(path.as_octets()),
                hash: array(record.hash.as_octets()),
            }),
            Item::Marker { prefix, epoch } => RemovedItem::Marker(RemovedMarker {
                prefix: prefix_octets(prefix),
                epoch: *epoch,
            }),
        })
        .collect();
    let what = What::Removed(Removed {
        items: Seq::from(&items[..]),
        unknown_: Default::default(),
    });
    let epoch = state.epoch();
    log(disk, state, drawn, &what, epoch, None, Share::Sweeps)
}

/// Writes an entry of the service's own, and gives the files that it changed.
fn log<W: World>(
    disk: &mut Disk<'_, W>,
    state: &mut State,
    drawn: &Drawn,
    what: &What<'_>,
    epoch: u64,
    erased: Option<u8>,
    share: Share,
) -> Result<Vec<File>, Stop> {
    let who = who(&SERVICE, None, drawn.date);
    debug_assert!(who.role == LoggedRole(0));
    let newest = drawn.log(disk, state, (what, &who), epoch, erased, share)?;
    if let Some(realm) = &mut state.realm {
        realm.newest = newest;
    }
    let (row, _) = state.current().ok_or(Trouble::Damaged("the log"))?;
    Ok(Vec::from([File::Links, File::Segment(row)]))
}
