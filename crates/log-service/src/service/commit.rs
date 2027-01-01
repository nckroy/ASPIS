// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! When a commit comes, and what it has.

use aspis_object_id::ObjectId;

use super::stretches::Stale;
use super::sweep::Gone;
use super::{BootRecord, Object, QUEUE, SWEEP, Service, Sweep, boot_record};
use crate::crash;
use crate::form::{BOOTS_PAGE, KERNEL, NAMES_PAGE, RECORD_PAGES, ROOT, WRITERS};
use crate::limits;
use crate::view::Pages;
use crate::world::{Failed, Node, Said, Storage};

/// One changed page of a commit, and what it stands for.
#[derive(Clone, Copy)]
pub(super) enum Item {
    Boots,
    Names,
    /// The newest stretch's first page, without lines.
    Stretch,
    /// The first of the crash records that wait.
    Queued,
    BootRecord,
    Who(usize),
    Line(usize),
    Gone(Gone),
    /// A page that belongs to another item.
    Beside,
}

/// The pages of a commit.
#[derive(Default)]
pub(super) struct Items {
    list: [Option<Item>; limits::COMMIT_PAGES],
    count: usize,
    /// The object of the authority before, which goes in the same commit.
    pub(super) former: Option<ObjectId>,
}

impl Items {
    pub(super) fn add(&mut self, item: Item) {
        if let Some(to) = self.list.get_mut(self.count) {
            *to = Some(item);
            self.count += 1;
        }
    }

    /// Whether this writer's page is among them.
    pub(super) fn has_line(&self, writer: usize) -> bool {
        let mut items = self.list.iter().flatten();
        items.any(|i| matches!(i, Item::Line(w) if *w == writer))
    }

    /// How many more pages there may be.
    pub(super) fn room(&self) -> usize {
        limits::COMMIT_PAGES - self.count
    }
}

/// Which lines go into a commit.
struct Plan {
    /// So many pages are for something else.
    keep: usize,
    /// The root server's lines wait for their crash records.
    root_waits: bool,
    warnings_first: bool,
    stops: bool,
}

impl Service {
    /// Whether a commit is due.
    pub(super) fn due(&self, now: u64) -> bool {
        self.due_by_now(now)
            || self
                .urgent
                .is_some_and(|t| self.since(t, now, limits::SOONER_MS))
                && self.rested(now, limits::SOONER_MS)
                && self.may_be_sooner(now)
    }

    /// Whether the last commit is so long ago.
    fn rested(&self, now: u64, ms: u64) -> bool {
        self.last_commit.is_none_or(|t| self.since(t, now, ms))
    }

    /// Whether one is due without a warning.
    fn due_by_now(&self, now: u64) -> bool {
        self.since
            .is_some_and(|t| self.since(t, now, limits::COMMIT_MS))
            && self.rested(now, limits::COMMIT_MS)
    }

    /// Whether fewer than three commits came sooner in the last minute.
    fn may_be_sooner(&self, now: u64) -> bool {
        self.sooner
            .iter()
            .any(|t| t.is_none_or(|t| self.since(t, now, limits::SOONER_IN_MS)))
    }

    /// Writes at most eight pages and commits them, and says how many there
    /// were. In a `stop`, the names' page goes with the first one, since the
    /// mark is on it, and nothing old is erased.
    pub(super) fn commit<N: Node, S: Storage>(
        &mut self,
        node: &mut N,
        storage: &mut S,
        within_ms: u32,
        stops: bool,
    ) -> Result<u32, Failed> {
        let Some((id, _)) = self.object else {
            return Err(Failed::Refused);
        };
        let now = node.now();
        let usual = self.due_by_now(now);
        if !stops && !usual {
            // `None` is the oldest.
            if let Some(oldest) = self.sooner.iter_mut().min() {
                *oldest = Some(now);
            }
        }
        let mut items = Items::default();
        let mut done = self.fill(storage, id, &mut items, now, usual, stops);
        if done.is_ok() && items.count > 0 {
            done = match items.former {
                Some(former) => storage.commit(&[id, former], within_ms),
                None => storage.commit(&[id], within_ms),
            };
        }
        if let Some((page, said @ false)) = &mut self.bad_page {
            *said = true;
            node.say(Said::BadPage { page: *page });
        }
        // A commit takes its time.
        let now = node.now();
        self.last_commit = Some(now);
        match done {
            Ok(()) => {
                self.said = None;
                self.unanswered = false;
                self.done(&items, now);
                if items.count > 0 {
                    node.changed();
                }
            }
            Err(why) => {
                self.unanswered |= why == Failed::NoAnswer;
                // They begin again, since it can't be known how far they came.
                if self.sweep != Sweep::Idle {
                    self.sweep = SWEEP;
                }
                if self.stale.is_some() {
                    self.stale = Some(Stale::default());
                }
                if let Some(mut wipe) = self.wipe {
                    wipe.left = self.pages_of(wipe.writer);
                    self.wipe = Some(wipe);
                }
                self.fails(node, why);
            }
        }
        self.still_waits(now);
        done.map(|()| items.count as u32)
    }

    /// Whether something waits that a `stop` stores too.
    pub(super) fn has_more(&self) -> bool {
        self.boots_dirty
            || self.names_dirty
            || self.first_page
            || self.who.dirty.contains(&true)
            || self.queue.iter().any(Option::is_some)
            || matches!(self.boot_record, BootRecord::Ready { .. })
            || self.writers.iter().any(|w| w.dirty)
    }

    /// Notes since when something waits, after a commit.
    fn still_waits(&mut self, now: u64) {
        let erases = self.sweep != Sweep::Idle || self.wipe.is_some() || self.stale.is_some();
        let waits = self.has_more() || erases;
        self.since = waits.then_some(now);
        let urgent = self.writers.iter().any(|w| w.dirty && w.urgent);
        self.urgent = self.urgent.filter(|_| urgent);
    }

    /// Notes what a commit made durable.
    fn done(&mut self, items: &Items, now: u64) {
        for item in items.list.iter().flatten() {
            match *item {
                Item::Boots => self.boots_dirty = false,
                Item::Names => self.names_dirty = false,
                Item::Stretch => self.first_page = false,
                Item::Queued => {
                    self.queue.rotate_left(1);
                    self.queue[QUEUE - 1] = None;
                }
                Item::BootRecord => self.boot_record = BootRecord::Done,
                Item::Who(n) => self.who.stored(n),
                Item::Line(w) => {
                    let writer = &mut self.writers[w];
                    (writer.dirty, writer.urgent) = (false, false);
                }
                Item::Gone(gone) => self.is_gone(gone),
                Item::Beside => {}
            }
        }
        if items.former.is_some() {
            self.names.former = None;
            self.names_dirty = true;
        }
        self.wiped(now);
    }

    /// Writes the pages of a commit into the object.
    ///
    /// The order is one of what must not wait, since everything of a commit
    /// becomes durable at once. Two commits must not be mixed up, though: a
    /// server's lines never go before its name does, nor the root server's
    /// before the crash records that come from them, nor any before the first
    /// page of their stretch.
    fn fill<S: Storage>(
        &mut self,
        storage: &mut S,
        id: ObjectId,
        items: &mut Items,
        now: u64,
        usual: bool,
        stops: bool,
    ) -> Result<(), Failed> {
        if !stops && self.sweep == Sweep::First {
            self.sweep_first(now);
        }
        if self.boots_dirty {
            self.boots.write(&mut self.scratch[0]);
            storage.write(id, BOOTS_PAGE, &self.scratch[0])?;
            items.add(Item::Boots);
        }
        if self.names_dirty {
            self.names.write(&mut self.scratch[0]);
            storage.write(id, NAMES_PAGE, &self.scratch[0])?;
            items.add(Item::Names);
        }
        if self.first_page {
            // The names' page went before it, with where the writers were.
            let (at, head) = self.first_page();
            let page = &mut self.scratch[0];
            page.fill(0);
            head.write(page, at);
            storage.write(id, at, page)?;
            items.add(Item::Stretch);
        }
        // The kernel's and the root server's lines always have their place. So
        // a boot's record waits if this commit begins a stretch too.
        let lines = self.writers.iter().filter(|w| w.dirty).count();
        let room = items.room() >= RECORD_PAGES + lines.min(2);
        if let BootRecord::Ready {
            slot,
            number,
            observed,
        } = self.boot_record
            && room
        {
            let boot = self.boot();
            let page = &mut self.scratch[0];
            let report = self.report.get(..self.report_len).unwrap_or_default();
            for n in 0..RECORD_PAGES {
                page.fill(0);
                if n == 0 {
                    let record = boot_record(number, boot, observed, &self.summary, report);
                    record.write(page, slot);
                }
                crash::put_report(page, n, report);
                storage.write(id, self.layout.record(slot) + n as u32, page)?;
                items.add(if n == 0 {
                    Item::BootRecord
                } else {
                    Item::Beside
                });
            }
        }
        let queued = self.queue.iter().flatten().count();
        let now_queued = queued.min(items.room() - lines.min(2));
        for n in 0..now_queued {
            self.fill_queued(storage, id, n)?;
            items.add(Item::Queued);
        }
        let dirty = self.who.next();
        if let Some(n) = dirty.filter(|_| items.room() > lines.min(2)) {
            if let Some(page) = self.who.page(n) {
                storage.write(id, self.layout.who() + n as u32, page)?;
            }
            items.add(Item::Who(n));
        }
        // What is old goes in what is left, and in two pages at least.
        let old = self.sweep != Sweep::Idle || self.stale.is_some();
        let erases = !stops && (self.wipe.is_some() || old);
        let keep = if erases {
            2.min(items.room().saturating_sub(1))
        } else {
            0
        };
        let plan = Plan {
            keep,
            root_waits: queued > now_queued,
            warnings_first: stops || !usual,
            stops,
        };
        self.fill_lines(storage, id, items, &plan)?;
        if erases {
            self.fill_gone(storage, id, items, now)?;
        }
        Ok(())
    }

    /// Writes the crash record that waits at place `n`.
    fn fill_queued<S: Storage>(
        &mut self,
        storage: &mut S,
        id: ObjectId,
        n: usize,
    ) -> Result<(), Failed> {
        let Some(pending) = self.queue.get(n).and_then(Option::as_ref) else {
            return Ok(());
        };
        let page = &mut self.scratch[0];
        let at = self.layout.record(pending.slot);
        if pending.new {
            pending.record().write(page, pending.slot);
        } else {
            let mut object = Object { storage, id };
            object.page(at, page)?;
            let there = crash::Record::read(page, pending.slot);
            if there.is_none_or(|r| r.number != pending.number) {
                return Ok(());
            }
            crash::put_copied(page, pending.slot, pending.copied.as_str());
        }
        storage.write(id, at, page)
    }

    /// Writes the writers' pages, those that wait longest first. If the commit
    /// came sooner, or in a `stop`, those with warnings go before them. Not in
    /// a usual one, or else servers that warn without end would keep the
    /// others out.
    fn fill_lines<S: Storage>(
        &mut self,
        storage: &mut S,
        id: ObjectId,
        items: &mut Items,
        plan: &Plan,
    ) -> Result<(), Failed> {
        let mut done = [false; WRITERS];
        while items.room() > plan.keep {
            let waits = |w: &usize| {
                let is_root = *w == ROOT && plan.root_waits;
                self.writers[*w].dirty && !done[*w] && !is_root
            };
            let next = (0..WRITERS).filter(waits).min_by_key(|w| {
                let writer = &self.writers[*w];
                let first = plan.stops && matches!(*w, KERNEL | ROOT);
                let urgent = plan.warnings_first && writer.urgent;
                (!first, !urgent, writer.since)
            });
            let Some(writer) = next else { break };
            let (at, page) = self.writers[writer].page();
            storage.write(id, at, page)?;
            items.add(Item::Line(writer));
            done[writer] = true;
        }
        Ok(())
    }
}
