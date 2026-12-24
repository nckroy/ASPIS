// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! How old records are erased, and the place of a server that is gone.
//!
//! Both go page by page, with the commits, so that they need no room and no
//! time of their own. If a commit fails they begin again.
//!
//! **What can't be read stops neither.** The page is passed over, and the
//! commit goes on with the lines that it has.

use aspis_object_id::{ObjectId, well_known};

use super::commit::{Item, Items};
use super::{Object, SWEEP, Service, Sweep};
use crate::form::{Begins, Half, Head, Key, Lines, RECORD_PAGES, RECORDS, WRITERS};
use crate::limits;
use crate::view::Pages;
use crate::world::{Failed, Node, Said, Storage};
use crate::writer::without;

/// What became of a page that was erased.
#[derive(Clone, Copy)]
pub(super) enum Gone {
    /// All lines of the page of this number.
    Lines {
        writer: usize,
        half: Half,
        number: u64,
    },
    /// A crash or boot record.
    Record(usize),
    /// Only a part of something.
    Part,
}

impl Service {
    /// Begins to erase what is older than 30 days: once an hour, if the date
    /// is known in this boot and sure ([`crate::boots::Boots::sure_date`]).
    pub(super) fn begin_sweep(&mut self, node: &mut impl Node) {
        let now = node.now();
        match self.boots.sure_date(now) {
            Some(Ok(_)) => self.jumped = false,
            Some(Err(seconds)) => {
                if !self.jumped {
                    self.jumped = true;
                    let days = seconds / 86_400;
                    node.say(Said::DateJumped { days });
                }
                return;
            }
            None => return,
        }
        let rests = self
            .swept_at
            .is_some_and(|t| !self.since(t, now, limits::HOUR_MS));
        if !rests && self.sweep == Sweep::Idle {
            self.swept_at = Some(now);
            self.sweep = SWEEP;
            self.waits(now);
        }
    }

    /// Whether a record of this boot and count is too old, if the date is
    /// `today`.
    fn is_old(&self, today: i64, boot: u32, count: u64) -> bool {
        self.boots.expired(boot, count, today)
    }

    /// The date to erase by, if there is a sure one.
    fn today(&self, now: u64) -> Option<i64> {
        self.boots.sure_date(now)?.ok()
    }

    /// Erases what lies on the first pages and on those of who read. It
    /// happens in memory, before a commit is filled, so whatever else it
    /// changes on these pages goes with it.
    pub(super) fn sweep_first(&mut self, now: u64) {
        let Some(today) = self.today(now) else {
            self.sweep = Sweep::Idle;
            return;
        };
        let boots = &self.boots;
        self.who.erase(|boot, at| boots.expired(boot, at, today));
        if let Some((boot, _)) = self.names.mark
            && self.is_old(today, boot, u64::MAX)
        {
            self.names.mark = None;
            self.names_dirty = true;
        }
        self.sweep = Sweep::Former;
    }

    /// Erases what the commit has room for.
    pub(super) fn fill_gone<S: Storage>(
        &mut self,
        storage: &mut S,
        id: ObjectId,
        items: &mut Items,
        now: u64,
    ) -> Result<(), Failed> {
        while items.room() > 0
            && let Some(mut wipe) = self.wipe.filter(|w| w.left > 0)
        {
            // From each half's end, so that what is left can still be read.
            wipe.left -= 1;
            let spans = self.place(wipe.writer).spans;
            let at = spans[0].first + wipe.left;
            self.scratch[0].fill(0);
            storage.write(id, at, &self.scratch[0])?;
            items.add(Item::Gone(Gone::Part));
            self.wipe = Some(wipe);
        }
        let Some(today) = self.today(now) else {
            self.sweep = Sweep::Idle;
            return Ok(());
        };
        for _ in 0..limits::SWEEP_LOOKS {
            if items.room() == 0 {
                break;
            }
            match self.sweep {
                Sweep::Idle => break,
                Sweep::Lines {
                    writer,
                    half,
                    number,
                } => {
                    if !self.sweep_lines(storage, id, items, today, writer, half, number)? {
                        break;
                    }
                }
                Sweep::Record { slot, page } => {
                    let old = |s: &crate::crash::Slot| self.is_old(today, s.boot, s.observed);
                    let old = self.slots[slot].as_ref().is_some_and(old);
                    if old {
                        self.scratch[0].fill(0);
                        let at = self.layout.record(slot) + page as u32;
                        storage.write(id, at, &self.scratch[0])?;
                        let last = page == 0;
                        items.add(Item::Gone(if last {
                            Gone::Record(slot)
                        } else {
                            Gone::Part
                        }));
                    }
                    self.sweep = if old && page > 0 {
                        Sweep::Record {
                            slot,
                            page: page - 1,
                        }
                    } else if slot + 1 < RECORDS {
                        Sweep::Record {
                            slot: slot + 1,
                            page: RECORD_PAGES - 1,
                        }
                    } else {
                        Sweep::First
                    };
                }
                // The next commit begins with it.
                Sweep::First => break,
                Sweep::Former => {
                    if let Some(former) = self.names.former
                        && former.boot > 0
                        && self.is_old(today, former.boot, former.at)
                        && let Some(old) = well_known::node_log(former.authority)
                    {
                        storage.delete(old)?;
                        items.former = Some(old);
                        // The object itself has a page in the commit too.
                        self.names.write(&mut self.scratch[0]);
                        storage.write(id, crate::form::NAMES_PAGE, &self.scratch[0])?;
                        items.add(Item::Gone(Gone::Part));
                    }
                    self.sweep = Sweep::Idle;
                }
            }
        }
        Ok(())
    }

    /// Looks at one page of lines, and erases those that are old. It goes on
    /// with the next page as long as it finds some.
    ///
    /// So a line behind a whole page of newer dates stays until those are old
    /// too. That can only be if the node's date once was too late, and at most
    /// for as long as it was wrong.
    ///
    /// False if the storage gave no page. Then this commit looks at no other,
    /// since each may take until its time is up. The next one goes on behind
    /// it.
    #[allow(clippy::too_many_arguments)]
    fn sweep_lines<S: Storage>(
        &mut self,
        storage: &mut S,
        id: ObjectId,
        items: &mut Items,
        today: i64,
        writer: usize,
        half: Half,
        number: u64,
    ) -> Result<bool, Failed> {
        let next = match half {
            Half::Day => Sweep::Lines {
                writer,
                half: Half::Recent,
                number: 0,
            },
            Half::Recent if writer + 1 < WRITERS => Sweep::Lines {
                writer: writer + 1,
                half: Half::Day,
                number: 0,
            },
            Half::Recent => Sweep::Record {
                slot: 0,
                page: RECORD_PAGES - 1,
            },
        };
        let ends = self.writers[writer].ends[half.at()];
        let wiped = self.wipe.is_some_and(|w| w.writer == writer);
        let number = number.max(ends.oldest);
        if ends.is_empty() || wiped || number > ends.newest {
            self.sweep = next;
            return Ok(true);
        }
        let after = Sweep::Lines {
            writer,
            half,
            number: number + 1,
        };
        let place = self.place(writer);
        let boots = &self.boots;
        let old = |key: &Key| boots.expired(key.boot, key.observed, today);
        let [page, new] = &mut self.scratch;
        if self.writers[writer].has(half, number) {
            // It is the newest page of its half. The writer stores it.
            let w = &mut self.writers[writer];
            if !self.unanswered && w.forget(&place, old, page) && items.has_line(writer) {
                // This commit has the page already, as it was before.
                let (at, page) = w.page(&place);
                storage.write(id, at, page)?;
            }
            self.sweep = next;
            return Ok(true);
        }
        let span = &place.spans[half.at()];
        let at = span.page(number);
        if (Object { storage, id }).page(at, page).is_err() {
            self.sweep = after;
            return Ok(false);
        }
        let mut head = match Head::read(page, at, span) {
            Begins::Head(head) if head.number == number => head,
            Begins::Wrong => {
                if self.bad_page.is_none_or(|(p, _)| p != at) {
                    self.bad_page = Some((at, false));
                }
                self.sweep = after;
                return Ok(true);
            }
            _ => {
                self.sweep = after;
                return Ok(true);
            }
        };
        let count = Lines::of(page, at, &head).count();
        let gone = without(page, new, at, &mut head, old);
        if gone.is_some() {
            if self.unanswered {
                // An old commit may still copy this page. Not now, then.
                self.sweep = next;
                return Ok(true);
            }
            storage.write(id, at, new)?;
        }
        let all = gone.is_some_and(|(last, _)| last == 0);
        self.sweep = if gone.is_some() || count == 0 {
            after
        } else {
            next
        };
        if gone.is_some() {
            items.add(Item::Gone(if all {
                Gone::Lines {
                    writer,
                    half,
                    number,
                }
            } else {
                Gone::Part
            }));
        }
        Ok(true)
    }

    /// Notes that a page is gone for good.
    pub(super) fn is_gone(&mut self, gone: Gone) {
        match gone {
            Gone::Lines {
                writer,
                half,
                number,
            } => {
                let ends = &mut self.writers[writer].ends[half.at()];
                ends.oldest = ends.oldest.max((number + 1).min(ends.newest));
            }
            Gone::Record(slot) => self.slots[slot] = None,
            Gone::Part => {}
        }
    }

    /// Gives the emptied place to its new server.
    pub(super) fn wiped(&mut self, now: u64) {
        if let Some(wipe) = self.wipe.filter(|w| w.left == 0) {
            self.names.set(wipe.writer, wipe.name.as_str());
            self.writers[wipe.writer].clear();
            (self.names_dirty, self.wipe) = (true, None);
            // The next round looks for its ring.
            self.looked_at = None;
            self.waits(now);
        }
    }
}
