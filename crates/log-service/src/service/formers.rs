// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The logs of earlier authorities.
//!
//! After a restore a node has another authority, and its log another object.
//! The log before stays, unread, until its last line is as old as somebody set.
//!
//! **All logs of a node together have one part of its volume,** the quarter of
//! [`limits::PART_OF_VOLUME`]. So a new log takes what the earlier ones leave.
//! If that isn't enough for one stretch, the oldest log goes at once.
//! **Otherwise one goes before its time only if this log would else use one of
//! its own stretches again,** whose lines are newer.
//!
//! **Each log names all earlier ones that are still there,** four at most. A
//! new log takes the list over from the one before, with the dates at which
//! they ended. It finds that one by the storage server's word for the
//! authority before. If that had no log, nobody knows of what came before it.

use aspis_object_id::{ObjectId, Uuid, well_known};

use super::{Object, Service};
use crate::boots::Boots;
use crate::form::{BOOTS_PAGE, NAMES_PAGE, STRETCH_DAYS, stretches_for};
use crate::limits;
use crate::names::{FORMERS, Former, Names};
use crate::view::Pages;
use crate::world::{Failed, Storage};

impl Service {
    /// Takes over the list of the log before this one, `id`, and puts that one
    /// at its end.
    pub(super) fn take_formers<S: Storage>(
        &mut self,
        storage: &mut S,
        id: ObjectId,
        before: Option<Uuid>,
    ) -> Result<(), Failed> {
        self.names.formers = [None; FORMERS];
        let named = before.and_then(|a| Some((a, well_known::node_log(a)?)));
        let Some((before, old)) = named.filter(|(_, old)| *old != id) else {
            return Ok(());
        };
        // Those that aren't there any more stay in the list for now
        // ([`Service::beside`]).
        if storage.open(old)?.is_some_and(|pages| pages > NAMES_PAGE) {
            let mut object = Object { storage, id: old };
            let [buf, _] = &mut self.scratch;
            object.page(NAMES_PAGE, buf)?;
            let names = Names::read(buf);
            object.page(BOOTS_PAGE, buf)?;
            let mut boots = Boots::read(buf);
            boots.bound = names.bound;
            for former in names.formers.iter().flatten() {
                if well_known::node_log(former.authority) == Some(id) {
                    continue;
                }
                // Its boots mean nothing in this log, but their dates do.
                let date = boots.newest_date(former.boot, former.at);
                let date = date.filter(|_| former.boot > 0);
                self.names.add_former(Former {
                    date: former.date.or(date),
                    ..Former::now(former.authority)
                });
            }
        }
        if self.names.formers.iter().all(Option::is_some) {
            self.drop_oldest(storage)?;
        }
        self.names.add_former(Former::now(before));
        Ok(())
    }

    /// The octets of the volume that they have set aside.
    ///
    /// One that isn't there leaves the list, but not before the storage says
    /// that it is gone for good. If that failed when it was deleted, it would
    /// be back after the next start, and nobody would know of it.
    pub(super) fn beside<S: Storage>(&mut self, storage: &mut S) -> Result<u64, Failed> {
        let mut all = 0u64;
        for former in self.names.formers.into_iter().flatten() {
            let old = well_known::node_log(former.authority);
            if let Some(old) = old {
                if let Some(pages) = storage.open(old)? {
                    all = all.saturating_add(limits::set_aside(pages));
                    continue;
                }
                delete(storage, old)?;
            }
            self.names.forget_former(former.authority);
            self.names_dirty = true;
        }
        Ok(all)
    }

    /// Deletes the oldest one. False if there is none.
    pub(super) fn drop_oldest<S: Storage>(&mut self, storage: &mut S) -> Result<bool, Failed> {
        let Some(oldest) = self.names.formers.iter().flatten().next().copied() else {
            return Ok(false);
        };
        if let Some(old) = well_known::node_log(oldest.authority) {
            delete(storage, old)?;
        }
        self.names.forget_former(oldest.authority);
        self.names_dirty = true;
        Ok(true)
    }

    /// Deletes the first one whose last line is too old, if the date is
    /// `today`. False if there is none.
    pub(super) fn drop_old<S: Storage>(
        &mut self,
        storage: &mut S,
        today: i64,
        days: u32,
    ) -> Result<bool, Failed> {
        let old = |former: &&Former| match former.date {
            Some(date) => date < today.saturating_sub(i64::from(days) * 86_400),
            None => former.boot > 0 && self.boots.expired(former.boot, former.at, today, days),
        };
        let found = self.names.formers.iter().flatten().find(old).copied();
        let Some(Former { authority, .. }) = found else {
            return Ok(false);
        };
        if let Some(old) = well_known::node_log(authority) {
            delete(storage, old)?;
        }
        self.names.forget_former(authority);
        self.names_dirty = true;
        // The log may take the room.
        self.looks_again();
        Ok(true)
    }

    /// Whether an earlier log may have to go before this one can begin the
    /// stretch of today: the log wants more stretches, each that it has is
    /// used, and nobody has found yet that it can't get another one.
    pub(super) fn wants_their_room(&self, now: u64) -> bool {
        let today = self.day(now) / STRETCH_DAYS;
        let newest = self.stretches.newest().map(|(_, stretch)| stretch);
        let has = self.layout.stretches();
        let used = self.stretches.at(self.stretches.choose(has)).is_some();
        let more = self.days().is_some_and(|days| stretches_for(days) > has);
        let none_begun = newest.is_none_or(|newest| newest < today);
        let some = self.names.formers.iter().any(Option::is_some);
        some && used && more && none_begun && self.no_more_on != Some(today)
    }
}

/// Deletes an object for good, if it is there.
///
/// If the storage ended in between, its next run knows of no deletion, and has
/// nothing to make durable. So it is asked afterwards.
pub(super) fn delete<S: Storage>(storage: &mut S, id: ObjectId) -> Result<(), Failed> {
    storage.delete(id)?;
    storage.gone(id, limits::CREATE_MS)?;
    match storage.open(id)? {
        Some(_) => Err(Failed::NoAnswer),
        None => Ok(()),
    }
}
