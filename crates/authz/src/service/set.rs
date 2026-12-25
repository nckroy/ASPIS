// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! One set of changes, which makes one epoch or nothing.

use alloc::{boxed::Box, vec, vec::Vec};

use aspis_interfaces::aspis::{
    audit::v1::{
        MINOR,
        types::{ChangeSet, NewCrl, NewKey, What, Who, u1 as logged, u2::Date as LoggedDate},
    },
    authz::v1::methods::submit,
};
use aspis_object_id::ObjectId;
use aspis_tree::{
    Error,
    root::{Contents, Date, RootBody},
};
use idl_rt::{
    view::{Bytes, Seq, Str},
    wire::{EncodeCx, EncodeError, Writer as Wire},
};

use super::{Authz, Phase, upkeep::Upkeep};
use crate::{
    disk::{Disk, NewEntry, NewNodes, Sizes, Trouble, free_record},
    error::{SetError, WaitsFor},
    limits::*,
    log::kind_of,
    octets::{array, padded},
    rates::Load,
    rules::{Allowed, Check, Stop, changes},
    scheme::Scheme,
    set::{Caller, Set, Writer},
    state::{Extent, PUBLIC_FILES, Point, Realm, State},
    trust::Proven,
    world::{File, World},
};

/// The key and the public files that a set goes by. **All of it was
/// checked** (`trust.rs`).
pub(super) struct Accepted<'a> {
    pub proven: Proven,
    /// The files that aren't stored yet: their kind and their octets.
    pub files: Vec<(u8, &'a [u8])>,
}

/// What a set is for.
pub(super) enum Purpose<'a> {
    /// The next epoch, under the same key.
    Next,
    /// Epoch 1 of this realm.
    First(ObjectId, &'a Accepted<'a>),
    /// The next epoch, under a key of a higher generation.
    NewKey(&'a Accepted<'a>),
    /// The next epoch, under the same key, with another CRL and no change.
    NewCrl(&'a Accepted<'a>),
}

impl Purpose<'_> {
    const fn accepted(&self) -> Option<&Accepted<'_>> {
        match self {
            Self::Next => None,
            Self::First(_, new) | Self::NewKey(new) | Self::NewCrl(new) => Some(new),
        }
    }
}

const NO_FILES: [Extent; PUBLIC_FILES] = [Extent { at: 0, len: 0 }; PUBLIC_FILES];

/// What was written and not yet committed.
struct Made {
    epoch: u64,
    state: Box<State>,
    files: Vec<File>,
    date: Option<Date>,
}

impl<W: World, S: Scheme> Authz<W, S> {
    /// `submit`: one atomic set of a writer's changes. Gives the epoch, and
    /// whether the set made it.
    pub fn submit(
        &mut self,
        caller: &Caller<'_>,
        request: &submit::Request<'_>,
    ) -> Result<(u64, bool), SetError> {
        let turn = self.turn();
        self.may_take_sets()?;
        let state = self.state.as_ref();
        let realm = state
            .and_then(|s| s.realm)
            .ok_or(SetError::NotNow(WaitsFor::START))?;
        let writer = Writer::Client(caller.role);
        writer.may_submit()?;
        // A set that is refused has taken the service's time too, whatever is
        // wrong with it. So it counts before anybody looks at it.
        let load = Load::of(&request.changes, request.records.len());
        let now = self.w.now();
        if !self.rates.take(caller.client, load, now) {
            return Err(SetError::NotNow(WaitsFor::RATE));
        }
        let set = Set::parse(
            &request.changes,
            &request.records,
            request.next,
            request.actor,
            writer,
            &realm.id,
        )?;
        let next = realm.body.epoch().get().saturating_add(1);
        if set.next.is_some_and(|epoch| epoch != next) {
            return Err(SetError::Moved(next));
        }
        let done = self.make(turn, caller, &set, writer, &Purpose::Next);
        if matches!(done, Err(SetError::NotNow(_))) {
            let now = self.w.now();
            self.rates.give_back(caller.client, load, now);
        }
        done
    }

    /// Whether the phase is one in which sets are taken.
    pub(super) fn may_take_sets(&self) -> Result<(), SetError> {
        Err(SetError::NotNow(match self.phase {
            Phase::Serving => return Ok(()),
            Phase::Starting => WaitsFor::START,
            Phase::NoRealm => WaitsFor::REALM,
            Phase::Unsigned => WaitsFor::SIGNATURE,
            Phase::Restored => WaitsFor::NEW_KEY,
            Phase::Unknown | Phase::Damaged => WaitsFor::PERSON,
        }))
    }

    /// Checks, writes, commits and signs a set whose form is right.
    pub(super) fn make(
        &mut self,
        turn: Turn,
        caller: &Caller<'_>,
        set: &Set<'_>,
        writer: Writer,
        purpose: &Purpose<'_>,
    ) -> Result<(u64, bool), SetError> {
        self.revert(turn).map_err(|e| self.refused(e))?;
        let sizes = self.sizes.clone();
        let made = match self.write(turn, caller, set, writer, purpose) {
            Ok(Some(made)) => made,
            Ok(None) => return Ok((self.state().map_or(0, State::epoch), false)),
            Err(stop) => {
                // What was written goes with the next turn's revert.
                self.sizes = sizes;
                return Err(self.stopped(stop));
            }
        };
        let was = self.state().map_or(0, State::epoch);
        let done = self.commit_in_time(turn, &made.files, sizes);
        // Nobody knows of an unfinished one whether it was stored.
        if matches!(done, Ok(()) | Err(SetError::Unfinished))
            && let Some(signed) = &mut self.signed
            && signed.body.epoch().get() != was
        {
            // The slots that the epoch between freed may be used again now.
            signed.whole = false;
        }
        done?;
        // The epoch exists. From here on no page is touched.
        self.state = Some(made.state);
        self.hear(made.date);
        if matches!(purpose, Purpose::First(..) | Purpose::NewKey(_)) {
            // The realm's record may say something else now.
            self.upkeep = Upkeep::default();
        }
        if let Some(Accepted { proven, .. }) = purpose.accepted() {
            self.key = Some(proven.key.clone());
            self.dates = Some(proven.dates);
        }
        self.phase = Phase::Unsigned;
        if self.sign(turn) {
            return Ok((made.epoch, true));
        }
        let now = self.w.now();
        self.retry.failed(now);
        self.w.changed();
        Err(SetError::Unsigned(made.epoch))
    }

    /// Why a turn's work on the files stopped, as its caller hears it.
    pub(super) fn stopped(&mut self, stop: Stop) -> SetError {
        match stop {
            Stop::Refused(e) => e,
            Stop::Trouble(e) => self.refused(e),
        }
    }

    /// Commits what the first part of a turn wrote, or puts back the `sizes`
    /// from before it.
    ///
    /// No commit begins after the first part, so none ends too late. And
    /// nothing follows a page that came at the last moment.
    pub(super) fn commit_in_time(
        &mut self,
        turn: Turn,
        files: &[File],
        sizes: Sizes,
    ) -> Result<(), SetError> {
        let now = self.w.now();
        let done = if turn.is_late(now) {
            Err(SetError::NotNow(WaitsFor::TIME))
        } else {
            self.commit(files, now.after(STORAGE_LIMIT))
        };
        if done.is_err() {
            self.sizes = sizes;
        }
        done
    }

    /// Steps 2 to 4 of a set: random octets, the checks, and everything that
    /// is written. `None` if the set changes nothing.
    fn write(
        &mut self,
        turn: Turn,
        caller: &Caller<'_>,
        set: &Set<'_>,
        writer: Writer,
        purpose: &Purpose<'_>,
    ) -> Result<Option<Made>, Stop> {
        const NO_STATE: Stop = Stop::Refused(SetError::NotNow(WaitsFor::START));
        let old = self.state.take().ok_or(NO_STATE)?;
        let result = self.write_after(turn, caller, set, writer, purpose, &old);
        self.state = Some(old);
        result
    }

    #[allow(clippy::too_many_arguments)]
    fn write_after(
        &mut self,
        turn: Turn,
        caller: &Caller<'_>,
        set: &Set<'_>,
        writer: Writer,
        purpose: &Purpose<'_>,
        old: &State,
    ) -> Result<Option<Made>, Stop> {
        let (realm, top, epoch) = match (purpose, &old.realm) {
            (Purpose::First(realm, _), None) => (*realm, None, 1),
            (Purpose::Next | Purpose::NewKey(_) | Purpose::NewCrl(_), Some(realm)) => {
                let next = realm.body.epoch().checked_add(1);
                let next = next.ok_or(Trouble::Full)?;
                (realm.id, realm.top, next.get())
            }
            _ => return Err(SetError::Sealed.into()),
        };
        let mut disk = self.disk(turn);
        // 2.
        let drawn = Drawn::draw(&mut disk)?;
        let date = drawn.date;
        // 3.
        let check = Check::new(&mut disk, top, set, writer, realm, epoch);
        let Allowed {
            old: replaced,
            idle,
            cuts,
        } = check.run()?;
        if idle && matches!(purpose, Purpose::Next) {
            return Ok(None);
        }
        let room = match writer {
            Writer::Client(role) => cuts.map_or(Room::USUAL, |tree| Room::cutting(tree, role)),
            Writer::Service => Room::EXPIRED,
            Writer::Founder | Writer::Ceremony => Room::ROOT,
        };
        // 4.
        let mut state = Box::new(old.clone());
        let records: Vec<&[u8]> = set
            .changes
            .iter()
            .filter_map(|c| match c {
                crate::set::Asked::Put { octets, .. } => Some(*octets),
                _ => None,
            })
            .collect();
        // At most `RECORD_MAX` each.
        let lens: Vec<u32> = records.iter().map(|r| r.len() as u32).collect();
        let places = disk.place_records(&mut state.records, &lens, room.units_kept)?;
        for (place, octets) in places.iter().zip(&records) {
            let at = u64::from(*place) * u64::from(UNIT);
            disk.put(File::Records, at, octets)?;
        }
        let mut nodes = NewNodes::new(&mut disk, &mut state.nodes, room.nodes_kept);
        let top = aspis_tree::apply(&mut nodes, top, epoch, &changes(set, &places))
            .map_err(unexpected)?;
        let detached = nodes.finish()?;
        if !detached.is_empty() && state.sweeps.len() + detached.len() > room.sweeps {
            return Err(SetError::NotNow(WaitsFor::SWEEPS).into());
        }
        state.sweeps.extend(detached);
        // The old records' units are free for a later set, like the nodes'
        // slots: the new ones have their places already.
        for record in replaced.iter().flatten() {
            free_record(&mut state.records, record)?;
        }
        let was = old.realm.map_or(NO_FILES, |r| r.files);
        let new = purpose.accepted();
        let files = match new {
            Some(new) if !new.files.is_empty() => disk.place_files(&was, &new.files)?,
            _ => was,
        };
        let logged = set.logged();
        let changes = Seq::from(&logged[..]);
        let records = Bytes::from(set.records);
        let key_id = new.map(|new| new.proven.key.id());
        let what = match (purpose, &key_id) {
            (Purpose::NewKey(new), Some(key)) => What::NewKey(NewKey {
                epoch,
                generation: new.proven.key.generation().get(),
                key: array(key.as_octets()),
                crl_number: new.proven.crl_number,
                changes,
                records,
                unknown_: Default::default(),
            }),
            (Purpose::NewCrl(new), _) => What::NewCrl(NewCrl {
                epoch,
                crl_number: new.proven.crl_number,
                crl: array(&new.proven.crl),
                unknown_: Default::default(),
            }),
            _ => What::ChangeSet(ChangeSet {
                epoch,
                changes,
                records,
                unknown_: Default::default(),
            }),
        };
        let who = who(caller, set.actor, date);
        let newest = drawn.log(&mut disk, &mut state, (&what, &who), epoch, None, room.log)?;
        let contents = Contents {
            tree: aspis_tree::root(top),
            audit: newest.hash,
            issued: date,
        };
        let made = |body| Realm {
            restored: false,
            id: realm,
            crl_number: 0,
            certificate: [0; 32],
            top,
            body,
            body_link: newest.number,
            newest,
            folded: old.realm.map_or(Point::NONE, |r| r.folded),
            files,
        };
        let mut realm = match (purpose, &old.realm) {
            (Purpose::Next | Purpose::NewCrl(_), Some(realm)) => {
                let signed = self.signed.as_ref().filter(|s| s.body == realm.body);
                let body = signed
                    .zip(self.key.as_ref())
                    .and_then(|(signed, key)| S::next(&signed.verified, key, contents).ok())
                    .ok_or(SetError::NotNow(WaitsFor::SIGNATURE))?;
                Realm {
                    restored: realm.restored,
                    crl_number: realm.crl_number,
                    certificate: realm.certificate,
                    ..made(body)
                }
            }
            // The newest body may never have been signed, or not here.
            (Purpose::NewKey(new), Some(realm)) => {
                let body = RootBody::next_generation(&realm.body, &new.proven.key, contents);
                made(body.map_err(|_| Trouble::Full)?)
            }
            (Purpose::First(id, new), None) => {
                made(RootBody::first(*id, &new.proven.key, contents))
            }
            _ => return Err(SetError::Sealed.into()),
        };
        if let Some(Accepted { proven, .. }) = new {
            realm.crl_number = proven.crl_number;
            realm.certificate = proven.certificate;
        }
        state.realm = Some(realm);
        let Some((row, _)) = state.current() else {
            return Err(Trouble::Damaged("the log").into());
        };
        let mut disk = self.disk(turn);
        for (page, octets) in state.pages(Some(old)) {
            disk.put(File::State, page * PAGE as u64, &octets[..])?;
        }
        let mut changed = vec![
            File::State,
            File::Nodes,
            File::Records,
            File::Links,
            File::Segment(row),
        ];
        if files != was {
            changed.push(File::Public);
        }
        Ok(Some(Made {
            epoch,
            state,
            files: changed,
            date,
        }))
    }
}

/// What each commit draws anew.
pub(super) struct Drawn {
    /// Two salts, and the random field of an ID. The rest is spare, so that
    /// every commit draws the same.
    random: [u8; 96],
    pub date: Option<Date>,
}

impl Drawn {
    pub fn draw<W: World>(disk: &mut Disk<'_, W>) -> Result<Self, Stop> {
        let mut random = [0; 96];
        let now = disk.look()?;
        let until = disk.turn.call(now, SMALL_LIMIT);
        if disk.w.generate(&mut random, until).is_err() {
            return Err(SetError::NotNow(WaitsFor::ENTROPY).into());
        }
        let now = disk.look()?;
        let until = disk.turn.call(now, SMALL_LIMIT);
        let date = disk.w.date(until);
        Ok(Self { random, date })
    }

    /// Writes an entry of the log. It is about this epoch, or was made while
    /// it was the newest. `erased` is the row of a segment that goes in the
    /// same commit.
    pub fn log<W: World>(
        &self,
        disk: &mut Disk<'_, W>,
        state: &mut State,
        (what, who): (&What<'_>, &Who<'_>),
        epoch: u64,
        erased: Option<u8>,
        share: Share,
    ) -> Result<Point, Trouble> {
        let encoded = (
            encode(MINOR, |w, cx| what.encode(w, cx)),
            encode(MINOR, |w, cx| who.encode(w, cx)),
            kind_of(what),
        );
        let (Ok(what), Ok(who), Some(kind)) = encoded else {
            return Err(Trouble::Damaged("an entry for the log"));
        };
        let mut random = self.random.chunks(16);
        let mut salt = || padded(random.next().unwrap_or_default());
        let entry = NewEntry {
            kind,
            what: &what,
            who: &who,
            salts: (salt(), salt()),
            random: padded(&salt()),
            epoch,
            date: self.date,
            erased,
        };
        disk.append(state, &entry, share)
    }
}

/// `apply` refuses nothing that the checks let pass, but for the files'
/// trouble.
fn unexpected(e: Error<Trouble>) -> Trouble {
    match e {
        Error::Store(e) => e,
        _ => Trouble::Damaged("the tree"),
    }
}

pub(super) fn who<'a>(caller: &Caller<'a>, actor: Option<ObjectId>, date: Option<Date>) -> Who<'a> {
    Who {
        label: Str::from(caller.label),
        role: logged::Role(caller.role.0),
        actor: actor.map(|id| id.octets()),
        at: date.map(|d| LoggedDate {
            seconds: d.seconds(),
            nanos: d.nanos(),
        }),
        unknown_: Default::default(),
    }
}

/// A value's octets.
pub(super) fn encode(
    minor: u16,
    value: impl Fn(&mut Wire<'_>, &EncodeCx) -> Result<(), EncodeError>,
) -> Result<Vec<u8>, EncodeError> {
    let cx = EncodeCx::at(minor);
    let mut measured = Wire::measure();
    value(&mut measured, &cx)?;
    let mut out = vec![0; measured.len()];
    value(&mut Wire::new(&mut out), &cx)?;
    Ok(out)
}
