// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! One set of changes, which makes one epoch or nothing.

use alloc::{boxed::Box, vec, vec::Vec};

use aspis_interfaces::aspis::{
    audit::v1::{
        MINOR,
        types::{ChangeSet, What, Who, u1 as logged, u2::Date as LoggedDate},
    },
    authz::v1::{methods::submit, types::Change},
};
use aspis_object_id::ObjectId;
use aspis_tree::{
    Error, Key,
    root::{Contents, Date, RootBody, TreeKey},
};
use idl_rt::{
    view::{Bytes, Seq, Str},
    wire::{EncodeCx, EncodeError, Writer as Wire},
};

use super::{Authz, Phase};
use crate::{
    disk::{NewEntry, NewNodes, Trouble},
    error::{SetError, WaitsFor, Why},
    limits::*,
    log::kind_of,
    octets::padded,
    rules::{Allowed, Check, Stop, changes},
    scheme::Scheme,
    set::{Caller, Set, Writer},
    state::{Extent, PUBLIC_FILES, Realm, State},
    world::{File, World},
};

/// What the realm's first set is made under. **Whoever makes one has checked
/// all of it:** that the certificate is the root's for this key and this
/// realm, that the CRL doesn't revoke it, and that the key service holds the
/// key. Checking is step 3's of C30a (`found`).
#[derive(Clone, Debug)]
pub struct Trust {
    /// The realm.
    pub realm: ObjectId,
    /// The certified key, with the generation that its certificate names.
    pub key: TreeKey,
    /// SHA3-256 of the certificate.
    pub certificate: [u8; 32],
    /// The number of the CRL.
    pub crl_number: u64,
}

/// What a set is for.
enum Purpose<'a> {
    /// The next epoch, under the same key.
    Next,
    /// Epoch 1.
    First(&'a Trust),
}

/// What was written and not yet committed.
struct Made {
    epoch: u64,
    state: Box<State>,
    files: [File; 5],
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
        let cutting = Set::is_cutting(&request.changes);
        let now = self.w.now();
        if !self.rates.take(caller.client, cutting, now) {
            return Err(SetError::NotNow(WaitsFor::RATE));
        }
        let kept = if cutting {
            (0, 0)
        } else {
            (NODES_KEPT, UNITS_KEPT)
        };
        let done = self.make(turn, caller, &set, writer, kept, &Purpose::Next);
        if matches!(done, Err(SetError::NotNow(_))) {
            let now = self.w.now();
            self.rates.give_back(caller.client, cutting, now);
        }
        done
    }

    /// The realm's first set, epoch 1, under trust that was checked. Only
    /// `found` calls it, which step 3 of C30a adds, and until then the tests.
    pub fn begin(
        &mut self,
        caller: &Caller<'_>,
        trust: &Trust,
        changes: &Seq<'_, Change<'_>>,
        records: &[u8],
        actor: Option<[u8; 32]>,
    ) -> Result<u64, SetError> {
        let turn = self.turn();
        match self.phase {
            Phase::NoRealm => {}
            Phase::Serving | Phase::Unsigned | Phase::Restored => return Err(SetError::Sealed),
            Phase::Starting => return Err(SetError::NotNow(WaitsFor::START)),
            Phase::Unknown | Phase::Damaged => return Err(SetError::NotNow(WaitsFor::PERSON)),
        }
        let writer = Writer::Ceremony;
        let set = Set::parse(changes, records, Some(1), actor, writer, &trust.realm)?;
        if set.at(&Key::Realm.path()).is_none() {
            return Err(SetError::Invalid {
                why: Why::REALM_RECORD,
                index: None,
            });
        }
        let purpose = Purpose::First(trust);
        let (epoch, _) = self.make(turn, caller, &set, writer, (0, 0), &purpose)?;
        Ok(epoch)
    }

    /// Whether the phase is one in which sets are taken.
    fn may_take_sets(&self) -> Result<(), SetError> {
        Err(SetError::NotNow(match self.phase {
            Phase::Serving => return Ok(()),
            Phase::Starting => WaitsFor::START,
            Phase::NoRealm => WaitsFor::REALM,
            Phase::Unsigned => WaitsFor::SIGNATURE,
            Phase::Restored => WaitsFor::NEW_KEY,
            Phase::Unknown | Phase::Damaged => WaitsFor::PERSON,
        }))
    }

    /// Checks, writes, commits and signs a set whose form is right. `kept`
    /// slots of nodes and units of records stay free.
    fn make(
        &mut self,
        turn: Turn,
        caller: &Caller<'_>,
        set: &Set<'_>,
        writer: Writer,
        kept: (u32, u32),
        purpose: &Purpose<'_>,
    ) -> Result<(u64, bool), SetError> {
        self.revert(turn).map_err(|e| self.refused(e))?;
        let sizes = self.sizes.clone();
        let made = match self.write(turn, caller, set, writer, kept, purpose) {
            Ok(Some(made)) => made,
            Ok(None) => return Ok((self.state().map_or(0, State::epoch), false)),
            Err(stop) => {
                // What was written goes with the next turn's revert.
                self.sizes = sizes;
                return Err(match stop {
                    Stop::Refused(e) => e,
                    Stop::Trouble(e) => self.refused(e),
                });
            }
        };
        // No commit begins after the first part, so none ends too late. And
        // nothing follows a page that came at the last moment.
        let now = self.w.now();
        let committed = if turn.is_late(now) {
            Err(SetError::NotNow(WaitsFor::TIME))
        } else {
            self.commit(&made.files, now.after(STORAGE_LIMIT))
        };
        if let Err(e) = committed {
            self.sizes = sizes;
            return Err(e);
        }
        // The epoch exists. From here on no page is touched.
        let was = self.state().map_or(0, State::epoch);
        if let Some(signed) = &mut self.signed
            && signed.body.epoch().get() != was
        {
            // The slots that the epoch between freed may be used again now.
            signed.whole = false;
        }
        self.state = Some(made.state);
        if let Purpose::First(trust) = purpose {
            self.key = Some(trust.key.clone());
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

    /// Steps 2 to 4 of a set: random octets, the checks, and everything that
    /// is written. `None` if the set changes nothing.
    fn write(
        &mut self,
        turn: Turn,
        caller: &Caller<'_>,
        set: &Set<'_>,
        writer: Writer,
        (nodes_kept, units_kept): (u32, u32),
        purpose: &Purpose<'_>,
    ) -> Result<Option<Made>, Stop> {
        const NO_STATE: Stop = Stop::Refused(SetError::NotNow(WaitsFor::START));
        let old = self.state.take().ok_or(NO_STATE)?;
        let result = self.write_after(
            turn,
            caller,
            set,
            writer,
            (nodes_kept, units_kept),
            purpose,
            &old,
        );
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
        (nodes_kept, units_kept): (u32, u32),
        purpose: &Purpose<'_>,
        old: &State,
    ) -> Result<Option<Made>, Stop> {
        let (realm, top, epoch) = match (purpose, &old.realm) {
            (Purpose::First(trust), None) => (trust.realm, None, 1),
            (Purpose::Next, Some(realm)) => {
                let next = realm.body.epoch().checked_add(1);
                let next = next.ok_or(Trouble::Full)?;
                (realm.id, realm.top, next.get())
            }
            _ => return Err(SetError::Sealed.into()),
        };
        let mut disk = self.disk(turn);
        // 2: two salts, and the random field of an ID. The rest is for step
        // 3's upkeep, so that a set always draws the same.
        let mut random = [0; 96];
        let until = turn.call(disk.look()?, SMALL_LIMIT);
        if disk.w.generate(&mut random, until).is_err() {
            return Err(SetError::NotNow(WaitsFor::ENTROPY).into());
        }
        let until = turn.call(disk.look()?, SMALL_LIMIT);
        let date = disk.w.date(until);
        // 3.
        let check = Check::new(&mut disk, top, set, writer, realm, epoch);
        let Allowed {
            old: replaced,
            idle,
        } = check.run()?;
        if idle && matches!(purpose, Purpose::Next) {
            return Ok(None);
        }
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
        let places = disk.place_records(&mut state.records, &lens, units_kept)?;
        for (place, octets) in places.iter().zip(&records) {
            let at = u64::from(*place) * u64::from(UNIT);
            disk.put(File::Records, at, octets)?;
        }
        let mut nodes = NewNodes::new(&mut disk, &mut state.nodes, nodes_kept);
        let top = aspis_tree::apply(&mut nodes, top, epoch, &changes(set, &places))
            .map_err(unexpected)?;
        let detached = nodes.finish()?;
        if state.sweeps.len() + detached.len() > SWEEPS {
            return Err(SetError::NotNow(WaitsFor::SWEEPS).into());
        }
        state.sweeps.extend(detached);
        // The old records' units are free for a later set, like the nodes'
        // slots: the new ones have their places already.
        for record in replaced.iter().flatten() {
            let first = u32::try_from(record.at.0).unwrap_or(UNITS);
            for unit in first..first.saturating_add(crate::disk::units(record.len)) {
                if !state.records.set(unit, false) {
                    return Err(Trouble::Damaged("a free unit in use").into());
                }
            }
        }
        let logged = set.logged();
        let what = What::ChangeSet(ChangeSet {
            epoch,
            changes: Seq::from(&logged[..]),
            records: Bytes::from(set.records),
            unknown_: Default::default(),
        });
        let who = who(caller, set.actor, date);
        let encoded = (
            encode(MINOR, |w, cx| what.encode(w, cx)),
            encode(MINOR, |w, cx| who.encode(w, cx)),
            kind_of(&what),
        );
        let (Ok(what), Ok(who), Some(kind)) = encoded else {
            return Err(Trouble::Damaged("an entry for the log").into());
        };
        let mut random = random.chunks(16);
        let mut salt = || padded(random.next().unwrap_or_default());
        let entry = NewEntry {
            kind,
            what: &what,
            who: &who,
            salts: (salt(), salt()),
            random: padded(&salt()),
            epoch,
            date,
        };
        let newest = disk.append(&mut state, &entry)?;
        let contents = Contents {
            tree: aspis_tree::root(top),
            audit: newest.hash,
            issued: date,
        };
        let realm = match (purpose, &old.realm) {
            (Purpose::Next, Some(realm)) => {
                let signed = self.signed.as_ref().filter(|s| s.body == realm.body);
                let body = signed
                    .zip(self.key.as_ref())
                    .and_then(|(signed, key)| S::next(&signed.verified, key, contents).ok())
                    .ok_or(SetError::NotNow(WaitsFor::SIGNATURE))?;
                Realm {
                    top,
                    body,
                    body_link: newest.number,
                    newest,
                    ..*realm
                }
            }
            (Purpose::First(trust), _) => Realm {
                restored: false,
                id: trust.realm,
                crl_number: trust.crl_number,
                certificate: trust.certificate,
                top,
                body: RootBody::first(trust.realm, &trust.key, contents),
                body_link: newest.number,
                newest,
                folded: crate::state::Point::NONE,
                files: [Extent::default(); PUBLIC_FILES],
            },
            _ => return Err(SetError::Sealed.into()),
        };
        state.realm = Some(realm);
        let Some((row, _)) = state.current() else {
            return Err(Trouble::Damaged("the log").into());
        };
        let mut disk = self.disk(turn);
        for (page, octets) in state.pages(Some(old)) {
            disk.put(File::State, page * PAGE as u64, &octets[..])?;
        }
        Ok(Some(Made {
            epoch,
            state,
            files: [
                File::State,
                File::Nodes,
                File::Records,
                File::Links,
                File::Segment(row),
            ],
        }))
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

fn who<'a>(caller: &Caller<'a>, actor: Option<ObjectId>, date: Option<Date>) -> Who<'a> {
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
