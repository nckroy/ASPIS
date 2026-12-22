// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What the ceremony brings: the realm's first set, a new key for the tree,
//! and a newer CRL. Each checks all that the root signed, and is then a set
//! of changes like any other (`set.rs`).

use alloc::{boxed::Box, vec::Vec};

use aspis_interfaces::aspis::{
    authz::v1::{
        methods::{found, replace_key, set_crl},
        types::{Change, Role},
    },
    tree::v1::types::FileKind,
};
use aspis_object_id::ObjectId;
use aspis_tree::{Key, hash::key_id};
use aspis_x509::EnterpriseNumber;
use idl_rt::view::Seq;

use super::{
    Authz, Phase,
    set::{Accepted, Purpose},
    start::invalid_call,
};
use crate::{
    disk::{Trouble, settings},
    error::{SetError, WaitsFor, Why},
    limits::*,
    rules::Stop,
    scheme::Scheme,
    set::{Asked, Caller, Set, Writer, invalid},
    state::{PUBLIC_FILES, Realm, State},
    trust::{Flaw, Paper, Papers, Proven, Refusal, Settings, When},
    world::World,
};

/// The genesis' files, by their kind less 1: each one's place in the call,
/// and its octets.
type Files<'a> = [Option<(usize, &'a [u8])>; PUBLIC_FILES];

const ROOT: u8 = FileKind::ROOT_CERTIFICATE.0;
const TREE: u8 = FileKind::TREE_CERTIFICATE.0;
const LIST: u8 = FileKind::CRL.0;

fn by_kind<'a>(files: &Files<'a>, kind: u8) -> Option<(usize, &'a [u8])> {
    files.get(usize::from(kind).checked_sub(1)?).copied()?
}

/// Splits the octets into the files.
fn split<'a>(request: &'a found::Request<'_>) -> Result<Files<'a>, SetError> {
    let mut files: Files<'a> = [None; PUBLIC_FILES];
    let mut rest: &[u8] = &request.octets;
    for (i, file) in request.files.iter().enumerate() {
        let (len, kind) = (file.length as usize, file.kind.0);
        let place = usize::from(kind).checked_sub(1);
        let place = place.and_then(|p| files.get_mut(p));
        let place = place
            .filter(|p| p.is_none())
            .ok_or(invalid(Why::FILES, i))?;
        let (octets, later) = rest
            .split_at_checked(len)
            .filter(|_| len != 0 && len <= public_room(kind) as usize)
            .ok_or(invalid(Why::LENGTH, i))?;
        rest = later;
        *place = Some((i, octets));
    }
    if !rest.is_empty() {
        return Err(invalid_call(Why::LENGTH));
    }
    Ok(files)
}

impl<W: World, S: Scheme> Authz<W, S> {
    /// `found`: the realm, whole, as epoch 1. It works in
    /// [`Phase::NoRealm`] alone.
    pub fn found(
        &mut self,
        caller: &Caller<'_>,
        request: &found::Request<'_>,
    ) -> Result<u64, SetError> {
        let turn = self.turn();
        if !caller.has(Role::CEREMONY) {
            return Err(SetError::NotYours);
        }
        match self.phase {
            Phase::NoRealm => {}
            Phase::Serving | Phase::Unsigned | Phase::Restored => return Err(SetError::Sealed),
            Phase::Starting => return Err(SetError::NotNow(WaitsFor::START)),
            Phase::Unknown | Phase::Damaged => return Err(SetError::NotNow(WaitsFor::PERSON)),
        }
        let number = self.number.ok_or(invalid_call(Why::NO_NUMBER))?;
        let files = split(request)?;
        let of = |kind| by_kind(&files, kind).ok_or(invalid_call(Why::FILES));
        let (root, tree, crl) = (of(ROOT)?, of(TREE)?, of(LIST)?);
        let realm = ObjectId::from_octets(request.realm);
        let writer = Writer::Ceremony;
        let set = Set::parse(
            &request.changes,
            &request.records,
            Some(1),
            request.actor,
            writer,
            &realm,
        )?;
        // There is nothing yet that could be changed or taken away.
        let old = |c: &Asked<'_>| !matches!(c, Asked::Put { was: None, .. });
        if let Some(i) = set.changes.iter().position(old) {
            return Err(invalid(Why::GENESIS, i));
        }
        let record = match set.at(&Key::Realm.path()) {
            Some((_, Asked::Put { octets, .. })) => settings(octets),
            _ => None,
        };
        let Settings { domain, .. } = record.ok_or(invalid_call(Why::REALM_RECORD))?;
        let papers = Papers {
            root: root.1,
            tree: tree.1,
            crl: crl.1,
        };
        let new = (true, true);
        let proven = self.check_papers(turn, &papers, &domain, number, new, |paper| {
            let (place, _) = match paper {
                Paper::Root => root,
                Paper::Tree => tree,
                Paper::Crl => crl,
            };
            // At most 8 files.
            Some(place as u16)
        })?;
        self.has_the_key(turn, &proven)?;
        let kinds = (1..).zip(&files);
        let files = kinds.filter_map(|(kind, f)| f.map(|(_, octets)| (kind, octets)));
        let accepted = Accepted {
            proven,
            files: files.collect(),
        };
        let purpose = Purpose::First(realm, &accepted);
        self.make(turn, caller, &set, writer, &Room::ROOT, &purpose)
            .map(|(epoch, _)| epoch)
    }

    /// `replace_key`: the next epoch, under a key of a higher generation, with
    /// changes of any tree. **It is the only way on after a restore.**
    pub fn replace_key(
        &mut self,
        caller: &Caller<'_>,
        request: &replace_key::Request<'_>,
    ) -> Result<u64, SetError> {
        let turn = self.turn();
        if !caller.has(Role::CEREMONY) {
            return Err(SetError::NotYours);
        }
        // An epoch that waits for its signature doesn't stop a new key: the
        // old one may be gone.
        if !matches!(self.phase, Phase::Unsigned | Phase::Restored) {
            self.may_take_sets()?;
        }
        let number = self.number.ok_or(invalid_call(Why::NO_NUMBER))?;
        let (certificate, crl): (&[u8], &[u8]) = (&request.certificate, &request.crl);
        self.with_papers(turn, |s, realm, settings, kept| {
            let writer = Writer::Ceremony;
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
            let papers = Papers {
                root: &kept.root,
                tree: certificate,
                crl,
            };
            let new_crl = crl != kept.crl;
            let new = (certificate != kept.tree, new_crl);
            let proven = s.check_papers(turn, &papers, &settings.domain, number, new, |_| None)?;
            if proven.key.generation() <= realm.body.generation()
                || proven.crl_number < realm.crl_number
            {
                return Err(invalid_call(Why::NOT_NEWER));
            }
            if new_crl && proven.crl_number == realm.crl_number {
                return Err(invalid_call(Why::CRL));
            }
            s.has_the_key(turn, &proven)?;
            let mut files = Vec::from([(TREE, certificate)]);
            if new_crl {
                files.push((LIST, crl));
            }
            let accepted = Accepted { proven, files };
            let purpose = Purpose::NewKey(&accepted);
            s.make(turn, caller, &set, writer, &Room::ROOT, &purpose)
                .map(|(epoch, _)| epoch)
        })
    }

    /// `set_crl`: the next epoch, with a CRL of a higher number.
    pub fn set_crl(
        &mut self,
        caller: &Caller<'_>,
        request: &set_crl::Request<'_>,
    ) -> Result<u64, SetError> {
        let turn = self.turn();
        if !caller.has(Role::CEREMONY) {
            return Err(SetError::NotYours);
        }
        self.may_take_sets()?;
        let number = self.number.ok_or(invalid_call(Why::NO_NUMBER))?;
        let crl: &[u8] = &request.crl;
        self.with_papers(turn, |s, realm, settings, kept| {
            let papers = Papers {
                root: &kept.root,
                tree: &kept.tree,
                crl,
            };
            let new = (false, true);
            let proven = s.check_papers(turn, &papers, &settings.domain, number, new, |_| None)?;
            if proven.crl_number <= realm.crl_number {
                return Err(invalid_call(Why::NOT_NEWER));
            }
            let writer = Writer::Ceremony;
            let nothing: Seq<'_, Change<'_>> = Seq::default();
            let set = Set::parse(&nothing, &[], None, None, writer, &realm.id)?;
            let accepted = Accepted {
                proven,
                files: Vec::from([(LIST, crl)]),
            };
            let purpose = Purpose::NewCrl(&accepted);
            s.make(turn, caller, &set, writer, &Room::ROOT, &purpose)
                .map(|(epoch, _)| epoch)
        })
    }

    /// Reads what was accepted before, and then goes on with it.
    fn with_papers<T>(
        &mut self,
        turn: Turn,
        then: impl FnOnce(&mut Self, &Realm, &Settings, &Kept) -> Result<T, SetError>,
    ) -> Result<T, SetError> {
        self.revert(turn).map_err(|e| self.refused(e))?;
        let state = self.state.take();
        let read = self.read_papers(turn, state.as_deref());
        self.state = state;
        let (realm, settings, kept) = read.map_err(|e| match e {
            Stop::Refused(e) => e,
            Stop::Trouble(e) => self.refused(e),
        })?;
        then(self, &realm, &settings, &kept)
    }

    fn read_papers(
        &mut self,
        turn: Turn,
        state: Option<&State>,
    ) -> Result<(Realm, Settings, Box<Kept>), Stop> {
        const WHERE: Trouble = Trouble::Damaged("the public files");
        let realm = state
            .and_then(|s| s.realm)
            .ok_or(SetError::NotNow(WaitsFor::START))?;
        let mut disk = self.disk(turn);
        let settings = disk.settings(&realm)?;
        let mut file = |kind| disk.public(&realm, kind)?.ok_or(WHERE);
        let kept = Box::new(Kept {
            root: file(ROOT)?,
            tree: file(TREE)?,
            crl: file(LIST)?,
        });
        Ok((realm, settings, kept))
    }

    /// Checks what the root signed. `new` says of the certificate and of the
    /// CRL whether they are ones that weren't accepted before, and `place`
    /// where each paper is in the call.
    fn check_papers(
        &mut self,
        turn: Turn,
        papers: &Papers<'_>,
        domain: &str,
        number: EnterpriseNumber,
        (new_certificate, new_crl): (bool, bool),
        place: impl FnOnce(Paper) -> Option<u16>,
    ) -> Result<Proven, SetError> {
        let mut disk = self.disk(turn);
        let date = match disk.look() {
            Ok(now) => disk.w.date(turn.call(now, SMALL_LIMIT)),
            Err(e) => return Err(self.refused(e)),
        };
        let when = When {
            new_certificate,
            new_crl,
            date,
        };
        let mut tried = core::mem::take(&mut self.tried);
        let mut disk = self.disk(turn);
        let look = || disk.look().map(|_| ());
        let done = tried.prove(papers, domain, number, when, look);
        self.tried = tried;
        done.map_err(|e| match e {
            Refusal::Flaw(Flaw(why, paper)) => SetError::Invalid {
                why,
                index: place(paper),
            },
            Refusal::Stopped(e) => self.refused(e),
        })
    }

    /// Whether the key service holds the certified key. Another key could
    /// sign nothing that anybody takes.
    fn has_the_key(&mut self, turn: Turn, proven: &Proven) -> Result<(), SetError> {
        let now = match self.disk(turn).look() {
            Ok(now) => now,
            Err(e) => return Err(self.refused(e)),
        };
        let until = turn.call(now, KEY_LIMIT);
        let key = self.w.public_key(until);
        let key = key.map_err(|_| SetError::NotNow(WaitsFor::KEY))?;
        if key_id(&key) != *proven.key.id() {
            return Err(invalid_call(Why::OTHER_KEY));
        }
        Ok(())
    }
}

/// The files that were accepted before.
struct Kept {
    root: Vec<u8>,
    tree: Vec<u8>,
    crl: Vec<u8>,
}
