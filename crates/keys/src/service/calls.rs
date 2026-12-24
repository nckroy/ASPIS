// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The methods of `aspis.keys` and `aspis.keys.manage`.

use alloc::{boxed::Box, vec::Vec};

use aspis_crypto::{Zeroizing, aead, composite};
use aspis_interfaces::aspis::keys::manage::v1::types;
use aspis_object_id::ObjectId;
use aspis_x509::{RealmDomain, Serial, UnixTime, Validity, time::life};

use super::{
    KeyState, Keys, Phase, Place, Trouble, WaitsFor,
    store::{Made, Then, open},
};
use crate::{
    Purpose, Row, Scheme, Slot,
    emergency::{Emergency, EmergencyDigest, EmergencyKey},
    row::About,
    scheme::{Signature, Statement},
    world::World,
};

/// Why there is no signature (`aspis.keys`'s errors).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum SignError {
    /// Not yet.
    NotNow(WaitsFor),
    /// The key waits for a person to confirm it.
    Locked,
    /// There is no such key, or none for the purpose.
    NoKey,
    /// Not in this boot.
    Stopped,
}

/// Why something wasn't done (`aspis.keys.manage`'s errors).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ManageError {
    /// Not yet.
    NotNow(WaitsFor),
    /// Not in this boot.
    Stopped,
    /// The purpose has this key.
    Exists(ObjectId),
    /// No key is ready, or there is no operational key yet.
    NoSpare,
    /// The key table is full.
    NoRoom,
    /// There is no such key.
    NoSuchKey,
    /// The key can't be opened.
    Damaged,
    /// The storage server didn't make the change.
    StorageOffline,
    /// Whether it did isn't known.
    Unfinished,
    /// The identity is certified for another realm.
    OtherRealm,
    /// It isn't a realm's domain name.
    BadRealm,
    /// It isn't a date that a certificate can have.
    BadDate,
    /// No emergency public key of that digest is here.
    NoEmergency,
    /// It isn't an emergency public key.
    BadKey,
    /// The node has another authority.
    OtherNode,
    /// A row holds a key of the realm.
    HasRealmKey,
    /// A row can't be read, so it may hold a key of the realm.
    UnreadableKey,
}

/// One of the node's operational keys.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Which {
    /// The one that signs.
    Operational,
    /// The one that is to take its place.
    Next,
}

impl Which {
    /// Its number on the wire.
    pub const fn number(self) -> types::Which {
        match self {
            Which::Operational => types::Which::OPERATIONAL,
            Which::Next => types::Which::NEXT,
        }
    }
}

impl From<Trouble> for SignError {
    fn from(trouble: Trouble) -> Self {
        match trouble {
            Trouble::NotNow(waits_for) => Self::NotNow(waits_for),
            Trouble::Stopped => Self::Stopped,
            Trouble::Offline | Trouble::Unfinished => Self::NotNow(WaitsFor::Storage),
        }
    }
}

impl From<Trouble> for ManageError {
    fn from(trouble: Trouble) -> Self {
        match trouble {
            Trouble::NotNow(waits_for) => Self::NotNow(waits_for),
            Trouble::Stopped => Self::Stopped,
            Trouble::Offline => Self::StorageOffline,
            Trouble::Unfinished => Self::Unfinished,
        }
    }
}

impl<W: World, S: Scheme> Keys<W, S> {
    /// Fails unless keys can be used and changed.
    pub(super) fn serving(&self) -> Result<(), Trouble> {
        match self.phase() {
            Phase::Serving => Ok(()),
            Phase::Deciding => Err(Trouble::NotNow(WaitsFor::Deciding)),
            Phase::Renewing => Err(Trouble::NotNow(WaitsFor::Renewing)),
            Phase::Stopping | Phase::Failed => Err(Trouble::Stopped),
        }
    }

    /// Fails unless something can be stored now.
    pub(super) fn may_change(&mut self) -> Result<(), Trouble> {
        self.serving()?;
        if self.world.now() < self.rest {
            return Err(Trouble::Offline);
        }
        self.watch()?;
        self.settle()?;
        // Until there is a table there is no key either.
        self.serving()
    }

    // ---- aspis.keys ------------------------------------------------------

    /// The key that a session for this purpose is of, for its bind. A locked
    /// key can be bound, so that the client learns that it is locked.
    pub fn bind(&self, purpose: Purpose) -> Result<ObjectId, SignError> {
        self.serving()?;
        self.live(purpose)
            .or_else(|| self.row_of(purpose, KeyState::Locked))
            .and_then(|row| self.places.get(row)?.about())
            .map(|about| about.key)
            .ok_or(SignError::NoKey)
    }

    /// `sign`. The order matters: a copy of this machine may be made at any
    /// moment, and only the entropy service notices.
    pub fn sign(
        &mut self,
        key: &ObjectId,
        digest: &[u8; composite::PREHASH_LEN],
    ) -> Result<Box<Signature>, SignError> {
        let signature = self.try_sign(key, digest);
        self.tell();
        signature
    }

    fn try_sign(
        &mut self,
        key: &ObjectId,
        digest: &[u8; composite::PREHASH_LEN],
    ) -> Result<Box<Signature>, SignError> {
        self.serving()?;
        let row = self.find(key).ok_or(SignError::NoKey)?;
        match self.state(row) {
            Some(KeyState::Live) => {}
            Some(KeyState::Locked) => return Err(SignError::Locked),
            _ => return Err(SignError::NoKey),
        }
        // The request makes the entropy service look for a new machine. Then
        // the eventcount says whether it found one.
        let mut random = Zeroizing::new([0; composite::RANDOMNESS_LEN]);
        self.fresh(&mut random[..], false, &[32, 32, 48])?;
        let Some(Place::Key(entry)) = self.places.get(row) else {
            return Err(SignError::NoKey);
        };
        // Its end was asked for, and nobody knows whether it was stored.
        let open = entry
            .key
            .as_ref()
            .ok_or(SignError::NotNow(WaitsFor::Storage))?;
        let context = entry.row.about().purpose.context();
        let signature =
            S::sign(open, digest, context, &random).ok_or(SignError::NotNow(WaitsFor::Entropy))?;
        // Before the answer leaves, once more.
        if self.watch()? {
            return Err(SignError::NotNow(WaitsFor::Reseed));
        }
        Ok(signature)
    }

    /// Fails if the service has stopped. It has forgotten its keys then, and
    /// they aren't gone.
    fn not_stopped(&self) -> Result<(), SignError> {
        match self.phase() {
            Phase::Stopping | Phase::Failed => Err(SignError::Stopped),
            _ => Ok(()),
        }
    }

    /// `public_key`.
    pub fn public_key(&self, key: &ObjectId) -> Result<&[u8], SignError> {
        self.not_stopped()?;
        let place = self.find(key).and_then(|row| self.places.get(row));
        match place {
            Some(Place::Key(entry)) => Ok(entry.row.public_key()),
            _ => Err(SignError::NoKey),
        }
    }

    /// `info`: what the key's row says, and whether it can be used.
    pub fn info(&self, key: &ObjectId) -> Result<(About, KeyState), SignError> {
        self.not_stopped()?;
        let row = self.find(key).ok_or(SignError::NoKey)?;
        let about = self.places.get(row).and_then(Place::about);
        about.cloned().zip(self.state(row)).ok_or(SignError::NoKey)
    }

    // ---- aspis.keys.manage -----------------------------------------------

    /// `public_key` of `aspis.keys.manage`: the public key of `key`, or of
    /// the genesis key without one. It needs no session for the key's
    /// purpose, and signs nothing.
    pub fn public_key_of(&self, key: Option<&ObjectId>) -> Result<&[u8], ManageError> {
        // Before that the table isn't read, and a key would seem to be gone.
        self.serving()?;
        let Some(key) = key else {
            let slot = self.identity().ok_or(ManageError::Stopped)?;
            return Ok(slot.public_key());
        };
        self.public_key(key).map_err(|e| match e {
            SignError::Stopped => ManageError::Stopped,
            _ => ManageError::NoSuchKey,
        })
    }

    /// `create`.
    pub fn create(&mut self, purpose: Purpose) -> Result<ObjectId, ManageError> {
        let made = self.try_create(purpose);
        self.tell();
        made
    }

    fn try_create(&mut self, purpose: Purpose) -> Result<ObjectId, ManageError> {
        self.may_change()?;
        if let Ok(key) = self.bind(purpose) {
            return Err(ManageError::Exists(key));
        }
        if self.spare.is_none() || self.table.is_none() {
            return Err(ManageError::NoSpare);
        }
        match self.make_key(purpose, false)? {
            Made::Key(key) => {
                // The next spare isn't waited for.
                self.due = self.rest;
                Ok(key)
            }
            Made::NoSpare => Err(ManageError::NoSpare),
            Made::NoRoom => Err(ManageError::NoRoom),
        }
    }

    /// `destroy`. When it has succeeded, neither of the slot's copies has the
    /// key's wrapping key.
    pub fn destroy(&mut self, key: &ObjectId) -> Result<(), ManageError> {
        let destroyed = self.try_destroy(key);
        self.tell();
        destroyed
    }

    fn try_destroy(&mut self, key: &ObjectId) -> Result<(), ManageError> {
        self.may_change()?;
        let row = self.find(key).ok_or(ManageError::NoSuchKey)?;
        Ok(self.end_key(row)?)
    }

    /// `destroy_row`: the same for a row whose state is `damaged`, by its
    /// number, since such a row may not say which key it has.
    pub fn destroy_row(&mut self, row: u8) -> Result<(), ManageError> {
        let destroyed = self.try_destroy_row(row.into());
        self.tell();
        destroyed
    }

    fn try_destroy_row(&mut self, row: usize) -> Result<(), ManageError> {
        self.may_change()?;
        if self.state(row) != Some(KeyState::Damaged) {
            return Err(ManageError::NoSuchKey);
        }
        Ok(self.end_key(row)?)
    }

    /// Takes a row's wrapping key out of the slot, then clears the row.
    pub(super) fn end_key(&mut self, row: usize) -> Result<(), Trouble> {
        let mut new = self.edited()?;
        new.wrapping_keys.set(row, None);
        if new.next.map(usize::from) == Some(row) {
            new.next = None;
        }
        // From here on it doesn't sign.
        let open = match self.places.get_mut(row) {
            Some(Place::Key(entry)) => entry.key.take(),
            _ => None,
        };
        if let Err(e) = self.change_slot(new, Then::Destroyed(row)) {
            if e == Trouble::Offline
                && let Some(Place::Key(entry)) = self.places.get_mut(row)
            {
                entry.key = open;
            }
            return Err(e);
        }
        // The key is gone. What is left of its row is cleared now, or later.
        self.ended(row);
        let _ = self.clear_row(row);
        self.due = self.rest;
        Ok(())
    }

    /// `confirm`: writes the row again, for the present identity.
    pub fn confirm(&mut self, key: &ObjectId) -> Result<(), ManageError> {
        let confirmed = self.try_confirm(key);
        self.tell();
        confirmed
    }

    fn try_confirm(&mut self, key: &ObjectId) -> Result<(), ManageError> {
        self.may_change()?;
        let row = self.find(key).ok_or(ManageError::NoSuchKey)?;
        match self.state(row) {
            Some(KeyState::Live) => return Ok(()),
            Some(KeyState::Locked) => {}
            Some(KeyState::Damaged) => return Err(ManageError::Damaged),
            _ => return Err(ManageError::NoSuchKey),
        }
        // Its row could be read again only after another key was made.
        let purpose = self.places.get(row).and_then(Place::about);
        if let Some(at) = purpose.and_then(|a| self.live(a.purpose))
            && let Some(live) = self.places.get(at).and_then(Place::about)
        {
            return Err(ManageError::Exists(live.key));
        }
        let mut nonce = [0; aead::NONCE_LEN];
        self.fresh(&mut nonce, false, &[aead::NONCE_LEN])?;
        let slot = self.slot.as_ref().ok_or(ManageError::Stopped)?;
        let wrapping_key = slot.wrapping_keys.get(row);
        let (Some(wrapping_key), Some(Place::Key(entry))) = (wrapping_key, self.places.get(row))
        else {
            return Err(ManageError::NoSuchKey);
        };
        let old = &entry.row;
        let about = About {
            incarnation: slot.incarnation,
            ..old.about().clone()
        };
        let open = open::<S>(old, wrapping_key);
        let new = old.private_key(wrapping_key).ok().and_then(|private| {
            Row::seal_octets(about, &private, old.public_key(), wrapping_key, &nonce)
        });
        let (Some(open), Some(new)) = (open, new) else {
            let old = Box::new(old.clone());
            if let Some(place) = self.places.get_mut(row) {
                *place = Place::Damaged(Some(old));
            }
            return Err(ManageError::Damaged);
        };
        Ok(self.write_key(row, new, Some(open))?)
    }

    /// `certify_node`: the genesis key's certificate for the operational key,
    /// or for the next one, in DER, for 7 days from a minute before `at`, which is in seconds since
    /// 1970. It opens the genesis key, so it waits while a root key is there.
    ///
    /// With `emergency`, the slot also gets the emergency public key of that
    /// digest, in the same write as the realm. **It must be here already:** in
    /// the slot for this realm, or left by the root key's session that ended
    /// last. Without it, the slot keeps the key that it has for this realm. A
    /// key that a former identity had for another realm never stays.
    pub fn certify_node(
        &mut self,
        realm: &str,
        at: i64,
        emergency: Option<&EmergencyDigest>,
        which: Which,
    ) -> Result<Vec<u8>, ManageError> {
        let certificate = self.try_certify(realm, at, emergency, which);
        self.tell();
        certificate
    }

    fn try_certify(
        &mut self,
        realm: &str,
        at: i64,
        emergency: Option<&EmergencyDigest>,
        which: Which,
    ) -> Result<Vec<u8>, ManageError> {
        self.serving()?;
        if self.has_root_key() {
            return Err(ManageError::NotNow(WaitsFor::RootKey));
        }
        let realm = RealmDomain::parse(realm).map_err(|_| ManageError::BadRealm)?;
        let at = UnixTime::new(at).map_err(|_| ManageError::BadDate)?;
        let validity = Validity::issued(at, life::NODE).map_err(|_| ManageError::BadDate)?;
        let bound = self.to_store(&realm, emergency)?.is_none();
        self.row_that(which).ok_or(match which {
            Which::Operational => ManageError::NoSpare,
            Which::Next => ManageError::NoSuchKey,
        })?;
        let parts = [Serial::LEN, 32, 32, 48];
        let mut octets = Zeroizing::new([0; Serial::LEN + composite::RANDOMNESS_LEN]);
        if !bound {
            // Both are in the slot before the genesis key says the realm.
            self.may_change()?;
            self.fresh(&mut octets[..], false, &parts)?;
            // An earlier call that nobody answered for may have come through.
            if let Some(new) = self.to_store(&realm, emergency)? {
                self.change_slot(new, Then::Nothing)?;
            }
        }
        let certificate = self
            .fresh(&mut octets[..], false, &parts)
            .and_then(|()| self.certify(&realm, at, validity, which, &octets));
        match certificate {
            // Something was stored in this call, so it wasn't refused.
            Err(_) if !bound => Err(ManageError::Unfinished),
            other => Ok(other?),
        }
    }

    /// The slot with this realm, and the emergency key of this digest if one
    /// is given. None if the slot has them already.
    fn to_store(
        &self,
        realm: &RealmDomain,
        emergency: Option<&EmergencyDigest>,
    ) -> Result<Option<Box<Slot>>, ManageError> {
        let slot = self.slot.as_ref().ok_or(ManageError::Stopped)?;
        if slot.realm.as_ref().is_some_and(|first| first != realm) {
            return Err(ManageError::OtherRealm);
        }
        let is_it = |key: &&EmergencyKey| Some(key.digest()) == emergency;
        // A key of another realm's, which a former identity left, isn't this
        // one's: that realm's file opens what is encrypted to it.
        let stored = slot.emergency.as_ref().filter(|e| e.realm == *realm);
        let stored = stored.map(|e| &e.key);
        let key = if emergency.is_none() || stored.filter(is_it).is_some() {
            stored
        } else {
            // Another key of the same realm takes the stored one's place.
            let left = self.emergency.as_ref().filter(is_it);
            Some(left.ok_or(ManageError::NoEmergency)?)
        };
        let emergency = key.map(|key| Emergency {
            realm: realm.clone(),
            key: key.clone(),
        });
        if slot.realm.is_some() && emergency == slot.emergency {
            return Ok(None);
        }
        let mut new = self.edited()?;
        new.realm = Some(realm.clone());
        new.emergency = emergency;
        Ok(Some(new))
    }

    fn certify(
        &mut self,
        realm: &RealmDomain,
        at: UnixTime,
        validity: Validity,
        which: Which,
        octets: &[u8; Serial::LEN + composite::RANDOMNESS_LEN],
    ) -> Result<Vec<u8>, Trouble> {
        let slot = self.slot.as_ref().ok_or(Trouble::Stopped)?;
        let row = self.row_that(which).ok_or(Trouble::Stopped)?;
        let Some(Place::Key(entry)) = self.places.get(row) else {
            return Err(Trouble::Stopped);
        };
        // A key whose end was asked for isn't certified. A next key is never
        // open.
        if match which {
            Which::Operational => entry.key.is_none(),
            Which::Next => self.unsettled.is_some(),
        } {
            return Err(Trouble::NotNow(WaitsFor::Storage));
        }
        let (Some(serial), Some(random)) = (octets.first_chunk(), octets.last_chunk()) else {
            return Err(Trouble::Stopped);
        };
        let statement = Statement {
            realm,
            key: entry.row.public_key(),
            at,
            validity,
            serial,
        };
        // The genesis key is open for this alone.
        let certificate = S::open(slot.private_key(), slot.public_key())
            .and_then(|genesis| S::certify(&genesis, &statement, random))
            .ok_or(Trouble::NotNow(WaitsFor::Entropy))?;
        if self.watch()? {
            return Err(Trouble::NotNow(WaitsFor::Reseed));
        }
        Ok(certificate)
    }
}
