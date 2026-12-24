// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What `aspis.keys.manage` does for a node that asks its realm for a
//! certificate (ADR 0086, rules 10 and 11): the change of the operational
//! key, the realm's emergency key, and the end of the node's identity.

use alloc::boxed::Box;

use aspis_crypto::{Zeroizing, composite, hash};
use aspis_object_id::{ObjectId, Uuid};
use aspis_x509::RealmDomain;

use super::{
    KeyState, Keys, ManageError, Place, Problem, ROWS, Stage, Trouble, WaitsFor, Which,
    store::{Made, Then, open},
};
use crate::{
    Purpose, Row, Scheme,
    asking::{self, Asked, Asking},
    emergency::{Emergency, EmergencyKey},
    scheme::Signature,
    succession::{self, EarlierKey, Succession},
    world::{Note, World},
};

impl<W: World, S: Scheme> Keys<W, S> {
    /// The row of one of the two keys.
    pub(super) fn row_that(&self, which: Which) -> Option<usize> {
        self.row_of(
            Purpose::Operational,
            match which {
                Which::Operational => KeyState::Live,
                Which::Next => KeyState::Next,
            },
        )
    }

    /// Fails unless keys can be used, and another one opened: the root key is
    /// the fifth while it is there.
    fn may_open(&self) -> Result<(), Trouble> {
        self.serving()?;
        if self.has_root_key() {
            return Err(Trouble::NotNow(WaitsFor::RootKey));
        }
        Ok(())
    }

    /// `make_next`. If there is a next key, it returns that one's ID.
    pub fn make_next(&mut self) -> Result<ObjectId, ManageError> {
        let made = self.try_make_next();
        self.tell();
        made
    }

    fn try_make_next(&mut self) -> Result<ObjectId, ManageError> {
        self.may_open()?;
        self.may_change()?;
        if let Some(row) = self.row_that(Which::Next)
            && let Some(about) = self.places.get(row).and_then(Place::about)
        {
            return Ok(about.key);
        }
        if self.spare.is_none() || self.live(Purpose::Operational).is_none() {
            return Err(ManageError::NoSpare);
        }
        // The slot is about to name another row. **The one that it names now
        // would then look like the newer operational key,** once it can be
        // read again. So it ends first.
        if let Some(row) = self.slot.as_ref().and_then(|s| s.next).map(usize::from) {
            match self.state(row) {
                Some(KeyState::Damaged) => self.end_key(row)?,
                // A later version's row, which isn't ours to end.
                Some(KeyState::Unknown) => return Err(ManageError::NoRoom),
                _ => {}
            }
        }
        match self.make_key(Purpose::Operational, true)? {
            Made::Key(key) => {
                self.due = self.rest;
                Ok(key)
            }
            Made::NoSpare => Err(ManageError::NoSpare),
            Made::NoRoom => Err(ManageError::NoRoom),
        }
    }

    /// `request`: what one of the two keys signs for the CA on the node `ca`,
    /// a signing request and which CA that is for.
    pub fn request(&mut self, which: Which, ca: &Uuid) -> Result<Asked, ManageError> {
        let request = self.try_request(which, ca);
        self.tell();
        request
    }

    fn try_request(&mut self, which: Which, ca: &Uuid) -> Result<Asked, ManageError> {
        self.may_open()?;
        self.row_that(which).ok_or(ManageError::NoSuchKey)?;
        let random = [self.for_signature()?, self.for_signature()?];
        let row = self.row_that(which).ok_or(ManageError::NoSuchKey)?;
        let node = self.slot.as_ref().ok_or(ManageError::Stopped)?.authority();
        let public_key = self.row(row).ok_or(ManageError::NoSuchKey)?.public_key();
        let said = Asking::new(*ca, node, public_key).encode();
        let digest = hash::sha512(&said.ok_or(ManageError::NoSuchKey)?);
        let asked = self.with_key(row, |key| {
            let request = S::request(key, &random[0])?;
            let asking = S::sign(key, &digest, asking::CONTEXT, &random[1])?;
            Some(Asked {
                request,
                asking: *asking,
            })
        })?;
        self.may_answer()?;
        Ok(asked)
    }

    /// `succession`: what the node's earlier key says of its new one. It
    /// chooses both keys itself.
    pub fn succession(&mut self) -> Result<EarlierKey, ManageError> {
        let statement = self.try_succession();
        self.tell();
        statement
    }

    fn try_succession(&mut self) -> Result<EarlierKey, ManageError> {
        self.may_open()?;
        self.named().ok_or(ManageError::NoSuchKey)?;
        // Either key's end may have been asked for.
        if self.unsettled.is_some() {
            return Err(ManageError::NotNow(WaitsFor::Storage));
        }
        let random = self.for_signature()?;
        let (row, statement) = self.named().ok_or(ManageError::NoSuchKey)?;
        let statement = statement.encode().ok_or(ManageError::NoSuchKey)?;
        let digest = hash::sha512(&statement);
        let signature: Box<Signature> = self.with_key(row, |key| {
            S::sign(key, &digest, succession::CONTEXT, &random)
        })?;
        let public_key = self.row(row).ok_or(ManageError::NoSuchKey)?.public_key();
        let public_key = public_key.to_vec();
        self.may_answer()?;
        Ok(EarlierKey {
            statement,
            public_key,
            signature: signature.to_vec(),
        })
    }

    /// The row of the earlier key, and what it is to say.
    fn named(&self) -> Option<(usize, Succession)> {
        let operational = self.live(Purpose::Operational)?;
        let slot = self.slot.as_ref()?;
        let (earlier, new) = match self.row_that(Which::Next) {
            Some(next) => (operational, next),
            // The newest of the former identities'. There is one at most, but
            // for a short time after a new identity.
            None => {
                let former = (0..ROWS).filter(|n| self.state(*n) == Some(KeyState::Former));
                let newest = former.max_by_key(|n| self.row(*n).map(|r| r.about().incarnation))?;
                (newest, operational)
            }
        };
        // A node's ID for its operational key is of the authority that it had
        // when it made the key.
        let of = self.row(earlier)?.about().key.authority();
        if of != slot.authority() && !slot.former.contains(&of) {
            return None;
        }
        let realm = slot.realm.clone()?;
        let key = self.row(new)?.public_key();
        Some((earlier, Succession::new(realm, of, slot.authority(), key)))
    }

    /// The octets of a sound row.
    fn row(&self, row: usize) -> Option<&Row> {
        match self.places.get(row)? {
            Place::Key(entry) => Some(&entry.row),
            _ => None,
        }
    }

    /// Fresh octets for one signature.
    fn for_signature(&mut self) -> Result<Zeroizing<[u8; composite::RANDOMNESS_LEN]>, ManageError> {
        let mut random = Zeroizing::new([0; composite::RANDOMNESS_LEN]);
        self.fresh(&mut random[..], false, &[32, 32, 48])?;
        Ok(random)
    }

    /// Before a signature leaves: a copy of this machine may have been made
    /// since its random octets were drawn.
    fn may_answer(&mut self) -> Result<(), ManageError> {
        if self.watch()? {
            return Err(ManageError::NotNow(WaitsFor::Reseed));
        }
        Ok(())
    }

    /// Gives `sign` the key of a row. A key that isn't open is opened for
    /// this alone. One whose end was asked for signs nothing.
    fn with_key<T>(
        &self,
        row: usize,
        sign: impl FnOnce(&S::Key) -> Option<T>,
    ) -> Result<T, ManageError> {
        let Some(Place::Key(entry)) = self.places.get(row) else {
            return Err(ManageError::NoSuchKey);
        };
        let own;
        let key = match &entry.key {
            Some(key) => key,
            None if self.unsettled.is_some() || self.state(row) == Some(KeyState::Live) => {
                return Err(ManageError::NotNow(WaitsFor::Storage));
            }
            None => {
                let slot = self.slot.as_ref().ok_or(ManageError::Stopped)?;
                let wrapping_key = slot.wrapping_keys.get(row);
                own = wrapping_key
                    .and_then(|w| open::<S>(&entry.row, w))
                    .ok_or(ManageError::NoSuchKey)?;
                &own
            }
        };
        // It fails only for random octets that can't be used, or a fault in
        // the computation.
        sign(key).ok_or(ManageError::NotNow(WaitsFor::Entropy))
    }

    /// `switch_key`: the next key takes the operational one's place, in one
    /// write of the slot.
    pub fn switch_key(&mut self, key: &ObjectId) -> Result<(), ManageError> {
        let switched = self.try_switch(key);
        self.tell();
        switched
    }

    fn try_switch(&mut self, key: &ObjectId) -> Result<(), ManageError> {
        self.may_open()?;
        self.may_change()?;
        let row = self.find(key).ok_or(ManageError::NoSuchKey)?;
        let is_operational = self.row_that(Which::Operational) == Some(row);
        match self.state(row) {
            Some(KeyState::Next) => {}
            // An earlier call came through.
            Some(KeyState::Live) if is_operational => return Ok(()),
            Some(KeyState::Damaged) => return Err(ManageError::Damaged),
            _ => return Err(ManageError::NoSuchKey),
        }
        let mut new = self.edited()?;
        // From here on the old key doesn't sign. It is closed before the new
        // one is opened.
        let old = self.row_that(Which::Operational);
        if let Some(old) = old
            && let Some(Place::Key(entry)) = self.places.get_mut(old)
        {
            entry.key = None;
        }
        // The two halves of the new key were compared when it was made, and
        // once more here: a key that can't sign takes nobody's place.
        let opens = self.row(row).is_some_and(|held| {
            let wrapping_key = new.wrapping_keys.get(row);
            wrapping_key.is_some_and(|w| open::<S>(held, w).is_some())
        });
        if !opens {
            if let Some(held) = self.row(row).cloned().map(Box::new)
                && let Some(place) = self.places.get_mut(row)
            {
                *place = Place::Damaged(Some(held));
            }
            self.refresh();
            return Err(ManageError::Damaged);
        }
        new.next = None;
        let then = match old {
            Some(old) => {
                new.wrapping_keys.set(old, None);
                Then::Destroyed(old)
            }
            None => Then::Nothing,
        };
        // It opens the new key.
        if let Err(e) = self.change_slot(new, then) {
            if e == Trouble::Offline {
                // Nothing changed, so the old key signs again.
                self.refresh();
            }
            return Err(e.into());
        }
        if let Some(old) = old {
            // What is left of its row is cleared now, or later.
            self.ended(old);
            let _ = self.clear_row(old);
        }
        self.due = self.rest;
        Ok(())
    }

    /// `take_emergency`: stores the realm's emergency public key.
    pub fn take_emergency(&mut self, realm: &str, key: &[u8]) -> Result<(), ManageError> {
        let taken = self.try_take_emergency(realm, key);
        self.tell();
        taken
    }

    fn try_take_emergency(&mut self, realm: &str, key: &[u8]) -> Result<(), ManageError> {
        self.serving()?;
        let key = EmergencyKey::new(key).ok_or(ManageError::BadKey)?;
        let realm = RealmDomain::parse(realm).map_err(|_| ManageError::OtherRealm)?;
        self.may_change()?;
        let mut new = self.edited()?;
        if new.realm.as_ref() != Some(&realm) {
            return Err(ManageError::OtherRealm);
        }
        let emergency = Some(Emergency { realm, key });
        if new.emergency == emergency {
            return Ok(());
        }
        // Another key's place is noted where the slot is taken over.
        new.emergency = emergency;
        Ok(self.change_slot(new, Then::Nothing)?)
    }

    /// `renounce`: ends the node's identity. When it has succeeded, nothing
    /// signs any more, and the next start makes a new identity.
    pub fn renounce(&mut self, node: &Uuid) -> Result<(), ManageError> {
        let renounced = self.try_renounce(node);
        self.tell();
        renounced
    }

    fn try_renounce(&mut self, node: &Uuid) -> Result<(), ManageError> {
        self.may_open()?;
        self.may_change()?;
        let mut new = self.edited()?;
        if new.authority() != *node {
            return Err(ManageError::OtherNode);
        }
        let holds = |place: &Place<_>| match place {
            Place::Key(entry) => entry.row.about().purpose != Purpose::Operational,
            _ => false,
        };
        if self.places.iter().any(holds) {
            return Err(ManageError::HasRealmKey);
        }
        // A row that can't be read may hold a key of the realm. Whoever knows
        // that it doesn't can destroy it.
        let may_hold = |place| matches!(place, &Place::Unknown | &Place::Damaged(_));
        if self.places.iter().any(may_hold) {
            return Err(ManageError::UnreadableKey);
        }
        new.must_renew = true;
        // From here on nothing signs, unless it wasn't stored.
        for place in &mut self.places {
            if let Place::Key(entry) = place {
                entry.key = None;
            }
        }
        let renounced = self.change_slot(new, Then::Renounced);
        if renounced == Err(Trouble::Offline) {
            self.refresh();
        }
        Ok(renounced?)
    }

    /// The identity's end is stored.
    pub(super) fn renounced(&mut self) {
        self.forget();
        self.slot = None;
        self.unsettled = None;
        self.problem = Some(Problem::Renounced);
        self.stage = Stage::Over;
        self.world.note(Note::Stopped(Problem::Renounced));
    }
}
