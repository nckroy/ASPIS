// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What the authorization service has around it.

use std::{cell::RefCell, rc::Rc};

use aspis_authz::world::*;
use aspis_crypto::composite::{PREHASH_LEN, PUBLIC_KEY_LEN, SIGNATURE_LEN, prehash};
use aspis_keys::{Keys, Purpose};
use aspis_object_id::ObjectId;
use aspis_tree::root::Date;

use super::{authz::sim::Machine, model::World, scheme::Remembered};

pub type SharedKeys = Rc<RefCell<Keys<World, Remembered>>>;

/// Its own model of the disk, the clock and the date, and the real key
/// service.
pub struct Behind {
    pub files: Machine,
    pub keys: SharedKeys,
}

impl Behind {
    fn tree_key(&self) -> Result<ObjectId, NoKey> {
        self.keys.borrow().bind(Purpose::Tree).map_err(|_| NoKey)
    }
}

impl Clock for Behind {
    fn now(&mut self) -> Time {
        self.files.now()
    }
}

impl Entropy for Behind {
    fn generate(&mut self, out: &mut [u8], until: Time) -> Result<(), NoEntropy> {
        self.files.generate(out, until)
    }
}

impl Calendar for Behind {
    fn date(&mut self, until: Time) -> Option<Date> {
        self.files.date(until)
    }
}

impl Files for Behind {
    fn revert(&mut self, until: Time) -> Result<(), StoreError> {
        self.files.revert(until)
    }

    fn open(&mut self, file: File, id: &ObjectId, until: Time) -> Result<Option<u64>, StoreError> {
        self.files.open(file, id, until)
    }

    fn close(&mut self, file: File, until: Time) -> Result<(), StoreError> {
        self.files.close(file, until)
    }

    fn create(
        &mut self,
        file: File,
        random: [u8; 5],
        size: u64,
        until: Time,
    ) -> Result<ObjectId, StoreError> {
        self.files.create(file, random, size, until)
    }

    fn delete(&mut self, file: File, until: Time) -> Result<(), StoreError> {
        self.files.delete(file, until)
    }

    fn resize(&mut self, file: File, size: u64, until: Time) -> Result<(), StoreError> {
        self.files.resize(file, size, until)
    }

    fn read(&mut self, file: File, at: u64, out: &mut [u8]) {
        self.files.read(file, at, out);
    }

    fn write(&mut self, file: File, at: u64, octets: &[u8]) {
        self.files.write(file, at, octets);
    }

    fn commit(&mut self, files: &[File], until: Time) -> Result<(), StoreError> {
        self.files.commit(files, until)
    }
}

impl KeyService for Behind {
    fn identity(&mut self, until: Time) -> Result<Identity, NoKey> {
        self.files.identity(until)
    }

    fn public_key(&mut self, _: Time) -> Result<Box<[u8; PUBLIC_KEY_LEN]>, NoKey> {
        let key = self.tree_key()?;
        let keys = self.keys.borrow();
        let public = keys.public_key(&key).map_err(|_| NoKey)?;
        Ok(Box::new(public.try_into().unwrap()))
    }

    fn sign(
        &mut self,
        digest: &[u8; PREHASH_LEN],
        _: Time,
    ) -> Result<Box<[u8; SIGNATURE_LEN]>, NoKey> {
        // Only a durable body is ever signed.
        let realm = self.files.look().durable_state().and_then(|s| s.realm);
        assert_eq!(*digest, prehash(&realm.unwrap().body.octets()));
        let key = self.tree_key()?;
        let signed = self.keys.borrow_mut().sign(&key, digest);
        signed.map_err(|_| NoKey)
    }
}

impl Watcher for Behind {
    fn changed(&mut self) {
        self.files.changed();
    }

    fn note(&mut self, note: Note) {
        self.files.note(note);
    }
}
