// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What the authorization service has around it: the files of its own model,
//! and the key service and the time service of this one.

use std::{
    cell::{Cell, RefCell},
    rc::Rc,
};

use aspis_authz::world::*;
use aspis_crypto::composite::{PREHASH_LEN, PUBLIC_KEY_LEN, SIGNATURE_LEN, prehash};
use aspis_keys::{Keys, Purpose};
use aspis_object_id::{ObjectId, Uuid};
use aspis_tree::root::Date;

use super::{keys, scheme::Remembered, sim::Machine, time};

pub type SharedKeys = Rc<RefCell<Keys<keys::World, Remembered>>>;

/// The world of the authorization service.
pub struct Behind {
    pub files: Machine,
    pub node: keys::World,
    pub keys: SharedKeys,
    pub time: time::Shared,
    /// The key service doesn't sign for it until then.
    pub deaf_until: Rc<Cell<u64>>,
}

impl Behind {
    /// Both models of a machine have a clock, and they go together.
    fn sync(&self) {
        let now = self.node.see().now.max(self.files.look().now);
        self.node.sim().now = now;
        self.files.sim().now = now;
    }

    fn key<T>(
        &self,
        ask: impl FnOnce(&Keys<keys::World, Remembered>) -> Option<T>,
    ) -> Result<T, NoKey> {
        self.sync();
        ask(&self.keys.borrow()).ok_or(NoKey)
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
    fn date(&mut self, _: Time) -> Option<Date> {
        let now = self.files.look().now;
        let date = self.time.borrow().date(now).ok()?;
        Date::new(date.seconds(), date.nanos())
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
    fn identity(&mut self, _: Time) -> Result<Identity, NoKey> {
        let identity = self.key(|keys| {
            let status = keys.status();
            let node: Uuid = status.node?;
            Some(Identity {
                node,
                former: status.former,
                incarnation: status.incarnation,
                lost_slot: false,
            })
        })?;
        self.files.sim().identity = identity;
        Ok(identity)
    }

    fn public_key(&mut self, _: Time) -> Result<Box<[u8; PUBLIC_KEY_LEN]>, NoKey> {
        self.key(|keys| {
            let key = keys.bind(Purpose::Tree).ok()?;
            Some(Box::new(keys.public_key(&key).ok()?.try_into().unwrap()))
        })
    }

    fn sign(
        &mut self,
        digest: &[u8; PREHASH_LEN],
        _: Time,
    ) -> Result<Box<[u8; SIGNATURE_LEN]>, NoKey> {
        // Only a durable body is ever signed.
        let state = self.files.look().durable_state();
        let realm = state.and_then(|state| state.realm).unwrap();
        assert_eq!(*digest, prehash(&realm.body.octets()), "another body");
        if self.files.look().now < self.deaf_until.get() {
            return Err(NoKey);
        }
        let key = self.key(|keys| keys.bind(Purpose::Tree).ok())?;
        let signed = self.keys.borrow_mut().sign(&key, digest);
        self.sync();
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
