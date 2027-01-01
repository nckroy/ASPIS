// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The real authorization service with a small realm, whose files lie on the
//! disk of the log's tests. What it needs beside them comes from the model of
//! a machine in its own tests, which has a copy of each file: both must say
//! the same.

#[path = "../../../authz/tests/common/mod.rs"]
pub mod authz_tests;

use std::{cell::RefCell, collections::BTreeMap, rc::Rc};

use aspis_authz::{
    Authz, Caller, SetError,
    service::{Next, Phase},
    world::{
        Calendar, Clock, Entropy, File, Files, Identity, KeyService, NoEntropy, NoKey, Note,
        StoreError, Time, Watcher,
    },
};
use aspis_object_id::ObjectId;
use aspis_store::{Block, Error};
use aspis_tree::root::Date;

use crate::common::disk::Disk;
use authz_tests::{
    Bound,
    model::cheap,
    papers::TREE,
    records::{Ask, Asks, REGISTRY, SETTINGS, genesis, person_path, person_record, realm_settings},
    sim::{Cheap, Machine},
};

/// `0x0004` and on are free for tests: this is the authorization service's.
const MANAGER: u32 = 8;
const PAGE: u64 = 4_096;

/// What the service runs on.
#[derive(Clone)]
pub struct World<'m> {
    machine: Machine,
    disk: Rc<RefCell<Disk<'m>>>,
    open: Rc<RefCell<BTreeMap<File, ObjectId>>>,
}

fn why(e: Error) -> StoreError {
    match e {
        Error::NoSpace => StoreError::Full,
        other => panic!("{other:?}"),
    }
}

impl World<'_> {
    fn id(&self, file: File) -> ObjectId {
        self.open.borrow()[&file]
    }
}

impl Clock for World<'_> {
    fn now(&mut self) -> Time {
        self.machine.now()
    }
}

impl Entropy for World<'_> {
    fn generate(&mut self, out: &mut [u8], until: Time) -> Result<(), NoEntropy> {
        self.machine.generate(out, until)
    }
}

impl Calendar for World<'_> {
    fn date(&mut self, until: Time) -> Option<Date> {
        self.machine.date(until)
    }
}

impl KeyService for World<'_> {
    fn identity(&mut self, until: Time) -> Result<Identity, NoKey> {
        self.machine.identity(until)
    }
    fn public_key(
        &mut self,
        until: Time,
    ) -> Result<Box<[u8; aspis_crypto::composite::PUBLIC_KEY_LEN]>, NoKey> {
        self.machine.public_key(until)
    }
    fn sign(
        &mut self,
        digest: &[u8; aspis_crypto::composite::PREHASH_LEN],
        until: Time,
    ) -> Result<Box<[u8; aspis_crypto::composite::SIGNATURE_LEN]>, NoKey> {
        self.machine.sign(digest, until)
    }
}

impl Watcher for World<'_> {
    fn changed(&mut self) {
        self.machine.changed();
    }
    fn note(&mut self, note: Note) {
        self.machine.note(note);
    }
}

impl Files for World<'_> {
    fn revert(&mut self, until: Time) -> Result<(), StoreError> {
        for id in self.open.borrow().values() {
            self.disk.borrow_mut().store.revert(*id).map_err(why)?;
        }
        self.machine.revert(until)
    }
    fn open(&mut self, file: File, id: &ObjectId, until: Time) -> Result<Option<u64>, StoreError> {
        let size = self.machine.open(file, id, until)?;
        let stat = self.disk.borrow_mut().store.stat(*id, MANAGER);
        match stat {
            Ok(stat) => assert_eq!(size, Some(stat.size)),
            Err(Error::NoSuchObject) => assert_eq!(size, None),
            Err(e) => return Err(why(e)),
        }
        if size.is_some() {
            self.open.borrow_mut().insert(file, *id);
        }
        Ok(size)
    }
    fn close(&mut self, file: File, until: Time) -> Result<(), StoreError> {
        self.open.borrow_mut().remove(&file);
        self.machine.close(file, until)
    }
    fn create(
        &mut self,
        file: File,
        random: [u8; 5],
        size: u64,
        until: Time,
    ) -> Result<ObjectId, StoreError> {
        if self.disk.borrow().store.info().available < size.div_ceil(PAGE) {
            return Err(StoreError::Full);
        }
        let id = self.machine.create(file, random, size, until)?;
        let made = self.disk.borrow_mut().store.create(id, MANAGER, size);
        made.unwrap();
        self.open.borrow_mut().insert(file, id);
        Ok(id)
    }
    fn delete(&mut self, file: File, until: Time) -> Result<(), StoreError> {
        let id = self.id(file);
        self.disk.borrow_mut().store.delete(id).map_err(why)?;
        self.machine.delete(file, until)
    }
    fn resize(&mut self, file: File, size: u64, until: Time) -> Result<(), StoreError> {
        let id = self.id(file);
        self.disk.borrow_mut().store.resize(id, size).map_err(why)?;
        self.machine.resize(file, size, until)
    }
    fn read(&mut self, file: File, at: u64, out: &mut [u8]) {
        let (id, mut block) = (self.id(file), Block::ZERO);
        let store = &mut self.disk.borrow_mut().store;
        store.read_page(id, at / PAGE, &mut block).unwrap();
        self.machine.read(file, at, out);
        let from = (at % PAGE) as usize;
        assert_eq!(out, &block.0[from..from + out.len()], "{file:?} at {at}");
    }
    fn write(&mut self, file: File, at: u64, octets: &[u8]) {
        let (id, mut block) = (self.id(file), Block::ZERO);
        let store = &mut self.disk.borrow_mut().store;
        store.read_page(id, at / PAGE, &mut block).unwrap();
        let from = (at % PAGE) as usize;
        block.0[from..from + octets.len()].copy_from_slice(octets);
        // A full disk stops no write: the space is set aside.
        store.write_page(id, at / PAGE, &block).unwrap();
        self.machine.write(file, at, octets);
    }
    fn commit(&mut self, files: &[File], until: Time) -> Result<(), StoreError> {
        let ids: Vec<_> = files.iter().map(|f| self.id(*f)).collect();
        let mut disk = self.disk.borrow_mut();
        disk.store.commit(&ids).unwrap();
        for _ in 0..1_000 {
            if !disk.store.work(64).unwrap() {
                break;
            }
        }
        if disk.store.wants_checkpoint() {
            disk.store.checkpoint().unwrap();
        }
        self.machine.commit(files, until)
    }
}

/// A founded realm.
pub struct Realm<'m> {
    world: World<'m>,
    service: Authz<World<'m>, Cheap>,
    /// The record of the realm's settings, if there is one.
    settings: Option<Vec<u8>>,
}

pub fn founded(disk: Rc<RefCell<Disk<'_>>>) -> Realm<'_> {
    let world = World {
        machine: Machine::new(1, cheap(TREE)),
        disk,
        open: Rc::default(),
    };
    let mut realm = Realm {
        service: service(&world),
        world,
        settings: None,
    };
    realm.idle();
    assert_eq!(realm.service.phase(), Phase::NoRealm);
    let done = realm.turn(|s| genesis().found(s));
    assert_eq!(done, Ok(1));
    realm.idle();
    realm
}

fn service<'m>(world: &World<'m>) -> Authz<World<'m>, Cheap> {
    let number = aspis_x509::EnterpriseNumber::example();
    Authz::new(world.clone(), Some(number))
}

impl<'m> Realm<'m> {
    fn turn<T>(&mut self, act: impl FnOnce(&mut Authz<World<'m>, Cheap>) -> T) -> T {
        self.world.machine.sim().begin_turn();
        let done = act(&mut self.service);
        self.world.machine.sim().end_turn();
        done
    }

    /// The service's own work, until there is none.
    fn idle(&mut self) {
        let mut bound = Bound::new(20_000, 60);
        loop {
            bound.step();
            match self.turn(|s| s.background()) {
                Next::Now => {}
                Next::At(Time(at)) => self.world.machine.sim().now = at,
                Next::Idle(_) => return,
            }
        }
    }

    fn submit(&mut self, set: Asks, who: &Caller<'_>) -> Result<(u64, bool), SetError> {
        let done = self.turn(|s| set.submit(s, who));
        self.idle();
        done
    }

    /// An administrator sets for how many days logs are kept. Gives what the
    /// tree says then, as the log service is told it.
    pub fn keep_logs_for(&mut self, days: u32) -> u32 {
        let (path, record) = realm_settings(days);
        let set = Asks::new([Ask::put(path, record.clone(), self.settings.take())]);
        let done = self.submit(set, &SETTINGS);
        assert!(matches!(done, Ok((_, true))), "{days}: {done:?}");
        self.settings = Some(record.clone());
        days_of(&record)
    }

    pub fn add_person(&mut self, n: u64) {
        let record = person_record(n, true);
        let set = Asks::new([Ask::put(person_path(n), record, None)]);
        let done = self.submit(set, &REGISTRY);
        assert!(matches!(done, Ok((_, true))), "{n}: {done:?}");
    }

    /// The program ends, and another one reads all of it from the disk.
    pub fn starts_again(&mut self) {
        self.world.machine.sim().crash(true);
        self.world.open.borrow_mut().clear();
        self.service = service(&self.world);
        self.idle();
        assert_eq!(self.service.phase(), Phase::Serving);
    }
}

fn days_of(record: &[u8]) -> u32 {
    let entry = aspis_tree::record::decode(record).unwrap();
    let aspis_tree::record::Entry::RealmSettings(settings) = entry else {
        panic!("{entry:?}");
    };
    settings.keep_days.unwrap()
}
