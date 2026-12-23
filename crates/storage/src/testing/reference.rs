// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What every object should hold, as it was last committed and as it is
//! now, octet for octet.
//!
//! **Where a client's write raced with the server,** `aspis.store/1` leaves
//! open what is kept. Then the reference knows both ([`Version::beside`]),
//! and takes for true what it is shown first. The same goes for a commit
//! whose outcome nobody knows ([`Reference::doubt`]): all of its objects are
//! as before, or all are as after.

use std::{
    boxed::Box,
    collections::{BTreeMap, BTreeSet},
    vec,
    vec::Vec,
};

use aspis_object_id::ObjectId;
use aspis_store::{
    BLOCK_SIZE, Block, BlockDevice, Error, Source, Store, format::record::MAX_ATTRIBUTE,
};

/// One version of an object.
#[derive(Clone, Default)]
pub struct Version {
    /// Its octets, as many as its size.
    pub octets: Vec<u8>,
    /// What each may be instead, where a write raced.
    pub beside: Option<Vec<u8>>,
    /// Its attributes.
    pub attributes: BTreeMap<u32, Vec<u8>>,
}

impl Version {
    /// One of zeros.
    pub fn zeros(size: u64) -> Self {
        Self {
            octets: vec![0; size as usize],
            ..Self::default()
        }
    }

    /// Its size.
    pub fn size(&self) -> u64 {
        self.octets.len() as u64
    }

    /// Makes it longer, with zeros, or shorter.
    pub fn resize(&mut self, size: u64) {
        self.octets.resize(size as usize, 0);
        if let Some(b) = &mut self.beside {
            b.resize(size as usize, 0);
        }
    }

    /// A client wrote these octets here. Those past the size aren't the
    /// object's.
    pub fn write(&mut self, at: u64, octets: &[u8]) {
        for all in [Some(&mut self.octets), self.beside.as_mut()] {
            let to = all.and_then(|a| a.get_mut(at as usize..));
            for (to, from) in to.into_iter().flatten().zip(octets) {
                *to = *from;
            }
        }
    }

    /// The same for a write that may be kept or not.
    pub fn raced(&mut self, at: u64, octets: &[u8]) {
        let before = self.beside.take().unwrap_or_else(|| self.octets.clone());
        self.write(at, octets);
        self.beside = Some(before);
    }

    /// Whether a page may be this, which it is from now on. What is past the
    /// size doesn't count.
    pub fn shows(&mut self, page: u64, octets: &[u8; BLOCK_SIZE]) -> bool {
        let from = (page as usize * BLOCK_SIZE).min(self.octets.len());
        let to = (from + BLOCK_SIZE).min(self.octets.len());
        let (here, shown) = (&mut self.octets[from..to], &octets[..to - from]);
        if here == shown {
            // Which of the two it was may still show elsewhere.
        } else if let Some(b) = &self.beside {
            let either = here.iter().zip(&b[from..to]).zip(shown);
            if !either.into_iter().all(|((a, b), s)| a == s || b == s) {
                return false;
            }
            here.copy_from_slice(shown);
        } else {
            return false;
        }
        if let Some(b) = &mut self.beside {
            b[from..to].copy_from_slice(shown);
        }
        true
    }
}

/// An object.
#[derive(Clone, Default)]
pub struct Object {
    /// The manager that made it.
    pub manager: u32,
    /// As it was last committed. None: it wasn't, or its deletion was.
    pub committed: Option<Version>,
    /// As it is now. None: it is deleted.
    pub current: Option<Version>,
    /// It is deleted, and a commit has to say so, even if it was never
    /// committed itself.
    pub deleted: bool,
}

impl Object {
    /// Whether its ID is taken.
    pub fn is_there(&self) -> bool {
        self.committed.is_some() || self.current.is_some() || self.deleted
    }
}

/// Every object (module docs).
#[derive(Clone, Default)]
pub struct Reference {
    /// The objects that were ever made. One without any version is gone.
    pub objects: BTreeMap<ObjectId, Object>,
    /// The commit whose outcome nobody knows: how each object of its set is
    /// if it took place.
    pub doubt: Option<BTreeMap<ObjectId, Option<Version>>>,
    /// Objects that are on the volume too, of which nothing else is known.
    pub others: Vec<ObjectId>,
}

impl Reference {
    /// The object that a manager can use.
    pub fn current(&mut self, id: ObjectId, manager: u32) -> Option<&mut Version> {
        let o = self.objects.get_mut(&id).filter(|o| o.manager == manager)?;
        o.current.as_mut()
    }

    /// Whether the manager can commit or revert this.
    pub fn owns(&self, id: ObjectId, manager: u32) -> bool {
        let o = self.objects.get(&id);
        o.is_some_and(|o| o.manager == manager && o.is_there())
    }

    /// A commit of these objects took place.
    pub fn commit(&mut self, ids: &[ObjectId]) {
        for id in ids {
            let o = self.objects.get_mut(id).expect("an object of the set");
            o.committed = o.current.clone();
            o.deleted = false;
        }
    }

    /// The object is deleted, and nobody committed that.
    pub fn delete(&mut self, id: ObjectId) {
        let o = self.objects.get_mut(&id).expect("an object");
        o.current = None;
        o.deleted = true;
    }

    /// Nobody knows whether it did.
    pub fn commit_in_doubt(&mut self, ids: &[ObjectId]) {
        assert!(self.doubt.is_none(), "a commit after one that stopped");
        let now = |id: &ObjectId| (*id, self.objects[id].current.clone());
        self.doubt = Some(ids.iter().map(now).collect());
    }

    /// The object's changes are gone.
    pub fn revert(&mut self, id: ObjectId) {
        let o = self.objects.get_mut(&id).expect("an object");
        o.current = o.committed.clone();
        o.deleted = false;
    }

    /// A volume that was mounted now holds every object as it was last
    /// committed, and no other. A commit in doubt is decided by it.
    pub fn check_mounted<D: BlockDevice, S: Source>(&mut self, store: &mut Store<'_, D, S>) {
        let mut found = Vec::new();
        let mut after = None;
        while let Some((id, _)) = store.next_object(after).unwrap() {
            after = Some(id);
            if !self.others.contains(&id) {
                found.push(id);
            }
        }
        if let Some(doubt) = self.doubt.take() {
            // The first object that differs from before tells.
            let took_place = doubt.iter().any(|(id, _)| {
                let before = &mut self.objects.get_mut(id).unwrap().committed;
                holds(store, *id, before).is_err()
            });
            if took_place {
                for (id, version) in doubt {
                    self.objects.get_mut(&id).unwrap().committed = version;
                }
            }
        }
        for (id, o) in &mut self.objects {
            if let Err(why) = holds(store, *id, &mut o.committed) {
                panic!("{id} isn't as it was last committed: {why}");
            }
            if o.committed.is_some() {
                assert_eq!(store.stat(*id, o.manager).unwrap().manager, o.manager);
            }
            o.current = o.committed.clone();
            o.deleted = false;
        }
        let live = self.objects.iter().filter(|(_, o)| o.committed.is_some());
        let live: BTreeSet<ObjectId> = live.map(|(id, _)| *id).collect();
        assert_eq!(live, found.into_iter().collect());
    }
}

/// Whether the store's object is this version. Else what differs.
fn holds<D: BlockDevice, S: Source>(
    store: &mut Store<'_, D, S>,
    id: ObjectId,
    version: &mut Option<Version>,
) -> Result<(), &'static str> {
    let owner = store.owner(id).unwrap();
    let (version, owner) = match (version, owner) {
        (None, None) => return Ok(()),
        (Some(v), Some(owner)) => (v, owner),
        (None, Some(_)) => return Err("it should be gone"),
        (Some(_), None) => return Err("it is gone"),
    };
    let size = store.stat(id, owner).unwrap().size;
    if size != version.size() {
        return Err("another size");
    }
    let mut block = Box::new(Block::ZERO);
    for page in 0..size.div_ceil(BLOCK_SIZE as u64) {
        store.read_page(id, page, &mut block).unwrap();
        if !version.shows(page, &block.0) {
            return Err("another page");
        }
    }
    let past = store.read_page(id, size.div_ceil(BLOCK_SIZE as u64), &mut block);
    assert_eq!(past, Err(Error::PastEnd));
    let mut value = Box::new([0; MAX_ATTRIBUTE]);
    for attribute in ATTRIBUTES {
        let is = store.attribute(id, attribute, &mut value).unwrap();
        if is != version.attributes.get(&attribute).map(|v| &v[..]) {
            return Err("another attribute");
        }
    }
    Ok(())
}

/// The attributes that the objects of the tests may have.
pub const ATTRIBUTES: core::ops::Range<u32> = 0x100..0x104;
