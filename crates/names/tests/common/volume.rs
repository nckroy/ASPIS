// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The store of ADR 0077 on its simulated disk, as a [`Backing`]. This is
//! what the name service's program will do through `aspis.store`: it makes an
//! object of whole pages for each directory, and tells a commit that wasn't
//! made from one that nobody can speak for.

use aspis_names::{
    stored::{Backing, LISTED, Listed, MARK, MARKED, NotDone, Outcome, PAGE, Search, Unread},
    testing::stored::directory,
};
use aspis_object_id::{ObjectId, Uuid};
use aspis_store::{
    BLOCK_SIZE, Block, Error, Store,
    format::record::MAX_ATTRIBUTE,
    testing::{Image, Room, Seeded, SimDisk, format, mount, objects::device},
};

/// The least that the format takes.
pub const BLOCKS: u64 = 2048;
/// The name service, to the store.
const MANAGER: u32 = 1;

const _: () = assert!(PAGE == BLOCK_SIZE);

/// A mounted volume, and a page's room.
pub struct Volume<'m> {
    pub store: Store<'m, &'m mut SimDisk, Seeded>,
    page: Block,
    /// The number of the next new directory.
    next: u64,
    /// Where a search goes on.
    place: Option<ObjectId>,
    /// The journal's length when each commit began and returned.
    pub commits: Vec<(usize, usize)>,
}

fn id(octets: &[u8; 32]) -> ObjectId {
    ObjectId::from_octets(*octets)
}

/// A disk with an empty volume.
pub fn empty(room: &mut Room) -> SimDisk {
    let mut disk = SimDisk::new(BLOCKS);
    format(&mut disk, room.work(), Uuid::from_octets([3; 16])).unwrap();
    disk
}

/// The disk that a crash left.
pub fn left(image: Image) -> SimDisk {
    SimDisk::from_image(image)
}

impl<'m> Volume<'m> {
    /// New directories are `directory(next)` and on.
    pub fn mount(disk: &'m mut SimDisk, room: &'m mut Room, next: u64) -> Volume<'m> {
        let (store, report) = mount(disk, room.memory()).unwrap();
        assert_eq!(report.fell_back, None);
        Volume {
            store,
            page: Block::ZERO,
            next,
            place: None,
            commits: Vec::new(),
        }
    }

    pub fn disk(&mut self) -> &mut SimDisk {
        let disk: &mut &mut SimDisk = device(&mut self.store);
        disk
    }

    pub fn offline(&self) -> bool {
        self.store.info().offline
    }
}

fn unread(e: Error) -> Unread {
    match e {
        Error::Checksum | Error::Corrupt | Error::PastEnd => Unread::Damaged,
        _ => Unread::Failed,
    }
}

fn not_done(e: Error) -> NotDone {
    match e {
        Error::NoSpace => NotDone::NoSpace,
        Error::Offline => NotDone::Stopped,
        _ => NotDone::Failed,
    }
}

impl Backing for Volume<'_> {
    fn fresh(&mut self) -> Result<[u8; 32], NotDone> {
        self.next += 1;
        Ok(directory(self.next - 1))
    }

    fn pages(&mut self, of: &[u8; 32]) -> Result<u32, Unread> {
        match self.store.stat(id(of), MANAGER) {
            Err(Error::NoSuchObject) => Ok(0),
            Err(e) => Err(unread(e)),
            Ok(s) if s.size.is_multiple_of(PAGE as u64) => {
                u32::try_from(s.size / PAGE as u64).map_err(|_| Unread::Damaged)
            }
            Ok(_) => Err(Unread::Damaged),
        }
    }

    fn buffer(&mut self) -> &mut [u8] {
        &mut self.page.0
    }

    fn read(&mut self, of: &[u8; 32], page: u32) -> Result<(), Unread> {
        let r = self.store.read_page(id(of), page.into(), &mut self.page);
        r.map_err(unread)
    }

    fn write(&mut self, of: &[u8; 32], page: u32) -> Result<(), NotDone> {
        let r = self.store.write_page(id(of), page.into(), &self.page);
        r.map_err(not_done)
    }

    fn create(&mut self, of: &[u8; 32], pages: u32) -> Result<(), NotDone> {
        let size = u64::from(pages) * PAGE as u64;
        self.store.create(id(of), MANAGER, size).map_err(not_done)
    }

    fn resize(&mut self, of: &[u8; 32], pages: u32) -> Result<(), NotDone> {
        let size = u64::from(pages) * PAGE as u64;
        self.store.resize(id(of), size).map_err(not_done)
    }

    fn delete(&mut self, of: &[u8; 32]) -> Result<(), NotDone> {
        self.store.delete(id(of)).map_err(not_done)
    }

    fn mark(&mut self, of: &[u8; 32]) -> Result<(), NotDone> {
        let r = self.store.set_attribute(id(of), MARK, &MARKED);
        r.map_err(not_done)
    }

    fn revert(&mut self, of: &[u8; 32]) -> Result<(), NotDone> {
        match self.store.revert(id(of)) {
            Ok(()) | Err(Error::NoSuchObject) => Ok(()),
            Err(e) => Err(not_done(e)),
        }
    }

    fn commit(&mut self, ids: &[[u8; 32]]) -> Outcome {
        let ids: Vec<ObjectId> = ids.iter().map(id).collect();
        let (begun, was_offline) = (self.disk().events(), self.offline());
        let r = self.store.commit(&ids);
        let returned = self.disk().events();
        match r {
            Ok(()) => {
                self.commits.push((begun, returned));
                Outcome::Done
            }
            Err(e) if was_offline => Outcome::Not(not_done(e)),
            // It stopped in this commit: the disk may have it.
            Err(_) if self.offline() => Outcome::Unknown,
            Err(e) => Outcome::Not(not_done(e)),
        }
    }
}

impl Search for Volume<'_> {
    fn objects(
        &mut self,
        from_start: bool,
        found: &mut [[u8; 32]; LISTED],
    ) -> Result<Listed, Unread> {
        if from_start {
            self.place = None;
        }
        let mut n = 0;
        let ends = |count, done, missing| {
            Ok(Listed {
                count,
                done,
                missing,
            })
        };
        while n < found.len() {
            let (id, manager) = match self.store.next_owner(self.place) {
                Ok(Some(next)) => next,
                Ok(None) => return ends(n, true, false),
                Err(Error::Checksum | Error::Corrupt) => return ends(n, true, true),
                Err(e) => return Err(unread(e)),
            };
            self.place = Some(id);
            if manager == Some(MANAGER) {
                found[n] = id.octets();
                n += 1;
            }
        }
        ends(n, false, false)
    }

    fn is_marked(&mut self, of: &[u8; 32]) -> Result<Option<bool>, Unread> {
        let mut value = [0; MAX_ATTRIBUTE];
        match self.store.attribute(id(of), MARK, &mut value) {
            Ok(v) => Ok(Some(v == Some(&MARKED[..]))),
            Err(Error::NoSuchObject) => Ok(None),
            Err(e) => Err(unread(e)),
        }
    }
}
