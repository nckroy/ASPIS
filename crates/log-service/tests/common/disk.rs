// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The storage over the object store and its simulated disk.

use aspis_log_service::{Failed, Storage, form::Page};
use aspis_object_id::{ObjectId, Uuid};
use aspis_store::{
    Block, Error, Store,
    testing::{self, Image, Room, Seeded, SimDisk},
};

use super::{AUTHORITY, Seen, Told};

/// The smallest disk that has room for the log's object and little else.
pub const BLOCKS: u64 = 4_096;
/// `0x0004` and on are free for tests: this is the log service's in them.
const MANAGER: u32 = 7;

/// A mounted volume.
pub struct Disk<'m> {
    pub store: Store<'m, SimDisk, Seeded>,
    pub authorities: [Option<Uuid>; 2],
    pub seen: Seen,
    pub volume: u64,
    block: Box<Block>,
}

/// A new disk with an empty volume.
pub fn formatted(room: &mut Room, blocks: u64) -> Image {
    let mut disk = SimDisk::new(blocks);
    testing::format(&mut disk, room.work(), super::uuid(9)).unwrap();
    disk.settle();
    disk.image().clone()
}

impl<'m> Disk<'m> {
    pub fn mount(image: Image, room: &'m mut Room) -> Disk<'m> {
        let mounted = testing::mount(SimDisk::from_image(image), room.memory());
        let (store, _) = mounted.unwrap();
        Disk {
            store,
            authorities: [Some(AUTHORITY), None],
            seen: Seen::default(),
            volume: 16 << 20,
            block: Box::new(Block::ZERO),
        }
    }
}

fn why(error: Error) -> Failed {
    match error {
        Error::NoSpace => Failed::NoRoom,
        Error::Offline => Failed::Offline,
        Error::Media | Error::Checksum | Error::Corrupt => Failed::Offline,
        other => panic!("{other:?}"),
    }
}

impl Storage for Disk<'_> {
    fn authorities(&mut self) -> Result<[Option<Uuid>; 2], Failed> {
        Ok(self.authorities)
    }
    fn volume(&mut self) -> Result<u64, Failed> {
        Ok(self.volume)
    }
    fn open(&mut self, object: ObjectId) -> Result<Option<u32>, Failed> {
        match self.store.stat(object, MANAGER) {
            Ok(stat) => Ok(Some((stat.size / 4096) as u32)),
            Err(Error::NoSuchObject) => Ok(None),
            Err(error) => Err(why(error)),
        }
    }
    fn create(&mut self, object: ObjectId, pages: u32) -> Result<(), Failed> {
        let size = u64::from(pages) * 4096;
        self.store.create(object, MANAGER, size).map_err(why)
    }
    fn resize(&mut self, object: ObjectId, pages: u32) -> Result<(), Failed> {
        let size = u64::from(pages) * 4096;
        self.store.resize(object, size).map_err(why)
    }
    fn delete(&mut self, object: ObjectId) -> Result<(), Failed> {
        match self.store.delete(object) {
            Ok(()) | Err(Error::NoSuchObject) => Ok(()),
            Err(error) => Err(why(error)),
        }
    }
    fn gone(&mut self, object: ObjectId, _: u32) -> Result<(), Failed> {
        match self.store.commit(&[object]) {
            Ok(()) | Err(Error::NoSuchObject) => Ok(()),
            Err(error) => Err(why(error)),
        }
    }
    fn read(&mut self, object: ObjectId, page: u32, into: &mut Page) -> Result<(), Failed> {
        self.seen.reads += 1;
        let read = self.store.read_page(object, page.into(), &mut self.block);
        read.map_err(|error| match error {
            // This block alone, as the program has to say it too.
            Error::Media | Error::Checksum | Error::Corrupt => Failed::Unreadable,
            other => why(other),
        })?;
        *into = self.block.0;
        Ok(())
    }
    fn write(&mut self, object: ObjectId, page: u32, from: &Page) -> Result<(), Failed> {
        self.block.0 = *from;
        let written = self.store.write_page(object, page.into(), &self.block);
        written.map_err(why)?;
        self.seen.write(page);
        Ok(())
    }
    fn commit(&mut self, objects: &[ObjectId], _: u32) -> Result<(), Failed> {
        self.store.commit(objects).map_err(why)?;
        self.seen.commit();
        // What the storage server does between two requests.
        for _ in 0..1_000 {
            if !self.store.work(64).map_err(why)? {
                break;
            }
        }
        if self.store.wants_checkpoint() {
            self.store.checkpoint().map_err(why)?;
        }
        Ok(())
    }
}

impl Told for Disk<'_> {
    fn tell(&mut self, now: u64) {
        self.seen.now = now;
    }
}
