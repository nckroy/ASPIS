// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A server over a simulated disk and a model of the kernel's objects, with
//! the loop that the program has.
//!
//! [`Whole::turn`] is one message. It checks what has to be true of every
//! turn:
//!
//! - it copies at most as many pages as the cache has frames, but for those
//!   that a client makes dirty again meanwhile;
//! - a piece of background work evicts at most [`GROUP`];
//! - a page request reads one page, and no more nodes of the tree than are
//!   on the ways to the object's header and to the page ([`READS`]);
//! - no page of an open object is resident past where the server would look
//!   for one ([`Open::reach`]);
//! - it isn't longer than [`LONGEST_TURN_MS`];
//! - the volume gives back every page that left the memory, as it was.
//!   With a disk that has a fault, a page that can't be read says nothing.

use std::{
    boxed::Box,
    cell::{Cell, RefCell},
    rc::Rc,
};

use aspis_object_id::{ObjectId, Uuid};
use aspis_pager::{clock::Phase, registry::Done};
use aspis_store::{
    BLOCK_SIZE, Block, BlockDevice, IoError, Store,
    testing::{
        self as store, Room, Seeded,
        disk::{Image, SimDisk},
    },
};

use super::{
    Asks, Outside,
    cache::{Cache, Memory, Not, Octets, slots_from},
};
use crate::{
    calls::LONGEST_TURN_MS,
    clock::Piece,
    disk::{HasSerial, Line, Serial},
    open::{Open, ROWS, Table},
    pager::{GROUP, Machine, Storage},
    serve::{Server, Step},
};

/// The most blocks that a page request reads: the page, and for each of the
/// object's two versions the nodes on two ways through a tree of four
/// levels. The volumes here have no higher one.
const READS: u64 = 1 + 2 * 2 * 4;

/// The first slot of the first row.
const SLOTS: u64 = 1_000;

/// The disk, which outlives a mount. Clones are the same.
#[derive(Clone)]
pub struct Disk(Rc<Shared>);

struct Shared {
    disk: RefCell<SimDisk>,
    outside: Outside,
    cache: Cache,
    /// How many milliseconds each call takes.
    takes: Cell<u64>,
    /// Whether it was given a fault since it was mended.
    faulty: Cell<bool>,
    serial: Cell<Result<Option<Serial>, IoError>>,
}

impl HasSerial for Disk {
    fn serial(&mut self) -> Result<Option<Serial>, IoError> {
        self.0.serial.get()
    }
}

impl Disk {
    /// What it says when it is asked for its serial number, which is none at
    /// first.
    pub fn says(&self, serial: Result<Option<Serial>, IoError>) {
        self.0.serial.set(serial);
    }

    /// The simulated disk, to give it a fault or to look at it.
    pub fn sim<R>(&self, f: impl FnOnce(&mut SimDisk) -> R) -> R {
        f(&mut self.0.disk.borrow_mut())
    }

    /// The same, for a fault that isn't over until [`Disk::mend`].
    pub fn fault(&self, f: impl FnOnce(&mut SimDisk)) {
        self.0.faulty.set(true);
        self.sim(f);
    }

    /// Ends every fault.
    pub fn mend(&self) {
        self.0.faulty.set(false);
        self.sim(SimDisk::mend);
    }

    /// Whether it has a fault.
    pub fn is_faulty(&self) -> bool {
        self.0.faulty.get()
    }

    /// How many milliseconds each call takes from now on.
    pub fn takes(&self, ms: u64) {
        self.0.takes.set(ms);
    }

    /// The disk goes on with this image, as after a power cut.
    pub fn put(&self, image: Image) {
        *self.0.disk.borrow_mut() = SimDisk::from_image(image);
    }

    fn call<R>(&self, f: impl FnOnce(&mut SimDisk) -> R) -> R {
        use crate::start::Process;
        self.0.cache.count();
        self.0.outside.clone().sleep_ms(self.0.takes.get());
        self.sim(f)
    }
}

impl BlockDevice for Disk {
    fn blocks(&self) -> u64 {
        self.sim(|d| d.blocks())
    }

    fn read(&mut self, block: u64, into: &mut Block) -> Result<(), IoError> {
        self.call(|d| d.read(block, into))
    }

    fn write(&mut self, block: u64, from: &Block) -> Result<(), IoError> {
        self.call(|d| d.write(block, from))
    }

    fn flush(&mut self) -> Result<(), IoError> {
        self.call(|d| d.flush())
    }
}

/// The machine of a [`Whole`].
pub struct Plain;

impl Machine for Plain {
    type Device = Disk;
    type Source = Seeded;
    type Memory = Cache;
    type Process = Outside;
    type Random = Outside;
}

/// What outlives a run of the server: the disk, the kernel and the clock.
pub struct Around {
    /// The disk.
    pub disk: Disk,
    /// The kernel.
    pub cache: Cache,
    /// The clock and the log.
    pub outside: Outside,
    room: Room,
    frames: usize,
    runs: u16,
}

impl Around {
    /// A volume of this many blocks that was formatted now, and a cache job
    /// of this many frames.
    pub fn new(seed: u64, blocks: u64, frames: usize) -> Self {
        Self::with_nodes(seed, blocks, frames, 64)
    }

    /// The same whose store keeps so many nodes of its tree in memory.
    pub fn with_nodes(seed: u64, blocks: u64, frames: usize, nodes: usize) -> Self {
        let mut room = Room::new(blocks, nodes);
        let mut disk = SimDisk::new(blocks);
        store::format(&mut disk, room.work(), Uuid::from_octets([1; 16])).unwrap();
        disk.settle();
        let (outside, cache) = (Outside::new(seed), Cache::new(frames));
        Self {
            disk: Disk(Rc::new(Shared {
                disk: RefCell::new(disk),
                outside: outside.clone(),
                cache: cache.clone(),
                takes: Cell::new(0),
                faulty: Cell::new(false),
                serial: Cell::new(Ok(None)),
            })),
            cache,
            outside,
            room,
            frames,
            runs: 0,
        }
    }

    /// One run of the server: it mounts the volume, and `f` has it for as
    /// long as it runs. Its memory objects end with it, and what is on the
    /// disk stays.
    pub fn run<R>(&mut self, f: impl FnOnce(&mut Whole<'_, '_>) -> R) -> R {
        self.cache.end();
        self.cache.turn();
        self.runs += 1;
        let (mounted, _) = store::mount(self.disk.clone(), self.room.memory()).unwrap();
        let line = Line::new();
        let mut page = Box::new(Block::ZERO);
        let table = Table::new(self.runs, slots_from(SLOTS)).unwrap();
        let (cache, outside) = (self.cache.clone(), self.outside.clone());
        let storage = Storage::new(
            mounted,
            &line,
            &mut page,
            table,
            cache,
            outside.clone(),
            outside,
        );
        let asks = Asks::new(self.outside.clone());
        let (storage, mut lender) = (RefCell::new(storage), asks.clone());
        let mut server = Server::new(&storage).unwrap();
        asks.about(server.key());
        server.lends(&mut lender);
        f(&mut Whole {
            server,
            disk: self.disk.clone(),
            cache: self.cache.clone(),
            outside: self.outside.clone(),
            frames: self.frames,
            asks,
            again: 0,
            grows: None,
            reports: 0,
        })
    }

    /// Mounts what a power cut would leave now, with every write that no
    /// flush covered lost, and gives it to `f`. The disk itself goes on.
    pub fn after_a_cut<R>(
        disk: &Disk,
        room: &mut Room,
        f: impl FnOnce(&mut Store<'_, SimDisk, Seeded>) -> R,
    ) -> R {
        let image = disk.sim(|d| d.crash(d.events(), store::disk::Loss::All));
        let mounted = store::mount(SimDisk::from_image(image), room.memory());
        f(&mut mounted.unwrap().0)
    }
}

/// A server that runs (module docs).
pub struct Whole<'c, 'm> {
    /// The server.
    pub server: Server<'c, 'm, Plain>,
    /// Its disk.
    pub disk: Disk,
    /// Its kernel.
    pub cache: Cache,
    /// Its clock and its log.
    pub outside: Outside,
    frames: usize,
    /// The memory server.
    pub asks: Asks,
    /// How many pages clients may make dirty again while a turn lasts.
    pub again: u64,
    /// The object that the next turn may make larger, and its size before. A
    /// page may leave the memory in that turn before the object grows. What
    /// its client wrote past the end is then zeros.
    pub grows: Option<(ObjectId, u64)>,
    /// How often it reported that it had failed.
    pub reports: u32,
}

impl<'c, 'm> Whole<'c, 'm> {
    /// Handles a message, and checks the turn (module docs).
    pub fn turn<R>(&mut self, f: impl FnOnce(&mut Server<'c, 'm, Plain>) -> R) -> R {
        self.cache.turn();
        let from = self.outside.now();
        self.server.turn().unwrap();
        let r = f(&mut self.server);
        self.server.message();
        self.check(from, u64::MAX);
        r
    }

    fn check(&mut self, from: u64, most_evicted: u64) {
        let took = self.outside.now() - from;
        assert!(took <= LONGEST_TURN_MS, "a turn of {took} ms");
        let turn = self.cache.turn();
        assert!(turn.copied <= self.frames as u64 + self.again, "{turn:?}");
        assert!(turn.evicted <= most_evicted, "{turn:?}");
        self.reaches();
        let grows = self.grows.take();
        for left in self.cache.left() {
            let Some((id, size)) = self.object(left.memory) else {
                continue;
            };
            let shown = size.saturating_sub(left.page * BLOCK_SIZE as u64);
            let shown = shown.min(BLOCK_SIZE as u64) as usize;
            if shown == 0 {
                continue;
            }
            // Its octets that were nobody's when it left.
            let end = grows.filter(|(of, _)| *of == id).map_or(size, |(_, n)| n);
            let end = end.saturating_sub(left.page * BLOCK_SIZE as u64);
            let mut octets = left.octets;
            let mut page = Box::new(Block::ZERO);
            let mut s = self.server.storage().unwrap();
            match s.store().read_page(id, left.page, &mut page) {
                Ok(()) => {
                    if end < shown as u64 && page.0[..shown] != octets[..shown] {
                        octets[end as usize..].fill(0);
                    }
                    assert!(
                        page.0[..shown] == octets[..shown],
                        "page {} of {id} was evicted and isn't safe",
                        left.page
                    );
                }
                Err(e) => assert!(self.disk.is_faulty(), "{e:?}"),
            }
        }
        // What the check itself read is no part of a turn.
        self.cache.turn();
    }

    /// Every resident page is one that the server can find.
    fn reaches(&self) {
        let s = self.server.storage().unwrap();
        for (&Open { id, reach, .. }, slots) in (0..ROWS).filter_map(|row| s.table().get(row)) {
            let last = self.cache.last_resident(self.cache.of(slots).unwrap());
            assert!(last < Some(reach), "page {last:?} of {id}, over {reach}");
        }
    }

    /// The object that has this memory, and its size.
    fn object(&self, memory: Memory) -> Option<(ObjectId, u64)> {
        let mut s = self.server.storage()?;
        let mut open = (0..ROWS).filter_map(|row| s.table().get(row));
        let (open, _) = open.find(|(_, slots)| self.cache.of(slots) == Some(memory))?;
        let (id, manager) = (open.id, open.manager);
        Some((id, s.store().stat(id, manager).ok()?.size))
    }

    /// The memory object of an open object.
    pub fn memory(&self, id: ObjectId) -> Option<Memory> {
        let s = self.server.storage()?;
        let (_, slots) = s.table().get(s.table().find(&id)?)?;
        self.cache.of(slots)
    }

    /// Answers every page request that waits.
    pub fn serve(&mut self) {
        while let Some(asks) = self.cache.request() {
            self.cache.turn();
            let from = self.outside.now();
            let reads = self.disk.sim(|d| d.calls().0);
            self.server.fault(asks.badge, asks.offset);
            let reads = self.disk.sim(|d| d.calls().0) - reads;
            assert!(reads <= READS, "{reads} reads for one page");
            self.server.message();
            self.check(from, 0);
        }
    }

    /// Does what the server's loop does while no message comes, until it
    /// would wait. Gives the last answer for the memory server.
    pub fn idle(&mut self) -> Option<Done> {
        let mut answer = None;
        for _ in 0..100_000 {
            match self.server.step() {
                Step::Report => self.reports += 1,
                Step::Receive { until } => match until {
                    Some(at) if at <= self.outside.now() => {
                        self.server.nothing();
                    }
                    _ => return answer,
                },
                Step::Do(piece) => {
                    self.cache.turn();
                    let from = self.outside.now();
                    let done = self.server.work(piece);
                    assert!(done.is_none() || piece == Piece::Evict);
                    answer = done.or(answer);
                    self.check(from, GROUP.into());
                }
            }
        }
        panic!("the server never rests");
    }

    /// Asks for pages as the memory server does, and waits for the answer.
    pub fn reclaim(&mut self, pages: u32, phase: Phase, within_ms: u64) -> u32 {
        let ask = self.asks.ask(pages, phase, within_ms);
        self.server.rung();
        let done = self.idle().expect("an answer to a request to evict");
        assert_eq!(done.ask, ask);
        done.evicted
    }

    /// A client's access that ends: it waits for the page, and asks again if
    /// there is no frame. `Err` with a key: there is no such page now. None
    /// as the key: there is no frame to be had.
    pub fn access<R>(
        &mut self,
        memory: Memory,
        page: u64,
        mut access: impl FnMut(&Cache) -> Result<R, Not>,
    ) -> Result<R, Option<[u8; 36]>> {
        for tried in 0..10 {
            match access(&self.cache) {
                Ok(r) => return Ok(r),
                Err(Not::Gone) => panic!("the memory object is gone"),
                Err(Not::Waits) => self.serve(),
                Err(Not::Full) => {
                    let phase = [Phase::Clean, Phase::Dirty][tried.min(1)];
                    self.reclaim(4, phase, 20_000);
                }
            }
            if let Some(key) = self.cache.failed(memory, page) {
                return Err(Some(key));
            }
        }
        Err(None)
    }

    /// A client reads a page.
    pub fn read(&mut self, memory: Memory, page: u64) -> Result<Octets, Option<[u8; 36]>> {
        self.access(memory, page, |c| c.read(memory, page))
    }

    /// A client writes octets at this place of the object, over pages if
    /// need be.
    pub fn write(
        &mut self,
        memory: Memory,
        mut at: u64,
        mut octets: &[u8],
    ) -> Result<(), Option<[u8; 36]>> {
        while !octets.is_empty() {
            let (page, within) = (at / BLOCK_SIZE as u64, at as usize % BLOCK_SIZE);
            let (now, rest) = octets.split_at(octets.len().min(BLOCK_SIZE - within));
            self.access(memory, page, |c| c.write(memory, page, within, now))?;
            at += now.len() as u64;
            octets = rest;
        }
        Ok(())
    }
}
