// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The storage server's own logic on the fake kernel, over its simulated
//! disk, and the name service's sessions with it: what `crates/storage`'s
//! `wire` test has, less all that has to do with mapped pages.

use std::{cell::RefCell, rc::Rc};

use aspis_interfaces::aspis::{sequence::v1 as sequence, store::v1 as store};
use aspis_names::kept::{
    MANAGER, Randoms,
    clients::{LONG, Sequence, Store},
};
use aspis_object_id::Uuid;
use aspis_session::{
    Binder, Buffer, Long, Session, Until, Want,
    testing::{MEMORY, Node, Thread},
};
use aspis_storage::{
    disk::Line,
    open::{Slots, Table},
    pager::{Machine, Pager, Storage, Window},
    serve::{Server, Step},
    start,
    testing::{
        Cache, Outside,
        cache::slots_from,
        whole::{Around, Disk},
    },
    wire::{LIMITS, SEQUENCE, SERVED},
};
use aspis_store::{
    Block,
    testing::{Image, Room, Seeded},
};
use idl_rt::cap::Rights;

use crate::{place, site::Site};

pub const BLOCKS: u64 = 2048;

/// The kernel's memory objects, whose capabilities are in the server's slots
/// on the fake kernel too.
pub struct Slotted {
    cache: Cache,
    k: Thread,
}

impl Pager for Slotted {
    fn make(&mut self, slots: &Slots, pages: u64, badge: u64) -> bool {
        if !self.cache.make(slots, pages, badge) {
            return false;
        }
        let k = &self.k;
        k.object(slots.pager, "aspis.kernel.pager_object", Rights(15), false);
        k.object(slots.memory, MEMORY, Rights(3), false);
        true
    }

    fn make_read_only(&mut self, slots: &Slots) -> bool {
        self.cache.make_read_only(slots)
    }

    fn supply(&mut self, slots: &Slots, page: u64, from: &Block) {
        self.cache.supply(slots, page, from);
    }

    fn fail(&mut self, slots: &Slots, page: u64, key: &[u8; 36]) {
        Pager::fail(&mut self.cache, slots, page, key);
    }

    fn query(
        &mut self,
        slots: &Slots,
        first: u64,
        count: u32,
        clear: bool,
    ) -> Option<aspis_pager::clock::Pages> {
        self.cache.query(slots, first, count, clear)
    }

    fn clean(&mut self, slots: &Slots, first: u64, count: u64) -> bool {
        self.cache.clean(slots, first, count)
    }

    fn evict(&mut self, slots: &Slots, first: u64, count: u64) -> bool {
        self.cache.evict(slots, first, count)
    }

    fn resident(&mut self, slots: &Slots) -> Option<u64> {
        self.cache.resident(slots)
    }

    fn destroy(&mut self, slots: &Slots) {
        self.cache.destroy(slots);
        self.k.destroy(slots.pager);
        self.k.destroy(slots.memory);
    }
}

impl Window for Slotted {
    fn look(&mut self, slots: &Slots, first: u64, count: u32) -> bool {
        self.cache.look(slots, first, count)
    }

    fn copy(&mut self, at: u32, into: &mut Block) -> bool {
        self.cache.copy(at, into)
    }

    fn end(&mut self) {
        Window::end(&mut self.cache);
    }

    fn zero(&mut self, slots: &Slots, page: u64, from: usize) -> bool {
        self.cache.zero(slots, page, from)
    }
}

/// The node's clock, of which a count is a millisecond. What the server would
/// log is a fault of the test's, but where it says so.
pub struct Ticks {
    node: Node,
    lines: Rc<RefCell<Vec<String>>>,
}

impl start::Process for Ticks {
    fn now_ms(&mut self) -> u64 {
        self.node.now()
    }

    fn sleep_ms(&mut self, ms: u64) {
        self.node.pass(ms);
    }

    fn log(&mut self, line: std::fmt::Arguments<'_>) {
        self.lines.borrow_mut().push(line.to_string());
    }
}

pub struct Real;

impl Machine for Real {
    type Device = Disk;
    type Source = Seeded;
    type Memory = Slotted;
    type Process = Ticks;
    type Random = Outside;
}

fn leak<T>(t: T) -> &'static mut T {
    Box::leak(Box::new(t))
}

/// A node whose storage server runs.
pub struct World {
    pub node: Node,
    site: Site,
    around: Around,
    pub lines: Rc<RefCell<Vec<String>>>,
    storage: &'static RefCell<Storage<'static, Real>>,
}

/// The random bits that a test gives: each time other ones, or none.
#[derive(Clone, Default)]
pub struct Bits {
    pub drawn: Rc<std::cell::Cell<u8>>,
    /// How many of the next draws bring none, after as long as they may take.
    pub fail: Rc<std::cell::Cell<u32>>,
    node: Option<Node>,
}

impl Randoms for Bits {
    fn draw(&mut self, by: u64) -> Option<[u8; 5]> {
        if self.fail.get() > 0 {
            self.fail.set(self.fail.get() - 1);
            let node = self.node.as_ref().unwrap();
            node.pass(by.saturating_sub(node.now()));
            return None;
        }
        self.drawn.set(self.drawn.get() + 1);
        Some([self.drawn.get(); 5])
    }
}

/// The name service's clients of storage, of its counters and of the random
/// bits.
pub type Parts = (Store<'static, Thread>, Sequence<'static, Thread>, Bits);

impl World {
    /// A new volume.
    pub fn new() -> World {
        World::on(Around::new(1, BLOCKS, 64), 0)
    }

    /// One whose disk is what a crash left. `run` is larger than that of any
    /// run on it.
    pub fn after(image: Image, run: u16) -> World {
        let around = Around::new(1, BLOCKS, 64);
        around.disk.put(image);
        World::on(around, run)
    }

    fn on(around: Around, run: u16) -> World {
        let node = Node::new();
        let site = Site::new(&node, &SERVED).offers(SEQUENCE);
        around.cache.turn();
        let room = leak(Room::new(BLOCKS, 64));
        let device = around.disk.clone();
        let (mounted, _) = aspis_store::testing::mount(device, room.memory()).unwrap();
        let table = Table::new(run + 1, slots_from(1_000)).unwrap();
        let lines: Rc<RefCell<Vec<String>>> = Rc::default();
        let process = Ticks {
            node: node.clone(),
            lines: lines.clone(),
        };
        let (cache, random) = (around.cache.clone(), around.outside.clone());
        let mut of = None;
        let at = node.clone();
        site.start_as::<8, 11, 58, 1, 40, 0, _>(
            LIMITS,
            &[Some(MANAGER), Some(MANAGER + 1)],
            |k| {
                let memory = Slotted {
                    cache,
                    k: k.clone(),
                };
                let (line, page) = (leak(Line::new()), leak(Block::ZERO));
                let storage = Storage::new(mounted, line, page, table, memory, process, random);
                let storage = &*leak(RefCell::new(storage));
                of = Some(storage);
                Server::new(storage).unwrap()
            },
            // The rest of the program's loop, until it would wait.
            move |server: &mut Server<'static, 'static, Real>, roles| {
                server.grants(roles);
                server.message();
                for _ in 0..10_000 {
                    match server.step() {
                        Step::Receive { until: Some(until) } if until <= at.now() => {
                            server.nothing();
                        }
                        Step::Receive { .. } => return,
                        Step::Report => {}
                        Step::Do(piece) => {
                            server.work(piece);
                        }
                    }
                }
                panic!("the server never rests");
            },
        );
        World {
            node,
            site,
            around,
            lines,
            storage: of.unwrap(),
        }
    }

    /// The disk, to look at it or to give it a fault.
    pub fn disk(&self) -> &Disk {
        &self.around.disk
    }

    /// The key service has made this authority, and its counter with it.
    pub fn add_authority(&self, node: &Uuid) {
        self.storage
            .borrow_mut()
            .store()
            .add_authority(node)
            .unwrap();
    }

    /// The store itself, as no client sees it.
    pub fn store<R>(&self, f: impl FnOnce(&mut Raw<'_>) -> R) -> R {
        f(self.storage.borrow_mut().store())
    }

    /// The name service's clients, in its process `p`.
    pub fn parts(&self, p: &place::Process, mut bits: Bits) -> Parts {
        bits.node = Some(self.node.clone());
        let (k, caller) = (&p.k, p.caller());
        let grant = p.space.alloc().unwrap();
        self.site.grant_of(0, (k, grant));
        let mut binder = Binder::new(&caller, grant);
        let want = Want::all(&store::META, "names");
        let mut session = binder.bind_with(&want, Until::Never).unwrap();
        let at = p.space.alloc().unwrap();
        let pages = LONG as u64 / 4096;
        k.memory(at, pages as usize);
        let window = k.map(at, 0, pages, true).unwrap();
        let long = Long {
            copier: k.copier(pages + 1),
            answer: Vec::leak(vec![0; LONG]),
            out: Some(Buffer::new(k, p.space, at, window).unwrap()),
        };
        assert!(session.set_long(Some(long)).is_none());
        let offered = p.space.alloc().unwrap();
        self.site.offered((k, offered));
        let numbers = Session::borrowed(&caller, offered, sequence::MINOR);
        (
            Store::new(&caller, session),
            Sequence::new(&caller, numbers),
            bits,
        )
    }
}

/// The fake kernel's objects go with it.
impl Drop for World {
    fn drop(&mut self) {
        self.node.end();
    }
}

/// The store of the volume.
pub type Raw<'a> = aspis_store::Store<'static, Disk, Seeded>;
