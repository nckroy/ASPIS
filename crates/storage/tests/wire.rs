// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The server as its clients, the kernel and the memory server meet it: over
//! the call runtime, on the fake kernel, with sessions that were bound with
//! a grant. `crates/interfaces/tests/loopback.rs` makes the same calls to a
//! server that is written there.

#[path = "common/site.rs"]
mod site;

use std::{
    cell::{Cell, RefCell},
    collections::BTreeSet,
    rc::Rc,
};

use aspis_call::authorize::Bootstrap;
use aspis_interfaces::aspis::{
    lifecycle::v1 as lifecycle,
    memory::reclaim::v1::{self as reclaim, types::Phase},
    page_error::v1 as page_error,
    sequence::v1 as sequence,
    store::v1::{self as store, methods as m},
};
use aspis_object_id::{ObjectId, Uuid};
use aspis_pager::registry::{Done, Key};
use aspis_rt::slots::CSlot;
use aspis_session::{
    Binder, Buffer, Caller, Long, Parts, Session, Stop, Turn, Until, Want,
    testing::{Fault, MEMORY, Thread},
};
use aspis_storage::{
    calls::LONGEST_TURN_MS,
    disk::{HasSerial, Line, Serial},
    ear::{self, Listener},
    open::{MOST_EACH, ROWS, Slots, Table},
    pager::{Machine, Pager, Storage, Window},
    serve::{LARGEST, Lender, Server, Step},
    start,
    testing::{
        Cache, Outside,
        cache::{Memory, Not, slots_from},
        whole::{Around, Disk},
    },
    wire::{BUFFERS, LIFECYCLE, LIMITS, LONG, SERVED},
};
use aspis_store::{
    Block, BlockDevice, IoError, format, memory,
    testing::{
        self as testing_store, Room, Seeded, samples,
        scan::{self, Kind},
    },
};
use idl_rt::{
    cap::Rights,
    channel::CallOptions,
    error::{Disposition, ErrorKind, Outcome, RpcError},
    meta::InterfaceMeta,
    view::{Bytes, Seq, Unknown},
};
use site::{Process, Site};

const PAGE: u64 = 4096;
const BLOCKS: u64 = 2048;
/// The volume, as [`Around`] makes it.
const VOLUME: format::Volume = format::Volume {
    uuid: Uuid::from_octets([1; 16]),
    blocks: BLOCKS,
};
/// The managers' roles, by the places of their grants. The third has none.
const ROLES: [Option<u32>; 3] = [Some(7), Some(8), None];
const FIRST: u64 = 0;
const SECOND: u64 = 1;
const NOBODY: u64 = 2;

fn u() -> Unknown<'static> {
    Unknown::default()
}

fn object(n: u64) -> [u8; 32] {
    samples::object(n, [3; 5]).octets()
}

fn now() -> CallOptions {
    CallOptions::new(Until::Never.deadline())
}

/// What an error says, of whichever interface.
macro_rules! said {
    () => {
        |e| {
            let name = match &e.kind {
                ErrorKind::App(k) => k.name().unwrap(),
                ErrorKind::Rpc(k) => k.name().unwrap(),
                k => panic!("{k:?}"),
            };
            Said(name, e.outcome, e.disposition)
        }
    };
}

// ---- The machine ------------------------------------------------------------

/// The disk, whose calls take the node's time.
struct Slow {
    disk: Disk,
    node: aspis_session::testing::Node,
    takes: Rc<Cell<u64>>,
    at: AtDisk,
}

type AtDisk = Rc<RefCell<Option<Box<dyn FnOnce()>>>>;

impl Slow {
    fn call(&mut self) {
        self.node.pass(self.takes.get());
        let at = self.at.take();
        if let Some(at) = at {
            at();
        }
    }
}

impl BlockDevice for Slow {
    fn blocks(&self) -> u64 {
        self.disk.blocks()
    }

    fn read(&mut self, block: u64, into: &mut Block) -> Result<(), IoError> {
        self.call();
        self.disk.read(block, into)
    }

    fn write(&mut self, block: u64, from: &Block) -> Result<(), IoError> {
        self.call();
        self.disk.write(block, from)
    }

    fn flush(&mut self) -> Result<(), IoError> {
        self.call();
        self.disk.flush()
    }
}

impl HasSerial for Slow {
    fn serial(&mut self) -> Result<Option<Serial>, IoError> {
        self.call();
        self.disk.serial()
    }
}

/// The kernel's memory objects, whose capabilities are in the server's slots
/// on the fake kernel too.
struct Slotted {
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
        let k = &self.k;
        let to = (k, slots.read_only);
        k.node().give((k, slots.memory), to, Rights::READ, 0);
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

/// The server's side of the ear.
struct Hears {
    ear: Rc<ear::Ear>,
    seen: ear::Seen,
    done: Rc<RefCell<Vec<Done>>>,
}

impl Lender for Hears {
    fn asked(&mut self) -> Option<ear::Asked> {
        self.ear.take(&mut self.seen)
    }

    fn done(&mut self, done: Done) {
        self.done.borrow_mut().push(done);
    }
}

/// The node's clock, of which a count is a millisecond.
struct Ticks {
    node: aspis_session::testing::Node,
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

struct Real;

impl Machine for Real {
    type Device = Slow;
    type Source = Seeded;
    type Memory = Slotted;
    type Process = Ticks;
    type Random = Outside;
}

type Volume = RefCell<Storage<'static, Real>>;

fn leak<T>(t: T) -> &'static mut T {
    Box::leak(Box::new(t))
}

/// A node with the storage server, which can restart.
struct World {
    node: aspis_session::testing::Node,
    site: Site,
    around: Around,
    takes: Rc<Cell<u64>>,
    /// The answers for the memory server.
    done: Rc<RefCell<Vec<Done>>>,
    lines: Rc<RefCell<Vec<String>>>,
    /// How often the server reported that it has failed.
    reports: Rc<Cell<u32>>,
    /// The server's longest turn.
    longest: Rc<Cell<u64>>,
    run: Cell<Option<(&'static Volume, Key)>>,
    /// The thread that is the server's ear, and its endpoint.
    ear: RefCell<Option<(Thread, CSlot)>>,
    /// What happens at the next call of the disk's.
    at_disk: AtDisk,
    runs: Cell<u16>,
    /// The roles of the grants, by their places.
    roles: Vec<Option<u32>>,
    /// How many nodes of its tree the store keeps in memory from the next
    /// start on.
    nodes: Cell<usize>,
}

impl World {
    fn new() -> World {
        World::with(&ROLES)
    }

    /// One with a grant for each of these roles.
    fn with(roles: &[Option<u32>]) -> World {
        testing_store::restart(0);
        let node = aspis_session::testing::Node::new();
        let w = World {
            site: Site::new(&node, &SERVED).offers(LIFECYCLE),
            node,
            around: Around::new(1, BLOCKS, 64),
            takes: Rc::default(),
            done: Rc::default(),
            lines: Rc::default(),
            reports: Rc::default(),
            longest: Rc::default(),
            run: Cell::new(None),
            runs: Cell::new(0),
            ear: RefCell::new(None),
            at_disk: Rc::default(),
            roles: roles.to_vec(),
            nodes: Cell::new(64),
        };
        w.start();
        w
    }

    fn start(&self) {
        self.around.cache.end();
        self.around.cache.turn();
        self.runs.set(self.runs.get() + 1);
        let (disk, node) = (self.around.disk.clone(), self.node.clone());
        let device = Slow {
            disk,
            node: node.clone(),
            takes: self.takes.clone(),
            at: self.at_disk.clone(),
        };
        let room = leak(Room::new(BLOCKS, self.nodes.get()));
        let (mounted, _) = testing_store::mount(device, room.memory()).unwrap();
        let table = Table::new(self.runs.get(), slots_from(1_000)).unwrap();
        let process = Ticks {
            node,
            lines: self.lines.clone(),
        };
        let ear = Rc::new(ear::Ear::new());
        self.start_ear(ear.clone());
        let lender = leak(Hears {
            ear,
            seen: ear::Seen::default(),
            done: self.done.clone(),
        });
        let server_now = self.node.clone();
        let (random, reports) = (self.around.outside.clone(), self.reports.clone());
        let longest = self.longest.clone();
        let run = &self.run;
        let cache = self.around.cache.clone();
        self.site.start_as::<8, 11, 58, 1, 40, 0, _>(
            LIMITS,
            &self.roles,
            |k| {
                let memory = Slotted {
                    cache,
                    k: k.clone(),
                };
                let (line, page) = (leak(Line::new()), leak(Block::ZERO));
                let storage = Storage::new(mounted, line, page, table, memory, process, random);
                let storage: &'static Volume = leak(RefCell::new(storage));
                let mut server = Server::new(storage).unwrap();
                server.lends(lender);
                run.set(Some((storage, server.key())));
                server
            },
            // The rest of the program's loop, until it would wait.
            move |server: &mut Server<'static, 'static, Real>, roles, _| {
                let now = || server_now.now();
                server.grants(roles);
                server.message();
                for _ in 0..10_000 {
                    longest.set(server.longest());
                    match server.step() {
                        // Something is due, and no message was there.
                        Step::Receive { until: Some(at) } if at <= now() => server.nothing(),
                        Step::Receive { .. } => return,
                        Step::Report => reports.set(reports.get() + 1),
                        Step::Do(piece) => {
                            server.work(piece);
                        }
                    }
                }
                panic!("the server never rests");
            },
        );
    }

    /// Starts the ear's thread. It is in a process of its own here, and its
    /// bell is a message that says nothing.
    fn start_ear(&self, ear: Rc<ear::Ear>) {
        use aspis_session::Kernel;
        let bell = self.node.process();
        let on = bell.slot(1);
        let nobody = aspis_call::badge::Badge::kernel(0).unwrap().0;
        self.site.send_right(nobody, (&bell, on));
        let request = kmsg::PageRequest {
            offset: 0,
            length: 1,
            access: kmsg::Access::Read,
        };
        let mut said = [0; kmsg::MAX_LEN];
        let len = kmsg::page_request(&request, &mut said);
        // It says nothing while the server works.
        let ring = move || bell.nb_send(on, &said[..len]);

        let Process { k, space, .. } = Process::new(&self.node);
        let (endpoint, reply) = (k.slot(1), k.slot(2));
        k.endpoint(endpoint);
        k.reply_object(reply);
        let parts = Parts {
            endpoint,
            reply,
            limits: ear::LIMITS,
            epoch: 1,
            served: &[],
            long: None,
        };
        let caller = Caller {
            kernel: k.clone(),
            space,
            prefix: || Some(*b"storage2"),
            timing: site::T,
        };
        let mut sessions = ear::Sessions::<Thread>::start(parts, &caller, Bootstrap).unwrap();
        let (ear, node) = (leak(ear), self.node.clone());
        let mut listener = Listener::new(ear, 1_000, move || node.now(), ring);
        let mut buf = vec![0; 2_048];
        self.node.serve(&k, endpoint, move || {
            loop {
                match sessions.turn(&mut listener, &mut buf) {
                    Turn::Message => {}
                    Turn::Stop(Stop::Canceled) => return,
                    t => panic!("{t:?}"),
                }
            }
        });
        *self.ear.borrow_mut() = Some((k, endpoint));
    }

    /// The memory server, as a client of the ear's endpoint, or of the
    /// clients' one.
    fn asker(&self, on_the_ear: bool) -> Asker {
        let process = Process::new(&self.node);
        let on = process.k.slot(1);
        let key = self.run.get().unwrap().1;
        let badge = aspis_call::badge::Badge::kernel(key.value()).unwrap().0;
        match &*self.ear.borrow() {
            Some((k, endpoint)) if on_the_ear => {
                let to = (&process.k, on);
                self.node.give((k, *endpoint), to, Rights(14), badge);
            }
            _ => self.site.send_right(badge, (&process.k, on)),
        }
        Asker {
            node: self.node.clone(),
            to: reclaim::Client {
                channel: Session::<_>::borrowed(&process.caller(), on, 0),
            },
        }
    }

    fn restart(&self) {
        self.site.stop();
        if let Some((k, endpoint)) = self.ear.take() {
            self.node.stop(&k, endpoint);
        }
        self.start();
    }

    fn volume(&self) -> &'static Volume {
        self.run.get().unwrap().0
    }

    /// The memory object of an open object.
    fn memory(&self, n: u64) -> Memory {
        let s = self.volume().borrow();
        let row = s.table().find(&ObjectId::from_octets(object(n))).unwrap();
        self.around.cache.of(s.table().get(row).unwrap().1).unwrap()
    }

    /// Whether an object is open.
    fn is_open(&self, n: u64) -> bool {
        let s = self.volume().borrow();
        s.table().find(&ObjectId::from_octets(object(n))).is_some()
    }

    /// The kernel sends the page requests that wait.
    fn faults(&self) {
        let kernel = self.node.process();
        while let Some(asks) = self.around.cache.request() {
            let badge = aspis_call::badge::Badge::kernel(asks.badge).unwrap().0;
            let on = kernel.slot(1);
            self.site.send_right(badge, (&kernel, on));
            let mut out = [0; kmsg::MAX_LEN];
            let request = kmsg::PageRequest {
                offset: asks.offset,
                length: 1,
                access: kmsg::Access::Read,
            };
            let len = kmsg::page_request(&request, &mut out);
            use aspis_session::Kernel;
            kernel.send(on, &out[..len], &[None; 3], None).unwrap();
            kernel.delete(on);
        }
    }
}

/// The memory server's side of its requests.
struct Asker {
    node: aspis_session::testing::Node,
    to: reclaim::Client<Session<'static, Thread>>,
}

impl Asker {
    fn evict(&mut self, ask: u64, pages: u32, phase: Phase, within: u64) {
        let req = reclaim::methods::evict::Request {
            job: 1,
            ask,
            pages,
            phase,
            unknown_: u(),
        };
        let until = Until::At(self.node.now() + within);
        let by = CallOptions::new(until.deadline());
        self.to.evict(&by, req).unwrap();
    }
}

/// A process with a session of the store.
struct Client {
    process: Process,
    c: store::Client<Session<'static, Thread, LONG>>,
}

impl Client {
    fn new(w: &World, role: u64) -> Client {
        let process = Process::new(&w.node);
        w.site.grant_of(role, (&process.k, process.k.slot(1)));
        let c = store::Client {
            channel: long_session(&process),
        };
        Client { process, c }
    }

    /// The octets of a page up to the last that isn't zero, and the object's
    /// size.
    fn read_page(&mut self, n: u64, page: u64) -> Result<(Vec<u8>, u64), Said> {
        let req = m::read_page::Request {
            object: object(n),
            page,
            unknown_: u(),
        };
        let got = self.c.read_page(&now(), req).map_err(said!())?;
        Ok((got.data.iter().copied().collect(), got.size))
    }

    fn write_page(&mut self, n: u64, page: u64, data: &[u8]) -> Result<(), Said> {
        let req = m::write_page::Request {
            object: object(n),
            page,
            data: Bytes::Borrowed(data),
            unknown_: u(),
        };
        let r = self.c.write_page(&now(), req);
        r.map(|_| ()).map_err(said!())
    }

    /// One call of a search: what it found, and whether there is no more. In
    /// no store here is anything missing.
    fn objects(&mut self, from_start: bool) -> Result<(Vec<[u8; 32]>, bool), Said> {
        let (found, done, missing) = self.part(from_start)?;
        assert!(!missing);
        Ok((found, done))
    }

    /// The same of a store that may be damaged. The last one says whether
    /// something is missing.
    fn part(&mut self, from_start: bool) -> Result<(Vec<[u8; 32]>, bool, bool), Said> {
        let req = m::objects::Request {
            from_start,
            unknown_: u(),
        };
        let got = self.c.objects(&now(), req).map_err(said!())?;
        Ok((got.objects.iter().collect(), got.done, got.missing))
    }

    /// A whole search, and the calls that it took.
    fn search(&mut self) -> (Vec<[u8; 32]>, u32) {
        let (mut all, mut calls) = (Vec::new(), 0);
        loop {
            let (found, done) = self.objects(calls == 0).unwrap();
            all.extend(found);
            calls += 1;
            if done {
                return (all, calls);
            }
            assert!(calls < 1_000, "no end");
        }
    }

    fn create(&mut self, n: u64, size: u64, maximum: u64) -> Result<Pair, Said> {
        let req = m::create::Request {
            object: object(n),
            size,
            maximum,
            unknown_: u(),
        };
        let mut got = self.c.create(&now(), req).map_err(said!())?;
        let memory = got.caps.take(got.reply.memory).unwrap();
        let of = &page_error::META;
        let errors = got.caps.take_session(got.reply.errors, of, 0).unwrap();
        Ok(self.pair(memory, errors, size))
    }

    fn open(&mut self, n: u64, maximum: u64) -> Result<Pair, Said> {
        let req = m::open::Request {
            object: object(n),
            maximum,
            unknown_: u(),
        };
        let mut got = self.c.open(&now(), req).map_err(said!())?;
        let memory = got.caps.take(got.reply.memory).unwrap();
        let of = &page_error::META;
        let errors = got.caps.take_session(got.reply.errors, of, 0).unwrap();
        let size = got.reply.size;
        Ok(self.pair(memory, errors, size))
    }

    fn open_read_only(&mut self, n: u64) -> Result<Pair, Said> {
        let req = m::open_read_only::Request {
            object: object(n),
            unknown_: u(),
        };
        let mut got = self.c.open_read_only(&now(), req).map_err(said!())?;
        let memory = got.caps.take(got.reply.memory).unwrap();
        let of = &page_error::META;
        let errors = got.caps.take_session(got.reply.errors, of, 0).unwrap();
        let size = got.reply.size;
        Ok(self.pair(memory, errors, size))
    }

    fn pair(&self, memory: CSlot, errors: CSlot, size: u64) -> Pair {
        Pair {
            memory,
            errors: page_error::Client {
                channel: Session::new(&self.process.caller(), errors, 0),
            },
            size,
        }
    }

    fn resize(&mut self, n: u64, size: u64) -> Result<(), Said> {
        let req = m::resize::Request {
            object: object(n),
            size,
            unknown_: u(),
        };
        self.c.resize(&now(), req).map(|_| ()).map_err(said!())
    }

    fn commit(&mut self, set: &[u64]) -> Result<(), Said> {
        let ids: Vec<_> = set.iter().map(|n| object(*n)).collect();
        let req = m::commit::Request {
            objects: Seq::Slice(&ids),
            unknown_: u(),
        };
        self.c.commit(&now(), req).map(|_| ()).map_err(said!())
    }

    fn delete(&mut self, n: u64) -> Result<(), Said> {
        let req = m::delete::Request {
            object: object(n),
            unknown_: u(),
        };
        self.c.delete(&now(), req).map(|_| ()).map_err(said!())
    }

    fn close(&mut self, n: u64) -> Result<(), Said> {
        let req = m::close::Request {
            object: object(n),
            unknown_: u(),
        };
        self.c.close(&now(), req).map(|_| ()).map_err(said!())
    }

    fn revert(&mut self, n: u64) -> Result<(), Said> {
        let req = m::revert::Request {
            object: object(n),
            unknown_: u(),
        };
        self.c.revert(&now(), req).map(|_| ()).map_err(said!())
    }

    fn attribute(&mut self, n: u64, attribute: u32) -> Result<Vec<u8>, Said> {
        let req = m::attribute::Request {
            object: object(n),
            attribute,
            unknown_: u(),
        };
        let got = self.c.attribute(&now(), req).map_err(said!())?;
        Ok(got.value.iter().copied().collect())
    }

    fn set_attribute(&mut self, n: u64, attribute: u32, value: &[u8]) -> Result<(), Said> {
        let req = m::set_attribute::Request {
            object: object(n),
            attribute,
            value: Bytes::Borrowed(value),
            unknown_: u(),
        };
        self.c
            .set_attribute(&now(), req)
            .map(|_| ())
            .map_err(said!())
    }

    fn remove_attribute(&mut self, n: u64, attribute: u32) -> Result<(), Said> {
        let req = m::remove_attribute::Request {
            object: object(n),
            attribute,
            unknown_: u(),
        };
        let r = self.c.remove_attribute(&now(), req);
        r.map(|_| ()).map_err(said!())
    }

    fn info(&mut self) -> Result<(u32, u64, u64), Said> {
        let got = self.c.info(&now(), m::info::Request { unknown_: u() });
        let got = got.map_err(said!())?;
        Ok((got.block_size, got.blocks, got.available))
    }

    /// The rights of a memory capability that it got.
    fn rights(&self, p: &Pair) -> Rights {
        let held = self.process.k.holds(p.memory).unwrap();
        assert_eq!(held.interface, Some(MEMORY));
        held.rights
    }
}

/// A session of the store with memory for long messages both ways.
fn long_session(process: &Process) -> Session<'static, Thread, LONG> {
    let mut binder = Binder::new(&process.caller(), process.k.slot(1));
    let want = Want::all(&store::META, "client");
    let mut session = binder.bind_with(&want, Until::Never).unwrap();
    let k = &process.k;
    let at = process.space.alloc().unwrap();
    k.memory(at, LONG / 4096);
    let window = k.map(at, 0, LONG as u64 / PAGE, true).unwrap();
    let long = Long {
        copier: k.copier(LONG as u64 / PAGE + 1),
        answer: Vec::leak(vec![0; LONG]),
        out: Some(Buffer::new(k, process.space, at, window).unwrap()),
    };
    assert!(session.set_long(Some(long)).is_none());
    session
}

/// Binds an interface of the server with the process's grant.
fn bind(process: &Process, interface: &'static InterfaceMeta) -> Session<'static, Thread> {
    let mut binder = Binder::new(&process.caller(), process.k.slot(1));
    let want = Want::all(interface, "client");
    binder.bind(&want, Until::Never).unwrap()
}

/// What a reply gives with an open object.
struct Pair {
    memory: CSlot,
    errors: page_error::Client<Session<'static, Thread>>,
    size: u64,
}

impl Pair {
    fn why(&mut self, offset: u64) -> Result<(u64, u64), Said> {
        let req = page_error::methods::page_error::Request {
            offset,
            unknown_: u(),
        };
        let got = self.errors.page_error(&now(), req).map_err(said!())?;
        Ok((got.offset, got.length))
    }
}

/// An error: its name, its outcome and whether to try again.
#[derive(Clone, Copy, PartialEq, Debug)]
struct Said(&'static str, Outcome, Disposition);

impl Said {
    fn refused(name: &'static str) -> Said {
        Said(name, Outcome::Refused, Disposition::NONE)
    }

    fn failed(name: &'static str) -> Said {
        Said(name, Outcome::Failed, Disposition::NONE)
    }
}

fn refused<R>(r: Result<R, Said>, name: &'static str) {
    assert_eq!(r.map(|_| ()), Err(Said::refused(name)));
}

// ---- The loopback's calls -----------------------------------------------------

/// `loopback.rs`'s `a_manager_keeps_an_object`.
#[test]
fn a_manager_keeps_an_object() {
    let w = World::new();
    let mut c = Client::new(&w, FIRST);
    let one = c.create(1, 5000, 100_000).unwrap();
    assert_eq!(c.rights(&one), Rights(3));
    let value = [7; 512];
    c.set_attribute(1, 0x100, &value).unwrap();
    c.commit(&[1]).unwrap();

    refused(c.create(1, 0, 0), "object_exists");
    refused(c.create(2, LARGEST + 1, 0), "too_large");
    refused(c.create(2, 0, u64::MAX), "too_large");
    refused(c.create(2, LARGEST, 0), "no_space");
    let mut wrong = object(9);
    wrong[..16].fill(0);
    let invalid = m::create::Request {
        object: wrong,
        size: 0,
        maximum: 0,
        unknown_: u(),
    };
    let r = c.c.create(&now(), invalid).map(|_| ()).map_err(said!());
    refused(r, "invalid_object");
    refused(c.resize(1, 100_001), "over_maximum");
    refused(c.open(1, 200_000), "over_maximum");
    refused(c.open(3, 0), "no_such_object");
    refused(c.commit(&[]), "invalid_set");
    refused(c.commit(&[1, 1]), "invalid_set");
    refused(c.commit(&[1, 3]), "no_such_object");
    refused(c.set_attribute(1, 1, &[]), "invalid_attribute");

    // An open object has one memory object, whoever opens it and how.
    c.resize(1, 9000).unwrap();
    let again = c.open(1, 0).unwrap();
    assert_eq!(again.size, 9000);
    let reader = c.open_read_only(1).unwrap();
    assert_eq!((reader.size, c.rights(&reader)), (9000, Rights::READ));
    let object_of = |p: &Pair| c.process.k.holds(p.memory).unwrap().object;
    assert_eq!(object_of(&one), object_of(&again));
    assert_eq!(object_of(&one), object_of(&reader));

    assert_eq!(c.attribute(1, 0x100).unwrap(), value);
    c.remove_attribute(1, 0x100).unwrap();
    refused(c.remove_attribute(1, 0x100), "no_such_attribute");
    refused(c.attribute(1, 0x100), "no_such_attribute");

    // Closed, it opens again for more octets. The capabilities are gone.
    c.close(1).unwrap();
    for p in [&one, &again, &reader] {
        assert!(c.process.k.holds(p.memory).is_none());
    }
    let _ = c.open(1, 200_000).unwrap();
    c.resize(1, 200_000).unwrap();
    let (block_size, blocks, available) = c.info().unwrap();
    assert_eq!((block_size, blocks), (4096, BLOCKS));
    assert!(available > 0 && available < BLOCKS * PAGE);

    // A revert goes back to the last commit, and closes the object.
    c.revert(1).unwrap();
    assert!(!w.is_open(1));
    assert_eq!(c.open(1, 0).unwrap().size, 5000);
    refused(c.revert(3), "no_such_object");
    c.delete(1).unwrap();
    refused(c.open(1, 0), "no_such_object");
    c.revert(1).unwrap();
    assert_eq!(c.open(1, 0).unwrap().size, 5000);

    // A deletion counts once it is committed.
    c.delete(1).unwrap();
    refused(c.open(1, 0), "no_such_object");
    refused(c.create(1, 0, 0), "object_exists");
    c.commit(&[1]).unwrap();
    let _ = c.create(1, 0, 0).unwrap();

    // A device that fails.
    w.around.disk.fault(|d| d.fail_flush(0, true));
    assert_eq!(c.commit(&[1]), Err(Said::failed("media_error")));
    let offline = Said("volume_offline", Outcome::Refused, Disposition::LATER);
    assert_eq!(c.commit(&[1]), Err(offline));
    // Nothing went wrong that the server would write down.
    assert_eq!(w.lines.borrow().len(), 0, "{:?}", w.lines);
}

/// `loopback.rs`'s `a_minting_server_takes_sequence_blocks`.
#[test]
fn a_minting_server_takes_sequence_blocks() {
    let w = World::new();
    let authority = [0x11; 16];
    {
        let mut s = w.volume().borrow_mut();
        let id = Uuid::from_octets(authority);
        s.store().add_authority(&id).unwrap();
    }
    let c = Client::new(&w, NOBODY);
    let mut c = sequence::Client {
        channel: bind(&c.process, &sequence::META),
    };
    let mut reserve = |authority, count| {
        let req = sequence::methods::reserve::Request {
            authority,
            count,
            unknown_: u(),
        };
        let got = c.reserve(&now(), req).map_err(said!())?;
        Ok((got.first, got.last))
    };
    let mut next = None;
    for count in [1, 100, sequence::consts::MAX_BLOCK] {
        let (first, last) = reserve(authority, count).unwrap();
        assert_eq!(last - first + 1, u64::from(count));
        assert!(next.is_none_or(|n| n == first));
        next = Some(last + 1);
    }
    refused(reserve([0x22; 16], 1), "no_such_authority");
    refused(reserve(authority, 0), "invalid_count");
    let over = sequence::consts::MAX_BLOCK + 1;
    refused(reserve(authority, over), "invalid_count");
    w.around.disk.fault(|d| d.fail_flush(0, true));
    let offline = Said("volume_offline", Outcome::Failed, Disposition::LATER);
    for _ in 0..2 {
        assert_eq!(reserve(authority, 1), Err(offline));
    }
}

/// `loopback.rs`'s `a_fault_handler_asks_why_a_page_isnt_there`.
#[test]
fn a_fault_handler_asks_why_a_page_isnt_there() {
    let w = World::new();
    let mut c = Client::new(&w, FIRST);
    let mut one = c.create(1, 3 * PAGE - 5, 0).unwrap();
    for offset in [0, 4096, 8191, 3 * PAGE - 1] {
        assert_eq!(one.why(offset), Ok((offset / PAGE * PAGE, PAGE)));
    }
    assert_eq!(one.why(3 * PAGE), Err(Said::failed("past_end")));
    c.commit(&[1]).unwrap();
    // It asks the disk each time.
    let memory = w.memory(1);
    let cache = &w.around.cache;
    assert!(cache.read(memory, 1).is_err());
    w.faults();
    cache.write(memory, 1, 0, &[9; PAGE as usize]).unwrap();
    c.commit(&[1]).unwrap();
    // The page's block, by the write that made it: the only one of a page
    // so far.
    let at = w.around.disk.sim(|d| {
        let written = scan::writes(d, &testing_store::KEY, &VOLUME);
        let mut pages = written.iter().filter(|(kind, _)| *kind == Kind::Page);
        let (_, page) = pages.next().unwrap();
        assert!(pages.next().is_none(), "more than one page");
        page.address
    });
    w.around.disk.fault(|d| d.break_block(at));
    assert_eq!(one.why(5000), Err(Said::failed("media_error")));
    w.around.disk.mend();
    assert!(one.why(5000).is_ok());
    // The session outlives the memory, and says why that has no page.
    c.close(1).unwrap();
    assert!(one.why(5000).is_ok());
    c.delete(1).unwrap();
    assert_eq!(one.why(0), Err(Said::failed("object_deleted")));
    // One that was bound names no object.
    let mut bound = page_error::Client {
        channel: bind(&c.process, &page_error::META),
    };
    let req = page_error::methods::page_error::Request {
        offset: 0,
        unknown_: u(),
    };
    let e = bound.page_error(&now(), req).unwrap_err();
    assert!(matches!(e.kind, ErrorKind::Rpc(RpcError::NoSuchObject(_))));
}

/// An ID is free once its object's deletion is committed. The session that
/// says why the first object has no page says nothing of the next one, if
/// that is another manager's.
#[test]
fn page_errors_of_an_id_that_another_manager_has() {
    let w = World::new();
    let (mut a, mut b) = (Client::new(&w, FIRST), Client::new(&w, SECOND));
    let mut old = a.create(1, PAGE, 0).unwrap();
    a.commit(&[1]).unwrap();
    a.delete(1).unwrap();
    a.commit(&[1]).unwrap();
    let deleted = Err(Said::failed("object_deleted"));
    assert_eq!(old.why(0), deleted);
    let mut new = b.create(1, 5 * PAGE, 0).unwrap();
    refused(a.open_read_only(1), "no_such_object");
    for offset in [0, 4 * PAGE, 5 * PAGE] {
        assert_eq!(old.why(offset), deleted);
    }
    // B's own says all of it.
    assert_eq!(new.why(4 * PAGE), Ok((4 * PAGE, PAGE)));
    assert_eq!(new.why(5 * PAGE), Err(Said::failed("past_end")));
    // Nor does B's say anything once the ID is A's again.
    b.delete(1).unwrap();
    b.commit(&[1]).unwrap();
    let mut again = a.create(1, PAGE, 0).unwrap();
    assert_eq!(new.why(0), deleted);
    assert_eq!(again.why(0), Ok((0, PAGE)));
}

// ---- Who asks -------------------------------------------------------------------

/// Two managers, and one session that has no role.
#[test]
fn a_session_is_its_grants_role() {
    let w = World::new();
    let (mut a, mut b) = (Client::new(&w, FIRST), Client::new(&w, SECOND));
    let mut nobody = Client::new(&w, NOBODY);
    let _one = a.create(1, PAGE, 0).unwrap();
    a.set_attribute(1, 0x100, &[5]).unwrap();
    a.commit(&[1]).unwrap();
    b.create(2, PAGE, 0).unwrap();
    let free = w.volume().borrow_mut().store().info().available;
    for c in [&mut b, &mut nobody] {
        // Another's, and one that isn't there: the same answer.
        for n in [1, 3] {
            refused(c.open(n, 0), "no_such_object");
            refused(c.open_read_only(n), "no_such_object");
            refused(c.resize(n, 0), "no_such_object");
            refused(c.commit(&[n]), "no_such_object");
            refused(c.delete(n), "no_such_object");
            refused(c.attribute(n, 0x100), "no_such_object");
            refused(c.set_attribute(n, 0x100, &[]), "no_such_object");
            refused(c.remove_attribute(n, 0x100), "no_such_object");
            refused(c.close(n), "no_such_object");
            refused(c.revert(n), "no_such_object");
        }
    }
    refused(b.commit(&[2, 1]), "no_such_object");
    refused(nobody.create(4, 0, 0), "method_not_granted");
    refused(nobody.info(), "method_not_granted");
    assert_eq!(a.attribute(1, 0x100).unwrap(), [5]);
    assert_eq!(w.volume().borrow_mut().store().info().available, free);
    // The same role with another session, and after a restart.
    let mut again = Client::new(&w, FIRST);
    assert_eq!(again.open(1, 0).unwrap().size, PAGE);
    w.restart();
    let mut again = Client::new(&w, FIRST);
    assert_eq!(again.open(1, 0).unwrap().size, PAGE);
    refused(again.open(2, 0), "no_such_object");
}

/// A client that opens and opens, and keeps every session it gets, runs out
/// of its own account. Another manager gets what it asks for.
#[test]
fn one_client_uses_up_its_own_share() {
    let w = World::new();
    let (mut a, mut b) = (Client::new(&w, FIRST), Client::new(&w, SECOND));
    a.create(1, PAGE, 0).unwrap();
    let mut kept = Vec::new();
    let last = loop {
        assert!(kept.len() < 100, "no end");
        match a.open(1, 0) {
            Ok(p) => kept.push(p),
            Err(e) => break e,
        }
    };
    println!("{} sessions, then {last:?}", kept.len());
    assert_eq!(last.1, Outcome::Refused);
    assert!(kept.len() >= MOST_EACH, "{} sessions", kept.len());
    // Nothing is open for a refusal.
    refused(a.create(2, 0, 0).map(|_| ()), last.0);
    assert!(!w.is_open(2));
    refused(a.delete(2), "no_such_object");
    let two = b.create(2, PAGE, 0).unwrap();
    b.commit(&[2]).unwrap();
    drop(two);
    // What it gives back it can have again.
    kept.clear();
    a.create(3, 0, 0).unwrap();
}

/// The rows run out as `too_many_open` says, each manager's at half.
#[test]
fn too_many_open() {
    let w = World::new();
    let (mut a, mut b) = (Client::new(&w, FIRST), Client::new(&w, SECOND));
    for n in 0..MOST_EACH as u64 {
        a.create(n + 1, 0, 0).unwrap();
        b.create(n + 101, 0, 0).unwrap();
    }
    for (c, n) in [(&mut a, 50), (&mut b, 150)] {
        refused(c.create(n, 0, 0), "too_many_open");
        assert!(!w.is_open(n));
    }
    let open = (0..ROWS).filter(|r| w.volume().borrow().table().get(*r).is_some());
    assert_eq!(open.count(), ROWS);
    a.close(3).unwrap();
    a.create(50, 0, 0).unwrap();
}

/// The sizes of the call runtime's tables are what the limits need, and the
/// shares are of this many buffers.
#[test]
fn the_tables_are_as_large_as_the_limits_need() {
    use aspis_call::limits::{Table as Shares, Tables};
    let t = Tables::for_limits(&LIMITS).unwrap();
    let sizes = (t.accounts, t.badges, t.streams, t.cells, t.marks);
    println!("{sizes:?}, {LIMITS:?}");
    assert_eq!((LIMITS.grants, sizes), (8, (11, 58, 0, 40, 0)));
    let Shares { total, floor, max } = BUFFERS;
    let clients = t.accounts as u16 - 1;
    // Each account has one, and one that asks on more sessions gets two more.
    assert_eq!((total, floor, max), (clients + 2, 1, 2));
}

/// With a grant for each of eight managers, each can always have its three
/// objects open. One alone gets what the others may not need, and is told to
/// come back later for more.
#[test]
fn every_manager_has_its_three_rows() {
    let roles: Vec<_> = (1..=8).map(Some).collect();
    let w = World::with(&roles);
    let mut all: Vec<Client> = (0..8).map(|i| Client::new(&w, i)).collect();
    let of = |manager: usize, i: u64| manager as u64 * 100 + i;
    // Nobody else has called, and their rows are kept.
    let mut greedy = 0;
    while all[0].create(of(0, greedy), 0, 0).is_ok() {
        greedy += 1;
    }
    assert_eq!(greedy, ROWS as u64 - 7 * 3);
    let later = Said::refused("too_many_open");
    assert_eq!(all[0].create(of(0, 50), 0, 0).map(|_| ()), Err(later));
    for (manager, c) in all.iter_mut().enumerate().skip(1) {
        for i in 0..3 {
            c.create(of(manager, i), 0, 0).unwrap();
        }
        refused(c.create(of(manager, 3), 0, 0), "too_many_open");
    }
    // What the greedy one gives back is anybody's.
    all[0].close(of(0, 0)).unwrap();
    all[5].create(of(5, 3), 0, 0).unwrap();
    refused(all[0].open(of(0, 0), 0), "too_many_open");
    // What one of the others closes is kept for it.
    all[3].close(of(3, 1)).unwrap();
    refused(all[0].open(of(0, 0), 0), "too_many_open");
    refused(all[5].create(of(5, 4), 0, 0), "too_many_open");
    all[3].open(of(3, 1), 0).unwrap();
}

// ---- Pages by a call ----------------------------------------------------------------

/// Pages of objects that aren't open, whole and in long messages both ways.
#[test]
fn a_manager_reads_and_writes_pages() {
    let w = World::new();
    let (mut a, mut b) = (Client::new(&w, FIRST), Client::new(&w, SECOND));
    let mut nobody = Client::new(&w, NOBODY);
    let _one = a.create(1, 2 * PAGE + 100, 0).unwrap();
    // It is open, so its pages are in its memory.
    refused(a.read_page(1, 0), "object_is_open");
    refused(a.write_page(1, 0, &[1]), "object_is_open");
    a.close(1).unwrap();
    let full: Vec<u8> = (0..PAGE).map(|i| (i % 251) as u8 + 1).collect();
    let size = 2 * PAGE + 100;
    assert_eq!(a.read_page(1, 0), Ok((vec![], size)));
    a.write_page(1, 0, &full).unwrap();
    a.write_page(1, 1, &[0, 0, 9, 0, 0]).unwrap();
    assert_eq!(a.read_page(1, 0), Ok((full.clone(), size)));
    assert_eq!(a.read_page(1, 1), Ok((vec![0, 0, 9], size)));
    // What it leaves out is zeros, and not what was there.
    a.write_page(1, 0, &full[..5]).unwrap();
    assert_eq!(a.read_page(1, 0), Ok((full[..5].to_vec(), size)));
    a.write_page(1, 0, &full).unwrap();
    refused(a.read_page(1, 3), "past_end");
    refused(a.write_page(1, 3, &[1]), "past_end");
    refused(a.write_page(1, u64::MAX, &[1]), "past_end");
    for c in [&mut b, &mut nobody] {
        refused(c.read_page(1, 0), "no_such_object");
        refused(c.write_page(1, 0, &[1]), "no_such_object");
    }
    // It is a change like any other: a commit keeps it, a revert drops it,
    // and a mapped page has it.
    a.commit(&[1]).unwrap();
    a.write_page(1, 0, &[3]).unwrap();
    a.revert(1).unwrap();
    assert_eq!(a.read_page(1, 0).unwrap().0, full);
    a.write_page(1, 2, &full).unwrap();
    a.open(1, 0).unwrap();
    let (memory, cache) = (w.memory(1), w.around.cache.clone());
    assert!(cache.read(memory, 2).is_err());
    w.faults();
    let past_its_size = [&full[..100], &[0; 3996]].concat();
    assert_eq!(cache.read(memory, 2).unwrap()[..], past_its_size);
    a.close(1).unwrap();
    let last = a.read_page(1, 2).unwrap();
    assert_eq!(last.0, full[..100]);
    a.commit(&[1]).unwrap();

    w.restart();
    let mut a = Client::new(&w, FIRST);
    assert_eq!(a.read_page(1, 0).unwrap().0, full);
    // A volume that has stopped still gives what it has.
    a.write_page(1, 1, &full).unwrap();
    w.around.disk.fault(|d| d.fail_flush(0, true));
    assert_eq!(a.commit(&[1]), Err(Said::failed("media_error")));
    let offline = Said("volume_offline", Outcome::Refused, Disposition::LATER);
    assert_eq!(a.write_page(1, 0, &[1]), Err(offline));
    assert_eq!(a.read_page(1, 0).unwrap().0, full);
}

/// A damaged page has an error of its own, and a disk that fails another.
/// Neither changes anything, and a page that is written again is whole.
#[test]
fn a_damaged_page_isnt_a_disk_that_fails() {
    let w = World::new();
    let mut c = Client::new(&w, FIRST);
    c.create(1, 2 * PAGE, 0).unwrap();
    c.close(1).unwrap();
    c.write_page(1, 0, &[7; 4096]).unwrap();
    c.write_page(1, 1, &[8; 4096]).unwrap();
    c.commit(&[1]).unwrap();
    let pages = || {
        w.around.disk.sim(|d| {
            let written = scan::writes(d, &testing_store::KEY, &VOLUME);
            let pages = written.iter().filter(|(kind, _)| *kind == Kind::Page);
            pages.map(|(_, page)| page.address).collect::<Vec<_>>()
        })
    };
    let [first, _] = pages()[..] else {
        panic!("{:?}", pages());
    };
    w.around.disk.fault(|d| d.break_block(first));
    assert_eq!(c.read_page(1, 0), Err(Said::failed("media_error")));
    w.around.disk.mend();
    let other = Block([5; PAGE as usize]);
    w.around.disk.sim(|d| d.write(first, &other).unwrap());
    refused(c.read_page(1, 0), "damaged_page");
    refused(c.read_page(1, 0), "damaged_page");
    assert_eq!(c.read_page(1, 1).unwrap().0, [8; 4096]);
    c.write_page(1, 0, &[9]).unwrap();
    assert_eq!(c.read_page(1, 0).unwrap().0, [9]);
    c.commit(&[1]).unwrap();
}

/// A manager that has every buffer it may have waits for one of its own, and
/// another manager's page comes at once.
#[test]
fn a_manager_with_all_its_buffers() {
    let w = World::new();
    let mut greedy: Vec<Client> = Vec::new();
    let mut other = Client::new(&w, SECOND);
    other.create(2, PAGE, 0).unwrap();
    other.close(2).unwrap();
    other.write_page(2, 0, &[2; 4096]).unwrap();
    for _ in 0..3 {
        greedy.push(Client::new(&w, FIRST));
    }
    greedy[0].create(1, PAGE, 0).unwrap();
    greedy[0].close(1).unwrap();
    greedy[0].write_page(1, 0, &[1; 4096]).unwrap();
    let from = w.node.now();
    // Its own and a shared one.
    for c in &mut greedy[..2] {
        assert_eq!(c.read_page(1, 0).unwrap().0, [1; 4096]);
    }
    assert_eq!(other.read_page(2, 0).unwrap().0, [2; 4096]);
    assert_eq!(w.node.now(), from);
    let req = m::read_page::Request {
        object: object(1),
        page: 0,
        unknown_: u(),
    };
    let soon = CallOptions::new(Until::At(from + 1).deadline());
    let got = greedy[2].c.read_page(&soon, req).map(|_| ());
    let said = got.map_err(said!()).unwrap_err();
    assert_eq!((said.0, said.1), ("overloaded", Outcome::Refused));
    // A write needs none, and neither does a search.
    greedy[2].write_page(1, 0, &[3; 4096]).unwrap();
    assert_eq!(greedy[2].search().0, [object(1)]);
    assert_eq!(w.node.now(), from);
    // With time, its own runtime waits for the first loan to end.
    assert_eq!(greedy[2].read_page(1, 0).unwrap().0, [3; 4096]);
    assert!(w.node.now() > from);
}

// ---- A search for one's own objects -----------------------------------------------------

/// Each manager finds its own, whatever became of them, and never learns that
/// there is another's.
#[test]
fn a_manager_finds_its_own_objects() {
    let w = World::new();
    let (mut a, mut b) = (Client::new(&w, FIRST), Client::new(&w, SECOND));
    let mut nobody = Client::new(&w, NOBODY);
    refused(nobody.objects(true), "method_not_granted");
    assert_eq!(a.objects(false), Ok((vec![], true)));
    // Forty of A's between B's, open for as long as it takes to make them.
    for n in 0..80 {
        let c = if n % 2 == 0 { &mut a } else { &mut b };
        c.create(n, 0, 0).unwrap();
        c.close(n).unwrap();
        if n >= 10 {
            c.commit(&[n]).unwrap();
        }
    }
    let of = |odd: u64| (0..40).map(|i| object(2 * i + odd)).collect::<Vec<_>>();
    // 16, 16 and 8.
    assert_eq!(a.search(), (of(0), 3));
    // Both at once, and each has a place of its own.
    let mut found = [vec![], vec![]];
    for call in 0..3 {
        for (c, found) in [&mut a, &mut b].into_iter().zip(&mut found) {
            let (ids, done) = c.objects(call == 0).unwrap();
            assert_eq!((ids.len(), done), ([16, 16, 8][call], call == 2));
            found.extend(ids);
        }
    }
    assert_eq!(found, [of(0), of(1)]);
    // The place is the grant's, so another session of it goes on there.
    let mut also = Client::new(&w, FIRST);
    a.objects(true).unwrap();
    assert_eq!(also.objects(false).unwrap().0, of(0)[16..32]);

    // A deletion that isn't committed can be reverted, so it is listed. One
    // that is committed isn't.
    a.delete(20).unwrap();
    a.delete(22).unwrap();
    a.commit(&[22]).unwrap();
    let mut left = of(0);
    left.remove(11);
    assert_eq!(a.search().0, left);
    // After a restart those that were never committed are gone.
    w.restart();
    let mut a = Client::new(&w, FIRST);
    let mut left = left.split_off(5);
    assert_eq!(a.objects(false).unwrap().0, left[..16]);
    assert_eq!(a.search().0, left);
    a.delete(20).unwrap();
    a.commit(&[20]).unwrap();
    left.retain(|id| *id != object(20));
    assert_eq!(a.search().0, left);
}

/// The answer to a call of a search is lost. The same call again gives the
/// same objects, and the search goes on after them.
#[test]
fn a_lost_answer_of_a_search() {
    let w = World::new();
    let mut c = Client::new(&w, FIRST);
    for n in 0..40 {
        c.create(n, 0, 0).unwrap();
        c.close(n).unwrap();
    }
    let all: Vec<_> = (0..40).map(object).collect();
    c.objects(true).unwrap();
    c.process.k.fault([Fault::CancelAfter]);
    let req = || m::objects::Request {
        from_start: false,
        unknown_: u(),
    };
    let e = c.c.objects(&now(), req()).unwrap_err();
    assert_eq!(e.outcome, Outcome::Indeterminate);
    let sent = e.sent.expect("it was sent");
    let got = c.c.objects(&CallOptions::again(sent), req()).unwrap();
    assert!(!got.done && got.objects.iter().eq(all[16..32].iter().copied()));
    assert_eq!(c.objects(false), Ok((all[32..].to_vec(), true)));
}

/// The disk fails in the middle of a call, which gives what it has found by
/// then. The next one fails at once, or goes on there when the disk works.
#[test]
fn a_search_loses_nothing_to_a_disk_that_fails() {
    let w = World::new();
    let mut c = Client::new(&w, FIRST);
    // Enough attributes that the objects are in more nodes of the tree than
    // the store keeps in memory.
    w.nodes.set(memory::MIN_FRAMES);
    for n in 0..12 {
        c.create(n, 0, 0).unwrap();
        c.close(n).unwrap();
        for attribute in 0..40 {
            c.set_attribute(n, 0x100 + attribute, &[1; 512]).unwrap();
        }
        c.commit(&[n]).unwrap();
    }
    let all: Vec<_> = (0..12).map(object).collect();
    let failed = || Err(Said::failed("media_error"));
    let (mut at_once, mut later) = (0, 0);
    for after in 0..12 {
        w.restart();
        let mut c = Client::new(&w, FIRST);
        w.around.disk.fault(|d| d.fail_read(after, true));
        let mut found = match c.objects(true) {
            Ok((all, true)) => {
                assert_eq!(all.len(), 12);
                continue;
            }
            Ok((some, false)) => {
                assert!(!some.is_empty());
                later += 1;
                some
            }
            Err(e) => {
                assert_eq!(Err(e), failed());
                at_once += 1;
                vec![]
            }
        };
        assert_eq!(c.objects(false), failed());
        w.around.disk.mend();
        let (rest, done) = c.objects(false).unwrap();
        assert!(done);
        found.extend(rest);
        assert_eq!(found, all, "after {after} reads");
    }
    println!("{at_once} failed at once, {later} later");
    assert!(at_once > 0 && later >= 3, "{at_once} {later}");
    // One node after the other is damaged, which no waiting mends. The search
    // ends there, for good, and says that something is missing.
    let nodes: BTreeSet<u64> = w.around.disk.sim(|d| {
        let all = scan::writes(d, &testing_store::KEY, &VOLUME).into_iter();
        let of = all.filter(|(k, _)| *k == Kind::Node);
        of.map(|(_, e)| e.address).collect()
    });
    let (mut ended, mut whole) = (0, 0);
    for node in nodes {
        w.restart();
        let mut c = Client::new(&w, FIRST);
        let mut was = Block::ZERO;
        w.around.disk.sim(|d| {
            d.read(node, &mut was).unwrap();
            d.write(node, &Block([5; 4096])).unwrap();
        });
        let Ok((found, done, missing)) = c.part(true) else {
            panic!("damage isn't a failure");
        };
        assert!(done && found == all[..found.len()], "{node}");
        assert_eq!(c.part(false), Ok((vec![], true, missing)));
        assert!(missing || found.len() == 12, "{node}");
        ended += u32::from(missing && !found.is_empty());
        whole += u32::from(!missing);
        w.around.disk.sim(|d| d.write(node, &was).unwrap());
    }
    println!("{ended} ended after some objects, {whole} met no damage");
    assert!(ended >= 3 && whole > 0, "{ended} {whole}");
}

// ---- Time ------------------------------------------------------------------------

/// A client whose deadline passes while the server commits doesn't stop the
/// commit, and one that lost the answer gets it with the same ID. On a disk so slow that
/// write-back runs out of time the client's own runtime tries again, and
/// the commit goes on from where it was.
#[test]
fn a_client_that_gives_up() {
    let w = World::new();
    let mut c = Client::new(&w, FIRST);
    c.create(1, 60 * PAGE, 0).unwrap();
    let (memory, cache) = (w.memory(1), w.around.cache.clone());
    let fill = |octet| {
        for page in 0..60 {
            if cache.write(memory, page, 0, &[octet; 4096]).is_err() {
                w.faults();
                cache.write(memory, page, 0, &[octet; 4096]).unwrap();
            }
        }
    };
    let ids = [object(1)];
    let req = || m::commit::Request {
        objects: Seq::Slice(&ids),
        unknown_: u(),
    };
    let committed = |octet: u8| {
        let mut room = Room::new(BLOCKS, 48);
        Around::after_a_cut(&w.around.disk, &mut room, |s| {
            let mut page = Block::ZERO;
            let id = ObjectId::from_octets(object(1));
            s.read_page(id, 59, &mut page).unwrap();
            page.0 == [octet; 4096]
        })
    };
    fill(1);
    w.takes.set(10);
    let soon = CallOptions::new(Until::At(w.node.now() + 100).deadline());
    let e = c.c.commit(&soon, req()).unwrap_err();
    assert_eq!(e.outcome, Outcome::Indeterminate);
    assert!(committed(1));

    // An answer that is lost is there for the retry, which runs nothing.
    fill(3);
    c.process.k.fault([Fault::CancelAfter]);
    let e = c.c.commit(&now(), req()).unwrap_err();
    assert_eq!(e.outcome, Outcome::Indeterminate);
    let sent = e.sent.expect("it was sent");
    assert!(committed(3));
    let writes = w.around.disk.sim(|d| d.calls().1);
    c.c.commit(&CallOptions::again(sent), req()).unwrap();
    let after = w.around.disk.sim(|d| d.calls().1);
    assert_eq!(writes, after, "the retry ran again");

    // 60 pages at 400 ms are 24 s.
    fill(2);
    w.takes.set(400);
    let before = w.longest.get();
    assert!(before < 2_000, "{before}");
    c.c.commit(&now(), req()).unwrap();
    w.takes.set(0);
    let turn = 60 * 400..LONGEST_TURN_MS;
    assert!(turn.contains(&w.longest.get()), "{}", w.longest.get());
    assert!(committed(2));
    // The time between two turns is none.
    w.longest.set(0);
    w.node.pass(100_000);
    assert!(committed(2));
    c.close(1).unwrap();
    assert!(turn.contains(&w.longest.get()), "{}", w.longest.get());
    assert!(w.volume().borrow().takes_changes());
}

// ---- The kernel and the memory server ------------------------------------------------

#[test]
fn what_the_kernel_and_the_memory_server_send() {
    let w = World::new();
    let mut c = Client::new(&w, FIRST);
    c.create(1, 8 * PAGE, 0).unwrap();
    let (memory, cache) = (w.memory(1), w.around.cache.clone());
    for page in 0..8 {
        assert!(cache.write(memory, page, 0, &[1]).is_err());
    }
    w.faults();
    for page in 0..8 {
        cache.write(memory, page, 0, &[1]).unwrap();
    }
    // On the clients' endpoint nobody listens to the memory server.
    w.asker(false).evict(4, 3, Phase::DIRTY, 1_000);
    assert_eq!(w.done.take(), []);
    assert_eq!(cache.resident_pages(memory).len(), 8);
    // It asks on a capability with the registry's key.
    let mut memory_server = w.asker(true);
    let mut evict = |ask, pages, phase, within| {
        memory_server.evict(ask, pages, phase, within);
        w.done.take()
    };
    let of = |ask, evicted| Done { ask, evicted };
    assert_eq!(evict(5, 3, Phase::CLEAN, 1_000), [of(5, 0)]);
    assert_eq!(evict(6, 3, Phase::DIRTY, 1_000), [of(6, 3)]);
    assert_eq!(cache.resident_pages(memory).len(), 5);
    // Its deadline is the message's.
    w.takes.set(100);
    let few = evict(7, 100, Phase::DIRTY, 50);
    assert_eq!(few.len(), 1);
    assert!(few[0].ask == 7 && few[0].evicted <= 5, "{few:?}");
    w.takes.set(0);
    assert_eq!(evict(8, 100, Phase::DIRTY, 1_000).len(), 1);
    assert_eq!(cache.resident_pages(memory), []);
    // The pages come back, as they were written.
    assert!(cache.read(memory, 4).is_err());
    w.faults();
    assert_eq!(cache.read(memory, 4).unwrap()[0], 1);
    // A request of an earlier run is dropped, and nothing stops.
    c.close(1).unwrap();
    c.open(1, 0).unwrap();
    assert!(cache.read(w.memory(1), 0).is_err());
    let old = cache.request().unwrap();
    w.restart();
    let mut c = Client::new(&w, FIRST);
    refused(c.open(1, 0), "no_such_object");
    let kernel = w.node.process();
    let badge = aspis_call::badge::Badge::kernel(old.badge).unwrap().0;
    w.site.send_right(badge, (&kernel, kernel.slot(1)));
    let request = kmsg::PageRequest {
        offset: 0,
        length: 1,
        access: kmsg::Access::Write,
    };
    let mut out = [0; kmsg::MAX_LEN];
    let len = kmsg::page_request(&request, &mut out);
    {
        use aspis_session::Kernel;
        let on = kernel.slot(1);
        kernel.send(on, &out[..len], &[None; 3], None).unwrap();
    }
    c.create(1, 0, 0).unwrap();
}

/// The memory server asks in the middle of a commit. The server hears it
/// before the commit is over, and the commit succeeds.
#[test]
fn an_ask_in_the_middle_of_a_commit() {
    let w = World::new();
    let mut c = Client::new(&w, FIRST);
    c.create(1, 48 * PAGE, 0).unwrap();
    let (memory, cache) = (w.memory(1), w.around.cache.clone());
    for page in 0..48 {
        assert!(cache.write(memory, page, 0, &[1]).is_err());
        w.faults();
        cache.write(memory, page, 0, &[7]).unwrap();
    }
    w.takes.set(50);
    let mut memory_server = w.asker(true);
    let ask = move || memory_server.evict(9, 8, Phase::DIRTY, 5_000);
    *w.at_disk.borrow_mut() = Some(Box::new(ask));
    c.commit(&[1]).unwrap();
    let done = [Done { ask: 9, evicted: 8 }];
    assert_eq!(w.done.take(), done);
    let line = "8 pages went back during a commit, the first after ";
    let lines = w.lines.take();
    let is = |l: &String| l.starts_with(line);
    assert_eq!(lines.iter().filter(|l| is(l)).count(), 1, "{lines:?}");
    w.takes.set(0);
    for page in 0..48 {
        if cache.read(memory, page).is_err() {
            w.faults();
        }
        assert_eq!(cache.read(memory, page).unwrap()[0], 7, "page {page}");
    }
}

/// A client that sends the kernel's own message, on its session and on the
/// grant, asks for no page and stops nothing.
#[test]
fn a_client_that_plays_the_kernel() {
    use aspis_session::Kernel;
    let w = World::new();
    let mut c = Client::new(&w, FIRST);
    c.create(1, PAGE, 0).unwrap();
    assert!(w.around.cache.read(w.memory(1), 0).is_err());
    let asks = kmsg::PageRequest {
        offset: 0,
        length: 1,
        access: kmsg::Access::Read,
    };
    let mut out = [0; kmsg::MAX_LEN];
    let len = kmsg::page_request(&asks, &mut out);
    let k = c.process.k.clone();
    w.around.cache.turn();
    for on in [*c.c.channel.cap(), k.slot(1)] {
        k.send(on, &out[..len], &[None; 3], None).unwrap();
        assert_eq!(w.around.cache.turn().supplied, 0);
    }
    w.faults();
    assert!(w.around.cache.read(w.memory(1), 0).is_ok());
    c.commit(&[1]).unwrap();
}

/// The server keeps nothing of a client that left, and gives nothing away
/// that it needs.
#[test]
fn nothing_is_left_behind() {
    let w = World::new();
    let mut keeps = Client::new(&w, FIRST);
    let before = w.volume().borrow_mut().memory().k.full();
    for round in 0..10 {
        let mut c = Client::new(&w, SECOND);
        let one = c.create(1, PAGE, 0).unwrap();
        let two = c.open_read_only(1).unwrap();
        refused(c.open(9, 0), "no_such_object");
        c.delete(1).unwrap();
        c.commit(&[1]).unwrap();
        drop((one, two, c));
        keeps.info().unwrap();
        let after = w.volume().borrow_mut().memory().k.full();
        assert_eq!(before, after, "round {round}");
    }
}

/// The root server, with the session that the server offered it.
struct Root(lifecycle::Client<Session<'static, Thread>>);

impl Root {
    fn new(w: &World) -> Root {
        let process = Process::new(&w.node);
        w.site.offered((&process.k, process.k.slot(1)));
        let session = Session::new(&process.caller(), process.k.slot(1), lifecycle::MINOR);
        Root(lifecycle::Client { channel: session })
    }

    /// Asks the server to finish: what it says if it didn't.
    fn stop(&mut self) -> Result<(), u32> {
        let req = lifecycle::methods::stop::Request { unknown_: u() };
        let stopped = self.0.stop(&now(), req).map(|_| ());
        stopped.map_err(|e| match e.kind {
            ErrorKind::App(lifecycle::errors::Error::Unfinished(why)) => why.detail,
            kind => panic!("{kind:?}"),
        })
    }

    /// Whether the server still takes calls.
    fn alive(&mut self) {
        let req = lifecycle::methods::alive::Request { unknown_: u() };
        assert!(self.0.alive(&now(), req).is_ok());
    }
}

/// The volume's seed for the next start, and its generation.
fn seed_of(w: &World) -> (Option<[u8; 64]>, u64) {
    let mut s = w.volume().borrow_mut();
    let seed = s.store().seed().copied();
    (seed, s.store().info().generation)
}

/// An orderly end has a new seed in both root records, and what managers
/// committed, and nothing that none did. From the answer on nothing changes,
/// though the process may go on for a while, and that is no failure.
#[test]
fn an_orderly_end() {
    let w = World::new();
    let (mut c, mut root) = (Client::new(&w, FIRST), Root::new(&w));
    root.alive();
    c.create(1, PAGE, 2 * PAGE).unwrap();
    c.set_attribute(1, 0x100, b"committed").unwrap();
    c.commit(&[1]).unwrap();
    c.set_attribute(1, 0x100, b"not committed").unwrap();
    c.resize(1, 2 * PAGE).unwrap();
    c.create(2, PAGE, PAGE).unwrap();
    let page = w.memory(1);
    assert_eq!(w.around.cache.read(page, 0), Err(Not::Waits));
    w.faults();
    w.around.cache.write(page, 0, 0, b"dirty").unwrap();
    let (before, generation) = seed_of(&w);
    w.lines.borrow_mut().clear();

    assert_eq!(root.stop(), Ok(()));
    let (seed, last) = seed_of(&w);
    assert!(seed.is_some() && seed != before && last > generation);
    assert!(!w.volume().borrow_mut().store().wants_second());
    let said = format!("the volume is finished, generation {last}");
    assert_eq!(*w.lines.borrow(), [said]);
    assert_eq!(w.around.outside.asked().len(), 1);

    // It answers once more, and draws nothing for it. It doesn't hang either.
    root.alive();
    assert_eq!(root.stop(), Ok(()));
    assert_eq!(seed_of(&w), (seed, last));
    assert!(w.around.outside.asked().is_empty());

    // Nothing changes any more, and what is there can be read.
    let offline = Said("volume_offline", Outcome::Refused, Disposition::LATER);
    assert_eq!(c.create(3, PAGE, PAGE).map(|_| ()), Err(offline));
    assert_eq!(c.set_attribute(1, 0x100, b"late"), Err(offline));
    assert_eq!(c.resize(1, PAGE), Err(offline));
    assert_eq!(c.commit(&[1]), Err(offline));
    assert_eq!(c.attribute(1, 0x100).unwrap(), b"not committed");
    assert_eq!(w.around.cache.read(page, 1), Err(Not::Waits));
    w.faults();
    assert!(w.around.cache.read(page, 1).is_ok());
    // Not even in a minute: nothing is due.
    w.node.pass(60_000);
    c.info().unwrap();
    assert_eq!(seed_of(&w), (seed, last));
    assert_eq!(w.reports.get(), 0, "it isn't a failure");

    w.restart();
    let mut c = Client::new(&w, FIRST);
    assert_eq!(seed_of(&w).0, seed);
    assert_eq!(c.attribute(1, 0x100).unwrap(), b"committed");
    assert_eq!(c.open(1, 0).unwrap().size, PAGE);
    let gone = c.open(2, 0).map(|_| ());
    assert_eq!(gone, Err(Said::refused("no_such_object")));
}

/// What keeps it from an orderly end, by the number that the root server
/// logs. All that was committed is there at the next start.
#[test]
fn an_end_that_isnt_orderly() {
    use aspis_storage::start::Unanswered;
    let w = World::new();
    let (mut c, mut root) = (Client::new(&w, FIRST), Root::new(&w));
    c.create(1, PAGE, PAGE).unwrap();
    c.commit(&[1]).unwrap();

    // The entropy service is silent. The rest is done, and the next try does
    // what is left.
    let (before, generation) = seed_of(&w);
    w.around.outside.fail(0, 1, Unanswered::Gone);
    assert_eq!(root.stop(), Err(2));
    let (seed, last) = seed_of(&w);
    assert!(seed == before && last > generation);
    assert!(!w.volume().borrow_mut().store().wants_second());
    assert_eq!(root.stop(), Ok(()));
    let (seed, _) = seed_of(&w);
    assert!(seed.is_some() && seed != before);

    // The disk fails in it, so the volume stops. Then it had stopped before.
    w.restart();
    let mut root = Root::new(&w);
    w.around.disk.fault(|d| d.fail_write(0, true));
    assert_eq!(root.stop(), Err(3));
    assert_eq!(root.stop(), Err(1));
    assert_eq!(w.reports.get(), 1);
    w.around.disk.mend();
    w.restart();
    let mut c = Client::new(&w, FIRST);
    assert_eq!(c.open(1, 0).unwrap().size, PAGE);
}
