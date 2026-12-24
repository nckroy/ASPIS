// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A false entropy service on the fake kernel, behind the real server's
//! loop, and a client's process. It gives octets that say when they were
//! drawn, so a test sees at once what is older than a restore. It does what
//! the test tells it, and counts what it was asked.

// Each test binary uses a part of it.
#![allow(dead_code)]

use std::cell::{Cell, RefCell};
use std::rc::Rc;

use aspis_call::authorize::{Bootstrap, Objects};
use aspis_call::limits::{Bound, Limits, Served, Table, Timing};
use aspis_call::server::{Host, Service as Serves};
use aspis_call::session::Object;
use aspis_call::stream::BatchWriter;
use aspis_call::streams::{Pulled, Source};
use aspis_interfaces::aspis::bind::grants::v1::{self as grants, methods as minting};
use aspis_interfaces::aspis::entropy::source::v1 as source;
use aspis_interfaces::aspis::entropy::v1::{self as entropy, errors, methods as m};
use aspis_random::{KEYS, Page, RECORD, Random, Service, State};
use aspis_rt::slots::CSlot;
use aspis_session::testing::{Node, Thread, Window};
use aspis_session::{Caller, Kernel, Parts, Server, Session, Space, Stop, Until};
use idl_rt::cap::{CapArg, Rights};
use idl_rt::channel::{CallOptions, Ctx, Fail, Request, Responder};
use idl_rt::view::{Bytes, Seq, Str, Unknown};
use idl_rt::wire::Id;

/// 1,000 counts a second, so a count is a millisecond.
pub const T: Timing = Timing::at(1_000);

fn u() -> Unknown<'static> {
    Unknown::default()
}

static SERVED: [Served; 2] = [
    Served {
        meta: &entropy::META,
        highest_minor: 0,
    },
    Served {
        meta: &source::META,
        highest_minor: 0,
    },
];

const LIMITS: Limits = Limits {
    slots: 70,
    runtime_slots: 16,
    grants: 1,
    issued: 3,
    badges: Bound { floor: 2, max: 8 },
    held: Bound { floor: 0, max: 0 },
    streams: Bound { floor: 0, max: 0 },
    cells: Table {
        total: 24,
        floor: 2,
        max: 8,
    },
    marks: Table {
        total: 20,
        floor: 2,
        max: 8,
    },
    badges_per_session: 5,
    cells_per_badge: 6,
    marks_per_badge: 5,
    streams_per_session: 0,
    spilled_per_account: 0,
    spare_replies: 0,
    expiry_per_message: 4,
};

type Loop = Server<'static, Thread, Bootstrap, 1, 5, 40, 20, 24, 20>;

/// What the service was asked, in order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Asked {
    Generate,
    GeneratePr,
    Child,
    Status,
    WaitPoints,
    WatchPoints,
    Submit,
}

/// What the test tells the service, and what it says of itself.
pub struct Control {
    k: Thread,
    points: [CSlot; 5],
    page: Window,
    pub open: Cell<bool>,
    pub physical: Cell<bool>,
    paused: Cell<bool>,
    pub generation: Cell<u64>,
    /// The restores that it noticed.
    noticed: Cell<u64>,
    /// How often it says that it noticed a new machine.
    pub new_machines: Cell<u32>,
    /// Every eventcount advances at each refusal, though nothing changed.
    pub restless: Cell<bool>,
    /// The next answers, each this much later than the request.
    pub takes: Cell<u64>,
    /// The next draw's answer is this long on its way.
    pub late: Cell<u64>,
    /// After each draw there is a restore, and a reseed.
    pub unsteady: Cell<bool>,
    /// How many of the next answers have the wrong length.
    pub short: Cell<u32>,
    /// The draws so far.
    pub drawn: Cell<u64>,
    /// The last child's seed.
    pub child: Cell<Option<Drawn>>,
    pub asked: RefCell<Vec<Asked>>,
    pub seeds: RefCell<Vec<Vec<u8>>>,
}

pub const GATE: usize = 0;
pub const PHYSICAL: usize = 1;
pub const RESEEDED: usize = 2;
const RESTORE: usize = 3;
const PAGE: usize = 4;

/// What the octets of a draw say: the generation, how many restores had
/// been signaled, which draw of the boot it was, and how many seeds of an
/// earlier run were mixed in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Drawn {
    pub generation: u64,
    pub restores: u64,
    pub number: u64,
    pub seeds: u64,
}

impl Drawn {
    /// What the first 32 octets of a draw say.
    pub fn of(octets: &[u8]) -> Drawn {
        let word = |i: usize| u64::from_le_bytes(octets[8 * i..][..8].try_into().unwrap());
        Drawn {
            generation: word(0),
            restores: word(1),
            number: word(2),
            seeds: word(3),
        }
    }
}

impl Control {
    pub fn restores(&self) -> u64 {
        self.k.count(self.points[RESTORE]).unwrap()
    }

    fn advance(&self, which: usize) {
        assert!(self.k.advance(self.points[which]));
    }

    fn set_generation(&self, n: u64) {
        self.generation.set(n);
        assert!(self.k.write(&self.page, 0, &n.to_ne_bytes()));
    }

    /// The generator has its first seed.
    pub fn open(&self) {
        assert!(!self.open.replace(true));
        self.set_generation(1);
        self.advance(GATE);
    }

    /// The service reseeds, which ends a pause.
    pub fn reseed(&self) {
        self.set_generation(self.generation.get() + 1);
        if self.paused.replace(false) {
            self.advance(RESEEDED);
        }
    }

    /// Somebody signals a restore. The service notices at its next request.
    pub fn restore(&self) {
        self.advance(RESTORE);
    }

    /// Bits from a physical source are there for one request.
    pub fn bits(&self) {
        self.physical.set(true);
        self.advance(PHYSICAL);
    }

    pub fn count(&self, what: Asked) -> usize {
        self.asked.borrow().iter().filter(|a| **a == what).count()
    }

    fn look(&self) {
        let now = self.restores();
        if self.noticed.replace(now) != now {
            self.paused.set(true);
            self.set_generation(self.generation.get() + 1);
        }
    }

    fn refuse(&self, waits_for: entropy::types::Waits) -> Fail<'static, errors::Error<'static>> {
        if self.restless.get() {
            for i in [GATE, PHYSICAL, RESEEDED] {
                self.advance(i);
            }
        }
        Fail::app(errors::Error::NotYet(errors::detail::NotYet {
            waits_for,
            unknown_: u(),
        }))
    }

    fn draw(
        &self,
        length: u32,
        physical: bool,
    ) -> Result<Vec<u8>, Fail<'static, errors::Error<'static>>> {
        use entropy::types::Waits;
        self.k.node().pass(self.takes.replace(0));
        if length == 0 || length > entropy::consts::MAX_OUTPUT {
            let largest = entropy::consts::MAX_OUTPUT;
            let d = errors::detail::BadLength {
                largest,
                unknown_: u(),
            };
            return Err(Fail::app(errors::Error::BadLength(d)));
        }
        self.look();
        if !self.open.get() {
            return Err(self.refuse(Waits::GATE));
        }
        if self.paused.get() {
            return Err(self.refuse(Waits::RESEED));
        }
        if physical {
            if !self.physical.replace(false) {
                return Err(self.refuse(Waits::PHYSICAL));
            }
            self.set_generation(self.generation.get() + 1);
        }
        self.drawn.set(self.drawn.get() + 1);
        let words = [
            self.generation.get(),
            self.restores(),
            self.drawn.get(),
            self.seeds.borrow().len() as u64,
        ];
        let mut out: Vec<u8> = words.iter().flat_map(|w| w.to_le_bytes()).collect();
        out.resize(length as usize, 0xA5);
        if self.short.get() > 0 {
            self.short.set(self.short.get() - 1);
            out.pop();
        }
        if self.unsteady.get() {
            self.restore();
            self.look();
            self.reseed();
        }
        self.k.node().pass(self.late.replace(0));
        Ok(out)
    }
}

struct Itself;

impl Objects for Itself {
    fn resolve(&self, object: Option<&Id>) -> Option<Object> {
        object.is_none().then_some(Object::Unnamed)
    }
}

/// The service's loop has it for one turn, with its last answer.
struct False(Rc<Control>, Vec<u8>);

impl Source for False {
    fn pull(&mut self, _: u64, _: u64, _: &mut BatchWriter<'_>) -> Pulled {
        Pulled::Batch
    }

    fn ended(&mut self, _: u64) {}
}

impl Serves<CSlot> for False {
    fn objects(&self) -> &dyn Objects {
        &Itself
    }

    fn dispatch(
        &mut self,
        _: &mut dyn Host<CSlot>,
        served: u8,
        req: Request<'_, CSlot>,
        resp: &mut dyn Responder<Cap = CSlot>,
    ) {
        if served == 1 {
            source::dispatch(self, req, resp);
        } else {
            entropy::dispatch(self, req, resp);
        }
    }
}

type Failed<'a> = Fail<'a, errors::Error<'a>>;

impl entropy::Server for False {
    type Cap = CSlot;

    fn generate<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        req: m::generate::Request<'a>,
    ) -> Result<m::generate::Reply<'a>, Failed<'a>> {
        self.0.asked.borrow_mut().push(Asked::Generate);
        self.1 = self.0.draw(req.length, false)?;
        Ok(m::generate::Reply {
            octets: Bytes::Borrowed(&self.1),
            unknown_: u(),
        })
    }

    fn generate_pr<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        req: m::generate_pr::Request<'a>,
    ) -> Result<m::generate_pr::Reply<'a>, Failed<'a>> {
        self.0.asked.borrow_mut().push(Asked::GeneratePr);
        self.1 = self.0.draw(req.length, true)?;
        Ok(m::generate_pr::Reply {
            octets: Bytes::Borrowed(&self.1),
            unknown_: u(),
        })
    }

    fn instantiate_child<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        _: m::instantiate_child::Request<'a>,
    ) -> Result<m::instantiate_child::Reply<'a>, Failed<'a>> {
        self.0.asked.borrow_mut().push(Asked::Child);
        self.1 = self.0.draw(entropy::consts::SEED_LENGTH, false)?;
        self.0.child.set(Some(Drawn::of(&self.1)));
        Ok(m::instantiate_child::Reply {
            seed: Bytes::Borrowed(&self.1),
            // The one of the draw, though the answer may take long.
            generation: Drawn::of(&self.1).generation,
            unknown_: u(),
        })
    }

    fn status<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        _: m::status::Request<'a>,
    ) -> Result<m::status::Reply<'a>, Failed<'a>> {
        self.0.asked.borrow_mut().push(Asked::Status);
        self.0.look();
        Ok(m::status::Reply {
            open: self.0.open.get(),
            waits_for: None,
            credit: 7,
            physical: 5,
            sources: Seq::Slice(&[]),
            generation: self.0.generation.get(),
            resumes: self.0.noticed.get() as u32,
            new_machines: self.0.new_machines.get(),
            detects_new_machine: false,
            unknown_: u(),
        })
    }

    fn wait_points<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        _: m::wait_points::Request<'a>,
    ) -> Result<m::wait_points::Reply<'a, CapArg<'a, CSlot>>, Failed<'a>> {
        self.0.asked.borrow_mut().push(Asked::WaitPoints);
        let p = &self.0.points;
        Ok(m::wait_points::Reply {
            gate: CapArg::Share(&p[GATE]),
            physical: CapArg::Share(&p[PHYSICAL]),
            reseeded: CapArg::Share(&p[RESEEDED]),
            unknown_: u(),
        })
    }

    fn watch_points<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        _: m::watch_points::Request<'a>,
    ) -> Result<m::watch_points::Reply<'a, CapArg<'a, CSlot>>, Failed<'a>> {
        self.0.asked.borrow_mut().push(Asked::WatchPoints);
        let p = &self.0.points;
        Ok(m::watch_points::Reply {
            restore: CapArg::Share(&p[RESTORE]),
            generation: CapArg::Share(&p[PAGE]),
            unknown_: u(),
        })
    }
}

impl source::Server for False {
    type Cap = CSlot;

    /// The first seed is mixed in, and no other is wanted.
    fn submit<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        req: source::methods::submit::Request<'a>,
    ) -> Result<source::methods::submit::Reply<'a>, Fail<'a, source::errors::Error<'a>>> {
        self.0.asked.borrow_mut().push(Asked::Submit);
        let mut seeds = self.0.seeds.borrow_mut();
        seeds.push(req.samples.to_vec());
        let unknown_ = u();
        if seeds.len() > 1 {
            let d = source::errors::detail::NotWanted { unknown_ };
            return Err(Fail::app(source::errors::Error::NotWanted(d)));
        }
        Ok(source::methods::submit::Reply {
            more: false,
            unknown_,
        })
    }

    fn demand<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        _: source::methods::demand::Request<'a>,
    ) -> Result<
        source::methods::demand::Reply<'a, CapArg<'a, CSlot>>,
        Fail<'a, source::errors::Error<'a>>,
    > {
        Ok(source::methods::demand::Reply {
            wanted: CapArg::Share(&self.0.points[PHYSICAL]),
            unknown_: u(),
        })
    }
}

/// A process's thread, its space, and what the test put in its slots.
pub struct Process {
    pub k: Thread,
    pub space: &'static Space,
    all: u64,
}

impl Process {
    fn new(node: &Node) -> Process {
        let k = node.process();
        // A server's turn is the node's as long as it lasts.
        let space: &'static Space = Box::leak(Box::new(Space::new(&mut k.slots())));
        Process {
            all: space.available(),
            k,
            space,
        }
    }

    pub fn caller(&self) -> Caller<'static, Thread> {
        Caller {
            kernel: self.k.clone(),
            space: self.space,
            prefix: || Some(*b"client01"),
            timing: T,
        }
    }
}

/// The node: the service and one client.
pub struct World {
    pub node: Node,
    pub c: Rc<Control>,
    service: Process,
    endpoint: CSlot,
    server: Rc<RefCell<Loop>>,
    minter: CSlot,
    pub client: Process,
    pub grant: CSlot,
}

fn serve(p: &Process, endpoint: CSlot) -> (Rc<Control>, Loop) {
    let k = &p.k;
    let at = |i| k.slot(i);
    k.reply_object(at(2));
    let points = [3, 4, 5, 6, 7].map(at);
    for p in &points[..PAGE] {
        k.eventcount(*p);
    }
    k.memory(points[PAGE], 1);
    let parts = Parts {
        endpoint,
        reply: at(2),
        limits: LIMITS,
        epoch: 0,
        served: &SERVED,
        long: None,
    };
    let caller = Caller {
        prefix: || Some(*b"service1"),
        ..p.caller()
    };
    let server = Loop::start(parts, &caller, Bootstrap).unwrap();
    let page = k.map(points[PAGE], 0, 1, true).unwrap();
    let control = Control {
        k: k.clone(),
        points,
        page,
        open: Cell::new(false),
        physical: Cell::new(false),
        paused: Cell::new(false),
        generation: Cell::new(0),
        noticed: Cell::new(0),
        new_machines: Cell::new(0),
        restless: Cell::new(false),
        takes: Cell::new(0),
        late: Cell::new(0),
        unsteady: Cell::new(false),
        short: Cell::new(0),
        drawn: Cell::new(0),
        child: Cell::new(None),
        asked: RefCell::default(),
        seeds: RefCell::default(),
    };
    (Rc::new(control), server)
}

impl World {
    pub fn new() -> World {
        World::on(&Node::new())
    }

    /// The same on a node that has other servers too.
    pub fn on(node: &Node) -> World {
        let node = node.clone();
        let service = Process::new(&node);
        let endpoint = service.k.slot(1);
        service.k.endpoint(endpoint);
        let (c, server) = serve(&service, endpoint);
        let client = Process::new(&node);
        let world = World {
            grant: client.k.slot(9),
            minter: client.k.slot(8),
            node,
            c,
            service,
            endpoint,
            server: Rc::new(RefCell::new(server)),
            client,
        };
        world.answers();
        world.mint(world.grant);
        world
    }

    /// The service answers from now on.
    pub fn answers(&self) {
        let (server, c) = (self.server.clone(), self.c.clone());
        let mut buf = vec![0; 4_096];
        self.node.serve(&self.service.k, self.endpoint, move || {
            let stop = server
                .borrow_mut()
                .run(&mut False(c.clone(), Vec::new()), &mut buf);
            assert_eq!(stop, Stop::Canceled);
        });
    }

    /// It receives nothing from now on.
    pub fn stops(&self) {
        self.node.stop(&self.service.k, self.endpoint);
    }

    /// The service starts again: its sessions and its eventcounts are gone,
    /// and it has counted no draw. Its grant is as good as before.
    pub fn starts_again(&self) {
        self.ends_sessions();
        let k = &self.service.k;
        for p in &self.c.points[..PAGE] {
            assert!(k.revoke(*p) && k.delete(*p));
            k.eventcount(*p);
        }
        self.c.noticed.set(0);
        self.c.drawn.set(0);
    }

    /// Every session is over, as when the client's grant is minted anew.
    pub fn ends_sessions(&self) {
        let mut minter = self.minter();
        let request = minting::end_sessions::Request {
            number: 1,
            unknown_: u(),
        };
        minter.end_sessions(&now(), request).unwrap();
    }

    fn minter(&self) -> grants::Client<Session<'static, Thread>> {
        grants::Client {
            channel: Session::borrowed(&self.client.caller(), self.minter, 0),
        }
    }

    /// The client's grant, which allows both interfaces, in this slot.
    fn mint(&self, to: CSlot) {
        {
            let mut server = self.server.borrow_mut();
            let (core, port) = server.split();
            let made = core.issue_minter(port).unwrap();
            let from = (&self.service.k, made.cap);
            self.node
                .give(from, (&self.client.k, self.minter), Rights(15), 0);
            self.service.space.discard(&self.service.k, made.cap);
        }
        let mut minter = self.minter();
        let request = minting::mint::Request {
            number: 1,
            object: None,
            role: Some(2),
            label: "client".into(),
            remote: false,
            unknown_: u(),
        };
        let mut got = minter.mint(&now(), request).unwrap();
        let cap = got.caps.take(got.reply.grant).unwrap();
        for interface in [entropy::ID, source::ID] {
            let request = minting::allow::Request {
                number: 1,
                allows: grants::types::Allowed {
                    interface,
                    major: 1,
                    groups: None,
                    unknown_: u(),
                },
                unknown_: u(),
            };
            minter.allow(&now(), request).unwrap();
        }
        self.client.k.move_to(cap, to).unwrap();
        self.client.space.free(cap);
    }

    pub fn service(&self, groups: &'static [Str<'static>]) -> Service<'static, Thread, View> {
        let caller = self.client.caller();
        Service::new(&caller, self.grant, groups, "client", self.view())
    }

    pub fn random(&self, kept: &Kept) -> Random<'static, Thread, View, Kept> {
        Random::new(self.service(KEYS), kept.clone())
    }

    pub fn view(&self) -> View {
        View::of(&self.client.k)
    }

    /// The client gave back all that it had.
    pub fn check(&self) {
        assert_eq!(self.client.space.available(), self.client.all, "a slot");
        assert_eq!(self.client.k.mappings(), 0, "a mapping is left");
    }
}

/// The node and its server have each other, so neither would ever go.
impl Drop for World {
    fn drop(&mut self) {
        self.stops();
        self.node.end();
    }
}

fn now() -> CallOptions {
    CallOptions::new(Until::Never.deadline())
}

/// Where the client maps the generation's page.
pub struct View {
    k: Thread,
    window: Option<Window>,
    /// The next maps fail.
    pub refuses: Rc<Cell<bool>>,
}

impl View {
    /// In the process of this thread.
    pub fn of(k: &Thread) -> View {
        View {
            k: k.clone(),
            window: None,
            refuses: Rc::default(),
        }
    }
}

impl Page for View {
    fn map(&mut self, object: CSlot) -> bool {
        self.unmap();
        if self.refuses.get() {
            return false;
        }
        self.window = self.k.map(object, 0, 1, false);
        self.window.is_some()
    }

    fn word(&self) -> Option<u64> {
        let mut word = [0; 8];
        self.window.as_ref()?.read(0, &mut word).then_some(())?;
        Some(u64::from_ne_bytes(word))
    }

    fn unmap(&mut self) {
        if let Some(w) = self.window.take() {
            self.k.unmap(&w);
        }
    }
}

/// The memory of a generator's state, which the test sees too.
#[derive(Clone)]
pub struct Kept {
    pub record: Rc<Cell<[u8; RECORD]>>,
    /// What happens once so many blocks more have been given.
    then: Rc<RefCell<Option<Then>>>,
    /// The service, whose restores are counted at the end of each block.
    c: Rc<Control>,
    /// The restores before the end of the last block.
    pub restores: Rc<Cell<u64>>,
}

type Then = (u32, Box<dyn FnOnce()>);

impl Kept {
    pub fn new(w: &World) -> Kept {
        Kept {
            c: w.c.clone(),
            restores: Rc::default(),
            record: Rc::new(Cell::new([0; RECORD])),
            then: Rc::default(),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.record.get() == [0; RECORD]
    }

    /// Has something happen right after this many blocks from now.
    pub fn after(&self, blocks: u32, f: impl FnOnce() + 'static) {
        *self.then.borrow_mut() = Some((blocks, Box::new(f)));
    }
}

impl State for Kept {
    fn load(&self, to: &mut [u8; RECORD]) -> bool {
        *to = self.record.get();
        true
    }

    fn store(&self, from: &[u8; RECORD]) -> bool {
        self.record.set(*from);
        // A block's end is when its state is kept.
        if !self.is_empty() {
            self.restores.set(self.c.restores());
            let then = self.then.borrow_mut().take();
            match then {
                Some((1, f)) => f(),
                Some((n, f)) => *self.then.borrow_mut() = Some((n - 1, f)),
                None => {}
            }
        }
        true
    }
}
