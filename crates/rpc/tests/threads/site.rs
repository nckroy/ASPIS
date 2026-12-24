// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! [`Site`], a network server's process with all of its threads, and
//! [`Town`], two of them and the network between.
//!
//! **Time is the fake kernel's count,** a millisecond each. A datagram, an
//! answer to the engine and the engine's own next turn are events at a
//! count, and each ends in a one-way message that wakes the engine, as in
//! the program. A job runs as an event of its own, so a worker may wait
//! while everything else goes on.

use std::cell::{Cell, RefCell};
use std::collections::VecDeque;
use std::net::SocketAddr;
use std::rc::{Rc, Weak};

use aspis_call::authorize::Bootstrap;
use aspis_call::limits::{Bound, Limits, Served as Serves, Table};
use aspis_call::loans::Loan;
use aspis_interfaces::aspis::bind::grants::v1 as grants;
use aspis_interfaces::aspis::rpc::peers::v1 as peers;
use aspis_net::locator::Locator;
use aspis_object_id::ObjectId;
use aspis_rpc::calls::limits::WORKERS;
use aspis_rpc::calls::{Held, Job, Served};
use aspis_rpc::peers::{Answer, Outgoing, Peers, Question, Turn as EngineTurn};
use aspis_rpc::threads::{
    ASKS, Back, Engine, First, Nodes, Outside, Parts, REPLIES, SLOTS, WAKES, Worker,
};
use aspis_rt::slots::CSlot;
use aspis_session::kernel::RecvError;
use aspis_session::testing::{Node, Thread};
use aspis_session::{
    Buffer, Kernel, LongParts, Parts as ServerParts, Server, Session, Space, Stop, Turn, Want,
};
use idl_rt::cap::Rights;
use idl_rt::channel::{CallOptions, Deadline};
use idl_rt::view::Unknown;

use super::desk::{self, COUNTER, Client, Desk, T};
use super::nodes::stand_in::StandIn;
use super::nodes::{NODE, PEER, Rng, Who, address, answer, location};

/// Nanoseconds of one count.
pub const MS: u64 = 1_000_000;
/// How long a datagram takes.
const FAR: u64 = 5;
/// The pages of each buffer.
const PAGES: usize = 4;
/// Those of a buffer for the answer to a first call, with its reply's other
/// fields, and of one for its request.
const FIRST: [usize; 2] = [49, 8];

const NOW: CallOptions = CallOptions {
    deadline: Deadline::Inherit,
    again: None,
};

type Core = Server<'static, Thread, Bootstrap, 3, 4, 32, 0, 24, 0>;
type E = Engine<'static, Thread, StandIn>;
type Window = <Thread as Kernel>::Window;

static PEERS: [Serves; 1] = Nodes::<Thread>::SERVED;

const LIMITS: Limits = Limits {
    slots: 52,
    grants: 3,
    issued: 0,
    streams: Bound { floor: 0, max: 0 },
    streams_per_session: 0,
    marks: Table {
        total: 0,
        floor: 0,
        max: 0,
    },
    marks_per_badge: 0,
    ..desk::LIMITS
};

/// The longest request of a first call, with what is around it.
const JOINS: usize = FIRST[1] * 4_096 + 256;
pub type Joiner = Session<'static, Thread, JOINS>;

/// What waits for an engine, and the way out.
struct Out {
    site: Weak<Site>,
    town: Weak<Net>,
    rng: Rng,
    /// The random octets have run out: they are zeros, and nothing leaves.
    dry: bool,
    /// How often octets were drawn since then.
    draws: u32,
    came: VecDeque<(SocketAddr, Vec<u8>)>,
    answers: VecDeque<(u64, Answer)>,
    results: VecDeque<Back<Window>>,
}

impl Outside<Window> for Out {
    fn random(&mut self, out: &mut [u8]) {
        if !self.dry {
            return self.rng.fill(out);
        }
        out.fill(0);
        self.draws += 1;
        assert!(self.draws < 100, "it draws until the octets suit it");
    }
    fn receive(&mut self, buffer: &mut Vec<u8>) -> Option<SocketAddr> {
        let (from, octets) = self.came.pop_front()?;
        *buffer = octets;
        Some(from)
    }
    fn transmit(&mut self, to: &Outgoing, datagram: &[u8]) {
        if self.dry {
            return;
        }
        let (town, from) = (self.town.clone(), self.site.upgrade().unwrap().at);
        let (to, octets) = (to.to, datagram.to_vec());
        let net = self.town.upgrade().unwrap();
        net.sent.set(net.sent.get() + 1);
        let node = net.node.clone();
        node.at(node.now() + FAR, move || {
            let Some(town) = town.upgrade() else { return };
            let sites = town.sites.borrow();
            let to = sites.iter().find(|s| s.at == to).cloned();
            drop(sites);
            let Some(to) = to.filter(|_| !town.cut.get()) else {
                return;
            };
            to.out.borrow_mut().came.push_back((from, octets));
            to.wake();
        });
    }
    fn ask(&mut self, question: Question) {
        let site = self.site.upgrade().unwrap();
        let node = site.node.clone();
        node.at(node.now() + 1, move || {
            let a = answer(site.who, site.node.now() * MS, &question.ask);
            let answers = &mut site.out.borrow_mut().answers;
            answers.push_back((question.number, a));
            // It is borrowed no more.
            let site = site.clone();
            site.node.clone().at(site.node.now(), move || site.wake());
        });
    }
    fn answer(&mut self) -> Option<(u64, Answer)> {
        self.answers.pop_front()
    }
    fn assign(&mut self, job: Job<CSlot>, room: Option<Window>) {
        let site = self.site.upgrade().unwrap();
        let node = site.node.clone();
        node.at(node.now(), move || site.work(&job, room));
    }
    fn result(&mut self) -> Option<Back<Window>> {
        self.results.pop_front()
    }
}

/// A network server.
pub struct Site {
    pub who: &'static Who,
    pub at: SocketAddr,
    node: Node,
    /// The engine's thread, and that of whoever only wakes it.
    k: Thread,
    bell: Thread,
    wakes: CSlot,
    changed: CSlot,
    engine: RefCell<E>,
    /// The engine's slots, and how many were free at first.
    pub space: &'static Space,
    free: u64,
    out: RefCell<Out>,
    workers: [RefCell<(Worker<'static, Thread>, &'static Space, u64)>; WORKERS],
    /// Their threads.
    threads: Vec<Thread>,
    /// The memory of the long requests.
    bodies: Vec<CSlot>,
    /// The next wake that is on its way.
    due: Cell<u64>,
    /// The main thread's service.
    pub main: Thread,
    server: RefCell<Core>,
    pub service: RefCell<Nodes<'static, Thread>>,
}

impl Site {
    /// The engine's part of a bind's or a message's way, up to where nothing
    /// is left for now.
    fn turns(&self) {
        let mut due: Option<u64> = None;
        loop {
            let engine = &mut *self.engine.borrow_mut();
            let out = &mut *self.out.borrow_mut();
            let (on, reply, receive) = engine.receives().unwrap();
            let got = match self.k.recv(on, reply, &receive, None) {
                Ok(d) => Some(d),
                Err(RecvError::Canceled) if due.is_some_and(|t| t <= self.node.now()) => None,
                Err(RecvError::Canceled) => break,
                Err(e) => panic!("{e:?}"),
            };
            due = engine.turn(got.as_ref(), out);
            // As the program does, which finds it before its next receive.
            if out.dry && out.draws > 0 {
                (out.dry, out.draws) = (false, 0);
                engine.forget(out);
                due = Some(self.node.now());
            }
        }
        let Some(due) = due else { return };
        let next = self.due.get();
        if next > self.node.now() && next <= due {
            return;
        }
        self.due.set(due);
        let site = self.out.borrow().site.clone();
        self.node.at(due, move || {
            if let Some(site) = site.upgrade() {
                site.wake();
            }
        });
    }

    /// The node was restored from a snapshot.
    pub fn forget(&self) {
        self.engine.borrow_mut().forget(&mut *self.out.borrow_mut());
        self.wake();
    }

    /// The random octets run out: the next one that the engine draws, in the
    /// middle of a turn, is the first that is none. There are new ones before
    /// its next turn.
    pub fn runs_dry(&self) {
        self.out.borrow_mut().dry = true;
    }

    /// Whether the engine has drawn since then, and begun again.
    pub fn is_dry(&self) -> bool {
        self.out.borrow().dry
    }

    fn wake(&self) {
        self.bell.nb_send(self.wakes, &[]);
    }

    fn work(&self, job: &Job<CSlot>, room: Option<Window>) {
        let done = {
            let mut worker = self.workers[job.worker].borrow_mut();
            worker.0.run(&job.what, room.as_ref())
        };
        self.out.borrow_mut().results.push_back(Back {
            worker: job.worker,
            number: job.number,
            done,
            room,
        });
        self.wake();
    }

    pub fn held(&self) -> Held {
        self.engine.borrow().held()
    }

    /// All that a manager can read of a long request that this worker sent.
    pub fn sent(&self, worker: usize) -> Vec<u8> {
        let mut out = vec![0; PAGES * 4_096];
        let k = &self.k;
        let w = k.map(self.bodies[worker], 0, PAGES as u64, false).unwrap();
        assert!(w.read(0, &mut out));
        k.unmap(&w);
        out
    }

    pub fn engine_thread(&self) -> &Thread {
        &self.k
    }

    pub fn worker_threads(&self) -> &[Thread] {
        &self.threads
    }

    /// The eventcount of `wait_points`.
    pub fn changed(&self) -> u64 {
        self.k.count(self.changed).unwrap()
    }

    /// Slots of the engine's that are taken.
    pub fn slots(&self) -> u64 {
        self.free - self.space.available()
    }

    /// The same session, with what a first call needs. `slot` is the first of
    /// two for the client's buffer.
    pub fn first_calls(&self, client: &mut Client, slot: u64) -> peers::Client<Joiner> {
        let mut peers = self.bound::<JOINS>(client, 1, None);
        let (k, at) = (&client.k, client.k.slot(slot));
        k.memory(at, FIRST[1] + 1);
        let window = k.map(at, 0, FIRST[1] as u64 + 1, true).unwrap();
        let long = aspis_session::Long {
            copier: k.copier(FIRST[0] as u64 + 1),
            answer: Vec::leak(vec![0; FIRST[0] * 4_096]),
            out: Some(Buffer::new(k, client.process.space, at, window).unwrap()),
        };
        assert!(peers.channel.set_long(Some(long)).is_none());
        peers
    }

    /// Gives a client a session of `aspis.rpc.peers/1`, under a grant with
    /// this number, for one node or for all.
    pub fn peers(
        &self,
        client: &mut Client,
        number: u32,
        only: Option<[u8; 32]>,
    ) -> peers::Client<Session<'static, Thread>> {
        self.bound(client, number, only)
    }

    fn bound<const N: usize>(
        &self,
        client: &mut Client,
        number: u32,
        only: Option<[u8; 32]>,
    ) -> peers::Client<Session<'static, Thread, N>> {
        let (made, k) = {
            let mut server = self.server.borrow_mut();
            let (core, port) = server.split();
            (core.issue_minter(port).unwrap().cap, self.main.clone())
        };
        let (ck, space) = (&client.k, client.process.space);
        let minter = space.alloc().unwrap();
        self.node.give((&k, made), (ck, minter), Rights(15), 0);
        assert!(k.delete(made));
        let grant = mint(ck, space, minter, (number, &peers::META.id, only), false);
        let caller = desk::caller(ck, space, desk::PREFIXES[2]);
        let mut b = aspis_session::Binder::new(&caller, grant);
        let want = aspis_session::Want {
            object: only,
            ..aspis_session::Want::all(&peers::META, "client")
        };
        let until = aspis_session::Until::At(self.node.now() + 1_000);
        let channel = b.bind_with(&want, until).unwrap();
        drop(b);
        space.discard(ck, grant);
        peers::Client { channel }
    }

    /// Has a client ask for the bind capability of a node.
    pub fn node(&self, client: &mut Client, id: ObjectId) -> Option<CSlot> {
        let mut peers = self.peers(client, 1, None);
        let node = id.octets();
        let unknown_ = Unknown::default();
        let req = peers::methods::node::Request { node, unknown_ };
        let mut got = peers.node(&NOW, req).ok()?;
        got.caps.take(got.reply.bind)
    }

    /// The client that has the sessions of the first grant has ended.
    pub fn client_ends(&self) {
        let payer = {
            let mut server = self.server.borrow_mut();
            let (core, _) = server.split();
            let grant = core.registry().grant_of(1).unwrap();
            core.registry().payer_of(grant)
        };
        assert!(self.service.borrow_mut().grant_ended(payer));
    }

    /// Lets the main thread see which of its clients have ended.
    pub fn drop_ended(&self) -> bool {
        let mut server = self.server.borrow_mut();
        let registry = server.split().0.registry();
        let lives = |p| registry.has_session(p, 0);
        self.service.borrow_mut().drop_ended(lives)
    }
}

/// Mints a grant that allows all of an interface, as a spawner does. It is
/// in a slot of `space`'s.
fn mint(
    k: &Thread,
    space: &'static Space,
    minter: CSlot,
    (number, interface, object): (u32, &[u8; 32], Option<[u8; 32]>),
    remote: bool,
) -> CSlot {
    let caller = desk::caller(k, space, desk::PREFIXES[1]);
    let mut to = grants::Client {
        channel: Session::<Thread>::new(&caller, minter, 0),
    };
    let req = grants::methods::mint::Request {
        number,
        object,
        role: None,
        label: "client".into(),
        remote,
        unknown_: Unknown::default(),
    };
    let mut got = to.mint(&NOW, req).unwrap();
    let cap = got.caps.take(got.reply.grant).unwrap();
    let req = grants::methods::allow::Request {
        number,
        allows: grants::types::Allowed {
            interface: *interface,
            major: 1,
            groups: None,
            unknown_: Unknown::default(),
        },
        unknown_: Unknown::default(),
    };
    to.allow(&NOW, req).unwrap();
    cap
}

/// What the sites share.
pub struct Net {
    pub node: Node,
    pub sites: RefCell<Vec<Rc<Site>>>,
    /// Nothing gets through.
    pub cut: Cell<bool>,
    /// Datagrams that were sent.
    pub sent: Cell<u32>,
}

pub struct Town {
    pub net: Rc<Net>,
    pub node: Node,
    pub sides: Vec<Rc<Site>>,
    /// The manager at each node.
    pub managers: Vec<Desk>,
    /// What answers others' first calls.
    pub office: Desk,
}

impl Town {
    /// Two nodes that know where the other is.
    pub fn new() -> Town {
        let node = Node::new();
        let net = Rc::new(Net {
            node: node.clone(),
            sites: RefCell::default(),
            cut: Cell::new(false),
            sent: Cell::new(0),
        });
        let both: [&'static Who; 2] = [&NODE, &PEER];
        let mut town = Town {
            net,
            node: node.clone(),
            sides: Vec::new(),
            managers: Vec::new(),
            office: Desk::wide(&node, desk::Loop::Turn, desk::SHARES),
        };
        for (i, who) in both.into_iter().enumerate() {
            let mut locator = Locator::new(MS * 1_000);
            let other = both[1 - i].id.authority();
            let there = address(1 - i as u16);
            locator.configure(other, location(there)).unwrap();
            let manager = Desk::far(&node);
            // The first node is the realm's CA.
            let office = (i == 0).then_some(&town.office);
            let site = town.site((who, office), address(i as u16), locator, &manager);
            town.net.sites.borrow_mut().push(site.clone());
            town.sides.push(site);
            town.managers.push(manager);
        }
        town
    }

    fn site(
        &self,
        (who, office): (&'static Who, Option<&Desk>),
        at: SocketAddr,
        locator: Locator,
        manager: &Desk,
    ) -> Rc<Site> {
        let node = &self.node;
        let k = node.process();
        let mut slots = k.slots();
        let mut part = |n| -> &'static Space {
            Box::leak(Box::new(Space::new(&mut slots.split_off(n).unwrap())))
        };
        // The fake has 128 for a process.
        let mine = part(26);
        let theirs: [_; WORKERS] = std::array::from_fn(|_| part(SLOTS));
        let mains = part(u64::from(LIMITS.slots) + 4);
        // A buffer for the main thread's answers to each client, each with a
        // copy that is out.
        let lent = part(6);

        // The slots below are what the program has from the start.
        let mut last = 0;
        let mut fixed = || {
            last += 1;
            k.slot(last)
        };
        let [endpoint, desk, wakes, asks, changed, seen, reply] = std::array::from_fn(|_| fixed());
        k.endpoint(endpoint);
        k.endpoint(desk);
        k.mint(endpoint, wakes, WAKES).unwrap();
        k.mint(endpoint, asks, ASKS).unwrap();
        k.eventcount(changed);
        k.copy(changed, seen, Rights::READ).unwrap();
        k.reply_object(reply);
        let replies: Vec<CSlot> = (0..REPLIES).map(|_| fixed()).collect();
        replies.iter().for_each(|r| k.reply_object(*r));
        let mut buffer = |space, pages| {
            let at = fixed();
            k.memory(at, pages);
            let w = k.map(at, 0, pages as u64, true).unwrap();
            (Buffer::new(&k, space, at, w).unwrap(), at)
        };
        let answers = (0..2).map(|_| buffer(mine, FIRST[0]).0).collect();
        let (requests, bodies) = (0..WORKERS).map(|_| buffer(mine, PAGES)).unzip();
        let long = LongParts {
            // It copies a request at once.
            copier: k.copier(FIRST[1] as u64 + 2),
            room: Vec::leak(vec![0; FIRST[1] * 4_096 + 64]),
            buffers: Vec::leak(
                (0..LIMITS.grants)
                    .map(|_| buffer(lent, FIRST[0]).0)
                    .collect(),
            ),
            loans: Vec::leak(vec![Loan::Lost; LIMITS.grants as usize]),
            shares: Table {
                total: LIMITS.grants.into(),
                floor: 1,
                max: 1,
            },
        };
        let first = First {
            copier: k.copier(PAGES as u64 + 1),
            request: buffer(mains, FIRST[1]).0,
        };
        let (receive, takes) = ([(); 3].map(|()| fixed()), [(); 3].map(|()| fixed()));

        // The manager's grant for the one peer there is.
        let minter = |manager: &Desk| {
            let mut server = manager.server.borrow_mut();
            let (core, port) = server.split();
            let made = core.issue_minter(port).unwrap().cap;
            let minter = mine.alloc().unwrap();
            node.give((&manager.k, made), (&k, minter), Rights(15), 0);
            manager.process.space.discard(&manager.k, made);
            minter
        };
        // And for others' first calls, which its first method stands for.
        let office = office.map(|office| {
            let of = mint(&k, mine, minter(office), (1, &COUNTER.id, None), false);
            let caller = desk::caller(&k, mine, desk::PREFIXES[2]);
            let mut b = aspis_session::Binder::new(&caller, of);
            let until = aspis_session::Until::At(node.now() + 1_000);
            let office = b.bind(&Want::all(&COUNTER, "first"), until).unwrap();
            drop(b);
            mine.discard(&k, of);
            office.into_cap()
        });
        let grant = mint(&k, mine, minter(manager), (1, &COUNTER.id, None), true);
        let mut to = [None; 8];
        to[0] = Some(grant);
        let served = Served {
            interface: COUNTER.id,
            grants: to,
        };

        let mut rng = Rng::new(at.to_string().len() as u64 + u64::from(who.id.octets()[31]));
        let mut locator = locator;
        let mut turn = EngineTurn {
            now: node.now() * MS,
            random: &mut |out| rng.fill(out),
            locator: &mut locator,
        };
        let mut quic = Peers::new(StandIn, &mut turn);
        quic.set_credentials(Some(&who.credentials)).unwrap();
        let has = Parts {
            kernel: k.clone(),
            space: mine,
            timing: T,
            endpoint,
            receive,
            replies,
            copier: k.copier(PAGES as u64 + 1),
            answers,
            requests,
            changed,
        };
        let mut engine = Engine::new(has, quic, locator, vec![served]).unwrap();
        engine.serve_first_calls(office);
        let threads: Vec<Thread> = (0..WORKERS).map(|_| node.thread(&k)).collect();
        let workers = std::array::from_fn(|i| {
            let caller = desk::caller(&threads[i], theirs[i], desk::PREFIXES[0]);
            let worker = Worker::new(caller, k.copier(PAGES as u64 + 1), asks);
            RefCell::new((worker, theirs[i], theirs[i].available()))
        });

        let main = node.thread(&k);
        let caller = desk::caller(&main, mains, desk::PREFIXES[1]);
        let service = Nodes::new(caller.clone(), asks, takes, seen, Some(first));
        let parts = ServerParts {
            endpoint: desk,
            reply,
            limits: LIMITS,
            epoch: 0,
            served: &PEERS,
            long: Some(long),
        };
        let server = Core::start(parts, &caller, Bootstrap).unwrap();
        let net = Rc::downgrade(&self.net);
        let site = Rc::new_cyclic(|site| Site {
            who,
            at,
            node: node.clone(),
            bell: node.thread(&k),
            k,
            wakes,
            changed,
            engine: RefCell::new(engine),
            space: mine,
            free: mine.available(),
            out: RefCell::new(Out {
                site: site.clone(),
                town: net,
                rng,
                dry: false,
                draws: 0,
                came: VecDeque::new(),
                answers: VecDeque::new(),
                results: VecDeque::new(),
            }),
            workers,
            threads,
            bodies,
            due: Cell::new(0),
            main,
            server: RefCell::new(server),
            service: RefCell::new(service),
        });
        let of = Rc::downgrade(&site);
        node.serve(&site.k, endpoint, move || of.upgrade().unwrap().turns());
        let of = Rc::downgrade(&site);
        node.serve(&site.main, desk, move || {
            let site = of.upgrade().unwrap();
            let mut service = site.service.borrow_mut();
            let mut server = site.server.borrow_mut();
            let mut answer = vec![0; FIRST[0] * 4_096];
            loop {
                match server.turn(&mut *service, &mut answer) {
                    Turn::Message => {}
                    Turn::Stop(Stop::Canceled) => return,
                    t => panic!("{t:?}"),
                }
            }
        });
        site
    }

    pub fn id(&self, side: usize) -> ObjectId {
        self.sides[side].who.id
    }

    /// Whether the manager at a node has a session for the other one.
    pub fn has_session(&self, side: usize) -> bool {
        let mut server = self.managers[side].server.borrow_mut();
        let registry = server.split().0.registry();
        let grant = registry.grant_of(1).unwrap();
        registry.has_session(registry.payer_of(grant), 0)
    }

    pub fn run_for(&self, counts: u64) {
        self.node.pass(counts);
    }

    /// Nothing is left of any call. Each engine has this many bind
    /// capabilities out, and that is all that it has.
    pub fn rest(&self, binds: [usize; 2]) {
        self.run_for(5_000);
        for (i, (s, binds)) in self.sides.iter().zip(binds).enumerate() {
            let held = s.held();
            let expected = Held {
                binds,
                ..Held::default()
            };
            assert_eq!(held, expected, "node {i}");
            assert_eq!(s.slots(), binds as u64, "node {i}");
            for w in &s.workers {
                let (_, space, free) = &*w.borrow();
                assert_eq!(space.available(), *free, "a worker's slots");
            }
        }
        assert_eq!(self.node.lost(), 0, "a capability was dropped");
    }
}
