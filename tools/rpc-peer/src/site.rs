// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! [`Site`], the peer's network server: `aspis-rpc`'s engine and the code of
//! its threads, as `programs/network-server` has them, over that kernel
//! which runs everything in one thread of the host. `crates/rpc`'s test
//! `threads` has the same, with a network and certificates that are models.
//! Here both are real.
//!
//! A job of a worker's and an answer to the engine is each an event of its
//! own, so a worker may wait while everything else goes on.

use std::cell::{Cell, RefCell};
use std::collections::{BTreeSet, VecDeque};
use std::fs::File;
use std::io::Read;
use std::net::SocketAddr;
use std::rc::{Rc, Weak};
use std::sync::{Mutex, PoisonError};

use aspis_call::authorize::Bootstrap;
use aspis_interfaces::aspis::rpc::peers::v1 as peers;
use aspis_net::locator::{Location, Locator};
use aspis_network_server::serving::{LIMITS, Tables};
use aspis_object_id::ObjectId;
use aspis_rpc::calls::limits::{PIECE, WORKERS};
use aspis_rpc::calls::{Held, Job, Served};
use aspis_rpc::peers::limits::SECOND;
use aspis_rpc::peers::{
    Answer, LinkId, Outgoing, Peers, Question, Quic, Turn as EngineTurn, View, ask,
};
use aspis_rpc::threads::{
    ASKS, Back, Engine, Nodes, Outside, Parts, REPLIES, SLOTS, WAKES, Worker,
};
use aspis_rpc::{BODY_LIMIT, threads};
use aspis_rpc_trial::v1;
use aspis_rt::slots::CSlot;
use aspis_session::kernel::RecvError;
use aspis_session::testing::{Node, Thread};
use aspis_session::{Caller, Kernel, Parts as ServerParts, Space, Stop, Turn};
use idl_rt::cap::Rights;

use crate::manager::{Manager, TIMING, buffer, give, mint};
use crate::net::{HOST, HZ, Net};
use crate::who::Who;

type E = Engine<'static, Thread, Quic>;
type Window = <Thread as Kernel>::Window;

/// The pages of the longest body.
const PAGES: usize = BODY_LIMIT as usize / 4_096;
/// Those that a worker or the engine maps at once.
const PIECES: u64 = PIECE.div_ceil(4_096) as u64 + 1;

/// Held for each turn of an engine. One handshake runs at a time in a process
/// (`aspis_tls::seed`), and a second one at the same moment fails. A node has
/// one engine, but a test has a thread for each of its peers.
static ONE_ENGINE: Mutex<()> = Mutex::new(());

/// What waits for the engine, and the way out.
struct Out {
    site: Weak<Site>,
    net: Rc<Net>,
    random: File,
    came: VecDeque<(SocketAddr, Vec<u8>)>,
    answers: VecDeque<(u64, Answer)>,
    results: VecDeque<Back<Window>>,
}

fn draw(from: &mut File, out: &mut [u8]) {
    from.read_exact(out).expect("random octets of the system's");
}

impl Outside<Window> for Out {
    fn random(&mut self, out: &mut [u8]) {
        draw(&mut self.random, out);
    }
    fn receive(&mut self, buffer: &mut Vec<u8>) -> Option<SocketAddr> {
        let (from, octets) = self.came.pop_front()?;
        *buffer = octets;
        Some(from)
    }
    fn transmit(&mut self, to: &Outgoing, datagram: &[u8]) {
        self.net.send(to.to, datagram);
    }
    fn ask(&mut self, question: Question) {
        let site = self.site.upgrade().expect("the site");
        let node = site.node.clone();
        node.at(node.now(), move || {
            let mut who = site.who.borrow_mut();
            let (mut key, mut tree, mut clock) = who.answers(site.node.now());
            let a = ask::answer(&question.ask, &mut key, &mut tree, &mut clock);
            let answers = &mut site.out.borrow_mut().answers;
            answers.push_back((question.number, a));
            // They are borrowed no more by then.
            let to = site.clone();
            site.node.at(site.node.now(), move || to.wake());
        });
    }
    fn answer(&mut self) -> Option<(u64, Answer)> {
        self.answers.pop_front()
    }
    fn assign(&mut self, job: Job<CSlot>, room: Option<Window>) {
        let site = self.site.upgrade().expect("the site");
        let node = site.node.clone();
        node.at(node.now(), move || site.work(&job, room));
    }
    fn result(&mut self) -> Option<Back<Window>> {
        self.results.pop_front()
    }
}

/// The network server.
pub struct Site {
    node: Node,
    who: RefCell<Who>,
    /// The engine's thread, and that of whoever only wakes it.
    k: Thread,
    bell: Thread,
    wakes: CSlot,
    engine: RefCell<E>,
    out: RefCell<Out>,
    workers: [RefCell<Worker<'static, Thread>>; WORKERS],
    /// The next wake that is on its way.
    due: Cell<u64>,
    /// Every connection that there ever was.
    links: RefCell<BTreeSet<LinkId>>,
    /// The main thread, and its service.
    main: Thread,
    server: RefCell<Tables<'static, Thread>>,
    service: RefCell<Nodes<'static, Thread>>,
}

/// The slots of the engine's thread, of the 128 that a process has here.
const ENGINE_SLOTS: u64 = 20;
const MAIN_SLOTS: u16 = 64;

impl Site {
    /// The node `who`, whose manager other nodes may call. `other` is where
    /// another node is, if that is known. A datagram takes `far` counts more.
    pub fn new(
        node: &Node,
        who: Who,
        other: Option<(ObjectId, SocketAddr)>,
        manager: &Manager,
        far: u64,
    ) -> Rc<Site> {
        let k = node.process();
        let mut slots = k.slots();
        let mut part = |n| -> &'static Space {
            Box::leak(Box::new(Space::new(
                &mut slots.split_off(n).expect("slots"),
            )))
        };
        let mine = part(ENGINE_SLOTS);
        let theirs: [_; WORKERS] = std::array::from_fn(|_| part(SLOTS));
        let mains = part(u64::from(MAIN_SLOTS) + 4);

        // The slots below are what the program has from the start.
        let mut last = 0;
        let mut fixed = || {
            last += 1;
            k.slot(last)
        };
        let [endpoint, desk, wakes, asks, changed, seen, reply] = std::array::from_fn(|_| fixed());
        k.endpoint(endpoint);
        k.endpoint(desk);
        k.mint(endpoint, wakes, WAKES).expect("a badge");
        k.mint(endpoint, asks, ASKS).expect("a badge");
        k.eventcount(changed);
        k.copy(changed, seen, Rights::READ).expect("a copy");
        k.reply_object(reply);
        let replies: Vec<CSlot> = (0..REPLIES).map(|_| fixed()).collect();
        replies.iter().for_each(|r| k.reply_object(*r));
        let mut buffers =
            |n: usize| -> Vec<_> { (0..n).map(|_| buffer(&k, mine, fixed(), PAGES)).collect() };
        let (answers, requests) = (buffers(2), buffers(WORKERS));
        let (receive, takes) = ([(); 3].map(|()| fixed()), [(); 3].map(|()| fixed()));

        // One grant, for the first place that another node gets.
        let mut grants = [None; 8];
        grants[0] = Some(manager.grant((&k, mine), 1, true));
        let served = Served {
            interface: v1::META.id,
            grants,
        };

        let mut random = File::open("/dev/urandom").expect("the system's random octets");
        let mut locator = Locator::new(SECOND);
        if let Some((id, SocketAddr::V6(at))) = other {
            let there = Location::new(HOST, at.port()).expect("a place for a node");
            let known = locator.configure(id.authority(), there);
            assert!(known.is_ok(), "the other node's place isn't taken");
        }
        let mut turn = EngineTurn {
            now: node.now() * SECOND / HZ,
            random: &mut |out| draw(&mut random, out),
            locator: &mut locator,
        };
        let mut quic = Peers::new(Quic, &mut turn);
        let own = quic.set_credentials(Some(who.credentials()));
        assert!(own.is_ok(), "the certificates can't be used");
        let has = Parts {
            kernel: k.clone(),
            space: mine,
            timing: TIMING,
            endpoint,
            receive,
            replies,
            copier: k.copier(PIECES),
            answers,
            requests,
            changed,
        };
        let engine = Engine::new(has, quic, locator, vec![served]).expect("every part");
        let caller = |thread: &Thread, space, prefix| Caller {
            kernel: thread.clone(),
            space,
            prefix,
            timing: TIMING,
        };
        let workers = std::array::from_fn(|i| {
            let caller = caller(&node.thread(&k), theirs[i], || Some(*b"network0"));
            RefCell::new(Worker::new(caller, k.copier(PIECES), asks))
        });

        let main = node.thread(&k);
        let caller = caller(&main, mains, || Some(*b"network1"));
        let service = Nodes::new(caller.clone(), asks, takes, seen, None);
        let mut limits = LIMITS;
        limits.slots = MAIN_SLOTS;
        let parts = ServerParts {
            endpoint: desk,
            reply,
            limits,
            epoch: 0,
            served: &Nodes::<Thread>::WITHOUT_FIRST,
            long: None,
        };
        let server = Tables::start(parts, &caller, Bootstrap).expect("the server of peers");
        let net = Net::new(node, far);
        let site = Rc::new_cyclic(|site| Site {
            who: RefCell::new(who),
            node: node.clone(),
            bell: node.thread(&k),
            k,
            wakes,
            engine: RefCell::new(engine),
            out: RefCell::new(Out {
                site: site.clone(),
                net: net.clone(),
                random,
                came: VecDeque::new(),
                answers: VecDeque::new(),
                results: VecDeque::new(),
            }),
            workers,
            due: Cell::new(0),
            links: RefCell::default(),
            main,
            server: RefCell::new(server),
            service: RefCell::new(service),
        });
        let to = Rc::downgrade(&site);
        net.gives(move |from, octets| {
            let Some(site) = to.upgrade() else { return };
            site.out.borrow_mut().came.push_back((from, octets));
            site.wake();
        });
        let of = Rc::downgrade(&site);
        node.serve(&site.k, endpoint, move || {
            of.upgrade().expect("the site").turns();
        });
        let of = Rc::downgrade(&site);
        node.serve(&site.main, desk, move || {
            let site = of.upgrade().expect("the site");
            let mut service = site.service.borrow_mut();
            let mut server = site.server.borrow_mut();
            loop {
                match server.turn(&mut *service, &mut [0; 960]) {
                    Turn::Message => {}
                    Turn::Stop(Stop::Canceled) => return,
                    t => panic!("the main thread's turn: {t:?}"),
                }
            }
        });
        // Its first turn, which asks for the next one.
        site.wake();
        site
    }

    pub fn net(&self) -> Rc<Net> {
        self.out.borrow().net.clone()
    }

    /// The engine's turns, up to where nothing is left for now.
    fn turns(&self) {
        let mut due: Option<u64> = None;
        loop {
            let engine = &mut *self.engine.borrow_mut();
            let out = &mut *self.out.borrow_mut();
            let (on, reply, receive) = engine.receives().expect("a reply object");
            let got = match self.k.recv(on, reply, &receive, None) {
                Ok(d) => Some(d),
                Err(RecvError::Canceled) if due.is_some_and(|t| t <= self.node.now()) => None,
                Err(RecvError::Canceled) => break,
                Err(e) => panic!("the engine's receive: {e:?}"),
            };
            due = {
                let _only = ONE_ENGINE.lock().unwrap_or_else(PoisonError::into_inner);
                engine.turn(got.as_ref(), out)
            };
            let mut links = self.links.borrow_mut();
            links.extend(engine.peers.links().map(|v| v.link));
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

    fn wake(&self) {
        self.bell.nb_send(self.wakes, &[]);
    }

    fn work(&self, job: &Job<CSlot>, room: Option<Window>) {
        let mut worker = self.workers[job.worker].borrow_mut();
        let done = worker.run(&job.what, room.as_ref());
        drop(worker);
        self.out.borrow_mut().results.push_back(Back {
            worker: job.worker,
            number: job.number,
            done,
            room,
        });
        self.wake();
    }

    /// Gives a client a grant on `aspis.rpc.peers/1`.
    pub fn grant(&self, to: (&Thread, &'static Space)) -> CSlot {
        let mut server = self.server.borrow_mut();
        let (core, port) = server.split();
        let made = core.issue_minter(port).expect("a minter").cap;
        drop(server);
        let minter = give((&self.main, made), to);
        assert!(self.k.delete(made), "a slot of the main thread's");
        mint(to, minter, (1, &peers::META.id), false)
    }

    /// Lets the main thread see which of its clients have ended.
    pub fn drops_ended(&self) {
        let mut server = self.server.borrow_mut();
        let registry = server.split().0.registry();
        let lives = |p| registry.has_session(p, 0);
        let done = self.service.borrow_mut().drop_ended(lives);
        assert!(
            done,
            "the engine didn't answer in {} s",
            threads::ENGINE_ANSWERS / SECOND
        );
    }

    pub fn held(&self) -> Held {
        self.engine.borrow().held()
    }

    /// How many connections there ever were.
    pub fn connections(&self) -> usize {
        self.links.borrow().len()
    }

    pub fn links(&self) -> Vec<View> {
        self.engine.borrow().peers.links().collect()
    }
}
