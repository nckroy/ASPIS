// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The engine beside the thread that calls the IP server
//! (`aspis_network_server::net`), when that server takes 5 s for an answer.
//! QUIC's timers must not wait for it. The test is here because
//! `aspis-network-server` can't have `aspis-rpc` even for tests: that would
//! turn on `aspis-crypto/quic` for whatever is tested beside it.

mod nodes;
#[path = "../../network-server/tests/common/mod.rs"]
mod world;

use std::cell::{Cell, RefCell};
use std::net::SocketAddr;
use std::rc::Rc;

use aspis_net::locator::Locator;
use aspis_network_server::reach::Reach;
use aspis_network_server::rings::{Reader, Ring, Writer};
use aspis_network_server::store::{BLOCK, Filler, Source, Store};
use aspis_rpc::calls::limits::WORKERS;
use aspis_rpc::calls::{Done, Job};
use aspis_rpc::peers::limits::PORT;
use aspis_rpc::peers::{Answer, Outgoing, Peers, Question, Turn};
use aspis_rpc::threads::{Engine, Outside, Parts, REPLIES, Rooms};
use aspis_rt::slots::CSlot;
use aspis_session::kernel::RecvError;
use aspis_session::testing::{Node, Thread};
use aspis_session::{Buffer, Kernel, Space};
use nodes::stand_in::StandIn;
use nodes::{NODE, PEER, Rng, location};
use world::World;

/// Nanoseconds of one count.
const MS: u64 = 1_000_000;
/// How long each call to the IP server takes.
const SLOW: u64 = 5_000;

/// There are no workers' answers here.
struct None_;

impl Rooms for None_ {
    fn read(&self, _: usize, _: usize, _: &mut [u8]) -> bool {
        false
    }
}

struct Seeded(Rng);

impl Source for Seeded {
    fn restores(&mut self) -> Option<u64> {
        Some(0)
    }
    fn draw(&mut self, out: &mut [u8; BLOCK]) -> bool {
        self.0.fill(out);
        true
    }
}

struct Out {
    node: Node,
    reach: Reach<'static>,
    filler: Filler<'static>,
    source: Seeded,
    /// When the engine sent something, and how much.
    sent: Vec<(u64, usize)>,
}

impl Outside for Out {
    fn random(&mut self, out: &mut [u8]) {
        self.reach.random(out, Some(0));
        assert!(self.reach.is_good(Some(0)), "it ran out");
    }
    fn receive(&mut self, buffer: &mut Vec<u8>) -> Option<SocketAddr> {
        self.reach.receive(buffer)
    }
    fn transmit(&mut self, to: &Outgoing, datagram: &[u8]) {
        self.sent.push((self.node.now(), datagram.len()));
        self.reach.transmit(to.to, to.unproved, datagram, Some(0));
    }
    fn ask(&mut self, question: Question) {
        panic!("{question:?}");
    }
    fn answer(&mut self) -> Option<(u64, Answer)> {
        None
    }
    fn assign(&mut self, _: Job<CSlot>) {
        panic!("a job");
    }
    fn result(&mut self) -> Option<(u64, Done<CSlot>)> {
        None
    }
}

/// The engine's thread.
struct Side {
    k: Thread,
    engine: RefCell<Engine<'static, Thread, None_, StandIn>>,
    out: RefCell<Out>,
    net: (Thread, CSlot),
    /// The next turn that is on its way.
    due: Cell<u64>,
}

impl Side {
    /// `net` is the other thread, and the eventcount that wakes it.
    fn new(
        node: &Node,
        to_net: Writer<'static>,
        from_net: Reader<'static>,
        net: (Thread, CSlot),
    ) -> Rc<Side> {
        let k = node.process();
        let space: &'static Space = Box::leak(Box::new(Space::new(&mut k.slots())));
        let mut last = 0;
        let mut fixed = || {
            last += 1;
            k.slot(last)
        };
        let [endpoint, changed] = [(); 2].map(|()| fixed());
        k.endpoint(endpoint);
        k.eventcount(changed);
        let replies: Vec<CSlot> = (0..REPLIES).map(|_| fixed()).collect();
        replies.iter().for_each(|r| k.reply_object(*r));
        let mut buffers = |n| -> Vec<_> {
            let one = |_| {
                let at = fixed();
                k.memory(at, 4);
                let window = k.map(at, 0, 4, true).unwrap();
                Buffer::new(&k, space, at, window).unwrap()
            };
            (0..n).map(one).collect()
        };
        let (answers, requests) = (buffers(2), buffers(WORKERS));
        let receive = [(); 3].map(|()| fixed());

        let store: &'static Store = Box::leak(Box::default());
        let mut out = Out {
            node: node.clone(),
            reach: Reach::new(to_net, from_net, store.purse()),
            filler: store.filler(),
            source: Seeded(Rng::new(7)),
            sent: Vec::new(),
        };
        out.filler.fill(&mut out.source);
        assert!(out.reach.renew(Some(0)));
        let mut locator = Locator::new(MS * 1_000);
        let there = SocketAddr::from((world::FAR.address, PORT));
        let peer = PEER.id.authority();
        locator.configure(peer, location(there)).unwrap();
        let mut turn = Turn {
            now: node.now() * MS,
            random: &mut |to| out.reach.random(to, Some(0)),
            locator: &mut locator,
        };
        let mut peers = Peers::new(StandIn, &mut turn);
        peers.set_credentials(Some(&NODE.credentials)).unwrap();
        let parts = Parts {
            kernel: k.clone(),
            space,
            timing: aspis_call::limits::Timing::at(1_000),
            endpoint,
            receive,
            replies,
            copier: k.copier(5),
            answers,
            requests,
            rooms: None_,
            changed,
        };
        Rc::new(Side {
            k,
            engine: RefCell::new(Engine::new(parts, peers, locator, Vec::new()).unwrap()),
            out: RefCell::new(out),
            net,
            due: Cell::new(0),
        })
    }

    /// Turns until nothing is left for now, and the next when it is due.
    fn turns(self: &Rc<Self>) {
        let now = self.k.now();
        let mut due = None;
        for n in 0.. {
            assert!(n < 100, "the engine doesn't rest");
            let engine = &mut *self.engine.borrow_mut();
            let (on, reply, receive) = engine.receives().unwrap();
            let got = self.k.recv(on, reply, &receive, Some(now));
            assert!(matches!(
                got,
                Err(RecvError::TimedOut | RecvError::Canceled)
            ));
            let out = &mut *self.out.borrow_mut();
            due = engine.turn(None, out);
            if out.reach.wakes_filler() {
                out.filler.fill(&mut out.source);
            }
            if out.reach.wakes_net() {
                assert!(self.net.0.advance(self.net.1));
            }
            if due.is_none_or(|t| t > now) {
                break;
            }
        }
        let Some(due) = due else { return };
        self.due.set(due);
        let side = self.clone();
        self.k.node().at(due, move || {
            if side.due.get() == due {
                side.turns();
            }
        });
    }
}

/// Dials a node that never answers, for 20 s, with an IP server that takes
/// so long for each call. It gives when the engine sent something, and
/// how many datagrams the IP server got.
fn dials(slow: u64) -> (Vec<(u64, usize)>, usize) {
    let mut w = World::new();
    w.run_for(100);
    assert!(w.net.is_open());
    // The engine has the world's ends of the rings, which has others.
    let spare = || Box::leak(Box::new(Ring::new())).split().unwrap();
    let to_net = std::mem::replace(&mut w.to_net, spare().0);
    let from_net = std::mem::replace(&mut w.from_net, spare().1);
    let side = Side::new(&w.node, to_net, from_net, (w.k.clone(), w.bell));
    w.ip.borrow_mut().slow = slow;
    let start = w.node.now();
    let until = (start + 20_000) * MS;
    side.engine.borrow_mut().peers.want(PEER.id, until).unwrap();
    side.turns();
    w.run_for(20_000);
    let sent = side.out.borrow().sent.clone();
    // The last call may end later.
    let sent = sent.into_iter().map(|(t, n)| (t - start, n));
    let sent = sent.filter(|(t, _)| *t <= 20_000).collect();
    let got = w.ip.borrow().sent.len();
    (sent, got)
}

#[test]
fn the_engines_timers_go_on_while_a_call_takes_5_seconds() {
    let (fast, all) = dials(0);
    let (slow, some) = dials(SLOW);
    assert!(fast.len() >= 4, "it sends again and again");
    let within = fast.iter().filter(|(t, _)| (1..SLOW).contains(t));
    assert!(within.count() >= 2, "and in the time of one call");
    assert_eq!(slow, fast, "at the same moments, to the millisecond");
    assert_eq!(all, fast.len());
    assert!(some > 0);
}
