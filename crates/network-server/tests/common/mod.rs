// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! An IP server that does what a test says, behind the real server of
//! `aspis-session`, and the thread that calls it ([`Net`]) in a process of
//! its own. `aspis-rpc`'s test of a slow IP server uses it too.
//!
//! A count is a millisecond. Time passes only where something waits.

// Each test binary uses a part of it.
#![allow(dead_code)]

use core::net::Ipv6Addr;
use std::cell::{Cell, RefCell};
use std::collections::VecDeque;
use std::rc::Rc;

use aspis_call::authorize::{Bootstrap, Objects};
use aspis_call::limits::{Bound, Limits, Served, Table, Timing};
use aspis_call::server::{Host as Caller_, Service};
use aspis_call::session::Object;
use aspis_call::stream::BatchWriter;
use aspis_call::streams::{Pulled, Source};
use aspis_interfaces::aspis::bind::grants::v1::{self as grants, methods as minting};
use aspis_interfaces::aspis::net::udp::v1 as udp;
use aspis_network_server::net::{Host, Net, Note, SLOTS};
use aspis_network_server::rings::{OCTETS, Reader, Remote, Ring, Writer};
use aspis_rt::slots::CSlot;
use aspis_session::testing::{Node, Thread, Window};
use aspis_session::{Caller, Kernel, Parts, Server, Session, Space, Stop, Turn};
use idl_rt::cap::{CapArg, Rights};
use idl_rt::channel::{CallOptions, Ctx, Deadline, Fail, Request, Responder};
use idl_rt::error::RpcError;
use idl_rt::rpc::v1::errors::detail::NoSuchStream;
use idl_rt::view::{Array, Seq, Unknown};
use udp::errors::{Error as Named, detail};
use udp::methods::{open, receive, send, sent, state};
use udp::types::{Datagram, SendResult};

pub const HZ: u64 = 1_000;
pub const PORT: u16 = 51_515;

/// The other end of whatever comes.
pub const FAR: Remote = Remote {
    address: Ipv6Addr::new(0x2001, 0xdb8, 0x75, 0, 0, 0, 0, 0x99),
    port: PORT,
    unproved: false,
};

fn u() -> Unknown<'static> {
    Unknown::default()
}

fn space(k: &Thread) -> &'static Space {
    Box::leak(Box::new(Space::new(&mut k.slots())))
}

pub fn caller(
    k: &Thread,
    space: &'static Space,
    prefix: fn() -> Option<[u8; 8]>,
) -> Caller<'static, Thread> {
    Caller {
        kernel: k.clone(),
        space,
        prefix,
        timing: Timing::at(HZ),
    }
}

/// Something wrong with an answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Lie {
    /// `open` gives no memory slots to send with.
    NoSlots,
    /// More than there may be.
    ManySlots,
    /// `receive` names a slot to send with, which the server may have.
    WrongKind,
    /// A slot that the client has.
    Twice,
    /// More octets than a slot has.
    TooLong,
    /// `sent` names one that the client has.
    NotSent,
    /// `send` looked at more than it was given.
    TooMany,
}

/// The flow that is open.
struct Flow {
    memory: CSlot,
    events: CSlot,
    window: Window,
    /// Whose the slots that hold what came are.
    mine: Vec<bool>,
    /// The slots of those that it sends, or that are sent.
    sending: Vec<u16>,
}

/// What a test sets, and what the IP server saw.
pub struct Ip {
    k: Thread,
    space: &'static Space,
    flow: Option<Flow>,
    pub generation: u64,
    /// Datagrams that came and have no slot yet.
    pub waiting: VecDeque<(Remote, Vec<u8>)>,
    pub sent: Vec<(Remote, Vec<u8>)>,
    /// Each call, and when it came.
    pub calls: Vec<(u64, &'static str)>,
    /// How many datagrams a `send` looks at.
    pub takes: usize,
    pub result: SendResult,
    /// It doesn't give the slots of what it sent back.
    pub hangs: bool,
    /// It refuses every `open`.
    pub refuses: bool,
    pub lie: Option<Lie>,
    /// So long each call takes.
    pub slow: u64,
    /// The names of what goes from a call to its answer.
    given: Vec<(u16, Remote, u16)>,
    slots: Vec<u16>,
    results: Vec<SendResult>,
}

impl Ip {
    fn call(&mut self, name: &'static str) {
        self.calls.push((self.k.node().now(), name));
    }

    fn advance(&self) {
        if let Some(f) = &self.flow {
            assert!(self.k.advance(f.events));
        }
    }

    /// A datagram came from the network.
    pub fn arrive(&mut self, from: Remote, octets: &[u8]) {
        self.waiting.push_back((from, octets.to_vec()));
        self.advance();
    }

    /// The network is another.
    pub fn moves(&mut self) {
        self.generation += 1;
        self.advance();
    }

    /// Another client's, or this server's own trouble.
    pub fn end_flow(&mut self) {
        let Some(f) = self.flow.take() else { return };
        for at in [f.memory, f.events] {
            self.k.destroy(at);
            self.space.free(at);
        }
    }

    pub fn is_open(&self) -> bool {
        self.flow.is_some()
    }

    /// How many calls there were with this name.
    pub fn count(&self, name: &str) -> usize {
        self.calls.iter().filter(|c| c.1 == name).count()
    }
}

type Answer<'a, T> = Result<T, Fail<'a, Named<'a>>>;

fn not_open<'a>() -> Fail<'a, Named<'a>> {
    Fail::app(Named::NotOpen(detail::NotOpen { unknown_: u() }))
}

const ANY: [u8; 16] = [0; 16];

impl udp::Server for Ip {
    type Cap = CSlot;

    fn state<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        _: state::Request<'a>,
    ) -> Answer<'a, state::Reply<'a>> {
        self.call("state");
        Ok(state::Reply {
            generation: self.generation,
            link_up: true,
            max_payload: 1_452,
            addresses: Seq::default(),
            dns: Seq::default(),
            unknown_: u(),
        })
    }

    fn open<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        _: open::Request<'a>,
    ) -> Answer<'a, open::Reply<'a, CapArg<'a, CSlot>>> {
        self.call("open");
        if self.refuses {
            return Err(Fail::app(Named::NotAllowed(detail::NotAllowed {
                unknown_: u(),
            })));
        }
        self.end_flow();
        let [memory, events] = [(); 2].map(|()| self.space.alloc().unwrap());
        self.k.memory(memory, 2 * SLOTS * OCTETS / 4_096);
        self.k.eventcount(events);
        let window = self.k.map(memory, 0, 32, true).unwrap();
        let zeros = vec![0; 2 * SLOTS * OCTETS];
        assert!(self.k.write(&window, 0, &zeros));
        let flow = self.flow.insert(Flow {
            memory,
            events,
            window,
            mine: vec![true; SLOTS],
            sending: Vec::new(),
        });
        Ok(open::Reply {
            datagrams: CapArg::Share(&flow.memory),
            events: CapArg::Share(&flow.events),
            receive_slots: 32,
            send_slots: match self.lie {
                Some(Lie::NoSlots) => 0,
                Some(Lie::ManySlots) => 33,
                _ => 32,
            },
            port: PORT,
            unknown_: u(),
        })
    }

    fn receive<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        r: receive::Request<'a>,
    ) -> Answer<'a, receive::Reply<'a>> {
        self.call("receive");
        let f = self.flow.as_mut().ok_or_else(not_open)?;
        for slot in r.give_back.iter() {
            assert!(
                !std::mem::replace(&mut f.mine[usize::from(slot)], true),
                "it had {slot}"
            );
        }
        self.given.clear();
        while self.given.len() < 16
            && let Some(slot) = f.mine.iter().position(|m| *m)
            && let Some((from, octets)) = self.waiting.pop_front()
        {
            f.mine[slot] = false;
            assert!(self.k.write(&f.window, (slot * OCTETS) as u64, &octets));
            self.given.push((slot as u16, from, octets.len() as u16));
        }
        if let Some((slot, _, len)) = self.given.first_mut() {
            match self.lie {
                Some(Lie::WrongKind) => *slot = 32,
                Some(Lie::TooLong) => *len = 2_049,
                _ => {}
            }
        }
        if self.lie == Some(Lie::Twice)
            && let Some(first) = self.given.first().copied()
        {
            self.given.push(first);
        }
        Ok(receive::Reply {
            datagrams: Seq::Slice(self.lent()),
            unknown_: u(),
        })
    }

    fn send<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        r: send::Request<'a>,
    ) -> Answer<'a, send::Reply<'a>> {
        self.call("send");
        let f = self.flow.as_mut().ok_or_else(not_open)?;
        self.results.clear();
        for d in r.datagrams.iter().take(self.takes) {
            assert!(
                (32..64).contains(&d.slot) && !f.sending.contains(&d.slot),
                "{d:?}"
            );
            self.results.push(self.result);
            if self.result != SendResult::ACCEPTED {
                continue;
            }
            let mut address = ANY;
            address
                .iter_mut()
                .zip(d.remote.0.iter())
                .for_each(|(to, from)| *to = from);
            let mut octets = vec![0; usize::from(d.length)];
            assert!(
                f.window
                    .read(u64::from(d.slot) * OCTETS as u64, &mut octets)
            );
            let to = Remote {
                address: address.into(),
                port: d.remote_port,
                unproved: d.unproved,
            };
            self.sent.push((to, octets));
            f.sending.push(d.slot);
        }
        let taken = self.results.len() as u16 + u16::from(self.lie == Some(Lie::TooMany));
        if !self.hangs && !f.sending.is_empty() {
            assert!(self.k.advance(f.events));
        }
        Ok(send::Reply {
            taken,
            results: Seq::Slice(&self.results),
            unknown_: u(),
        })
    }

    fn sent<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        _: sent::Request<'a>,
    ) -> Answer<'a, sent::Reply<'a>> {
        self.call("sent");
        let f = self.flow.as_mut().ok_or_else(not_open)?;
        let n = if self.hangs {
            0
        } else {
            f.sending.len().min(16)
        };
        self.slots = f.sending.drain(..n).collect();
        if self.lie == Some(Lie::NotSent) {
            self.slots.push(63);
        }
        Ok(sent::Reply {
            free: Seq::Slice(&self.slots),
            unknown_: u(),
        })
    }
}

impl Ip {
    /// The datagrams of an answer, which outlive the call: a test's few.
    fn lent(&self) -> &'static [Datagram<'static>] {
        let all = self.given.iter().map(|(slot, from, len)| {
            let address: &'static [u8; 16] = Box::leak(Box::new(from.address.octets()));
            Datagram {
                slot: *slot,
                length: *len,
                remote: Array(Seq::Slice(address)),
                remote_port: from.port,
                local: Array(Seq::Slice(&ANY)),
                ecn: 0,
                unproved: false,
            }
        });
        Box::leak(all.collect())
    }
}

impl Objects for Ip {
    fn resolve(&self, object: Option<&[u8; 32]>) -> Option<Object> {
        object.is_none().then_some(Object::Unnamed)
    }
}

impl Service<CSlot> for Ip {
    fn objects(&self) -> &dyn Objects {
        self
    }
    fn dispatch(
        &mut self,
        _: &mut dyn Caller_<CSlot>,
        _: u8,
        req: Request<'_, CSlot>,
        resp: &mut dyn Responder<Cap = CSlot>,
    ) {
        udp::dispatch(self, req, resp);
    }
}

impl Source for Ip {
    fn pull(&mut self, _: u64, _: u64, _: &mut BatchWriter<'_>) -> Pulled {
        Pulled::Error(RpcError::NoSuchStream(NoSuchStream { unknown_: u() }))
    }
    fn ended(&mut self, _: u64) {}
}

const LIMITS: Limits = Limits {
    slots: 44,
    runtime_slots: 16,
    grants: 4,
    issued: 0,
    badges: Bound { floor: 2, max: 4 },
    held: Bound { floor: 2, max: 4 },
    streams: Bound { floor: 0, max: 0 },
    cells: Table {
        total: 20,
        floor: 2,
        max: 8,
    },
    marks: Table {
        total: 5,
        floor: 1,
        max: 1,
    },
    badges_per_session: 1,
    cells_per_badge: 6,
    marks_per_badge: 1,
    streams_per_session: 0,
    spilled_per_account: 0,
    spare_replies: 0,
    expiry_per_message: 4,
};
type Tables = Server<'static, Thread, Bootstrap, 4, 5, 20, 0, 20, 5>;
static SERVED: [Served; 1] = [Served {
    meta: &udp::META,
    highest_minor: udp::MINOR,
}];

/// The IP server's process, and the client's.
pub struct World {
    pub node: Node,
    pub ip: Rc<RefCell<Ip>>,
    /// The IP server's thread.
    pub server: Thread,
    pub net: Net<'static, 'static, Thread, Seat>,
    pub seat: Rc<Shown>,
    /// The engine's ends of the rings.
    pub to_net: Writer<'static>,
    pub from_net: Reader<'static>,
    pub rings: [&'static Ring; 2],
    /// The client's thread, and the eventcount that wakes it.
    pub k: Thread,
    pub bell: CSlot,
    /// The client's space.
    pub space: &'static Space,
    minter: grants::Client<Session<'static, Thread>>,
}

/// What the client's process has shown.
#[derive(Default)]
pub struct Shown {
    /// Every wait: when it began, and until when it may last.
    pub waits: RefCell<Vec<(u64, u64)>>,
    pub notes: RefCell<Vec<Note>>,
    /// How often the engine was woken.
    pub woken: Cell<u32>,
    /// A wait ends at this count, so that a test goes on.
    pub ends: Cell<u64>,
    pub mapped: Cell<i32>,
}

/// The client's process, as [`Net`] sees it.
pub struct Seat {
    k: Thread,
    space: &'static Space,
    bell: CSlot,
    shown: Rc<Shown>,
    ip: Rc<RefCell<Ip>>,
    /// The IP server's calls up to the last wait.
    calls: usize,
}

impl Seat {
    /// The memory may go at any time, so it is touched only when the IP server
    /// has just answered.
    fn touch(&self, flow: &Mapped) {
        assert!(flow.window.is_there(), "a touch of memory that is gone");
        let calls = self.ip.borrow().calls.len();
        assert!(calls > self.calls, "a touch before any answer");
    }
}

pub struct Mapped {
    window: Window,
    caps: [CSlot; 2],
    octets: usize,
}

impl Host for Seat {
    type Flow = Mapped;

    fn attach(&mut self, memory: CSlot, events: CSlot, octets: usize) -> Option<Mapped> {
        let window = self.k.map(memory, 0, octets.div_ceil(4_096) as u64, true)?;
        self.shown.mapped.set(self.shown.mapped.get() + 1);
        Some(Mapped {
            window,
            caps: [memory, events],
            octets,
        })
    }
    fn detach(&mut self, flow: Mapped) {
        self.shown.mapped.set(self.shown.mapped.get() - 1);
        self.k.unmap(&flow.window);
        for cap in flow.caps {
            self.space.discard(&self.k, cap);
        }
    }
    fn read(&mut self, flow: &Mapped, at: usize, to: &mut [u8]) -> bool {
        self.touch(flow);
        at + to.len() <= flow.octets && flow.window.read(at as u64, to)
    }
    fn write(&mut self, flow: &Mapped, at: usize, from: &[u8]) -> bool {
        self.touch(flow);
        at + from.len() <= flow.octets && self.k.write(&flow.window, at as u64, from)
    }
    fn events(&self, flow: &Mapped) -> Option<u64> {
        self.k.count(flow.caps[1])
    }
    fn bell(&self) -> u64 {
        self.k.count(self.bell).unwrap()
    }
    fn wait(&mut self, bell: u64, flow: Option<(&Mapped, u64)>, until: u64) {
        let node = self.k.node().clone();
        self.calls = self.ip.borrow().calls.len();
        self.shown.waits.borrow_mut().push((node.now(), until));
        let until = until.min(self.shown.ends.get());
        // In longer steps after a while: each look counts as an operation.
        for step in core::iter::repeat_n(1, 50).chain(core::iter::repeat(100)) {
            // As a wait set does, it says nothing of a count that is gone.
            let more = |(f, seen): (&Mapped, u64)| self.events(f).is_some_and(|n| n > seen);
            if self.bell() > bell || flow.is_some_and(more) || node.now() >= until {
                return;
            }
            node.pass(step.min(until - node.now()));
        }
    }
    fn wake_engine(&mut self) {
        self.shown.woken.set(self.shown.woken.get() + 1);
    }
    fn note(&mut self, note: Note) {
        let _ = note.to_string();
        self.shown.notes.borrow_mut().push(note);
    }
}

const NOW: CallOptions = CallOptions {
    deadline: Deadline::Inherit,
    again: None,
};

impl World {
    pub fn new() -> World {
        World::on(&Node::new())
    }

    pub fn on(node: &Node) -> World {
        // The IP server.
        let k = node.process();
        let (endpoint, reply) = (k.slot(1), k.slot(2));
        k.endpoint(endpoint);
        k.reply_object(reply);
        let ip_thread = k.clone();
        let its = space(&k);
        let of = caller(&k, its, || Some(*b"ipserver"));
        let parts = Parts {
            endpoint,
            reply,
            limits: LIMITS,
            epoch: 1,
            served: &SERVED,
            long: None,
        };
        let mut server: Tables = Server::start(parts, &of, Bootstrap).unwrap();
        let root = node.process();
        let minter = root.slot(1);
        let (core, port) = server.split();
        let made = core.issue_minter(port).unwrap().cap;
        node.give((&k, made), (&root, minter), Rights(15), 0);
        its.discard(&k, made);
        let ip = Rc::new(RefCell::new(Ip {
            k: k.clone(),
            space: its,
            flow: None,
            generation: 1,
            waiting: VecDeque::new(),
            sent: Vec::new(),
            calls: Vec::new(),
            takes: 16,
            result: SendResult::ACCEPTED,
            hangs: false,
            refuses: false,
            lie: None,
            slow: 0,
            given: Vec::new(),
            slots: Vec::new(),
            results: Vec::new(),
        }));
        let (inside, clock) = (ip.clone(), node.clone());
        node.serve(&k, endpoint, move || {
            // Time passes while nothing of it is borrowed.
            let slow = inside.borrow().slow;
            clock.pass(slow);
            loop {
                match server.turn(&mut *inside.borrow_mut(), &mut [0; 960]) {
                    Turn::Message => {}
                    Turn::Stop(Stop::Canceled) => return,
                    t => panic!("{t:?}"),
                }
            }
        });

        // Its grant.
        let its = space(&root);
        let mut minter = grants::Client {
            channel: Session::new(&caller(&root, its, || Some(*b"rootserv")), minter, 0),
        };
        let mint = minting::mint::Request {
            number: 1,
            object: None,
            role: Some(1),
            label: "network-server".into(),
            remote: false,
            unknown_: u(),
        };
        let mut got = minter.mint(&NOW, mint).unwrap();
        let grant = got.caps.take(got.reply.grant).unwrap();
        let allow = minting::allow::Request {
            number: 1,
            allows: grants::types::Allowed {
                interface: udp::META.id,
                major: 1,
                groups: None,
                unknown_: u(),
            },
            unknown_: u(),
        };
        minter.allow(&NOW, allow).unwrap();

        // The client.
        let k = node.process();
        let (at, bell) = (k.slot(1), k.slot(2));
        node.give((&root, grant), (&k, at), Rights(15), 0);
        k.eventcount(bell);
        let mine = space(&k);
        let rings: [&'static Ring; 2] = std::array::from_fn(|_| &*Box::leak(Box::new(Ring::new())));
        let (to_net, from_engine) = rings[0].split().unwrap();
        let (to_engine, from_net) = rings[1].split().unwrap();
        let seat: Rc<Shown> = Rc::default();
        seat.ends.set(u64::MAX);
        let host = Seat {
            k: k.clone(),
            space: mine,
            bell,
            shown: seat.clone(),
            ip: ip.clone(),
            calls: 0,
        };
        let of = caller(&k, mine, || Some(*b"network0"));
        World {
            k,
            bell,
            node: node.clone(),
            ip,
            server: ip_thread,
            net: Net::new(of, at, "network-server", to_engine, from_engine, host),
            seat,
            to_net,
            from_net,
            rings,
            space: mine,
            minter,
        }
    }

    /// Has the thread go round for this long.
    pub fn run_for(&mut self, counts: u64) {
        let end = self.node.now() + counts;
        self.seat.ends.set(end);
        let mut rounds = 0;
        while self.node.now() < end {
            self.net.round();
            rounds += 1;
            assert!(rounds < 2_000, "it goes round without a rest");
        }
        self.seat.ends.set(u64::MAX);
    }

    /// The root server ends the client's sessions.
    pub fn end_sessions(&mut self) {
        let end = minting::end_sessions::Request {
            number: 1,
            unknown_: u(),
        };
        self.minter.end_sessions(&NOW, end).unwrap();
    }

    /// The other end's datagrams that came to the engine.
    pub fn came(&mut self) -> Vec<(Remote, Vec<u8>)> {
        let mut all = Vec::new();
        let mut octets = [0; OCTETS];
        while let Some((from, len)) = self.from_net.take(&mut octets) {
            all.push((from, octets[..len].to_vec()));
        }
        all
    }
}
