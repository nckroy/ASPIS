// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The engine's calls with every table full: what bad peers can have, and
//! what local clients can have at bad peers.

use std::num::NonZeroU64;

use aspis_call::MAX_INLINE;
use aspis_call::extension::Extensions;
use aspis_call::header::{
    Answer, Info, Message, RequestHead as LocalHead, RequestId, ResponseHead,
};
use aspis_call::spill::SpillRef;
use aspis_interfaces::aspis::bind::v1 as bind;
use aspis_quic::quinn_proto::{Dir, StreamId};
use aspis_rpc::calls::limits::{
    BINDS, EXPORTS, FIRST_ANSWER, FIRST_REQUEST, IMPORTS, LEFT_OF_NODE, NOTES, QUEUED, REMEMBERED,
    SHORT, WAITING, WORKERS,
};
use aspis_rpc::calls::{
    Arrival, Body, Brought, Calls, End, Given, Held, Job, Lent, Local, Served, What,
};
use aspis_rpc::cap::{CapDesc, Caps};
use aspis_rpc::frame::Frame;
use aspis_rpc::message::{Head, Message as Wire, RequestHead};
use aspis_rpc::peers::limits::{PEERS, SECOND};
use idl_rt::cap::Rights;
use idl_rt::view::Unknown;
use idl_rt::wire::Writer;

use crate::nodes::World;
use crate::{A, Net};

/// Rights that a session needs to be called.
const CALLS: Rights = Rights(2 | 4 | 8);
/// The longest body of a call.
const LONG: usize = 256 * 1024;
const SERVED: [u8; 32] = [0xAA; 32];
/// Clients at this node for each peer.
const CLIENTS: usize = BINDS / PEERS;

/// What this node's manager does.
mod does {
    /// Keeps what comes.
    pub const KEEP: u16 = 2;
    /// Closes it.
    pub const CLOSE: u16 = 3;
    /// Answers with the longest body.
    pub const LONG: u16 = 4;
    /// Never answers.
    pub const NOTHING: u16 = 5;
    /// The realm's CA's, which answers with as much as it may.
    pub const ENROLL: u16 = aspis_rpc::calls::first::METHOD;
}

/// What the engine's node does at once. Nothing of it allocates while the
/// engine runs.
struct Desk {
    caps: u32,
    /// Badges by the capabilities that were made for them.
    badges: Vec<(u32, u64)>,
    /// Capabilities that came with answers to local clients.
    came: Vec<(u32, u32)>,
    /// Whoever called waits no more, and gets no answer.
    gone: bool,
}

impl Desk {
    fn new_cap(&mut self) -> u32 {
        self.caps += 1;
        self.caps
    }

    fn badge(&self, cap: u32) -> u64 {
        let of = self.badges.iter().find(|(c, _)| *c == cap);
        of.expect("one of the engine's").1
    }

    fn add(&mut self, badge: u64) -> u32 {
        let cap = self.new_cap();
        assert!(self.badges.len() < self.badges.capacity());
        self.badges.push((cap, badge));
        cap
    }
}

impl Local for Desk {
    type Cap = u32;
    type Reply = u32;

    fn count_of(&self, now: u64) -> u64 {
        now
    }
    fn time_of(&self, count: u64) -> u64 {
        count
    }
    fn mint(&mut self, badge: u64) -> Option<u32> {
        Some(self.add(badge))
    }
    fn copy(&mut self, cap: u32, _: Rights) -> Option<u32> {
        let badge = self.badges.iter().find(|(c, _)| *c == cap);
        match badge {
            Some((_, badge)) => Some(self.add(*badge)),
            None => Some(self.new_cap()),
        }
    }
    fn release(&mut self, _: u32) {}
    fn delete(&mut self, _: u32) {}
    fn adopt(&mut self, brought: u32) -> Option<u32> {
        Some(brought)
    }
    fn rights(&mut self, _: u32) -> Option<Rights> {
        Some(CALLS)
    }
    fn answer(&mut self, to: u32, _: &[u8], caps: &[u32]) -> bool {
        for cap in caps {
            assert!(self.came.len() < self.came.capacity());
            self.came.push((to, *cap));
        }
        !self.gone
    }
    fn forget(&mut self, _: u32) {}
    fn send(&mut self, _: u32, _: &[u8]) {}
    fn fetch(&mut self, _: u32, _: u64, out: &mut [u8]) -> bool {
        out.fill(7);
        true
    }
    fn lend(&mut self, _: &[u8], _: u64) -> Lent<u32> {
        Lent::Never
    }
    fn fill(&mut self, _: usize, _: &[u8]) -> Option<u32> {
        Some(self.new_cap())
    }
    fn read(&mut self, _: usize, _: usize, out: &mut [u8]) -> bool {
        out.fill(7);
        true
    }
}

/// A frame from a peer.
fn frame(caps: &[CapDesc], head: Head<'_>, body: &[u8]) -> Vec<u8> {
    let mut all = Caps::NONE;
    caps.iter().for_each(|c| all.push(*c).unwrap());
    let mut octets = vec![0; body.len() + 512];
    let mut w = Writer::new(&mut octets);
    let message = Wire { head, body };
    Frame { caps: all, message }.encode(&mut w).unwrap();
    w.written().to_vec()
}

fn bind_body() -> Vec<u8> {
    let request = bind::methods::bind::Request {
        object: None,
        interface: SERVED,
        major: 1,
        minimum_minor: 0,
        groups: None,
        credentials: None,
        label: "far".into(),
        unknown_: Unknown::default(),
    };
    encoded(|w| {
        let cx = &idl_rt::wire::EncodeCx::ANY;
        request.encode(w, cx).unwrap();
    })
}

fn bind_reply() -> Vec<u8> {
    let reply = bind::methods::bind::Reply {
        session: idl_rt::cap::CapRef(0),
        minor: 0,
        unknown_: Unknown::default(),
    };
    encoded(|w| {
        let cx = &idl_rt::wire::EncodeCx::ANY;
        reply
            .encode(w, cx, &mut idl_rt::cap::Indexes::default())
            .unwrap();
    })
}

fn encoded(f: impl FnOnce(&mut Writer<'_>)) -> Vec<u8> {
    let mut octets = [0; 1024];
    let mut w = Writer::new(&mut octets);
    f(&mut w);
    w.written().to_vec()
}

fn reply_head(method: u16) -> ResponseHead {
    ResponseHead {
        answer: Answer::Reply { stream: false },
        info: Info::NONE,
        method,
    }
}

/// The engine's calls at host `A`.
pub struct Engine {
    calls: Calls<Desk>,
    desk: Desk,
    /// How many of the connections' events it has heard.
    heard: usize,
    jobs: Vec<Job<u32>>,
    last_reply: u32,
    ids: u128,
    exports: u64,
    /// No worker does anything.
    pub jobs_wait: bool,
}

impl Engine {
    pub fn new(world: &mut Net) -> Engine {
        let grants = std::array::from_fn(|i| Some(i as u32 + 1));
        // The program gives the engine this list.
        let served = vec![Served {
            interface: SERVED,
            grants,
        }];
        let calls = world.with(A, |peers, _| Calls::new(peers, served));
        Engine {
            calls,
            desk: Desk {
                caps: 100,
                badges: Vec::with_capacity(20_000),
                came: Vec::with_capacity(1000),
                gone: false,
            },
            heard: 0,
            jobs: Vec::with_capacity(16),
            last_reply: 0,
            ids: 0,
            exports: 0,
            jobs_wait: false,
        }
    }

    /// Everything that the engine can do now, and its workers.
    fn turn(&mut self, world: &mut Net) {
        let now = world.now;
        for _ in 0..1000 {
            let events: Vec<_> = world.hosts[A].events[self.heard..].to_vec();
            self.heard += events.len();
            world.with(A, |peers, turn| {
                for (_, event) in events {
                    self.calls.event(event);
                }
                self.calls.run(peers, turn, &mut self.desk);
                while let Some(job) = self.calls.job() {
                    assert!(self.jobs.len() < self.jobs.capacity());
                    self.jobs.push(job);
                }
            });
            let more = !self.jobs.is_empty();
            while let Some(job) = self.jobs.pop() {
                self.work(world, job);
            }
            if !more && self.calls.wake(now).is_none_or(|t| t > now) {
                return;
            }
        }
        panic!("it is never content: {:?}", self.calls.held());
    }

    /// What a worker does. What it gives back is the engine's.
    fn work(&mut self, world: &mut Net, job: Job<u32>) {
        if self.jobs_wait {
            return;
        }
        let desk = &mut self.desk;
        let mut closes = Vec::new();
        let bind_reply = bind_reply();
        world.with(A, |_, turn| {
            let reply = |method, body| End::Answer {
                head: reply_head(method),
                body,
                sessions: Vec::new(),
            };
            let end = match &job.what {
                What::Call { bind: true, .. } => End::Answer {
                    head: reply_head(1),
                    body: Body::Short(bind_reply.clone()),
                    sessions: vec![Brought {
                        cap: desk.new_cap(),
                        own: None,
                    }],
                },
                What::Call { message, caps, .. } => {
                    let Ok(Message::Request(request)) = Message::decode(message) else {
                        panic!("no request");
                    };
                    let method = request.head.method;
                    match method {
                        does::NOTHING => return,
                        does::LONG => reply(method, Body::Long(LONG)),
                        does::ENROLL => reply(method, Body::Long(FIRST_ANSWER as usize)),
                        does::CLOSE => {
                            closes.extend(caps.iter().map(|c| desk.badge(c.cap)));
                            reply(method, Body::Short(Vec::new()))
                        }
                        _ => reply(method, Body::Short(Vec::new())),
                    }
                }
                What::Mark { .. } => End::Marked { failed: None },
                What::Dup { caps, .. } => End::Dups(caps.iter().map(|_| desk.new_cap()).collect()),
                What::Close { .. } => End::Closed,
            };
            self.calls.done(turn, desk, job.number, end);
            drop(job);
        });
        for badge in closes {
            self.ask(world, badge, 0xFF04, &[]);
        }
    }

    pub fn run_until(
        &mut self,
        world: &mut Net,
        time: u64,
        done: impl Fn(&World<crate::nodes::Real>) -> bool,
    ) -> bool {
        let end = world.now + time;
        loop {
            self.turn(world);
            if done(world) {
                return true;
            }
            let wake = self.calls.wake(world.now);
            let next = wake.map_or(end, |t| t.clamp(world.now, end));
            if !world.step(next) && next == end {
                self.turn(world);
                return done(world);
            }
        }
    }

    pub fn run_for(&mut self, world: &mut Net, time: u64) {
        self.run_until(world, time, |_| false);
    }

    // ---- What local clients do -------------------------------------------------------------

    /// A client's message on a badge: its ID, and where the answer goes.
    fn ask(&mut self, world: &mut Net, badge: u64, method: u16, body: &[u8]) -> (u128, u32) {
        self.ids += 1;
        self.last_reply += 1;
        let (id, reply) = (self.ids, self.last_reply);
        let head = LocalHead {
            info: Info::NONE,
            method,
            deadline: world.now + 50 * SECOND,
            id: RequestId(id.to_be_bytes()),
            extensions: Extensions::NONE,
        };
        let is_long = body.len() + 32 > MAX_INLINE;
        let octets = encoded(|w| {
            let at = SpillRef {
                offset: 0,
                length: body.len() as u64,
            };
            head.encode(w, is_long.then_some(&at)).unwrap();
        });
        let inline = if is_long { &[] } else { body };
        self.say(world, badge, &[&octets, inline].concat(), is_long, reply);
        (id, reply)
    }

    fn say(&mut self, world: &mut Net, badge: u64, octets: &[u8], memory: bool, reply: u32) {
        let memory = memory.then(|| Given::Cap(self.desk.new_cap()));
        let (calls, desk) = (&mut self.calls, &mut self.desk);
        world.with(A, |_, turn| {
            let arrival = Arrival {
                badge,
                octets,
                caps: memory.as_slice(),
                reply,
            };
            calls.message(turn.now, desk, arrival);
        });
    }

    /// It waits no more.
    fn cancel(&mut self, world: &mut Net, badge: u64, method: u16, id: u128) {
        let cancel = aspis_call::header::Cancel {
            info: Info::NONE,
            method,
            id: RequestId(id.to_be_bytes()),
        };
        let octets = encoded(|w| cancel.encode(w).unwrap());
        self.last_reply += 1;
        self.desk.gone = true;
        self.say(world, badge, &octets, false, self.last_reply);
        self.desk.gone = false;
    }

    /// A client binds at a peer, which gives it a session: its badge.
    fn bind(&mut self, world: &mut Net, raw: usize, grant: u32) -> u64 {
        let node = world.raws[raw].who.id;
        let (calls, desk) = (&mut self.calls, &mut self.desk);
        let cap = world.with(A, |peers, _| calls.node(peers, desk, grant, node));
        let badge = self.desk.badge(cap.unwrap());
        let (_, reply) = self.ask(world, badge, 1, &bind_body());
        let stream = self.hears(world, raw);
        let caps = [self.sender()];
        let octets = frame(&caps, Head::Answer(reply_head(1)), &bind_reply());
        world.raw(raw, |r, _| {
            let mut stream = r.quic().send_stream(stream);
            assert_eq!(stream.write(&octets), Ok(octets.len()));
            stream.finish().unwrap();
        });
        self.run_for(world, SECOND / 20);
        let came = self.desk.came.iter().find(|(to, _)| *to == reply);
        self.desk.badge(came.expect("a session").1)
    }

    /// The stream of the next call that comes to a peer.
    fn hears(&mut self, world: &mut Net, raw: usize) -> StreamId {
        for _ in 0..200 {
            let quic = world.raws[raw].quic();
            if let Some(stream) = quic.streams().accept(Dir::Bi) {
                return stream;
            }
            self.run_for(world, SECOND / 1000);
        }
        panic!("no call comes: {:?}", self.calls.held());
    }

    // ---- What peers do -----------------------------------------------------------------------

    fn sender(&mut self) -> CapDesc {
        self.exports += 1;
        CapDesc::Sender {
            export: self.exports,
            rights: CALLS,
        }
    }

    fn head(&mut self, session: u64, method: u16) -> Head<'static> {
        self.ids += 1;
        Head::Request(RequestHead {
            info: Info::NONE,
            method,
            remaining: NonZeroU64::new(60 * SECOND).unwrap(),
            id: RequestId(self.ids.to_be_bytes()),
            session,
            extensions: Extensions::NONE,
        })
    }

    /// A request with as many sessions, and with this body.
    fn request(&mut self, session: u64, method: u16, caps: usize, body: &[u8]) -> Vec<u8> {
        let caps: Vec<CapDesc> = (0..caps).map(|_| self.sender()).collect();
        let head = self.head(session, method);
        frame(&caps, head, body)
    }

    /// Calls, and reads the answer: the export that it brings, or None after
    /// an error.
    fn calls(&mut self, world: &mut Net, raw: usize, octets: &[u8]) -> Option<Option<u64>> {
        let stream = world.raw(raw, |r, _| r.say(Dir::Bi, octets, true));
        let mut answer = Vec::new();
        for _ in 0..200 {
            let quic = world.raws[raw].quic();
            let mut stream = quic.recv_stream(stream);
            let mut chunks = stream.read(true).unwrap();
            let ended = loop {
                match chunks.next(usize::MAX) {
                    Ok(Some(chunk)) => answer.extend_from_slice(&chunk.bytes),
                    Ok(None) => break true,
                    Err(e) => {
                        let quinn_proto::ReadError::Blocked = e else {
                            panic!("{e}");
                        };
                        break false;
                    }
                }
            };
            let _ = chunks.finalize();
            if ended {
                let f = Frame::decode(&answer, 1 << 20).unwrap();
                let Head::Answer(head) = f.message.head else {
                    panic!("no answer");
                };
                let export = f.caps.iter().next().map(|c| c.export());
                return matches!(head.answer, Answer::Reply { .. }).then_some(export);
            }
            self.run_for(world, SECOND / 1000);
        }
        let lost = &world.raws[raw].lost;
        let shown = world.shown(A);
        panic!("no answer: {:?}, {lost:?}, {shown}", self.calls.held());
    }

    fn binds(&mut self, world: &mut Net, raw: usize) -> Option<u64> {
        let octets = self.request(0, 1, 0, &bind_body());
        self.calls(world, raw, &octets).flatten()
    }

    /// A peer asks for the longest answer, and says only of every other
    /// packet that it came.
    pub fn ask_for_long_answer(&mut self, world: &mut Net, raw: usize) {
        let own = self.binds(world, raw).unwrap();
        let octets = self.request(own, does::LONG, 0, &[]);
        half_deaf(world);
        world.raw(raw, |r, _| r.say(Dir::Bi, &octets, true));
        self.run_for(world, SECOND / 5);
        world.tap = None;
        assert!(self.calls.held().coming > 0);
    }

    /// Fills every table, over the connections of these peers.
    pub fn fill(&mut self, world: &mut Net, raws: &[usize]) {
        // Four clients for each peer have a session there. They call as often
        // as their IDs are remembered, and wait for few of the answers, all of
        // which are there but for an octet.
        let answer = frame(&[], Head::Answer(reply_head(9)), &[7; SHORT]);
        let mut last = Vec::new();
        for (n, raw) in raws.iter().enumerate() {
            for client in 0..CLIENTS {
                let badge = self.bind(world, *raw, (n * CLIENTS + client + 1) as u32);
                let is_last = client + 1 == CLIENTS;
                let waits = if is_last { WAITING / PEERS - 1 } else { 0 };
                // One more is for a long call.
                let most = REMEMBERED - usize::from(is_last);
                for i in 0..most {
                    let (id, _) = self.ask(world, badge, 9, &[7; SHORT]);
                    let stream = self.hears(world, *raw);
                    world.raw(*raw, |r, _| {
                        let mut stream = r.quic().send_stream(stream);
                        let part = &answer[..answer.len() - 1];
                        assert_eq!(stream.write(part), Ok(part.len()));
                    });
                    self.run_for(world, SECOND / 100);
                    if i + waits < most {
                        self.cancel(world, badge, 9, id);
                    }
                }
                if is_last {
                    last.push(badge);
                }
            }
        }
        // Messages between network servers, which these peers never read: a
        // manager closes what they pass, and each is given back.
        let mut owns = Vec::new();
        for raw in raws {
            let own = self.binds(world, *raw).unwrap();
            owns.push(own);
            let most = self.calls.held().notes + NOTES - 3;
            while self.calls.held().notes <= most {
                let octets = self.request(own, does::CLOSE, 3, &[]);
                assert!(self.calls(world, *raw, &octets).is_some());
            }
        }
        // They take as many sessions as they can have, and give as many.
        for (raw, own) in raws.iter().zip(&owns) {
            while self.binds(world, *raw).is_some() {}
            for caps in [3, 1] {
                loop {
                    let octets = self.request(*own, does::KEEP, caps, &[]);
                    if self.calls(world, *raw, &octets).is_none() {
                        break;
                    }
                }
            }
        }
        // The last workers wait for ever, and requests wait for them. Of one long
        // request each, only the beginning comes.
        for _ in 0..WORKERS - self.calls.held().workers {
            let octets = self.request(owns[2], does::NOTHING, 0, &[]);
            world.raw(raws[2], |r, _| r.say(Dir::Bi, &octets, true));
        }
        self.run_for(world, SECOND / 20);
        assert_eq!(self.calls.held().workers, WORKERS);
        for (raw, own) in raws.iter().zip(&owns) {
            for _ in 0..QUEUED {
                let octets = self.request(*own, does::KEEP, 0, &[7; SHORT]);
                world.raw(*raw, |r, _| r.say(Dir::Bi, &octets, true));
                self.run_for(world, SECOND / 100);
            }
            let octets = self.request(*own, does::KEEP, 0, &[7; LONG]);
            world.raw(*raw, |r, _| r.say(Dir::Bi, &octets[..200], false));
            self.run_for(world, SECOND / 100);
        }
        // This node has long requests for them, of which they say half.
        half_deaf(world);
        for badge in last {
            self.ask(world, badge, 9, &[7; LONG]);
        }
        self.run_for(world, SECOND / 5);
        world.tap = None;
        self.is_full();
    }

    /// This node is the realm's CA now, and answers a stranger's first call.
    /// The stranger says only of every other packet that it came, or, if the
    /// node's workers are busy, its request waits. It has the longest body.
    pub fn first_call(&mut self, world: &mut Net, raw: usize, busy: bool) -> StreamId {
        let cap = self.desk.new_cap();
        self.calls.serve_first_calls(Some(cap));
        self.jobs_wait = busy;
        let session = aspis_rpc::calls::first::SESSION;
        let body = vec![7; FIRST_REQUEST as usize];
        let octets = self.request(session, does::ENROLL, 0, &body);
        let stream = world
            .raw(raw, |r, _| r.quic().streams().open(Dir::Bi))
            .unwrap();
        let mut left = &octets[..];
        while !left.is_empty() {
            let written = world.raw(raw, |r, _| r.quic().send_stream(stream).write(left));
            left = &left[written.unwrap_or(0)..];
            self.run_for(world, SECOND / 100);
        }
        half_deaf(world);
        world
            .raw(raw, |r, _| r.quic().send_stream(stream).finish())
            .unwrap();
        self.run_for(world, SECOND / 2);
        world.tap = None;
        assert_eq!(self.calls.held().first, [1, 0]);
        assert_eq!(self.calls.held().workers, 1);
        stream
    }

    /// On each stream that a peer may still open there is a request without
    /// its last octet.
    pub fn begin_requests(&mut self, world: &mut Net, raw: usize) -> Vec<StreamId> {
        let mut streams = Vec::new();
        for dir in [Dir::Bi, Dir::Uni] {
            while let Some(stream) = world.raws[raw].quic().streams().open(dir) {
                let octets = self.request(1, does::KEEP, 0, &[7; SHORT]);
                world.raw(raw, |r, _| {
                    let part = &octets[..octets.len() - 1];
                    let mut to = r.quic().send_stream(stream);
                    assert_eq!(to.write(part), Ok(part.len()));
                });
                self.run_for(world, SECOND / 100);
                streams.push(stream);
            }
        }
        streams
    }

    /// Every table is full.
    pub fn is_full(&self) {
        let held = self.calls.held();
        let full = Held {
            waiting: WAITING,
            left: PEERS * LEFT_OF_NODE,
            proxies: IMPORTS.total,
            binds: BINDS,
            imports: IMPORTS.total,
            exports: EXPORTS.total,
            places: PEERS,
            remembered: CLIENTS * PEERS * REMEMBERED,
            workers: WORKERS,
            // Three at once go into it.
            notes: PEERS * (NOTES - NOTES % 3),
            // What a client's other calls leave behind is gone in the turn.
            ..held
        };
        assert_eq!(held, full);
        // Each has a queue, and more that are only begun.
        assert!(held.coming >= PEERS * (QUEUED + 1) + WORKERS, "{held:?}");
    }
}

/// Every other datagram of the engine's is lost.
fn half_deaf(world: &mut Net) {
    let at = world.hosts[A].at;
    let mut count = 0_u32;
    world.tap = Some(Box::new(move |_, from| {
        count += u32::from(from == at);
        from != at || count.is_multiple_of(2)
    }));
}
