// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! C29's target `rpc-peer`: what another node with a good certificate can do
//! to the calls of a node's network server (ADR 0064, rules 12 to 14; ADR
//! 0066, rule 4; ADR 0068, rules 2, 4 and 5).
//!
//! **The node is whole,** as in `crates/rpc`'s own tests, whose files this
//! includes ([`callers`]): the engine of the connections, the calls, workers,
//! a client, and two managers. One takes sessions and gives them, and the
//! other is the runtime's own server. The peer has a connection of
//! quinn-proto's and no engine. TLS is a stand-in, since `quic-handshake`
//! tests that. Time is a number, and nothing is random.
//!
//! **A stranger** without a certificate may come too, for a first call (C36;
//! ADR 0095). If the setting says so, the node is the realm's CA and has a
//! manager that answers those.
//!
//! **An input** is a setting ([`setting`]) and then steps, each an octet for
//! its kind ([`step`]) and what that needs. Where an octet picks something
//! that there is, such as a stream, it counts from the first and begins again
//! after the last.
//!
//! **What is checked,** besides panics, overflow, debug assertions and the
//! memory bound:
//!
//! - All that the engine sends is a frame that decodes, and an answer is one
//!   to the method that was called.
//! - A session that the peer wasn't given is never called. The engine calls
//!   no session that the peer didn't give, gives back none that it didn't
//!   get, and none more often than it came.
//! - The peer never has more than its share of any table.
//! - The CA's manager gets nothing of a stranger's but the body of a whole
//!   request to `enroll`. The stranger gets one answer to it, without a
//!   capability, and the engine asks it nothing.
//! - The desks of [`callers`] panic when a capability is used that is gone,
//!   or a caller is answered twice. The engine always comes to an end of its
//!   work.
//! - When the peer has gone and the node's own client has ended, the engine
//!   has nothing left of either.

#[path = "../../../crates/rpc/tests/callers/mod.rs"]
mod callers;

use std::collections::{BTreeMap, BTreeSet};
use std::num::NonZeroU64;

use aspis_call::extension::Extensions;
use aspis_call::header::{Answer, Info, RequestId, ResponseHead};
use aspis_call::testing::fixtures::{COUNTER, method as shop};
use aspis_quic::config::transport;
use aspis_quic::quinn_proto::{Dir, ReadError, StreamId, VarInt};
use aspis_rpc::calls::first::{METHOD, SESSION};
use aspis_rpc::calls::grant_of_manager;
use aspis_rpc::calls::limits::{
    EXPORTS, FIRST_REQUEST, IMPORTS, LEFT_OF_NODE, NOTES, WAITING, WORKERS,
};
use aspis_rpc::cap::{CapDesc, Caps};
use aspis_rpc::codes::{Close, Reset};
use aspis_rpc::frame::{Frame, MAX_FRAME};
use aspis_rpc::message::{Head, Message, RequestHead};
use aspis_rpc::peer::{PeerMethod, PeerRequest};
use aspis_rpc::peers::limits::SECOND;
use callers::hub::{HUB, Hub, does};
use callers::nodes::{MS, World};
use callers::office::{Office, answer_to};
use callers::{Call, Manager, On, Shared, Thing, Town, bind_body, who};
use idl_rt::cap::Rights;
use idl_rt::error::{Outcome, RpcError};
use idl_rt::rpc::v1::errors::detail;
use idl_rt::view::Unknown;
use idl_rt::wire::Writer;

use crate::KIB;

/// The longest input. It holds several short requests.
pub const INPUT_MAX: usize = 4 * KIB;

/// More steps change nothing.
const STEPS: usize = 64;
/// How long a run is, less its end. The model network counts its steps.
const LONGEST: u64 = 200 * SECOND;
/// The time after each step: enough for a call there and back.
const ROUND: u64 = 50 * MS;

/// The bits of an input's first octet.
pub mod setting {
    /// The first manager doesn't know `session_exported`.
    pub const OLD: u8 = 1;
    /// It says nothing to that.
    pub const SILENT: u8 = 2;
    /// It takes a second for each call.
    pub const SLOW: u8 = 4;
    /// The peer says no hello by itself.
    pub const NO_HELLO: u8 = 8;
    /// It goes on sending when it is asked to stop.
    pub const HEEDLESS: u8 = 16;
    /// The node is the realm's CA.
    pub const CA: u8 = 32;
}

/// The kinds of steps, and what follows each. A length is two octets.
pub mod step {
    /// How ([`how`](super::how)), a length and that many octets: a stream
    /// with these.
    pub const SAY: u8 = 0;
    /// How, a pick of a session, a method of two octets, capabilities, and a
    /// body with its length: a request.
    pub const CALL: u8 = 1;
    /// How, a pick of a stream of the peer's, a length and octets: more on
    /// it.
    pub const MORE: u8 = 2;
    /// A pick of a stream, and a code: it is reset.
    pub const RESET: u8 = 3;
    /// The same: the engine is asked to stop.
    pub const STOP: u8 = 4;
    /// Which method, a pick of an export, and how many times: a message
    /// between network servers.
    pub const TELL: u8 = 5;
    /// How, a pick of a call of the engine's, capabilities, and a body with
    /// its length: the answer.
    pub const ANSWER: u8 = 6;
    /// Time goes by: 10 ms times 2 to the power of this, at most 40 s.
    pub const WAIT: u8 = 7;
    /// The node's client binds at the peer.
    pub const BIND: u8 = 8;
    /// The client calls: a pick of a session that it has from the peer, a
    /// method's number, picks of what it passes, and the length of the body
    /// in KiB.
    pub const CLIENT: u8 = 9;
    /// A pick of a call of the client's, which it gives up. If the octet is
    /// odd, it says so.
    pub const LEAVE: u8 = 10;
    /// The client closes a session.
    pub const CLOSE: u8 = 11;
    /// The client gets a session of the first manager's.
    pub const OPEN: u8 = 12;
    /// The first manager ends the peers' sessions.
    pub const END: u8 = 13;
    /// The peer comes again. If the octet is odd, it closes the connection
    /// that it has first.
    pub const AGAIN: u8 = 14;
    /// Something that a stranger does ([`stranger`](super::stranger)).
    pub const STRANGER: u8 = 15;
}

/// What a stranger does, and what follows each.
pub mod stranger {
    /// It comes. If it has a connection, it closes that one first.
    pub const COMES: u8 = 0;
    /// How, a session, a method, capabilities, and a body with its length: a
    /// request.
    pub const CALL: u8 = 1;
    /// The same, but the body's octets come so many KiB times.
    pub const LONG: u8 = 2;
    /// How, and octets with their length: a stream with these.
    pub const SAY: u8 = 3;
    /// How, a pick of a stream and octets with their length: more on it.
    pub const MORE: u8 = 4;
    /// A pick of a stream, and a code: it is reset.
    pub const RESET: u8 = 5;
    /// The same: the engine is asked to stop.
    pub const STOP: u8 = 6;
}

/// The bits of how a stream is written on.
pub mod how {
    /// It ends there.
    pub const ENDS: u8 = 1;
    /// It goes one way only.
    pub const ONE_WAY: u8 = 2;
    /// The request has the last one's ID.
    pub const REPEAT: u8 = 4;
    /// An answer is an error. If its body is an octet, it is a good one
    /// with this outcome.
    pub const ERROR: u8 = 8;
    /// An answer opens a stream.
    pub const STREAM: u8 = 16;
    /// An answer was given before.
    pub const REPLAYED: u8 = 32;
    /// The last octet is missing.
    pub const CUT: u8 = 64;
    /// A request has half a second, and not 20.
    pub const HURRIES: u8 = 128;
}

/// The names of what a run can come to.
pub const PEER_KINDS: &[&str] = &[
    // What the peer gets for a call.
    "reply",
    "refused",
    "unreachable",
    "failed",
    "reset-canceled",
    "reset-rejected",
    "reset-abandoned",
    "reset-malformed",
    "reset-too-large",
    // What it is told.
    "release",
    "ended",
    // Whose sessions go where.
    "export",
    "import-back",
    "client-export",
    "client-export-back",
    // What the client gets.
    "client-reply",
    "client-refused",
    "client-unreachable",
    "client-failed",
    "client-indeterminate",
    "client-unreadable",
    "client-session",
    // How a connection ends.
    "closed-protocol",
    "closed-otherwise",
    // A stranger's first call.
    "first-reply",
    "first-refused",
    "first-over",
];

const A: usize = 0;
const RAW: usize = 0;
/// The peer without an engine that has no certificate.
const STRANGER: usize = 1;
/// The client's grant.
const GRANT: u32 = 1;
/// Enough to call a session.
const CALLS: Rights = Rights(10);

/// What the peer got for a call, and what the client did.
fn outcome_names(error: Option<Outcome>) -> [&'static str; 2] {
    match error {
        None => ["reply", "client-reply"],
        Some(Outcome::Refused) => ["refused", "client-refused"],
        Some(Outcome::Unreachable) => ["unreachable", "client-unreachable"],
        Some(Outcome::Failed) => ["failed", "client-failed"],
        // The peer gets a reset instead, so it has no name for this.
        Some(Outcome::Indeterminate) => ["", "client-indeterminate"],
    }
}

fn reset_name(code: u64) -> &'static str {
    match Reset::from_code(code) {
        Some(Reset::Canceled) => "reset-canceled",
        Some(Reset::Rejected) => "reset-rejected",
        Some(Reset::Abandoned) => "reset-abandoned",
        Some(Reset::Malformed) => "reset-malformed",
        Some(Reset::TooLarge) => "reset-too-large",
        Some(Reset::NoError) | None => panic!("a stream is reset with {code}"),
    }
}

/// Reads an input. What is missing at its end is 0.
struct Input<'a>(&'a [u8]);

impl<'a> Input<'a> {
    fn octet(&mut self) -> u8 {
        let Some((first, rest)) = self.0.split_first() else {
            return 0;
        };
        self.0 = rest;
        *first
    }
    fn two(&mut self) -> u16 {
        u16::from_be_bytes([self.octet(), self.octet()])
    }
    fn octets(&mut self) -> &'a [u8] {
        let n = usize::from(self.two()).min(self.0.len());
        let (octets, rest) = self.0.split_at(n);
        self.0 = rest;
        octets
    }
}

fn pick<T: Copy>(all: &[T], pick: u8) -> Option<T> {
    let at = usize::from(pick).checked_rem(all.len())?;
    all.get(at).copied()
}

/// A stream on which the engine says something.
struct Said {
    stream: StreamId,
    octets: Vec<u8>,
    /// The method and the session of the peer's request, if this is one.
    asked: Option<(u16, u64)>,
    done: bool,
}

struct Run {
    town: Town,
    hub: Shared<Hub>,
    /// The CA's manager, if this node has it.
    office: Option<Shared<Office>>,
    /// The stranger's streams, what came on them, and the bodies of its good
    /// requests. It may have made others of octets.
    strange: Vec<Said>,
    bodies: Vec<Vec<u8>>,
    any_bodies: bool,
    ids: u16,
    /// How often the peer has been given each session.
    given: BTreeMap<u64, u32>,
    /// How often it has given one, less what was released.
    gives: BTreeMap<u64, u32>,
    /// It said something that these tables may not have.
    untold: bool,
    /// It used the ID of a request for another.
    repeats: bool,
    /// It didn't read all that it was told.
    unheard: bool,
    /// The streams that it began, and those of the engine's calls.
    streams: Vec<StreamId>,
    said: Vec<Said>,
    came: Vec<Said>,
    told: Vec<Said>,
    /// The client's capability for the peer, its sessions of the first
    /// manager's and its calls.
    node: On,
    own: Vec<Thing>,
    calls: Vec<(On, Call)>,
    /// Which of the peer's connections those streams are on, and whether it
    /// has said hello there.
    on: u32,
    greeted: bool,
    kinds: BTreeSet<&'static str>,
}

/// The entry.
pub fn peer(data: &[u8]) {
    run(data);
}

/// What an input comes to.
pub fn peer_kinds(data: &[u8]) -> Vec<&'static str> {
    run(data).into_iter().collect()
}

fn run(data: &[u8]) -> BTreeSet<&'static str> {
    let mut input = Input(data);
    let mut run = Run::new(input.octet());
    for _ in 0..STEPS {
        if input.0.is_empty() || run.town.now() > LONGEST {
            break;
        }
        run.step(&mut input);
        run.looks();
    }
    run.ends()
}

impl Run {
    fn new(set: u8) -> Run {
        let mut net = World::new(0);
        net.add(who(0));
        net.add_raw(who(1), transport());
        net.add_raw(who(2), transport());
        for raw in [RAW, STRANGER] {
            net.raws[raw].heeds = set & setting::HEEDLESS == 0;
        }
        let at = callers::nodes::location(net.raws[RAW].at);
        let id = who(1).id;
        net.hosts[A].locator.configure(id.authority(), at).unwrap();
        let mut town = Town::of(net, 1);
        let hub = town.hub(A, 1);
        town.shop(A, 1);
        {
            let mut hub = hub.borrow_mut();
            if set & setting::OLD != 0 {
                hub.unknown.push(0xFF09);
            }
            if set & setting::SILENT != 0 {
                hub.silent.push(0xFF09);
            }
            if set & setting::SLOW != 0 {
                hub.takes = SECOND;
            }
        }
        let office = (set & setting::CA != 0).then(|| {
            let office = town.office(A);
            if set & setting::SLOW != 0 {
                office.borrow_mut().takes = SECOND;
            }
            office
        });
        town.sides[A].desk.any_errors = true;
        let node = town.node_of(A, GRANT, id);
        let mut run = Run {
            town,
            hub,
            office,
            strange: Vec::new(),
            bodies: Vec::new(),
            any_bodies: false,
            ids: 0,
            given: BTreeMap::new(),
            gives: BTreeMap::new(),
            untold: false,
            repeats: false,
            unheard: false,
            streams: Vec::new(),
            said: Vec::new(),
            came: Vec::new(),
            told: Vec::new(),
            node,
            own: Vec::new(),
            calls: Vec::new(),
            on: 0,
            greeted: set & setting::NO_HELLO != 0,
            kinds: BTreeSet::new(),
        };
        run.dial();
        run.looks();
        run
    }

    fn dial(&mut self) {
        let to = self.town.net.hosts[A].at;
        self.town.net.raw(RAW, |r, now| r.dial(now, to));
        let there = |t: &mut Town| t.net.raws[RAW].connected;
        self.town.run_until(SECOND, there);
    }

    /// The engine may have dialed too. On another connection nothing is left
    /// of the streams, and the peer says hello.
    fn sees_connection(&mut self) {
        let raw = &self.town.net.raws[RAW];
        if raw.times != self.on {
            self.greeted &= self.on == 0;
            self.on = raw.times;
            self.streams.clear();
            self.said.clear();
            self.came.clear();
            self.told.clear();
        }
        if raw.connected && raw.lost.is_none() && !self.greeted {
            self.greeted = true;
            self.tell(PeerRequest::PeerHello { holds: [7; 16] });
            self.town.run_for(ROUND);
        }
    }

    // ---- What the peer writes ------------------------------------------------

    /// Writes as much as the stream takes.
    fn writes(&mut self, stream: StreamId, octets: &[u8], ends: bool) {
        self.writes_as(RAW, stream, octets, ends);
    }

    fn writes_as(&mut self, raw: usize, stream: StreamId, octets: &[u8], ends: bool) {
        self.town.net.raw(raw, |r, _| {
            let mut to = r.quic().send_stream(stream);
            let all = to.write(octets) == Ok(octets.len());
            if ends && (all || octets.is_empty()) {
                let _ = to.finish();
            }
        });
    }

    fn opens(&mut self, how: u8, octets: &[u8], asked: Option<(u16, u64)>) {
        let dir = if how & how::ONE_WAY == 0 {
            Dir::Bi
        } else {
            Dir::Uni
        };
        let open = |r: &mut callers::nodes::raw::Raw<_>, _| r.quic().streams().open(dir);
        let Some(stream) = self.town.net.raw(RAW, open) else {
            return;
        };
        let cut = octets.len() - usize::from(how & how::CUT != 0 && !octets.is_empty());
        self.writes(stream, &octets[..cut], how & how::ENDS != 0);
        self.streams.push(stream);
        if dir == Dir::Bi {
            self.said.push(Said {
                stream,
                octets: Vec::new(),
                asked,
                done: false,
            });
        }
    }

    fn head(&mut self, session: u64, method: u16) -> RequestHead<'static> {
        self.ids += 1;
        let mut id = [3; 16];
        id[14..].copy_from_slice(&self.ids.to_be_bytes());
        RequestHead {
            info: Info::default(),
            method,
            remaining: NonZeroU64::new(20 * SECOND).unwrap(),
            id: RequestId(id),
            session,
            extensions: Extensions::default(),
        }
    }

    fn tell(&mut self, request: PeerRequest) {
        let mut octets = [0; 64];
        let mut w = Writer::new(&mut octets);
        // One that can't be written, such as a release of none, isn't said.
        if request.encode(&mut w).is_err() {
            return;
        }
        let body = w.written().to_vec();
        let head = self.head(0, request.method().number());
        let octets = frame(&Caps::NONE, Head::Request(head), &body);
        self.opens(how::ENDS | how::ONE_WAY, &octets, None);
    }

    /// Capabilities: an octet, whose lowest two bits are how many, and for
    /// each its kind and a number.
    fn caps(&mut self, input: &mut Input<'_>) -> Caps {
        let mut caps = Caps::NONE;
        for _ in 0..input.octet() & 3 {
            let (kind, n) = (input.octet(), input.octet());
            let rights = if kind & 4 == 0 { CALLS } else { Rights(0) };
            let cap = match kind & 3 {
                0 => {
                    let export = u64::from(n);
                    *self.gives.entry(export).or_default() += 1;
                    CapDesc::Sender { export, rights }
                }
                1 => {
                    let export = self.session(n);
                    CapDesc::Receiver { export, rights }
                }
                2 => CapDesc::Memory {
                    export: u64::from(n),
                    size: 4096,
                },
                // A number that nothing here has.
                _ => CapDesc::Receiver {
                    export: u64::from(n) << 32,
                    rights,
                },
            };
            caps.push(cap).unwrap();
        }
        caps
    }

    /// One of the sessions that the peer was given, or the pick itself while
    /// there are none.
    fn session(&self, n: u8) -> u64 {
        let all: Vec<u64> = self.given.keys().copied().collect();
        pick(&all, n).unwrap_or(n.into())
    }

    // ---- Steps ---------------------------------------------------------------

    fn step(&mut self, input: &mut Input<'_>) {
        if self.town.net.raws[RAW].lost.is_some() {
            // It comes again, and that is all it can do.
            self.joins();
        }
        self.sees_connection();
        match input.octet() {
            step::SAY => {
                let how = input.octet();
                self.untold = true;
                self.opens(how, input.octets(), None);
            }
            step::CALL => {
                let (how, session) = (input.octet(), input.octet());
                let method = input.two();
                let caps = self.caps(input);
                // The first is the node itself, and the last one nobody's.
                let session = match session {
                    0 => 0,
                    0xFF => u64::MAX,
                    n => self.session(n - 1),
                };
                let mut body = input.octets().to_vec();
                if session == 0 && method == 1 && body.len() < 2 {
                    body = if body.is_empty() {
                        bind_body(HUB, 1)
                    } else {
                        bind_body(COUNTER.id, 1)
                    };
                }
                if how & how::REPEAT != 0 {
                    self.ids = self.ids.saturating_sub(1);
                    self.repeats = true;
                }
                let mut head = self.head(session, method);
                if how & how::HURRIES != 0 {
                    head.remaining = NonZeroU64::new(SECOND / 2).unwrap();
                }
                let head = Head::Request(head);
                self.opens(how, &frame(&caps, head, &body), Some((method, session)));
            }
            step::MORE => {
                let (how, stream) = (input.octet(), input.octet());
                self.untold = true;
                if let Some(stream) = pick(&self.streams, stream) {
                    self.writes(stream, input.octets(), how & how::ENDS != 0);
                }
            }
            step::RESET => {
                let (stream, code) = (input.octet(), input.octet());
                if let Some(stream) = pick(&self.streams, stream) {
                    self.town.net.raw(RAW, |r, _| {
                        let _ = r.quic().send_stream(stream).reset(code.into());
                    });
                }
            }
            step::STOP => {
                let (stream, code) = (input.octet(), input.octet());
                self.unheard = true;
                let all: Vec<StreamId> = self.said.iter().map(|s| s.stream).collect();
                if let Some(stream) = pick(&all, stream) {
                    self.town.net.raw(RAW, |r, _| {
                        let _ = r.quic().recv_stream(stream).stop(VarInt::from(code));
                    });
                }
            }
            step::TELL => {
                let (method, of, delta) = (input.octet(), input.octet(), input.octet());
                let export = self.session(of);
                self.tell(match PeerMethod::ALL[usize::from(method) % 4] {
                    PeerMethod::ExportRelease => PeerRequest::ExportRelease {
                        export,
                        delta: delta.into(),
                    },
                    PeerMethod::ExportRead => PeerRequest::ExportRead {
                        export,
                        offset: 0,
                        length: delta.into(),
                    },
                    PeerMethod::ExportEnded => PeerRequest::ExportEnded { export: of.into() },
                    PeerMethod::PeerHello => PeerRequest::PeerHello { holds: [delta; 16] },
                });
            }
            step::ANSWER => self.answers(input),
            step::WAIT => {
                let time = (10 * MS) << (input.octet() % 13);
                self.town.run_for(time.min(40 * SECOND));
            }
            step::BIND => {
                let body = bind_body([9; 32], 1);
                self.calls_at(self.node, 1, &[], &body);
            }
            step::CLIENT => {
                let (on, method, passes) = (input.octet(), input.octet(), input.octet());
                let mut all = self.own.clone();
                all.extend(self.badges().into_iter().map(Thing::Proxy));
                let passed = (0..passes & 3).filter_map(|_| {
                    let at = usize::from(input.octet()).checked_rem(all.len())?;
                    // A client gives each away once.
                    Some(all.swap_remove(at))
                });
                let passed: Vec<Thing> = passed.collect();
                let body = vec![7; 1 + usize::from(input.octet()) * KIB];
                let on = pick(&self.badges(), on);
                let on = on.map_or(self.node, |badge| On { side: A, badge });
                self.own.retain(|t| !passed.contains(t));
                self.calls_at(on, method.max(1).into(), &passed, &body);
            }
            step::LEAVE => {
                let n = input.octet();
                if let Some((on, call)) = pick(&self.calls, n / 2) {
                    self.town.leave(on, call, n & 1 != 0);
                }
            }
            step::CLOSE => {
                if let Some(badge) = pick(&self.badges(), input.octet()) {
                    self.town.close(A, &Thing::Proxy(badge));
                }
            }
            step::OPEN => {
                let cap = self.hub.borrow_mut().open(None);
                self.own.push(Thing::Manager(0, cap));
            }
            step::END => self.hub.borrow_mut().end_sessions(),
            step::AGAIN => {
                if input.octet() & 1 != 0 {
                    self.town.net.raw(RAW, |r, now| r.close(now));
                }
                self.joins();
            }
            step::STRANGER => self.stranger(input),
            _ => {}
        }
        self.town.run_for(ROUND);
    }

    // ---- The stranger ----------------------------------------------------------

    fn stranger(&mut self, input: &mut Input<'_>) {
        let does = input.octet();
        if does == stranger::COMES {
            self.strange.clear();
            let to = self.town.net.hosts[A].at;
            self.town.net.raw(STRANGER, |r, now| {
                if r.connection.is_some() && r.lost.is_none() {
                    r.close(now);
                }
            });
            let come = |r: &mut callers::nodes::raw::Raw<_>, now| r.dial_first(now, to);
            self.town.net.raw(STRANGER, come);
            let there = |t: &mut Town| t.net.raws[STRANGER].connected;
            self.town.run_until(SECOND, there);
            return;
        }
        let raw = &self.town.net.raws[STRANGER];
        if !raw.connected || raw.lost.is_some() {
            return;
        }
        let streams: Vec<StreamId> = self.strange.iter().map(|s| s.stream).collect();
        match does {
            stranger::CALL | stranger::LONG => {
                let (how, session) = (input.octet(), u64::from(input.octet()));
                let method = input.two();
                let caps = self.caps(input);
                let body = if does == stranger::CALL {
                    input.octets().to_vec()
                } else {
                    let kib = usize::from(input.octet()) % 64;
                    let mut body = input.octets().to_vec();
                    let one = body.len().max(1);
                    body = body.into_iter().cycle().take(kib * KIB).collect();
                    // A few more, so that the lengths aren't all whole.
                    body.resize(body.len() + one % 8, 0);
                    body
                };
                let head = Head::Request(self.head(session, method));
                let octets = frame(&caps, head, &body);
                let good = (session, method) == (SESSION, METHOD)
                    && caps.iter().next().is_none()
                    && body.len() <= FIRST_REQUEST as usize;
                if good {
                    self.bodies.push(body);
                }
                self.stranger_says(how, &octets);
            }
            stranger::SAY => {
                let how = input.octet();
                self.any_bodies = true;
                self.stranger_says(how, input.octets());
            }
            stranger::MORE => {
                let (how, stream) = (input.octet(), input.octet());
                self.any_bodies = true;
                if let Some(stream) = pick(&streams, stream) {
                    self.writes_as(STRANGER, stream, input.octets(), how & how::ENDS != 0);
                }
            }
            stranger::RESET | stranger::STOP => {
                let (stream, code) = (input.octet(), input.octet());
                if let Some(stream) = pick(&streams, stream) {
                    self.town.net.raw(STRANGER, |r, _| {
                        if does == stranger::RESET {
                            let _ = r.quic().send_stream(stream).reset(code.into());
                        } else {
                            let _ = r.quic().recv_stream(stream).stop(VarInt::from(code));
                        }
                    });
                }
            }
            _ => {}
        }
    }

    fn stranger_says(&mut self, how: u8, octets: &[u8]) {
        let two = how & how::ONE_WAY == 0;
        let dir = if two { Dir::Bi } else { Dir::Uni };
        let open = |r: &mut callers::nodes::raw::Raw<_>, _| r.quic().streams().open(dir);
        let Some(stream) = self.town.net.raw(STRANGER, open) else {
            return;
        };
        let cut = octets.len() - usize::from(how & how::CUT != 0 && !octets.is_empty());
        self.writes_as(STRANGER, stream, &octets[..cut], how & how::ENDS != 0);
        if two {
            self.strange.push(Said {
                stream,
                octets: Vec::new(),
                asked: None,
                done: false,
            });
        }
    }

    /// What the stranger is told, and what the CA's manager got of it.
    fn looks_at_stranger(&mut self) {
        let raw = &self.town.net.raws[STRANGER];
        if raw.connected && raw.lost.is_some() {
            self.kinds.insert("first-over");
        }
        for dir in [Dir::Bi, Dir::Uni] {
            let asks = self.town.net.raw(STRANGER, |r, _| {
                r.connection.as_mut()?.1.streams().accept(dir)
            });
            assert_eq!(asks, None, "the engine asks a stranger");
        }
        let mut all = std::mem::take(&mut self.strange);
        for s in all.iter_mut().filter(|s| !s.done) {
            match self.reads_as(STRANGER, s) {
                None => {}
                Some(Err(_)) => s.done = true,
                Some(Ok(())) => {
                    s.done = true;
                    let f = Frame::decode(&s.octets, MAX_FRAME).expect("an answer decodes");
                    let Head::Answer(head) = f.message.head else {
                        panic!("no answer: {:?}", f.message.head);
                    };
                    assert_eq!(head.method, METHOD);
                    assert!(f.caps.iter().next().is_none(), "{:?}", f.caps);
                    let is_reply = matches!(head.answer, Answer::Reply { .. });
                    if is_reply && !self.any_bodies {
                        let is = |b: &Vec<u8>| answer_to(b) == f.message.body;
                        assert!(self.bodies.iter().any(is), "another answer");
                    }
                    self.kinds.insert(if is_reply {
                        "first-reply"
                    } else {
                        "first-refused"
                    });
                }
            }
        }
        self.strange = all;
        if let Some(office) = &self.office {
            for (body, _) in &office.borrow().got {
                let said = self.any_bodies || self.bodies.contains(body);
                assert!(said, "the CA got {} octets that nobody sent", body.len());
            }
        }
    }

    fn joins(&mut self) {
        self.dial();
        self.sees_connection();
    }

    fn calls_at(&mut self, on: On, method: u16, passes: &[Thing], body: &[u8]) {
        let id = self.town.fresh();
        let deadline = self.town.now() + 20 * SECOND;
        let call = self.town.pass(on, method, id, deadline, body, passes);
        self.calls.push((on, call));
    }

    /// The sessions of the peer's that the client has.
    fn badges(&self) -> Vec<u64> {
        let desk = &self.town.sides[A].desk;
        let all = self.calls.iter().filter_map(|(_, c)| self.town.answer(*c));
        let all = all.flat_map(|a| &a.caps).filter_map(|t| match t {
            Thing::Proxy(badge) => Some(*badge),
            _ => None,
        });
        let all: BTreeSet<u64> = all.filter(|b| desk.has(*b)).collect();
        all.into_iter().collect()
    }

    fn answers(&mut self, input: &mut Input<'_>) {
        let (how, n) = (input.octet(), input.octet());
        let caps = self.caps(input);
        let body = input.octets();
        let all: Vec<_> = self.came.iter().map(|c| (c.stream, c.asked)).collect();
        let Some((stream, asked)) = pick(&all, n) else {
            return;
        };
        let method = asked.map_or(1, |(method, _)| method);
        let info = if how & how::REPLAYED == 0 {
            Info::NONE
        } else {
            Info::REPLAYED
        };
        let head = ResponseHead {
            answer: if how & how::ERROR != 0 {
                Answer::Error
            } else {
                Answer::Reply {
                    stream: how & how::STREAM != 0,
                }
            },
            info,
            method,
        };
        let bound = callers::hub::bind_reply();
        let no = match *body {
            [outcome] if how & how::ERROR != 0 => {
                let e = RpcError::NoSuchObject(detail::NoSuchObject {
                    unknown_: Unknown::default(),
                });
                let outcome = Outcome::from_u8(outcome).unwrap_or(Outcome::Failed);
                callers::error(method, outcome, &e)[ResponseHead::OCTETS..].to_vec()
            }
            _ => Vec::new(),
        };
        let body = match body {
            _ if !no.is_empty() => &no,
            [] if method == 1 => &bound,
            _ => body,
        };
        let octets = frame(&caps, Head::Answer(head), body);
        let cut = octets.len() - usize::from(how & how::CUT != 0 && !octets.is_empty());
        self.writes(stream, &octets[..cut], how & how::ENDS != 0);
        self.streams.push(stream);
    }

    // ---- What the engine says ------------------------------------------------

    /// Reads all that has come, and looks at what the node has.
    fn looks(&mut self) {
        self.sees_connection();
        for dir in [Dir::Bi, Dir::Uni] {
            loop {
                let next = |r: &mut callers::nodes::raw::Raw<_>, _| {
                    let open = r.connection.is_some();
                    open.then(|| r.quic().streams().accept(dir)).flatten()
                };
                let Some(stream) = self.town.net.raw(RAW, next) else {
                    break;
                };
                let said = Said {
                    stream,
                    octets: Vec::new(),
                    asked: None,
                    done: false,
                };
                match dir {
                    Dir::Bi => self.came.push(said),
                    Dir::Uni => self.told.push(said),
                }
            }
        }
        for (of, mut all) in [
            (0, std::mem::take(&mut self.said)),
            (1, std::mem::take(&mut self.came)),
            (2, std::mem::take(&mut self.told)),
        ] {
            for s in all.iter_mut().filter(|s| !s.done) {
                match self.reads(s) {
                    None => {}
                    Some(Err(code)) => {
                        s.done = true;
                        self.kinds.insert(reset_name(code));
                    }
                    Some(Ok(())) => {
                        s.done = true;
                        match of {
                            0 => self.is_answered(s),
                            1 => self.is_called(s),
                            _ => self.is_told(s),
                        }
                    }
                }
            }
            match of {
                0 => self.said = all,
                1 => self.came = all,
                _ => self.told = all,
            }
        }
        if let Some(lost) = &self.town.net.raws[RAW].lost {
            let is = |c: Close| lost == &format!("closed by peer: {}", c.code());
            self.kinds.insert(if is(Close::Protocol) {
                "closed-protocol"
            } else {
                // It said nothing for long, or has another one.
                "closed-otherwise"
            });
        }
        for (_, call) in &self.calls {
            if let Some(a) = self.town.answer(*call) {
                let error = a.got.error.as_ref().map(|e| e.outcome);
                self.kinds.insert(if a.got.is_reply() || error.is_some() {
                    outcome_names(error)[1]
                } else {
                    "client-unreadable"
                });
                if a.session.is_some() {
                    self.kinds.insert("client-session");
                }
            }
        }
        self.looks_at_stranger();
        let held = self.town.held()[A];
        assert!(held.first[0] <= 1 && held.first[1] == 0, "{held:?}");
        assert!(held.exports <= EXPORTS.most, "{held:?}");
        assert!(held.imports <= IMPORTS.most, "{held:?}");
        assert!(held.workers <= WORKERS, "{held:?}");
        assert!(held.waiting <= WAITING, "{held:?}");
        assert!(held.left <= LEFT_OF_NODE, "{held:?}");
        assert!(held.notes <= NOTES && held.places <= 1, "{held:?}");
    }

    /// Reads what there is: None if more is to come, or the code of a reset.
    fn reads(&mut self, s: &mut Said) -> Option<Result<(), u64>> {
        self.reads_as(RAW, s)
    }

    fn reads_as(&mut self, raw: usize, s: &mut Said) -> Option<Result<(), u64>> {
        self.town.net.raw(raw, |r, _| {
            r.connection.as_ref()?;
            let mut stream = r.quic().recv_stream(s.stream);
            let mut chunks = stream.read(true).ok()?;
            let end = loop {
                match chunks.next(usize::MAX) {
                    Ok(Some(c)) => s.octets.extend_from_slice(&c.bytes),
                    Ok(None) => break Some(Ok(())),
                    Err(ReadError::Blocked) => break None,
                    Err(ReadError::Reset(code)) => break Some(Err(code.into_inner())),
                }
            };
            let _ = chunks.finalize();
            end
        })
    }

    /// Sessions that the engine gives, or gives back.
    fn is_given(&mut self, caps: &Caps, by: [&'static str; 2]) {
        for cap in caps.iter() {
            match cap {
                CapDesc::Sender { export, rights } => {
                    assert!(export != 0 && rights.bits() & 1 == 0, "{cap:?}");
                    *self.given.entry(export).or_default() += 1;
                    self.kinds.insert(by[0]);
                }
                CapDesc::Receiver { export, .. } => {
                    let gave = self.untold || self.gives.contains_key(&export);
                    assert!(gave, "it gave no {export}");
                    self.kinds.insert(by[1]);
                }
                CapDesc::Memory { .. } => panic!("a memory object: {cap:?}"),
            }
        }
    }

    fn is_answered(&mut self, s: &mut Said) {
        let f = Frame::decode(&s.octets, MAX_FRAME).expect("an answer decodes");
        let Head::Answer(head) = f.message.head else {
            panic!("no answer: {:?}", f.message.head);
        };
        let is_reply = matches!(head.answer, Answer::Reply { .. });
        if let Some((method, session)) = s.asked {
            // The first manager answers a request that has an old one's ID
            // as it did that one.
            assert!(head.method == method || self.repeats, "{method}");
            let was = session == 0 || self.given.contains_key(&session);
            assert!(was || self.unheard || !is_reply, "{session} was called");
        }
        let error = (!is_reply).then(|| {
            let mut octets = callers::hub::head_of(head.method, None);
            octets[1] = 3;
            octets.extend(f.message.body);
            let got = aspis_call::testing::net::Got::read(&octets, Vec::new(), None);
            let outcome = got.error().outcome;
            assert_ne!(outcome, Outcome::Indeterminate, "{:?}", got.error);
            outcome
        });
        self.kinds.insert(outcome_names(error)[0]);
        let caps = f.caps;
        assert!(is_reply || caps.iter().next().is_none());
        self.is_given(&caps, ["export", "import-back"]);
    }

    fn is_called(&mut self, s: &mut Said) {
        let f = Frame::decode(&s.octets, MAX_FRAME).expect("a request decodes");
        let Head::Request(head) = f.message.head else {
            panic!("no request: {:?}", f.message.head);
        };
        let gave = head.session == 0 || self.gives.contains_key(&head.session);
        assert!(gave || self.untold, "it gave no {}", head.session);
        s.asked = Some((head.method, head.session));
        let caps = f.caps;
        self.is_given(&caps, ["client-export", "client-export-back"]);
    }

    fn is_told(&mut self, s: &mut Said) {
        let f = Frame::decode(&s.octets, MAX_FRAME).expect("a message decodes");
        let Head::Request(head) = f.message.head else {
            panic!("no message: {:?}", f.message.head);
        };
        assert!(head.session == 0 && f.caps.iter().next().is_none());
        let method = PeerMethod::from_number(head.method).expect("one of its methods");
        let request = PeerRequest::decode(method, f.message.body, 0);
        match request.expect("a method between network servers") {
            PeerRequest::ExportRelease { export, delta } => {
                self.kinds.insert("release");
                let times = self.gives.entry(export).or_default();
                assert!(
                    self.untold || *times >= delta,
                    "{export}: {times} < {delta}"
                );
                *times = times.saturating_sub(delta);
            }
            PeerRequest::ExportEnded { export } => {
                // It may be of an answer that never came.
                assert_ne!(export, 0);
                self.kinds.insert("ended");
            }
            PeerRequest::PeerHello { .. } => {}
            PeerRequest::ExportRead { .. } => panic!("no memory goes to another node"),
        }
    }

    /// The peer goes, and the client ends. Then nothing is left.
    fn ends(mut self) -> BTreeSet<&'static str> {
        self.town.run_for(4 * ROUND);
        self.looks();
        for (on, call) in std::mem::take(&mut self.calls) {
            self.town.leave(on, call, true);
        }
        if self.town.net.raws[RAW].lost.is_none() {
            self.town.net.raw(RAW, |r, now| r.close(now));
        }
        for grant in [GRANT, grant_of_manager(0), grant_of_manager(1)] {
            self.town.end_grant(A, grant);
        }
        self.town.run_for(200 * SECOND);
        // A call that ran meanwhile may have brought a manager something.
        for grant in [grant_of_manager(0), grant_of_manager(1)] {
            self.town.end_grant(A, grant);
        }
        self.town.run_for(SECOND);
        self.town.rest(&[0]);
        let held = self.town.held()[A];
        assert_eq!((held.exports, held.imports), (0, 0));
        self.kinds
    }
}

/// The octets of a frame. One that no encoder writes, such as a call of
/// method 0, is empty: [`step::SAY`] has the octets for those.
fn frame(caps: &Caps, head: Head<'_>, body: &[u8]) -> Vec<u8> {
    let mut octets = vec![0; body.len() + 512];
    let mut w = Writer::new(&mut octets);
    let message = Message { head, body };
    let caps = *caps;
    match (Frame { caps, message }).encode(&mut w) {
        Ok(()) => w.written().to_vec(),
        Err(_) => Vec::new(),
    }
}

// ---- Seeds -----------------------------------------------------------------------

/// Writes an input.
struct Script(Vec<u8>);

/// A capability of an input: its kind and its number.
type Cap = (u8, u8);
const SENDER: u8 = 0;
const RECEIVER: u8 = 1;
const MEMORY: u8 = 2;
const NOBODYS: u8 = 3;
const NO_RIGHTS: u8 = 4;

impl Script {
    fn new(set: u8) -> Script {
        Script(vec![set])
    }
    fn add(mut self, octets: &[u8]) -> Script {
        self.0.extend(octets);
        self
    }
    fn tail(self, octets: &[u8]) -> Script {
        let length = (octets.len() as u16).to_be_bytes();
        self.add(&length).add(octets)
    }
    fn caps(self, caps: &[Cap]) -> Script {
        let all = caps.iter().flat_map(|(kind, n)| [*kind, *n]);
        self.add(&[caps.len() as u8]).add(&all.collect::<Vec<_>>())
    }
    fn say(self, how: u8, octets: &[u8]) -> Script {
        self.add(&[step::SAY, how]).tail(octets)
    }
    fn call(self, how: u8, session: u8, method: u16, caps: &[Cap], body: &[u8]) -> Script {
        let [a, b] = method.to_be_bytes();
        let head = [step::CALL, how, session, a, b];
        self.add(&head).caps(caps).tail(body)
    }
    /// A session of the first manager's, or of the other's.
    fn bind(self) -> Script {
        self.call(how::ENDS, 0, 1, &[], &[])
    }
    fn bind_shop(self) -> Script {
        self.call(how::ENDS, 0, 1, &[], &[1])
    }
    fn tell(self, method: PeerMethod, of: u8, delta: u8) -> Script {
        let at = PeerMethod::ALL.iter().position(|m| *m == method);
        self.add(&[step::TELL, at.unwrap() as u8, of, delta])
    }
    fn wait(self, n: u8) -> Script {
        self.add(&[step::WAIT, n])
    }
    fn answer(self, how: u8, n: u8, caps: &[Cap], body: &[u8]) -> Script {
        self.add(&[step::ANSWER, how, n]).caps(caps).tail(body)
    }
    /// The client has a session of the peer's, whose number is 40.
    fn bound(self) -> Script {
        let asked = self.add(&[step::BIND]).wait(1);
        asked.answer(how::ENDS, 0, &[(SENDER, 40)], &[]).wait(1)
    }
    fn stranger(self, does: &[u8]) -> Script {
        self.add(&[step::STRANGER]).add(does)
    }
    /// A stranger comes and makes a request.
    fn first(self, how: u8, session: u64, method: u16, caps: &[Cap], body: &[u8]) -> Script {
        let [a, b] = method.to_be_bytes();
        let came = self.stranger(&[stranger::COMES]);
        let call = [stranger::CALL, how, session as u8, a, b];
        came.stranger(&call).caps(caps).tail(body)
    }
    fn client(self, on: u8, method: u8, passes: &[u8], kib: u8) -> Script {
        let head = [step::CLIENT, on, method, passes.len() as u8];
        self.add(&head).add(passes).add(&[kib]).wait(1)
    }
}

/// `rpc-peer`'s seeds: what `crates/rpc`'s tests of a bad node do, in short.
pub fn peer_seeds() -> Vec<(String, Vec<u8>)> {
    use how::{CUT, ENDS, ERROR, HURRIES, ONE_WAY, REPEAT, REPLAYED, STREAM};
    let new = Script::new;
    let bound = || new(0).bind();
    let served = || new(0).bound();
    let hello = PeerMethod::PeerHello;
    let release = PeerMethod::ExportRelease;
    let ended = PeerMethod::ExportEnded;
    let read = PeerMethod::ExportRead;
    let kept = || bound().call(ENDS, 1, does::KEEP, &[(SENDER, 9)], &[0]);
    let mut seeds: Vec<(String, Script)> = [
        ("nothing", new(0)),
        ("nothing-for-long", new(0).wait(12)),
        ("bind", bound()),
        ("bind-both", bound().bind_shop()),
        ("bind-again", bound().call(ENDS | REPEAT, 0, 1, &[], &[])),
        ("no-hello", new(setting::NO_HELLO).bind().wait(11)),
        ("hello-twice", bound().tell(hello, 0, 7)),
        ("call", bound().call(ENDS, 1, does::NEW, &[], &[2])),
        (
            "call-and-repeat",
            bound().call(ENDS, 1, does::NEW, &[], &[2]).call(
                ENDS | REPEAT,
                1,
                does::NEW,
                &[],
                &[2],
            ),
        ),
        (
            "call-nobody",
            bound().call(ENDS, 0xFF, does::NEW, &[], &[2]),
        ),
        (
            "call-refused",
            bound().call(ENDS, 1, does::REFUSE, &[], &[0]),
        ),
        ("call-local", bound().call(ENDS, 1, does::LOCAL, &[], &[0])),
        ("call-fails", bound().call(ENDS, 1, does::FAIL, &[], &[0])),
        ("call-mixed", bound().call(ENDS, 1, does::MIXED, &[], &[0])),
        (
            "call-long",
            bound().call(ENDS, 1, does::LONG, &[], &[60]).wait(5),
        ),
        (
            "call-one-way",
            bound().call(ENDS | ONE_WAY, 1, does::NEW, &[], &[1]),
        ),
        (
            "call-cut",
            bound().call(ENDS | CUT, 1, does::NEW, &[], &[1]),
        ),
        (
            "call-begun",
            bound().call(CUT, 1, does::NEW, &[], &[1]).wait(12),
        ),
        (
            "call-in-parts",
            bound()
                .call(CUT, 1, does::NEW, &[], &[1])
                .add(&[step::MORE, ENDS, 2])
                .tail(&[1]),
        ),
        ("passes", kept()),
        (
            "passes-again",
            kept().call(ENDS | REPEAT, 1, does::KEEP, &[(SENDER, 9)], &[0]),
        ),
        (
            "passes-and-gets-back",
            kept().call(ENDS, 1, does::BACK, &[], &[0]),
        ),
        (
            "passes-and-closes",
            bound().call(ENDS, 1, does::DROP, &[(SENDER, 9), (SENDER, 9)], &[0]),
        ),
        (
            "passes-refused",
            bound().call(ENDS, 1, does::REFUSE, &[(SENDER, 9)], &[0]),
        ),
        (
            "passes-its-own",
            bound().call(ENDS, 1, does::KEEP, &[(RECEIVER, 0)], &[0]),
        ),
        (
            "passes-nobodys",
            bound().call(ENDS, 1, does::KEEP, &[(NOBODYS, 1)], &[0]),
        ),
        (
            "passes-memory",
            bound().call(ENDS, 1, does::KEEP, &[(MEMORY, 1)], &[0]),
        ),
        (
            "passes-no-rights",
            bound().call(ENDS, 1, does::KEEP, &[(SENDER | NO_RIGHTS, 1)], &[0]),
        ),
        (
            "passes-number-0",
            bound().call(ENDS, 1, does::KEEP, &[(SENDER, 0)], &[0]),
        ),
        (
            "passes-to-old",
            new(setting::OLD).bind().call(ENDS, 1, does::NEW, &[], &[2]),
        ),
        (
            "passes-to-silent",
            new(setting::SILENT)
                .bind()
                .wait(8)
                .call(ENDS, 1, does::NEW, &[], &[2])
                .wait(9),
        ),
        (
            "ends-one",
            kept()
                .tell(ended, 9, 0)
                .call(ENDS, 1, does::BACK, &[], &[0]),
        ),
        ("releases", bound().tell(release, 0, 1)),
        (
            "releases-twice",
            bound().tell(release, 0, 1).tell(release, 0, 1),
        ),
        ("releases-more", bound().tell(release, 0, 2)),
        ("releases-nobodys", new(0).tell(release, 5, 1)),
        ("reads", bound().tell(read, 0, 9)),
        ("closes", bound().call(ENDS, 1, 0xFF04, &[], &[])),
        ("dups", bound().call(ENDS, 1, 0xFF08, &[], &[0; 4])),
        ("marks", bound().call(ENDS, 1, 0xFF09, &[], &[1; 32])),
        (
            "manager-ends",
            bound()
                .add(&[step::END])
                .call(ENDS, 1, does::NEW, &[], &[0]),
        ),
        (
            "resets-slow",
            new(setting::SLOW)
                .bind()
                .wait(7)
                .call(ENDS, 1, does::NEW, &[], &[0])
                .add(&[step::RESET, 2, 1, step::STOP, 1, 1])
                .wait(7),
        ),
        (
            "resets-begun",
            bound()
                .call(CUT, 1, does::NEW, &[(SENDER, 9)], &[0])
                .add(&[step::RESET, 2, 1]),
        ),
        (
            "holds-workers",
            new(setting::SLOW)
                .bind()
                .wait(7)
                .call(ENDS, 1, does::NEW, &[], &[0])
                .call(ENDS, 1, does::NEW, &[], &[0])
                .call(ENDS, 1, does::NEW, &[], &[0])
                .add(&[step::AGAIN, 1])
                .wait(8),
        ),
        (
            "takes-too-long",
            new(setting::SLOW)
                .bind()
                .wait(7)
                .call(ENDS | HURRIES, 1, does::NEW, &[], &[1])
                .wait(8),
        ),
        (
            "goes-and-comes",
            kept().add(&[step::AGAIN, 1]).bind().wait(9),
        ),
        ("comes-twice", kept().add(&[step::AGAIN, 0]).bind().wait(9)),
        (
            "shop-runs",
            new(0).bind_shop().call(ENDS, 1, shop::RUN, &[], &[0; 8]),
        ),
        (
            "shop-watches",
            new(0).bind_shop().call(ENDS, 1, shop::WATCH, &[], &[0; 8]),
        ),
        (
            "shop-opens",
            new(0).bind_shop().call(ENDS, 1, shop::OPEN, &[], &[]),
        ),
        (
            "shop-gives",
            new(0).bind_shop().call(ENDS, 1, shop::GIVE, &[], &[0; 8]),
        ),
        ("nonsense", new(0).say(ENDS, &[0xFF; 40])),
        ("nonsense-one-way", new(0).say(ENDS | ONE_WAY, &[0xFF; 40])),
        ("nothing-said", new(0).say(ENDS, &[])),
        ("too-long", new(0).say(0, &[0x7F, 0, 0, 0, 0, 0, 0, 0])),
        ("client-binds", served()),
        (
            "client-leaves",
            new(0).add(&[step::BIND, step::LEAVE, 1]).wait(2),
        ),
        (
            "client-leaves-late",
            new(0)
                .add(&[step::BIND])
                .wait(1)
                .add(&[step::LEAVE, 1])
                .wait(1)
                .answer(ENDS, 0, &[(SENDER, 40)], &[])
                .wait(5),
        ),
        (
            "client-gets-nonsense",
            new(0)
                .add(&[step::BIND])
                .wait(1)
                .answer(ENDS, 0, &[], &[0xFF; 9]),
        ),
        (
            "client-refused",
            served()
                .client(0, 9, &[], 0)
                .answer(ENDS | ERROR, 1, &[], &[1]),
        ),
        (
            "client-gets-error-nonsense",
            served()
                .client(0, 9, &[], 0)
                .answer(ENDS | ERROR, 1, &[], &[1; 9]),
        ),
        (
            "client-fails",
            served()
                .client(0, 9, &[], 0)
                .answer(ENDS | ERROR, 1, &[], &[2]),
        ),
        (
            "client-calls",
            served().client(0, 9, &[], 0).answer(ENDS, 1, &[], &[5]),
        ),
        (
            "client-gets-replay",
            served()
                .client(0, 9, &[], 0)
                .answer(ENDS | REPLAYED, 1, &[(SENDER, 41)], &[5]),
        ),
        (
            "client-gets-stream",
            served()
                .client(0, 9, &[], 0)
                .answer(ENDS | STREAM, 1, &[], &[0, 0, 0, 3]),
        ),
        (
            "client-gets-memory",
            served()
                .client(0, 9, &[], 0)
                .answer(ENDS, 1, &[(MEMORY, 41)], &[5]),
        ),
        (
            "client-sends-long",
            served()
                .client(0, 9, &[], 40)
                .wait(4)
                .answer(ENDS, 1, &[], &[5]),
        ),
        (
            "client-sends-long-and-leaves",
            served()
                .client(0, 9, &[], 200)
                .add(&[step::LEAVE, 3])
                .wait(4),
        ),
        ("client-waits", served().client(0, 9, &[], 0).wait(12)),
        ("client-is-reset", {
            let asked = served().client(0, 9, &[], 0);
            asked.answer(CUT, 1, &[], &[5]).add(&[step::RESET, 2, 2])
        }),
        (
            "client-passes",
            served()
                .add(&[step::OPEN])
                .client(0, 9, &[0], 0)
                .answer(ENDS, 1, &[], &[5])
                .call(ENDS, 1, does::NEW, &[], &[1])
                .tell(release, 0, 1),
        ),
        (
            "client-passes-and-gets-back",
            served()
                .add(&[step::OPEN])
                .client(0, 9, &[0], 0)
                .answer(ENDS, 1, &[(RECEIVER, 0)], &[5])
                .tell(release, 0, 1),
        ),
        (
            "client-passes-back",
            served().client(0, 9, &[0], 0).answer(ENDS, 1, &[], &[5]),
        ),
        (
            "client-passes-to-one-that-goes",
            served()
                .add(&[step::OPEN])
                .client(0, 9, &[0], 0)
                .add(&[step::AGAIN, 1])
                .wait(7),
        ),
        ("client-closes", served().add(&[step::CLOSE, 0]).wait(5)),
        (
            "client-is-told",
            served().tell(ended, 40, 0).client(0, 9, &[], 0),
        ),
        (
            "heedless",
            new(setting::HEEDLESS)
                .bound()
                .client(0, 9, &[], 0)
                .answer(0, 1, &[(SENDER, 41)], &[5; 900])
                .add(&[step::LEAVE, 3])
                .wait(8),
        ),
    ]
    .map(|(name, script)| (name.into(), script))
    .into();
    // First calls. The body's first four octets say how long an answer the
    // CA's manager gives.
    let ca = || new(setting::CA);
    let good = |script: Script, body: &[u8]| script.first(ENDS, SESSION, METHOD, &[], body);
    let says = |script: Script, what: u8, how: u8, more: &[u8]| {
        script.stranger(&[&[what, how], more].concat())
    };
    let long = |script: Script, kib: u8| {
        let head = [
            ENDS,
            SESSION as u8,
            0,
            METHOD as u8,
            0,
            kib,
            0,
            4,
            0,
            1,
            0,
            0,
        ];
        let came = script.stranger(&[stranger::COMES]);
        came.stranger(&[&[stranger::LONG][..], &head].concat())
    };
    let call_again = [ENDS, SESSION as u8, 0, METHOD as u8, 0, 0, 4, 0, 0, 0, 5];
    let first = [
        ("comes", ca().stranger(&[stranger::COMES]).wait(12)),
        ("call", good(ca(), &[0, 0, 0, 9])),
        (
            "call-long-answer",
            (0..12).fold(good(ca(), &[0, 3, 0, 0]), |s, _| s.wait(4)),
        ),
        ("call-longest", long(ca(), 31).wait(9)),
        ("call-too-long", long(ca(), 33).wait(9)),
        ("call-nowhere", good(new(0), &[0, 0, 0, 9])),
        (
            "call-beside-a-peer",
            good(new(setting::CA | setting::SLOW).bind().wait(7), &[0; 4])
                .call(ENDS, 1, does::NEW, &[], &[2])
                .wait(9),
        ),
        ("another-session", ca().first(ENDS, 0, METHOD, &[], &[0; 4])),
        ("another-method", ca().first(ENDS, SESSION, 2, &[], &[0; 4])),
        (
            "a-protocol-method",
            ca().first(ENDS, SESSION, 0xFF04, &[], &[]),
        ),
        (
            "a-capability",
            ca().first(ENDS, SESSION, METHOD, &[(SENDER, 1)], &[0; 4]),
        ),
        (
            "one-way",
            ca().first(ENDS | ONE_WAY, SESSION, METHOD, &[], &[0; 4]),
        ),
        (
            "begun",
            ca().first(0, SESSION, METHOD, &[], &[0; 4]).wait(12),
        ),
        ("cut", ca().first(ENDS | CUT, SESSION, METHOD, &[], &[0; 4])),
        (
            "nonsense",
            says(
                ca().stranger(&[stranger::COMES]),
                stranger::SAY,
                ENDS,
                &[0, 3, 1, 2, 3],
            ),
        ),
        (
            "in-parts",
            says(
                ca().first(CUT, SESSION, METHOD, &[], &[0; 4]),
                stranger::MORE,
                ENDS,
                &[0, 0, 1, 0],
            ),
        ),
        ("two-streams", {
            let call = [ENDS, SESSION as u8, 0, METHOD as u8, 0, 0, 0];
            let slow = good(new(setting::CA | setting::SLOW), &[0; 4]);
            slow.stranger(&[&[stranger::CALL][..], &call].concat())
        }),
        (
            "reset",
            says(
                ca().first(0, SESSION, METHOD, &[], &[0; 4]),
                stranger::RESET,
                0,
                &[1],
            ),
        ),
        (
            "stop",
            says(
                good(new(setting::CA | setting::SLOW), &[0, 1, 0, 0]),
                stranger::STOP,
                0,
                &[1],
            )
            .wait(9),
        ),
        (
            "goes",
            good(new(setting::CA | setting::SLOW), &[0; 4])
                .stranger(&[stranger::COMES])
                .wait(9)
                .stranger(&[&[stranger::CALL][..], &call_again].concat())
                .wait(9),
        ),
        (
            "twice",
            good(good(ca(), &[0; 4]).wait(8), &[0, 0, 0, 1]).wait(9),
        ),
    ];
    seeds.extend(first.map(|(name, script)| (format!("first-{name}"), script)));
    // Exports as often as they are given, and calls that are reset.
    let mut many = bound();
    for _ in 0..12 {
        many = many.call(ENDS, 1, does::NEW, &[], &[3]);
    }
    seeds.push(("exports-without-end".into(), many));
    let mut many = bound();
    for n in 0..12 {
        let caps = [n * 3 + 1, n * 3 + 2, n * 3 + 3].map(|n| (SENDER, n));
        many = many.call(ENDS, 1, does::KEEP, &caps, &[0]);
    }
    seeds.push(("imports-without-end".into(), many));
    seeds.into_iter().map(|(n, s)| (n, s.0)).collect()
}

/// The methods, the steps with what they need least, and the octets of a
/// bind.
pub fn peer_dict() -> Vec<Vec<u8>> {
    let mut words = vec![bind_body(HUB, 1), bind_body(COUNTER.id, 1)];
    let call = |session: u8, method: u16, caps: &[u8]| {
        let [a, b] = method.to_be_bytes();
        let head = [step::CALL, how::ENDS, session, a, b];
        [&head[..], caps, &[0, 1, 1]].concat()
    };
    words.push(vec![step::CALL, how::ENDS, 0, 0, 1, 0, 0, 0]);
    words.push(vec![step::CALL, how::ENDS, 0, 0, 1, 0, 0, 1, 1]);
    for method in does::KEEP..=does::LONG {
        words.push(call(1, method, &[0]));
        words.push(call(1, method, &[1, SENDER, 9]));
        words.push(call(1, method, &[1, RECEIVER, 0]));
    }
    for method in [0xFF01, 0xFF02, 0xFF04, 0xFF08, 0xFF09] {
        words.push(call(1, method, &[0]));
    }
    words.extend((0..4).map(|m| vec![step::TELL, m, 0, 1]));
    words.push(vec![step::ANSWER, how::ENDS, 0, 0, 0, 0]);
    words.push(vec![step::ANSWER, how::ENDS, 0, 1, SENDER, 40, 0, 0]);
    words.push(vec![step::BIND, step::WAIT, 1]);
    words.push(vec![step::OPEN, step::CLIENT, 0, 9, 1, 0, 0]);
    words.push(vec![step::AGAIN, 1]);
    let first = [
        how::ENDS,
        SESSION as u8,
        0,
        METHOD as u8,
        0,
        0,
        4,
        0,
        0,
        0,
        9,
    ];
    words.push(vec![step::STRANGER, stranger::COMES]);
    words.push([&[step::STRANGER, stranger::CALL][..], &first].concat());
    words
}
