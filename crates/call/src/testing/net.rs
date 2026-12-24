// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A server and its clients on one node, with the kernel's part between
//! them: badges, copies of capabilities, and what can stop a call.
//!
//! [`Net`] holds the server, and [`Line`] is a client's
//! [`Transport`] to it, which does as its next [`Fault`] says.

use std::{cell::RefCell, collections::VecDeque, rc::Rc, vec::Vec};

use aspis_interfaces::aspis::bind::{grants::v1 as grants, v1 as bind};
use idl_rt::{
    cap::{CapIn, Rights},
    channel::CallOptions,
    envelope,
    error::{CallError, Disposition, ErrorKey, LocalError, Outcome, RpcError},
    meta::Identity,
    rpc::v1::{self as rpc, errors::detail, types::SessionEnd},
    view::{Seq, Str, Unknown},
    wire::{DecodeCx, Mode, Writer, decode_all},
};

use super::{
    fixtures::{COUNTER, SERVED, Shop, Told},
    port::{Cap, EVENTCOUNT, Ledger, MEMORY},
};
use crate::{
    MAX_INLINE,
    authorize::Bootstrap,
    badge::Badge,
    cache::ConfirmToken,
    client::{ClientChannel, Slots, Stopped, Transport},
    extension::Extensions,
    header::{Answer, Info, Message, RequestHead, RequestId},
    ids::IdSource,
    limits::{Bound, Limits, Table, Timing},
    loans::Loan,
    port::{ALL_RIGHTS, Port},
    server::{Action, Config, Core, Incoming, LongRoom},
    spill::SpillRef,
};

/// Few of everything, so that short runs reach each bound: 3 grants and the
/// server's own account.
pub const LIMITS: Limits = Limits {
    slots: 40,
    runtime_slots: 10,
    grants: 3,
    issued: 0,
    badges: Bound { floor: 2, max: 8 },
    held: Bound { floor: 1, max: 4 },
    streams: Bound { floor: 1, max: 4 },
    cells: Table {
        total: 24,
        floor: 2,
        max: 10,
    },
    marks: Table {
        total: 20,
        floor: 2,
        max: 8,
    },
    badges_per_session: 5,
    cells_per_badge: 6,
    marks_per_badge: 5,
    streams_per_session: 3,
    spilled_per_account: 10_000,
    spare_replies: 2,
    expiry_per_message: 4,
};

/// A runtime with the tables that [`LIMITS`] needs, and a little more for
/// tests with other limits.
pub type Tiny = Core<Cap, Bootstrap, 3, 4, 24, 40, 24, 20>;

/// The buffers of a server with these limits: one for each client's
/// account, and three that they share, two of them to a client at most.
pub fn buffers(limits: &Limits) -> Table {
    Table {
        total: limits.accounts() - 1 + 3,
        floor: 1,
        max: 3,
    }
}

/// 1,000 counts a second.
pub const T: Timing = Timing::at(1_000);

pub fn config(limits: Limits) -> Config {
    Config {
        limits,
        timing: T,
        epoch: 0,
        served: &SERVED,
        receive: ALL_RIGHTS,
        reply: ALL_RIGHTS,
        takes_faults: limits.spare_replies > 0,
    }
}

/// What the server made of a message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Came {
    Answer {
        octets: Vec<u8>,
        /// Still the server's: [`Net::hand_over`] gives them to the client.
        caps: Vec<Cap>,
        confirm: Option<ConfirmToken>,
    },
    Nothing,
    Hold {
        stall: bool,
    },
}

/// The server.
#[derive(Debug)]
pub struct Net {
    pub core: Tiny,
    pub shop: Shop,
    pub port: Ledger,
    /// Where the server writes its answers.
    buf: Vec<u8>,
    /// Its copy of a long request's body, and who has its buffers.
    room: Vec<u8>,
    pub loans: Vec<Loan>,
    shares: Table,
    /// The session that mints its grants.
    pub minter: Cap,
}

impl Net {
    pub fn start(limits: Limits) -> Net {
        Net::timed(limits, T)
    }

    /// The same, with other times.
    pub fn timed(limits: Limits, timing: Timing) -> Net {
        let port = Ledger::new();
        port.set_now(1_000);
        let config = Config {
            timing,
            ..config(limits)
        };
        let mut core = Tiny::start(&config, Bootstrap).unwrap();
        let minter = core.issue_minter(&port).unwrap().cap;
        let mut net = Net {
            core,
            shop: Shop::new(&port),
            minter: port.send(minter),
            port,
            buf: std::vec![0; 8192],
            room: std::vec![0; 8192],
            loans: Vec::new(),
            shares: buffers(&limits),
        };
        net.set_buffers(buffers(&limits));
        net
    }

    /// Gives the server these buffers, all free, for those that it had.
    pub fn set_buffers(&mut self, shares: Table) {
        self.port.set_buffers(shares.total);
        self.loans = std::vec![Loan::Free; shares.total.into()];
        self.shares = shares;
    }

    /// The server takes requests of at most this many octets.
    pub fn set_room(&mut self, octets: usize) {
        self.room = std::vec![0; octets];
    }

    /// The server gets a message on a badge.
    pub fn deliver_raw(&mut self, badge: u64, octets: &[u8], caps: &[Cap]) -> Came {
        let caps: Vec<CapIn<Cap>> = caps.iter().map(|c| self.port.arrive(*c)).collect();
        self.receive(badge, octets, &caps)
    }

    /// The same, with its capabilities as the kernel hands them over.
    pub fn receive(&mut self, badge: u64, octets: &[u8], caps: &[CapIn<Cap>]) -> Came {
        let m = Incoming {
            badge,
            octets,
            caps,
            long: LongRoom {
                room: &mut self.room,
                loans: &mut self.loans,
                shares: self.shares,
            },
        };
        let action = self
            .core
            .on_message(&mut self.shop, &self.port, m, &mut self.buf);
        assert_eq!(self.port.received(), 0, "a receive slot is left full");
        match action {
            Action::Answer(a) => {
                assert!(a.octets.len() <= MAX_INLINE, "an answer fits a message");
                Came::Answer {
                    octets: a.octets.to_vec(),
                    caps: a.caps.into_iter().flatten().collect(),
                    confirm: a.confirm,
                }
            }
            Action::Nothing => Came::Nothing,
            Action::Hold { stall } => Came::Hold { stall },
        }
    }

    /// A client sends a message on a capability to the server.
    pub fn deliver(&mut self, on: Cap, octets: &[u8], caps: &[Cap]) -> Came {
        let badge = self.port.badge(on).expect("a session of this server's");
        self.deliver_raw(badge.0, octets, caps)
    }

    /// The caller gets the answer's capabilities, and the server confirms
    /// that it has the answer, or doesn't.
    pub fn hand_over(&mut self, caps: &[Cap], confirm: Option<ConfirmToken>) -> Vec<Cap> {
        let caps = caps.iter().map(|c| self.port.send(*c)).collect();
        if let Some(t) = confirm {
            self.core.confirmed(t, &self.port);
        }
        caps
    }

    /// Nobody gets the answer: its caller has gone, and the kernel says so.
    pub fn lose(&mut self, came: Came) {
        if let Came::Answer { caps, confirm, .. } = came {
            self.delete(caps);
            self.core.unheard(confirm);
        }
    }

    fn delete(&mut self, caps: Vec<Cap>) {
        for c in caps {
            self.port.delete(c);
        }
    }
}

/// An answer, decoded as far as every client can.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Got {
    pub method: u16,
    pub answer: Answer,
    pub replayed: bool,
    pub octets: Vec<u8>,
    pub body: Vec<u8>,
    pub caps: Vec<Cap>,
    /// The memory object of a body that spilled.
    pub object: Option<Cap>,
    pub error: Option<Error>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Error {
    /// `aspis.rpc`'s name for it, or none for the interface's own.
    pub name: Option<&'static str>,
    pub key: ErrorKey,
    pub outcome: Outcome,
    pub disposition: Disposition,
    pub retry_after: Option<u64>,
    /// A `session_ended`'s reason.
    pub reason: Option<SessionEnd>,
    /// A `resource_limit`'s, or a `capability_rights`' position and rights.
    pub numbers: Vec<u32>,
}

impl Got {
    pub fn read(octets: &[u8], caps: Vec<Cap>, body: Option<Rc<[u8]>>) -> Got {
        let Message::Response(r) = Message::decode(octets).unwrap() else {
            panic!("not an answer");
        };
        let own = r.own_caps(caps.len() as u8).unwrap();
        let body = match body {
            Some(b) => b.to_vec(),
            None => r.body.inline().to_vec(),
        };
        let error = (r.head.answer == Answer::Error).then(|| Error::read(&body));
        assert!(error.is_none() || caps.is_empty());
        Got {
            method: r.head.method,
            answer: r.head.answer,
            replayed: r.head.info.replayed(),
            octets: octets.to_vec(),
            body,
            caps: caps[..usize::from(own)].to_vec(),
            object: r.body.spill().and(caps.last().copied()),
            error,
        }
    }

    pub fn is_reply(&self) -> bool {
        matches!(self.answer, Answer::Reply { .. })
    }

    /// The error's name and outcome.
    pub fn no(&self) -> (&'static str, Outcome) {
        let e = self.error.as_ref().expect("an error reply");
        (e.name.unwrap_or("own"), e.outcome)
    }

    pub fn error(&self) -> &Error {
        self.error.as_ref().expect("an error reply")
    }

    pub fn told(&self) -> Told {
        assert!(self.is_reply(), "{:?}", self.error);
        let mut cx = DecodeCx::new(1, Mode::Tolerant, self.caps.len() as u8);
        decode_all(&self.body, &mut cx, |r, cx| {
            Told::decode(self.method, r, cx)
        })
        .unwrap()
    }
}

impl Error {
    pub fn read(octets: &[u8]) -> Error {
        let raw = envelope::decode(octets).unwrap();
        let own = raw.key.interface != rpc::ID;
        let mut cx = DecodeCx::new(0, Mode::Tolerant, 0);
        let e = (!own).then(|| RpcError::decode(raw.key.code, raw.detail, &mut cx).unwrap());
        Error {
            name: e.as_ref().map(|e| e.name().unwrap()),
            key: raw.key,
            outcome: raw.outcome,
            disposition: raw.disposition,
            retry_after: raw.retry_after,
            reason: match &e {
                Some(RpcError::SessionEnded(d)) => Some(d.reason),
                _ => None,
            },
            numbers: match &e {
                Some(RpcError::ResourceLimit(d)) => std::vec![d.limit.0.into(), d.maximum],
                Some(RpcError::CapabilityRights(d)) => {
                    std::vec![d.position.into(), d.missing.into()]
                }
                Some(RpcError::NoSuchMethod(d)) => {
                    std::vec![d.method.into(), d.session_minor.into()]
                }
                _ => Vec::new(),
            },
        }
    }
}

/// A request's octets, with its body after its head, however long.
pub fn request(method: u16, id: RequestId, deadline: u64, body: &[u8]) -> Vec<u8> {
    let head = RequestHead {
        info: Info::NONE,
        method,
        deadline,
        id,
        extensions: Extensions::NONE,
    };
    let mut buf = std::vec![0; 64 + body.len()];
    let mut w = Writer::new(&mut buf);
    // A test may ask for method 0, which no encoder writes.
    let zero = method == 0;
    let head = RequestHead {
        method: method.max(1),
        ..head
    };
    head.encode(&mut w, None).unwrap();
    w.put(body).unwrap();
    let n = w.len();
    buf.truncate(n);
    if zero {
        buf[5] = 0;
    }
    buf
}

/// What happens to a client's next call.
#[derive(Debug, Clone, PartialEq)]
pub enum Fault {
    /// Nothing. The kernel says that the caller has the answer.
    Deliver,
    /// The caller has the answer, and the kernel doesn't say so.
    Unconfirmed,
    /// It never leaves the queue: its deadline passes, or it is canceled.
    TimeOutBefore,
    CancelBefore,
    /// The server gets it, and its answer finds nobody.
    TimeOutAfter,
    CancelAfter,
    /// The server that got it exits before it runs, and another starts.
    Exit,
    /// The answer is these octets.
    Say(Vec<u8>),
    /// The answer arrives without its capabilities.
    DropCaps,
    /// Each of its capabilities is a memory object instead.
    SwapCaps,
    /// It brings a memory object that it doesn't name.
    AddCap,
    /// Its first capability is an eventcount that can't be read.
    Blind,
    /// The kernel refuses the send.
    Fail(LocalError),
}

/// What a client sent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Shipped {
    pub on: Cap,
    pub method: u16,
    pub id: RequestId,
    pub deadline: u64,
    /// The kernel's.
    pub limit: Option<u64>,
    pub caps: Vec<Cap>,
    pub octets: Vec<u8>,
}

/// A process's request IDs: its prefix, which its spawner may replace, and
/// its counter.
#[derive(Debug, Clone)]
pub struct Ids(pub Rc<RefCell<([u8; 8], IdSource)>>);

impl Ids {
    pub fn new(process: u8) -> Ids {
        Ids(Rc::new(RefCell::new(([process; 8], IdSource::new()))))
    }

    pub fn rename(&self, process: u8) {
        self.0.borrow_mut().0 = [process; 8];
    }

    pub fn next(&self) -> Option<RequestId> {
        let (prefix, source) = &mut *self.0.borrow_mut();
        source.next(*prefix)
    }
}

/// A client's way to the server.
#[derive(Debug)]
pub struct Line {
    pub net: Rc<RefCell<Net>>,
    pub port: Ledger,
    pub ids: Ids,
    /// What happens to the next calls. Once these are used up, each is
    /// delivered.
    pub faults: VecDeque<Fault>,
    /// The sessions whose servers receive nothing: a call on one waits until
    /// its deadline, and uses up no fault.
    pub hangs: Vec<Cap>,
    /// The deadline of the request that the client serves.
    pub serving: Option<u64>,
    pub shipped: Vec<Shipped>,
    /// The cancels it sent.
    pub cancels: Vec<Vec<u8>>,
    /// How long it waited between two sends.
    pub waited: Vec<u64>,
    pub waits: bool,
    answer: Vec<u8>,
    slots: [Option<Cap>; 3],
    body: Option<Rc<[u8]>>,
}

impl Line {
    pub fn new(net: &Rc<RefCell<Net>>, ids: &Ids) -> Line {
        Line {
            net: net.clone(),
            port: net.borrow().port.clone(),
            ids: ids.clone(),
            faults: VecDeque::new(),
            hangs: Vec::new(),
            serving: None,
            shipped: Vec::new(),
            cancels: Vec::new(),
            waited: Vec::new(),
            waits: true,
            answer: Vec::new(),
            slots: [None; 3],
            body: None,
        }
    }

    /// The count at which the kernel gives a call back that nothing else
    /// ends.
    fn wait_out(&self, limit: Option<u64>) {
        let now = self.port.now();
        self.port.set_now(limit.unwrap_or(now + 10).max(now));
    }

    fn ship(&mut self, on: Cap, octets: &[u8], caps: &Slots<Cap>, limit: Option<u64>) -> Vec<Cap> {
        let caps: Vec<Cap> = caps.iter().flatten().copied().collect();
        self.shipped.push(Shipped {
            on,
            method: u16::from_be_bytes([octets[4], octets[5]]),
            id: RequestId(octets[16..32].try_into().unwrap()),
            deadline: u64::from_be_bytes(octets[8..16].try_into().unwrap()),
            limit,
            caps: caps.clone(),
            octets: octets.to_vec(),
        });
        caps
    }

    /// The kernel lets a client send only on what it still has.
    fn dead(&self, on: Cap) -> Option<Stopped> {
        self.port.rights(on).is_none().then(|| {
            Stopped::Other(LocalError {
                outcome: Outcome::Unreachable,
                error: RpcError::SessionEnded(detail::SessionEnded {
                    reason: SessionEnd::UNKNOWN,
                    unknown_: Unknown::default(),
                }),
            })
        })
    }
}

impl Transport for Line {
    type Cap = Cap;

    fn now(&self) -> u64 {
        self.port.now()
    }

    fn wait_until(&mut self, count: u64) -> bool {
        self.waited.push(count);
        self.port.set_now(count.max(self.port.now()));
        self.waits
    }

    fn request_id(&mut self) -> Option<RequestId> {
        self.ids.next()
    }

    fn served_deadline(&self) -> Option<u64> {
        self.serving
    }

    fn call(
        &mut self,
        on: &Cap,
        message: &[u8],
        caps: &Slots<Cap>,
        limit: Option<u64>,
    ) -> Result<u8, Stopped> {
        assert!(message.len() <= MAX_INLINE, "a call fits a message");
        assert_eq!(self.slots, [None; 3], "a receive slot is left full");
        let caps = self.ship(*on, message, caps, limit);
        if let Some(s) = self.dead(*on) {
            return Err(s);
        }
        assert!(
            limit.is_none_or(|l| self.port.now() < l),
            "the kernel stops a call whose deadline has passed"
        );
        if self.hangs.contains(on) {
            self.wait_out(limit);
            return Err(Stopped::TimedOutBefore);
        }
        let fault = self.faults.pop_front().unwrap_or(Fault::Deliver);
        match &fault {
            Fault::TimeOutBefore => {
                self.wait_out(limit);
                return Err(Stopped::TimedOutBefore);
            }
            Fault::CancelBefore => return Err(Stopped::CanceledBefore),
            Fault::Exit => return Err(Stopped::ServerExited),
            Fault::Fail(e) => return Err(Stopped::Other(e.clone())),
            Fault::Say(octets) => {
                self.answer = octets.clone();
                return Ok(0);
            }
            _ => {}
        }
        let mut net = self.net.borrow_mut();
        let came = net.deliver(*on, message, &caps);
        match fault {
            Fault::TimeOutAfter | Fault::CancelAfter => {
                net.lose(came);
                drop(net);
                if fault == Fault::CancelAfter {
                    return Err(Stopped::CanceledAfter);
                }
                self.wait_out(limit);
                return Err(Stopped::TimedOutAfter);
            }
            _ => {}
        }
        let Came::Answer {
            octets,
            caps,
            confirm,
        } = came
        else {
            panic!("a client's call is left waiting: {came:?}");
        };
        self.answer = octets;
        if matches!(fault, Fault::DropCaps | Fault::SwapCaps) {
            let n = caps.len();
            net.delete(caps);
            if let Some(t) = confirm {
                net.core.confirmed(t, &self.port);
            }
            if fault == Fault::DropCaps {
                return Ok(0);
            }
            for to in self.slots.iter_mut().take(n) {
                *to = Some(self.port.object(MEMORY, Rights::READ, false));
            }
            return Ok(n as u8);
        }
        let confirm = confirm.filter(|_| fault != Fault::Unconfirmed);
        let mut got = net.hand_over(&caps, confirm);
        if fault == Fault::AddCap {
            got.push(self.port.object(MEMORY, Rights::READ, false));
        }
        if let (Fault::Blind, Some(c)) = (&fault, got.first_mut()) {
            self.port.client_delete(*c);
            *c = self.port.object(EVENTCOUNT, Rights::WRITE, false);
        }
        for (to, c) in self.slots.iter_mut().zip(&got) {
            *to = Some(*c);
        }
        Ok(got.len() as u8)
    }

    fn send(
        &mut self,
        on: &Cap,
        message: &[u8],
        caps: &Slots<Cap>,
        limit: Option<u64>,
    ) -> Result<(), Stopped> {
        let caps = self.ship(*on, message, caps, limit);
        if let Some(s) = self.dead(*on) {
            return Err(s);
        }
        match self.faults.pop_front().unwrap_or(Fault::Deliver) {
            Fault::TimeOutBefore => {
                self.wait_out(limit);
                Err(Stopped::TimedOutBefore)
            }
            Fault::CancelBefore => Err(Stopped::CanceledBefore),
            Fault::Fail(e) => Err(Stopped::Other(e)),
            _ => {
                let mut net = self.net.borrow_mut();
                let came = net.deliver(*on, message, &caps);
                // Nobody waits for the answer.
                net.lose(came);
                Ok(())
            }
        }
    }

    fn send_now(&mut self, on: &Cap, message: &[u8]) {
        self.cancels.push(message.to_vec());
        if self.dead(*on).is_none() {
            let mut net = self.net.borrow_mut();
            let came = net.deliver(*on, message, &[]);
            net.lose(came);
        }
    }

    fn answer(&self) -> &[u8] {
        &self.answer
    }

    fn map_spilled(&mut self, index: u8, at: &SpillRef) -> bool {
        self.body = self.slots[usize::from(index)]
            .and_then(|c| self.port.body(c))
            .filter(|b| at.fits(b.len() as u64) && at.offset == 0);
        self.body.is_some()
    }

    fn spilled(&self) -> &[u8] {
        self.body.as_deref().unwrap_or(&[])
    }

    fn identify(&mut self, index: u8) -> Option<Identity<'static>> {
        self.port.identity(self.slots[usize::from(index)]?)
    }

    fn take(&mut self, index: u8) -> Option<Cap> {
        self.slots[usize::from(index)].take()
    }

    fn delete_received(&mut self) {
        for c in std::mem::take(&mut self.slots).into_iter().flatten() {
            self.port.client_delete_any(c);
        }
        self.body = None;
    }

    fn clear_messages(&mut self) {
        self.answer.fill(0);
        self.body = None;
    }

    fn attenuate(&mut self, cap: &Cap, rights: Rights) -> Result<Cap, LocalError> {
        Ok(self.port.client_copy(*cap, rights))
    }

    fn spill(&mut self, body: &[u8]) -> Result<Cap, LocalError> {
        Ok(self.port.new_body(body, false))
    }

    fn delete(&mut self, cap: Cap) {
        // The server may have revoked it since.
        self.port.client_delete_any(cap);
    }
}

/// A client's channel.
pub type Chan = ClientChannel<Line, 8192>;

/// The server, and the process that spawned it, which mints its grants.
pub struct Desk {
    pub net: Rc<RefCell<Net>>,
    pub port: Ledger,
    minter: grants::Client<Chan>,
}

fn u() -> Unknown<'static> {
    Unknown::default()
}

/// The name of a call's system error.
pub fn name<E: core::fmt::Debug>(e: &CallError<'_, E>) -> &'static str {
    e.rpc()
        .and_then(|e| e.name())
        .unwrap_or("not a system error")
}

impl Desk {
    pub fn new(limits: Limits) -> Desk {
        Desk::timed(limits, T)
    }

    /// The same, with other times.
    pub fn timed(limits: Limits, timing: Timing) -> Desk {
        let net = Rc::new(RefCell::new(Net::timed(limits, timing)));
        let port = net.borrow().port.clone();
        let minter = net.borrow().minter;
        let line = Line::new(&net, &Ids::new(0xF0));
        let channel = Chan::new(line, minter, grants::MINOR, timing);
        Desk {
            net,
            port,
            minter: grants::Client { channel },
        }
    }

    /// A grant that allows all of the counter, or only these groups.
    pub fn grant(&mut self, number: u32, groups: Option<&[Str<'_>]>) -> Cap {
        self.grant_of(number, None, &[(1, groups), (2, groups)])
    }

    /// A grant that may name an object, and that allows these majors of the
    /// counter, each whole or only in these groups.
    pub fn grant_of(
        &mut self,
        number: u32,
        object: Option<[u8; 32]>,
        allows: &[(u16, Option<&[Str<'_>]>)],
    ) -> Cap {
        self.mint(number, object, allows, false)
    }

    /// The same for a network server, whose sessions are for other nodes.
    /// The server takes such sessions from now on.
    pub fn remote_grant(&mut self, number: u32, groups: Option<&[Str<'_>]>) -> Cap {
        self.net.borrow_mut().core.take_remote();
        self.mint(number, None, &[(1, groups), (2, groups)], true)
    }

    fn mint(
        &mut self,
        number: u32,
        object: Option<[u8; 32]>,
        allows: &[(u16, Option<&[Str<'_>]>)],
        remote: bool,
    ) -> Cap {
        let opts = CallOptions::default();
        let req = grants::methods::mint::Request {
            number,
            object,
            role: None,
            label: "client".into(),
            remote,
            unknown_: u(),
        };
        let mut got = self.minter.mint(&opts, req).unwrap();
        let cap = got.caps.take(got.reply.grant).unwrap();
        for &(major, groups) in allows {
            let req = grants::methods::allow::Request {
                number,
                allows: grants::types::Allowed {
                    interface: COUNTER.id,
                    major,
                    groups: groups.map(Seq::Slice),
                    unknown_: u(),
                },
                unknown_: u(),
            };
            self.minter.allow(&opts, req).unwrap();
        }
        cap
    }

    pub fn end_sessions(&mut self, number: u32) {
        let req = grants::methods::end_sessions::Request {
            number,
            unknown_: u(),
        };
        self.minter
            .end_sessions(&CallOptions::default(), req)
            .unwrap();
    }

    /// A process that holds a grant.
    pub fn process(&self, ids: &Ids, grant: Cap) -> bind::Client<Chan> {
        let line = Line::new(&self.net, ids);
        bind::Client {
            channel: Chan::new(line, grant, bind::MINOR, T),
        }
    }

    /// A session of the counter's, for a new process that holds a grant.
    pub fn client(&mut self, number: u32) -> Chan {
        let grant = self.grant(number, None);
        let ids = Ids::new(number as u8 + 1);
        let mut binder = self.process(&ids, grant);
        let cap = bind_on(&mut binder, 1).unwrap();
        Chan::new(Line::new(&self.net, &ids), cap, 1, T)
    }

    pub fn badge(&self, c: Cap) -> Badge {
        self.port.badge(c).unwrap()
    }
}

/// Binds the counter, at a major, through a grant.
pub fn bind_on(c: &mut bind::Client<Chan>, major: u16) -> Result<Cap, &'static str> {
    bind_with(c, major, None, &CallOptions::default()).map_err(|(name, _)| name)
}

/// The same for these groups, or for all of them, with what a retry needs
/// when it fails.
pub fn bind_with(
    c: &mut bind::Client<Chan>,
    major: u16,
    groups: Option<&[Str<'_>]>,
    opts: &CallOptions,
) -> Result<Cap, (&'static str, Option<idl_rt::channel::Sent>)> {
    let req = bind::methods::bind::Request {
        object: None,
        interface: COUNTER.id,
        major,
        minimum_minor: 0,
        groups: groups.map(Seq::Slice),
        credentials: None,
        label: "client".into(),
        unknown_: u(),
    };
    match c.bind(opts, req) {
        Ok(mut got) => Ok(got
            .caps
            .take_bound(got.reply.session, &COUNTER, 0, got.reply.minor)
            .unwrap()
            .0),
        Err(e) => Err((name(&e), e.sent)),
    }
}
