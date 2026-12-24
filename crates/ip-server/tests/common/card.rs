// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The driver on the kernel for tests, with its card and its cable: a small
//! server of `aspis.net.link/1`, in a process of its own.
//!
//! It is as strict as the interface: whose slot each is, that none is named
//! twice, every length. What it would refuse fails the test, for the worker
//! must never ask it. It lies when a test tells it to ([`Lie`]).
//!
//! It also has the [`Watch`]: how many frames of its memory may still be
//! touched. That counts from its own answers, not from what the worker
//! believes.

use std::{
    cell::{Cell, RefCell},
    collections::{BTreeSet, VecDeque},
    rc::Rc,
};

use aspis_call::header::{Answer, Info, Message, Request, ResponseHead};
use aspis_interfaces::aspis::{
    bind::v1::methods::bind,
    net::link::v1::{
        self as link,
        errors::{Error, detail},
        methods::{info, open, receive, send, sent},
        types,
    },
};
use aspis_rt::slots::CSlot;
use aspis_session::{
    Kernel,
    testing::{Node, Thread, Window},
};
use idl_rt::{
    cap::{CapArg, Positions, Rights},
    envelope,
    error::{Disposition, ErrorKey, Outcome, RpcError},
    rpc::v1::{errors::detail as rpc, types::SessionEnd},
    view::{Array, Seq, Unknown},
    wire::{DecodeCx, EncodeCx, Mode, Reader, Writer},
};

/// A bind in the list of what was asked. Its own number is `info`'s too.
pub const BIND: u16 = 0xB1;
pub const INFO: u16 = info::NUMBER;
pub const OPEN: u16 = open::NUMBER;
pub const RECEIVE: u16 = receive::NUMBER;
pub const SEND: u16 = send::NUMBER;
pub const SENT: u16 = sent::NUMBER;
pub const CLOSE: u16 = 0xFF04;

pub const SLOT: usize = 2048;
/// The slots each way, as the real driver has them.
pub const EACH: u16 = 32;
pub const LONGEST: u16 = 1514;

/// The grant's badge.
const GRANT: u64 = 7;
/// Its own slots.
const ENDPOINT: u64 = 1;
const REPLY: u64 = 2;
const MEMORY: u64 = 3;
const EVENTS: u64 = 4;
const CAPS: [u64; 3] = [5, 6, 7];
const OUT: [u64; 2] = [8, 9];
const BADGE: u64 = 10;
/// Something that is neither memory nor an eventcount.
const OTHER: u64 = 11;
/// Memory that is too short.
const SHORT: u64 = 12;
/// The capabilities of its last answer.
const KEPT: [u64; 2] = [13, 14];

/// How many frames of the driver's memory may be touched now.
#[derive(Default)]
pub struct Watch {
    pub left: Cell<u32>,
    /// All that were touched, and the most between two answers.
    pub touched: Cell<u64>,
    /// The next answer won't reach the worker.
    pub deaf: Cell<bool>,
    /// The worker needs so long for each frame that it copies, as on a slow
    /// machine.
    pub cost: Cell<u64>,
}

impl Watch {
    pub fn touch(&self) {
        let left = self.left.get();
        assert!(left > 0, "a frame was touched with no answer to cover it");
        self.left.set(left - 1);
        self.touched.set(self.touched.get() + 1);
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Whose {
    Client,
    /// An empty receive slot, one with a frame that waits, or a send slot
    /// that is done with.
    Driver,
    Device,
}

/// What it says wrong in its next answer to the call that fits.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Lie {
    /// `open`: these numbers of slots.
    Slots(u16, u16),
    /// `open`: memory that is shorter than the slots.
    ShortMemory,
    /// `open`: memory that can't be written.
    ReadOnly,
    /// `open`: another object in the place of the memory or the eventcount.
    OtherMemory,
    OtherEvents,
    /// `open`: no capabilities at all.
    NoCapabilities,
    /// `info`: the longest frame.
    MaxFrame(u16),
    /// `info`: another session has it.
    Closed,
    /// `receive`: one more frame, in this slot, of this length.
    Frame(u16, u16),
    /// `receive`: the first frame twice.
    Twice,
    /// `sent`: one more slot.
    Free(u16),
    /// `sent`: the first slot twice.
    FreeTwice,
    /// `send`: so many more than there were.
    Taken(u16),
    /// This method answers with one of the interface's errors, by its code.
    Error(u16, u16),
    /// This method answers with octets that say nothing.
    Garbage(u16),
}

impl Lie {
    /// The method whose answer it is in.
    pub fn method(self) -> u16 {
        match self {
            Lie::Slots(..)
            | Lie::ShortMemory
            | Lie::ReadOnly
            | Lie::OtherMemory
            | Lie::OtherEvents
            | Lie::NoCapabilities => OPEN,
            Lie::MaxFrame(_) | Lie::Closed => INFO,
            Lie::Frame(..) | Lie::Twice => RECEIVE,
            Lie::Free(_) | Lie::FreeTwice => SENT,
            Lie::Taken(_) => SEND,
            Lie::Error(m, _) | Lie::Garbage(m) => m,
        }
    }
}

pub struct Card {
    k: Thread,
    pub watch: Rc<Watch>,
    pub up: bool,
    pub mac: [u8; 6],
    pub max_frame: u16,
    pub changes: u32,
    /// The slots to receive and to send of the next `open`.
    pub slots: (u16, u16),
    /// Those that there are now, and whose each is.
    now: (u16, u16),
    pub whose: Vec<Whose>,
    /// What waits in a slot of the driver's: the slot and the length.
    came: Vec<(u16, u16)>,
    window: Option<Window>,
    badge: u64,
    pub sessions: BTreeSet<u64>,
    owner: Option<u64>,
    /// What went out, for the test to take.
    pub wire: VecDeque<Vec<u8>>,
    /// How many frames went out, and how many came when no slot was free.
    pub out: u64,
    pub dropped: u64,
    /// Every call since the test last looked.
    pub asked: Vec<u16>,
    /// When each bind came.
    pub binds: Vec<u64>,

    /// It takes at most so many frames of one `send`.
    pub takes: u16,
    /// The device keeps the frames that it is given.
    pub keeps: bool,
    /// Each answer takes so long.
    pub delay: u64,
    /// It gives no answer at all.
    pub silent: bool,
    /// Its process ended: no session is known, and no bind is served.
    pub gone: bool,
    /// It advances the eventcount in each answer.
    pub restless: bool,
    /// Its link changes just before each look.
    pub flaps: bool,
    pub lie: Option<Lie>,
    /// It tells its lie each time, not once.
    pub liar: bool,
    /// How often it told its lie.
    pub lied: u32,
    /// Its last answer, by the badge and the ID of the request. A client that
    /// didn't hear it asks once more with the same ID.
    last: Option<(u64, [u8; 16], Vec<u8>)>,
}

pub type Shared = Rc<RefCell<Card>>;

fn u() -> Unknown<'static> {
    Unknown::default()
}

/// A driver on this node, which serves already.
pub fn start(node: &Node) -> Shared {
    let k = node.process();
    k.endpoint(k.slot(ENDPOINT));
    k.reply_object(k.slot(REPLY));
    k.memory(k.slot(OTHER), 1);
    k.memory(k.slot(SHORT), 31);
    let card = Rc::new(RefCell::new(Card {
        watch: Rc::default(),
        up: true,
        mac: [2, 0, 0, 0, 0, 1],
        max_frame: LONGEST,
        changes: 1,
        slots: (EACH, EACH),
        now: (0, 0),
        whose: Vec::new(),
        came: Vec::new(),
        window: None,
        badge: 100,
        sessions: BTreeSet::new(),
        owner: None,
        wire: VecDeque::new(),
        out: 0,
        dropped: 0,
        asked: Vec::new(),
        binds: Vec::new(),
        takes: EACH,
        keeps: false,
        delay: 0,
        silent: false,
        gone: false,
        restless: false,
        flaps: false,
        lie: None,
        liar: false,
        lied: 0,
        last: None,
        k: k.clone(),
    }));
    let of = card.clone();
    let by = k.clone();
    node.serve(&k, k.slot(ENDPOINT), move || turn(&by, &of));
    card
}

impl Card {
    /// Its node forgets it.
    pub fn stop(&self) {
        self.k.node().stop(&self.k, self.k.slot(ENDPOINT));
    }

    /// Gives a process its bind grant.
    pub fn grant(&self, to: &Thread, at: CSlot) {
        let from = (&self.k, self.k.slot(ENDPOINT));
        self.k.node().give(from, (to, at), Rights(14), GRANT);
    }

    pub fn advance(&self) {
        let events = self.k.slot(EVENTS);
        if self.k.holds(events).is_some() {
            assert!(self.k.advance(events));
        }
    }

    /// The memory and the eventcount go, wherever they are, as when its
    /// process ends.
    fn drop_objects(&mut self) {
        self.window = None;
        for at in [MEMORY, EVENTS] {
            if self.k.holds(self.k.slot(at)).is_some() {
                self.k.destroy(self.k.slot(at));
            }
        }
    }

    /// Its run ends, and another begins, unless it is to be `gone`.
    pub fn ends(&mut self) {
        self.sessions.clear();
        self.owner = None;
        self.came.clear();
        self.whose.clear();
        self.now = (0, 0);
        self.changes = 1;
        self.watch.left.set(0);
        self.last = None;
        self.drop_objects();
    }

    /// A frame comes from the cable. False if it was dropped, for want of a
    /// slot or of a client.
    pub fn arrive(&mut self, frame: &[u8]) -> bool {
        let empty = (0..self.now.0).find(|n| {
            let waits = self.came.iter().any(|(slot, _)| slot == n);
            self.whose[usize::from(*n)] == Whose::Driver && !waits
        });
        let (Some(slot), Some(w), true) = (empty, &self.window, self.up) else {
            self.dropped += 1;
            return false;
        };
        assert!(self.k.write(w, u64::from(slot) * SLOT as u64, frame));
        self.came.push((slot, frame.len() as u16));
        self.advance();
        true
    }

    /// How many frames wait for the worker.
    pub fn waiting(&self) -> usize {
        self.came.len()
    }

    /// The cable is pulled or put in, or both so fast that nobody saw it.
    pub fn plug(&mut self, up: bool) {
        self.changes = self.changes.wrapping_add(if up == self.up { 2 } else { 1 });
        self.up = up;
        self.advance();
    }

    /// Another session opened the link.
    pub fn take_over(&mut self) {
        self.owner = Some(0);
        self.drop_objects();
        self.whose.clear();
        self.now = (0, 0);
    }

    /// The device is done with what it kept.
    pub fn finish(&mut self) {
        for w in &mut self.whose {
            if *w == Whose::Device {
                *w = Whose::Driver;
            }
        }
        self.advance();
    }

    /// How many receive slots the worker has.
    pub fn held(&self) -> usize {
        let to_receive = self.whose.iter().take(self.now.0.into());
        to_receive.filter(|w| **w == Whose::Client).count()
    }

    pub fn is_open(&self) -> bool {
        self.owner.is_some()
    }

    /// Whether the worker may touch a slot now, to read or to write.
    pub fn check_touch(&self, slot: usize, writes: bool) {
        let sends = slot >= usize::from(self.now.0);
        assert_eq!(sends, writes, "slot {slot} is of the other kind");
        assert_eq!(self.whose[slot], Whose::Client, "slot {slot} isn't its");
    }

    fn opens(&mut self, who: u64) {
        self.drop_objects();
        let k = &self.k;
        let (memory, events) = (k.slot(MEMORY), k.slot(EVENTS));
        self.now = self.slots;
        let all = usize::from(self.now.0 + self.now.1);
        let pages = (all * SLOT).div_ceil(4096);
        k.memory(memory, pages);
        k.eventcount(events);
        self.window = k.map(memory, 0, pages as u64, true);
        self.whose = vec![Whose::Client; all];
        self.whose[..usize::from(self.now.0)].fill(Whose::Driver);
        self.came.clear();
        self.owner = Some(who);
        self.changes = self.changes.wrapping_add(1);
    }

    fn receives(&mut self, back: &[u16]) -> Vec<(u16, u16)> {
        for slot in back {
            let n = usize::from(*slot);
            assert!(*slot < self.now.0, "it gives back slot {slot}");
            assert_eq!(self.whose[n], Whose::Client, "it gives back slot {slot}");
            self.whose[n] = Whose::Driver;
        }
        // One answer names no more.
        let most = self.came.len().min(32);
        let frames: Vec<_> = self.came.drain(..most).collect();
        for (slot, _) in &frames {
            self.whose[usize::from(*slot)] = Whose::Client;
        }
        frames
    }

    fn sends(&mut self, frames: &[(u16, u16)]) -> u16 {
        for (n, (slot, length)) in frames.iter().enumerate() {
            let its = self.whose.get(usize::from(*slot)) == Some(&Whose::Client);
            let twice = frames[..n].iter().any(|f| f.0 == *slot);
            assert!(*slot >= self.now.0 && its && !twice, "it sends slot {slot}");
            let fits = (14..=self.max_frame).contains(length);
            assert!(fits, "it sends {length} octets");
        }
        let taken = self.takes.min(frames.len() as u16);
        for (slot, length) in &frames[..usize::from(taken)] {
            let mut octets = vec![0; usize::from(*length)];
            let window = self.window.as_ref().expect("it is open");
            assert!(window.read(u64::from(*slot) * SLOT as u64, &mut octets));
            self.whose[usize::from(*slot)] = if self.keeps {
                Whose::Device
            } else {
                Whose::Driver
            };
            self.out += 1;
            // A cable that is out takes them too, and nobody gets them.
            if self.up {
                self.wire.push_back(octets);
            }
        }
        if taken > 0 && !self.keeps {
            self.advance();
        }
        taken
    }

    fn frees(&mut self) -> Vec<u16> {
        let mut free = Vec::new();
        for n in self.now.0..self.now.0 + self.now.1 {
            let whose = &mut self.whose[usize::from(n)];
            if *whose == Whose::Driver && free.len() < 32 {
                *whose = Whose::Client;
                free.push(n);
            }
        }
        free
    }

    /// The lie for this method, once unless it is a `liar`.
    fn lies(&mut self, method: u16) -> Option<Lie> {
        let lie = self.lie.filter(|l| l.method() == method);
        if lie.is_some() && !self.liar {
            self.lie = None;
        }
        self.lied += u32::from(lie.is_some());
        lie
    }
}

/// Receives one message and answers it.
fn turn(k: &Thread, card: &RefCell<Card>) {
    let receive = CAPS.map(|i| k.slot(i));
    let Ok(d) = k.recv(k.slot(ENDPOINT), k.slot(REPLY), &receive, None) else {
        return;
    };
    let message = Message::decode(d.data.as_slice()).expect("a message");
    // A cancel is a one-way message.
    if let Message::Request(r) = message
        && !card.borrow().silent
    {
        let (octets, caps) = card.borrow_mut().once(d.badge, &r);
        let delay = card.borrow().delay;
        k.node().pass(delay);
        // The caller may have given up.
        let [a, b] = caps;
        let heard = k.reply(k.slot(REPLY), &octets, &[a, b, None]).is_ok();
        let mut card = card.borrow_mut();
        let deaf = card.watch.deaf.replace(false);
        if !heard || deaf {
            card.watch.left.set(0);
            // A server ends a session that nobody knows of by itself.
            if d.badge == GRANT {
                let last = card.badge;
                card.sessions.remove(&last);
            }
        }
        caps.iter().flatten().for_each(|c| assert!(k.delete(*c)));
        if card.restless {
            card.advance();
        }
    }
    receive.iter().for_each(|c| assert!(k.delete(*c)));
}

const KNOWN: Disposition = Disposition::NONE;
/// A copy has those that there are.
const ALL: Rights = Rights(15);

fn head(w: &mut Writer<'_>, answer: Answer, method: u16) {
    let head = ResponseHead {
        answer,
        info: Info::NONE,
        method,
    };
    head.encode(w, None).unwrap();
}

fn fields(key: ErrorKey) -> envelope::Fields<'static> {
    envelope::Fields {
        outcome: Outcome::Refused,
        disposition: KNOWN,
        key,
        cause: None,
        retry_after: None,
    }
}

fn rpc_error(w: &mut Writer<'_>, method: u16, e: &RpcError<'_>) {
    head(w, Answer::Error, method);
    let f = fields(e.key());
    envelope::encode(w, &f, &mut |w| e.encode_detail(w, &EncodeCx::ANY)).unwrap();
}

fn ended(w: &mut Writer<'_>, method: u16) {
    let e = RpcError::SessionEnded(rpc::SessionEnded {
        reason: SessionEnd::UNKNOWN,
        unknown_: u(),
    });
    rpc_error(w, method, &e);
}

fn own_error(w: &mut Writer<'_>, method: u16, code: u16) {
    head(w, Answer::Error, method);
    let e = match code {
        1 => Error::BadSlot(detail::BadSlot { unknown_: u() }),
        2 => Error::BadLength(detail::BadLength { unknown_: u() }),
        _ => Error::NotOpen(detail::NotOpen { unknown_: u() }),
    };
    let f = fields(e.key());
    envelope::encode(w, &f, &mut |w| e.encode_detail(w, &EncodeCx::ANY)).unwrap();
}

impl Card {
    fn answer(&mut self, from: u64, r: &Request<'_>, w: &mut Writer<'_>) -> [Option<CSlot>; 2] {
        const NONE: [Option<CSlot>; 2] = [None, None];
        let method = r.head.method;
        self.asked.push(if from == GRANT { BIND } else { method });
        self.watch.left.set(0);
        if from == GRANT {
            self.binds.push(self.k.now());
            return [self.binds(r, w), None];
        }
        if !self.sessions.contains(&from) {
            ended(w, method);
            return NONE;
        }
        if method == CLOSE {
            self.sessions.remove(&from);
            if self.owner == Some(from) {
                self.owner = None;
                self.whose.clear();
                self.now = (0, 0);
                self.drop_objects();
            }
            head(w, Answer::Reply { stream: false }, method);
            return NONE;
        }
        let lie = self.lies(method);
        match lie {
            Some(Lie::Error(_, code)) => {
                own_error(w, method, code);
                return NONE;
            }
            Some(Lie::Garbage(_)) => {
                head(w, Answer::Reply { stream: false }, method);
                w.put(&[0xFF; 3]).unwrap();
                return NONE;
            }
            _ => {}
        }
        if !matches!(method, INFO | OPEN) && self.owner != Some(from) {
            own_error(w, method, 3);
            return NONE;
        }
        let mut cx = DecodeCx::new(0, Mode::Strict, 0);
        let mut body = Reader::new(r.body.inline());
        let caps = match method {
            OPEN => {
                open::Request::decode(&mut body, &mut cx).expect("a request");
                self.opens(from);
                self.answers_open(lie, w)
            }
            INFO => {
                info::Request::decode(&mut body, &mut cx).expect("a request");
                if self.flaps {
                    self.changes = self.changes.wrapping_add(2);
                }
                head(w, Answer::Reply { stream: false }, method);
                let max_frame = match lie {
                    Some(Lie::MaxFrame(n)) => n,
                    _ => self.max_frame,
                };
                let rep = info::Reply {
                    address: Array(Seq::Slice(&self.mac)),
                    max_frame,
                    link_up: self.up,
                    link_changes: self.changes,
                    open: self.owner == Some(from) && lie != Some(Lie::Closed),
                    unknown_: u(),
                };
                rep.encode(w, &EncodeCx::ANY).unwrap();
                NONE
            }
            RECEIVE => {
                let q = receive::Request::decode(&mut body, &mut cx).expect("a request");
                let back: Vec<u16> = q.give_back.iter().collect();
                let mut frames = self.receives(&back);
                match lie {
                    Some(Lie::Frame(slot, length)) => {
                        frames.truncate(31);
                        frames.push((slot, length));
                    }
                    Some(Lie::Twice) => {
                        frames.truncate(31);
                        let first = *frames.first().unwrap_or(&(0, 60));
                        frames.insert(0, first);
                        if frames.len() == 1 {
                            frames.push(first);
                        }
                    }
                    _ => {}
                }
                let frames: Vec<_> = frames
                    .iter()
                    .map(|&(slot, length)| types::Frame { slot, length })
                    .collect();
                head(w, Answer::Reply { stream: false }, method);
                let rep = receive::Reply {
                    frames: Seq::Slice(&frames),
                    unknown_: u(),
                };
                rep.encode(w, &EncodeCx::ANY).unwrap();
                NONE
            }
            SEND => {
                let q = send::Request::decode(&mut body, &mut cx).expect("a request");
                let frames: Vec<_> = q.frames.iter().map(|f| (f.slot, f.length)).collect();
                let mut taken = self.sends(&frames);
                if let Some(Lie::Taken(more)) = lie {
                    taken = (frames.len() as u16).saturating_add(more);
                }
                head(w, Answer::Reply { stream: false }, method);
                let rep = send::Reply {
                    taken,
                    unknown_: u(),
                };
                rep.encode(w, &EncodeCx::ANY).unwrap();
                NONE
            }
            SENT => {
                sent::Request::decode(&mut body, &mut cx).expect("a request");
                let mut free = self.frees();
                match lie {
                    Some(Lie::Free(slot)) => {
                        free.truncate(31);
                        free.push(slot);
                    }
                    Some(Lie::FreeTwice) => {
                        free.truncate(31);
                        let first = *free.first().unwrap_or(&self.now.0);
                        free.insert(0, first);
                        if free.len() == 1 {
                            free.push(first);
                        }
                    }
                    _ => {}
                }
                head(w, Answer::Reply { stream: false }, method);
                let rep = sent::Reply {
                    free: Seq::Slice(&free),
                    unknown_: u(),
                };
                rep.encode(w, &EncodeCx::ANY).unwrap();
                NONE
            }
            _ => panic!("the worker has no use for method {method}"),
        };
        if self.owner == Some(from) && lie != Some(Lie::Closed) {
            self.watch.left.set(4);
        }
        caps
    }

    /// Answers a request, or gives the answer again.
    fn once(&mut self, from: u64, r: &Request<'_>) -> (Vec<u8>, [Option<CSlot>; 2]) {
        let k = self.k.clone();
        let id = r.head.id.0;
        let kept = KEPT.map(|at| k.slot(at));
        let out = OUT.map(|at| k.slot(at));
        if let Some((by, last, octets)) = &self.last
            && (*by, *last) == (from, id)
        {
            let there = [0, 1].map(|n| {
                k.holds(kept[n])?;
                k.copy(kept[n], out[n], ALL).unwrap();
                Some(out[n])
            });
            if from == GRANT && there[0].is_some() {
                self.sessions.insert(self.badge);
            }
            let covers = from != GRANT && r.head.method != CLOSE && self.owner == Some(from);
            self.watch.left.set(if covers { 4 } else { 0 });
            return (octets.clone(), there);
        }
        let mut buf = [0; 960];
        let mut w = Writer::new(&mut buf);
        let caps = self.answer(from, r, &mut w);
        let n = w.len();
        for n in 0..2 {
            assert!(k.delete(kept[n]));
            if let Some(cap) = caps[n] {
                k.copy(cap, kept[n], ALL).unwrap();
            }
        }
        self.last = Some((from, id, buf[..n].to_vec()));
        (buf[..n].to_vec(), caps)
    }

    fn binds(&mut self, r: &Request<'_>, w: &mut Writer<'_>) -> Option<CSlot> {
        let mut cx = DecodeCx::new(0, Mode::Strict, 0);
        let mut body = Reader::new(r.body.inline());
        let q = bind::Request::decode(&mut body, &mut cx).expect("a bind");
        assert_eq!((q.interface, q.major), (link::ID, 1));
        if self.gone {
            let e = RpcError::BindRefused(rpc::BindRefused {
                acr_values: None,
                max_age: None,
                unknown_: u(),
            });
            rpc_error(w, bind::NUMBER, &e);
            return None;
        }
        assert!(self.sessions.len() < 4, "it leaves its sessions open");
        self.badge += 1;
        let (kept, out) = (self.k.slot(BADGE), self.k.slot(OUT[0]));
        assert!(self.k.delete(kept));
        self.k
            .mint(self.k.slot(ENDPOINT), kept, self.badge)
            .unwrap();
        self.k.copy(kept, out, Rights(14)).unwrap();
        self.sessions.insert(self.badge);
        head(w, Answer::Reply { stream: false }, bind::NUMBER);
        let rep = bind::Reply {
            session: CapArg::Move(out),
            minor: 0,
            unknown_: u(),
        };
        let mut sink = Positions::new();
        rep.encode(w, &EncodeCx::ANY, &mut sink).unwrap();
        Some(out)
    }

    fn answers_open(&mut self, lie: Option<Lie>, w: &mut Writer<'_>) -> [Option<CSlot>; 2] {
        head(w, Answer::Reply { stream: false }, OPEN);
        let k = &self.k;
        let (a, b) = (k.slot(OUT[0]), k.slot(OUT[1]));
        let (mut receive_slots, mut send_slots) = self.now;
        let (mut memory, mut events) = (MEMORY, EVENTS);
        let mut rights = Rights(Rights::READ.0 | Rights::WRITE.0);
        match lie {
            Some(Lie::Slots(r, s)) => (receive_slots, send_slots) = (r, s),
            // With few slots 31 pages would do. Then it is no memory at all.
            Some(Lie::ShortMemory) if self.whose.len() == 64 => memory = SHORT,
            Some(Lie::ShortMemory) => memory = EVENTS,
            Some(Lie::ReadOnly) => rights = Rights::READ,
            Some(Lie::OtherMemory) => memory = EVENTS,
            Some(Lie::OtherEvents) => events = OTHER,
            _ => {}
        }
        k.copy(k.slot(memory), a, rights).unwrap();
        k.copy(k.slot(events), b, Rights::READ).unwrap();
        let rep = open::Reply {
            frames: CapArg::Move(a),
            events: CapArg::Move(b),
            receive_slots,
            send_slots,
            unknown_: u(),
        };
        let mut sink = Positions::new();
        rep.encode(w, &EncodeCx::ANY, &mut sink).unwrap();
        if lie == Some(Lie::NoCapabilities) {
            assert!(k.delete(a) && k.delete(b));
            return [None, None];
        }
        [Some(a), Some(b)]
    }
}
