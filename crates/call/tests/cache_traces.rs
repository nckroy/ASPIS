// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Traces for TLC (docs/design/call-language.md, "Model checking"; trace
//! validation, Cirstea and others, arXiv 2404.16075): seeded runs of the
//! reply cache, each state projected onto `specs/ReplyCache.tla`'s record.
//! With `CALL_TRACE_OUT` set, they are written there as the TLA+ module
//! `ReplyCacheTraces`, which `specs/ReplyCacheTrace.tla` checks step by step
//! against the spec's `Next`; `cargo xtask tlc` does both. Without it, the
//! runs only check the invariants.
//!
//! The runs are of two kinds, in turn.
//!
//! - **A server's whole runtime** ([`Core`](aspis_call::server::Core)), on a
//!   session of this node. It runs a request while it takes the message, and
//!   drops what has expired on the way. So one message may be several of the
//!   spec's steps, and the states between them are filled in: each entry
//!   that went, then the request that runs, then the answer. The last one is
//!   read from the cache again, so a step that the runtime didn't take, or
//!   took wrongly, leaves a state that no step of the spec reaches.
//! - **The cache alone**, with the runtime's order of asking it. Here
//!   requests run at once, and most sessions are remote. A runtime
//!   that runs methods on several threads, and the remote sessions that C29
//!   brings, would reach these states.
//!
//! The clients and the kernel's queue are the test's. They ask
//! [`kernel_deadline`] what a send gets, as the client's runtime does.

mod common;

use aspis_call::{
    accounts::{Accounts, Payer},
    badge::Badge,
    cache::{Answer, Cache, ConfirmToken, Key, Lookup, Slot, digest},
    header::{Cancel, Info, RequestId},
    ids::kernel_deadline,
    limits::{Limits, Tables, Timing, Worst, check},
    port::Port,
    testing::{
        fixtures::{Ask, SERVED, ask, how, method},
        net::{Came, Desk, Got, Ids, LIMITS, bind_on, request},
        port::{Cap, Ledger},
    },
};
use common::Rng;
use idl_rt::error::Outcome;

// The trace model's constants (specs/ReplyCacheTrace.cfg).
const IDS: usize = 4;
/// The one-way request, the last.
const ONE_WAY: usize = 3;
const MAX_SENDS: u8 = 3;
const DEADLINES: [u64; 5] = [0, 3, 9, 16, 25];
const MAX_TIME: u64 = 28;
const LATE: u64 = 2;
const SKEW: u64 = 2;
const CELLS: usize = 2;
const TIMING: Timing = Timing {
    hz: 1,
    allowance: 1,
    window: 6,
    kernel_window: 4,
    stream_idle: 60,
    close: 1,
    lent: 1,
    copy: 1,
};
const LAST_ARRIVAL: u64 = MAX_TIME + LATE;

const TINY: Limits = Limits {
    cells_per_badge: CELLS as u8,
    ..LIMITS
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Fly {
    st: &'static str,
    kdl: u64,
    ans: &'static str,
}

const NO_FLY: Fly = Fly {
    st: "none",
    kdl: 0,
    ans: "none",
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Ent {
    st: &'static str,
    dig: &'static str,
    r: &'static str,
    exp: u64,
}

const NO_ENT: Ent = Ent {
    st: "none",
    dig: "a",
    r: "none",
    exp: 0,
};

/// The spec's record.
#[derive(Debug, Clone, PartialEq, Eq)]
struct State {
    now: u64,
    remote: bool,
    dl: [u64; IDS],
    sends: [u8; IDS],
    first: [u64; IDS],
    may: [bool; IDS],
    out: [&'static str; IDS],
    fly: [Fly; IDS],
    ent: [Ent; IDS],
    con: [bool; IDS],
    free: usize,
    runs: [u32; IDS],
    res: [&'static str; IDS],
    hostile: [bool; IDS],
}

fn tuple<T>(all: &[T], f: impl Fn(&T) -> String) -> String {
    let all: Vec<String> = all.iter().map(f).collect();
    format!("<<{}>>", all.join(", "))
}

fn truth(b: &bool) -> String {
    b.to_string().to_uppercase()
}

fn quoted(s: &&str) -> String {
    format!("{s:?}")
}

impl State {
    fn tla(&self) -> String {
        let fly = |f: &Fly| {
            format!(
                "[st |-> {:?}, kdl |-> {}, ans |-> {:?}]",
                f.st, f.kdl, f.ans
            )
        };
        let ent = |e: &Ent| {
            format!(
                "[st |-> {:?}, dig |-> {:?}, r |-> {:?}, exp |-> {}]",
                e.st, e.dig, e.r, e.exp
            )
        };
        format!(
            "[now |-> {}, remote |-> {}, dl |-> {}, sends |-> {}, first |-> {}, may |-> {}, \
             out |-> {}, fly |-> {}, ent |-> {}, con |-> {}, free |-> {}, runs |-> {}, \
             res |-> {}, hostile |-> {}]",
            self.now,
            truth(&self.remote),
            tuple(&self.dl, u64::to_string),
            tuple(&self.sends, u8::to_string),
            tuple(&self.first, u64::to_string),
            tuple(&self.may, truth),
            tuple(&self.out, quoted),
            tuple(&self.fly, fly),
            tuple(&self.ent, ent),
            tuple(&self.con, truth),
            self.free,
            tuple(&self.runs, u32::to_string),
            tuple(&self.res, quoted),
            tuple(&self.hostile, truth),
        )
    }

    /// The spec's invariants, on the Rust.
    fn check(&self) {
        let used = |e: &&Ent| ["running", "done"].contains(&e.st);
        let used = self.ent.iter().filter(used).count();
        assert_eq!(self.free + used, CELLS, "CellsAccounted: {self:?}");
        for i in 0..IDS {
            assert!(self.runs[i] <= 1, "AtMostOnce: {self:?}");
            for a in [self.fly[i].ans, self.out[i]] {
                if ["ok", "failed"].contains(&a) {
                    assert_eq!((self.runs[i], a), (1, self.res[i]), "{self:?}");
                }
            }
            if self.out[i] == "nothing" {
                assert_eq!(self.runs[i], 0, "RefusedMeansNothingRan: {self:?}");
            }
        }
    }
}

/// The cache alone, and what a runtime would keep beside it.
struct Bare {
    cache: Box<Cache<Cap, 24, 20>>,
    accounts: Accounts<4>,
    port: Ledger,
    running: [Option<Slot>; IDS],
}

/// What serves the requests.
#[allow(clippy::large_enum_variant)]
enum Server {
    Whole { desk: Desk, on: Badge },
    Bare(Bare),
}

const BARE_BADGE: Badge = Badge(0xA);

/// What a request came to at the server.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Gave {
    /// This answer, at once, or after the method ran.
    Answer { ans: &'static str, ran: bool },
    /// It runs now.
    Runs,
}

struct World {
    rng: Rng,
    server: Server,
    /// The count at which the trace starts.
    start: u64,
    s: State,
    /// How each call's method ends. It is in the request's body, so every
    /// send of an ID has the same.
    hows: [u8; IDS],
    /// The deadline that the server saw of a request that runs.
    saw: [u64; IDS],
    tokens: [Option<ConfirmToken>; IDS],
    /// Tokens of answers that went.
    old: Vec<ConfirmToken>,
    trace: Vec<State>,
    /// A reply and an error that says a method failed, for the bare cache.
    answers: [Vec<u8>; 2],
}

fn id(i: usize) -> RequestId {
    RequestId([0x40 + i as u8; 16])
}

/// The body of a request: its client's own, or the other holder's.
fn body(how: u8, hostile: bool) -> Ask {
    ask(how, u32::from(hostile))
}

fn method_of(i: usize) -> u16 {
    if i == ONE_WAY {
        method::NOTE
    } else {
        method::RUN
    }
}

fn result(how: u8) -> &'static str {
    if how == how::REPLY { "ok" } else { "failed" }
}

/// What an answer's octets say.
fn read(octets: &[u8]) -> &'static str {
    let got = Got::read(octets, Vec::new(), None);
    match got.error {
        None => "ok",
        Some(e) if e.outcome == Outcome::Refused => "refused",
        Some(_) => "failed",
    }
}

/// A server's reply, and its error for a method that failed.
fn answers() -> [Vec<u8>; 2] {
    let mut desk = Desk::new(LIMITS);
    let grant = desk.grant(0, None);
    let session = bind_on(&mut desk.process(&Ids::new(1), grant), 1).unwrap();
    let on = desk.badge(session).0;
    let mut n = 0;
    [how::REPLY, how::FAIL].map(|how| {
        n += 1;
        let octets = request(method::RUN, id(n), 0, &body(how, false).octets());
        match desk.net.borrow_mut().deliver_raw(on, &octets, &[]) {
            Came::Answer { octets, .. } => octets,
            other => panic!("no answer: {other:?}"),
        }
    })
}

impl World {
    fn new(seed: u64) -> World {
        let mut rng = Rng((seed + 1).wrapping_mul(0x9E37_79B9_7F4A_7C15));
        let whole = seed.is_multiple_of(2);
        let server = if whole {
            let mut desk = Desk::timed(TINY, TIMING);
            let grant = desk.grant(0, None);
            let mut process = desk.process(&Ids::new(1), grant);
            let session = bind_on(&mut process, 1).unwrap();
            let on = desk.badge(session);
            Server::Whole { desk, on }
        } else {
            let tables = Tables {
                grants: 3,
                accounts: 4,
                badges: 24,
                streams: 40,
                cells: 24,
                marks: 20,
            };
            let shared = check(&TINY, &TIMING, &tables, &SERVED).unwrap();
            let port = Ledger::new();
            port.set_now(1_000);
            Server::Bare(Bare {
                cache: Box::new(Cache::new(&TINY)),
                accounts: Accounts::new(&TINY, shared),
                port,
                running: [None, None, None, None],
            })
        };
        let start = match &server {
            Server::Whole { desk, .. } => desk.port.now(),
            Server::Bare(b) => b.port.now(),
        };
        const HOWS: [u8; 6] = [
            how::REPLY,
            how::REPLY,
            how::REPLY,
            how::FAIL,
            how::ABANDON,
            how::REFUSE,
        ];
        let mut hows = [(); IDS].map(|()| HOWS[rng.below(HOWS.len())]);
        hows[ONE_WAY] = how::REPLY;
        let s = State {
            now: 0,
            remote: !whole && rng.below(3) > 0,
            dl: [(); IDS].map(|()| DEADLINES[rng.below(DEADLINES.len())]),
            sends: [0; IDS],
            first: [0; IDS],
            may: [false; IDS],
            out: ["none"; IDS],
            fly: [NO_FLY; IDS],
            ent: [NO_ENT; IDS],
            con: [false; IDS],
            free: CELLS,
            runs: [0; IDS],
            res: ["none"; IDS],
            hostile: [false; IDS],
        };
        let mut w = World {
            rng,
            server,
            start,
            s: s.clone(),
            hows,
            saw: [0; IDS],
            tokens: [None; IDS],
            old: Vec::new(),
            trace: Vec::new(),
            answers: answers(),
        };
        // What the runtime shows of itself at the start is the spec's Init.
        w.observe();
        assert_eq!(w.s, s);
        w.trace.push(s);
        w
    }

    fn port(&self) -> Ledger {
        match &self.server {
            Server::Whole { desk, .. } => desk.port.clone(),
            Server::Bare(b) => b.port.clone(),
        }
    }

    fn now(&self) -> u64 {
        self.port().now()
    }

    /// The state goes into the trace, unless nothing changed.
    fn step(&mut self) {
        self.s.check();
        if self.trace.last() != Some(&self.s) {
            self.trace.push(self.s.clone());
        }
    }

    fn key(&self, i: usize) -> Key {
        let badge = match &self.server {
            Server::Whole { on, .. } => *on,
            Server::Bare(_) => BARE_BADGE,
        };
        Key { badge, id: id(i) }
    }

    /// An entry, as the server's cache has it.
    fn entry(&self, i: usize) -> Ent {
        let key = self.key(i);
        let e = match &self.server {
            Server::Whole { desk, .. } => {
                let net = desk.net.borrow();
                net.core.cache().peek(key).map(|p| self.shown(i, p))
            }
            Server::Bare(b) => b.cache.peek(key).map(|p| self.shown(i, p)),
        };
        e.unwrap_or(NO_ENT)
    }

    fn shown(&self, i: usize, p: aspis_call::cache::Peek<'_>) -> Ent {
        let of = |hostile| digest(method_of(i), 0, &body(self.hows[i], hostile).octets());
        let dig = match p.digest {
            d if d == of(false) => "a",
            d if d == of(true) => "b",
            _ => panic!("an entry of nobody's"),
        };
        Ent {
            st: match (p.one_way, p.expires) {
                (true, _) => "seen",
                (false, None) => "running",
                (false, Some(_)) => "done",
            },
            dig,
            r: match p.expires {
                Some(_) if !p.one_way => read(p.octets),
                _ => "none",
            },
            exp: match p.expires {
                Some(e) => e - self.start,
                // The cache is told when the answer comes.
                None if self.saw[i] == 0 || dig == "b" => 0,
                None => self.saw[i] + TIMING.allowance,
            },
        }
    }

    /// Reads what the server has.
    fn observe(&mut self) {
        self.s.now = self.now() - self.start;
        let badge = self.key(0).badge;
        let used = |all: &mut dyn Iterator<Item = (Key, Payer, bool)>| {
            all.filter(|(k, _, one_way)| k.badge == badge && !one_way)
                .count()
        };
        let used = match &self.server {
            Server::Whole { desk, .. } => used(&mut desk.net.borrow().core.cache().requests()),
            Server::Bare(b) => used(&mut b.cache.requests()),
        };
        self.s.free = CELLS - used;
        for i in 0..IDS {
            self.s.ent[i] = self.entry(i);
            if self.s.ent[i].st == "none"
                && let Some(t) = self.tokens[i].take()
            {
                self.old.push(t);
            }
            self.s.con[i] = self.tokens[i].is_some();
        }
    }

    /// The server dropped what had expired before it did anything else: one
    /// step each. `anew` is an ID whose entry is another one now.
    fn expiries(&mut self, before: u64, anew: Option<usize>) {
        for i in 0..IDS {
            let e = self.s.ent[i];
            let had = ["done", "seen"].contains(&e.st) && before > e.exp;
            if had && (self.entry(i).st == "none" || anew == Some(i)) {
                self.s.ent[i] = NO_ENT;
                self.s.con[i] = false;
                self.old.extend(self.tokens[i].take());
                if e.st == "done" {
                    self.s.free += 1;
                }
                self.step();
            }
        }
    }

    // ---- The client and the kernel ----------------------------------------

    fn between(&self, i: usize) -> bool {
        self.s.sends[i] > 0 && self.s.fly[i] == NO_FLY && self.s.out[i] == "none"
    }

    fn send(&mut self, i: usize) {
        let again = self.s.sends[i] > 0;
        if again && !self.between(i) || self.s.sends[i] == MAX_SENDS || self.s.now > MAX_TIME {
            return;
        }
        let dl = self.s.dl[i];
        let first = if again { self.s.first[i] } else { self.s.now };
        let kdl = kernel_deadline((dl != 0).then_some(dl), first, again, &TIMING);
        // The kernel takes nothing whose deadline has passed.
        if kdl.is_some_and(|k| self.s.now >= k) {
            return;
        }
        self.s.sends[i] += 1;
        self.s.first[i] = if dl == 0 { first } else { 0 };
        self.s.fly[i] = Fly {
            st: "queued",
            kdl: kdl.unwrap_or(0),
            ..NO_FLY
        };
        self.step();
    }

    fn stop(&mut self, i: usize) {
        let st = self.s.fly[i].st;
        if ["queued", "served"].contains(&st) || self.s.remote && st == "answered" {
            self.s.may[i] |= st != "queued";
            self.s.fly[i] = NO_FLY;
            self.step();
        }
    }

    fn receive(&mut self, i: usize) {
        if self.s.fly[i].st != "answered" {
            return;
        }
        let a = self.s.fly[i].ans;
        self.s.fly[i] = NO_FLY;
        if a != "refused" {
            // The kernel dropped its capabilities, say.
            let lost = a != "sent" && self.rng.below(4) == 0;
            self.s.out[i] = if lost { "unknown" } else { a };
        }
        self.step();
    }

    fn give_up(&mut self, i: usize) {
        if self.between(i) {
            self.s.out[i] = if self.s.may[i] { "unknown" } else { "nothing" };
            self.step();
        }
    }

    fn tick(&mut self) {
        let runs = self.s.ent.iter().any(|e| e.st == "running");
        // A trace needs no more once nothing can arrive.
        if self.s.now < LAST_ARRIVAL + TIMING.window && !(runs && self.s.now == LAST_ARRIVAL) {
            self.port().pass(1);
            self.s.now += 1;
            self.step();
        }
    }

    // ---- The server --------------------------------------------------------

    /// The queue's next message is a send of this ID.
    fn deliver(&mut self, i: usize) {
        let f = self.s.fly[i];
        let now = self.s.now;
        if f.st != "queued" || now > LAST_ARRIVAL || f.kdl != 0 && now > f.kdl + LATE {
            return;
        }
        // A network server may rebuild the deadline too late.
        let skew = if self.s.remote {
            self.rng.below(SKEW as usize + 1) as u64
        } else {
            0
        };
        let d = match self.s.dl[i] {
            0 => 0,
            dl => dl + skew,
        };
        self.message(i, d, false);
    }

    /// Another holder of the badge sends the ID with a request of its own.
    fn hostile(&mut self, i: usize) {
        if i != ONE_WAY && !self.s.hostile[i] && self.s.now <= MAX_TIME {
            self.message(i, 0, true);
        }
    }

    /// The server takes a request, and the trace gets the steps it took.
    fn message(&mut self, i: usize, d: u64, hostile: bool) {
        let before = self.s.now;
        // How long the method takes, before the last count it may run at.
        let takes = (self.rng.below(6) / 3) as u64;
        let takes = takes.min(LAST_ARRIVAL.saturating_sub(before));
        let (gave, token) = match &self.server {
            Server::Whole { .. } => self.ask_whole(i, d, hostile, takes),
            Server::Bare(_) => self.ask_bare(i, d, hostile),
        };
        let new = matches!(gave, Gave::Runs | Gave::Answer { ran: true, .. });
        self.expiries(before, new.then_some(i));
        let answered = |ans| Fly {
            st: "answered",
            ans: if i == ONE_WAY { "sent" } else { ans },
            ..NO_FLY
        };
        match gave {
            Gave::Runs => {
                self.saw[i] = d;
                self.served(i, hostile);
            }
            Gave::Answer { ans, ran: false } => {
                if hostile {
                    self.s.hostile[i] = true;
                } else {
                    self.s.fly[i] = answered(ans);
                    if ans != "refused" && self.tokens[i].is_none() {
                        self.tokens[i] = token;
                    }
                }
            }
            Gave::Answer { ran: true, .. } if i == ONE_WAY => {
                // Its mark was there before it ran.
                self.s.runs[i] += 1;
                self.s.fly[i] = answered("sent");
                self.observe();
                self.s.now = before;
                self.step();
                self.pass();
            }
            Gave::Answer { ans, ran: true } => {
                // The runtime took the request, ran it and answered, all in
                // one. Between the first two it holds a cell.
                self.s.ent[i] = Ent {
                    st: "running",
                    dig: if hostile { "b" } else { "a" },
                    r: "none",
                    exp: if d == 0 { 0 } else { d + TIMING.allowance },
                };
                self.s.free = self.s.free.wrapping_sub(1);
                self.served(i, hostile);
                self.step();
                // Its caller may stop waiting meanwhile.
                if !hostile && self.rng.below(2) == 0 {
                    self.stop(i);
                }
                self.pass();
                self.finished(i, ans, hostile, token);
            }
        }
        self.observe();
        self.step();
    }

    /// The clock went on while a method ran.
    fn pass(&mut self) {
        while self.s.now < self.now() - self.start {
            self.s.now += 1;
            self.step();
        }
    }

    fn served(&mut self, i: usize, hostile: bool) {
        if hostile {
            self.s.hostile[i] = true;
        } else {
            self.s.fly[i] = Fly {
                st: "served",
                ..NO_FLY
            };
        }
    }

    /// A method ended. The kernel says whether its caller waited.
    fn finished(&mut self, i: usize, ans: &'static str, hostile: bool, t: Option<ConfirmToken>) {
        if !hostile && ans != "refused" {
            self.s.runs[i] += 1;
            if self.s.res[i] == "none" {
                self.s.res[i] = ans;
            }
        }
        let waited = self.s.fly[i].st == "served";
        if !hostile && waited {
            self.s.fly[i] = Fly {
                st: "answered",
                ans,
                ..NO_FLY
            };
        }
        self.tokens[i] = t.filter(|_| hostile || waited);
    }

    /// Gives the message to the whole runtime.
    fn ask_whole(
        &mut self,
        i: usize,
        d: u64,
        hostile: bool,
        takes: u64,
    ) -> (Gave, Option<ConfirmToken>) {
        let Server::Whole { desk, on } = &self.server else {
            unreachable!("asked of the whole runtime");
        };
        let deadline = if d == 0 { 0 } else { self.start + d };
        let b = body(self.hows[i], hostile).octets();
        let octets = request(method_of(i), id(i), deadline, &b);
        let mut net = desk.net.borrow_mut();
        net.shop.takes = takes;
        let ran = net.shop.total;
        let came = net.deliver_raw(on.0, &octets, &[]);
        let Came::Answer {
            octets, confirm, ..
        } = came
        else {
            panic!("no answer: {came:?}");
        };
        let ran = net.shop.total - ran;
        assert!(ran <= 1, "one message ran twice");
        let ans = read(&octets);
        // A method that refuses was asked, though it didn't run.
        let got = Got::read(&octets, Vec::new(), None);
        let asked = ran == 1
            || got
                .error
                .is_some_and(|e| e.name.is_none() && ans == "refused");
        (Gave::Answer { ans, ran: asked }, confirm)
    }

    /// Asks the cache alone, as the runtime does.
    fn ask_bare(&mut self, i: usize, d: u64, hostile: bool) -> (Gave, Option<ConfirmToken>) {
        let key = self.key(i);
        let dg = digest(method_of(i), 0, &body(self.hows[i], hostile).octets());
        let start = self.start;
        let Server::Bare(b) = &mut self.server else {
            unreachable!("asked of the cache alone");
        };
        let now = b.port.now();
        let refused = (
            Gave::Answer {
                ans: "refused",
                ran: false,
            },
            None,
        );
        if d != 0 && now >= start + d {
            return refused;
        }
        match b.cache.lookup(key, &dg, now, &mut b.accounts, &b.port) {
            Lookup::Miss => {}
            Lookup::Running | Lookup::Conflict => return refused,
            Lookup::Seen => {
                let ans = "sent";
                return (Gave::Answer { ans, ran: false }, None);
            }
            Lookup::Replay(r) => {
                let ans = read(r.octets);
                return (Gave::Answer { ans, ran: false }, r.confirm);
            }
        }
        let far = d != 0 && start + d > now + TIMING.window;
        let (a, p) = (&mut b.accounts, &b.port);
        if i == ONE_WAY {
            let until = match d {
                0 => now + TIMING.window,
                d => start + d + TIMING.allowance,
            };
            let marked = b.cache.mark(key, dg, Payer::SERVER, until, far, now, a);
            marked.expect("one request has room");
            let ans = "sent";
            return (Gave::Answer { ans, ran: true }, None);
        }
        let payer = Payer::SERVER;
        match b
            .cache
            .reserve(key, dg, payer, Worst::default(), far, now, a, p)
        {
            Err(_) => refused,
            Ok(slot) => {
                b.running[i] = Some(slot);
                (Gave::Runs, None)
            }
        }
    }

    /// A method that the bare cache holds a cell for ends.
    fn finish(&mut self, i: usize) {
        let start = self.start;
        let (how, dig) = (self.hows[i], self.s.ent[i].dig);
        let d = if dig == "a" { self.saw[i] } else { 0 };
        let Server::Bare(b) = &mut self.server else {
            return;
        };
        let Some(slot) = b.running[i].take() else {
            return;
        };
        let ans = match how {
            how::REFUSE => "refused",
            _ => result(how),
        };
        let mut token = None;
        if how == how::REFUSE {
            b.cache.refused(slot, &mut b.accounts, &b.port);
        } else {
            let answer = Answer {
                octets: &self.answers[usize::from(ans == "failed")],
                caps: [None, None, None],
                spilled: 0,
                expires: match d {
                    0 => b.port.now() + TIMING.window,
                    d => start + d + TIMING.allowance,
                },
                confirmable: !self.s.remote,
            };
            token = b.cache.store(slot, answer, &mut b.accounts);
        }
        self.finished(i, ans, dig == "b", token);
        self.observe();
        self.step();
    }

    /// The kernel says that a caller has an answer.
    fn confirm(&mut self, t: ConfirmToken) -> bool {
        match &mut self.server {
            Server::Whole { desk, .. } => desk.net.borrow_mut().core.confirmed(t, &desk.port),
            Server::Bare(b) => b.cache.confirmed(t, &mut b.accounts, &b.port),
        }
    }

    fn confirmed(&mut self, i: usize) {
        if let Some(t) = self.tokens[i].take() {
            assert!(self.confirm(t), "an answer that was there");
            self.old.push(t);
            self.observe();
            self.step();
        }
    }

    /// One that comes too late, for an answer that went.
    fn confirmed_again(&mut self) {
        if !self.old.is_empty() {
            let t = self.old[self.rng.below(self.old.len())];
            assert!(!self.confirm(t), "a late confirmation frees nothing");
            self.observe();
            self.step();
        }
    }

    /// The server drops what has expired as another message comes.
    fn sweep(&mut self) {
        let now = self.s.now;
        match &mut self.server {
            Server::Whole { desk, on } => {
                let octets = common::encoded(|w| {
                    Cancel {
                        info: Info::NONE,
                        method: method::RUN,
                        id: id(9),
                    }
                    .encode(w)
                });
                let came = desk
                    .net
                    .borrow_mut()
                    .deliver_raw(on.0, &octets.unwrap(), &[]);
                assert!(matches!(came, Came::Answer { .. }));
            }
            Server::Bare(b) => b.cache.expire(4, b.port.now(), &mut b.accounts, &b.port),
        }
        self.expiries(now, None);
        self.observe();
        self.step();
    }

    fn act(&mut self) {
        let mut i = self.rng.below(IDS);
        // A call that has no answer is most often sent again.
        if let Some(j) = (0..IDS).find(|i| self.between(*i))
            && self.rng.below(2) == 0
        {
            i = j;
        }
        // Only a remote one-way request can come twice.
        if self.s.remote && self.rng.below(4) == 0 {
            i = ONE_WAY;
        }
        match self.rng.below(40) {
            0..9 => self.send(i),
            9..18 => self.deliver(i),
            // A network server's caller may go before the answer comes.
            18..22 if self.s.remote && self.rng.below(4) > 0 => self.stop(i),
            18..22 => self.receive(i),
            22..26 => self.finish(i),
            26 | 27 => self.stop(i),
            28 => self.give_up(i),
            29 | 30 => self.hostile(i),
            31 => self.confirmed(i),
            32 => self.confirmed_again(),
            33..36 => self.sweep(),
            _ => self.tick(),
        }
    }
}

fn setting(name: &str, or: usize) -> usize {
    let value = std::env::var(name).ok();
    value.and_then(|v| v.parse().ok()).unwrap_or(or)
}

/// Writes the traces as a TLA+ module: a build artifact, never committed,
/// so it carries no copyright tags.
fn write(traces: &[Vec<State>]) {
    let Ok(path) = std::env::var("CALL_TRACE_OUT") else {
        return;
    };
    let one = |t: &Vec<State>| {
        let states: Vec<String> = t.iter().map(State::tla).collect();
        format!("<<\n{}\n>>", states.join(",\n"))
    };
    let all: Vec<String> = traces.iter().map(one).collect();
    let module = format!(
        "---- MODULE ReplyCacheTraces ----\n\
         \\* Generated by crates/call/tests/cache_traces.rs.\n\
         Traces == <<\n{}\n>>\n====\n",
        all.join(",\n")
    );
    std::fs::write(&path, module).unwrap_or_else(|e| panic!("{path}: {e}"));
}

#[test]
fn write_cache_traces() {
    let (count, steps) = (setting("CALL_TRACES", 100), setting("CALL_TRACE_STEPS", 80));
    let mut all = Vec::new();
    for seed in 0..count as u64 {
        let mut w = World::new(seed);
        // A trace ends early once every call is over and every answer gone.
        for _ in 0..steps * 40 {
            if w.trace.len() > steps {
                break;
            }
            w.act();
        }
        w.trace.truncate(steps + 1);
        all.push(w.trace);
    }
    write(&all);
    // They reach what they are for.
    let of = |what: &dyn Fn(&State, &State) -> bool| {
        let steps = all.iter().flat_map(|t| t.windows(2));
        steps.filter(|w| what(&w[0], &w[1])).count()
    };
    let any = |f: &dyn Fn(usize) -> bool| (0..IDS).any(f);
    let went = |a: &State, b: &State, i: usize| a.ent[i].st != "none" && b.ent[i].st == "none";
    let reached = [
        ("a run", of(&|a, b| a.runs != b.runs)),
        (
            "a replay",
            of(&|a, b| {
                any(&|i| a.fly[i].st == "queued" && ["ok", "failed"].contains(&b.fly[i].ans))
            }),
        ),
        (
            "an early release",
            of(&|a, b| any(&|i| went(a, b, i) && a.ent[i].st == "done" && a.now <= a.ent[i].exp)),
        ),
        (
            "an expiry",
            of(&|a, b| any(&|i| went(a, b, i) && a.now > a.ent[i].exp && a.ent[i].exp > 0)),
        ),
        (
            "a mark seen again",
            of(&|a, b| {
                a.ent[ONE_WAY].st == "seen"
                    && a.fly[ONE_WAY].st == "queued"
                    && b.fly[ONE_WAY].st == "answered"
            }),
        ),
        (
            "a refusal",
            of(&|a, b| any(&|i| a.fly[i].ans != "refused" && b.fly[i].ans == "refused")),
        ),
        ("the other holder", of(&|a, b| a.hostile != b.hostile)),
        ("a full cache", of(&|a, b| a.free == 1 && b.free == 0)),
        (
            "an answer nobody waits for",
            of(&|a, b| {
                any(&|i| a.ent[i] != b.ent[i] && b.ent[i].st == "done" && b.fly[i].st != "answered")
            }),
        ),
    ];
    for (what, n) in reached {
        assert!(n * 10 >= count, "{what}: only {n} times: {reached:?}");
    }
}
