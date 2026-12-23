// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Seeded runs of both ends (ADR 0071; ADR 0068, rule 11), with all that a
//! node can do to them: messages that wait, that the kernel takes back,
//! that arrive twice, answers that nobody gets, clocks that jump, clients
//! that lie, and grants that end.
//!
//! - `a_server_does_what_the_model_says`: a server's runtime against
//!   [`Model`], message by message, with clients that write their own.
//! - `clients_run_nothing_twice`: the client's runtime against that server,
//!   by what each call says of itself.
//!
//! `KSCHED_RUNS_SCALE` multiplies the runs, as for the other seeded tests.

mod common;
#[path = "common/raw.rs"]
mod raw;

use std::collections::{BTreeMap, VecDeque};

use aspis_call::{
    accounts::Kind,
    badge::Badge,
    header::{Answer, Cancel, Info, RequestId},
    ids::kernel_deadline,
    limits::{Table, Timing},
    port::Port,
    protocol::{ProtocolMethod, ProtocolRequest},
    spill::SpillRef,
    stream::{EndReason, StreamOpen},
    streams::Pulled,
    testing::{
        fixtures::{Ask, EVENT, FAULT, OWN_SLOTS, body, call, how, method},
        model::{Model, Named, Sent, Took, What},
        net::{Came, Chan, Desk, Fault, Ids, LIMITS, Line, Shipped, T, bind_on, request},
        port::{Cap, MEMORY},
    },
};
use aspis_interfaces::aspis::bind::v1::methods::bind;
use common::Rng;
use idl_rt::{
    cap::{CapArg, CapIn, Rights},
    channel::{CallOptions, CapOps, Deadline},
    error::Outcome,
    view::{Seq, Str, Unknown},
    wire::{EncodeCx, Writer},
};
use raw::Got;

const STEPS: usize = 300;

fn runs(n: u64) -> u64 {
    let scale = std::env::var("KSCHED_RUNS_SCALE").ok();
    n * scale.and_then(|s| s.parse().ok()).unwrap_or(1)
}

fn seeded(run: u64) -> Rng {
    Rng((run + 1).wrapping_mul(0x9E37_79B9_7F4A_7C15))
}

/// One of a list.
fn pick<T: Copy>(rng: &mut Rng, all: &[T]) -> Option<T> {
    (!all.is_empty()).then(|| all[rng.below(all.len())])
}

fn bind_body(groups: Option<Named>) -> Vec<u8> {
    let names: Vec<Str<'_>> = groups.map_or(vec![], |g| {
        let all = [(g.all, "all"), (g.rare, "rare")];
        all.iter().filter(|g| g.0).map(|g| g.1.into()).collect()
    });
    let req = bind::Request {
        object: None,
        interface: aspis_call::testing::fixtures::COUNTER.id,
        major: 1,
        minimum_minor: 0,
        groups: groups.map(|_| Seq::Slice(&names)),
        credentials: None,
        label: "client".into(),
        unknown_: Unknown::default(),
    };
    let mut buf = vec![0; 900];
    let mut w = Writer::new(&mut buf);
    req.encode(&mut w, &EncodeCx::ANY).unwrap();
    let n = w.len();
    buf.truncate(n);
    buf
}

/// A call that a client makes.
#[derive(Debug, Clone)]
struct Call {
    sent: Sent,
    /// The octets of its message, the same at every send.
    octets: Vec<u8>,
    first_sent: u64,
    /// A send of it waits in the queue.
    queued: bool,
    /// It has an answer that says it ran, or that spends its ID.
    done: bool,
    /// Its client keeps to the protocol.
    honest: bool,
}

/// A message that waits at the endpoint.
#[derive(Debug)]
struct Waiting {
    call: usize,
    limit: Option<u64>,
}

/// An open stream, as a client knows it.
#[derive(Debug, Clone, Copy)]
struct Watched {
    badge: u64,
    id: u32,
    cookie: u64,
    after: u64,
}

struct World {
    desk: Desk,
    model: Model,
    rng: Rng,
    grants: Vec<u64>,
    /// The badges that clients had, live or not.
    sessions: Vec<u64>,
    calls: Vec<Call>,
    queue: VecDeque<Waiting>,
    streams: Vec<Watched>,
    /// What confirms answers that were given long ago.
    tokens: Vec<(aspis_call::cache::ConfirmToken, u64)>,
    ids: u64,
    start: usize,
    slow: bool,
    /// How often each kind of thing happened.
    seen: BTreeMap<&'static str, u32>,
}

impl World {
    /// With `few` buffers, the server lends them for longer, and its clients
    /// ask for more long answers.
    /// Every grant in `far` is a network server's.
    fn new(rng: Rng, few: Option<Table>, far: u8) -> World {
        let slow = few.is_some();
        let timing = Timing {
            lent: if slow { 30_000 } else { T.lent },
            ..T
        };
        let mut desk = Desk::timed(LIMITS, timing);
        let port = desk.port.clone();
        let mut model = Model::new(LIMITS, timing, [24, 20, 40]);
        if let Some(few) = few {
            desk.net.borrow_mut().set_buffers(few);
            model.set_buffers(few);
        }
        let mut grants = Vec::new();
        for n in 0..3 {
            // The last allows only a part.
            let part = [Str::from("rare")];
            let rare = (n == 2).then_some(&part[..]);
            let remote = far >> n & 1 != 0;
            let g = if remote {
                desk.remote_grant(n, rare)
            } else {
                desk.grant(n, rare)
            };
            let b = desk.badge(g).0;
            if remote {
                model.remote_grant(b);
            }
            let allows = rare.map(|_| Named {
                all: false,
                rare: true,
            });
            model.granted(b, n as usize + 1, allows);
            grants.push(b);
        }
        let start = port.slots();
        // The shop's own, three grants' kept copies and the minter's.
        assert_eq!(start, OWN_SLOTS + 4);
        World {
            desk,
            model,
            rng,
            grants,
            sessions: Vec::new(),
            calls: Vec::new(),
            queue: VecDeque::new(),
            streams: Vec::new(),
            tokens: Vec::new(),
            ids: 0,
            start,
            slow,
            seen: BTreeMap::new(),
        }
    }

    fn now(&self) -> u64 {
        self.desk.port.now()
    }

    fn saw(&mut self, what: &'static str) {
        *self.seen.entry(what).or_default() += 1;
    }

    fn some_session(&mut self) -> Option<u64> {
        // The newer ones more often: the old ones have ended.
        let from = self.sessions.len().saturating_sub(12);
        pick(&mut self.rng, &self.sessions[from..])
    }

    fn some_deadline(&mut self) -> u64 {
        let now = self.now();
        match self.rng.below(8) {
            0..3 => 0,
            3 => now + 1 + self.rng.below(500) as u64,
            4..6 => now + 5_000 + self.rng.below(50_000) as u64,
            6 => now + 60_001 + self.rng.below(200_000) as u64,
            _ => now + 60_000,
        }
    }

    fn some_ask(&mut self) -> (u16, Ask) {
        const METHODS: [u16; 23] = [
            method::HERE,
            method::TAKE,
            method::RARE,
            method::RUN,
            method::RUN,
            method::RUN,
            method::PEEK,
            method::NOTE,
            method::NOTE,
            method::TAKE,
            method::GIVE,
            method::GIVE,
            method::OPEN,
            method::WATCH,
            method::WATCH,
            method::BIG,
            method::SET,
            method::STORE,
            method::STORE,
            method::VIEW,
            method::VIEW,
            method::VIEW,
            method::SCAN,
        ];
        if self.slow && self.rng.below(4) == 0 {
            let (how, n) = (how::REPLY, 4_000);
            return (method::VIEW, Ask { how, n, caps: 0 });
        }
        let m = pick(&mut self.rng, &METHODS).unwrap();
        let how = match self.rng.below(12) {
            0..7 => how::REPLY,
            7 | 8 => how::REFUSE,
            9 => how::FAIL,
            10 => how::ABANDON,
            _ => how::LATE_FAIL,
        };
        let n = match m {
            method::GIVE => self.rng.below(4) as u32,
            method::BIG | method::VIEW => pick(&mut self.rng, &[0, 900, 943, 944, 4_000]).unwrap(),
            method::STORE => pick(&mut self.rng, &[0, 9, 894, 2_000, 4_000]).unwrap(),
            _ => self.rng.below(9) as u32,
        };
        let caps = u8::from(m == method::TAKE);
        (m, Ask { how, n, caps })
    }

    /// A client makes a call, of any kind.
    fn new_call(&mut self) {
        let deadline = self.some_deadline();
        let (badge, what) = if self.sessions.is_empty() || self.rng.below(6) == 0 {
            let groups = match self.rng.below(12) {
                0 | 1 => Some((false, true)),
                2 => Some((true, false)),
                3 => Some((true, true)),
                4 => Some((false, false)),
                _ => None,
            };
            let groups = groups.map(|(all, rare)| Named { all, rare });
            let grant = pick(&mut self.rng, &self.grants).unwrap();
            (grant, What::Bind { groups })
        } else {
            let badge = self.some_session().unwrap();
            let stream = pick(&mut self.rng, &self.streams);
            match (self.rng.below(21), stream) {
                (20, _) => {
                    let peer = [1 + self.rng.below(3) as u8; 32];
                    (badge, What::Exported { peer })
                }
                (0, _) => (badge, What::Dup),
                (1, _) => (badge, What::Close),
                (2..7, Some(s)) => {
                    let what = What::Next {
                        stream: s.id,
                        after: s.after,
                        credit: 1 + self.rng.below(4) as u32,
                    };
                    (s.badge, what)
                }
                (7, Some(s)) => (s.badge, What::StreamClose { stream: s.id }),
                (8, Some(s)) => (s.badge, What::StreamReady { stream: s.id }),
                // Of a session that may not have it.
                (9, Some(s)) => (badge, What::StreamClose { stream: s.id + 1 }),
                _ => {
                    let (method, ask) = self.some_ask();
                    let arg = (ask.caps == 1).then(|| self.some_session().unwrap());
                    (badge, What::Counter { method, ask, arg })
                }
            }
        };
        // Any method's body may come in memory, whatever its interface says.
        let long = match &what {
            What::Counter { method, ask, .. } => {
                let must = body(*method, ask).len() > 900;
                must || self.rng.below(8) == 0
            }
            What::Bind { .. } => self.rng.below(16) == 0,
            _ => false,
        };
        self.ids += 1;
        let mut id = [0x33; 16];
        id[8..].copy_from_slice(&self.ids.to_be_bytes());
        self.make(Sent {
            badge,
            id,
            deadline,
            long,
            what,
        });
    }

    fn make(&mut self, sent: Sent) {
        let octets = octets(&sent);
        self.calls.push(Call {
            sent,
            octets,
            first_sent: self.now(),
            queued: false,
            done: false,
            honest: true,
        });
        self.send(self.calls.len() - 1, false);
    }

    /// Puts a call's message in the queue, if the kernel takes it.
    fn send(&mut self, i: usize, again: bool) {
        let now = self.now();
        let c = &mut self.calls[i];
        let d = (c.sent.deadline != 0).then_some(c.sent.deadline);
        let limit = kernel_deadline(d, c.first_sent, again, &T);
        // The kernel stops one that would be late. A liar's comes with a
        // deadline of the kernel's that isn't its header's.
        let limit = if c.honest { limit } else { None };
        if limit.is_none_or(|l| now < l) {
            c.queued = true;
            self.queue.push_back(Waiting { call: i, limit });
        }
    }

    /// A client sends a call again that has no answer, or one that says
    /// that nothing ran.
    fn retry(&mut self) {
        let from = self.calls.len().saturating_sub(40);
        let may = |c: &Call| !c.queued && !c.done && c.honest;
        let all: Vec<usize> = (from..self.calls.len())
            .filter(|i| may(&self.calls[*i]))
            .collect();
        if let Some(i) = pick(&mut self.rng, &all) {
            self.saw("retry");
            self.send(i, true);
        }
    }

    /// A client that lies sends any message again, whatever became of it,
    /// or another one under its ID.
    fn lie(&mut self) {
        let from = self.calls.len().saturating_sub(30);
        if self.calls.is_empty() {
            return;
        }
        let i = from + self.rng.below(self.calls.len() - from);
        let mut c = self.calls[i].clone();
        if self.rng.below(2) == 0
            && let What::Counter { ask, method, .. } = &mut c.sent.what
        {
            if self.rng.below(4) > 0 {
                ask.n += 1;
            } else if *method == method::RUN {
                *method = method::SET;
            }
            c.octets = octets(&c.sent);
        }
        // Whatever its honest twin did, both share the ID.
        for x in &mut self.calls {
            if x.sent.id == c.sent.id {
                x.honest = false;
            }
        }
        c.honest = false;
        self.saw("lie");
        self.calls.push(c);
        self.send(self.calls.len() - 1, true);
    }

    /// The kernel gives back what waits past its deadline, and a client
    /// that stops waiting takes its own back.
    fn withdraw(&mut self) {
        let now = self.now();
        let stop = self.rng.below(12) == 0 && !self.queue.is_empty();
        let stop = stop.then(|| self.rng.below(self.queue.len()));
        let mut kept = VecDeque::new();
        let mut n = 0;
        for (i, w) in std::mem::take(&mut self.queue).into_iter().enumerate() {
            if w.limit.is_some_and(|l| now >= l) || stop == Some(i) {
                self.calls[w.call].queued = false;
                n += 1;
            } else {
                kept.push_back(w);
            }
        }
        self.queue = kept;
        if n > 0 {
            self.saw("withdrawn");
        }
    }

    /// The server receives the next message.
    fn deliver(&mut self) -> Result<(), String> {
        self.withdraw();
        if self.rng.below(500) == 0 {
            // The kernel doesn't take the next buffer back.
            self.desk.port.break_buffers(1);
            self.saw("a buffer is lost");
        }
        let Some(w) = self.queue.pop_front() else {
            return Ok(());
        };
        self.calls[w.call].queued = false;
        let Call { sent, octets, .. } = self.calls[w.call].clone();
        let runs = self.desk.net.borrow().shop.ran(sent.badge, sent.id);
        let (got, token) = self.receive(&sent, &octets)?;
        let c = &mut self.calls[w.call];
        let nothing = matches!(&got.error, Some(e) if e.outcome == Outcome::Refused);
        // An honest client's request runs once, whatever happens to it. A
        // method that has no cache may run again.
        let once = match &sent.what {
            What::Counter { method, .. } => {
                use method::{PEEK, SCAN, SET, VIEW, WATCH};
                !matches!(*method, PEEK | SET | WATCH | VIEW | SCAN)
            }
            _ => false,
        };
        let now_ran = self.desk.net.borrow().shop.ran(sent.badge, sent.id);
        if c.honest && once && now_ran > 1 {
            return Err(format!("an honest client's request ran {now_ran} times"));
        }
        if nothing && now_ran != runs {
            return Err("refused, and it ran".into());
        }

        // What becomes of the answer.
        let fate = self.rng.below(10);
        let port = self.desk.port.clone();
        if fate < 3 {
            // Its caller had gone, so nobody has it, and the kernel says so.
            self.saw("lost");
            let (token, birth) = token.unzip();
            self.desk.net.borrow_mut().core.unheard(token);
            let badges = got.caps.iter().filter_map(|c| port.badge(*c));
            self.model.unheard(birth, badges);
            let opened = matches!(
                sent.what,
                What::Counter {
                    method: method::OPEN,
                    ..
                }
            );
            if opened && self.rng.below(2) == 0 {
                // The client is done with the session, and doesn't ask again.
                self.ids += 1;
                let mut id = [0x55; 16];
                id[8..].copy_from_slice(&self.ids.to_be_bytes());
                self.make(Sent {
                    badge: sent.badge,
                    id,
                    deadline: 0,
                    long: false,
                    what: What::Close,
                });
            }
            for c in &got.caps {
                port.client_delete(*c);
            }
            return Ok(());
        }
        // One that says that nothing ran may be asked again.
        self.calls[w.call].done = !nothing;
        self.learn(&sent, &got);
        for c in &got.caps {
            port.client_delete(*c);
        }
        if let Some((token, birth)) = token {
            if fate < 8 {
                self.confirm(token, birth)?;
            }
            self.tokens.push((token, birth));
        }
        Ok(())
    }

    fn confirm(&mut self, t: aspis_call::cache::ConfirmToken, birth: u64) -> Result<(), String> {
        let now = self.now();
        let went = self
            .desk
            .net
            .borrow_mut()
            .core
            .confirmed(t, &self.desk.port);
        if went {
            self.saw("confirmed");
        }
        self.model.confirmed(birth, went, now)
    }

    /// Hands a message to the server, and checks its answer.
    fn receive(
        &mut self,
        sent: &Sent,
        octets: &[u8],
    ) -> Result<(Got, Option<(aspis_call::cache::ConfirmToken, u64)>), String> {
        let port = self.desk.port.clone();
        let mut args = match &sent.what {
            What::Counter { arg: Some(b), .. } => vec![CapIn::Own(*b)],
            _ => Vec::new(),
        };
        let mut octets = octets.to_vec();
        if sent.long {
            // At some place in memory that the client may write still.
            let body = octets.split_off(32);
            let at = SpillRef {
                offset: self.rng.below(5_000) as u64,
                length: body.len() as u64,
            };
            let mut object = vec![0xEE; at.offset as usize];
            object.extend(body);
            octets[3] |= 1;
            octets.extend(common::encoded(|w| at.encode(w)).unwrap());
            let object = port.new_memory(&object, Rights::READ, false);
            args.push(port.arrive(object));
            port.client_delete(object);
        }
        let from = self.now();
        let (came, ran) = {
            let mut net = self.desk.net.borrow_mut();
            net.shop.takes = if self.rng.below(5) == 0 {
                self.rng.below(3_000) as u64
            } else {
                0
            };
            let before = net.shop.total;
            let came = net.receive(sent.badge, &octets, &args);
            (came, net.shop.total - before)
        };
        let Came::Answer {
            octets,
            caps,
            confirm,
        } = came
        else {
            return Err(format!("no answer: {came:?}"));
        };
        let caps = self.desk.net.borrow_mut().hand_over(&caps, None);
        let body = caps.last().and_then(|c| port.body(*c));
        let long = body.is_some();
        let spare = caps.last().copied().filter(|_| long);
        if spare.is_some_and(|c| port.buffer_of(c).is_some()) {
            self.saw("lent");
        }
        let got = Got::read(&octets, caps, body);
        let took = Took {
            from,
            to: self.now(),
            ran,
        };
        self.model.check(sent, &got, took, &port)?;
        if let Some(c) = spare {
            port.client_delete(c);
        }
        let waits = got.error.as_ref().is_some_and(|e| {
            let named = matches!(
                sent.what,
                What::Next { .. }
                    | What::Counter {
                        method: method::VIEW,
                        ..
                    }
            );
            e.name == Some("overloaded") && e.retry_after.is_some() && named
        });
        if waits {
            self.saw("no buffer");
        }
        let token = confirm.map(|t| (t, self.model.birth(sent).expect("only what is kept")));
        Ok((got, token))
    }

    /// The client reads its answer.
    fn learn(&mut self, sent: &Sent, got: &Got) {
        if let Some(e) = &got.error {
            self.saw(e.name.unwrap_or("own"));
        }
        if got.replayed {
            self.saw("replayed");
        }
        if let (What::Exported { .. }, None) = (&sent.what, &got.error) {
            self.saw("exported");
            if self.model.away(sent.badge).is_some_and(|a| a.1.is_some()) {
                self.saw("a peer is believed");
            }
        }
        for c in &got.caps {
            if let Some(b) = self.desk.port.badge(*c)
                && !self.sessions.contains(&b.0)
            {
                self.sessions.push(b.0);
            }
        }
        match got.answer {
            Answer::Reply { stream: true } if !got.replayed => {
                let (o, _) = StreamOpen::decode(&got.body).unwrap();
                self.streams.push(Watched {
                    badge: sent.badge,
                    id: o.stream,
                    cookie: self.desk.net.borrow().shop.newest(),
                    after: 0,
                });
            }
            Answer::Item => {
                self.saw("item");
                let b = aspis_call::stream::StreamBatch::decode(&got.body).unwrap();
                if let (What::Next { stream, .. }, Some(p)) = (&sent.what, b.last_position()) {
                    for s in &mut self.streams {
                        if s.badge == sent.badge && s.id == *stream {
                            s.after = p;
                        }
                    }
                }
            }
            Answer::End => {
                self.saw("end");
            }
            _ => {}
        }
        if self.streams.len() > 8 {
            self.streams.remove(0);
        }
    }

    /// Something happens to a stream at the server.
    fn feed(&mut self) {
        let Some(s) = pick(&mut self.rng, &self.streams) else {
            return;
        };
        let mut net = self.desk.net.borrow_mut();
        if !net.shop.feeds.contains_key(&s.cookie) {
            return;
        }
        if self.rng.below(8) == 0 {
            let f = net.shop.feeds.get_mut(&s.cookie).unwrap();
            f.end = Some(Pulled::End(EndReason::COMPLETE));
            self.model.complete(s.badge, s.id);
        } else {
            net.shop.push(s.cookie);
            let p = *net.shop.feeds[&s.cookie].items.last().unwrap();
            self.model.item(s.badge, s.id, p);
        }
    }

    /// The kernel tells the server something, or a client's own fault comes
    /// on its session.
    fn fault(&mut self) -> Result<(), String> {
        let method = pick(&mut self.rng, &[FAULT, FAULT, EVENT, 77]).unwrap();
        let octets = request(method, RequestId::KERNEL, 0, &[0; 8]);
        if self.rng.below(3) == 0 {
            if let Some(badge) = self.some_session() {
                let sent = Sent {
                    badge,
                    id: [0; 16],
                    deadline: 0,
                    long: false,
                    what: What::Bind { groups: None },
                };
                self.receive(&sent, &octets)?;
            }
            return Ok(());
        }
        let value = pick(&mut self.rng, &[5, 500]).unwrap();
        let badge = Badge::kernel(value).unwrap().0;
        let now = self.now();
        let mut net = self.desk.net.borrow_mut();
        // The caller receives nothing while no reply object is free.
        while net.core.held() > LIMITS.spare_replies {
            net.core.released_held();
        }
        net.shop.thaws = self.rng.below(2) == 0;
        let held = net.core.held();
        let came = net.deliver_raw(badge, &octets, &[]);
        let known = value == 5;
        let right = match came {
            Came::Answer { confirm: None, .. } => known && method == FAULT && net.shop.thaws,
            Came::Answer { .. } => false,
            Came::Nothing => known && method == EVENT,
            Came::Hold { stall } => {
                !(known && method == EVENT)
                    && !(known && method == FAULT && net.shop.thaws)
                    && stall == (held >= LIMITS.spare_replies)
                    && net.core.held() == held + 1
            }
        };
        if self.rng.below(2) == 0 {
            net.core.released_held();
        }
        drop(net);
        self.model.tick(now);
        if right {
            Ok(())
        } else {
            Err(format!(
                "the kernel's message {method} to {value}: {held} held"
            ))
        }
    }

    fn step(&mut self) -> Result<(), String> {
        match self.rng.below(100) {
            0 | 1 if self.slow => self.crowd()?,
            0..28 => self.new_call(),
            28..34 => self.retry(),
            34..42 => self.lie(),
            42..77 => self.deliver()?,
            77..85 => {
                let by = match self.rng.below(8) {
                    0 => 60_001,
                    1 | 2 => self.rng.below(30_000) as u64,
                    3 => 1,
                    _ => self.rng.below(2_000) as u64,
                };
                self.desk.port.pass(by);
            }
            85..87 => {
                // A cancel, called or sent: the server answers both.
                if let Some(c) = pick(&mut self.rng, &(0..self.calls.len()).collect::<Vec<_>>()) {
                    let mut sent = self.calls[c].sent.clone();
                    sent.what = What::Cancel;
                    sent.long = false;
                    let octets = common::encoded(|w| {
                        Cancel {
                            info: Info::NONE,
                            method: 1,
                            id: RequestId(sent.id),
                        }
                        .encode(w)
                    });
                    self.receive(&sent, &octets.unwrap())?;
                }
            }
            87..92 => self.feed(),
            92..96 => self.fault()?,
            96 | 97 => {
                // One that was used, or that is too old to use.
                if let Some((t, birth)) = pick(&mut self.rng, &self.tokens) {
                    self.confirm(t, birth)?;
                }
            }
            98 if self.rng.below(3) == 0 => {
                let n = self.rng.below(3);
                self.end(n);
            }
            _ => self.withdraw(),
        }
        for how in self.model.took_back() {
            self.saw(how);
        }
        self.balance()
    }

    /// Many sessions want long answers, for a few loans' time.
    fn crowd(&mut self) -> Result<(), String> {
        for _ in 0..4 {
            for _ in 0..6 {
                let Some(badge) = self.some_session() else {
                    return Ok(());
                };
                self.ids += 1;
                let mut id = [0x44; 16];
                id[8..].copy_from_slice(&self.ids.to_be_bytes());
                let sent = Sent {
                    badge,
                    id,
                    deadline: 0,
                    long: false,
                    what: What::Counter {
                        method: method::VIEW,
                        ask: Ask {
                            how: how::REPLY,
                            n: 1_000,
                            caps: 0,
                        },
                        arg: None,
                    },
                };
                self.receive(&sent, &octets(&sent))?;
            }
            self.saw("crowd");
            self.desk.port.pass(30_000 + 1);
        }
        Ok(())
    }

    /// The spawner ends a grant's sessions, with a call to the minter.
    fn end(&mut self, n: usize) {
        self.saw("end_sessions");
        self.model.tick(self.now());
        self.desk.end_sessions(n as u32);
        self.model.ended(self.grants[n]);
        // The kernel cancels what waits on its badges, or it had left the
        // queue already.
        if self.rng.below(2) == 0 {
            let net = self.desk.net.borrow();
            let (kept, gone) = std::mem::take(&mut self.queue)
                .into_iter()
                .partition(|w| net.core.knows(self.calls[w.call].sent.badge));
            self.queue = kept;
            let gone: VecDeque<Waiting> = gone;
            for w in gone {
                self.calls[w.call].queued = false;
            }
        }
    }

    /// What the server holds is what the model says, account by account.
    fn balance(&self) -> Result<(), String> {
        let now = self.now();
        let net = self.desk.net.borrow();
        let reg = net.core.registry();
        for a in 1..self.model.accounts() {
            let p = reg.payer_of(reg.grant_of(a as u32 - 1).unwrap());
            let (least, most) = (
                self.model.holds(a, now, false),
                self.model.holds(a, now, true),
            );
            for (k, least, most) in [
                (Kind::Badge, least.badges, most.badges),
                (Kind::Held, least.held, most.held),
                (Kind::Stream, least.streams, most.streams),
                (Kind::Cell, least.cells, most.cells),
                (Kind::Mark, least.marks, most.marks),
                (Kind::FarCell, least.far_cells, most.far_cells),
                (Kind::FarMark, least.far_marks, most.far_marks),
            ] {
                let held = u32::from(reg.accounts.held(p, k));
                if !(least..=most).contains(&held) {
                    return Err(format!("account {a}: {held} {k:?}, not {least} to {most}"));
                }
            }
        }
        // Whose badge is another node's, and which one's.
        for b in &self.sessions {
            let has = reg.session_on(Badge(*b)).map(|(_, s)| (s.remote, s.peer));
            let want = self.model.away(*b);
            if has != want {
                return Err(format!("badge {b:x} is {has:?}, not {want:?}"));
            }
        }
        let (least, most) = self.model.slots(now);
        let slots = self.desk.port.slots() - self.start;
        if !(least..=most).contains(&slots) {
            return Err(format!("{slots} slots, not {least} to {most}"));
        }
        if !net.core.cache().free_cells_are_zero() {
            return Err("a free cell keeps an answer".into());
        }
        if net.core.held() > LIMITS.spare_replies + 1 {
            return Err(format!("{} reply objects held", net.core.held()));
        }
        Ok(())
    }

    /// Everything ends, and nothing is left.
    fn finish(&mut self) -> Result<(), String> {
        for n in 0..3 {
            self.end(n);
            self.balance()?;
        }
        let net = self.desk.net.borrow();
        if !net.core.cache().is_empty() || !net.core.streams().is_empty() {
            return Err("something outlived its session".into());
        }
        if self.desk.port.slots() != self.start {
            return Err(format!("{} slots", self.desk.port.slots()));
        }
        if !net.shop.feeds.is_empty() {
            return Err("a stream's source wasn't told".into());
        }
        Ok(())
    }
}

/// A message's octets.
fn octets(s: &Sent) -> Vec<u8> {
    let of = |r: ProtocolRequest| {
        let body = common::encoded(|w| r.encode(w)).unwrap();
        request(r.method().number(), RequestId(s.id), s.deadline, &body)
    };
    match s.what {
        What::Counter { method, ask, .. } => {
            request(method, RequestId(s.id), s.deadline, &body(method, &ask))
        }
        What::Bind { groups } => request(1, RequestId(s.id), s.deadline, &bind_body(groups)),
        What::Dup => of(ProtocolRequest::SessionDup),
        What::Close => of(ProtocolRequest::SessionClose),
        What::Exported { peer } => of(ProtocolRequest::SessionExported { peer }),
        What::StreamClose { stream } => of(ProtocolRequest::StreamClose { stream }),
        What::StreamReady { stream } => of(ProtocolRequest::StreamReady { stream }),
        What::Next {
            stream,
            after,
            credit,
        } => of(ProtocolRequest::StreamNext {
            stream,
            after,
            max_items: credit,
        }),
        What::Cancel => unreachable!("it has no body"),
    }
}

#[test]
fn a_server_does_what_the_model_says() {
    let mut seen = BTreeMap::new();
    for run in 0..runs(1_200) {
        let few = |total, max| Table {
            total,
            floor: 1,
            max,
        };
        // None to share, and then more than one account may have.
        let few = [None, Some(few(3, 1)), None, Some(few(6, 2))][run as usize % 4];
        // Half of the servers have no network server among their clients.
        let far = [0, 0b001, 0, 0b110][run as usize / 4 % 4];
        let mut w = World::new(seeded(run), few, far);
        for step in 0..STEPS {
            if let Err(e) = w.step() {
                panic!("run {run}, step {step}: {e}");
            }
        }
        if let Err(e) = w.finish() {
            panic!("run {run}, at the end: {e}");
        }
        for (k, n) in w.seen {
            *seen.entry(k).or_insert(0) += n;
        }
    }
    // The runs reach what they are for.
    for what in [
        "retry",
        "lie",
        "withdrawn",
        "method_not_granted",
        "no_such_object",
        "lost",
        "replayed",
        "confirmed",
        "item",
        "end",
        "end_sessions",
        "own",
        "internal",
        "overloaded",
        "request_id_conflict",
        "resource_limit",
        "capability_rights",
        "session_ended",
        "no_such_stream",
        "malformed",
        "unheard-ended",
        "unheard-expired",
        "unheard-closed",
        "lent",
        "no buffer",
        "a buffer is lost",
        "crowd",
        "local_only",
        "exported",
        "a peer is believed",
    ] {
        let n = seen.get(what).copied().unwrap_or(0);
        assert!(n >= 30, "{what}: only {n}: {seen:?}");
    }
}

// ---- The client's runtime ---------------------------------------------------

/// A client process, with one channel and one more session to share.
struct Client {
    chan: Chan,
    spare: Cap,
    grant: Cap,
    number: u32,
    ids: Ids,
}

fn client(desk: &mut Desk, grant: Cap, number: u32, ids: Ids) -> Client {
    let mut p = desk.process(&ids, grant);
    let own = bind_on(&mut p, 1).unwrap();
    let spare = bind_on(&mut p, 1).unwrap();
    let chan = Chan::new(Line::new(&desk.net, &ids), own, 1, T);
    Client {
        chan,
        spare,
        grant,
        number,
        ids,
    }
}

/// The closes that a channel sent. Everything else that it sent is forgotten.
fn closes_of(chan: &mut Chan) -> impl Iterator<Item = Shipped> {
    let all = std::mem::take(&mut chan.transport().shipped).into_iter();
    all.filter(|s| s.method == ProtocolMethod::SessionClose.number())
}

/// Six clients of three grants, whose calls meet every fault, over the
/// server's runtime. What a call says is so: refused or unreachable ran
/// nothing, an answer ran once, and nothing ran twice.
#[test]
fn clients_run_nothing_twice() {
    const METHODS: [u16; 7] = [
        method::RUN,
        method::PEEK,
        method::NOTE,
        method::TAKE,
        method::GIVE,
        method::OPEN,
        method::BIG,
    ];
    let mut ended = BTreeMap::new();
    for run in 0..runs(200) {
        let mut rng = seeded(run ^ 0x5EED);
        let mut desk = Desk::new(LIMITS);
        let port = desk.port.clone();
        let grants: Vec<Cap> = (0..3).map(|n| desk.grant(n, None)).collect();
        let start = port.slots();
        let own_caps = port.client_slots();
        let object = port.object(MEMORY, Rights::READ, false);
        let mut clients: Vec<Client> = (0..6u32)
            .map(|n| {
                let ids = Ids::new(n as u8 + 1);
                client(&mut desk, grants[n as usize % 3], n % 3, ids)
            })
            .collect();
        let mut closes: Vec<Shipped> = Vec::new();
        for step in 0..60 {
            let at = |why: &str| format!("run {run}, step {step}: {why}");
            let i = rng.below(6);
            let c = &mut clients[i];
            for _ in 0..rng.below(4) {
                let f = match rng.below(12) {
                    0 => Fault::TimeOutBefore,
                    1 => Fault::CancelBefore,
                    2 => Fault::TimeOutAfter,
                    3 => Fault::CancelAfter,
                    4 => Fault::Exit,
                    5 => Fault::DropCaps,
                    6 => Fault::Unconfirmed,
                    _ => Fault::Deliver,
                };
                c.chan.transport().faults.push_back(f);
            }
            let m = pick(&mut rng, &METHODS).unwrap();
            let ask = Ask {
                how: pick(&mut rng, &[0, 0, 0, 1, 2, 3]).unwrap(),
                n: rng.below(4) as u32,
                caps: 0,
            };
            let args = [CapArg::Share(&c.spare), CapArg::Share(&object)];
            let args = if m == method::TAKE {
                &args[..rng.below(3)]
            } else {
                &[]
            };
            let now = port.now();
            let d = match rng.below(3) {
                0 => Deadline::Inherit,
                1 => Deadline::At(now + 1 + rng.below(4_000) as u64),
                _ => Deadline::At(now + 100_000),
            };
            let mut opts = CallOptions::new(d);
            let badge = port.badge(*c.chan.session());
            closes.extend(closes_of(&mut c.chan));
            // Up to three times by hand.
            for _ in 0..3 {
                let got = call(&mut c.chan, m, &opts, ask, args);
                let shipped = &c.chan.transport().shipped;
                let sends: Vec<_> = shipped.iter().filter(|s| s.method == m).collect();
                let id = sends.last().map(|s| s.id.0);
                assert!(
                    sends.iter().all(|s| Some(s.id.0) == id),
                    "{}",
                    at("two IDs")
                );
                let ran = match (badge, id) {
                    (Some(b), Some(id)) => desk.net.borrow().shop.ran(b.0, id),
                    _ => 0,
                };
                assert!(ran <= 1 || m == method::PEEK, "{}", at("it ran twice"));
                match got {
                    Ok(g) => {
                        assert!(
                            ran >= 1 || m == method::NOTE,
                            "{}",
                            at("an answer from nowhere")
                        );
                        for x in g.caps {
                            // A session is closed, and anything else goes.
                            match port.badge(x) {
                                Some(_) => c.chan.close(x),
                                None => c.chan.delete(x),
                            }
                        }
                        *ended.entry("answered").or_insert(0) += 1;
                        break;
                    }
                    Err(e) => {
                        *ended.entry(e.name).or_insert(0) += 1;
                        match e.outcome {
                            Outcome::Refused | Outcome::Unreachable => {
                                assert_eq!(ran, 0, "{}", at("it says that nothing ran"));
                            }
                            Outcome::Failed => {
                                assert!(ran >= 1 || m == method::NOTE, "{}", at("it says it ran"));
                            }
                            _ => {}
                        }
                        let Some(sent) = e.sent else {
                            break;
                        };
                        // The process goes on, and may be named anew.
                        if rng.below(4) == 0 {
                            c.ids.rename(0x40 + rng.below(0x40) as u8);
                        }
                        opts = CallOptions::again(sent);
                        port.pass(rng.below(500) as u64);
                    }
                }
            }
            port.pass(rng.below(10_000) as u64);
            // A client dies, and another has its grant.
            if rng.below(25) == 0 {
                let c = clients.remove(i);
                let twin = clients.iter().position(|x| x.number == c.number);
                let twin = clients.remove(twin.unwrap());
                desk.end_sessions(c.number);
                for dead in [c, twin] {
                    let Client {
                        chan,
                        spare,
                        grant,
                        number,
                        ids,
                    } = dead;
                    let own = *chan.session();
                    drop(chan);
                    for c in [own, spare] {
                        port.client_delete_any(c);
                    }
                    clients.push(client(&mut desk, grant, number, ids));
                }
            }
        }
        for c in clients {
            let own = *c.chan.session();
            drop(c.chan);
            for c in [own, c.spare] {
                port.client_delete_any(c);
            }
        }
        for n in 0..3 {
            desk.end_sessions(n);
        }
        // A close is sent twice at most, each time within the time of its
        // operation's closes.
        let mut tries = BTreeMap::new();
        for s in &closes {
            assert_eq!(s.limit, Some(s.deadline), "run {run}: a close's own");
            *tries.entry(s.on).or_insert(0) += 1;
        }
        assert!(tries.values().all(|n| *n <= 2), "run {run}: {tries:?}");
        *ended.entry("closed again").or_insert(0) += tries.values().filter(|n| **n == 2).count();
        port.client_delete(object);
        assert_eq!(port.slots(), start, "run {run}: the server's slots");
        assert_eq!(
            port.client_slots(),
            own_caps,
            "run {run}: the clients' slots"
        );
    }
    for what in [
        "answered",
        "own",
        "internal",
        "deadline_passed",
        "canceled",
        "malformed",
        "resource_limit",
        "overloaded",
        "closed again",
    ] {
        let n = ended.get(what).copied().unwrap_or(0);
        assert!(n >= 10, "{what}: only {n}: {ended:?}");
    }
}
