// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Seeded runs of both ends over the fake kernel (ADR 0071; ADR 0068, rule
//! 11): three clients that call, send, lose their answers, are canceled,
//! close and die, against a real server that calls another. No request runs
//! twice, what a call says of itself is so, and at the end every slot of
//! every process is back. Bodies are short and long, both ways, and so are a
//! stream's items.
//!
//! The same against a passive server, which has no long messages: its callers
//! leave at any point of their requests, some before its first instruction,
//! and several wait at once.
//!
//! Then a fixed run of long messages, with a fault at every operation that
//! either side makes.
//!
//! `KSCHED_RUNS_SCALE` multiplies the runs, as for the other seeded tests.

#[path = "common/desk.rs"]
mod desk;

use std::{cell::Cell, collections::BTreeMap};

use aspis_call::{
    accounts::Kind, header::RequestId, limits::Table, stream::StreamEntry, testing::net::request,
};
use aspis_rt::slots::CSlot;
use aspis_session::{
    Kernel, Long, Until,
    stream::{Pull, Pulled},
    testing::{Fault, Node, Op, Thread},
};
use desk::{
    Ask, Client, Desk, GIVE, Is, LEND, LIMITS, LONG_MAX, Loop, NOTE, OPEN, PEEK, POUR, PUT, RUN,
    SCAN, SHARES, SHOW, TAKE, VIEW, WATCH, Wide, ask, body, call, how, long, mixed, octets, scan,
    sum,
};
use idl_rt::{
    cap::CapArg,
    channel::{CallOptions, CapOps, Deadline},
    error::{Outcome, RpcError},
};

const STEPS: u32 = 120;
/// One buffer for each account and one to share, so that some are refused.
const FEW: Table = Table {
    total: 5,
    floor: 1,
    max: 2,
};

fn runs(n: u64) -> u64 {
    let scale = std::env::var("KSCHED_RUNS_SCALE").ok();
    n * scale.and_then(|s| s.parse().ok()).unwrap_or(1)
}

struct Rng(u64);

impl Rng {
    fn below(&mut self, n: u64) -> u64 {
        self.0 = self
            .0
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        (self.0 >> 33) % n
    }

    fn pick<T: Copy>(&mut self, all: &[T]) -> T {
        all[self.below(all.len() as u64) as usize]
    }
}

type Handle = Wide;

/// A stream that a client opened, on the session of this badge.
#[derive(Clone, Copy)]
struct Open {
    badge: u64,
    stream: u32,
    after: u64,
    long: bool,
}

struct Peer {
    client: Client,
    account: usize,
    /// What long messages need. A session has it for one call.
    long: Option<Long<'static, Thread>>,
    /// Sessions with the server, and with the other one that it gave.
    mine: Vec<Handle>,
    theirs: Vec<Handle>,
    streams: Vec<Open>,
}

struct World {
    rng: Rng,
    node: Node,
    desk: Desk,
    other: Desk,
    peers: Vec<Peer>,
    seen: BTreeMap<&'static str, u64>,
    raw: u64,
    passive: bool,
}

fn count(seen: &mut BTreeMap<&'static str, u64>, what: &'static str) {
    *seen.entry(what).or_default() += 1;
}

impl World {
    fn new(run: u64) -> World {
        World::make(run, false)
    }

    fn make(run: u64, passive: bool) -> World {
        let mut rng = Rng((run + 1).wrapping_mul(0x9E37_79B9_7F4A_7C15));
        let node = Node::new();
        let mut how = || rng.pick(&[Loop::Run, Loop::Turn]);
        let (mut desk, other) = if passive {
            (Desk::new(&node, Loop::Passive), Desk::new(&node, how()))
        } else {
            (Desk::wide(&node, how(), FEW), Desk::new(&node, how()))
        };
        desk.shares(&other);
        let peers = (0..3).map(|n| {
            let mut client = Client::new(&node, n);
            Peer {
                long: Some(client.long(30)),
                client,
                account: n,
                mine: Vec::new(),
                theirs: Vec::new(),
                streams: Vec::new(),
            }
        });
        World {
            rng,
            node: node.clone(),
            desk,
            other,
            peers: peers.collect(),
            seen: BTreeMap::new(),
            raw: 0,
            passive,
        }
    }

    /// Several calls wait at a passive server at once. Some of their callers
    /// leave as soon as the kernel has delivered the call, or while its
    /// method runs. Then those send the same request again. An answer that
    /// arrived is forgotten, whoever else left meanwhile, and one that didn't
    /// is there still.
    fn crowd(&mut self, i: usize, at: &str) {
        let (rng, p) = (&mut self.rng, &mut self.peers[i]);
        let k = p.client.k.clone();
        let on = *p.mine[rng.below(p.mine.len() as u64) as usize].cap();
        if k.holds(on).is_none() {
            return;
        }
        // What is left of an earlier step's.
        k.no_faults();
        let shop = &self.desk.shop;
        let takes = std::mem::replace(&mut shop.borrow_mut().takes, 10);
        let kept = self.desk.remembers().0;
        // As many as a badge may keep answers for, or none is refused here.
        let mut all = Vec::new();
        for _ in 0..1 + rng.below(3) {
            self.raw += 1;
            let mut id = [0xEE; 16];
            id[8..].copy_from_slice(&self.raw.to_be_bytes());
            let octets = request(RUN, RequestId(id), 0, &body(ask(0), &[]));
            let posted = k.post(on, &octets);
            let to = k.clone();
            match rng.below(4) {
                0 => {
                    let hook = move || to.leave(posted);
                    self.desk.k.on_arrival(hook);
                }
                1 => {
                    self.desk.k.on_arrival(|| {});
                    let in_it = self.node.now() + 1 + 10 * all.len() as u64;
                    self.node.at(in_it, move || to.leave(posted));
                }
                _ => self.desk.k.on_arrival(|| {}),
            }
            all.push((octets, posted));
        }
        // It serves them all, and then this one.
        let slots = [101, 102, 103].map(|i| k.slot(i));
        let push = |octets: &[u8]| {
            let r = k.call(on, octets, &[None; 3], &slots, Some(k.now() + 500));
            r.unwrap_or_else(|e| panic!("{at}: {e:?}"))
        };
        self.raw += 1;
        let mut id = [0xEE; 16];
        id[8..].copy_from_slice(&self.raw.to_be_bytes());
        push(&request(PEEK, RequestId(id), 0, &body(ask(0), &[])));
        let left = all
            .iter()
            .filter(|(_, p)| matches!(k.ended(*p), Some(None)));
        let most = kept + left.count();
        assert!(self.desk.remembers().0 <= most, "{at}: an answer is kept");
        for (octets, posted) in all {
            let ended = k.ended(posted);
            let ended = ended.unwrap_or_else(|| panic!("{at}: a call that waits"));
            count(
                &mut self.seen,
                if ended.is_some() { "posted" } else { "left" },
            );
            if ended.is_none() {
                // Shop checks that it doesn't run twice.
                push(&octets);
            }
        }
        shop.borrow_mut().takes = takes;
    }

    /// Something else of the peer's: another badge, a stream, or an end.
    fn other_step(&mut self, i: usize) {
        let (rng, p) = (&mut self.rng, &mut self.peers[i]);
        if p.mine.is_empty() {
            let mut server = self.desk.server.borrow_mut();
            let accounts = &server.split().0.registry().accounts;
            let held = accounts.held(self.desk.accounts[p.account], Kind::Badge);
            drop(server);
            if held < LIMITS.badges.max {
                let cap = p.client.cap(&self.desk, p.account);
                p.mine.push(p.client.open_with(cap));
            }
            return;
        }
        let at = rng.below(p.mine.len() as u64) as usize;
        match rng.below(8) {
            0 | 1 => {
                count(&mut self.seen, "close");
                drop(p.mine.remove(at));
            }
            2 => {
                let cap = *p.mine[at].cap();
                let d = Deadline::At(self.node.now() + 2_000);
                if let Ok(c) = p.mine[at].dup(&cap, d) {
                    count(&mut self.seen, "dup");
                    p.mine.push(p.client.open_with(c));
                }
            }
            3 | 4 => self.stream_step(i),
            5 => self.push(),
            6 => {
                // A message of its own making, with an ID that no process
                // of the protocol's has.
                self.raw += 1;
                let mut id = [0xEE; 16];
                id[8..].copy_from_slice(&self.raw.to_be_bytes());
                let m = rng.pick(&[RUN, NOTE, GIVE, 99, 0xFF08, 0]);
                let mut octets = request(m, RequestId(id), 0, &body(ask(1), &[]));
                if rng.below(2) == 0 {
                    let at = rng.below(octets.len() as u64) as usize;
                    octets[at] ^= 1 << rng.below(8);
                }
                let k = &p.client.k;
                let slots = [101, 102, 103].map(|i| k.slot(i));
                let on = *p.mine[at].cap();
                count(&mut self.seen, "raw");
                let caps = [None, None, Some(p.client.memory)];
                match rng.below(3) {
                    0 => k.nb_send(on, &octets),
                    1 => drop(k.send(on, &octets, &caps, Some(k.now() + 9))),
                    _ => drop(k.call(on, &octets, &caps, &slots, Some(k.now() + 9))),
                }
                slots.iter().for_each(|s| assert!(k.delete(*s)));
            }
            // Its process dies, for all that the server's program knows.
            _ if rng.below(4) == 0 => {
                count(&mut self.seen, "dead");
                self.desk.end(p.account);
                p.mine.clear();
                p.streams.clear();
            }
            _ => {}
        }
    }

    /// Something with the newest of the peer's streams, if its session is
    /// there still.
    fn stream_step(&mut self, i: usize) {
        let (rng, p) = (&mut self.rng, &mut self.peers[i]);
        let badge = |s: &Handle| p.client.k.holds(*s.cap()).map(|h| h.badge);
        let Some(o) = p.streams.last_mut() else {
            return;
        };
        if rng.below(3) == 0 {
            // The others take what buffers they can. None can read its answer.
            let others = p.mine.iter_mut().filter(|s| badge(s) != Some(o.badge));
            for s in others {
                let soon = CallOptions::new(Deadline::At(self.node.now() + 20));
                let _ = long(s, SHOW, &soon, &2_000_u32.to_be_bytes());
            }
        }
        let Some(s) = p.mine.iter_mut().find(|s| badge(s) == Some(o.badge)) else {
            p.streams.pop();
            return;
        };
        match rng.below(6) {
            0 => s.stream_close(o.stream),
            1 => {
                let d = Deadline::At(self.node.now() + 2_000);
                if let Ok(ec) = s.stream_ready(o.stream, d) {
                    count(&mut self.seen, "ready");
                    assert!(desk::is_eventcount(&p.client.k, ec));
                    s.delete(ec);
                }
            }
            _ => {
                let d = Deadline::At(self.node.now() + rng.pick(&[20, 2_000]));
                // An error leaves the position, and so the stream.
                if rng.below(4) != 0 {
                    s.set_long(p.long.take());
                }
                for _ in 0..rng.below(2) {
                    p.client.k.fault([rng.pick(&Fault::ALL)]);
                }
                match s.stream_next(o.stream, o.after, 3, d) {
                    Ok(aspis_call::client::Pull::Batch(b)) => {
                        count(&mut self.seen, "pull");
                        for e in b.iter() {
                            assert_eq!(e.position(), o.after + 1, "an item is lost");
                            o.after += 1;
                            let StreamEntry::Item { position, item } = e else {
                                panic!("{e:?}");
                            };
                            if o.long {
                                count(&mut self.seen, "long item");
                                assert_eq!(item, desk::item(position));
                            }
                        }
                    }
                    Err(e) if matches!(e.error, RpcError::Overloaded(_)) => {
                        count(&mut self.seen, "no buffer for an item");
                    }
                    _ => {}
                }
                p.long = p.long.take().or(s.set_long(None));
            }
        }
    }

    fn push(&self) {
        let mut shop = self.desk.shop.borrow_mut();
        let feeds: Vec<u64> = shop.feeds.keys().copied().collect();
        feeds.into_iter().for_each(|f| shop.push(f));
    }

    /// A call with bodies of any length, to the server that takes them.
    fn long_step(&mut self, i: usize, at: &str) {
        let (rng, p) = (&mut self.rng, &mut self.peers[i]);
        let k = p.client.k.clone();
        let n = rng.below(p.mine.len() as u64) as usize;
        let s = &mut p.mine[n];
        let badge = k.holds(*s.cap()).map(|h| h.badge);
        let m = rng.pick(&[PUT, PUT, VIEW, SHOW, SHOW, POUR, SCAN]);
        let len = match rng.below(3) {
            0 => rng.below(900),
            1 => 900 + rng.below(100),
            _ => rng.below(LONG_MAX as u64 + 1),
        } as usize;
        let body = match m {
            SHOW => (len as u32).to_be_bytes().to_vec(),
            SCAN => Vec::new(),
            _ => octets(rng.below(200) as u32, len),
        };
        // Without its memory now and then, and with faults in any of the
        // operations of either side, but for a deletion, which loses its slot.
        if rng.below(8) != 0 {
            s.set_long(p.long.take());
        }
        for _ in 0..rng.below(4) {
            let f = rng.pick(&Fault::ALL);
            k.fault([(rng.below(2) == 0).then_some(f)]);
        }
        for k in [&k, &self.desk.k] {
            if rng.below(4) == 0 {
                let f = rng.pick(&[Fault::Refuse, Fault::Gone]);
                // Not an unmap, or no more would be copied in this run.
                let piece = rng.below(8);
                let left = Cell::new(piece);
                hook(k, left, f);
            }
        }
        let mut opts = CallOptions::new(match rng.below(3) {
            0 => Deadline::At(k.now() + 1 + rng.below(100)),
            1 => Deadline::At(k.now() + 80_000),
            _ => Deadline::Inherit,
        });
        for _ in 0..3 {
            k.take_ops();
            let from = self.node.now();
            let before = self.desk.shop.borrow().total;
            let got = long(s, m, &opts, &body);
            let mut ids = k.take_ops().into_iter().filter_map(|op| match op {
                Op::Call(x) | Op::Send(x) if x.octets.len() > 24 && x.method() == m => Some(x.id()),
                _ => None,
            });
            let id = ids.next();
            assert!(ids.all(|x| Some(x) == id), "{at}: two IDs");
            let shop = self.desk.shop.borrow();
            let ran = badge.zip(id).and_then(|key| shop.runs.get(&key).copied());
            let ran = ran.unwrap_or(0);
            assert!(ran <= 1 || matches!(m, VIEW | SHOW | SCAN), "{at}: twice");
            if shop.total > before {
                assert_eq!(shop.bodies.last(), Some(&body), "{at}: another body");
            }
            let total = shop.total;
            drop(shop);
            match got {
                Ok(got) => {
                    count(&mut self.seen, if len > 952 { "long" } else { "short" });
                    assert!(m != POUR || len <= 944, "{at}: a long one-way request");
                    assert!(ran >= 1 || m == POUR, "{at}: an answer from nowhere");
                    match m {
                        PUT => assert_eq!(got[4..], sum(&body).to_be_bytes(), "{at}"),
                        VIEW => assert_eq!(got, mixed(&body), "{at}"),
                        SHOW => assert_eq!(got, octets(total, len), "{at}"),
                        SCAN => p.streams.extend(badge.map(|badge| Open {
                            badge,
                            stream: u32::from_be_bytes(got[..4].try_into().unwrap()),
                            after: 0,
                            long: true,
                        })),
                        _ => assert_eq!(got, [], "{at}"),
                    }
                    break;
                }
                Err(e) => {
                    count(&mut self.seen, e.name);
                    if self.node.now() > from {
                        count(&mut self.seen, "it waited");
                    }
                    match e.outcome {
                        Outcome::Refused | Outcome::Unreachable => {
                            assert_eq!(ran, 0, "{at}: {} says that nothing ran", e.name);
                        }
                        Outcome::Failed => assert!(ran >= 1, "{at}: {} says it ran", e.name),
                        _ => {}
                    }
                    let Some(sent) = e.sent else {
                        break;
                    };
                    opts = CallOptions::again(sent);
                    self.node.pass(rng.below(300));
                }
            }
        }
        p.long = p.long.take().or(s.set_long(None));
    }

    fn call_step(&mut self, i: usize, at: &str) {
        let (rng, p) = (&mut self.rng, &mut self.peers[i]);
        let k = p.client.k.clone();
        let to_other = !p.theirs.is_empty() && rng.below(6) == 0;
        let (shop, all) = if to_other {
            (&self.other.shop, &mut p.theirs)
        } else {
            (&self.desk.shop, &mut p.mine)
        };
        if all.is_empty() {
            return;
        }
        let n = rng.below(all.len() as u64) as usize;
        // Another session to share: the kernel gives the server its badge.
        let shared: Option<CSlot> = all.get(n + 1).map(|s| *s.cap());
        let s = &mut all[n];
        let badge = k.holds(*s.cap()).map(|h| h.badge);
        let m = rng.pick(&[RUN, RUN, PEEK, NOTE, TAKE, GIVE, GIVE, LEND, OPEN, WATCH]);
        let a = Ask {
            how: rng.pick(&[0, 0, 0, 0, how::REFUSE, how::FAIL, how::ABANDON]),
            n: rng.below(8) as u32,
        };
        let mut args = Vec::new();
        if matches!(m, TAKE | NOTE) {
            for _ in 0..rng.below(3) {
                args.push((Is::Object, CapArg::Share(&p.client.memory)));
            }
            if let Some(c) = &shared
                && rng.below(3) == 0
            {
                args.insert(0, (Is::Own, CapArg::Share(c)));
            }
        }
        for _ in 0..rng.below(4) {
            let f = rng.pick(&Fault::ALL);
            k.fault([(rng.below(2) == 0).then_some(f)]);
        }
        // The server's own calls go wrong too. A passive one makes none.
        if rng.below(8) == 0 && !self.passive {
            self.desk.k.fault([rng.pick(&Fault::ALL)]);
        }
        let mut opts = CallOptions::new(match rng.below(3) {
            0 => Deadline::At(k.now() + 1 + rng.below(2_500)),
            1 => Deadline::At(k.now() + 80_000),
            // The server always answers one, if the kernel lets it.
            _ => Deadline::Inherit,
        });
        for _ in 0..3 {
            k.take_ops();
            let got = call(s, m, &opts, a, &args);
            let mut ids = k.take_ops().into_iter().filter_map(|op| match op {
                Op::Call(x) | Op::Send(x) if x.octets.len() > 24 && x.method() == m => Some(x.id()),
                _ => None,
            });
            let id = ids.next();
            assert!(ids.all(|x| Some(x) == id), "{at}: two IDs");
            let ran = badge
                .zip(id)
                .map(|key| shop.borrow().runs.get(&key).copied());
            let ran = ran.flatten().unwrap_or(0);
            assert!(
                ran <= 1 || matches!(m, PEEK | LEND | WATCH),
                "{at}: it ran twice"
            );
            match got {
                Ok(g) => {
                    assert!(ran >= 1 || m == NOTE, "{at}: an answer from nowhere");
                    count(&mut self.seen, "answered");
                    if let (Some(o), Some(badge), false) = (g.stream, badge, to_other) {
                        p.streams.push(Open {
                            badge,
                            stream: o.stream,
                            after: 0,
                            long: false,
                        });
                    }
                    for c in g.caps {
                        if !p.client.is_session(c) {
                            p.client.delete(c);
                        } else if (m == OPEN) != to_other {
                            p.mine.push(p.client.open_with(c));
                        } else {
                            p.theirs.push(p.client.open_with(c));
                        }
                    }
                    return;
                }
                Err(e) => {
                    count(&mut self.seen, e.name);
                    match e.outcome {
                        Outcome::Refused | Outcome::Unreachable => {
                            assert_eq!(ran, 0, "{at}: {} says that nothing ran", e.name);
                        }
                        Outcome::Failed => assert!(ran >= 1, "{at}: {} says it ran", e.name),
                        _ => {}
                    }
                    let Some(sent) = e.sent else {
                        return;
                    };
                    opts = CallOptions::again(sent);
                    self.node.pass(rng.below(300));
                }
            }
        }
    }

    /// Everything ends, and nothing is left anywhere.
    fn end(self, at: &str) {
        for p in self.peers {
            drop((p.mine, p.theirs, p.long));
            p.client.check();
        }
        // No capability was dropped on its way, for want of an empty slot.
        assert_eq!(self.node.lost(), 0, "{at}");
        for desk in [&self.desk, &self.other] {
            // The other's last session is the one that the desk shares, whose
            // capability goes with it.
            for a in 0..3 {
                desk.end(a);
            }
            assert_eq!(desk.remembers(), (0, 0), "{at}");
            assert!(desk.shop.borrow().feeds.is_empty(), "{at}");
            assert_eq!(*desk.seen.borrow(), [], "{at}: a server stopped");
            desk.check();
        }
        // A server that serves is its node's, and so this never goes.
        self.node.end();
    }
}

/// Has the map or the read after `left` more fail.
fn hook(k: &Thread, left: Cell<u64>, f: Fault) {
    let to = k.clone();
    let which: fn(&Op) -> bool = |op| matches!(op, Op::Map { .. } | Op::ReadMemory(_));
    k.before(which, move || match left.get() {
        0 => Some(f),
        n => {
            hook(&to, Cell::new(n - 1), f);
            None
        }
    });
}

#[test]
fn clients_and_a_server_over_the_kernel() {
    let mut seen = BTreeMap::new();
    for run in 0..runs(200) {
        let mut w = World::new(run);
        for step in 0..STEPS {
            let i = w.rng.below(3) as usize;
            let at = format!("run {run}, step {step}");
            if w.rng.below(3) == 0 || w.peers[i].mine.is_empty() {
                w.other_step(i);
            } else if w.rng.below(3) == 0 {
                // At one time, or nobody would ever want for a buffer.
                for _ in 0..1 + w.rng.below(6) {
                    w.long_step(i, &at);
                    w.push();
                    w.stream_step(i);
                    if w.peers[i].mine.is_empty() {
                        break;
                    }
                }
            } else {
                w.call_step(i, &at);
            }
            // Now and then for longer than an answer is kept.
            let most = w.rng.pick(&[10, 200, 200, 2_000, 70_000]);
            let by = w.rng.below(most);
            w.node.pass(by);
        }
        for (what, n) in &w.seen {
            *seen.entry(*what).or_insert(0) += n;
        }
        w.end(&format!("run {run}"));
    }
    println!("{seen:?}");
    for what in [
        "answered",
        "own",
        "canceled",
        "deadline_passed",
        "indeterminate",
        "malformed",
        "resource_limit",
        "session_ended",
        "internal",
        "close",
        "dup",
        "ready",
        "pull",
        "raw",
        "dead",
        "long",
        "short",
        "long item",
        "no buffer for an item",
        "too_large",
        "overloaded",
    ] {
        assert!(seen.get(what).is_some_and(|n| *n > 5), "{what}: {seen:?}");
    }
}

#[test]
fn clients_and_a_passive_server() {
    let mut seen = BTreeMap::new();
    for run in 0..runs(200) {
        let mut w = World::make(run, true);
        // The server's one send, which must not go wrong here.
        w.other_step(0);
        w.crowd(0, "the start");
        for step in 0..STEPS {
            let i = w.rng.below(3) as usize;
            let at = format!("run {run}, step {step}");
            if w.rng.below(3) == 0 || w.peers[i].mine.is_empty() {
                w.other_step(i);
            } else if w.rng.below(4) == 0 {
                w.crowd(i, &at);
            } else {
                w.call_step(i, &at);
            }
            let most = w.rng.pick(&[10, 200, 200, 2_000, 70_000]);
            let by = w.rng.below(most);
            w.node.pass(by);
        }
        let ops = w.desk.did();
        assert!(!ops.contains(&"reply"), "run {run}: a plain reply");
        assert!(!ops.contains(&"call"), "run {run}: a call");
        assert_eq!(w.desk.starts.borrow().len(), 1, "run {run}");
        for (what, n) in &w.seen {
            *seen.entry(*what).or_insert(0) += n;
        }
        w.end(&format!("run {run}"));
    }
    println!("{seen:?}");
    for what in [
        "answered",
        "own",
        "canceled",
        "deadline_passed",
        "indeterminate",
        "session_ended",
        "internal",
        "close",
        "dup",
        "pull",
        "raw",
        "dead",
        "posted",
        "left",
    ] {
        assert!(seen.get(what).is_some_and(|n| *n > 5), "{what}: {seen:?}");
    }
}

// ---- A fault at every operation ---------------------------------------------

/// What a run of long messages did, on each side.
struct Did {
    client: Vec<Op>,
    server: Vec<Op>,
}

/// A client's long requests, answers and items, on two sessions, going on
/// after each failure. `fault` is for one operation of the client's or of the
/// server's.
fn everything(fault: Option<(bool, usize, Fault)>) -> Did {
    let node = Node::new();
    let desk = Desk::wide(&node, Loop::Turn, SHARES);
    let mut client = Client::new(&node, 0);
    let mut s = client.wide(&desk, 0, 30);
    let mut other = client.wide(&desk, 0, 31);
    client.k.take_ops();
    desk.k.take_ops();
    if let Some((theirs, n, f)) = fault {
        let k = if theirs { &desk.k } else { &client.k };
        k.fault_at(n, f);
    }
    let ran = |id| {
        let shop = desk.shop.borrow();
        let all = shop.runs.iter().filter(|((_, i), _)| *i == id);
        all.map(|(_, n)| *n).sum::<u32>()
    };
    let body = |n: u32| octets(n, 1_400);
    let whole = |s: &mut Wide, m: u16, send: &[u8]| {
        let mut opts = CallOptions::new(Deadline::At(node.now() + 1_000));
        for _ in 0..3 {
            match long(s, m, &opts, send) {
                Ok(got) => {
                    match m {
                        PUT => assert_eq!(got[4..], sum(send).to_be_bytes()),
                        VIEW => assert_eq!(got, mixed(send)),
                        _ => {}
                    }
                    return true;
                }
                Err(e) => {
                    let Some(sent) = e.sent else {
                        // Nothing left, or the answer was no good or had no
                        // slot.
                        return false;
                    };
                    let n = ran(sent.request_id);
                    match e.outcome {
                        Outcome::Refused | Outcome::Unreachable => assert_eq!(n, 0, "{e:?}"),
                        Outcome::Failed => assert_eq!(n, 1, "{e:?}"),
                        _ => {}
                    }
                    assert!(n <= 1 || m == VIEW);
                    // With its deadline, unless that is over.
                    if node.now() >= sent.deadline.unwrap() {
                        return false;
                    }
                    opts = CallOptions::again(sent);
                }
            }
        }
        false
    };
    let mut good = 0;
    good += u32::from(whole(&mut s, PUT, &body(1)));
    good += u32::from(whole(&mut s, VIEW, &body(2)));
    good += u32::from(whole(&mut other, VIEW, &body(3)));
    good += u32::from(whole(&mut s, POUR, &body(4)[..900]));
    good += u32::from(whole(&mut s, PUT, &body(5)));
    let mut items = 0;
    if let Ok(id) = scan(&mut s, &CallOptions::default()) {
        (0..3).for_each(|_| desk.shop.borrow_mut().push(1));
        let mut p = Pull::new(&mut s, id, 0, 2);
        for _ in 0..6 {
            match p.next(Until::At(node.now() + 200)) {
                Ok(Pulled::Batch(b)) => {
                    for e in b.iter() {
                        items += 1;
                        assert_eq!(e.position(), items, "an item is lost");
                        let StreamEntry::Item { position, item } = e else {
                            panic!("{e:?}");
                        };
                        assert_eq!(item, desk::item(position));
                    }
                }
                Ok(Pulled::End(_)) => break,
                Err(_) => {}
            }
            if items == 3 {
                break;
            }
        }
    }
    // One operation that fails costs one direction at most, and that only
    // when the copier or the buffer went with it.
    match fault {
        None => assert_eq!((good, items), (5, 3)),
        Some(_) => assert!(good >= 1, "{good}, {items}"),
    }
    // The bodies that ran are the ones that were sent, whole.
    let took = desk.shop.borrow().bodies.clone();
    for b in took.iter().filter(|b| !b.is_empty()) {
        let sent = (1..=5).any(|n| *b == body(n)) || *b == body(4)[..900];
        assert!(sent, "a torn body ran");
    }
    drop((s, other));
    let did = Did {
        client: client.k.take_ops(),
        server: desk.k.take_ops(),
    };
    assert_eq!(node.lost(), 0);
    let lost = |k: &[Op], theirs| match fault {
        Some((side, n, _)) => side == theirs && matches!(k.get(n), Some(Op::Unmap)),
        None => false,
    };
    (client.process).check_unmapped(0, lost(&did.client, false).into());
    desk.end(0);
    assert_eq!(*desk.seen.borrow(), []);
    (desk.process).check_unmapped(3, lost(&did.server, true).into());
    node.end();
    did
}

#[test]
fn a_fault_at_every_operation_loses_nothing() {
    let did = everything(None);
    let mut tried = [0; 2];
    for (theirs, ops) in [(false, &did.client), (true, &did.server)] {
        for (n, op) in ops.iter().enumerate() {
            let faults = match op {
                // A deletion that fails loses its slot (tests/space.rs), a
                // badge's release its badge, and a receive or a reply the
                // server (tests/server.rs).
                Op::Delete(_) | Op::CancelSends(_) => continue,
                Op::Recv | Op::Reply { .. } | Op::ReplyRecv { .. } => continue,
                // The test's own.
                Op::Advance(_) => continue,
                // The last ones release badges.
                Op::Revoke(_) if theirs && n + 30 > ops.len() => continue,
                Op::Call(_) | Op::Send(_) => &Fault::ALL[..],
                Op::Map { .. } | Op::ReadMemory(_) => &[Fault::Refuse, Fault::Gone],
                _ => &[Fault::Refuse],
            };
            for f in faults {
                println!(
                    "{}, operation {n}, {op:?}: {f:?}",
                    if theirs { "server" } else { "client" }
                );
                everything(Some((theirs, n, *f)));
                tried[usize::from(theirs)] += 1;
            }
        }
    }
    assert!(tried.iter().all(|n| *n > 30), "{tried:?}");
}
