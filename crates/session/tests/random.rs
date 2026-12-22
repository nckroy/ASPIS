// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Seeded runs of both ends over the fake kernel (ADR 0071; ADR 0068, rule
//! 11): three clients that call, send, lose their answers, are canceled,
//! close and die, against a real server that calls another. No request runs
//! twice, what a call says of itself is so, and at the end every slot of
//! every process is back.
//!
//! `KSCHED_RUNS_SCALE` multiplies the runs, as for the other seeded tests.

#[path = "common/desk.rs"]
mod desk;

use std::collections::BTreeMap;

use aspis_call::{accounts::Kind, header::RequestId, testing::net::request};
use aspis_rt::slots::CSlot;
use aspis_session::{
    Kernel, Session,
    testing::{Fault, Node, Op, Thread},
};
use desk::{
    Ask, Client, Desk, GIVE, Is, LEND, LIMITS, Loop, NOTE, OPEN, PEEK, RUN, TAKE, WATCH, ask, body,
    call, how,
};
use idl_rt::{
    cap::CapArg,
    channel::{CallOptions, CapOps, Deadline},
    error::Outcome,
};

const STEPS: u32 = 120;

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

type Handle = Session<'static, Thread>;

/// A stream that a client opened, on the session of this badge.
#[derive(Clone, Copy)]
struct Open {
    badge: u64,
    stream: u32,
    after: u64,
}

struct Peer {
    client: Client,
    account: usize,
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
}

fn count(seen: &mut BTreeMap<&'static str, u64>, what: &'static str) {
    *seen.entry(what).or_default() += 1;
}

impl World {
    fn new(run: u64) -> World {
        let mut rng = Rng((run + 1).wrapping_mul(0x9E37_79B9_7F4A_7C15));
        let node = Node::new();
        let mut how = || rng.pick(&[Loop::Run, Loop::Turn]);
        let (mut desk, other) = (Desk::new(&node, how()), Desk::new(&node, how()));
        desk.shares(&other);
        let peers = (0..3).map(|n| Peer {
            client: Client::new(&node, n),
            account: n,
            mine: Vec::new(),
            theirs: Vec::new(),
            streams: Vec::new(),
        });
        World {
            rng,
            node: node.clone(),
            desk,
            other,
            peers: peers.collect(),
            seen: BTreeMap::new(),
            raw: 0,
        }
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
                p.mine.push(p.client.session(&self.desk, p.account));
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
                    p.mine.push(p.client.open(c));
                }
            }
            3 | 4 => {
                // The newest, if its session is there still.
                let badge = |s: &Handle| p.client.k.holds(*s.cap()).map(|h| h.badge);
                let Some(o) = p.streams.last_mut() else {
                    return;
                };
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
                        let d = Deadline::At(self.node.now() + 2_000);
                        let got = s.stream_next(o.stream, o.after, 3, d);
                        if let Ok(aspis_call::client::Pull::Batch(b)) = got {
                            count(&mut self.seen, "pull");
                            for e in b.iter() {
                                assert_eq!(e.position(), o.after + 1, "an item is lost");
                                o.after += 1;
                            }
                        }
                    }
                }
            }
            5 => {
                let feeds: Vec<u64> = self.desk.shop.borrow().feeds.keys().copied().collect();
                for f in feeds {
                    self.desk.shop.borrow_mut().push(f);
                }
            }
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
        // The server's own calls go wrong too.
        if rng.below(8) == 0 {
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
                        });
                    }
                    for c in g.caps {
                        if !p.client.is_session(c) {
                            p.client.delete(c);
                        } else if (m == OPEN) != to_other {
                            p.mine.push(p.client.open(c));
                        } else {
                            p.theirs.push(p.client.open(c));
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
            drop((p.mine, p.theirs));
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
    }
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
    ] {
        assert!(seen.get(what).is_some_and(|n| *n > 5), "{what}: {seen:?}");
    }
}
