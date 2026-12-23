// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Two nodes whose programs bind, call, give up and end at random, over a
//! bad network that is cut at some moment, or one of whose network servers
//! is started again (C29).
//!
//! What each client hears is held against what each manager ran:
//!
//! - Nothing ran twice, however often it was sent.
//! - What was only refused or unreachable never ran.
//! - What succeeded, or failed, did run.
//!
//! Sessions go both ways with all of it: a client passes some of its own node's
//! and some of the other's, managers keep them, give them back and close them,
//! and the program that keeps one calls it.
//!
//! And in the end nothing is left: no reply object, capability, export,
//! import, place, badge at a manager, or request ID. The one badge that may be
//! left is that of a client which gave its call up, and so doesn't know that
//! nothing ran. A call to a manager of its own node leaves the same.
//!
//! In every eighth run the clients sometimes wait for up to 65 s, and then ask
//! once more: that is when a call without a deadline has no more time, and when
//! a manager has forgotten one that had more than a minute.
//!
//! 2,000 seeds per change, with a stand-in for TLS. `KSCHED_RUNS_SCALE`
//! multiplies them, as for the other seeded tests. A failure names its seed,
//! and `SEED=879` runs only that one.

mod callers;

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

use aspis_call::testing::fixtures::{COUNTER, ask, how, method::*};
use aspis_rpc::peers::limits::SECOND;
use callers::hub::{HUB, Hub, does};
use callers::nodes::{MS, Rng};
use callers::{Arg, Call, ECHO, Echo, Manager, On, Shared, Shop, Thing, Town, body_of};
use idl_rt::error::Outcome;

const RUNS: u64 = 2_000;
/// The clients of each node. The last of them only calls the echo.
const CLIENTS: u32 = 3;
/// Whoever calls the sessions that a hub keeps.
const PROGRAM: u32 = 100;
/// The hub in each node's list of managers.
const THE_HUB: usize = 2;

fn runs(n: u64) -> u64 {
    let scale = std::env::var("KSCHED_RUNS_SCALE").ok();
    n * scale.and_then(|s| s.parse().ok()).unwrap_or(1)
}

fn one() -> Option<u64> {
    std::env::var("SEED").ok()?.parse().ok()
}

/// What the runs have seen, so that one that never sees anything is noticed.
#[derive(Default, Debug)]
struct Seen {
    calls: AtomicU64,
    replies: AtomicU64,
    failed: AtomicU64,
    refused: AtomicU64,
    unreachable: AtomicU64,
    indeterminate: AtomicU64,
    /// Replies that a manager had kept.
    replayed: AtomicU64,
    binds: AtomicU64,
    repeats: AtomicU64,
    /// Repeats after half a minute, and after a whole one.
    late: AtomicU64,
    latest: AtomicU64,
    long: AtomicU64,
    left: AtomicU64,
    cuts: AtomicU64,
    restarts: AtomicU64,
    ends: AtomicU64,
    /// Calls that passed sessions, and sessions that came: of the other node,
    /// and of one's own.
    passed: AtomicU64,
    came: AtomicU64,
    home: AtomicU64,
    /// Badges that a client lost with its call.
    lost: AtomicU64,
    most_steps: AtomicU64,
}

fn count(n: &AtomicU64) {
    n.fetch_add(1, Ordering::Relaxed);
}

/// One request ID, and each time that it was sent.
struct Asked {
    on: On,
    grant: u32,
    method: u16,
    body: Vec<u8>,
    /// Its session's manager, at the other node.
    of: Of,
    deadline: u64,
    /// When it was first sent.
    first: u64,
    passes: Vec<Thing>,
    sent: Vec<Call>,
    /// Those that were given up.
    left: bool,
    /// How many of `sent` have an answer whose sessions are taken.
    taken: BTreeSet<u32>,
    /// Its client's process or the network server went away.
    over: bool,
}

impl Asked {
    /// It is a bind.
    fn session(&self) -> bool {
        self.method == 1 && self.body.windows(4).any(|w| w == b"\x03far")
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Of {
    Shop,
    Echo,
    Hub,
}

struct Session {
    on: On,
    grant: u32,
    of: Of,
}

struct Run<'a> {
    town: Town,
    rng: Rng,
    shops: Vec<Shared<Shop>>,
    echoes: Vec<Shared<Echo>>,
    hubs: Vec<Shared<Hub>>,
    /// Sessions of its own node that a client has.
    own: Vec<(usize, u32, Thing)>,
    asked: BTreeMap<[u8; 16], Asked>,
    binds: BTreeMap<(usize, u32), On>,
    sessions: Vec<Session>,
    trace: bool,
    seen: &'a Seen,
}

impl Run<'_> {
    fn say(&self, what: std::fmt::Arguments<'_>) {
        if self.trace {
            println!("{:>8} ms: {what}", self.town.now() / MS);
        }
    }

    fn pick(&mut self, n: usize) -> usize {
        self.rng.below(n as u64) as usize
    }

    fn send(&mut self, on: On, grant: u32, of: Of, method: u16, body: Vec<u8>) {
        self.pass(on, grant, of, method, body, Vec::new());
    }

    fn pass(&mut self, on: On, grant: u32, of: Of, method: u16, body: Vec<u8>, passes: Vec<Thing>) {
        if !passes.is_empty() {
            count(&self.seen.passed);
        }
        let time = match self.rng.below(6) {
            0 | 1 => None,
            2 => Some(MS * (1 + self.rng.below(60))),
            3 => Some(120 * SECOND),
            _ => Some(SECOND * (1 + self.rng.below(20))),
        };
        self.pass_for(on, grant, of, method, body, passes, time);
    }

    #[allow(clippy::too_many_arguments)]
    fn pass_for(
        &mut self,
        on: On,
        grant: u32,
        of: Of,
        method: u16,
        body: Vec<u8>,
        passes: Vec<Thing>,
        time: Option<u64>,
    ) -> [u8; 16] {
        let deadline = time.map_or(0, |t| self.town.now() + t);
        let id = self.town.fresh();
        let asked = Asked {
            on,
            grant,
            method,
            body,
            of,
            deadline,
            first: self.town.now(),
            passes,
            sent: Vec::new(),
            left: false,
            taken: BTreeSet::new(),
            over: false,
        };
        self.asked.insert(id, asked);
        self.again(id);
        count(&self.seen.calls);
        id
    }

    fn again(&mut self, id: [u8; 16]) {
        let a = self.asked.get_mut(&id).unwrap();
        let call = self
            .town
            .pass(a.on, a.method, id, a.deadline, &a.body, &a.passes);
        a.sent.push(call);
        let (on, method, len, deadline) = (a.on, a.method, a.body.len(), a.deadline / MS);
        let passes = a.passes.clone();
        self.say(format_args!(
            "{call:?} on {on:?}, method {method:#x}, {len} octets, {passes:?}, until {deadline} ms"
        ));
    }

    /// Something that a client does.
    fn act(&mut self) {
        let side = self.pick(2);
        let grant = 1 + self.rng.below(CLIENTS.into()) as u32;
        let mine = |s: &&Session| s.on.side == side && s.grant == grant;
        let mine = self.sessions.iter().filter(mine);
        let mine: Vec<(On, Of)> = mine.map(|s| (s.on, s.of)).collect();
        let on = (!mine.is_empty()).then(|| mine[self.rng.below(mine.len() as u64) as usize]);
        let what = self.rng.below(24);
        // Most of them wait for a session before they ask for another.
        let binds = |a: &Asked| {
            let last = a.sent.last().is_some_and(|c| self.town.waits(*c));
            a.on.side == side && a.grant == grant && last && a.session()
        };
        let waits = self.asked.values().any(binds) && self.rng.percent(90);
        match (what, on) {
            (0 | 1 | 11.., None) if waits => {}
            (0 | 1, _) | (11.., None) => {
                let town = &mut self.town;
                let node = self.binds.entry((side, grant));
                let node = *node.or_insert_with(|| town.node(side, grant, 1 - side));
                let (interface, of) = match self.rng.below(15) {
                    0 => ([9; 32], Of::Shop),
                    1..=4 => (ECHO, Of::Echo),
                    5..=8 => (HUB, Of::Hub),
                    _ => (COUNTER.id, Of::Shop),
                };
                count(&self.seen.binds);
                let major = 1 + u16::from(self.rng.percent(5));
                let body = callers::bind_body(interface, major);
                self.send(node, grant, of, 1, body);
            }
            (2 | 3, Some((on, of))) => {
                // Closed, or another badge, or something that isn't there.
                let method = [0xFF04, 0xFF08, 0xFF08, 0xFF08, 0xFF01, 0xFF09];
                let method = method[self.pick(6)];
                let body = match method {
                    0xFF01 => vec![0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
                    0xFF09 => vec![1; 32],
                    _ => Vec::new(),
                };
                self.send(on, grant, of, method, body);
                if method == 0xFF04 {
                    self.sessions.retain(|s| s.on != on);
                }
            }
            (4, _) => {
                // One of its calls is given up.
                let waits = |a: &&Asked| a.on.side == side && a.grant == grant && !a.over;
                let of = self.asked.values().filter(waits);
                let of = of.map(|a| (a.on, *a.sent.last().unwrap()));
                let of: Vec<_> = of.filter(|(_, c)| self.town.waits(*c)).collect();
                if !of.is_empty() {
                    let (on, call) = of[self.pick(of.len())];
                    let says = self.rng.percent(70);
                    self.say(format_args!("{call:?} is given up, {says}"));
                    self.town.leave(on, call, says);
                    let of = self.asked.values_mut();
                    let of = of.filter(|a| a.sent.contains(&call));
                    of.for_each(|a| a.left = true);
                    count(&self.seen.left);
                }
            }
            (5..=9, _) => self.repeat(side, grant),
            (10, Some((on, _))) => {
                let call = self.town.call_with_cap(on, TAKE);
                let got = self.town.answer(call).unwrap().got.no();
                let is_over = got == ("session_ended", Outcome::Refused);
                let no = ("capability_not_remotable", Outcome::Unreachable);
                assert!(is_over || got == no, "{got:?}");
            }
            (11, _) if self.rng.percent(20) => self.end(side, grant),
            (22 | 23, _) => self.program(side),
            (_, Some((on, Of::Hub))) => self.hub(side, grant, on),
            (_, Some((on, Of::Echo))) => {
                let mut len = || match self.rng.below(5) {
                    0 | 1 => 4 + self.rng.below(100) as usize,
                    2 => 900 + self.rng.below(100) as usize,
                    3 => 16_000 + self.rng.below(60_000) as usize,
                    _ => 262_144,
                };
                let (there, back) = (len(), len());
                if there.max(back) > 952 {
                    count(&self.seen.long);
                }
                self.send(on, grant, Of::Echo, 1, body_of(there, back));
            }
            (2 | 3 | 10, None) => {}
            (n, Some((on, Of::Shop))) => {
                let (method, end) = match n {
                    12 => (RUN, how::REFUSE),
                    13 => (RUN, how::FAIL),
                    14 => (RUN, how::ABANDON),
                    15 => (GIVE, how::REPLY),
                    16 => (OPEN, how::REPLY),
                    17 => (WATCH, how::REPLY),
                    18 => (BIG, how::REPLY),
                    _ => (RUN, how::REPLY),
                };
                let body = ask(end, self.rng.below(9) as u32).octets();
                self.send(on, grant, Of::Shop, method, body);
            }
        }
    }

    /// A client sends one that may have run again.
    fn repeat(&mut self, side: usize, grant: u32) {
        let now = self.town.now();
        let outcome = |c: &Call| {
            let n = self.town.answer(*c)?;
            n.got.error.as_ref().map(|e| e.outcome)
        };
        let may = |a: &Asked| {
            let age = now - a.first;
            // A client's runtime stops then, and an ID is spent once its client
            // has heard that nobody knows.
            let mut all = a.sent.iter();
            let is_spent = all.any(|c| outcome(c) == Some(Outcome::Indeterminate));
            match a.deadline {
                _ if is_spent && age > 25 * SECOND => false,
                0 => age < 55 * SECOND,
                until => until > now,
            }
        };
        let of = self.asked.iter().filter(|(_, a)| {
            let last = *a.sent.last().unwrap();
            a.on.side == side
                && a.grant == grant
                && !a.over
                && a.method < 0xFF00
                && may(a)
                && match self.town.answer(last) {
                    None => !self.town.waits(last) || self.town.has_left(last),
                    Some(_) => {
                        let o = outcome(&last);
                        matches!(o, Some(Outcome::Unreachable | Outcome::Indeterminate))
                    }
                }
        });
        let of: Vec<([u8; 16], u64)> = of.map(|(id, a)| (*id, now - a.first)).collect();
        // The last ones are the likeliest.
        let of = &of[of.len().saturating_sub(4)..];
        if !of.is_empty() {
            let (id, age) = of[self.pick(of.len())];
            count(&self.seen.repeats);
            if age > 60 * SECOND {
                count(&self.seen.latest);
            } else if age > 30 * SECOND {
                count(&self.seen.late);
            }
            self.again(id);
        }
    }

    /// Every client gives up a call that ran, or will, and can ask for it
    /// once more much later.
    fn leave_one_each(&mut self) {
        let of = self.sessions.iter().filter(|s| s.of == Of::Shop);
        let of: BTreeMap<(usize, u32), On> = of.map(|s| ((s.on.side, s.grant), s.on)).collect();
        let mut ids = Vec::new();
        for ((_, grant), on) in of {
            let body = ask(how::REPLY, 1).octets();
            let time = [None, Some(120 * SECOND)][self.pick(2)];
            ids.push(self.pass_for(on, grant, Of::Shop, RUN, body, Vec::new(), time));
        }
        let time = MS * (1 + self.rng.below(300));
        self.town.run_for(time);
        for id in ids {
            let a = self.asked.get_mut(&id).unwrap();
            let call = a.sent[0];
            if self.town.waits(call) {
                a.left = true;
                let says = self.rng.percent(50);
                self.town.leave(a.on, call, says);
                count(&self.seen.left);
            }
        }
    }

    /// Every client asks again for what it may.
    fn repeat_all(&mut self) {
        for side in 0..2 {
            for grant in 1..=CLIENTS {
                self.repeat(side, grant);
            }
        }
    }

    /// A client calls a hub, and passes what it has.
    fn hub(&mut self, side: usize, grant: u32, on: On) {
        let method = match self.rng.below(12) {
            0..=3 => does::KEEP,
            4 | 5 => does::BACK,
            6 => does::DROP,
            7 => does::NEW,
            8 => does::REFUSE,
            9 => does::FAIL,
            10 => [does::MIXED, does::LOCAL][self.pick(2)],
            _ => does::LONG,
        };
        let mut passes = Vec::new();
        let most = match method {
            does::KEEP | does::DROP | does::FAIL | does::REFUSE => 1 + self.rng.below(3),
            _ => 0,
        };
        for _ in 0..most {
            if self.rng.percent(30) {
                // One of the other node's, which it doesn't use any more.
                let mine = |s: &Session| s.on.side == side && s.grant == grant && s.on != on;
                let Some(i) = self.sessions.iter().position(mine) else {
                    continue;
                };
                passes.push(Thing::Proxy(self.sessions.swap_remove(i).on.badge));
                continue;
            }
            let has = |t: &(usize, u32, Thing)| (t.0, t.1) == (side, grant);
            let thing = match self.own.iter().position(has) {
                Some(i) if self.rng.percent(60) => self.own.swap_remove(i).2,
                _ => Thing::Manager(THE_HUB, self.hubs[side].borrow_mut().open(None)),
            };
            passes.push(thing);
        }
        let n = 1 + self.rng.below(3) as u8;
        self.pass(on, grant, Of::Hub, method, vec![n], passes);
    }

    /// The program of a hub calls a session that it keeps, or closes it.
    fn program(&mut self, side: usize) {
        let kept = self.hubs[side].borrow().kept.clone();
        if kept.is_empty() {
            return;
        }
        let i = self.pick(kept.len());
        let on = match &kept[i] {
            Arg::Other(Thing::Proxy(badge)) if self.rng.percent(70) => On {
                side,
                badge: *badge,
            },
            other => {
                self.hubs[side].borrow_mut().kept.remove(i);
                return self.close(side, other);
            }
        };
        let method = [RUN, does::NEW][self.pick(2)];
        // It may be a session of any manager's of the other node.
        self.send(on, PROGRAM, Of::Hub, method, vec![1]);
    }

    fn close(&mut self, side: usize, arg: &Arg) {
        let thing = match arg {
            Arg::Own(cap) => Thing::Manager(THE_HUB, *cap),
            Arg::Other(thing) => thing.clone(),
        };
        self.say(format_args!("{side} closes {thing:?}"));
        self.town.close(side, &thing);
    }

    /// The clients close what they still have, and so do the hubs. Only what
    /// a client can't know of may be left.
    fn close_all(&mut self) {
        let mut lost = BTreeSet::new();
        let mut close = std::mem::take(&mut self.own);
        for a in self.asked.values() {
            let mut heard = a.sent.iter().map(|c| self.town.answer(*c));
            let is_no = heard.all(|n| {
                let e = n.and_then(|n| n.got.error.as_ref());
                e.is_some_and(|e| matches!(e.outcome, Outcome::Refused | Outcome::Unreachable))
            });
            for thing in &a.passes {
                if a.left || a.over {
                    lost.insert((a.on.side, format!("{thing:?}")));
                } else if is_no {
                    close.push((a.on.side, a.grant, thing.clone()));
                }
            }
        }
        for (side, _, thing) in close {
            self.close(side, &Arg::Other(thing));
        }
        for side in 0..2 {
            self.hubs[side].borrow_mut().forget();
            let kept = std::mem::take(&mut self.hubs[side].borrow_mut().kept);
            for arg in kept {
                self.close(side, &arg);
            }
            let manager = aspis_rpc::calls::grant_of_manager(THE_HUB);
            self.town.end_grant(side, manager);
            // A client's own sessions end with it.
            let mut hub = self.hubs[side].borrow_mut();
            for badge in hub.badges.keys().copied().collect::<Vec<_>>() {
                let thing = Thing::Manager(THE_HUB, aspis_call::testing::port::Cap(badge));
                if lost.contains(&(side, format!("{thing:?}"))) {
                    hub.lost.push(badge);
                }
            }
        }
    }

    /// A client's process ends.
    fn end(&mut self, side: usize, grant: u32) {
        self.say(format_args!("client {grant} of {side} ends"));
        self.forget(|s, g| s == side && g == grant);
        self.town.end_grant(side, grant);
        count(&self.seen.ends);
    }

    fn forget(&mut self, of: impl Fn(usize, u32) -> bool) {
        self.sessions.retain(|s| !of(s.on.side, s.grant));
        self.binds.retain(|(side, grant), _| !of(*side, *grant));
        for a in self.asked.values_mut() {
            a.over |= of(a.on.side, a.grant);
        }
    }

    /// Takes the sessions that have come.
    fn take(&mut self) {
        let side = |a: &Asked| a.on.side;
        for a in self.asked.values_mut() {
            for call in &a.sent {
                let Some(answered) = self.town.answer(*call) else {
                    continue;
                };
                if !a.taken.insert(call.reply) {
                    continue;
                }
                for thing in answered.caps.iter().cloned() {
                    let Thing::Proxy(badge) = thing else {
                        count(&self.seen.home);
                        self.own.push((side(a), a.grant, thing));
                        continue;
                    };
                    let on = On {
                        side: side(a),
                        badge,
                    };
                    count(&self.seen.came);
                    if !a.over && self.town.sides[on.side].desk.has(badge) {
                        self.sessions.push(Session {
                            on,
                            grant: a.grant,
                            of: a.of,
                        });
                    }
                }
            }
        }
    }

    /// Holds what the clients heard against what ran.
    fn check(&self) {
        for (id, a) in &self.asked {
            let other = 1 - a.on.side;
            let ran = [
                self.echoes[other].borrow().ran(*id),
                self.shops[other].borrow().ran(*id),
                self.hubs[other].borrow().ran(*id),
            ];
            let ran: u32 = ran.iter().sum();
            // What only reads may run again (ADR 0071, rule 2).
            let most = if a.method == WATCH { a.sent.len() } else { 1 };
            assert!(ran as usize <= most, "{id:?} ran {ran} times");
            // A bind isn't in the managers' logs.
            let is_logged = a.method < 0xFF00 && !a.session();
            let mut nothing = !a.over;
            for call in &a.sent {
                let Some(answered) = self.town.answer(*call) else {
                    assert!(!self.town.waits(*call), "{call:?} has no answer");
                    nothing = false;
                    continue;
                };
                let got = &answered.got;
                if got.replayed {
                    count(&self.seen.replayed);
                }
                let (seen, did) = match got.error.as_ref().map(|e| e.outcome) {
                    None => (&self.seen.replies, true),
                    Some(Outcome::Failed) => (&self.seen.failed, true),
                    Some(Outcome::Refused) => (&self.seen.refused, false),
                    Some(Outcome::Unreachable) => (&self.seen.unreachable, false),
                    Some(Outcome::Indeterminate) => {
                        nothing = false;
                        count(&self.seen.indeterminate);
                        continue;
                    }
                };
                count(seen);
                if did && is_logged {
                    assert!(ran > 0, "{call:?}: {got:?}");
                }
                nothing &= !did;
            }
            // Its handler ran, and refused it.
            let own = |c: &Call| {
                let n = self.town.answer(*c);
                n.and_then(|n| n.got.error.as_ref())
                    .is_some_and(|e| e.name.is_none())
            };
            if nothing && is_logged && !a.sent.iter().any(own) {
                assert_eq!(ran, 0, "{id:?}, which was only refused");
            }
        }
    }
}

fn run(seed: u64, seen: &Seen) {
    let mut rng = Rng::new(!seed);
    let mut town = Town::pair(seed);
    town.net.loss = [0, 0, 3, 15][rng.below(4) as usize];
    town.net.latency = (MS, MS * [1, 20, 80][rng.below(3) as usize]);
    town.net.trace = one().is_some();
    let shops = vec![town.shop(0, 1), town.shop(1, 1)];
    let echoes = vec![town.echo(0, 1), town.echo(1, 1)];
    let hubs = vec![town.hub(0, 1), town.hub(1, 1)];
    for i in 0..2 {
        shops[i].borrow_mut().takes = MS * [0, 1, 100][rng.below(3) as usize];
        echoes[i].borrow_mut().takes = MS * [0, 1, 1500][rng.below(3) as usize];
        hubs[i].borrow_mut().takes = MS * [0, 1, 100][rng.below(3) as usize];
    }
    // The moment of what goes wrong, in steps of the whole.
    let bad = 100 + rng.below(1200);
    let what = rng.below(6);
    let gap = MS * [5, 60, 400][rng.below(3) as usize];
    let is_slow = rng.percent(12);
    let mut waited = false;
    let mut run = Run {
        town,
        rng,
        shops,
        echoes,
        hubs,
        own: Vec::new(),
        asked: BTreeMap::new(),
        binds: BTreeMap::new(),
        sessions: Vec::new(),
        trace: one().is_some(),
        seen,
    };
    let mut left = 40 + run.rng.below(120);
    let mut next = run.town.now();
    if run.rng.percent(80) {
        // It begins when they have a connection.
        run.town.net.hold(0, 1);
        run.town.run_for(5 * SECOND);
        run.town.net.with(0, |peers, _| {
            let _ = peers.hold(callers::who(1).id, false);
        });
        next = run.town.now();
    }
    let mut healed = None;
    let mut steps = 0;
    while left > 0 || steps < bad {
        steps += 1;
        if steps == bad {
            match what {
                0..=2 => {
                    // Until it ends the connection, or not quite.
                    let time = [4, 25, 45][what as usize] * SECOND;
                    healed = Some(run.town.now() + time);
                    run.town.net.cut.insert((0, 1));
                    run.say(format_args!("cut until {healed:?}"));
                    count(&seen.cuts);
                }
                3 => {
                    let side = run.pick(2);
                    run.say(format_args!("{side} starts again"));
                    run.forget(|s, _| s == side);
                    run.town.restart(side);
                    // What a new engine never gave is nobody's.
                    let mut hub = run.hubs[side].borrow_mut();
                    hub.kept.retain(|k| matches!(k, Arg::Own(_)));
                    drop(hub);
                    count(&seen.restarts);
                }
                _ => {}
            }
        }
        if healed.is_some_and(|t| t <= run.town.now()) {
            run.town.net.cut.clear();
            healed = None;
        }
        if left > 0 && run.town.now() >= next {
            next = run.town.now() + run.rng.below(gap);
            left -= 1;
            if std::mem::take(&mut waited) {
                run.repeat_all();
            } else {
                run.act();
            }
            if is_slow && run.rng.percent(4) {
                run.leave_one_each();
                let wait = [30 + run.rng.below(30), 61 + run.rng.below(5)][run.pick(2)];
                next = run.town.now() + wait * SECOND;
                waited = true;
            }
        }
        let mut end = if left > 0 {
            next
        } else {
            run.town.now() + SECOND
        };
        if let Some(t) = healed {
            end = end.min(t);
        }
        run.town.step(end);
        run.take();
    }
    if let Some(t) = healed {
        let time = t.saturating_sub(run.town.now());
        run.town.run_for(time);
        run.town.net.cut.clear();
    }
    // The longest that a client waits, that a bind is read after it, and a
    // second connection's time.
    run.town.run_for(185 * SECOND);
    run.take();
    run.check();
    run.close_all();
    for side in 0..2 {
        for grant in 1..=CLIENTS {
            run.end(side, grant);
        }
    }
    run.say(format_args!("{:#?}", run.town.held()));
    run.town.run_for(65 * SECOND);
    run.town.rest(&[0, 0]);
    for h in run.town.held() {
        assert_eq!((h.imports, h.exports), (0, 0));
    }
    for i in 0..2 {
        assert_eq!(run.shops[i].borrow().sessions(), 0, "node {i}");
        assert_eq!(run.echoes[i].borrow().sessions(), 0, "node {i}");
        let mut hub = run.hubs[i].borrow_mut();
        let lost = std::mem::take(&mut hub.lost);
        let lost = lost.iter().filter(|b| hub.badges.remove(b).is_some());
        seen.lost.fetch_add(lost.count() as u64, Ordering::Relaxed);
        assert_eq!(hub.badges, BTreeMap::new(), "node {i}");
        drop(hub);
    }
    run.check();
    seen.most_steps
        .fetch_max(run.town.net.steps as u64, Ordering::Relaxed);
}

#[test]
fn nothing_runs_twice_and_nothing_is_left() {
    let seen = Seen::default();
    if let Some(seed) = one() {
        return run(seed, &seen);
    }
    let runs = runs(RUNS);
    let next = AtomicU64::new(0);
    let failed = Mutex::new(Vec::new());
    let threads = std::thread::available_parallelism().map_or(1, |n| n.get().min(8));
    std::thread::scope(|scope| {
        for _ in 0..threads {
            scope.spawn(|| {
                loop {
                    let seed = next.fetch_add(1, Ordering::Relaxed);
                    if seed >= runs || !failed.lock().unwrap().is_empty() {
                        break;
                    }
                    let run = std::panic::AssertUnwindSafe(|| run(seed, &seen));
                    if std::panic::catch_unwind(run).is_err() {
                        failed.lock().unwrap().push(seed);
                    }
                }
            });
        }
    });
    let failed = failed.into_inner().unwrap();
    assert!(failed.is_empty(), "these seeds failed: {failed:?}");
    println!("{runs} runs: {seen:?}");
    for (n, least) in [
        (&seen.replies, 10),
        (&seen.failed, 1),
        (&seen.refused, 1),
        (&seen.unreachable, 1),
        (&seen.indeterminate, 1),
        (&seen.long, 1),
        (&seen.repeats, 1),
        (&seen.passed, 2),
        (&seen.came, 8),
    ] {
        assert!(n.load(Ordering::Relaxed) > runs * least, "{seen:?}");
    }
    assert!(seen.replayed.load(Ordering::Relaxed) > runs / 20);
    assert!(seen.late.load(Ordering::Relaxed) > runs / 20, "{seen:?}");
    assert!(seen.latest.load(Ordering::Relaxed) > runs / 20, "{seen:?}");
    assert!(seen.home.load(Ordering::Relaxed) > runs / 2);
    assert!(seen.cuts.load(Ordering::Relaxed) > runs / 4);
    assert!(seen.restarts.load(Ordering::Relaxed) > runs / 12);
}
