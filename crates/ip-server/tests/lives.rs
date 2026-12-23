// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Whole lives of the worker, by seed: clients that ask for anything, a
//! driver that ends, hangs and lies, a cable that is pulled, frames of every
//! kind, a node that is restored, and a worker that gets no time. After each event every slot is in
//! one place. At the end everybody is honest again. Then every flow has all
//! of its slots, and datagrams cross.
//!
//! 1,000 seeds for each change, and `KSCHED_RUNS_SCALE` times as many
//! nightly, as for the other seeded crates. A failure names its seed, and
//! `IP_SERVER_SEED` runs that one alone.

mod common;

use std::{
    cell::Cell,
    collections::{BTreeMap, BTreeSet},
    rc::Rc,
};

use aspis_net::{
    policy::ROWS,
    testing::{FAR as ELSEWHERE, bad_frames, good_frames},
};
use aspis_session::testing::Fault;
use common::{
    ACCEPTED, CONFINED, Client, DEAD, FAR, Got, NEAR, SECOND, World,
    card::{EACH, LONGEST, Lie},
    go,
    seeds::{Named, Rng, number, scale},
};

/// Events in a life, at most.
const EVENTS: u64 = 300;

/// What a client believes of its slots.
struct Sim {
    c: Client,
    /// The place of its row.
    row: usize,
    /// It opened its flow last.
    has: bool,
    /// The worker was busy with a slow driver for longer than a close may
    /// take. So the session that this client gave up may still be open. Then
    /// it keeps its flow until another one takes it, or it is ended.
    left: bool,
    /// The receive slots that are its own, and the send slots that aren't.
    held: BTreeSet<u16>,
    out: BTreeSet<u16>,
}

/// How often each thing happened.
type Came = BTreeMap<&'static str, u64>;

struct Life {
    rng: Rng,
    w: World,
    all: Vec<Sim>,
    /// Of 40 events, so many are the driver's.
    rough: u64,
    /// The number in each datagram, and those that weren't seen again.
    number: u32,
    said: BTreeSet<u32>,
    sent: BTreeSet<u32>,
    came: Came,
    /// The driver floods the worker with advances.
    floods: Rc<Cell<bool>>,
}

fn note(came: &mut Came, what: &'static str, n: u64) {
    *came.entry(what).or_default() += n;
}

impl Life {
    fn new(seed: u64) -> Life {
        let mut rng = Rng(seed);
        let config = if rng.once_in(4) {
            common::fixed()
        } else {
            common::PLAIN
        };
        let mut w = World::with(config, None, rng.next() as u8);
        w.peer.routes = !rng.once_in(8);
        // The last is the first one's rival.
        let all = [0, 1, 2, 0].map(|row| Sim {
            c: w.client(Some(ROWS[row].role)),
            row,
            has: false,
            left: false,
            held: BTreeSet::new(),
            out: BTreeSet::new(),
        });
        let rough = rng.of(&[1, 2, 6]);
        if rng.once_in(2) {
            w.run_for(5 * SECOND);
        }
        Life {
            rng,
            rough,
            w,
            all: all.into(),
            number: 0,
            said: BTreeSet::new(),
            sent: BTreeSet::new(),
            came: Came::new(),
            floods: Rc::default(),
        }
    }

    fn data(&mut self) -> Vec<u8> {
        self.number += 1;
        let mut data = self.number.to_be_bytes().to_vec();
        let more = self.rng.of(&[0, 0, 1, 100, 1_444, 1_448]);
        data.resize(4 + more, 0x5A);
        data
    }

    // ---- The clients ---------------------------------------------------

    fn open(&mut self, n: usize) {
        let row = self.all[n].row;
        assert_eq!(self.all[n].c.open(), Ok(ROWS[row].port));
        for s in self.all.iter_mut().filter(|s| s.row == row) {
            (s.has, s.left) = (false, false);
        }
        let s = &mut self.all[n];
        s.has = true;
        s.held.clear();
        s.out.clear();
        note(&mut self.came, "opens", 1);
    }

    fn takes(&mut self, n: usize, back: &[u16]) -> usize {
        let s = &mut self.all[n];
        let named: BTreeSet<u16> = back.iter().copied().collect();
        let right = named.len() == back.len() && named.is_subset(&s.held);
        let got = match (s.has, s.c.receive(back)) {
            (false, r) => {
                assert_eq!(r, Err("not_open"));
                return 0;
            }
            (true, Err(e)) => {
                assert!(!right && e == "bad_slot", "{e}: {back:?}");
                note(&mut self.came, "refused", 1);
                return 0;
            }
            (true, Ok(got)) => got,
        };
        assert!(right, "{back:?}");
        s.held.retain(|slot| !named.contains(slot));
        for Got { slot, data, .. } in &got {
            assert!(*slot < 32 && s.held.insert(*slot), "slot {slot} twice");
            let number = u32::from_be_bytes(data[..4].try_into().unwrap());
            assert!(self.sent.remove(&number), "{number} came twice");
        }
        note(&mut self.came, "received", got.len() as u64);
        got.len()
    }

    fn says(&mut self, n: usize, wild: bool) {
        let count = self.rng.below(17);
        let mut all = Vec::new();
        let mut numbers = Vec::new();
        for _ in 0..count {
            let free: Vec<u16> = (32..64)
                .filter(|slot| !self.all[n].out.contains(slot))
                .filter(|slot| !all.iter().any(|g: &common::Go| g.slot == *slot))
                .collect();
            let slot = match () {
                () if wild => self.rng.below(70) as u16,
                () if free.is_empty() => break,
                () => self.rng.of(&free),
            };
            let data = self.data();
            let mapped = self.all[n].c.open.is_some() && self.all[n].c.has_memory();
            // Writing into the slots of what came would harm only itself.
            if mapped && (32..64).contains(&slot) {
                self.all[n].c.write(slot, &data);
                // One that waits in this slot is what the client made it.
                if self.all[n].out.contains(&slot) {
                    self.said.insert(self.number);
                }
            }
            let to = self
                .rng
                .of(&[FAR, FAR, NEAR, CONFINED, DEAD, "::1".parse().unwrap()]);
            let mut g = go(slot, data.len() as u16, to);
            if self.rng.once_in(20) {
                g.length = self.rng.of(&[1_453, 2_048, 2_049]);
            }
            g.unproved = self.rng.once_in(3);
            all.push(g);
            numbers.push(self.number);
        }
        let s = &mut self.all[n];
        let named: BTreeSet<u16> = all.iter().map(|g| g.slot).collect();
        let mut slots = named.iter();
        let right = named.len() == all.len()
            && slots.all(|slot| (32..64).contains(slot) && !s.out.contains(slot));
        let fits = all.iter().all(|g| g.length <= 2_048);
        match (s.has, s.c.send(&all)) {
            (false, r) => assert_eq!(r, Err("not_open")),
            (true, Err(e)) => {
                let want = if right { "bad_length" } else { "bad_slot" };
                assert!(e == want && !(right && fits), "{e}: {all:?}");
                note(&mut self.came, "refused", 1);
            }
            (true, Ok(results)) => {
                assert!(right && fits, "{all:?}");
                for ((g, number), result) in all.iter().zip(&numbers).zip(results) {
                    if result == ACCEPTED {
                        s.out.insert(g.slot);
                        self.said.insert(*number);
                        note(&mut self.came, "accepted", 1);
                    } else {
                        note(&mut self.came, "turned away", 1);
                    }
                }
            }
        }
    }

    fn takes_sent(&mut self, n: usize) -> usize {
        let s = &mut self.all[n];
        match (s.has, s.c.sent()) {
            (false, r) => {
                assert_eq!(r, Err("not_open"));
                0
            }
            (true, r) => {
                let free = r.expect("its flow");
                for slot in &free {
                    assert!(s.out.remove(slot), "slot {slot} was never out");
                }
                free.len()
            }
        }
    }

    fn client(&mut self) {
        let n = self.rng.below(4) as usize;
        match self.rng.below(16) {
            0 => self.open(n),
            1 if !self.all[n].has => self.open(n),
            1 => {
                let s = &mut self.all[n];
                if self.rng.once_in(2) {
                    // Its access is taken away while it still runs.
                    self.w.end_sessions(s.c.number);
                    assert_eq!(s.c.sent(), Err("session_ended"));
                    note(&mut self.came, "sessions ended", 1);
                } else {
                    let started = self.w.now();
                    s.c.close();
                    s.left |= s.has && self.w.now() - started >= SECOND;
                }
                s.c.bind();
                s.has = false;
            }
            2 => {
                self.all[n].c.state();
            }
            3..6 => {
                self.takes_sent(n);
            }
            6..10 => {
                let held: Vec<u16> = self.all[n].held.iter().copied().collect();
                let most = self.rng.below(17) as usize;
                self.takes(n, &held[..held.len().min(most)]);
            }
            10 => {
                let back: Vec<_> = (0..1 + self.rng.below(3))
                    .map(|_| self.rng.below(35) as u16)
                    .collect();
                self.takes(n, &back);
            }
            11 => self.says(n, true),
            _ => self.says(n, false),
        }
    }

    // ---- The cable -----------------------------------------------------

    fn cable(&mut self) {
        match self.rng.below(12) {
            0 => self.w.announce(),
            1 => {
                let all = bad_frames();
                let f = &all[self.rng.below(all.len() as u64) as usize].1;
                if f.len() <= LONGEST.into() && f.len() >= 14 {
                    self.w.card.borrow_mut().arrive(f);
                }
            }
            2 => {
                let all = good_frames();
                let f = &all[self.rng.below(all.len() as u64) as usize].1;
                self.w.card.borrow_mut().arrive(f);
            }
            3 => {
                let length = 14 + self.rng.below(1_501) as usize;
                let f: Vec<u8> = (0..length).map(|_| self.rng.next() as u8).collect();
                self.w.card.borrow_mut().arrive(&f);
            }
            _ => {
                for _ in 0..1 + self.rng.below(40) {
                    let port = self.rng.of(&ROWS).port;
                    let from = self.rng.of(&[FAR, NEAR, CONFINED]);
                    let data = self.data();
                    if self.w.has_address() && self.w.datagram(from, port, &data) {
                        self.sent.insert(self.number);
                    }
                }
            }
        }
    }

    // ---- The driver ----------------------------------------------------

    fn driver(&mut self) {
        let what = self.rng.below(22);
        let mut card = self.w.card.borrow_mut();
        match what {
            0 | 1 => {
                let up = !self.rng.once_in(4);
                card.plug(up);
                note(&mut self.came, "changes of the link", 1);
            }
            2 => card.ends(),
            3 => card.gone = self.rng.once_in(3),
            4 => card.silent = self.rng.once_in(3),
            5 => card.keeps = self.rng.once_in(2),
            6 => card.finish(),
            7 => card.takes = self.rng.below(5) as u16,
            8 => card.takes = EACH,
            9 => card.delay = self.rng.of(&[0, 0, 1, 50, 990, 1_010]),
            10 => card.slots = self.rng.of(&[(32, 32), (1, 1), (64, 64), (5, 40)]),
            11 => card.take_over(),
            12 => card.restless = self.rng.once_in(2),
            13..17 => {
                drop(card);
                let lie = Lie::any(&mut self.rng);
                self.w.card.borrow_mut().lie = Some(lie);
            }
            17 => {
                drop(card);
                let (n, before) = (self.rng.below(12) as u32, self.rng.once_in(2));
                self.w.end_driver(n, before);
            }
            18 => card.flaps = self.rng.once_in(2),
            19 => {
                // It advances before each turn, or no longer.
                self.floods.set(false);
                if self.rng.once_in(2) {
                    drop(card);
                    self.floods = self.w.flood();
                }
            }
            _ => {
                drop(card);
                let fault = self.rng.of(&Fault::ALL);
                // A capability that is gone is a driver that ended.
                if fault != Fault::Gone {
                    self.w.fault(self.rng.below(12) as u32, fault);
                }
            }
        }
    }

    // ---- All of it -----------------------------------------------------

    fn time(&mut self) {
        let counts = self.rng.of(&[1, 5, 20, 100, 500, 2_000, 6_000]);
        let restless = self.w.card.borrow().restless;
        match self.rng.below(4) {
            // The worker gets no time.
            0 => self.w.node.pass(counts),
            1 => self.w.turns(1 + self.rng.below(8) as u32),
            _ if restless => {
                self.w.turns(60);
                self.w.answer();
                self.w.node.pass(counts);
            }
            _ => self.w.run_for(counts),
        }
    }

    /// What the peer got is what clients sent, and nothing twice.
    fn check(&mut self) {
        for d in self.w.peer.got.drain(..) {
            let number = u32::from_be_bytes(d.data[..4].try_into().unwrap());
            assert!(self.said.remove(&number), "{number} went out twice");
            assert!(d.data[4..].iter().all(|o| *o == 0x5A));
            assert!(ROWS.iter().any(|r| r.port == d.source_port));
            note(&mut self.came, "went out", 1);
        }
        let inside = self.w.inside.borrow();
        inside.worker.audit().expect("each slot is in one place");
        assert_eq!(self.w.node.lost(), 0, "a capability was dropped");
        // Who lost its flow, to another or with its session, reads nothing.
        for s in self.all.iter().filter(|s| s.c.open.is_some()) {
            if s.has || !s.left {
                assert_eq!(s.c.has_memory(), s.has);
            }
        }
    }

    /// The node is restored, at any time, or the entropy service gets new
    /// octets, or loses them.
    fn restore(&mut self) {
        let mut entropy = self.w.entropy.borrow_mut();
        if self.rng.once_in(3) {
            entropy.quiet = !entropy.quiet;
            return;
        }
        // While there are no octets nobody can say when a copy's flows end.
        let ready = !entropy.quiet && !entropy.waits && entropy.meanwhile == 0;
        let copied = ready && self.rng.once_in(3);
        entropy.copied |= copied;
        if !copied && self.rng.once_in(3) {
            entropy.meanwhile = 1;
        }
        drop(entropy);
        let n = self.rng.below(6) as u32;
        if copied || n == 0 {
            self.w.entropy.borrow_mut().restore();
        } else {
            self.w.restore_at(n);
        }
        note(&mut self.came, "restores", 1);
        if copied {
            note(&mut self.came, "copies", 1);
            // Any request notices it.
            self.all[0].c.state();
            for s in &mut self.all {
                (s.has, s.left) = (false, false);
            }
        }
    }

    fn event(&mut self) {
        match self.rng.below(41) {
            n if n < self.rough => self.driver(),
            40 => self.restore(),
            6..24 => self.client(),
            24..32 => self.cable(),
            _ => self.time(),
        }
        self.check();
    }

    /// Everybody is honest from here. Within a while the network works, no
    /// slot is lost, and datagrams cross both ways.
    fn end(&mut self) {
        {
            let mut card = self.w.card.borrow_mut();
            (card.gone, card.silent, card.keeps) = (false, false, false);
            (card.restless, card.delay, card.lie) = (false, 0, None);
            card.flaps = false;
            self.floods.set(false);
            (card.takes, card.slots) = (EACH, (EACH, EACH));
            card.finish();
            let up = card.up;
            if !up {
                card.plug(true);
            }
        }
        self.w.peer.routes = true;
        self.w.entropy.borrow_mut().quiet = false;
        // What was armed for later calls goes wrong first.
        for _ in 0..1_000 {
            if self.w.armed.get() == 0 {
                break;
            }
            self.w.run_for(SECOND);
        }
        assert_eq!(self.w.armed.get(), 0, "calls are made");
        self.w.run_for(10 * SECOND);
        self.w.announce();
        self.w.run_for(10 * SECOND);
        self.check();
        assert!(self.w.is_usable(), "{:?}", self.w.told.borrow().notes);
        for n in 0..4 {
            if !self.all[n].has && self.all.iter().any(|s| s.has && s.row == self.all[n].row) {
                continue;
            }
            if !self.all[n].has {
                self.open(n);
            }
            self.whole(n);
        }
    }

    /// The flow has all of its slots, and each works.
    fn whole(&mut self, n: usize) {
        for _ in 0..4 {
            self.takes_sent(n);
            let back: Vec<_> = self.all[n].held.iter().copied().take(16).collect();
            self.takes(n, &back);
        }
        assert!(self.all[n].out.is_empty(), "{:?}", self.all[n].out);
        for _ in 0..4 {
            let back: Vec<_> = self.all[n].held.iter().copied().take(16).collect();
            self.takes(n, &back);
        }
        assert!(self.all[n].held.is_empty());
        for first in [32, 48] {
            let all: Vec<_> = (first..first + 16)
                .map(|slot| {
                    let data = self.data();
                    self.all[n].c.write(slot, &data);
                    self.said.insert(self.number);
                    go(slot, data.len() as u16, CONFINED)
                })
                .collect();
            let before = self.came.get("went out").copied().unwrap_or(0);
            let r = self.all[n].c.send(&all).expect("each slot is its own");
            assert_eq!(r, [ACCEPTED; 16]);
            self.w.run_for(3 * SECOND);
            self.check();
            // As many as may wait for one neighbor go out at least.
            assert!(self.came["went out"] - before >= 2);
        }
        assert!(!self.w.answer(), "nothing is left");
        let port = ROWS[self.all[n].row].port;
        for _ in 0..32 {
            let data = self.data();
            assert!(self.w.datagram(CONFINED, port, &data));
            self.sent.insert(self.number);
            self.w.run();
        }
        assert_eq!(self.takes(n, &[]) + self.takes(n, &[]), 32);
        assert_eq!(self.all[n].held.len(), 32);
    }
}

/// Runs a life, and gives what it came to and a hash of its frames.
fn life(seed: u64) -> (Came, u64) {
    let mut l = Life::new(seed);
    for _ in 0..1 + l.rng.below(EVENTS) {
        l.event();
    }
    l.end();
    let counts = l.w.inside.borrow().worker.counts();
    let mut came = l.came;
    note(&mut came, "drivers lost", counts.link.drivers.into());
    note(
        &mut came,
        "frames without a slot",
        counts.link.unsent.into(),
    );
    note(&mut came, "frames skipped", counts.link.skipped.into());
    note(
        &mut came,
        "datagrams without a slot",
        counts.undelivered.into(),
    );
    note(
        &mut came,
        "draws after a restore",
        l.w.entropy.borrow().draws.into(),
    );
    note(&mut came, "lines held", counts.link.lines_held.into());
    note(&mut came, "lies", l.w.card.borrow().lied.into());
    note(&mut came, "calls that failed", l.w.faults.get().into());
    (came, l.w.peer.digest)
}

const THREADS: u64 = 4;

#[test]
fn whole_lives() {
    assert_eq!(ELSEWHERE, FAR);
    let seeds = match number("IP_SERVER_SEED") {
        Some(seed) => seed..seed + 1,
        None => 0..1_000 * scale(),
    };
    let share = |first: u64| {
        let mut all = Came::new();
        for seed in seeds.clone().skip(first as usize).step_by(THREADS as usize) {
            let _named = Named(seed);
            let (came, digest) = life(seed);
            // The same seed gives the same frames.
            if seed % 50 == 0 {
                assert_eq!(life(seed).1, digest);
            }
            for (what, n) in came {
                note(&mut all, what, n);
            }
        }
        all
    };
    let mut all = Came::new();
    std::thread::scope(|s| {
        let shares: Vec<_> = (0..THREADS).map(|i| s.spawn(move || share(i))).collect();
        for share in shares {
            for (what, n) in share.join().expect("a seed failed") {
                note(&mut all, what, n);
            }
        }
    });
    println!("{all:?}");
    // A model that never gets there would show nothing.
    if seeds.end - seeds.start > 1 {
        for (what, n) in &all {
            assert!(*n > 0, "no {what}");
        }
    }
}
