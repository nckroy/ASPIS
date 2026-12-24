// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A model of the service that keeps everything it was ever given, and works
//! each answer out from that. The seeded tests and the fuzz target compare
//! the service with it: every answer, every output octet, every signal, and
//! the status.
//!
//! It is written to be plain, not fast: the pool is the octets hashed, a
//! source's tests look at all that it gave since its last start-up test
//! began, and nothing is carried over but by a list.

use aspis_crypto::{drbg::HmacDrbg, hash::sha512};

use crate::{
    limits::{
        ALARMS, FIRST_WORDS, GATE_BITS, HOLD, LOOK_BACK, OUTPUT, RESEED_BITS, SEED, START_UP,
        WINDOW,
    },
    pool::{CARRY, FIRST, NEXT},
    service::{Entropy, Outside, PERSONALIZATION, RESEED, Refusal, Refused, Signal, Status, Waits},
    source::{Kind, ROWS, SourceStatus, State, USED},
};

/// The world outside the service: its eventcounts, as counts, and a
/// platform.
#[derive(Clone, Debug, Default)]
pub struct World {
    pub restores: u64,
    pub machine: Option<[u8; 16]>,
    /// What the service asked for since this was last emptied.
    pub signals: Vec<Signal>,
}

impl Outside for World {
    fn restores(&mut self) -> u64 {
        self.restores
    }
    fn machine(&mut self) -> Option<[u8; 16]> {
        self.machine
    }
    fn signal(&mut self, signal: Signal) {
        if signal == Signal::Restore {
            self.restores += 1;
        }
        self.signals.push(signal);
    }
}

/// A source, by all that it gave.
#[derive(Default)]
struct Source {
    session: Option<u64>,
    stopped: bool,
    healthy: bool,
    given: bool,
    /// It gave something in this boot.
    ever: bool,
    alarms: u32,
    /// What it earned before its start-up test began, on another session.
    earned: u32,
    /// What it gave since its start-up test began, and how much of that came
    /// in submissions that earned nothing.
    run: Vec<u8>,
    earns_from: usize,
    /// Since when `run`'s octets are credited: a reseed or a restore moves
    /// it.
    spent: usize,
    /// The words it gave in this boot, in order; and how many of them came
    /// before the start-up test.
    words: Vec<u64>,
    /// The octets that wait for more to be a word.
    part: Vec<u8>,
    before: usize,
}

impl Source {
    /// Begins a start-up test. What it earned is gone.
    fn restart(&mut self) {
        self.earned = 0;
        self.healthy = false;
        self.run.clear();
        self.earns_from = 0;
        self.spent = 0;
        self.part.clear();
        self.before = self.words.len();
    }

    /// Whether the samples raise an alarm, and whether they are the
    /// beginning of the source's stream.
    fn test(&mut self, kind: Kind, samples: &[u8]) -> (bool, bool) {
        let cutoffs = kind.cutoffs().unwrap();
        let new = self.run.len();
        self.run.extend(samples);
        // Equal octets in a row that end in the new samples.
        let from = new.saturating_sub(cutoffs.repetition as usize - 1);
        let repetition = self.run[from..]
            .windows(cutoffs.repetition as usize)
            .any(|w| w.iter().all(|x| x == &w[0]));
        // Whole windows of the run, from the one in which the new samples
        // begin.
        let window = WINDOW as usize;
        let proportion = self.run[new - new % window..].chunks(window).any(|w| {
            let equal = w.iter().filter(|&x| x == &w[0]).count();
            equal >= cutoffs.proportion as usize
        });
        if kind.credit() == 0 {
            return (repetition || proportion, false);
        }
        if samples.len() >= 8 {
            self.part.clear();
        }
        self.part.extend(samples);
        let old = self.words.len();
        let (words, _) = self.part.as_chunks();
        let words: Vec<u64> = words.iter().map(|&w| u64::from_be_bytes(w)).collect();
        self.part.drain(..words.len() * 8);
        self.words.extend(&words);
        let repeats = (old..self.words.len())
            .any(|i| self.words[i.saturating_sub(LOOK_BACK)..i].contains(&self.words[i]));
        let first = &self.words[..self.before.min(FIRST_WORDS)];
        let over = !self.healthy && words.iter().any(|w| first.contains(w));
        (repetition || proportion || repeats, over)
    }
}

/// The model of an [`Entropy`] without the hook.
pub struct Model {
    /// The octets that the pool's hash has seen.
    pool: Vec<u8>,
    drbg: Option<HmacDrbg>,
    paused: bool,
    /// The service was stopped.
    ended: bool,
    sources: [Source; ROWS],
    generation: u64,
    reseeded: u64,
    /// A refused request for physical entropy: until when a timed reseed is
    /// held back, and whether the client was told that the bits are there.
    waiting: Option<(u64, bool)>,
    refused: bool,
    /// The counts of the restore eventcount and the machine last seen.
    restores: u64,
    machine: Option<[u8; 16]>,
    resumes: u32,
    new_machines: u32,
    detects: bool,
    /// Which sources were wanted when that was last signaled.
    wanted: [bool; ROWS],
    signals: Vec<Signal>,
}

impl Model {
    pub fn new(firmware: Option<&[u8]>, world: &World) -> Self {
        let mut model = Self {
            pool: FIRST.to_vec(),
            drbg: None,
            paused: false,
            ended: false,
            sources: Default::default(),
            generation: 0,
            reseeded: 0,
            waiting: None,
            refused: false,
            restores: world.restores,
            machine: world.machine,
            resumes: 0,
            new_machines: 0,
            detects: world.machine.is_some(),
            wanted: USED.map(|k| k.credit() > 0),
            signals: Vec::new(),
        };
        if let Some(seed) = firmware {
            model.absorb(0x80, seed);
        }
        model
    }

    fn absorb(&mut self, tag: u8, octets: &[u8]) {
        self.pool.push(tag);
        self.pool.extend((octets.len() as u64).to_be_bytes());
        self.pool.extend(octets);
    }

    /// What each source has earned since the last reseed: a bit for each
    /// octet that came after its start-up test.
    pub fn credit(&self, at: usize) -> u32 {
        let s = &self.sources[at];
        if !s.healthy {
            return s.earned;
        }
        let octets = s.run.len() - s.earns_from.max(s.spent);
        (s.earned + octets as u32 * USED[at].credit()).min(512)
    }

    /// Each source's alarms, and whether it is healthy.
    pub fn sources(&self) -> [(u32, bool); ROWS] {
        core::array::from_fn(|at| (self.sources[at].alarms, self.sources[at].healthy))
    }

    pub fn total(&self) -> u32 {
        (0..ROWS).map(|at| self.credit(at)).sum::<u32>().min(512)
    }

    /// What physical sources alone earned.
    fn physical(&self) -> u32 {
        let physical = (0..ROWS).filter(|&at| USED[at].physical());
        physical.map(|at| self.credit(at)).sum::<u32>().min(512)
    }

    fn due(&self, now: u64) -> bool {
        now.saturating_sub(self.reseeded) >= (now / 2).clamp(1_000, 60_000)
    }

    /// Whether samples from this source are of use now.
    pub fn wants(&self, at: usize, now: u64) -> bool {
        let s = &self.sources[at];
        USED[at].credit() > 0
            && !s.stopped
            && !self.ended
            && (!s.healthy
                || self.drbg.is_none()
                || self.paused
                || self.due(now) && self.total() < RESEED_BITS
                || self.waiting.is_some() && self.physical() < RESEED_BITS)
    }

    fn demands(&mut self, now: u64) {
        for at in 0..ROWS {
            let wants = self.wants(at, now);
            if wants && !self.wanted[at] {
                self.signals.push(Signal::Demand(USED[at]));
            }
            self.wanted[at] = wants;
        }
    }

    fn reseed(&mut self, now: u64) {
        let digest = sha512(&self.pool);
        self.pool = [NEXT, &sha512(&[CARRY, &digest].concat())].concat();
        for s in &mut self.sources {
            s.spent = s.run.len();
            s.earned = 0;
        }
        self.reseeded = now;
        self.generation += 1;
        self.signals.push(Signal::Generation(self.generation));
        match &mut self.drbg {
            None => {
                let g = HmacDrbg::new(&digest[..48], &digest[48..], PERSONALIZATION);
                self.drbg = Some(g.unwrap());
                self.signals.push(Signal::Gate);
                self.refused = false;
            }
            Some(g) => g.reseed(&digest, RESEED).unwrap(),
        }
        if self.paused {
            self.paused = false;
            self.refused = false;
            self.signals.push(Signal::Reseeded);
        }
    }

    fn look(&mut self, world: &World) {
        let resumes = world.restores - self.restores;
        let new = world.machine != self.machine;
        self.restores = world.restores + u64::from(new);
        self.resumes += resumes as u32;
        if new {
            self.new_machines += 1;
            self.machine = world.machine;
            self.absorb(0x81, &world.machine.unwrap_or_default());
            self.signals.push(Signal::Restore);
        }
        if resumes == 0 && !new {
            return;
        }
        for (s, kind) in self.sources.iter_mut().zip(USED) {
            if kind.credit() > 0 && s.session.is_some() && !s.stopped {
                s.restart();
            }
        }
        if self.drbg.is_some() && !self.paused {
            self.paused = true;
            self.refused = false;
        }
        self.generation += 1;
        self.signals.push(Signal::Generation(self.generation));
    }

    /// What ends a closed gate or a pause.
    fn unblock(&mut self, now: u64) {
        let needs = if self.drbg.is_none() {
            GATE_BITS
        } else {
            RESEED_BITS
        };
        let blocked = self.drbg.is_none() || self.paused;
        if blocked && !self.ended && self.total() >= needs {
            self.reseed(now);
        }
    }

    fn settle(&mut self, now: u64) {
        self.unblock(now);
        if self.drbg.is_some() && !self.paused {
            let enough = self.physical() >= RESEED_BITS;
            self.waiting = match self.waiting {
                Some((until, _)) if !enough => Some((until, false)),
                Some((_, false)) => {
                    self.signals.push(Signal::Physical);
                    Some((now + HOLD, true))
                }
                Some((until, true)) if now >= until => None,
                other => other,
            };
            let held = self.waiting.is_some_and(|(until, _)| now < until);
            if self.due(now) && !held && self.total() >= RESEED_BITS {
                self.reseed(now);
            }
        }
        self.demands(now);
    }

    pub fn submit(
        &mut self,
        kind: Kind,
        session: u64,
        samples: &[u8],
        now: u64,
        world: &World,
    ) -> Result<bool, Refused> {
        self.look(world);
        self.settle(now);
        let Some(at) = USED.iter().position(|&k| k == kind) else {
            return Err(Refused::Stopped);
        };
        let s = &mut self.sources[at];
        if s.stopped || self.ended {
            return Err(Refused::Stopped);
        }
        if s.session != Some(session) {
            // What it earned on the last session stays.
            let earned = self.credit(at);
            let s = &mut self.sources[at];
            s.session = Some(session);
            s.given = false;
            s.restart();
            s.earned = earned;
        }
        let s = &self.sources[at];
        let again = kind == Kind::PersistedSeed && s.given;
        if again || kind.credit() > 0 && !self.wants(at, now) {
            return Err(Refused::NotWanted);
        }
        if samples.is_empty() {
            self.demands(now);
            return Ok(self.wants(at, now));
        }
        let s = &mut self.sources[at];
        s.given = true;
        s.ever = true;
        if kind.cutoffs().is_some() {
            let (alarm, over) = s.test(kind, samples);
            if alarm || over {
                s.alarms += 1;
                s.restart();
                s.stopped = over || s.alarms >= ALARMS;
            } else if !s.healthy {
                s.earns_from = s.run.len();
                s.healthy = s.run.len() >= START_UP as usize;
            }
        }
        match &mut self.drbg {
            Some(g) if kind == Kind::PersistedSeed => g.generate(&mut [], samples).unwrap(),
            _ => self.absorb(kind as u8, samples),
        }
        self.settle(now);
        Ok(self.wants(at, now))
    }

    /// Forgets all that gives output or credit. What `status` tells of the
    /// sources' states and alarms stays.
    pub fn stop(&mut self) {
        self.ended = true;
        self.pool = FIRST.to_vec();
        (self.drbg, self.paused) = (None, false);
        (self.waiting, self.refused) = (None, false);
        for s in &mut self.sources {
            s.earned = 0;
            s.spent = s.run.len();
        }
    }

    fn blocked(&mut self, now: u64) -> Option<Refusal> {
        let waits = match (&self.drbg, self.paused) {
            (None, _) => Waits::Gate,
            (_, true) => Waits::Reseed,
            _ => return None,
        };
        self.refused = true;
        self.demands(now);
        Some(Refusal::NotYet(waits))
    }

    pub fn generate(&mut self, length: usize, now: u64, world: &World) -> Result<Vec<u8>, Refusal> {
        if length == 0 || length > OUTPUT {
            return Err(Refusal::BadLength);
        }
        self.look(world);
        self.settle(now);
        if let Some(refusal) = self.blocked(now) {
            return Err(refusal);
        }
        let mut octets = vec![0; length];
        self.drbg
            .as_mut()
            .unwrap()
            .generate(&mut octets, &[])
            .unwrap();
        Ok(octets)
    }

    pub fn generate_pr(
        &mut self,
        length: usize,
        now: u64,
        world: &World,
    ) -> Result<Vec<u8>, Refusal> {
        if length == 0 || length > OUTPUT {
            return Err(Refusal::BadLength);
        }
        self.look(world);
        self.unblock(now);
        if let Some(refusal) = self.blocked(now) {
            return Err(refusal);
        }
        if self.physical() < RESEED_BITS {
            if self.waiting.is_none_or(|(_, told)| told) {
                self.waiting = Some((now + HOLD, false));
            }
            self.settle(now);
            return Err(Refusal::NotYet(Waits::Physical));
        }
        self.reseed(now);
        self.waiting = None;
        let mut octets = vec![0; length];
        self.drbg
            .as_mut()
            .unwrap()
            .generate(&mut octets, &[])
            .unwrap();
        Ok(octets)
    }

    pub fn status(&mut self, now: u64, world: &World) -> Status {
        self.look(world);
        self.demands(now);
        let waits_for = if self.refused && self.drbg.is_none() {
            Some(Waits::Gate)
        } else if self.refused && self.paused {
            Some(Waits::Reseed)
        } else if matches!(self.waiting, Some((_, false))) {
            Some(Waits::Physical)
        } else {
            None
        };
        let mut at = 0;
        let sources = USED.map(|kind| {
            let s = &self.sources[at];
            let state = match (s.session, kind.cutoffs()) {
                _ if s.stopped => State::Stopped,
                (None, _) => State::Absent,
                (_, None) if s.ever => State::Untested,
                (_, None) => State::Absent,
                _ if s.healthy => State::Healthy,
                _ => State::Starting,
            };
            at += 1;
            SourceStatus {
                kind,
                state,
                alarms: s.alarms,
                credit: self.credit(at - 1),
            }
        });
        Status {
            open: self.drbg.is_some(),
            waits_for,
            credit: self.total(),
            physical: self.physical(),
            sources,
            generation: self.generation,
            resumes: self.resumes,
            new_machines: self.new_machines,
            detects_new_machine: self.detects,
        }
    }
}

/// The service beside its model. Each call is made on both, and must come to
/// the same.
///
/// Beside that it holds the service to five rules that don't rest on the
/// model's way through a call:
///
/// - the gate opens once, and not before a source gave 384 octets more than a
///   start-up test, counted from the start or the last restore; and there is
///   no output before it;
/// - no output between a restore and 256 such octets;
/// - no output, and no gate, after a stop;
/// - no two outputs of eight octets or more are equal;
/// - a source that was sent away finds demand's count moved once it is
///   wanted.
pub struct Pair {
    pub service: Entropy,
    pub model: Model,
    pub world: World,
    pub now: u64,
    /// The octets of each source since the start or the last restore.
    since: [u64; ROWS],
    /// Whether the gate is open, and the restores that were noticed.
    opened: bool,
    ended: bool,
    seen: (u64, Option<[u8; 16]>),
    outputs: std::collections::BTreeSet<Vec<u8>>,
    /// Demand's counts, and each source's count when it was sent away.
    demand: [u64; ROWS],
    away: [Option<u64>; ROWS],
}

impl Pair {
    pub fn new(firmware: Option<&[u8]>, machine: Option<[u8; 16]>) -> Self {
        let mut world = World {
            machine,
            ..World::default()
        };
        let model = Model::new(firmware, &world);
        Self {
            service: Entropy::new(firmware, &mut world),
            model,
            seen: (world.restores, world.machine),
            world,
            now: 0,
            since: [0; ROWS],
            opened: false,
            ended: false,
            outputs: Default::default(),
            demand: [0; ROWS],
            away: [None; ROWS],
        }
    }

    /// Compares what the two asked for, and their states.
    fn same(&mut self) {
        let signals = std::mem::take(&mut self.world.signals);
        assert_eq!(signals, self.model.signals, "the signals differ");
        self.model.signals.clear();
        for s in &signals {
            match s {
                Signal::Demand(kind) => self.demand[kind.row().unwrap()] += 1,
                Signal::Gate => {
                    let most = self.most();
                    assert!(most >= GATE_BITS.into(), "the gate opens at {most} bits");
                    assert!(!self.opened, "the gate opens twice");
                    assert!(!self.ended, "the gate opens after a stop");
                    self.opened = true;
                }
                _ => {}
            }
        }
    }

    /// Whether every source that was sent away, and is wanted now, was told.
    /// Only after a call that looks at what is due.
    fn told(&self) {
        for (at, away) in self.away.iter().enumerate() {
            if let Some(count) = away
                && self.model.wants(at, self.now)
            {
                assert!(self.demand[at] > *count, "{:?} isn't told", USED[at]);
            }
        }
    }

    /// What a call finds that looks at the world.
    fn before(&mut self) -> World {
        if self.seen != (self.world.restores, self.world.machine) {
            self.since = [0; ROWS];
        }
        self.world.clone()
    }

    /// The same for a request for output. One with a bad length is refused
    /// before the service looks, and a restore isn't noticed: if the machine's
    /// ID is the old one again by the next call, it never is.
    fn asked(&mut self, length: usize) -> World {
        if length == 0 || length > OUTPUT {
            return self.world.clone();
        }
        self.before()
    }

    fn after(&mut self) {
        self.seen = (self.world.restores, self.world.machine);
    }

    pub fn submit(&mut self, kind: Kind, session: u64, samples: &[u8]) -> Result<bool, Refused> {
        let world = self.before();
        let want = self.model.submit(kind, session, samples, self.now, &world);
        let got = self
            .service
            .submit(kind, session, samples, self.now, &mut self.world);
        assert_eq!(got, want, "{kind:?}, {} octets", samples.len());
        if let Some(at) = kind.row() {
            self.since[at] += samples.len() as u64;
            self.away[at] = match got {
                Ok(false) | Err(Refused::NotWanted) => Some(self.demand[at]),
                _ => None,
            };
        }
        self.same();
        self.told();
        self.after();
        got
    }

    /// The node shuts down. It looks at nothing, and tells nobody.
    pub fn stop(&mut self) {
        self.model.stop();
        self.service.stop();
        self.ended = true;
        self.same();
    }

    pub fn is_stopped(&self) -> bool {
        self.ended
    }

    /// The most bits that the sources can have earned.
    fn most(&self) -> u64 {
        let earned = |at: usize| match USED[at].credit() {
            0 => 0,
            _ => self.since[at].saturating_sub(START_UP.into()),
        };
        (0..ROWS).map(earned).sum()
    }

    fn output(&mut self, got: &[u8]) {
        assert!(self.opened, "output before the gate");
        assert!(!self.ended, "output after a stop");
        let most = self.most();
        assert!(most >= RESEED_BITS.into(), "output after {most} bits");
        if got.len() >= 8 {
            assert!(self.outputs.insert(got.to_vec()), "an output came twice");
        }
    }

    fn drawn(
        &mut self,
        got: Result<Vec<u8>, Refusal>,
        want: Result<Vec<u8>, Refusal>,
    ) -> Result<Vec<u8>, Refusal> {
        assert_eq!(got, want, "the outputs differ");
        self.same();
        if got == Err(Refusal::BadLength) {
            return got;
        }
        self.told();
        if let Ok(octets) = &got {
            self.output(octets);
        }
        self.after();
        got
    }

    pub fn generate(&mut self, length: usize) -> Result<Vec<u8>, Refusal> {
        let world = self.asked(length);
        let want = self.model.generate(length, self.now, &world);
        let mut octets = vec![0; length];
        let got = self
            .service
            .generate(0, &mut octets, self.now, &mut self.world);
        self.drawn(got.map(|()| octets), want)
    }

    pub fn generate_pr(&mut self, length: usize) -> Result<Vec<u8>, Refusal> {
        let world = self.asked(length);
        let want = self.model.generate_pr(length, self.now, &world);
        let mut octets = vec![0; length];
        let got = self
            .service
            .generate_pr(0, &mut octets, self.now, &mut self.world);
        self.drawn(got.map(|()| octets), want)
    }

    pub fn child(&mut self) -> Result<Vec<u8>, Refusal> {
        let world = self.before();
        let want = self.model.generate(SEED, self.now, &world);
        let got = self.service.child(0, self.now, &mut self.world);
        let got = got.map(|(seed, generation)| {
            assert_eq!(generation, self.model.generation);
            seed.to_vec()
        });
        self.drawn(got, want)
    }

    pub fn status(&mut self) -> Status {
        let world = self.before();
        let want = self.model.status(self.now, &world);
        let got = self.service.status(self.now, &mut self.world);
        assert_eq!(got, want, "the status differs");
        self.same();
        self.told();
        self.after();
        got
    }
}
