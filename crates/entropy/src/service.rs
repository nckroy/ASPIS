// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The service: what each request and each submission does (ADR 0076, rules
//! 2 to 11).
//!
//! Every call begins alike, so that whoever calls first notices what is due:
//!
//! 1. It looks for a restore. After one, all credit is gone, every source
//!    that earns credit is back at its start-up test, the generation is
//!    another, and there is no output until a reseed with 256 new bits.
//! 2. It does what the pool has the bits for: opens the gate, reseeds, or
//!    says that there is physical entropy.
//!
//! A submission does step 2 once more at its end, so its bits count at once.
//!
//! [`Entropy::stop`] ends all of it for good, when the node shuts down.

use aspis_crypto::Zeroizing;

#[cfg(feature = "hook")]
use crate::hook::Hook;
use crate::{
    generator::Generator,
    health::{Health, Verdict},
    limits::{
        ALARMS, GATE_BITS, HOLD, INTERVAL_MAX, INTERVAL_MIN, OUTPUT, RESEED_BITS, SEED, SUBMISSION,
    },
    pool::{Input, Pool},
    source::{Kind, ROWS, SourceStatus, State, USED},
};

/// What the generator is made for.
pub const PERSONALIZATION: &[u8] = b"ASPIS entropy service, root generator, version 1";
/// What goes into it beside the pool's digest at each reseed.
pub const RESEED: &[u8] = b"ASPIS entropy service, reseed, version 1";

/// What the service reaches outside itself: its eventcounts, the page with
/// the generation, and the platform's generation ID.
pub trait Outside {
    /// The restore eventcount's count now. The one holder of its write right
    /// advances it at each resume, and the service at each new machine.
    fn restores(&mut self) -> u64;

    /// The platform's generation ID now: another one is a new virtual
    /// machine. It must be the same for as long as the machine is. None on
    /// every platform of M3: none of them has one.
    fn machine(&mut self) -> Option<[u8; 16]> {
        None
    }

    /// Does what the service asks for.
    fn signal(&mut self, signal: Signal);
}

/// What the service asks for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Signal {
    /// Advance the demand eventcount of this kind of source.
    Demand(Kind),
    /// Advance the gate's eventcount. It comes once.
    Gate,
    /// Advance the eventcount for physical entropy.
    Physical,
    /// Advance the eventcount for the reseed that ends a pause.
    Reseeded,
    /// Advance the restore eventcount by one, for a new machine.
    Restore,
    /// Write this generation to the page that clients read.
    Generation(u64),
}

/// What a refused request waits for. The values are `waits`' of
/// `aspis.entropy/1`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Waits {
    Gate = 1,
    Physical = 2,
    Reseed = 3,
}

/// Why a request gets nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// The length is 0, or over [`OUTPUT`].
    BadLength,
    NotYet(Waits),
}

/// Why a submission isn't taken.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refused {
    NotWanted,
    Stopped,
}

/// The seed of a client's own generator.
pub type Seed = Zeroizing<[u8; SEED]>;

/// What `status` tells. It holds no secret.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Status {
    pub open: bool,
    /// What a refused request waits for now. None if nobody was refused
    /// since that was last met.
    pub waits_for: Option<Waits>,
    /// The credited bits that no reseed has used.
    pub credit: u32,
    pub physical: u32,
    pub sources: [SourceStatus; ROWS],
    pub generation: u64,
    pub resumes: u32,
    pub new_machines: u32,
    pub detects_new_machine: bool,
}

/// The gate, and what is behind it.
enum Root {
    /// There is no generator yet.
    Sealed,
    Open(Generator),
    /// A restore came, or one seed has answered all that it may. The
    /// generator waits for a full reseed.
    Paused(Generator),
    /// The service was stopped ([`Entropy::stop`]). Nothing leads out of this.
    Ended,
}

/// A source.
struct Row {
    state: State,
    alarms: u32,
    /// None for a source that isn't tested.
    health: Option<Health>,
    /// The session of its last submission.
    session: Option<u64>,
    /// Whether this session gave the persisted seed.
    given: bool,
    /// Whether the service wanted its samples when it last looked.
    wanted: bool,
}

/// A request for physical entropy that was refused.
#[derive(Clone, Copy)]
struct Waiting {
    /// Until then no timed reseed takes the bits.
    until: u64,
    /// Whether the bits are there, and the client was told.
    told: bool,
}

/// The entropy service.
///
/// `now` is the uptime in milliseconds in every call. A clock that goes back
/// delays a reseed, and does no other harm.
pub struct Entropy {
    pool: Pool,
    root: Root,
    rows: [Row; ROWS],
    /// Counts the reseeds and the restores. 0: the gate never opened, and
    /// there was no restore.
    generation: u64,
    /// When the generator was made or last reseeded.
    reseeded: u64,
    waiting: Option<Waiting>,
    /// Whether a request was refused since the gate was closed, or since the
    /// pause began.
    refused: bool,
    /// The restore eventcount's count that has been dealt with.
    restores: u64,
    machine: Option<[u8; 16]>,
    detects: bool,
    resumes: u32,
    new_machines: u32,
    #[cfg(feature = "hook")]
    hook: Option<Hook>,
}

impl Entropy {
    /// The service at its start, with its gate closed. The firmware's seed,
    /// if there is one, is mixed in and earns nothing.
    pub fn new(firmware: Option<&[u8]>, out: &mut impl Outside) -> Self {
        let mut pool = Pool::new();
        if let Some(seed) = firmware {
            pool.absorb(Input::Firmware, seed);
        }
        let machine = out.machine();
        Self {
            pool,
            root: Root::Sealed,
            rows: USED.map(Row::new),
            generation: 0,
            reseeded: 0,
            waiting: None,
            refused: false,
            restores: out.restores(),
            machine,
            detects: machine.is_some(),
            resumes: 0,
            new_machines: 0,
            #[cfg(feature = "hook")]
            hook: None,
        }
    }

    /// The service of a test build that replays: its gate is open at once,
    /// and all of its output comes from `seed` ([`crate::hook`]). None: the
    /// seed isn't 32 to 64 octets long.
    #[cfg(feature = "hook")]
    pub fn with_hook(seed: &[u8], out: &mut impl Outside) -> Option<Self> {
        let mut service = Self::new(None, out);
        service.hook = Some(Hook::new(seed)?);
        for row in &mut service.rows {
            row.wanted = false;
        }
        service.advance(out);
        out.signal(Signal::Gate);
        Some(service)
    }

    /// The node shuts down: clears every secret, and closes the gate for good
    /// (ADR 0081, rule 4.8). From here on no request gets output, whatever a
    /// source gives or the platform does, and every source is stopped. It
    /// waits for nothing, and a second one changes nothing.
    ///
    /// Restores are noticed as before, since a client's own generator runs on
    /// and must stop at one.
    pub fn stop(&mut self) {
        // What is replaced clears itself.
        self.root = Root::Ended;
        self.pool = Pool::new();
        for (row, kind) in self.rows.iter_mut().zip(USED) {
            row.health = Row::new(kind).health;
        }
        self.waiting = None;
        self.refused = false;
        #[cfg(feature = "hook")]
        {
            self.hook = None;
        }
    }

    /// The next call for `client` is its request `id`, which the client may
    /// have made before: then it gets the same octets again. Without the
    /// seed set, it does nothing.
    #[cfg(feature = "hook")]
    pub fn begin(&mut self, client: u32, id: [u8; 16]) {
        if let Some(hook) = &mut self.hook {
            hook.begin(client, id);
        }
    }

    /// Takes samples from a source. `kind` is what the source is, as the
    /// service's program knows it, and `session` which of its sessions the
    /// submission came on. Whether more is wanted from it.
    ///
    /// The samples that raise an alarm are mixed in, and earn nothing. So
    /// are all of a submission's samples if the start-up test still ran when
    /// it came, even if it ends the test.
    pub fn submit(
        &mut self,
        kind: Kind,
        session: u64,
        samples: &[u8],
        now: u64,
        out: &mut impl Outside,
    ) -> Result<bool, Refused> {
        self.notice(now, out);
        let Some(at) = kind.row() else {
            return Err(Refused::Stopped);
        };
        if matches!(self.root, Root::Ended) {
            return Err(Refused::Stopped);
        }
        let row = &mut self.rows[at];
        if row.state == State::Stopped {
            return Err(Refused::Stopped);
        }
        if row.session.replace(session) != Some(session) {
            row.given = false;
            row.restart();
        }
        if kind == Kind::PersistedSeed && row.given {
            return Err(Refused::NotWanted);
        }
        if kind.credit() > 0 && !self.wants(at, now) {
            return Err(Refused::NotWanted);
        }
        if samples.is_empty() {
            self.demands(now, out);
            return Ok(self.wants(at, now));
        }
        #[cfg(feature = "hook")]
        if self.hook.is_some() {
            // It gets its usual answer, and what it gave is dropped.
            self.rows[at].given = true;
            return Ok(false);
        }
        self.take(at, kind, samples);
        self.settle(now, out);
        Ok(self.wants(at, now))
    }

    /// Tests samples, mixes them in, and credits them.
    fn take(&mut self, at: usize, kind: Kind, samples: &[u8]) {
        let row = &mut self.rows[at];
        row.given = true;
        if let Some(health) = &mut row.health {
            let starting = health.starting();
            match health.test(samples) {
                Verdict::Fine if starting => {
                    if !health.starting() {
                        row.state = State::Healthy;
                    }
                }
                Verdict::Fine => {
                    let octets = samples.len().min(SUBMISSION) as u32;
                    self.pool.earn(at, octets * kind.credit());
                }
                verdict => {
                    row.alarms = row.alarms.saturating_add(1);
                    if verdict == Verdict::StartsOver || row.alarms >= ALARMS {
                        row.state = State::Stopped;
                    } else {
                        row.restart();
                    }
                    self.pool.forfeit(at);
                }
            }
        } else {
            row.state = State::Untested;
        }
        // The persisted seed counts at once: the output that replaces it on
        // the disk follows its answer (ADR 0076, rule 11). The pool may not
        // be used up for a long time.
        if kind == Kind::PersistedSeed
            && let Root::Open(g) | Root::Paused(g) = &mut self.root
            && g.generate(&mut [], samples).is_ok()
        {
            return;
        }
        self.pool.absorb(Input::Source(kind), samples);
    }

    /// Fills `octets`. `client` names the grant that the request came on:
    /// only the seed hook uses it.
    pub fn generate(
        &mut self,
        client: u32,
        octets: &mut [u8],
        now: u64,
        out: &mut impl Outside,
    ) -> Result<(), Refusal> {
        length(octets)?;
        self.notice(now, out);
        #[cfg(feature = "hook")]
        if let Some(hook) = &mut self.hook {
            hook.generate(client, octets, false);
            return Ok(());
        }
        let _ = client;
        self.draw(octets, now, out)
    }

    /// Reseeds with at least 256 bits from physical sources alone, and fills
    /// `octets` right after: for a long-lived key.
    pub fn generate_pr(
        &mut self,
        client: u32,
        octets: &mut [u8],
        now: u64,
        out: &mut impl Outside,
    ) -> Result<(), Refusal> {
        length(octets)?;
        // Not `notice`: a timed reseed would use up the bits.
        self.look(out);
        #[cfg(feature = "hook")]
        if let Some(hook) = &mut self.hook {
            hook.generate(client, octets, true);
            return Ok(());
        }
        let _ = client;
        self.settle_pause(now, out);
        self.root(now, out)?;
        if self.pool.physical() < RESEED_BITS {
            if self.waiting.is_none_or(|w| w.told) {
                self.waiting = Some(Waiting {
                    until: now.saturating_add(HOLD),
                    told: false,
                });
            }
            self.settle(now, out);
            return Err(Refusal::NotYet(Waits::Physical));
        }
        self.reseed(now, out);
        // Whoever else waits asks again, and is refused again.
        self.waiting = None;
        self.draw(octets, now, out)
    }

    /// A seed for a client's own generator, and the generation that it
    /// belongs to.
    pub fn child(
        &mut self,
        client: u32,
        now: u64,
        out: &mut impl Outside,
    ) -> Result<(Seed, u64), Refusal> {
        let mut seed = Zeroizing::new([0; SEED]);
        self.generate(client, &mut seed[..], now, out)?;
        Ok((seed, self.generation))
    }

    /// How the service is. It looks for a restore first, and for nothing
    /// else.
    pub fn status(&mut self, now: u64, out: &mut impl Outside) -> Status {
        self.look(out);
        self.demands(now, out);
        let open = matches!(self.root, Root::Open(_) | Root::Paused(_));
        #[cfg(feature = "hook")]
        let open = open || self.hook.is_some();
        let waits_for = match self.root {
            Root::Sealed | Root::Ended if self.refused => Some(Waits::Gate),
            Root::Paused(_) if self.refused => Some(Waits::Reseed),
            _ => self.waiting.filter(|w| !w.told).map(|_| Waits::Physical),
        };
        let mut at = 0;
        let sources = USED.map(|kind| {
            let row = &self.rows[at];
            let status = SourceStatus {
                kind,
                state: row.state,
                alarms: row.alarms,
                credit: self.pool.earned(at),
            };
            at += 1;
            status
        });
        Status {
            open,
            waits_for,
            credit: self.pool.total(),
            physical: self.pool.physical(),
            sources,
            generation: self.generation,
            resumes: self.resumes,
            new_machines: self.new_machines,
            detects_new_machine: self.detects,
        }
    }

    // ---- The generator --------------------------------------------------

    /// The generator, if it may give output now. **This is the gate:** no
    /// other function gives a generator that output is drawn from.
    fn root(&mut self, now: u64, out: &mut impl Outside) -> Result<&mut Generator, Refusal> {
        if !matches!(self.root, Root::Open(_)) {
            self.refused = true;
            self.demands(now, out);
        }
        match &mut self.root {
            Root::Open(g) => Ok(g),
            Root::Sealed | Root::Ended => Err(Refusal::NotYet(Waits::Gate)),
            Root::Paused(_) => Err(Refusal::NotYet(Waits::Reseed)),
        }
    }

    /// Fills `octets` from the generator.
    fn draw(&mut self, octets: &mut [u8], now: u64, out: &mut impl Outside) -> Result<(), Refusal> {
        let root = self.root(now, out)?;
        root.generate(octets, &[])
            .map_err(|_| Refusal::NotYet(Waits::Reseed))
    }

    /// Closes the generator until the next full reseed.
    fn pause(&mut self) {
        self.root = match core::mem::replace(&mut self.root, Root::Sealed) {
            Root::Open(g) => {
                self.refused = false;
                Root::Paused(g)
            }
            other => other,
        };
    }

    /// Uses the pool's digest and all of its credit: makes the generator, or
    /// reseeds it, and ends a pause.
    fn reseed(&mut self, now: u64, out: &mut impl Outside) {
        let digest = self.pool.take();
        let (root, signal) = match core::mem::replace(&mut self.root, Root::Sealed) {
            Root::Sealed => {
                let g = Generator::new(&digest, PERSONALIZATION);
                (g, Some(Signal::Gate))
            }
            Root::Open(mut g) => {
                g.reseed(&digest[..], RESEED);
                (g, None)
            }
            Root::Paused(mut g) => {
                g.reseed(&digest[..], RESEED);
                (g, Some(Signal::Reseeded))
            }
            Root::Ended => {
                self.root = Root::Ended;
                return;
            }
        };
        self.root = Root::Open(root);
        self.reseeded = now;
        self.advance(out);
        if let Some(signal) = signal {
            self.refused = false;
            out.signal(signal);
        }
    }

    /// The next generation.
    fn advance(&mut self, out: &mut impl Outside) {
        self.generation = self.generation.wrapping_add(1);
        out.signal(Signal::Generation(self.generation));
    }

    // ---- What every call begins with -------------------------------------

    /// Notices what is due.
    fn notice(&mut self, now: u64, out: &mut impl Outside) {
        self.look(out);
        self.settle(now, out);
    }

    /// Looks for a restore, and deals with it.
    fn look(&mut self, out: &mut impl Outside) {
        let count = out.restores();
        let resumes = count.wrapping_sub(self.restores);
        self.restores = count;
        self.resumes = self
            .resumes
            .saturating_add(u32::try_from(resumes).unwrap_or(u32::MAX));
        let machine = out.machine();
        let new = machine != self.machine;
        if new {
            self.machine = machine;
            self.new_machines = self.new_machines.saturating_add(1);
            self.pool
                .absorb(Input::Machine, &machine.unwrap_or([0; 16]));
            // Its own advance, which isn't a resume.
            self.restores = self.restores.wrapping_add(1);
            out.signal(Signal::Restore);
        }
        if resumes == 0 && !new {
            return;
        }
        // What was sampled before the restore is worth nothing: a copy of
        // this machine may hold the same. That goes for the pool, and for
        // the one submission that a driver may still have in hand, which the
        // start-up test takes without credit.
        self.pool.forfeit_all();
        for (row, kind) in self.rows.iter_mut().zip(USED) {
            if kind.credit() > 0 {
                row.restart();
            }
        }
        self.pause();
        // At once, and not only with the reseed: a client's own generator
        // must stop too.
        self.advance(out);
        #[cfg(feature = "hook")]
        if let Some(hook) = &mut self.hook {
            hook.restore();
            out.signal(Signal::Reseeded);
        }
    }

    /// Does what the pool has the bits for.
    fn settle(&mut self, now: u64, out: &mut impl Outside) {
        self.settle_pause(now, out);
        if matches!(self.root, Root::Open(_)) {
            let physical = self.pool.physical() >= RESEED_BITS;
            if let Some(w) = &mut self.waiting {
                if !physical {
                    // An alarm or a restore may have taken them back.
                    w.told = false;
                } else if !w.told {
                    *w = Waiting {
                        until: now.saturating_add(HOLD),
                        told: true,
                    };
                    out.signal(Signal::Physical);
                } else if now >= w.until {
                    // Nobody came for them.
                    self.waiting = None;
                }
            }
            let held = self.waiting.is_some_and(|w| now < w.until);
            if self.due(now) && !held && self.pool.total() >= RESEED_BITS {
                self.reseed(now, out);
            }
        }
        self.demands(now, out);
    }

    /// Opens the gate, or ends a pause, if there are the bits. A generator
    /// that has answered all that one seed may begins one.
    fn settle_pause(&mut self, now: u64, out: &mut impl Outside) {
        if matches!(&self.root, Root::Open(g) if g.spent()) {
            self.pause();
        }
        let needs = match self.root {
            Root::Sealed => GATE_BITS,
            Root::Paused(_) => RESEED_BITS,
            Root::Open(_) | Root::Ended => return,
        };
        if self.pool.total() >= needs {
            self.reseed(now, out);
        }
    }

    /// Whether a timed reseed is due.
    fn due(&self, now: u64) -> bool {
        now.saturating_sub(self.reseeded) >= interval(now)
    }

    // ---- Demand ------------------------------------------------------------

    /// Whether samples from the source of row `at` are of use: only from one
    /// that earns credit. Others may submit, and nobody waits for them.
    fn wants(&self, at: usize, now: u64) -> bool {
        #[cfg(feature = "hook")]
        if self.hook.is_some() {
            return false;
        }
        let row = &self.rows[at];
        let stopped = row.state == State::Stopped || matches!(self.root, Root::Ended);
        if USED[at].credit() == 0 || stopped {
            return false;
        }
        let starting = matches!(row.state, State::Absent | State::Starting);
        let reseed = self.due(now) && self.pool.total() < RESEED_BITS;
        let physical = self.waiting.is_some() && self.pool.physical() < RESEED_BITS;
        starting || !matches!(self.root, Root::Open(_)) || reseed || physical
    }

    /// Advances the demand of each source that began to be wanted.
    fn demands(&mut self, now: u64, out: &mut impl Outside) {
        for (at, kind) in USED.into_iter().enumerate() {
            let wants = self.wants(at, now);
            if wants && !self.rows[at].wanted {
                out.signal(Signal::Demand(kind));
            }
            self.rows[at].wanted = wants;
        }
    }

    /// For tests: lets the generator have answered `requests` requests.
    #[cfg(test)]
    pub(crate) fn has_answered(&mut self, requests: u64) {
        if let Root::Open(g) = &mut self.root {
            g.requests = requests;
        }
    }

    /// For tests: for each source that is tested, whether its tests hold
    /// nothing of what it gave.
    #[cfg(test)]
    pub(crate) fn holds_nothing(&self) -> [Option<bool>; ROWS] {
        let of = |row: &Row| row.health.as_ref().map(Health::holds_nothing);
        [0, 1, 2, 3, 4].map(|at| of(&self.rows[at]))
    }
}

impl Row {
    fn new(kind: Kind) -> Self {
        Self {
            state: State::Absent,
            alarms: 0,
            health: kind.cutoffs().map(|c| Health::new(c, kind.credit() > 0)),
            session: None,
            given: false,
            // Whoever comes first finds that it is wanted without waiting.
            wanted: kind.credit() > 0,
        }
    }

    /// Puts a tested source that gave something, or is about to, back at its
    /// start-up test. One that is stopped stays so.
    fn restart(&mut self) {
        if self.state == State::Stopped || self.session.is_none() {
            return;
        }
        if let Some(health) = &mut self.health {
            health.restart();
            self.state = State::Starting;
        }
    }
}

/// The time between timed reseeds: half the uptime, at least 1 s and at most
/// 60 s, as in Linux (ADR 0076, rule 6).
pub fn interval(now: u64) -> u64 {
    (now / 2).clamp(INTERVAL_MIN, INTERVAL_MAX)
}

/// Refuses an output's length before anything else is looked at, so a caller
/// that is wrong learns it at once.
fn length(octets: &[u8]) -> Result<(), Refusal> {
    if octets.is_empty() || octets.len() > OUTPUT {
        return Err(Refusal::BadLength);
    }
    Ok(())
}
