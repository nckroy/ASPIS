// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The simulation: jobs that register at random times, with limits, nested
//! scopes, pieces and pagers, some of them hostile, against a model of the
//! kernel's accounts and a simulated clock (`common/world.rs`, which checks
//! what must hold after each round).

mod common;
#[path = "common/untyped.rs"]
mod untyped;
#[path = "common/world.rs"]
mod world;

use aspis_memory::account::{Calls, Verdict};
use aspis_memory::pieces;
use aspis_memory::reclaim::Ms;
use aspis_memory::rows::Words;
use aspis_memory::server::{Call, Reply};
use aspis_memory::settings::*;
use common::{Rng, runs};
use world::{Pager, Seen, World};

const SEEDS: u64 = 1_000;
const STEPS: u64 = 2_000;
const FLOORS: u64 = MIN_LOW_WATERMARK_PAGES as u64;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    /// Takes and gives memory, and waits as it is told.
    Honest,
    /// As above, and its pages are a cache's.
    Cache,
    /// Takes all it can get, by faults and by calls, and gives nothing back.
    Greedy,
    /// Calls all the time.
    Flood,
    /// Takes pieces, and fills them while they are taken back.
    Filler,
}

struct Tenant {
    job: usize,
    kind: Kind,
    /// When it calls next, if it does as it is told.
    calls_at: Ms,
    cut: bool,
}

struct Sim<'w> {
    w: World<'w>,
    calls: Calls,
    tenants: Vec<Tenant>,
    /// Jobs that aren't registered, with others inside.
    services: Vec<usize>,
    /// How many hostile jobs there are among 100.
    hostile: u64,
    /// How many times a greedy job touches new pages in one go.
    greed: u64,
    most: usize,
    cuts: u64,
    full: u64,
}

impl<'w> Sim<'w> {
    fn new(seed: u64, words: &'w Words) -> Sim<'w> {
        let mut rng = Rng::new(seed);
        let reclaim_within_ms = 50 + rng.below(950) as u32;
        let settings = Wanted {
            low_watermark_pages: (FLOORS + rng.below(2_000)) as u32,
            reclaim_within_ms,
            pressure_wait_ms: 1 + rng.below(100).min(u64::from(reclaim_within_ms) - 1) as u32,
            pager_within_ms: 50 + rng.below(3_000) as u32,
            lending_batch_pages: [1, 64, 64, 200][rng.below(4) as usize],
        };
        let free = FLOORS + rng.below(3_000);
        let mut w = World::new(settings, words, free, seed ^ 0x5eed);
        let originals = [0, 1, 3, 10][rng.below(4) as usize];
        let mut pages = 0;
        for place in 0..originals {
            let bits = if rng.percent(70) {
                20 + rng.below(3) as u8
            } else {
                26
            };
            let used = rng.percent(50);
            w.add_original(place, bits, used);
            pages += pieces::pages(bits);
        }
        // Some of these runs give the store all that it asks for, and some
        // are short whatever comes.
        let greed = if rng.percent(50) {
            300
        } else {
            pages / 20 + 300
        };
        if originals == 0 {
            // Nothing is ever on its way, so nobody waits for it.
            w.bound -= Ms::from(GIVE_WITHIN_MS);
        }
        w.work_ms = (0, [5, 50, 1_000, 7_000][rng.below(4) as usize]);
        w.races = [0, 1, 5][rng.below(3) as usize];
        let mut sim = Sim {
            w,
            calls: Calls::new(),
            tenants: Vec::new(),
            services: Vec::new(),
            hostile: [0, 20, 60][rng.below(3) as usize],
            greed,
            most: [3, 10, 40][rng.below(3) as usize],
            cuts: 0,
            full: 0,
        };
        for _ in 0..sim.most / 3 {
            sim.arrive();
        }
        sim
    }

    fn below(&mut self, n: u64) -> u64 {
        self.w.rng.below(n)
    }

    /// A job starts, inside another or not.
    fn arrive(&mut self) {
        self.tenants.retain(|t| !self.w.jobs[t.job].gone());
        if self.tenants.len() >= self.most {
            return;
        }
        let spare = self.w.free.saturating_sub(FLOORS);
        let reserved = self.below(200).min(spare);
        let extra = [0, 10, 100, 2_000, 1 << 30][self.below(5) as usize];
        let (mut parent, mut within) = (None, 0);
        match self.below(10) {
            0..=2 => {
                let limit = reserved + extra + self.below(1_000);
                let service = match self.services.last() {
                    Some(&s) if self.w.rng.percent(50) => s,
                    _ => {
                        let s = self.w.make(None, 0, limit);
                        self.services.push(s);
                        s
                    }
                };
                parent = Some(service);
            }
            3..=4 if !self.tenants.is_empty() => {
                let at = self.below(self.tenants.len() as u64) as usize;
                let job = self.tenants[at].job;
                parent = Some(job);
                // Its manager says so, but one may forget.
                if self.w.rng.percent(80) {
                    within = self.w.jobs[job].number.unwrap().0;
                }
            }
            _ => {}
        }
        let job = match parent {
            Some(p) => {
                // A part of its parent's reservation, if that is free.
                let j = &self.w.jobs[p];
                if j.gone() {
                    return;
                }
                let r = reserved.min(j.free).min(j.reserved - j.piece_reserved);
                let limit = (r + extra).min(j.limit);
                self.w.make(parent, r, limit)
            }
            None => self.w.make(None, reserved, reserved + extra),
        };
        // Its manager gives it pieces of its own first, sometimes more than
        // have a record inside the job.
        if parent.is_none() && self.w.rng.percent(40) {
            for _ in 0..1 + self.below(12) {
                let pages = 1 << self.below(5);
                self.w.give_piece(job, pages);
            }
        }
        // The root server may lend it something before it is registered.
        let spare = self.w.free.saturating_sub(FLOORS);
        let early = self.below(20).min(spare);
        self.w.lend(job, early);
        if self.w.register(job, within).is_none() {
            self.full += 1;
            self.w.end(job);
            return;
        }
        let kind = if self.w.rng.percent(self.hostile) {
            [Kind::Greedy, Kind::Flood, Kind::Filler][self.below(3) as usize]
        } else if self.w.rng.percent(50) {
            Kind::Cache
        } else {
            Kind::Honest
        };
        self.tenants.push(Tenant {
            job,
            kind,
            calls_at: 0,
            cut: false,
        });
        let bad = kind != Kind::Cache && kind != Kind::Honest;
        for _ in 0..self.below(4) {
            let ms = 1 + self.below(300);
            let pager = match self.below(6) {
                0..=2 if bad => [Pager::Silent, Pager::Deaf, Pager::Liar][self.below(3) as usize],
                0 => Pager::Busy(ms),
                _ => Pager::Honest(ms / 10),
            };
            if self.w.jobs[job].gone() {
                break;
            }
            self.w.add_pager(job, pager);
        }
    }

    fn leave(&mut self) {
        if self.tenants.is_empty() {
            return;
        }
        let at = self.below(self.tenants.len() as u64) as usize;
        let job = self.tenants[at].job;
        let inside = |j: &world::Job| j.parent == Some(job) && !j.ended;
        if self.w.jobs[job].gone() || self.w.jobs.iter().any(inside) {
            return;
        }
        if self.w.rng.percent(50) {
            // Its end takes a while. S sees for itself when it is over.
            let ms = self.below(100);
            self.w.begin_end(job, ms);
            return;
        }
        self.w.end(job);
        if self.w.rng.percent(50) {
            // It may have seen that already.
            let n = self.w.jobs[job].number.unwrap().0;
            let _ = self.w.server.unregister(n, true);
        }
    }

    /// Threads touch new pages. A cache's are clean or dirty.
    fn touch(&mut self, at: usize) {
        let (job, kind) = (self.tenants[at].job, self.tenants[at].kind);
        let most = if kind == Kind::Greedy { self.greed } else { 60 };
        for _ in 0..1 + self.below(most) {
            let pages = 1 + self.below(3) as u32;
            let dirty = self.w.rng.percent(30);
            self.w.touch(job, pages, |j| match kind {
                Kind::Cache if dirty => &mut j.dirty,
                Kind::Cache => &mut j.clean,
                _ => &mut j.anonymous,
            });
            if self.w.jobs[job].wait.is_some() {
                break;
            }
        }
    }

    fn call(&mut self, at: usize) {
        let (job, kind) = (self.tenants[at].job, self.tenants[at].kind);
        let honest = matches!(kind, Kind::Honest | Kind::Cache);
        let now = self.w.now;
        if self.w.jobs[job].gone()
            || self.tenants[at].cut
            || honest && now < self.tenants[at].calls_at
        {
            return;
        }
        let number = self.w.jobs[job].number.unwrap();
        // One that it has, if it has any.
        let some = self.below(20) as u32;
        let mine = self.w.lent_pieces(job);
        let mine = mine.get(some as usize % mine.len().max(1));
        let mine = mine.map_or(some, |l| l.number);
        if kind == Kind::Filler {
            self.w.fill(job, mine, true);
        }
        let what = match self.below(10) {
            0..=1 => {
                let most = if honest { 100 } else { 100_000 };
                Call::Pages {
                    count: self.below(most) as u32,
                }
            }
            2..=6 => Call::Piece {
                number: self.below(20) as u32,
                bits: 12 + [self.below(4), self.below(15)][self.below(2) as usize] as u8,
            },
            7..=8 => Call::Release { number: mine },
            _ => Call::Info,
        };
        let told = match self.calls.arrives(number, now) {
            Verdict::Serve => {
                let reply = self.w.call(job, what);
                if let (Reply::Piece(_), Call::Piece { number, .. }) = (reply, what) {
                    let empty = self.w.rng.percent(20);
                    self.w.fill(job, number, empty);
                }
                if let (Reply::Released, Call::Release { number }) = (reply, what)
                    && kind == Kind::Filler
                {
                    self.w.fill(job, number, false);
                }
                self.calls.took(number, 20 + self.w.rng.below(200), now);
                match reply {
                    Reply::Exhausted { retry_after_ms } => Some(retry_after_ms),
                    _ => None,
                }
            }
            Verdict::Exhausted { retry_after_ms } => {
                self.calls.took(number, 20, now);
                Some(retry_after_ms)
            }
            Verdict::CutOff => {
                assert!(!honest, "it did as it was told");
                self.tenants[at].cut = true;
                self.cuts += 1;
                None
            }
            Verdict::Gone => panic!("it was cut off before"),
        };
        if let Some(ms) = told {
            self.tenants[at].calls_at = now + Ms::from(ms);
        }
    }

    /// A hostile job registers one of its pagers again.
    fn swap(&mut self, at: usize) {
        let (job, kind) = (self.tenants[at].job, self.tenants[at].kind);
        let j = &self.w.jobs[job];
        let bad = kind != Kind::Cache && kind != Kind::Honest;
        if let (true, false, Some(&p)) = (bad, j.gone(), j.pagers.first()) {
            self.w.remove_pager(job, p.number);
            if !self.w.jobs[job].gone() {
                self.w.add_pager(job, p.kind);
            }
        }
    }

    fn step(&mut self) {
        self.w.issue_sessions(50);
        let some = |s: &mut Sim| s.below(s.tenants.len().max(1) as u64) as usize;
        let at = some(self);
        let what = self.below(100);
        if what < 6 {
            self.arrive();
        } else if self.tenants.is_empty() {
            return;
        }
        match what {
            0..6 => {}
            6..9 => self.leave(),
            9..45 => self.touch(at),
            45..58 => {
                // A job needs less for a while.
                let n = self.below(100);
                let j = &mut self.w.jobs[self.tenants[at].job];
                if self.tenants[at].kind != Kind::Greedy {
                    let n = n.min(j.anonymous);
                    j.anonymous -= n;
                    j.free += n;
                }
            }
            58..80 => {
                let times = if self.tenants[at].kind == Kind::Flood {
                    100
                } else {
                    1
                };
                for _ in 0..times {
                    self.call(at);
                }
            }
            80..92 => {
                let number = self.below(20) as u32;
                let filler = self.tenants[at].kind == Kind::Filler;
                let empty = self.w.rng.percent(if filler { 20 } else { 80 });
                self.w.fill(self.tenants[at].job, number, empty);
            }
            92..96 => {
                // The root server and its guard lend too, down to where they
                // stop.
                let spare = self.w.free.saturating_sub(FLOORS);
                let n = self.below(100).min(spare);
                self.w.lend(self.tenants[at].job, n);
            }
            96..98 => self.swap(at),
            _ => {
                if self.w.rng.percent(10) {
                    self.w.check_floors();
                }
            }
        }
        let ms = [0, 0, 1, 2, 5, 10, 30][self.below(7) as usize];
        self.w.run(ms);
    }

    /// Nobody asks for more. Every request is answered, S rests, and once
    /// every job has ended all the memory is back.
    fn finish(mut self) -> (Seen, u64, u64) {
        self.w.check_floors();
        self.w.races = 0;
        for _ in 0..200 {
            self.w.run(100);
            // Refused threads ask no more, but the kernel may have asked for
            // another meanwhile.
            if self.w.jobs.iter().all(|j| j.wait.is_none()) && self.w.next_round.is_none() {
                break;
            }
        }
        assert!(self.w.jobs.iter().all(|j| j.wait.is_none()), "one waits");
        assert_eq!(self.w.next_round, None, "S has no rest");
        for job in (0..self.w.jobs.len()).rev() {
            if !self.w.jobs[job].ended {
                self.w.end(job);
            }
        }
        // S looks at its jobs when something comes.
        for t in &self.tenants {
            let n = self.w.jobs[t.job].number.unwrap().0;
            let _ = self.w.server.unregister(n, true);
        }
        self.w.issue_sessions(100);
        self.w.round();
        self.w.run(200_000);
        assert_eq!(self.w.server.rows().used().count(), 0);
        let whole = self.w.untyped.whole().len();
        assert_eq!(self.w.server.pieces().whole_originals(), whole);
        assert_eq!(
            whole,
            self.w.untyped.keep.len() + self.w.untyped.top_slots()
        );
        (self.w.seen, self.cuts, self.full)
    }
}

struct Named(u64);

impl Drop for Named {
    fn drop(&mut self) {
        if std::thread::panicking() {
            println!("seed {}", self.0);
        }
    }
}

fn run(seed: u64) -> (Seen, u64, u64) {
    let _named = Named(seed);
    let words = Words::default();
    let mut sim = Sim::new(seed, &words);
    for _ in 0..STEPS {
        sim.step();
    }
    sim.finish()
}

#[test]
fn no_job_can_hold_up_or_starve_another() {
    let seeds = runs(SEEDS);
    let (mut all, mut cuts, mut full) = (Seen::default(), 0, 0);
    // Four threads, since CI's machines have as many processors.
    const THREADS: u64 = 4;
    std::thread::scope(|s| {
        let part = |n: u64| (0..seeds).filter(move |seed| seed % THREADS == n);
        let threads: Vec<_> = (0..THREADS)
            .map(|n| s.spawn(move || part(n).map(run).collect::<Vec<_>>()))
            .collect();
        for t in threads {
            for (seen, c, f) in t.join().expect("a seed failed") {
                all.add(&seen);
                cuts += c;
                full += f;
            }
        }
    });
    println!("{all:?}, {cuts} cut off, {full} times full");
    // The runs did something.
    for n in [all.lent, all.freed, all.refused, all.evicts, all.unheard] {
        assert!(n > SEEDS);
    }
    assert!(all.pieces > 20 * SEEDS);
    for n in [all.signals, all.gives, all.filled, all.judged] {
        assert!(n > SEEDS / 10);
    }
    assert!(all.dying > SEEDS / 50);
    for n in [cuts, full] {
        assert!(n > SEEDS / 10);
    }
}

/// Three runs that only the nightly's count reached. In 6947 a job's limit
/// eases while its own pagers are asked, and the node is short instead: S
/// refused it with no pass for the node. In 15391 jobs still race while the
/// floors are looked at, and in 18538 a pass failed just before a job asked.
#[test]
fn what_is_short_can_change_while_a_job_waits() {
    for seed in [6947, 15391, 18538] {
        run(seed);
    }
}

/// How many whole originals are left while jobs come and go for a million
/// steps (ADR 0074, Consequences). A report, which no number fails.
#[test]
#[ignore = "a report over a million steps: run it by name, in release"]
fn fragmentation_report() {
    const ORIGINALS: usize = 64;
    println!("sizes, jobs, step, whole originals of {ORIGINALS}, lent pages, pieces, refused");
    for (name, sizes) in [
        ("4 to 32 KiB", (12u64, 15u64)),
        ("4 KiB to 1 MiB", (12, 20)),
        ("4 KiB to 64 MiB", (12, 26)),
    ] {
        for jobs in [8, 24] {
            fragments(name, sizes, jobs, ORIGINALS);
        }
    }
}

fn fragments(name: &str, sizes: (u64, u64), jobs: u64, originals: usize) {
    const LONG: u64 = 1_000_000;
    let words = Words::default();
    // Pages are plenty, so nothing is given to the store.
    let mut w = World::new(DEFAULTS, &words, 1 << 20, 7);
    for place in 0..originals {
        w.add_original(place, 26, false);
    }
    let mut at: Vec<usize> = Vec::new();
    for _ in 0..jobs {
        let job = w.make(None, 0, 1 << 40);
        w.register(job, 0).unwrap();
        at.push(job);
    }
    let mut refused = 0u64;
    for step in 1..=LONG {
        let n = w.rng.below(jobs) as usize;
        let number = w.rng.below(16) as u32;
        // Few of the pieces are large.
        let bits = sizes.0 + w.rng.below(sizes.1 - sizes.0 + 1).min(w.rng.below(15));
        match w.rng.below(1_000) {
            0..500 => {
                let bits = bits as u8;
                match w.call(at[n], Call::Piece { number, bits }) {
                    Reply::Piece(_) => w.fill(at[n], number, false),
                    Reply::Exhausted { .. } => refused += 1,
                    _ => {}
                }
            }
            500..996 => {
                w.fill(at[n], number, true);
                w.call(at[n], Call::Release { number });
            }
            _ => {
                // One ends, and another takes its place.
                w.end(at[n]);
                w.issue_sessions(100);
                let job = w.make(None, 0, 1 << 40);
                w.run(20);
                if w.register(job, 0).is_none() {
                    w.issue_sessions(100);
                    w.register(job, 0).expect("a row");
                }
                at[n] = job;
            }
        }
        let ms = w.rng.below(3);
        w.run(ms);
        if step % (LONG / 5) == 0 {
            let lent: Vec<u8> = w.untyped.lent().map(|(c, _)| c.bits).collect();
            let sum: u64 = lent.iter().map(|&b| pieces::pages(b)).sum();
            println!(
                "{name}, {jobs}, {step}, {}, {sum}, {}, {refused}",
                w.server.pieces().whole_originals(),
                lent.len()
            );
        }
    }
}
