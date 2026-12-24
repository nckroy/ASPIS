// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The round and the time service together, among five servers that are
//! honest, wrong, silent, slow or malicious, in seeded runs: 2,000 seeds of
//! at most 2,000 events, `KSCHED_RUNS_SCALE` times as many nightly (ADR
//! 0088, rule 11).
//!
//! The node starts without a date, with a right one, or with one that is up
//! to three years wrong, from a person or from a stored record. In every run
//! this checks:
//!
//! - **With at most two liars, or with liars under one root alone, no false
//!   date is agreed on,** but for 1.7 s.
//! - **After a round that ended with a time, `now` refuses, or it is right**
//!   to within its uncertainty and 62 s, unless a person has insisted: that
//!   is, confirmed something else than the servers said in a dispute.
//! - The floor never falls but by a person's `go_back`.
//! - Every record can be read again.
//! - No server is asked again before its time, and no round takes longer
//!   than it may (common/model.rs).

mod common;
#[path = "common/model.rs"]
mod model;
#[path = "common/peer.rs"]
mod peer;
#[path = "../../time/tests/common/mod.rs"]
mod time;

use std::cell::RefCell;
use std::rc::Rc;

use aspis_interfaces::aspis::time::control::v1::types::Problem;
use aspis_nts::ke::Aead;
use aspis_nts::ntp::Unfit;
use aspis_nts::round::{Asker, NotTaken, Note, Why};
use aspis_time::clock::{NotAgreed, PERSON};
use aspis_time::keeper::Failure;
use aspis_time::record::{Record, Trust};
use model::{Model, Net, Service, Share, Shared, Stops, TRICKS, list};
use time::bench::{Bench, Disk, Mode};
use time::{DAY, HOUR, MINUTE, MS, Rng, S, World, build, date, runs};

/// The most that a result may be wrong by.
const FALSE: u128 = 1_700 * MS as u128;

/// How often each thing happened.
#[derive(Default, Debug)]
struct Seen {
    rounds: u64,
    taken: u64,
    /// Taken while two servers lied.
    two_liars: u64,
    /// A date that was over a minute wrong is right.
    repaired: u64,
    loading: u64,
    moved: u64,
    below: u64,
    ahead: u64,
    person: u64,
    none: u64,
    disagree: u64,
    one_root: u64,
    blocked: u64,
    wrong: u64,
    /// More liars than anything helps against, and they won.
    fooled: u64,
    /// Servers that wanted fewer questions, and people who sided with the
    /// servers in a dispute.
    kissed: u64,
    sided: u64,
    events: u64,
    most: u64,
    /// The longest round, in seconds, and the most often that a server was
    /// asked in an hour.
    longest: u64,
    often: usize,
}

impl Seen {
    fn add(&mut self, one: &Seen) {
        self.rounds += one.rounds;
        self.taken += one.taken;
        self.two_liars += one.two_liars;
        self.repaired += one.repaired;
        self.loading += one.loading;
        self.moved += one.moved;
        self.below += one.below;
        self.ahead += one.ahead;
        self.person += one.person;
        self.none += one.none;
        self.disagree += one.disagree;
        self.one_root += one.one_root;
        self.blocked += one.blocked;
        self.wrong += one.wrong;
        self.fooled += one.fooled;
        self.kissed += one.kissed;
        self.sided += one.sided;
        self.events += one.events;
        self.most = self.most.max(one.most);
        self.longest = self.longest.max(one.longest);
        self.often = self.often.max(one.often);
    }
}

struct Run {
    s: Share,
    net: Net,
    service: Service,
    rng: Rng,
    floor: i128,
    insisted: bool,
    /// How far the servers' time was wrong when it differed last from what a
    /// person said, and when it was handed in. None if they said something
    /// else since.
    said: Option<(i128, u64)>,
    /// Whether the liars can't set the date.
    safe: bool,
    /// Disputes that a person ended by saying what the servers did.
    sided: u64,
}

impl Run {
    fn confirm(&mut self, wrong: i128, go_back: bool) {
        let mut s = self.s.borrow_mut();
        let now = s.now();
        let time = s.bench.world.truth + wrong + self.rng.around(PERSON);
        let dispute = s.bench.clock.clock(now).problem == Some(Problem::NETWORK_DIFFERS);
        if s.bench.confirm(date(time), now, go_back).is_ok() {
            s.bench.vouched = wrong;
            if dispute || self.insisted {
                // Whoever says what the servers did hasn't insisted. By now
                // that is behind by every pause since.
                let slept = |at: u64| -> i128 {
                    let since = s.pauses.iter().filter(|p| p.0 >= at);
                    since.map(|p| i128::from(p.1)).sum()
                };
                let near = |(said, at): (i128, u64)| {
                    let apart = said - slept(at) - wrong;
                    apart.unsigned_abs() < 50 * u128::from(S)
                };
                let sides = self.said.is_some_and(near);
                self.sided += u64::from(sides);
                self.insisted = !sides;
            }
            if go_back {
                self.floor = 0;
            }
        }
    }

    /// Something from outside, now and then.
    fn meddle(&mut self) {
        match self.rng.below(100) {
            0..=9 => {
                self.net.addressed = !self.net.addressed;
                self.net.changes += 1;
            }
            10..=14 => {
                self.net.resolvers = self.rng.below(3) as usize;
                self.net.changes += 1;
            }
            15..=17 => {
                let time = self.rng.time(S, 40 * DAY);
                self.s.borrow_mut().pause(time);
            }
            18 => self.confirm(0, false),
            19 | 31..=36 => {
                // Somebody sees the dispute, and puts it right.
                let differs = {
                    let s = self.s.borrow();
                    s.bench.clock.clock(s.now()).problem == Some(Problem::NETWORK_DIFFERS)
                };
                if differs {
                    self.confirm(0, true);
                }
            }
            20..=21 => {
                let wrong = self.rng.around(1_000 * DAY);
                let back = self.rng.one_in(2);
                self.confirm(wrong, back);
            }
            22..=24 => {
                self.s.borrow_mut().bench.driver = self.rng.one_in(2).then_some(30 * S);
            }
            25..=30 => {
                let server = self.rng.below(5) as usize;
                self.net.models[server].stops = self.rng.pick(&[Stops::Never, Stops::Tcp]);
            }
            _ => {}
        }
    }

    /// What holds at any time, and after a round that ended with a time.
    fn check(&mut self, seen: &mut Seen) {
        let mut s = self.s.borrow_mut();
        let now = s.now();
        let status = s.bench.clock.status(now);
        let floor = status.floor.as_nanos();
        assert!(floor >= self.floor, "the floor fell");
        self.floor = floor;
        let record = s.bench.clock.record();
        assert_eq!(
            Record::decode(record.encode().unwrap().octets()),
            Ok(record)
        );
        let disturbed = s.disturbed;
        for (wrong, got) in std::mem::take(&mut s.handed) {
            let small = wrong.unsigned_abs() <= FALSE;
            if disturbed {
                // The machine stood still in the round.
                self.said = None;
                continue;
            }
            assert!(small || !self.safe, "{wrong} ns wrong, {got:?}");
            seen.fooled += u64::from(!small && got.is_ok());
            let settled = match got {
                Ok(_) => {
                    seen.taken += 1;
                    seen.two_liars +=
                        u64::from(self.net.models.iter().filter(|m| m.lies()).count() == 2);
                    true
                }
                Err(NotTaken::Refused(e)) => {
                    let n = match e {
                        NotAgreed::Loading => &mut seen.loading,
                        NotAgreed::ClockMoved => &mut seen.moved,
                        NotAgreed::BeforeFloor(_) => &mut seen.below,
                        NotAgreed::FarAhead(_) => &mut seen.ahead,
                        NotAgreed::PersonDiffers => &mut seen.person,
                        other => panic!("{other:?}"),
                    };
                    *n += 1;
                    match e {
                        NotAgreed::PersonDiffers => self.said = Some((wrong, now)),
                        NotAgreed::BeforeFloor(_) | NotAgreed::FarAhead(_) => self.said = None,
                        _ => {}
                    }
                    !matches!(e, NotAgreed::Loading | NotAgreed::ClockMoved)
                }
                Err(NotTaken::Gone) => unreachable!(),
            };
            if let Ok(answer) = s.bench.clock.now(now)
                && settled
                && small
                && !self.insisted
            {
                let off = (answer.time.as_nanos() - s.bench.world.truth).unsigned_abs();
                let most = u128::from(answer.uncertainty + 62 * S);
                assert!(off <= most, "{off} ns off after {got:?}");
            }
        }
        for note in std::mem::take(&mut s.notes) {
            match note {
                Note::NoAnswer => seen.none += 1,
                Note::Disagree => seen.disagree += 1,
                Note::OneRoot => seen.one_root += 1,
                Note::Kissed { .. }
                | Note::Failed {
                    why: Why::Unfit(Unfit::Kiss(_)),
                    ..
                } => seen.kissed += 1,
                Note::Wrong { server } => {
                    seen.wrong += 1;
                    let honest = !self.net.models[server].lies();
                    // Two that are a little off may agree with the edge of a
                    // wide answer, and a narrow one then has no part in it.
                    let near = |m: &Model| m.lies() && m.wrong.unsigned_abs() < 2 * FALSE;
                    let near = self.net.models.iter().any(near);
                    assert!(!honest || !self.safe || disturbed || near);
                }
                _ => {}
            }
        }
    }
}

/// Runs every `step`th seed from `first` on.
fn some_seeds(first: u64, step: u64) -> Seen {
    let mut seen = Seen::default();
    for seed in (first..runs(2_000)).step_by(step as usize) {
        let run = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| run(seed, &mut seen)));
        if let Err(e) = run {
            eprintln!("no_false_date: seed {seed}");
            std::panic::resume_unwind(e);
        }
    }
    seen
}

#[test]
fn no_false_date() {
    let threads = std::thread::available_parallelism().map_or(1, usize::from);
    let threads = threads.min(16) as u64;
    let mut seen = Seen::default();
    std::thread::scope(|scope| {
        let all: Vec<_> = (0..threads)
            .map(|first| scope.spawn(move || some_seeds(first, threads)))
            .collect();
        for one in all {
            match one.join() {
                Ok(one) => seen.add(&one),
                Err(e) => std::panic::resume_unwind(e),
            }
        }
    });
    seen.longest /= S;
    println!("{seen:?}");
    for n in [
        seen.taken,
        seen.two_liars,
        seen.repaired,
        seen.loading,
        seen.moved,
        seen.below,
        seen.ahead,
        seen.person,
        seen.none,
        seen.disagree,
        seen.one_root,
        seen.blocked,
        seen.wrong,
        seen.fooled,
        seen.kissed,
        seen.sided,
    ] {
        assert!(n >= 20, "{seen:?}");
    }
    assert!(seen.often <= 30, "{seen:?}");
}

/// Five servers, of which up to `liars` have a wrong time.
fn servers(rng: &mut Rng) -> Vec<Model> {
    let mut models: Vec<_> = (0..5)
        .map(|_| Model::honest(rng.below(3) as usize))
        .collect();
    let liars = rng.pick(&[0, 0, 1, 2, 2, 2, 3, 4]);
    // They agree with each other, or not.
    let most = rng.pick(&[2 * S, 5 * MINUTE, 20 * DAY, 1_095 * DAY]);
    let same = rng.around(most) | 1;
    let together = !rng.one_in(3);
    // Old keys of certificates that are over help them, or not.
    let keys = rng.one_in(2);
    for _ in 0..liars {
        let at = rng.below(5) as usize;
        let wrong = if together { same } else { rng.around(most) | 1 };
        models[at].wrong = wrong;
        models[at].around = if keys { wrong } else { 0 };
    }
    for model in &mut models {
        model.elsewhere = rng.below(4) as u8;
        model.detour = rng.one_in(4);
        model.late = rng.pick(&[20 * MS, 100 * MS, 300 * MS, 900 * MS]);
        model.aead = rng.pick(&[Aead::Siv256, Aead::Siv512]);
        if rng.one_in(8) {
            model.stops = rng.pick(&[
                Stops::Name,
                Stops::Tcp,
                Stops::Refuses,
                Stops::Tls,
                Stops::Keys,
                Stops::Time,
            ]);
        }
        if rng.one_in(10) {
            model.trick = rng.pick(&TRICKS);
        }
    }
    models
}

/// Whether the liars can't agree on a time by themselves.
fn safe(models: &[Model]) -> bool {
    let liars: Vec<_> = models.iter().filter(|m| m.lies()).collect();
    liars.len() <= 2 || liars.iter().all(|m| m.root == liars[0].root)
}

fn run(seed: u64, seen: &mut Seen) {
    let mut rng = Rng::seeded(seed);
    let models = servers(&mut rng);
    let list = list(&models);
    let mut world = World::new(&mut rng);
    if rng.one_in(10) {
        // The image is older than the floor's limit allows.
        world.truth += 500 * i128::from(DAY);
    }
    let mut disk = Disk::new();
    disk.mode = rng.pick(&[
        Mode::Good,
        Mode::Good,
        Mode::Good,
        Mode::Slow,
        Mode::Fails(Failure::Unavailable),
    ]);
    // The date that it starts with: none, a right or a wrong one, from a
    // person or a record.
    let start = rng.below(5);
    let most = rng.pick(&[2 * MINUTE, DAY, 1_095 * DAY]);
    let wrong = if start.is_multiple_of(2) {
        rng.around(most)
    } else {
        0
    };
    if start == 3 || start == 4 {
        let trust = Trust {
            offset_ms: ((wrong - world.off) / i128::from(MS)) as i64,
            error_ms: 1_600,
        };
        let floor = (world.truth + wrong.min(0)) / i128::from(S) - 86_400;
        let floor = (floor as i64).max(build().seconds());
        let record = Record {
            floor,
            trust: Some(trust),
            hops: 0,
        };
        disk.holds(record.encode().unwrap().octets());
    }
    let mut bench = Bench::new(world, disk);
    bench.driver = (start > 2 || rng.one_in(2)).then_some(30 * S);
    let s = Rc::new(RefCell::new(Shared {
        bench,
        rng: Rng::seeded(seed ^ 0x5555),
        pauses: Vec::new(),
        notes: Vec::new(),
        states: Vec::new(),
        handed: Vec::new(),
        round: None,
        disturbed: false,
        waits: false,
        longest: 0,
    }));
    let mut net = Net::new(&s, &models);
    net.addressed = !rng.one_in(3);
    net.loses = rng.pick(&[0, 0, 2, 10]);
    let mut run = Run {
        net,
        service: Service::new(&s),
        s,
        rng,
        floor: 0,
        insisted: false,
        said: None,
        safe: safe(&models),
        sided: 0,
    };
    if start == 1 || start == 2 {
        // As soon as somebody may.
        run.s.borrow_mut().bench.pass(&mut run.rng, 5 * MINUTE);
        run.confirm(wrong, true);
    }
    let mut asker = Asker::new(&list, build());
    let mut meddles = run.rng.time(S, HOUR);
    let mut events = 0;
    let off = |run: &Run| {
        let s = run.s.borrow();
        let answer = s.bench.clock.now(s.now()).ok()?;
        Some((answer.time.as_nanos() - s.bench.world.truth).unsigned_abs())
    };
    while events < 2_000 {
        events += 1;
        let before = off(&run);
        let due = asker.step(&mut run.net, &mut run.service);
        run.check(seen);
        if before.is_some_and(|o| o > 63_000 * u128::from(MS))
            && off(&run).is_some_and(|o| o <= FALSE)
        {
            seen.repaired += 1;
        }
        let now = run.s.borrow().now();
        // It is woken when the time service's state changes, so it looks
        // every few minutes here.
        let next = due.min(run.net.next()).min(now + 10 * MINUTE).max(now);
        run.s.borrow_mut().bench.pass(&mut run.rng, next - now);
        run.net.deliver();
        if run.s.borrow().round.is_some() && run.rng.one_in(300) {
            // The machine stands still in the middle of a round.
            let time = run.rng.time(S, HOUR);
            run.s.borrow_mut().pause(time);
        }
        if meddles < next {
            run.meddle();
            meddles = next + run.rng.time(S, 5 * HOUR);
        }
    }
    seen.sided += run.sided;
    let s = run.s.borrow();
    seen.events += events;
    seen.most = seen.most.max(events);
    seen.longest = seen.longest.max(s.longest);
    use aspis_interfaces::aspis::time::control::v1::types::NetworkState as N;
    let count = |of: &[N]| s.states.iter().filter(|n| of.contains(n)).count() as u64;
    seen.rounds += count(&[N::TRYING]);
    seen.blocked += count(&[N::NO_ADDRESS, N::NO_NAME_SERVER]);
    for asked in &run.net.asked {
        for (n, at) in asked.iter().enumerate() {
            let hour = asked[n..].iter().take_while(|t| **t < at + HOUR).count();
            seen.often = seen.often.max(hour);
        }
    }
}
