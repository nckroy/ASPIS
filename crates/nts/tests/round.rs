// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The round, case by case: who is asked and when, why a server gives no
//! time, what is done with a result, and dates that are a year wrong.

mod common;
#[path = "common/model.rs"]
mod model;
#[path = "common/peer.rs"]
mod peer;
#[path = "../../time/tests/common/mod.rs"]
mod time;

use std::cell::RefCell;
use std::rc::Rc;

use aspis_interfaces::aspis::time::control::v1::types::NetworkState as N;
use aspis_nts::choice::enough;
use aspis_nts::dns::NoAddress;
use aspis_nts::ke::BadAnswer;
use aspis_nts::ntp::{Kiss, Unfit};
use aspis_nts::round::{
    AGAIN, Asker, Broken, FIRST_DELAY, HAND_IN_AGAIN, LAST_DELAY, LOOK_AGAIN, NotTaken, Note,
    RATE_DELAY, SERVER, Why,
};
use aspis_nts::tcp::End;
use aspis_public_cert::Error as BadCertificate;
use aspis_public_cert::servers::{SERVERS, Server};
use aspis_time::clock::NotAgreed;
use aspis_time::keeper::Failure;
use aspis_time::record::{Record, Trust};
use model::{FakeTls, Model, Net, Service, Share, Shared, Stops, Trick, list};
use time::bench::{Bench, Disk, Mode};
use time::{DAY, HOUR, MINUTE, MS, Rng, S, World, build, date};

/// Five servers under three roots, one of which vouches for three, as in the
/// real list.
const ROOTS: [usize; 5] = [0, 0, 1, 0, 2];

#[test]
fn the_roots_are_the_real_lists() {
    let root = |i: usize| SERVERS[i].root;
    for (i, j) in (0..5).flat_map(|i| (0..5).map(move |j| (i, j))) {
        assert_eq!(ROOTS[i] == ROOTS[j], root(i) == root(j), "{i}, {j}");
    }
}

struct Sim<'a> {
    s: Share,
    net: Net,
    service: Service,
    asker: Asker<'a, FakeTls>,
    rng: Rng,
    due: u64,
}

fn world() -> World {
    let mut rng = Rng::seeded(1);
    let mut world = World::new(&mut rng);
    world.ppm = 40;
    world
}

fn honest() -> Vec<Model> {
    ROOTS.iter().map(|r| Model::honest(*r)).collect()
}

impl<'a> Sim<'a> {
    fn new(models: &[Model], list: &'a [Server<'a>], world: World, disk: Disk) -> Sim<'a> {
        let s = Rc::new(RefCell::new(Shared {
            bench: Bench::new(world, disk),
            rng: Rng::seeded(7),
            pauses: Vec::new(),
            notes: Vec::new(),
            states: Vec::new(),
            handed: Vec::new(),
            round: None,
            disturbed: false,
            waits: false,
            longest: 0,
        }));
        Sim {
            net: Net::new(&s, models),
            service: Service::new(&s),
            asker: Asker::new(list, build()),
            s,
            rng: Rng::seeded(8),
            due: 0,
        }
    }

    fn now(&self) -> u64 {
        self.s.borrow().now()
    }

    fn step(&mut self) {
        self.due = self.asker.step(&mut self.net, &mut self.service);
    }

    /// Lets time pass, for at most this long and until `done`.
    fn run(&mut self, time: u64, mut done: impl FnMut(&Sim<'a>) -> bool) -> bool {
        let end = self.now() + time;
        for _ in 0..200_000 {
            self.step();
            if done(self) {
                return true;
            }
            let now = self.now();
            if now >= end {
                return false;
            }
            // The program is woken by changes, which this looks for.
            let next = self.due.min(self.net.next()).min(now + MINUTE).min(end);
            let mut s = self.s.borrow_mut();
            s.bench.pass(&mut self.rng, next.max(now) - now);
            drop(s);
            self.net.deliver();
        }
        panic!("it never rests");
    }

    fn pass(&mut self, time: u64) {
        self.run(time, |_| false);
    }

    fn states(&self) -> Vec<N> {
        self.s.borrow().states.clone()
    }

    fn asked(&self) -> usize {
        self.net.asked.iter().map(Vec::len).sum()
    }

    /// What was handed in, whose times are all right.
    fn handed(&self) -> Vec<Result<u64, NotTaken>> {
        let s = self.s.borrow();
        let right = s.handed.iter().map(|(wrong, got)| {
            assert!(wrong.unsigned_abs() < 1_700 * u128::from(MS), "{wrong}");
            *got
        });
        right.collect()
    }

    /// How far off `now` is, if it answers.
    fn off(&self) -> Option<u128> {
        let s = self.s.borrow();
        let answer = s.bench.clock.now(s.now()).ok()?;
        Some((answer.time.as_nanos() - s.bench.world.truth).unsigned_abs())
    }
}

/// A node without a date, among five honest servers.
fn sim<R>(models: &[Model], f: impl FnOnce(&mut Sim<'_>) -> R) -> R {
    let list = list(models);
    f(&mut Sim::new(models, &list, world(), Disk::new()))
}

#[test]
fn a_date_from_three_of_five() {
    sim(&honest(), |sim| {
        assert!(sim.run(2 * MINUTE, |sim| sim.off().is_some()));
        assert!(sim.off().unwrap() < 1_700 * u128::from(MS));
        assert_eq!(sim.handed(), [Ok(1)]);
        assert_eq!(sim.states(), [N::TRYING]);
        // Three are enough, or a fourth if the first three share their root.
        assert!((3..=4).contains(&sim.asked()));
        let taken = sim.now();
        // The next round, in about six hours.
        assert!(sim.run(DAY, |sim| sim.states().len() == 2));
        let after = sim.now() - taken;
        let tenth = AGAIN / 10;
        assert!((AGAIN - tenth..=AGAIN + tenth + MINUTE).contains(&after));
        sim.pass(10 * DAY);
        // About 40 rounds, all taken.
        let handed = sim.handed();
        assert!((35..=46).contains(&handed.len()), "{}", handed.len());
        assert!(handed.iter().all(Result::is_ok));
        assert!((3 * handed.len()..=4 * handed.len()).contains(&sim.asked()));
        // Everybody is asked about as often.
        assert!(sim.net.asked.iter().all(|a| a.len() > handed.len() / 4));
    });
}

/// Whether those that weren't asked can't agree by themselves. If so, it was
/// right to ask nobody else.
fn the_rest_cant_agree(sim: &Sim<'_>) -> bool {
    let list = list(&sim.net.models);
    let rest = sim.net.asked.iter().enumerate();
    !enough(rest.filter(|(_, a)| a.is_empty()).map(|(i, _)| i), &list)
}

/// Why each server gives no time, when all have the same fault.
fn why(change: impl Fn(&mut Model)) -> Why {
    let mut models = honest();
    for m in &mut models {
        // Nothing arrives in another order.
        m.late = 1;
        change(m);
    }
    sim(&models, |sim| {
        assert!(sim.run(5 * MINUTE, |sim| sim.states().len() == 2));
        assert_eq!(sim.states(), [N::TRYING, N::NO_ANSWER]);
        assert!((2..=3).contains(&sim.asked()) && the_rest_cant_agree(sim));
        assert_eq!(sim.off(), None);
        let s = sim.s.borrow();
        // After it comes `Over`, if they want no more questions.
        assert!(s.notes.contains(&Note::NoAnswer));
        let failed = s.notes.iter().filter_map(|n| match n {
            Note::Failed { why, .. } => Some(*why),
            _ => None,
        });
        let all: Vec<_> = failed.collect();
        assert_eq!(all.len(), sim.asked());
        assert!(all.iter().all(|w| *w == all[0]), "{all:?}");
        all[0]
    })
}

#[test]
fn why_there_is_no_time() {
    let stops = |s| why(move |m| m.stops = s);
    let trick = |t| why(move |m| m.trick = t);
    assert_eq!(stops(Stops::Name), Why::NoAddress(NoAddress::Refused(3)));
    assert_eq!(stops(Stops::Tcp), Why::Tcp(End::TimedOut));
    assert_eq!(stops(Stops::Refuses), Why::Tcp(End::Refused));
    assert_eq!(stops(Stops::Tls), Why::Slow);
    assert_eq!(stops(Stops::Keys), Why::Slow);
    assert_eq!(stops(Stops::Time), Why::NoTime);
    let bad = Broken::Certificate(BadCertificate::Span);
    assert_eq!(trick(Trick::Certificate), Why::Tls(bad));
    assert_eq!(trick(Trick::Rubbish), Why::Slow);
    assert_eq!(trick(Trick::Flood), Why::Tcp(End::TooMuch));
    assert_eq!(trick(Trick::Cipher), Why::Keys(BadAnswer::NoCipher));
    assert_eq!(trick(Trick::Error), Why::Keys(BadAnswer::Error(2)));
    assert_eq!(trick(Trick::Link), Why::Keys(BadAnswer::BadServer));
    // Without a good tag it is as if nothing came.
    assert_eq!(trick(Trick::Tag), Why::NoTime);
    assert_eq!(trick(Trick::Kiss), Why::Unfit(Unfit::Stratum(0)));
    assert_eq!(trick(Trick::Deny), Why::Unfit(Unfit::Kiss(Kiss::Deny)));
    assert_eq!(trick(Trick::Rate), Why::Unfit(Unfit::Kiss(Kiss::Rate)));
    // Good answers from somewhere else are nobody's.
    assert_eq!(trick(Trick::Stray), Why::NoTime);
    assert_eq!(trick(Trick::Nowhere), Why::NoWay);
    // A time that is outside the server's own certificates.
    let month = 30 * i128::from(DAY);
    let certificate = Why::Unfit(Unfit::Certificate);
    assert_eq!(why(|m| m.wrong = -month - i128::from(S)), certificate);
    assert_eq!(why(|m| m.wrong = 2 * month + i128::from(S)), certificate);
}

#[test]
fn answers_that_come_many_times_or_elsewhere() {
    for elsewhere in 0..3 {
        let mut models = honest();
        for m in &mut models {
            (m.trick, m.elsewhere) = (Trick::Repeats, elsewhere);
        }
        sim(&models, |sim| {
            sim.pass(3 * MINUTE);
            assert_eq!(sim.handed(), [Ok(1)]);
            assert_eq!(sim.asked(), 3);
        });
    }
}

#[test]
fn liars_and_one_root() {
    // Two honest servers, and three that each say something else.
    let mut models = honest();
    for (n, m) in models.iter_mut().take(3).enumerate() {
        m.wrong = (n as i128 + 1) * i128::from(HOUR);
    }
    sim(&models, |sim| {
        assert!(sim.run(5 * MINUTE, |sim| sim.states().len() == 2));
        assert_eq!(sim.states(), [N::TRYING, N::DISAGREE]);
        assert_eq!(sim.asked(), 5);
        assert_eq!(sim.s.borrow().notes, [Note::Disagree]);
        assert_eq!(sim.off(), None);
    });
    // Three that agree, under the same root.
    let mut models = honest();
    let roots = [0, 0, 0, 1, 1];
    for (m, root) in models.iter_mut().zip(roots) {
        m.root = root;
        if root == 1 {
            m.wrong = i128::from(HOUR * 3);
        }
    }
    models[3].wrong *= 2;
    sim(&models, |sim| {
        assert!(sim.run(5 * MINUTE, |sim| sim.states().len() == 2));
        assert_eq!(sim.states(), [N::TRYING, N::DISAGREE]);
        assert_eq!(sim.s.borrow().notes, [Note::OneRoot]);
    });
    // A list that can never agree is never asked.
    for m in &mut models {
        m.root = 1;
    }
    sim(&models, |sim| {
        sim.pass(DAY);
        assert_eq!((sim.asked(), sim.due), (0, u64::MAX));
        assert_eq!(sim.states(), []);
    });
}

#[test]
fn delays_grow() {
    let mut models = honest();
    models.iter_mut().for_each(|m| m.stops = Stops::Refuses);
    sim(&models, |sim| {
        sim.pass(2 * DAY);
        for asked in &sim.net.asked {
            // By half each time, up to an hour, and then hourly or less.
            let gaps: Vec<_> = asked.windows(2).map(|w| w[1] - w[0]).collect();
            let mut least = FIRST_DELAY;
            for gap in &gaps {
                assert!(*gap >= least, "{gap} after {least}");
                least = (least + least / 2).min(LAST_DELAY);
            }
            assert!((20..70).contains(&asked.len()), "{}", asked.len());
        }
        // It hasn't stopped either.
        let last = sim.net.asked.iter().flatten().max().unwrap();
        assert!(sim.now() - last < 3 * LAST_DELAY);
    });
}

#[test]
fn a_server_that_takes_too_long() {
    let mut models = honest();
    models.iter_mut().for_each(|m| m.stops = Stops::Tls);
    sim(&models, |sim| {
        assert!(sim.run(MINUTE, |sim| !sim.s.borrow().notes.is_empty()));
        let began = sim.net.asked.iter().flatten().min().unwrap();
        let took = sim.now() - began;
        assert!((SERVER..SERVER + S).contains(&took), "{took}");
    });
}

#[test]
fn no_way_out() {
    sim(&honest(), |sim| {
        sim.net.addressed = false;
        sim.step();
        assert_eq!(sim.states(), [N::NO_ADDRESS]);
        let next = sim.due - sim.now();
        assert!((LOOK_AGAIN - MS..=LOOK_AGAIN).contains(&next), "{next}");
        sim.pass(10 * MINUTE);
        // It is said once, and nobody was asked.
        assert_eq!(sim.states(), [N::NO_ADDRESS]);
        sim.net.addressed = true;
        sim.net.resolvers = 0;
        sim.net.changes += 1;
        sim.step();
        assert_eq!(sim.states(), [N::NO_ADDRESS, N::NO_NAME_SERVER]);
        assert_eq!(sim.asked(), 0);
        // A change is seen at once.
        sim.net.resolvers = 2;
        sim.net.changes += 1;
        sim.step();
        assert_eq!(sim.asked(), 1);
        // The network goes away in the middle of the round, and comes back.
        sim.pass(3 * S);
        assert_eq!(sim.handed(), []);
        sim.net.addressed = false;
        assert!(sim.run(5 * S, |sim| sim.states().last() == Some(&N::NO_ADDRESS)));
        sim.pass(FIRST_DELAY);
        let asked = sim.asked();
        sim.net.addressed = true;
        sim.net.changes += 1;
        sim.step();
        assert!(sim.asked() > asked, "that wasn't the servers' fault");
        assert!(sim.run(2 * MINUTE, |sim| sim.off().is_some()));
    });
}

/// No round starts without random numbers, and nobody is told that one did.
#[test]
fn a_round_waits_for_random_numbers() {
    sim(&honest(), |sim| {
        sim.net.dry = true;
        sim.pass(MINUTE);
        let wanted = sim.net.fresh;
        assert!((25..=31).contains(&wanted), "{wanted} times in a minute");
        assert_eq!((sim.states(), sim.asked()), (vec![], 0));
        sim.net.dry = false;
        assert!(sim.run(2 * MINUTE, |sim| sim.off().is_some()));
        assert_eq!(sim.net.fresh, wanted + 1, "once for a round");
        // And six hours later, when the last round went well.
        sim.net.dry = true;
        sim.pass(AGAIN + AGAIN / 10);
        let asked = sim.asked();
        sim.pass(MINUTE);
        assert_eq!(sim.asked(), asked);
        let wanted = sim.net.fresh - wanted;
        assert!(wanted <= 2_200, "{wanted}: it goes round");
        sim.net.dry = false;
        sim.pass(MINUTE);
        assert!(sim.asked() > asked);
        assert_eq!(sim.handed(), [Ok(1), Ok(2)]);
    });
}

/// A restore, or a session that is gone, ends the round. It is nobody's
/// fault, so no server waits longer for it, and none is asked again at once.
#[test]
fn a_round_that_is_broken_off() {
    for lost in [false, true] {
        sim(&honest(), |sim| {
            assert!(!sim.asker.asks());
            sim.asker.break_off(&mut sim.net, &mut sim.service);
            assert_eq!(sim.states(), [], "there was nothing to end");
            for turn in 1..=6 {
                assert!(sim.run(3 * MINUTE, |sim| sim.asker.asks()), "{turn}");
                sim.pass(100 * MS);
                let asked = sim.asked();
                sim.net.addressed = !lost;
                sim.asker.break_off(&mut sim.net, &mut sim.service);
                assert!(!sim.asker.asks());
                let end = if lost { N::NO_ADDRESS } else { N::TRYING };
                assert_eq!(sim.states().last(), Some(&end));
                // The world's own book of the rounds.
                sim.s.borrow_mut().round = None;
                if lost {
                    sim.net.addressed = true;
                    sim.net.changes += 1;
                }
                sim.pass(FIRST_DELAY / 2);
                // The other four may be asked, once there is a network.
                assert_eq!(sim.asked() > asked, lost, "{turn}");
            }
            assert!(sim.run(3 * MINUTE, |sim| sim.off().is_some()));
            let failed = |n: &Note| matches!(n, Note::Failed { .. });
            assert!(!sim.s.borrow().notes.iter().any(failed));
        });
    }
}

/// The IP server ends while a name is looked up, or the network goes while a
/// server is silent. That isn't the server's fault, and the log doesn't say
/// so.
#[test]
fn a_network_that_goes_is_nobodys_fault() {
    let stages = [
        Stops::Never,
        Stops::Tcp,
        Stops::Tls,
        Stops::Keys,
        Stops::Time,
    ];
    for (stops, after) in stages.into_iter().zip([0, 1, 1, 1, 1]) {
        let mut models = honest();
        models.iter_mut().for_each(|m| m.stops = stops);
        sim(&models, |sim| {
            sim.step();
            assert_eq!(sim.asked(), 1);
            sim.pass(after * S);
            sim.net.addressed = false;
            sim.net.changes += 1;
            let blocked = |sim: &Sim<'_>| sim.states().last() == Some(&N::NO_ADDRESS);
            assert!(sim.run(SERVER + S, blocked), "{stops:?}");
            assert_eq!(sim.s.borrow().notes, [], "{stops:?}");
            // It is asked again soon once the network is back.
            sim.net
                .models
                .iter_mut()
                .for_each(|m| m.stops = Stops::Never);
            sim.net.addressed = true;
            sim.net.changes += 1;
            assert!(sim.run(MINUTE, |sim| sim.off().is_some()), "{stops:?}");
        });
    }
}

/// Somebody on the node's link takes the router or the name server away each
/// time that a server is being asked, and brings it back. The servers aren't
/// asked without end for it. `let_through` servers in a row may answer in
/// between, which ends their own delays.
#[test]
fn a_network_that_comes_and_goes() {
    for let_through in 0..=2 {
        sim(&honest(), |sim| {
            let end = sim.now() + 6 * HOUR;
            while sim.now() < end {
                let before = sim.net.questions.clone();
                let asked = |sim: &Sim<'_>| {
                    let more = sim.net.questions.iter().zip(&before);
                    more.filter(|(now, before)| now > before).count() > let_through
                };
                let left = end - sim.now();
                if !sim.run(left, asked) {
                    break;
                }
                sim.net.addressed = false;
                sim.net.changes += 1;
                sim.pass(3 * S);
                sim.net.addressed = true;
                sim.net.changes += 1;
            }
            assert_eq!(sim.off(), None, "{let_through}: it was to have no date");
            let asked: Vec<_> = sim.net.asked.iter().map(Vec::len).collect();
            println!("{let_through} let through: {asked:?} in six hours");
            assert!(asked.iter().all(|n| (1..=60).contains(n)), "{asked:?}");
            // While it waits, nobody is told that there is no address.
            let last = sim.states().last().copied();
            assert!(last != Some(N::NO_ADDRESS), "{last:?}");
            // Once the network stays, there is a date within the hour.
            assert!(sim.run(LAST_DELAY + 5 * MINUTE, |sim| sim.off().is_some()));
        });
    }
}

#[test]
fn a_change_of_the_network_starts_the_delays_again() {
    let mut models = honest();
    models.iter_mut().for_each(|m| m.stops = Stops::Tcp);
    sim(&models, |sim| {
        sim.pass(DAY);
        let asked = sim.asked();
        let again = |sim: &mut Sim<'_>| {
            sim.net.changes += 1;
            sim.pass(FIRST_DELAY + S);
            sim.asked() > asked
        };
        assert!(again(sim), "the servers were never seen");
        // Not twice in an hour, however often it changes.
        sim.pass(10 * MINUTE);
        let asked = sim.asked();
        for _ in 0..200 {
            sim.net.changes += 1;
            sim.pass(5 * S);
        }
        assert!(sim.asked() - asked <= 15, "{}", sim.asked() - asked);
    });
    // One that showed itself keeps its delay.
    let mut models = honest();
    models.iter_mut().for_each(|m| m.trick = Trick::Error);
    sim(&models, |sim| {
        sim.pass(DAY);
        let left = sim.due - sim.now();
        assert!(left > MINUTE, "{left}");
        sim.net.changes += 1;
        sim.pass(FIRST_DELAY + S);
        // The round may come sooner, with those whose own delay is over.
        for asked in &sim.net.asked {
            let [.., before, last] = asked[..] else {
                panic!("it was asked for a day");
            };
            assert!(last - before >= LAST_DELAY);
        }
    });
}

/// A portal, or anybody else on the path, can't pass for the server. So when
/// the node comes to a good network, it asks again soon.
#[test]
fn a_forged_server_hasnt_shown_itself() {
    for trick in [Trick::Certificate, Trick::Rubbish, Trick::Flood] {
        let mut models = honest();
        models.iter_mut().for_each(|m| m.trick = trick);
        sim(&models, |sim| {
            sim.pass(DAY);
            assert_eq!(sim.off(), None);
            for m in &mut sim.net.models {
                m.trick = Trick::None;
            }
            sim.net.changes += 1;
            assert!(sim.run(MINUTE, |sim| sim.off().is_some()), "{trick:?}");
        });
    }
}

/// What is there when the program starts is no change, so the first real one
/// counts, also in the first hour.
#[test]
fn a_change_in_the_first_hour_counts() {
    for (after, hidden) in [(32 * MINUTE, false), (40 * MINUTE, true)] {
        let mut models = honest();
        models.iter_mut().for_each(|m| m.stops = Stops::Tcp);
        sim(&models, |sim| {
            if hidden {
                // The address comes late, which is a change that shortens
                // nothing.
                sim.net.addressed = false;
                sim.pass(MINUTE);
                sim.net.addressed = true;
                sim.net.changes += 1;
            }
            sim.pass(after);
            for m in &mut sim.net.models {
                m.stops = Stops::Never;
            }
            let asked = sim.asked();
            sim.net.changes += 1;
            sim.pass(FIRST_DELAY + S);
            assert!(sim.asked() > asked);
            assert!(sim.run(MINUTE, |sim| sim.off().is_some()));
        });
    }
}

/// RFC 8915, section 4.2: only the server's own answer makes its interval
/// short again.
#[test]
fn a_change_of_the_network_doesnt_shorten_the_delay() {
    let mut models = honest();
    models.iter_mut().for_each(|m| m.stops = Stops::Refuses);
    sim(&models, |sim| {
        sim.pass(DAY);
        let before: Vec<_> = sim.net.asked.iter().map(Vec::len).collect();
        sim.net.changes += 1;
        sim.pass(HOUR - MINUTE);
        // At most one try that came early, and none after it yet.
        let after = sim.net.asked.iter().map(Vec::len);
        let more: Vec<_> = after.zip(before).map(|(a, b)| a - b).collect();
        assert!(more.iter().all(|m| *m <= 1), "{more:?}");
        assert!(more.iter().sum::<usize>() >= 3, "{more:?}");
    });
}

/// A server that names an address to which there is no way hurts itself
/// alone.
#[test]
fn an_address_without_a_way_is_the_servers_fault() {
    for liars in [1, 2] {
        let mut models = honest();
        for m in models.iter_mut().take(liars) {
            m.trick = Trick::Nowhere;
        }
        let list = list(&models);
        for seed in 0..40 {
            let mut sim = Sim::new(&models, &list, world(), Disk::new());
            sim.s.borrow_mut().rng = Rng::seeded(seed);
            assert!(sim.run(MINUTE, |sim| sim.off().is_some()), "seed {seed}");
            // One round was enough.
            assert_eq!(sim.states(), [N::TRYING]);
            assert_eq!(sim.handed(), [Ok(1)]);
        }
    }
    // It waits longer each time.
    let mut models = honest();
    models.iter_mut().for_each(|m| m.trick = Trick::Nowhere);
    sim(&models, |sim| {
        sim.pass(DAY);
        assert!(!sim.states().contains(&N::NO_ADDRESS));
        assert!(sim.net.asked.iter().all(|a| (10..50).contains(&a.len())));
        assert!(sim.net.questions.iter().all(|n| *n == 0));
    });
    // A name with one such address and a good one.
    let mut models = honest();
    models.iter_mut().for_each(|m| m.detour = true);
    sim(&models, |sim| {
        assert!(sim.run(MINUTE, |sim| sim.off().is_some()));
        assert_eq!((sim.states(), sim.asked()), (vec![N::TRYING], 3));
    });
}

/// RFC 5905, section 7.4: no question follows a kiss of death, and the next
/// ones are few, or none.
#[test]
fn a_server_that_wants_fewer_questions() {
    let all = |trick| {
        let mut models = honest();
        models.iter_mut().for_each(|m| m.trick = trick);
        models
    };
    sim(&all(Trick::Deny), |sim| {
        sim.pass(30 * DAY);
        // Some were asked once, with one question each, and then the others
        // aren't enough.
        let asked = sim.asked();
        assert!((2..=3).contains(&asked) && the_rest_cant_agree(sim));
        assert_eq!(sim.net.questions.iter().sum::<u64>(), asked as u64);
        assert!(sim.net.questions.iter().all(|n| *n <= 1));
        assert_eq!(sim.due, u64::MAX);
        assert_eq!(sim.states(), [N::TRYING, N::NO_ANSWER]);
        // No change outside alters that.
        sim.net.changes += 1;
        sim.pass(DAY);
        assert_eq!(sim.asked(), asked);
    });
    sim(&all(Trick::Rate), |sim| {
        sim.pass(DAY);
        for (asked, questions) in sim.net.asked.iter().zip(&sim.net.questions) {
            assert!(asked.windows(2).all(|w| w[1] - w[0] >= RATE_DELAY));
            assert_eq!(asked.len() as u64, *questions);
            // Those that share a root also wait for one of the others.
            assert!((3..=12).contains(questions), "{questions}");
        }
    });
    // An answer from before the kiss is used, and from then on there is one
    // question each time.
    sim(&all(Trick::RateLater), |sim| {
        assert!(sim.run(MINUTE, |sim| sim.off().is_some()));
        assert_eq!(sim.handed(), [Ok(1)]);
        assert_eq!(sim.net.questions.iter().sum::<u64>(), 6);
        let kissed = |n: &&Note| {
            let rate = Kiss::Rate;
            matches!(n, Note::Kissed { kiss, .. } if *kiss == rate)
        };
        assert_eq!(sim.s.borrow().notes.iter().filter(kissed).count(), 3);
        sim.pass(10 * DAY);
        let handed = sim.handed();
        assert!(handed.len() > 30 && handed.iter().all(Result::is_ok));
        for (asked, questions) in sim.net.asked.iter().zip(&sim.net.questions) {
            assert!(asked.windows(2).all(|w| w[1] - w[0] >= RATE_DELAY));
            assert_eq!(asked.len() as u64 + 1, *questions);
        }
    });
    // Two are enough to end it, if they are the two that don't share the
    // others' root: those can't agree without them. The log says so once.
    let mut models = honest();
    for (m, root) in models.iter_mut().zip(ROOTS) {
        if root != 0 {
            m.trick = Trick::Deny;
        }
    }
    sim(&models, |sim| {
        sim.pass(DAY);
        let asked = sim.asked();
        assert_eq!(sim.due, u64::MAX);
        sim.net
            .models
            .iter_mut()
            .for_each(|m| m.trick = Trick::None);
        for _ in 0..30 {
            sim.net.changes += 1;
            sim.pass(DAY);
        }
        assert_eq!((sim.asked(), sim.off()), (asked, None));
        let s = sim.s.borrow();
        assert_eq!(s.notes.last(), Some(&Note::Over));
        assert_eq!(s.notes.iter().filter(|n| **n == Note::Over).count(), 1);
    });
    // Two others are not.
    let mut models = honest();
    for m in &mut models[..2] {
        m.trick = Trick::Deny;
    }
    sim(&models, |sim| {
        assert!(sim.run(10 * MINUTE, |sim| sim.off().is_some()));
        assert!(!sim.s.borrow().notes.contains(&Note::Over));
    });
    // One that denies is left out, and the others are enough.
    let mut models = honest();
    models[0].trick = Trick::Deny;
    sim(&models, |sim| {
        sim.pass(10 * DAY);
        assert!(sim.handed().len() > 30);
        assert!(sim.net.asked[0].len() <= 1);
    });
}

/// Of a server's three answers, the one that was under way for the shortest
/// time counts, whichever it is.
#[test]
fn the_quickest_answer_counts() {
    for quick in 0..3 {
        let mut models = honest();
        for m in &mut models {
            m.late = 1;
            m.slow = [600 * MS; 3];
            m.slow[quick] = 10 * MS;
        }
        sim(&models, |sim| {
            assert!(sim.run(MINUTE, |sim| sim.off().is_some()));
            let s = sim.s.borrow();
            let taken = s.notes.iter().find_map(|n| match n {
                Note::Taken { agreed, .. } => Some(agreed.uncertainty()),
                _ => None,
            });
            // Half of the way, 31 ms of the server's own, 50 ms of margin.
            let taken = taken.unwrap();
            assert!(taken < 120 * MS, "answer {quick}: {taken}");
        });
    }
}

#[test]
fn a_result_waits_for_the_record() {
    let models = honest();
    let list = list(&models);
    let mut disk = Disk::new();
    disk.mode = Mode::Hangs;
    let mut sim = Sim::new(&models, &list, world(), disk);
    sim.pass(5 * MINUTE);
    let handed = sim.handed();
    let loading = Err(NotTaken::Refused(NotAgreed::Loading));
    assert_eq!(handed.last(), Some(&Ok(1)));
    assert!(handed.len() > 5 && handed[..handed.len() - 1].iter().all(|h| *h == loading));
    assert!(handed.len() as u64 <= 3 + 2 * MINUTE / HAND_IN_AGAIN);
    // It isn't a failure: nobody was asked again.
    assert_eq!(sim.asked(), 3);
    assert_eq!(sim.states(), [N::TRYING]);
}

/// After a restore, a result that nobody could take yet is of no use either:
/// the count may have jumped since.
#[test]
fn a_kept_result_is_thrown_away() {
    let models = honest();
    let list = list(&models);
    let mut disk = Disk::new();
    disk.mode = Mode::Hangs;
    let mut sim = Sim::new(&models, &list, world(), disk);
    assert!(sim.run(MINUTE, |sim| !sim.handed().is_empty()));
    assert!(!sim.asker.asks());
    let (handed, asked) = (sim.handed().len(), sim.asked());
    sim.asker.break_off(&mut sim.net, &mut sim.service);
    sim.pass(HAND_IN_AGAIN + S);
    assert_eq!((sim.handed().len(), sim.asked()), (handed, asked));
    assert!(sim.run(5 * MINUTE, |sim| sim.off().is_some()));
    assert_eq!(sim.asked(), asked + 3, "it asked anew");
}

/// Where the wrong date comes from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum By {
    Person,
    Record,
    /// The machine stood still, after a person confirmed.
    Pause,
    /// The same, with a date from a record.
    LatePause,
}

#[test]
fn a_date_that_is_a_year_wrong() {
    let year = 365 * i128::from(DAY);
    for (by, wrong) in [
        (By::Person, year),
        (By::Person, -year),
        (By::Record, year),
        (By::Record, -year),
        (By::Pause, -40 * i128::from(DAY)),
        (By::LatePause, -40 * i128::from(DAY)),
    ] {
        let models = honest();
        let list = list(&models);
        let mut disk = Disk::new();
        let mut world = world();
        world.truth += year;
        let record = by == By::Record || by == By::LatePause;
        let at_first = if by == By::Record { wrong } else { 0 };
        if record {
            let floor = (world.truth + wrong.min(0)) / i128::from(S) - 100;
            let trust = Some(Trust {
                offset_ms: ((at_first - world.off) / i128::from(MS)) as i64,
                error_ms: 100,
            });
            let record = Record {
                floor: floor as i64,
                trust,
                hops: 0,
            };
            disk.holds(record.encode().unwrap().octets());
        }
        let mut sim = Sim::new(&models, &list, world, disk);
        let mut s = sim.s.borrow_mut();
        if record {
            s.bench.driver = Some(10 * S);
        }
        s.bench.pass(&mut sim.rng, MINUTE);
        if !record {
            let now = s.now();
            let time = s.bench.world.truth + if by == By::Person { wrong } else { 0 };
            s.bench.confirm(date(time), now, true).unwrap();
        }
        if by == By::LatePause {
            // The clock that would show it is gone.
            s.bench.driver = None;
        }
        if by == By::Pause || by == By::LatePause {
            s.pause(wrong.unsigned_abs() as u64);
        }
        drop(s);
        let off = sim.off().unwrap();
        assert!(
            off.abs_diff(wrong.unsigned_abs()) < 2 * u128::from(S),
            "{off}"
        );
        // Every honest server's certificates are over, or not valid yet, by
        // the node's own date. They are heard all the same.
        let first = |sim: &Sim<'_>| !sim.s.borrow().handed.is_empty();
        assert!(sim.run(5 * MINUTE, first));
        assert_eq!(sim.asked(), 3, "{by:?} {wrong}: none was thrown out");
        sim.pass(DAY);
        // With what the servers say, it is right, or it refuses: against a
        // person's word it refuses.
        match (by, sim.off()) {
            (By::Person | By::Pause, None) => {}
            (By::Record | By::LatePause, Some(off)) => assert!(off < 6 * u128::from(S)),
            (_, off) => panic!("{by:?} {wrong}: {off:?}"),
        }
        let refused = sim.states().iter().filter(|s| **s == N::DISAGREE).count();
        assert_eq!(refused, 0);
    }
}

#[test]
fn in_2036() {
    // The seconds of NTP start again on 7 February 2036, 06:28:16.
    let wrap = 2_085_978_496 * i128::from(S);
    let day = i128::from(DAY);
    // The floor is ten days behind, or a year ahead.
    for floor in [-10 * day, 365 * day] {
        for near in [-day, -8 * i128::from(S), day] {
            let models = honest();
            let list = list(&models);
            let mut world = world();
            world.truth = wrap + near;
            let mut disk = Disk::new();
            let record = Record {
                floor: ((world.truth + floor) / i128::from(S)) as i64,
                trust: None,
                hops: 0,
            };
            disk.holds(record.encode().unwrap().octets());
            let mut sim = Sim::new(&models, &list, world, disk);
            sim.pass(4 * MINUTE);
            // `handed` holds each time against the true one, so none is of
            // 1900 or 2172.
            let last = *sim.handed().last().unwrap();
            if floor < 0 {
                assert_eq!(last, Ok(1), "{near}");
                assert!(sim.off().unwrap() < 1_700 * u128::from(MS));
            } else {
                let below = matches!(last, Err(NotTaken::Refused(NotAgreed::BeforeFloor(_))));
                assert!(below, "{last:?}");
                assert_eq!(sim.off(), None);
            }
        }
    }
}

#[test]
fn a_disk_that_fails_doesnt_keep_the_date_away() {
    let models = honest();
    let list = list(&models);
    let mut disk = Disk::new();
    disk.mode = Mode::Fails(Failure::Unavailable);
    let mut sim = Sim::new(&models, &list, world(), disk);
    sim.pass(10 * MINUTE);
    assert_eq!(sim.handed().last(), Some(&Ok(1)));
    assert_eq!(sim.s.borrow().bench.durable(), 0);
    sim.s.borrow_mut().bench.disk().mode = Mode::Good;
    sim.pass(10 * MINUTE);
    assert_eq!(sim.s.borrow().bench.durable(), 1);
}
