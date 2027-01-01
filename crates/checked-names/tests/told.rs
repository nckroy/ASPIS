// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What the policy decision point hears of the directories ([`Told`]), held to
//! the table that it really has (`aspis_policy::parents`): seeded runs of
//! changes, of its restarts, and of calls that fail with or without having done
//! anything. **A question never finds the table other than the directories
//! are,** and nobody has to ask one for the table to become right.
//!
//! `KSCHED_RUNS_SCALE` multiplies the runs, and `NAMES_SEED` is the first one's
//! seed.

use std::{cell::RefCell, collections::BTreeMap, rc::Rc};

use aspis_authzen::TreeKey;
use aspis_call::limits::Timing;
use aspis_checked_names::{
    DIRECTORY, Told,
    limits::{CHANGE, SLICE, TELL},
};
use aspis_enforce::{
    Away, Fates, Heard, Newest, Pdp, Placer, Realm,
    limits::{AGAIN, CALL, LISTEN, LONGEST_PAUSE, SECOND},
};
use aspis_names::server::{Follow, Stored};
use aspis_object_id::ObjectId;
use aspis_policy::{
    parents::{self, Directory, Parents},
    roles::{NAME_SERVICE, SHIPPED},
};
use aspis_session::testing::{Node, Thread};

/// A count is a millisecond.
const T: Timing = Timing::at(1_000);

/// SplitMix64: seeded, so a failure repeats.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let z = (self.0 ^ self.0 >> 30).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        let z = (z ^ z >> 27).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ z >> 31
    }

    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
}

type Places = BTreeMap<u8, Option<u8>>;

fn id(n: u8) -> ObjectId {
    ObjectId::from_octets([n; 32])
}

/// How a call goes wrong.
#[derive(Clone, Copy, Debug)]
enum Fails {
    /// Nothing was done.
    Before(Away),
    /// It was done, and nobody hears of it.
    After,
}

/// The policy decision point's side.
struct Town {
    table: parents::Told,
    /// Which run of it this is, and whether it takes calls.
    run: u64,
    is_up: bool,
    /// How the next calls go wrong, the last one first.
    fails: Vec<Option<Fails>>,
    /// What a call takes.
    cost: u64,
    calls: Vec<String>,
    /// How the directories are, for whoever asks.
    truth: Places,
    questions: usize,
}

impl Town {
    fn is_true(&self) -> bool {
        let table = self.table.table();
        let has = |(n, parent): (&u8, &Option<u8>)| {
            let want = Directory {
                kind: DIRECTORY,
                parent: parent.map(id),
            };
            table.directory(&id(*n)) == Some(want)
        };
        table.len() == self.truth.len() && self.truth.iter().all(has)
    }

    fn restart(&mut self) {
        self.table = parents::Told::default();
        self.run += 1;
    }
}

struct Desk {
    node: Node,
    town: Rc<RefCell<Town>>,
    /// The run that its session is with.
    on: Option<u64>,
}

impl Desk {
    fn call(
        &mut self,
        within: u64,
        what: String,
        run: impl FnOnce(&mut Town) -> Result<(), Away>,
    ) -> Result<(), Away> {
        let town = &mut *self.town.borrow_mut();
        if self.on != Some(town.run) || !town.is_up {
            return Err(Away::Gone);
        }
        town.calls.push(what);
        // Whoever has waited long enough hears nothing of what is done after.
        let within = T.counts(within);
        self.node.pass(town.cost.min(within));
        if town.cost > within {
            run(town)?;
            return Err(Away::Gone);
        }
        let fails = town.fails.pop().flatten();
        if let Some(Fails::Before(away)) = fails {
            return Err(away);
        }
        run(town)?;
        match fails {
            Some(_) => Err(Away::Gone),
            None => Ok(()),
        }
    }

    fn says(
        &mut self,
        within: u64,
        what: String,
        say: impl FnOnce(
            &mut parents::Told,
            &aspis_policy::roles::Role<'_>,
        ) -> Result<(), parents::NotPlaced>,
    ) -> Result<(), Away> {
        self.call(within, what, |town| {
            let roles = SHIPPED;
            let role = roles.get(Some(NAME_SERVICE)).unwrap();
            // The table is empty between a beginning and the first word.
            say(&mut town.table, role).map_err(|e| panic!("{e:?}: {:?}", town.calls))
        })
    }

    fn asks(&mut self, what: &str) -> Result<(), Away> {
        self.call(CALL, what.into(), |town| {
            assert!(town.is_true(), "{what}: {:?}", town.calls);
            town.questions += 1;
            Ok(())
        })
    }
}

impl Pdp for Desk {
    fn heard(&self) -> Option<Heard> {
        let town = self.town.borrow();
        let link = self.on.filter(|on| *on == town.run)?;
        Some(Heard { link, count: 0 })
    }

    fn connect(&mut self) -> Result<(), Away> {
        let town = &mut *self.town.borrow_mut();
        if !town.is_up {
            self.node.pass(1_000);
            return Err(Away::Gone);
        }
        self.on = Some(town.run);
        Ok(())
    }

    fn newest(&mut self) -> Result<Newest, Away> {
        self.asks("newest")?;
        Err(Away::Limit)
    }

    fn realm(&mut self) -> Result<Realm, Away> {
        self.asks("realm")?;
        Err(Away::Limit)
    }

    fn fates(&mut self, _: u64, _: &[TreeKey]) -> Result<Fates, Away> {
        self.asks("fates")?;
        Err(Away::Limit)
    }

    fn evaluations(&mut self, _: &str) -> Result<&str, Away> {
        self.asks("evaluations")?;
        Ok("yes")
    }
}

impl Placer for Desk {
    fn begin_again(&mut self, within: u64) -> Result<(), Away> {
        self.says(within, "begin_again".into(), |t, role| t.begin(role))
    }

    fn place(
        &mut self,
        d: &ObjectId,
        kind: &str,
        parent: Option<&ObjectId>,
        within: u64,
    ) -> Result<(), Away> {
        let [n, ..] = *d.as_octets();
        let above = parent.map(|p| p.as_octets()[0]);
        let to = Directory {
            kind,
            parent: parent.copied(),
        };
        self.says(within, format!("place {n} in {above:?}"), |t, role| {
            t.place(role, *d, &to)
        })
    }

    fn remove(&mut self, d: &ObjectId, within: u64) -> Result<(), Away> {
        let [n, ..] = *d.as_octets();
        self.says(within, format!("remove {n}"), |t, role| t.remove(role, d))
    }

    fn done(&mut self, within: u64) -> Result<(), Away> {
        self.says(within, "done".into(), |t, role| t.done(role))
    }
}

struct World {
    node: Node,
    k: Thread,
    town: Rc<RefCell<Town>>,
    told: Told<Thread, Desk>,
}

impl World {
    fn new() -> Self {
        let node = Node::new();
        let k = node.process();
        let town = Rc::new(RefCell::new(Town {
            table: parents::Told::default(),
            run: 1,
            is_up: true,
            fails: Vec::new(),
            cost: 1,
            calls: Vec::new(),
            truth: Places::new(),
            questions: 0,
        }));
        let desk = Desk {
            node: node.clone(),
            town: town.clone(),
            on: None,
        };
        Self {
            told: Told::new(k.clone(), T, desk),
            node,
            k,
            town,
        }
    }

    /// The directories are like this now.
    fn is(&self, places: &[(u8, Option<u8>)]) {
        let places: Places = places.iter().copied().collect();
        self.town.borrow_mut().truth = places.clone();
        let mut all = places.iter().map(|(n, parent)| Stored {
            id: [*n; 32],
            parent: parent.map(|p| [p; 32]),
            usable: true,
        });
        self.told.follow(&mut all);
    }

    fn calls(&self) -> Vec<String> {
        std::mem::take(&mut self.town.borrow_mut().calls)
    }

    /// Whatever is due until this count.
    fn tends(&self, until: u64) {
        use aspis_session::Kernel as _;
        for _ in 0..1_000 {
            let now = self.k.now();
            match self.told.due() {
                Some(due) if due <= now => {
                    self.told.tend(now);
                }
                Some(due) if due < until => self.node.pass(due - now),
                _ => return,
            }
        }
        panic!("something is always due");
    }

    fn now(&self) -> u64 {
        use aspis_session::Kernel as _;
        self.k.now()
    }
}

fn s(calls: &[&str]) -> Vec<String> {
    calls.iter().map(|c| c.to_string()).collect()
}

#[test]
fn everything_at_first_and_then_each_change() {
    let w = World::new();
    // Before the directories are read there is nothing to say, and so nobody
    // is told that there is none.
    assert_eq!(w.told.due(), None);
    w.told.asks().connect().unwrap();
    assert_eq!(w.calls(), s(&[]));
    w.is(&[(1, None), (2, Some(1)), (3, Some(2))]);
    let all = [
        "begin_again",
        "place 1 in None",
        "place 2 in Some(1)",
        "place 3 in Some(2)",
        "done",
    ];
    assert_eq!(w.calls(), s(&all));
    // One new, one that moves with all below it, and one that is gone.
    w.is(&[(1, None), (2, Some(1)), (3, Some(2)), (4, Some(1))]);
    assert_eq!(w.calls(), s(&["place 4 in Some(1)"]));
    w.is(&[(1, None), (2, Some(4)), (3, Some(2)), (4, Some(1))]);
    assert_eq!(w.calls(), s(&["place 2 in Some(4)"]));
    w.is(&[(1, None), (2, Some(4)), (4, Some(1))]);
    assert_eq!(w.calls(), s(&["remove 3"]));
    // Nothing is said twice.
    w.is(&[(1, None), (2, Some(4)), (4, Some(1))]);
    w.told.asks().evaluations("").unwrap();
    assert_eq!(w.calls(), s(&["evaluations"]));
    // The next run of the policy decision point hears all of it, before the
    // first question.
    w.town.borrow_mut().restart();
    let mut asks = w.told.asks();
    assert_eq!(asks.evaluations(""), Err(Away::Gone));
    asks.connect().unwrap();
    asks.evaluations("").unwrap();
    let all = [
        "begin_again",
        "place 1 in None",
        "place 2 in Some(4)",
        "place 4 in Some(1)",
        "done",
        "evaluations",
    ];
    assert_eq!(w.calls(), s(&all));
}

/// While it is away a change is answered at once, and it hears of all of them
/// when it is back, though nobody asks it anything.
#[test]
fn whoever_changes_a_name_waits_for_nobody_that_is_away() {
    let w = World::new();
    w.is(&[(1, None)]);
    w.tends(w.now() + 10);
    w.calls();
    {
        let mut town = w.town.borrow_mut();
        town.restart();
        town.is_up = false;
    }
    let before = w.now();
    w.is(&[(1, None), (2, Some(1))]);
    w.is(&[(1, None), (2, Some(1)), (3, Some(2))]);
    assert_eq!(w.now(), before);
    // It looks for it by itself, for a fifth of the time at most.
    w.tends(before + 60_000);
    w.town.borrow_mut().is_up = true;
    w.tends(w.now() + 20_000 + T.counts(LISTEN));
    assert!(w.town.borrow().is_true());
    assert_eq!(w.told.said().known, 3);
    assert!(w.told.said().all);
}

/// Two directories that change places can't be said one after the other, so
/// both are taken out first. All else stays as it is.
#[test]
fn two_that_change_places() {
    let w = World::new();
    w.is(&[(1, None), (2, Some(1)), (3, Some(2)), (4, Some(1))]);
    w.told.asks().connect().unwrap();
    // It has too much to do just then, for the first change alone.
    let busy = Fails::Before(Away::Overloaded(SECOND));
    w.town.borrow_mut().fails = vec![Some(busy)];
    w.is(&[(1, None), (2, Some(1)), (3, Some(1)), (4, Some(1))]);
    w.calls();
    w.is(&[(1, None), (2, Some(3)), (3, Some(1)), (4, Some(1))]);
    // Not at once again, or each change would wait for it.
    assert_eq!(w.calls(), s(&[]));
    w.told.asks().evaluations("").unwrap();
    let all = [
        "remove 2",
        "remove 3",
        "place 2 in Some(3)",
        "place 3 in Some(1)",
        "evaluations",
    ];
    assert_eq!(w.calls(), s(&all));
}

/// **A policy decision point that is slow keeps nobody from the name service.**
/// Each call takes 4 s, since a hard question of somebody else's is always
/// before it, and there are 64 directories. They are said a few at a time, with
/// as much time for others in between, and no question is put before the last.
#[test]
fn a_slow_policy_decision_point_hears_a_little_at_a_time() {
    let w = World::new();
    let slow = T.counts(4 * SECOND);
    w.town.borrow_mut().cost = slow;
    let mut places: Vec<_> = (1..=64).map(|n| (n, (n > 1).then_some(1))).collect();
    // Whoever changes something waits for no more than one short call.
    let began = w.now();
    w.told.asks().connect().unwrap();
    w.is(&places);
    assert!(w.now() - began <= T.counts(SLICE + CHANGE));
    let mut away = 0;
    let begins = w.now();
    let mut turns = 0;
    while !w.told.said().all {
        let now = w.now();
        let due = w.told.due().unwrap();
        w.node.pass(due.saturating_sub(now));
        let now = w.now();
        if turns % 5 == 0 {
            // A question, which is told to come again.
            let refused = w.told.asks().evaluations("").map(drop);
            assert!(matches!(refused, Err(Away::Overloaded(_))), "{refused:?}");
        } else {
            w.told.tend(now);
        }
        let took = w.now() - now;
        assert!(took <= T.counts(TELL + CALL), "{took}");
        away += took;
        turns += 1;
        if turns == 20 {
            // A change meanwhile is no reason to begin anew, and isn't waited
            // for, since it can't be said yet.
            places[9].1 = Some(2);
            let before = w.now();
            w.is(&places);
            assert_eq!(w.now(), before);
        }
        assert!(turns < 200);
    }
    assert!(w.town.borrow().is_true());
    let calls = w.calls();
    // The first beginning had no answer within a client's short time.
    assert_eq!(calls.iter().filter(|c| *c == "begin_again").count(), 2);
    assert!(calls.len() <= 70, "{}", calls.len());
    // Others had at least half of the time.
    assert!(2 * away <= w.now() - begins, "{away}");
    // One change of one that is slow: one short call, whatever comes of it.
    places[9].1 = Some(3);
    let before = w.now();
    w.is(&places);
    assert!(w.now() - before <= T.counts(CHANGE));
    w.tends(w.now() + T.counts(LONGEST_PAUSE + LISTEN) + slow);
    assert!(w.town.borrow().is_true() && w.told.said().all);
}

/// A directory and all that is below it.
fn below(places: &Places, top: u8) -> Vec<u8> {
    let is = |n: &u8| {
        let up = |n: &u8| places.get(n).copied().flatten();
        std::iter::successors(Some(*n), up).any(|n| n == top)
    };
    places.keys().copied().filter(is).collect()
}

fn run(seed: u64) -> usize {
    let mut r = Rng(seed);
    let w = World::new();
    let mut places = Places::from([(1, None)]);
    let is = |places: &Places| {
        let all: Vec<_> = places.iter().map(|(n, p)| (*n, *p)).collect();
        w.is(&all);
    };
    if r.below(2) == 0 {
        let _ = w.told.asks().connect();
    }
    is(&places);
    let mut next = 2;
    for _ in 0..60 {
        match r.below(12) {
            0..=3 if places.len() < 30 => {
                let all: Vec<_> = places.keys().copied().collect();
                places.insert(next, Some(all[r.below(all.len())]));
                next += 1;
                is(&places);
            }
            4..=5 if places.len() > 1 => {
                let all: Vec<_> = places.keys().copied().filter(|n| *n != 1).collect();
                let moves = all[r.below(all.len())];
                let its = below(&places, moves);
                let to: Vec<_> = places.keys().filter(|n| !its.contains(n)).collect();
                let to = *to[r.below(to.len())];
                places.insert(moves, Some(to));
                is(&places);
            }
            6 if places.len() > 1 => {
                let empty = |n: &u8| *n != 1 && below(&places, *n).len() == 1;
                let all: Vec<_> = places.keys().copied().filter(empty).collect();
                places.remove(&all[r.below(all.len())]);
                is(&places);
            }
            7 => w.town.borrow_mut().restart(),
            8 => {
                let mut town = w.town.borrow_mut();
                town.is_up = !town.is_up;
            }
            9 => {
                let mut fails = || match r.below(5) {
                    0 => Some(Fails::Before(Away::Gone)),
                    1 => Some(Fails::Before(Away::Overloaded(SECOND / 100))),
                    2 => Some(Fails::After),
                    _ => None,
                };
                let fails = (0..8).map(|_| fails()).collect();
                w.town.borrow_mut().fails = fails;
            }
            10 => w.tends(w.now() + 3_000),
            _ => {
                let mut asks = w.told.asks();
                if asks.heard().is_none() {
                    let _ = asks.connect();
                }
                let _ = match r.below(3) {
                    0 => asks.evaluations("").map(drop),
                    1 => asks.newest().map(drop),
                    _ => asks.fates(0, &[]).map(drop),
                };
            }
        }
    }
    // In the end all is well again, without a question.
    {
        let mut town = w.town.borrow_mut();
        town.is_up = true;
        town.fails.clear();
    }
    w.tends(w.now() + T.counts(LONGEST_PAUSE + LISTEN + AGAIN));
    assert!(w.town.borrow().is_true());
    w.town.borrow().questions
}

#[test]
fn no_question_finds_another_table() {
    let number = |name: &str| std::env::var(name).ok()?.parse::<u64>().ok();
    let first = number("NAMES_SEED").unwrap_or(1);
    let scale = number("KSCHED_RUNS_SCALE").unwrap_or(1);
    let mut questions = 0;
    for seed in first..first + 400 * scale {
        let ran = std::panic::catch_unwind(|| run(seed));
        questions += ran.unwrap_or_else(|e| {
            eprintln!("NAMES_SEED={seed}");
            std::panic::resume_unwind(e)
        });
    }
    assert!(questions as u64 > 400 * scale, "{questions}");
}
