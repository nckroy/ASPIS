// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Seeded runs of everything at once, against a simple reference: what is
//! durable before and after a call, what was typed, and which answers those
//! two allow. The reference reads the store with the interface's binding and
//! hashes for itself.
//!
//! Calls to the outside fail, the node crashes, others change the tree, sets
//! come late, and time goes by. The world checks each set against the very
//! tree that it changes (`World::make`): no group in itself, no administrator
//! touched by somebody else, and always one who can log in.
//!
//! `KSCHED_RUNS_SCALE` multiplies the seeds, as for the other seeded tests.

mod world;

use std::{
    cell::Cell,
    collections::{BTreeMap, BTreeSet},
};

use aspis_ceremony::code::Code;
use aspis_interfaces::aspis::{
    login::v1::types::{Ending, WaitsFor},
    people::v1::types as stored,
};
use aspis_object_id::ObjectId;
use aspis_provider::{
    login::{Opened, Refused},
    manage::NotDone,
    numbers::{FALLS_S, LOGIN_S, NAME, PAD as PAD_WAITS, SECOND},
    passphrase::derive,
};
use aspis_seal::SealCost;
use aspis_tree::record::PrincipalState;
use aspis_tree_replica::Time;
use world::{
    ADAS, BAD, BENS, Call, Crashed, DAY, Fault, MINUTE, NEW, PAD, PROGRAM_KEY, Rng, Stand, ada,
    administrators, helpers, is_declared, public,
};

const NAMES: [&str; 6] = ["ada", "ben", "carl", "dora", "eve", "nobody"];
const PHRASES: [&str; 4] = [ADAS, BENS, NEW, "a ladder behind the bakery"];
const GROUPS: [&str; 3] = ["left", "right", "top"];
/// Seeds per change, and calls of each.
const SEEDS: u64 = 400;
const CALLS: usize = 80;

/// A row of a person as this reference reads it.
#[derive(Clone, PartialEq, Eq, Debug)]
struct Row {
    /// Salt, hash, memory and passes.
    passphrase: Option<([u8; 16], [u8; 32], u32, u32)>,
    /// Hash, end, and whether it was used.
    code: Option<([u8; 32], Option<i64>, bool)>,
    /// The date when the code was made.
    made: Option<i64>,
    /// Wrong tries, as the person hears of them.
    wrong: u32,
    /// Those that make them wait.
    waits: u32,
}

/// All that is durable.
#[derive(Clone, PartialEq, Eq, Debug)]
struct Durable {
    /// Everybody in the tree that the node goes by, which may be behind.
    shown: BTreeMap<ObjectId, (String, bool)>,
    /// Everybody in the realm's tree.
    people: BTreeMap<ObjectId, (String, bool)>,
    rows: BTreeMap<ObjectId, Row>,
    unknown: BTreeMap<[u8; 32], u32>,
    pad: u32,
}

fn durable(stand: &Stand) -> Durable {
    let world = stand.world.borrow();
    let people = |flat| {
        let people = world::people_of(flat).into_iter();
        people
            .map(|(id, name, state, _)| (id, (name, state == PrincipalState::ACTIVE)))
            .collect()
    };
    let shown = world.behind.as_ref().map_or(&world.flat, |old| &old.0);
    let row = |row: &stored::StoredPerson<'_>| Row {
        passphrase: row.credential.as_ref().map(|credential| {
            let stored::Credential::Passphrase(p) = credential else {
                panic!("another kind")
            };
            let (salt, hash) = (world::octets(&p.salt), world::octets(&p.hash));
            (salt, hash, p.memory_kib, p.passes)
        }),
        code: row.code.as_ref().map(|c| {
            let ends = c.ends.as_ref().map(|date| date.seconds);
            (world::octets(&c.hash), ends, c.used)
        }),
        made: (row.code.as_ref()).and_then(|c| c.made.as_ref().map(|date| date.seconds)),
        wrong: row.wrong_tries,
        waits: row.wait_tries,
    };
    let rows = world.people();
    let unknown = world.unknown();
    Durable {
        shown: people(shown),
        people: people(&world.flat),
        rows: (rows.iter())
            .map(|(_, r)| (ObjectId::from_octets(r.person), row(r)))
            .collect(),
        unknown: (unknown.iter())
            .map(|(_, r)| (world::octets(&r.name), r.wrong_tries))
            .collect(),
        pad: world.pad().wrong_tries,
    }
}

impl Durable {
    fn named(&self, name: &str) -> Option<(ObjectId, bool)> {
        let mut people = self.shown.iter();
        let found = people.find(|(_, (n, _))| n == name);
        found.map(|(id, (_, is_active))| (*id, *is_active))
    }

    /// The row that a try with this name counts in, and its count.
    fn row(&self, name: &str) -> Option<(ObjectId, &Row)> {
        let (id, _) = self.named(name)?;
        Some((id, self.rows.get(&id)?))
    }
}

/// Whether what was typed is the passphrase, hashed by this reference.
fn is_passphrase(row: &Row, typed: &str) -> bool {
    let weak = SealCost::weak_for_tests();
    let Some((salt, hash, memory, passes)) = &row.passphrase else {
        return false;
    };
    assert_eq!((*memory, *passes), (weak.memory_kib(), weak.passes()));
    let derived = derive(typed.as_bytes(), salt, weak, &mut weak.reserve().unwrap());
    *derived.unwrap() == *hash
}

fn is_code(id: &ObjectId, row: &Row, typed: &str) -> bool {
    let Some(code) = Code::read(typed.as_bytes()) else {
        return false;
    };
    (row.code.as_ref()).is_some_and(|(hash, ..)| *hash == code.hash(id))
}

/// An open login, as whoever opened it knows it.
#[derive(Clone, Copy)]
struct Open {
    number: u64,
    person: ObjectId,
    typed: Time,
    /// Nothing happened that might have ended it.
    sure: bool,
}

/// What a run has seen, to know that the runs reach what they are for.
#[derive(Default)]
struct Seen {
    opened: Cell<u32>,
    codes: Cell<u32>,
    wrong: Cell<u32>,
    waits: Cell<u32>,
    crashes: Cell<u32>,
    unfinished: Cell<u32>,
    changed: Cell<u32>,
    last: Cell<u32>,
    renewed: Cell<u32>,
    suspended: Cell<u32>,
    failed: Cell<u32>,
    over: Cell<u32>,
    needs_code: Cell<u32>,
}

fn add(count: &Cell<u32>) {
    count.set(count.get() + 1);
}

struct Run<'s> {
    stand: Stand,
    rng: Rng,
    /// Whether anything goes wrong in this run.
    is_rough: bool,
    codes: Vec<String>,
    /// The codes that were used, and whose they were.
    used: BTreeSet<[u8; 32]>,
    /// Somebody who manages people and is no administrator at first, and the
    /// last for whom they made a code.
    helper: Option<ObjectId>,
    of_helper: Option<ObjectId>,
    /// The codes of which it was said that they are over.
    over: BTreeSet<[u8; 32]>,
    open: Vec<Open>,
    /// When the last wrong try with each name ended.
    last_wrong: BTreeMap<String, Time>,
    /// When each person's count of what makes them wait last changed.
    waits_written: BTreeMap<ObjectId, Time>,
    /// When the pad's count was last stored, and how many commits there were.
    pad_written: Time,
    commits: u64,
    seen: &'s Seen,
}

fn pick<'a, T: ?Sized>(rng: &mut Rng, all: &[&'a T]) -> &'a T {
    all[rng.below(all.len())]
}

impl Run<'_> {
    fn now(&self) -> Time {
        self.stand.world.borrow().now
    }

    fn date(&self) -> i64 {
        let world = self.stand.world.borrow();
        world.date.unwrap() + i64::try_from(world.now.0 / SECOND).unwrap()
    }

    fn pad_is_written(&mut self) {
        self.pad_written = self.now();
        self.commits = self.stand.world.borrow().commits;
    }

    /// One call, in which the node may crash.
    fn step(&mut self) {
        self.commits = self.stand.world.borrow().commits;
        if self.is_rough && self.rng.below(6) == 0 {
            let most = [8, 20, 40][self.rng.below(3)];
            let step = self.rng.below(most) as u32;
            self.stand.world.borrow_mut().crash_in = Some(step);
        }
        {
            let mut world = self.stand.world.borrow_mut();
            world.tree_is_fresh |= self.rng.below(2) == 0;
            // The node hears nothing of newer trees for a while.
            let is_behind = world.behind.is_some();
            if is_behind && self.rng.below(8) == 0 {
                world.behind = None;
            } else if !is_behind && self.is_rough && self.rng.below(25) == 0 {
                world.falls_behind();
            }
            // A commit fails, and what is on the disk can't be read then.
            world.blind_at = None;
            if self.is_rough && self.rng.below(12) == 0 {
                let which = 1 + self.rng.below(2) as u32;
                let fault = [Fault::Refused, Fault::Lost][self.rng.below(2)];
                world.blind_at = Some((which, fault));
            }
            // All answers about a set are lost, and it comes late or never.
            world.loses.clear();
            if self.is_rough && self.rng.below(15) == 0 {
                let late = [None, Some(self.rng.next() % MINUTE)][self.rng.below(2)];
                world.loses = vec![None, None, late];
            }
        }
        self.stand.world.borrow_mut().calls.clear();
        match self.rng.below(20) {
            0..=4 => self.log_in(),
            5..=7 => self.first_passphrase(),
            8 => self.change_passphrase(),
            9 => self.renew(),
            10 => self.log_out(),
            11..=16 => self.manage(),
            17 => self.time_goes_by(),
            _ => self.its_own_work(),
        }
        self.stand.world.borrow_mut().crash_in = None;
    }

    fn crashed(&mut self) {
        add(&self.seen.crashes);
        self.open.clear();
        // The last waits begin again, so nobody is let in earlier.
        for _ in 0..self.rng.below(15) {
            if self.stand.run(|p| p.work()).is_err() {
                self.stand.restart();
            }
        }
    }

    fn hashed(&self) -> bool {
        let world = self.stand.world.borrow();
        world.calls.iter().any(|c| matches!(c, Call::Derive(..)))
    }

    /// The bounds of what time has left of the count that makes somebody wait.
    fn left_of(&self, id: &ObjectId, waits: u32) -> std::ops::RangeInclusive<u32> {
        let since = self.waits_written.get(id).copied().unwrap_or(Time(0));
        let fallen = self.now().since(since) / (FALLS_S * SECOND) + 1;
        waits.saturating_sub(u32::try_from(fallen).unwrap())..=waits
    }

    fn waits_are_written(&mut self, before: &Durable, after: &Durable) {
        for (id, now) in &after.rows {
            if before.rows.get(id).map(|row| row.waits) != Some(now.waits) {
                self.waits_written.insert(*id, self.now());
            }
        }
    }

    /// What a try with a name may do to what is durable, and what it may
    /// answer.
    fn check_try(
        &mut self,
        method: &str,
        name: &str,
        before: &Durable,
        begin: Time,
        is_right: bool,
        done: Result<Result<&Opened, Refused>, Crashed>,
    ) {
        let after = durable(&self.stand);
        let (row, count, waits) = match before.row(name) {
            Some((id, row)) => (Some(id), row.wrong, row.waits),
            None => (None, 0, 0),
        };
        // Nobody else's row, and nobody else's count.
        for (id, was) in &before.rows {
            if Some(*id) != row {
                assert_eq!(after.rows.get(id), Some(was), "somebody else's row");
            }
        }
        let now_row = row.and_then(|id| after.rows.get(&id));
        let now_counts = now_row.map(|row| row.wrong);
        // **A try adds one to what makes them wait, or nothing, and only time
        // takes something away:** never a good login.
        let mut wait_is_one_more = false;
        if let (Some(id), Some(now)) = (row, now_row) {
            let left = self.left_of(&id, waits);
            wait_is_one_more = left.contains(&now.waits.wrapping_sub(1));
            assert!(
                left.contains(&now.waits) || wait_is_one_more,
                "{left:?}, {now:?}"
            );
        }
        self.waits_are_written(before, &after);
        let is_active = before.named(name).is_some_and(|(_, is_active)| is_active);
        if let Ok(Err(why)) = &done {
            is_declared(method, why);
        }
        let fallen =
            u32::try_from(self.now().since(self.pad_written) / (FALLS_S * SECOND)).unwrap() + 1;
        // Time lowers the pad's count, and nothing else.
        let least = before.pad.saturating_sub(fallen);
        assert!((least..=before.pad + 1).contains(&after.pad), "the pad's");
        if self.stand.world.borrow().commits != self.commits {
            self.pad_is_written();
        }
        // The waits hold for whoever knows the passphrase too.
        let answered = matches!(
            done,
            Ok(Ok(_) | Err(Refused::Wrong(_) | Refused::Suspended | Refused::CodeUsed))
        );
        if answered && let Some(last) = self.last_wrong.get(name) {
            let passed = begin.since(*last);
            let fallen = u32::try_from(passed / (FALLS_S * SECOND)).unwrap() + 1;
            let wait = NAME.after(waits.saturating_sub(fallen));
            assert!(passed >= wait, "checked too early");
        }
        match done {
            Ok(Ok(opened)) => {
                assert!(is_right && is_active, "let in");
                assert_eq!((Some(opened.person), &*opened.name), (row, name));
                assert_eq!(opened.wrong_tries, count, "it tells of each wrong try");
                assert_eq!(now_counts, Some(0));
            }
            Ok(Err(Refused::Wrong(wait_s))) => {
                add(&self.seen.wrong);
                assert!(!is_right, "a right one is never wrong");
                if row.is_some() {
                    assert_eq!(now_counts, Some(count + 1), "each is counted");
                    assert!(wait_is_one_more, "and makes them wait");
                    let wait = NAME.after(now_row.unwrap().waits) / SECOND;
                    assert!(u64::from(wait_s) >= wait);
                }
                assert!(after.pad > least);
                self.last_wrong.insert(name.to_owned(), self.now());
            }
            Ok(Err(Refused::Wait(wait_s))) => {
                add(&self.seen.waits);
                assert!((1..=300).contains(&wait_s), "never for good");
                assert_eq!(
                    (&after.rows, &after.unknown),
                    (&before.rows, &before.unknown)
                );
                assert!(
                    waits > NAME.free || row.is_none() || before.pad > PAD_WAITS.free,
                    "there is nothing to wait for"
                );
                if self.rng.below(2) == 0 {
                    self.stand.wait(u64::from(wait_s) * SECOND);
                }
            }
            Ok(Err(Refused::Suspended)) => {
                add(&self.seen.suspended);
                assert!(is_right && !is_active);
                assert_eq!(now_counts, Some(count));
            }
            Ok(Err(Refused::CodeUsed | Refused::CodeEnded)) => {
                assert!(is_right);
                assert_eq!(now_counts, Some(count));
            }
            Ok(Err(Refused::Unfinished)) => {
                assert!(self.is_rough);
                add(&self.seen.failed);
                if let Some(now) = now_counts {
                    let is_done = is_right && now == 0;
                    assert!(is_done || (count..=count + 1).contains(&now), "{now}");
                }
            }
            Ok(Err(Refused::NotNow(why))) => {
                if !self.is_rough {
                    assert!(
                        [WaitsFor::LOGINS, WaitsFor::START].contains(&why),
                        "{why:?} without a fault"
                    );
                }
                // Nothing was changed, and it means that.
                assert_eq!(
                    (&after.rows, &after.unknown),
                    (&before.rows, &before.unknown)
                );
            }
            Err(Crashed) => {
                if let Some(now) = now_counts {
                    let is_done = is_right && now == 0;
                    assert!(is_done || (count..=count + 1).contains(&now), "{now}");
                    if !is_right && self.hashed() {
                        assert_eq!(now, count + 1, "a crash hid a wrong try");
                        assert!(wait_is_one_more, "a crash took a wait away");
                    }
                }
                self.crashed();
            }
            Ok(Err(other)) => panic!("{other:?}"),
        }
    }

    fn log_in(&mut self) {
        let name = pick(&mut self.rng, &NAMES);
        // Mostly somebody who has a passphrase, and often the right one.
        let mut typed = pick(&mut self.rng, &PHRASES);
        let before = durable(&self.stand);
        if self.rng.below(4) > 0
            && let Some((_, row)) = before.row(name)
            && let Some(right) = PHRASES.iter().find(|p| is_passphrase(row, p))
        {
            typed = right;
        } else if self.rng.below(4) == 0 {
            typed = BAD;
        }
        let is_right = before
            .row(name)
            .is_some_and(|(_, r)| is_passphrase(r, typed));
        let begin = self.now();
        let done = self.stand.run(|p| p.log_in(&PAD, name, typed));
        if let Ok(Ok(opened)) = &done {
            self.opened(opened);
        }
        self.check_try(
            "log_in",
            name,
            &before,
            begin,
            is_right,
            done.as_ref_answer(),
        );
    }

    fn opened(&mut self, opened: &Opened) {
        add(&self.seen.opened);
        self.last_wrong.remove(&opened.name);
        assert!(self.open.iter().all(|open| open.number != opened.login));
        self.open.push(Open {
            number: opened.login,
            person: opened.person,
            typed: self.now(),
            sure: true,
        });
    }

    fn first_passphrase(&mut self) {
        if self.codes.is_empty() {
            return;
        }
        let mut name = pick(&mut self.rng, &NAMES);
        let before = durable(&self.stand);
        // Mostly somebody who waits for it.
        let waits = |name: &&&str| {
            let code = before.row(name).and_then(|(_, row)| row.code.as_ref());
            code.is_some_and(|(_, _, used)| !used)
        };
        if self.rng.below(3) > 0
            && let Some(waiting) = NAMES.iter().find(waits)
        {
            name = waiting;
        }
        let mut code = self.codes[self.rng.below(self.codes.len())].clone();
        if self.rng.below(3) > 0
            && let Some((id, row)) = before.row(name)
            && let Some(right) = self.codes.iter().find(|c| is_code(&id, row, c))
        {
            code = right.clone();
        }
        let typed = pick(&mut self.rng, &PHRASES);
        let is_right = before
            .row(name)
            .is_some_and(|(id, r)| is_code(&id, r, &code));
        let begin = self.now();
        let done = (self.stand).run(|p| p.first_passphrase(&PAD, name, &code, typed));
        let after = durable(&self.stand);
        let stored = |d: &Durable| d.row(name).and_then(|(_, row)| row.code);
        if let (Some((hash, _, false)), Some((same, _, true))) = (stored(&before), stored(&after)) {
            // It was used: with the right code, once, and with its passphrase.
            assert_eq!(hash, same);
            assert!(is_right);
            assert!(self.used.insert(hash), "a code worked twice");
            assert!(!self.over.contains(&hash), "it was over");
            let (_, was) = before.row(name).unwrap();
            if let (Some((_, Some(ends), _)), Some(made)) = (was.code, was.made) {
                let date = self.date();
                assert!((made - 3_600..=ends).contains(&date), "{made}, {date}");
            }
            let (_, row) = after.row(name).unwrap();
            assert!(is_passphrase(row, typed));
        } else {
            assert!(!matches!(done, Ok(Ok(_))), "let in, and the code is unused");
        }
        if let Ok(Err(Refused::CodeEnded)) = &done {
            add(&self.seen.over);
            self.over.insert(stored(&before).unwrap().0);
        }
        if let Ok(Err(Refused::CodeUsed)) = &done {
            assert!(self.used.contains(&stored(&before).unwrap().0));
        }
        if let Ok(Ok(opened)) = &done {
            add(&self.seen.codes);
            self.opened(opened);
        }
        let done = done.as_ref_answer();
        self.check_try("first_passphrase", name, &before, begin, is_right, done);
    }

    fn change_passphrase(&mut self) {
        let Some(open) = self.pick_open() else {
            return;
        };
        let (old, new) = (pick(&mut self.rng, &PHRASES), pick(&mut self.rng, &PHRASES));
        let before = durable(&self.stand);
        let row = before.rows.get(&open.person);
        let is_right = row.is_some_and(|row| is_passphrase(row, old));
        let done = (self.stand).run(|p| p.change_passphrase(&PAD, open.number, old, new));
        let after = durable(&self.stand);
        let now = after.rows.get(&open.person);
        self.waits_are_written(&before, &after);
        let is_new = match (row, now) {
            (Some(row), Some(now)) => {
                assert!(now.wrong >= row.wrong, "a wrong try was lost");
                row.passphrase != now.passphrase
            }
            _ => false,
        };
        if is_new {
            assert!(is_right && is_passphrase(now.unwrap(), new));
        }
        match done {
            Ok(Ok(())) => {
                add(&self.seen.changed);
                assert!(is_new, "it says that it is stored");
                let typed = self.now();
                self.open
                    .retain(|o| o.person != open.person || o.number == open.number);
                for other in &mut self.open {
                    if other.number == open.number {
                        other.typed = typed;
                    }
                }
            }
            Ok(Err(why)) => {
                is_declared("change_passphrase", &why);
                if let Refused::NotNow(_) = why {
                    assert_eq!(after.rows, before.rows);
                }
                if let Refused::Unfinished = why {
                    // The others may be over.
                    self.may_have_ended(&open.person, false);
                }
                if let Refused::Wrong(_) = why {
                    assert!(!is_right);
                    assert_eq!(now.unwrap().wrong, row.unwrap().wrong + 1);
                    let (name, _) = &before.shown[&open.person];
                    self.last_wrong.insert(name.clone(), self.now());
                }
                if let Refused::Ended(why) = why {
                    self.is_over(&open, why);
                }
            }
            Err(Crashed) => self.crashed(),
        }
    }

    fn pick_open(&mut self) -> Option<Open> {
        let n = self.rng.below(self.open.len() + 1);
        self.open.get(n).copied()
    }

    /// The provider says that a login is over. Whether that can be.
    fn is_over(&mut self, open: &Open, why: Ending) {
        let is_old = self.now().since(open.typed) >= LOGIN_S * SECOND;
        let people = durable(&self.stand).shown;
        let is_active = people.get(&open.person).is_some_and(|(_, active)| *active);
        assert!(
            !open.sure || is_old || !is_active,
            "a login ended for no reason: {why:?}"
        );
        self.open.retain(|o| o.number != open.number);
    }

    fn renew(&mut self) {
        let Some(open) = self.pick_open() else {
            return;
        };
        let key = public(PROGRAM_KEY).to_bytes();
        let done = (self.stand).run(|p| p.renew(&PAD, open.number, &key[..], "aspis.pdp/1/@ask"));
        match done {
            Ok(Ok(token)) => {
                add(&self.seen.renewed);
                let age = self.now().since(open.typed);
                assert!(age < LOGIN_S * SECOND);
                assert!(durable(&self.stand).shown[&open.person].1, "not active");
                assert!(token.text.len() > 4_000);
            }
            Ok(Err(Refused::Ended(why))) => self.is_over(&open, why),
            Ok(Err(why)) => {
                is_declared("renew", &why);
                assert!(matches!(why, Refused::NotNow(_)), "{why:?}");
            }
            Err(Crashed) => self.crashed(),
        }
    }

    fn log_out(&mut self) {
        let Some(open) = self.pick_open() else {
            return;
        };
        self.stand.call(|p| p.log_out(&PAD, open.number));
        self.open.retain(|o| o.number != open.number);
    }

    /// Ends in the reference what may have ended.
    fn may_have_ended(&mut self, person: &ObjectId, is_sure: bool) {
        if is_sure {
            self.open.retain(|open| open.person != *person);
        }
        for open in &mut self.open {
            open.sure &= open.person != *person;
        }
    }

    fn manage(&mut self) {
        let could_log_in = self.stand.world.borrow().somebody_can_log_in();
        let before = durable(&self.stand);
        let everybody: Vec<_> = before.people.keys().copied().collect();
        let person = |rng: &mut Rng| everybody[rng.below(everybody.len())];
        // Mostly Ada, and often somebody who may not.
        let actor = match self.rng.below(8) {
            0 | 1 => person(&mut self.rng),
            2 | 3 => self.helper.unwrap_or(ada()),
            _ => ada(),
        };
        let who = person(&mut self.rng);
        let groups = {
            let world = self.stand.world.borrow();
            let mut groups = vec![administrators(), helpers()];
            for octets in world.flat.records.values() {
                use aspis_tree::record::{Entry, decode};
                if let Ok(Entry::Group(group)) = decode(octets) {
                    groups.push(ObjectId::from_octets(group.group));
                }
            }
            groups
        };
        let (one, other) = (
            groups[self.rng.below(groups.len())],
            groups[self.rng.below(groups.len())],
        );
        let member = if self.rng.below(3) == 0 { other } else { who };
        let name = pick(&mut self.rng, &NAMES[1..5]);
        let group_name = pick(&mut self.rng, &GROUPS);
        let mut method = self.rng.below(12);
        let (mut member, mut one) = (member, one);
        // Now and then somebody becomes an administrator, or would, whose code
        // is a helper's.
        if self.rng.below(10) == 0
            && let Some(who) = self.of_helper.filter(|who| everybody.contains(who))
        {
            (method, member, one) = (10, who, administrators());
        }
        let mut code = None;
        let done = self.stand.run(|p| match method {
            0..=2 => p.create_person(&actor, name).map(|made| {
                code = Some((made.person, made.code.text().as_str().to_owned()));
            }),
            3 | 4 => p.make_code(&actor, &who).map(|made| {
                code = Some((made.person, made.code.text().as_str().to_owned()));
            }),
            5 => p.suspend(&actor, &who),
            6 => p.resume(&actor, &who),
            7 => p.remove_person(&actor, &who),
            8 => p.create_group(&actor, group_name).map(|_| ()),
            9 => p.remove_group(&actor, &one),
            10 => p.join(&actor, &member, &one),
            _ => p.leave(&actor, &member, &one),
        });
        let after = durable(&self.stand);
        let is_done = matches!(done, Ok(Ok(())));
        let can_log_in = self.stand.world.borrow().somebody_can_log_in();
        assert!(can_log_in || !could_log_in, "nobody can log in");
        // Nobody loses a wrong try but those who are gone.
        for (id, row) in &before.rows {
            match after.rows.get(id) {
                Some(now) => {
                    assert!(now.wrong >= row.wrong, "a wrong try was lost");
                    assert_eq!(now.waits, row.waits, "nobody waits less for it");
                    if now.passphrase != row.passphrase {
                        assert!(now.passphrase.is_none() && matches!(method, 3 | 4) && *id == who);
                    }
                }
                None => assert!(!after.people.contains_key(id) || row.passphrase.is_none()),
            }
        }
        self.waits_are_written(&before, &after);
        if let Some((person, code)) = code {
            assert!(is_code(&person, &after.rows[&person], &code));
            self.codes.push(code);
            if Some(actor) == self.helper {
                self.of_helper = Some(person);
            }
        }
        match (method, is_done) {
            (3 | 4, true) => self.may_have_ended(&who, true),
            (5 | 7, true) => {
                self.may_have_ended(&who, true);
                assert!(!after.people.get(&who).is_some_and(|(_, active)| *active));
            }
            _ => self.may_have_ended(&who, false),
        }
        match done {
            Ok(Err(NotDone::Unfinished)) => add(&self.seen.unfinished),
            Ok(Err(NotDone::LastAdministrator)) => add(&self.seen.last),
            Ok(Err(NotDone::NeedsNewCode(_))) => add(&self.seen.needs_code),
            Ok(Err(NotDone::Internal)) => panic!("the service refused what was checked"),
            Err(Crashed) => self.crashed(),
            _ => {}
        }
    }

    fn time_goes_by(&mut self) {
        let longest = [
            SECOND,
            10 * SECOND,
            6 * MINUTE,
            40 * MINUTE,
            9 * 60 * MINUTE,
        ];
        let longest = longest[self.rng.below(longest.len())];
        let nanos = self.rng.next() % longest;
        self.stand.wait(nanos);
        // Somebody corrects the date, by up to 20 days.
        if self.rng.below(3) == 0 {
            let days = self.rng.below(41) as i64 - 20;
            let mut world = self.stand.world.borrow_mut();
            world.date = world.date.map(|date| date + days * 86_400);
        }
        if self.is_rough {
            let is_fresh = self.rng.below(8) > 0;
            self.stand.world.borrow_mut().tree_is_fresh = is_fresh;
        }
    }

    fn its_own_work(&mut self) {
        let before = durable(&self.stand);
        for _ in 0..self.rng.below(12) {
            if self.stand.run(|p| p.work()).is_err() {
                self.crashed();
            }
        }
        if self.rng.below(12) == 0 {
            self.stand.restart();
            self.open.clear();
        }
        // It lets go of whoever is gone, and changes nothing else of anybody.
        let after = durable(&self.stand);
        for (id, row) in &before.rows {
            match after.rows.get(id) {
                Some(now) => {
                    assert!(self.left_of(id, row.waits).contains(&now.waits));
                    // A code that is over is marked so.
                    let mut as_it_was = Row {
                        waits: now.waits,
                        ..row.clone()
                    };
                    if let (Some((hash, Some(0), false)), Some(code)) =
                        (now.code, &mut as_it_was.code)
                    {
                        assert!(code.1.is_some(), "it had no end");
                        code.1 = Some(0);
                        self.over.insert(hash);
                    }
                    assert_eq!(now, &as_it_was);
                }
                None => assert!(!after.people.contains_key(id)),
            }
        }
        self.waits_are_written(&before, &after);
        assert!(after.pad <= before.pad);
        if after.pad != before.pad {
            self.pad_is_written();
        }
        for (name, tries) in &after.unknown {
            assert!((1..=before.unknown[name]).contains(tries));
        }
    }

    /// At the end, everybody who has a passphrase can log in with it.
    fn end(mut self) {
        self.stand.world.borrow_mut().tree_is_fresh = true;
        self.stand.calm();
        self.stand.is_sound();
        let all = durable(&self.stand);
        for (id, (name, is_active)) in &all.people {
            let row = &all.rows[id];
            let Some(typed) = PHRASES.iter().find(|p| is_passphrase(row, p)) else {
                assert!(row.passphrase.is_none(), "a passphrase that nobody typed");
                continue;
            };
            self.stand.wait(DAY);
            self.stand.settle();
            let done = self.stand.call(|p| p.log_in(&PAD, name, typed));
            assert_eq!(done.is_ok(), *is_active, "{name}: {done:?}");
        }
    }
}

trait Answer {
    fn as_ref_answer(&self) -> Result<Result<&Opened, Refused>, Crashed>;
}

impl Answer for Result<Result<Opened, Refused>, Crashed> {
    fn as_ref_answer(&self) -> Result<Result<&Opened, Refused>, Crashed> {
        self.as_ref()
            .map(|answer| answer.as_ref().map_err(|why| *why))
            .map_err(|crashed| *crashed)
    }
}

fn run(seed: u64, seen: &Seen) {
    let mut rng = Rng(seed);
    let is_rough = !seed.is_multiple_of(4);
    let mut stand = Stand::founded(rng.next());
    let helper = (rng.below(2) == 0).then(|| {
        let helper = stand.person("ben", BENS);
        let done = stand.call(|p| p.join(&ada(), &helper, &helpers()));
        done.map(|()| helper).unwrap()
    });
    {
        let mut world = stand.world.borrow_mut();
        world.faults = if is_rough { [0, 2, 8][rng.below(3)] } else { 0 };
        // A real signature takes a while, so few runs have one.
        world.signs = seed.is_multiple_of(8);
    }
    let first = world::first_code();
    let used = first.hash(&ada());
    let mut run = Run {
        stand,
        rng,
        is_rough,
        codes: vec![first.text().as_str().to_owned()],
        used: BTreeSet::from([used]),
        helper,
        of_helper: None,
        over: BTreeSet::new(),
        open: Vec::new(),
        last_wrong: BTreeMap::new(),
        waits_written: BTreeMap::new(),
        pad_written: Time(0),
        commits: 0,
        seen,
    };
    for _ in 0..CALLS {
        run.step();
    }
    run.end();
}

fn seeds() -> u64 {
    let scale = std::env::var("KSCHED_RUNS_SCALE").ok();
    let scale = scale.and_then(|scale| scale.parse::<u64>().ok());
    SEEDS * scale.unwrap_or(1).max(1)
}

#[test]
fn seeded_runs_hold_to_the_reference() {
    let begin = std::time::Instant::now();
    let seen = Seen::default();
    for seed in 0..seeds() {
        let one = std::panic::AssertUnwindSafe(|| run(seed, &seen));
        if let Err(payload) = std::panic::catch_unwind(one) {
            eprintln!("seed {seed}");
            std::panic::resume_unwind(payload);
        }
    }
    // How often each comes in 100 seeds, at the least.
    let all = [
        ("logins", &seen.opened, 200),
        ("codes used", &seen.codes, 80),
        ("wrong tries", &seen.wrong, 800),
        ("waits", &seen.waits, 20),
        ("crashes", &seen.crashes, 120),
        ("sets of which nobody knows", &seen.unfinished, 8),
        ("changed passphrases", &seen.changed, 8),
        ("last administrators", &seen.last, 80),
        ("tokens", &seen.renewed, 8),
        ("suspended people", &seen.suspended, 15),
        ("people who need a new code first", &seen.needs_code, 3),
        ("codes that were over", &seen.over, 5),
        ("tries that failed half way", &seen.failed, 5),
    ];
    for (what, count, _) in all {
        println!("{what}: {}", count.get());
    }
    println!("{} seeds in {:?}", seeds(), begin.elapsed());
    // The runs reach what they are for.
    let hundreds = u32::try_from(seeds() / 100).unwrap();
    for (what, count, each) in all {
        assert!(count.get() >= hundreds * each, "{what}");
    }
}
