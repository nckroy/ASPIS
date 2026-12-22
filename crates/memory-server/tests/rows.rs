// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The rows: single cases, and every order of the threads' steps over two
//! registrations of one row.

use aspis_memory::rows::*;
use aspis_memory::settings::ROWS;

/// C has issued the sessions of each row.
fn stocked() -> Words {
    let words = Words::default();
    for r in 0..ROWS {
        assert_eq!(words.get(r).unwrap().finish(Part::Sessions), Some(1));
    }
    words
}

#[test]
fn nothing_is_stocked_before_its_sessions_are_there() {
    let words = Words::default();
    let mut rows = Rows::new(&words);
    assert_eq!(rows.register(0), Err(NotRegistered::Full));
    let word = words.get(5).unwrap();
    assert!(word.waits_for(Part::Sessions));
    assert!(!word.waits_for(Part::Capabilities));
    assert_eq!(word.finish(Part::Sessions), Some(1));
    assert_eq!(rows.register(0), Ok(Number(5 | 1 << 8)));
    assert_eq!(rows.register(0), Err(NotRegistered::Full));
}

#[test]
fn a_number_is_the_row_and_its_generation() {
    let words = stocked();
    let mut rows = Rows::new(&words);
    for r in 0..ROWS as u32 {
        assert_eq!(rows.register(0), Ok(Number(r | 1 << 8)));
    }
    assert_eq!(rows.register(0), Err(NotRegistered::Full));
    assert_eq!(rows.used().count(), ROWS);
    assert_eq!(rows.find(Number(3 | 1 << 8)), Some(3));
    for other in [0, 3, 3 | 2 << 8, 32 | 1 << 8, 255 | 1 << 8, u32::MAX] {
        assert_eq!(rows.find(Number(other)), None, "{other:#x}");
    }
}

#[test]
fn unregister_wants_a_job_that_has_ended() {
    let words = stocked();
    let mut rows = Rows::new(&words);
    let n = rows.register(0).unwrap();
    assert_eq!(rows.unregister(n.0, false), Err(NotEnded::JobRunning));
    assert_eq!(rows.unregister(n.0 + 1, true), Err(NotEnded::NoSuchJob));
    assert_eq!(rows.unregister(n.0, true), Ok(0));
    assert_eq!(rows.unregister(n.0, true), Err(NotEnded::NoSuchJob));
    assert_eq!(rows.find(n), None);
    // The other rows go on.
    assert_eq!(rows.register(0), Ok(Number(1 | 1 << 8)));
}

/// S sees that a job has ended before its manager says so, and the manager
/// then finds nothing to unregister.
#[test]
fn a_job_seen_to_have_ended_leaves_its_row() {
    let words = stocked();
    let mut rows = Rows::new(&words);
    let n = rows.register(0).unwrap();
    assert!(rows.end(0));
    assert!(!rows.end(0));
    assert!(!rows.end(99));
    assert_eq!(rows.unregister(n.0, true), Err(NotEnded::NoSuchJob));

    // C goes first: it may be about to move a pager's endpoint in.
    assert_eq!(rows.next_delete(), None);
    let word = words.get(0).unwrap();
    assert_eq!(word.finish(Part::Sessions), None);
    assert_eq!(rows.next_delete(), Some(Fixed::Row(0)));
    assert_eq!(word.read(), (State::Ending, 1));
    rows.deleted(Fixed::Row(0), true);
    assert_eq!(rows.next_delete(), None);
    assert_eq!(word.read(), (State::Stocked, 2));
    assert_eq!(rows.register(0), Ok(Number(2 << 8)));
    assert_eq!(rows.find(n), None);
}

#[test]
fn a_capability_that_stays_keeps_its_row() {
    let words = stocked();
    let mut rows = Rows::new(&words);
    rows.register(0).unwrap();
    rows.end(0);
    rows.deleted(Fixed::Row(0), false);
    assert_eq!(rows.next_delete(), None);
    let word = words.get(0).unwrap();
    assert_eq!(word.finish(Part::Sessions), None);
    assert_eq!(word.read(), (State::Ending, 1));
}

/// A generation is never used twice, so a row wears out.
#[test]
fn a_worn_row_is_never_stocked() {
    let last = (1 << 24) - 1;
    let word = Word::at_generation(last - 1);
    assert_eq!(word.finish(Part::Sessions), Some(last));
    assert_eq!(word.read(), (State::Stocked, last));
    let word = Word::at_generation(last);
    assert_eq!(word.finish(Part::Sessions), None);
    assert_eq!(word.read(), (State::Worn, last));
    assert!(!word.waits_for(Part::Sessions));
    assert_eq!(word.finish(Part::Sessions), None);
}

#[test]
fn a_subtree_follows_within() {
    let words = stocked();
    let mut rows = Rows::new(&words);
    let a = rows.register(0).unwrap();
    let b = rows.register(a.0).unwrap();
    let c = rows.register(b.0).unwrap();
    let d = rows.register(a.0).unwrap();
    let e = rows.register(0).unwrap();
    let of = |rows: &Rows<'_>, r| rows.subtree(r).collect::<Vec<_>>();
    assert_eq!(of(&rows, 0), [0, 1, 2, 3]);
    assert_eq!(of(&rows, 1), [1, 2]);
    assert_eq!(of(&rows, 2), [2]);
    assert_eq!(of(&rows, 4), [4]);
    assert_eq!(of(&rows, 5), []);
    assert_eq!(rows.register(77), Err(NotRegistered::NoSuchJob));
    assert_eq!(rows.register(e.0 + 1), Err(NotRegistered::NoSuchJob));

    // A job that ended is in no subtree, and its number leads nowhere, not
    // even to the next job in its row.
    rows.end(1);
    assert_eq!(of(&rows, 0), [0, 3]);
    rows.deleted(Fixed::Row(1), true);
    words.get(1).unwrap().finish(Part::Sessions);
    let again = rows.register(d.0).unwrap();
    assert_eq!(rows.find(again), Some(1));
    assert_eq!(of(&rows, 1), [1]);
    assert_eq!(of(&rows, 0), [0, 1, 3]);
    assert_eq!(rows.find(c), Some(2));
}

#[test]
fn a_job_has_two_pagers() {
    let words = stocked();
    let mut rows = Rows::new(&words);
    assert_eq!(rows.add_pager(0), None);
    rows.register(0).unwrap();
    assert_eq!(rows.add_pager(0), Some((0, 1)));
    assert_eq!(rows.add_pager(0), Some((1, 2)));
    assert_eq!(rows.add_pager(0), None);
    assert_eq!(rows.pagers(0).collect::<Vec<_>>(), [(0, 1), (1, 2)]);
    assert_eq!(rows.pager(0, 2), Some(1));

    assert!(rows.remove_pager(0, 1));
    assert!(!rows.remove_pager(0, 1));
    assert!(!rows.remove_pager(0, 9));
    assert_eq!(rows.pager(0, 1), None);
    // Its place has the endpoint still.
    assert_eq!(rows.add_pager(0), None);
    assert_eq!(rows.next_delete(), Some(Fixed::Pager(0, 0)));
    rows.deleted(Fixed::Pager(0, 0), true);
    assert_eq!(rows.add_pager(0), Some((0, 3)));

    rows.end(0);
    assert_eq!(rows.pagers(0).count(), 0);
    assert!(!rows.remove_pager(0, 2));
    assert_eq!(rows.add_pager(0), None);
}

/// The job ends while W deletes one of its pagers' endpoints.
#[test]
fn a_row_that_ends_while_a_pager_leaves() {
    let words = stocked();
    let mut rows = Rows::new(&words);
    rows.register(0).unwrap();
    rows.add_pager(0);
    rows.remove_pager(0, 1);
    let first = rows.next_delete().unwrap();
    assert_eq!(first, Fixed::Pager(0, 0));
    rows.end(0);
    rows.deleted(first, true);
    words.get(0).unwrap().finish(Part::Sessions);
    assert_eq!(rows.next_delete(), Some(Fixed::Row(0)));
    rows.deleted(Fixed::Row(0), true);
    assert_eq!(rows.register(0), Ok(Number(2 << 8)));
    assert_eq!(rows.add_pager(0), Some((0, 1)));
    // A late word about the last job changes nothing.
    rows.deleted(Fixed::Row(0), true);
    rows.deleted(Fixed::Pager(0, 0), true);
    assert_eq!(rows.pagers(0).count(), 1);
}

// Every order of the threads' steps.

/// One order of the steps, as the choices that made it: at each step, which
/// of the threads that could go went.
#[derive(Default)]
struct Orders {
    /// The choice at each step, and how many there were.
    taken: Vec<(usize, usize)>,
    at: usize,
}

impl Orders {
    fn choose(&mut self, of: usize) -> usize {
        if self.at == self.taken.len() {
            self.taken.push((0, of));
        }
        let (choice, before) = self.taken[self.at];
        assert_eq!(before, of, "the run isn't the same again");
        self.at += 1;
        choice
    }

    /// The next order, if there is one.
    fn next(&mut self) -> bool {
        self.at = 0;
        while let Some((choice, of)) = self.taken.pop() {
            if choice + 1 < of {
                self.taken.push((choice + 1, of));
                return true;
            }
        }
        false
    }
}

/// S registers a job, perhaps a pager of its, ends it, and does so again. C
/// moves the pager's endpoint into its slot once S has answered. C and E
/// replace the row's sessions, and W deletes its capabilities, whenever each
/// is asked to. Each
/// step is one read or change of a shared word. Whatever the order, no job
/// gets the row while something of the one before is left, and the row comes
/// back once each time.
#[test]
fn every_order_of_two_registrations() {
    #[derive(Clone, Copy, PartialEq, Debug)]
    enum Helper {
        Idle,
        Asked,
        Finished,
    }
    let mut orders = Orders::default();
    let mut count = 0;
    loop {
        let words = Words::default();
        // Only row 0 is ever stocked, so S can get no other.
        let word = words.get(0).unwrap();
        let mut rows = Rows::new(&words);
        // The sessions' generation, as C issued them, and whether anything
        // of the last job is left.
        let (mut sessions_clean, mut capabilities_clean) = (false, true);
        let mut c = 0;
        // Whether C has an endpoint to move in, and what is in its slot.
        let (mut to_move, mut endpoint) = (false, false);
        let (mut badges, mut w) = (Helper::Idle, Helper::Idle);
        let mut numbers = Vec::new();
        let mut s_steps = 0;
        let mut stocked = Vec::new();
        // The steps are few: each thread's next is on or off by the state.
        for step in 0.. {
            assert!(step < 100, "no end in sight");
            let held = rows.number(0).is_some();
            // S: register, end, take W's result, give W a task.
            let mut can: Vec<&str> = Vec::new();
            if numbers.len() < 2 && !held && s_steps < 3 {
                can.push("register");
            }
            if held {
                can.push("end");
                if c == 0 && !to_move && rows.pagers(0).count() == 0 {
                    can.push("pager");
                }
            }
            if w == Helper::Idle && rows.next_delete().is_some() {
                can.push("ask w");
            }
            if w == Helper::Finished {
                can.push("w is done");
            }
            if w == Helper::Asked {
                can.push("w");
            }
            // C: look, hand the badges to E, then issue and finish.
            match c {
                _ if to_move => can.push("c moves"),
                0 if word.waits_for(Part::Sessions) => can.push("c looks"),
                1 if badges == Helper::Idle => can.push("c asks e"),
                1 if badges == Helper::Finished => can.push("c issues"),
                2 => can.push("c finishes"),
                _ => {}
            }
            if badges == Helper::Asked {
                can.push("e");
            }
            if can.is_empty() {
                break;
            }
            match can[orders.choose(can.len())] {
                "register" => {
                    s_steps += 1;
                    if let Ok(n) = rows.register(0) {
                        assert!(sessions_clean && capabilities_clean);
                        assert!(!endpoint, "the last job's endpoint is there");
                        assert_eq!(rows.find(n), Some(0));
                        numbers.push(n);
                        (sessions_clean, capabilities_clean) = (false, false);
                    }
                }
                "end" => {
                    let n = *numbers.last().unwrap();
                    assert_eq!(rows.unregister(n.0, true), Ok(0));
                    assert_eq!(rows.find(n), None);
                }
                "pager" => {
                    assert_eq!(rows.add_pager(0), Some((0, 1)));
                    to_move = true;
                }
                "c moves" => (to_move, endpoint) = (false, true),
                "ask w" => w = Helper::Asked,
                "w" => {
                    (capabilities_clean, endpoint) = (true, false);
                    w = Helper::Finished;
                }
                "w is done" => {
                    rows.deleted(Fixed::Row(0), true);
                    w = Helper::Idle;
                    if let (State::Stocked, g) = word.read() {
                        stocked.push(g);
                    }
                }
                "c looks" => {
                    assert!(!sessions_clean);
                    c = 1;
                }
                "c asks e" => badges = Helper::Asked,
                "e" => badges = Helper::Finished,
                "c issues" => {
                    badges = Helper::Idle;
                    sessions_clean = true;
                    c = 2;
                }
                "c finishes" => {
                    c = 0;
                    if let Some(g) = word.finish(Part::Sessions) {
                        stocked.push(g);
                    }
                }
                other => unreachable!("{other}"),
            }
        }
        // S tries three times at most. In some orders two of them came too
        // early. In all others the row was used twice, and is stocked for a
        // third job.
        let used = numbers.len() as u32;
        assert!(used == 2 || s_steps == 3);
        assert_eq!(word.read(), (State::Stocked, used + 1));
        assert!(!endpoint);
        let generations: Vec<_> = (1..=used + 1).collect();
        assert_eq!(stocked, generations);
        let expected: Vec<_> = (1..=used).map(|g| Number(g << 8)).collect();
        assert_eq!(numbers, expected);
        count += 1;
        assert!(count < 5_000_000, "more orders than expected");
        if !orders.next() {
            break;
        }
    }
    println!("{count} orders");
    assert!(count > 400);
}
