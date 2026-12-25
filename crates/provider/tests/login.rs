// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Logging in: what each try costs, what it answers, and who learns what.

mod world;

use aspis_interfaces::aspis::{
    login::v1::types::{Ending, WaitsFor, Weakness},
    people::v1::types as stored,
};
use aspis_provider::{
    Caller,
    login::{NewCode, Refused},
    numbers::{LOGINS, OWN_LOGINS, SECOND, UNKNOWN},
    outside::{Date, NotConfirmed, Note},
    passphrase::new_cost,
};
use aspis_seal::SealCost;
use aspis_tree::record::{PrincipalKind, PrincipalState};
use world::{
    ADAS, BAD, BENS, Call, DAY, Fault, Kind, MINUTE, NEW, NOW, PAD, Stand, World, ada, first_code,
};

const OTHER: Caller = Caller {
    client: 2,
    role: PAD.role,
};

fn code() -> String {
    first_code().text().as_str().to_owned()
}

fn wrong(stand: &mut Stand, name: &str) -> Refused {
    stand.call(|p| p.log_in(&PAD, name, BAD)).unwrap_err()
}

/// Wrong tries of somebody who waits as long as they are told to.
fn patient(stand: &mut Stand, name: &str, tries: u32) {
    for _ in 0..tries {
        match wrong(stand, name) {
            Refused::Wrong(wait_s) => stand.wait(u64::from(wait_s) * SECOND),
            no => panic!("{no:?}"),
        }
    }
}

fn count(stand: &Stand) -> u32 {
    let world = stand.world.borrow();
    world.person(&ada()).unwrap().wrong_tries
}

#[test]
fn the_first_administrator_uses_the_code_and_then_the_passphrase() {
    let mut stand = Stand::new(1);
    let opened = stand
        .call(|p| p.first_passphrase(&PAD, "ada", &code(), ADAS))
        .unwrap();
    assert_eq!((opened.person, &*opened.name), (ada(), "ada"));
    assert_eq!((opened.wrong_tries, opened.no_date), (0, false));
    let founded = NewCode {
        by: None,
        name: None,
        made: None,
    };
    assert_eq!((opened.new_code, opened.ask), (Some(founded), None));
    assert_eq!(stand.last_note(), Note::CodeUsed(ada(), 0));

    let again = stand.call(|p| p.log_in(&PAD, "ada", ADAS)).unwrap();
    assert_eq!((again.person, again.new_code), (ada(), None));
    assert_ne!(again.login, opened.login);
    assert_eq!(stand.last_note(), Note::LoggedIn(ada(), 0));
    // Both count for nothing.
    let world = stand.world.borrow();
    assert_eq!((world.pad().wrong_tries, world.unknown().len()), (0, 0));
}

#[test]
fn a_code_is_read_in_any_writing() {
    let mut stand = Stand::new(1);
    let typed = code().to_uppercase().replace('-', " ");
    assert!(
        stand
            .call(|p| p.first_passphrase(&PAD, "ada", &typed, ADAS))
            .is_ok()
    );
}

/// Whoever comes with a used code hears it, if it is the right one. A wrong
/// one gets the same answer as any wrong passphrase.
#[test]
fn a_code_works_once() {
    let mut stand = Stand::founded(1);
    let again = stand.call(|p| p.first_passphrase(&PAD, "ada", &code(), BENS));
    assert_eq!(again, Err(Refused::CodeUsed));
    assert_eq!(stand.last_note(), Note::CodeCameAgain(ada()));
    // That was no wrong try, and changed nothing.
    assert_eq!(count(&stand), 0);
    assert!(stand.call(|p| p.log_in(&PAD, "ada", ADAS)).is_ok());
    let other = code().replace('c', "d");
    for bad in [&*other, "", "no code at all", ADAS] {
        let done = stand.call(|p| p.first_passphrase(&PAD, "ada", bad, BENS));
        assert_eq!(done, Err(Refused::Wrong(0)), "{bad}");
    }
    assert_eq!(count(&stand), 4);
}

#[test]
fn a_new_passphrase_is_checked_before_anything_counts() {
    let mut stand = Stand::new(1);
    let commits = stand.world.borrow().commits;
    for (typed, why) in [
        ("short", Weakness::TOO_SHORT),
        ("aaaaaaaaaaaaaaaaaaaaaa", Weakness::FEW_DIFFERENT),
        ("correct horse battery staple", Weakness::LISTED),
    ] {
        for name in ["ada", "nobody"] {
            let done = stand.call(|p| p.first_passphrase(&PAD, name, &code(), typed));
            assert_eq!(done, Err(Refused::BadPassphrase(why)));
        }
    }
    assert_eq!(stand.world.borrow().commits, commits);
}

/// Ada, somebody who waits with a code, somebody without a row, and Eve, who
/// is suspended.
fn four_people() -> Stand {
    let mut stand = Stand::founded(1);
    stand.call(|p| p.create_person(&ada(), "waiting")).unwrap();
    let lost = world::tree::person(50);
    let record = world::person_record(lost, Some("lost"), PrincipalKind::PERSON, &[]);
    stand.tree(|tree| {
        tree.put(record);
    });
    let suspended = stand.person("eve", BENS);
    stand.call(|p| p.suspend(&ada(), &suspended)).unwrap();
    stand.settle();
    stand.wait(DAY);
    stand.settle();
    stand
}

/// The four who fail, and names that nobody has.
fn names() -> [String; 11] {
    let long = "x".repeat(128);
    [
        "ada",
        "waiting",
        "lost",
        "eve",
        "nobody",
        "",
        "ADA",
        "ada ",
        "a horse on the third floor",
        "\u{e4}da",
        &long,
    ]
    .map(String::from)
}

/// **The four who fail look the same:** a name that nobody has, somebody
/// without a passphrase, somebody without a row, and a wrong passphrase. The
/// calls, their order, the costs and the writes are compared, and not a clock.
#[test]
fn nobody_can_tell_a_name_that_is_there() {
    let runs = names().map(|name| {
        let mut stand = four_people();
        let mut seen = Vec::new();
        for n in 0..14 {
            let (done, calls) = stand.watch(|p| {
                if n % 2 == 1 {
                    p.first_passphrase(&PAD, &name, &"ab".repeat(16), BAD)
                } else {
                    p.log_in(&PAD, &name, BAD)
                }
            });
            let answer = done.unwrap_err();
            let Refused::Wrong(wait_s) = answer else {
                panic!("{name}: {answer:?}")
            };
            seen.push((answer, calls));
            stand.wait(u64::from(wait_s) * SECOND);
        }
        (stand.cost.memory_kib(), seen)
    });
    let (kib, seen) = &runs[0];
    for (name, (_, others)) in names().iter().zip(&runs) {
        assert_eq!(others, seen, "{name}");
    }
    let expected = [
        Call::IsRestored,
        Call::Random(8),
        Call::Random(16),
        Call::Reserve(*kib, 1),
        Call::Commit(vec![Kind::Name, Kind::Pad]),
        Call::Derive(BAD.len(), *kib, 1),
    ];
    assert_eq!(seen[0].1, expected);
    // Both ways cost the same, and the sixth wrong try has a wait.
    assert_eq!(seen[1].1, expected);
    let answers: Vec<_> = seen.iter().map(|(answer, _)| *answer).collect();
    assert_eq!(answers[..5], [Refused::Wrong(0); 5]);
    assert_eq!(answers[5..8], [5, 10, 20].map(Refused::Wrong));
}

/// **A good login in between doesn't tell either.** Somebody tries a name now
/// and then, for days, and meanwhile the real Ada logs in, changes her
/// passphrase, or does nothing. The answers are those for a name that nobody
/// has. So they are over restarts, and if a try falls into a wait.
#[test]
fn a_good_login_does_not_tell_that_a_name_is_there() {
    let run = |name: &str, good: u32| {
        let mut stand = Stand::founded(1);
        let mut seen = Vec::new();
        for n in 0..120 {
            let (done, calls) = stand.watch(|p| p.log_in(&PAD, name, BAD));
            seen.push((done.unwrap_err(), calls));
            // Within the free tries, faster than a count falls, and after
            // hours.
            let pause = [SECOND, 40 * SECOND, 4 * MINUTE, 3 * 60 * MINUTE][n / 9 % 4];
            stand.wait(pause / 2);
            if good != 0 && n % 3 == 0 {
                let begin = stand.world.borrow().now;
                let done = stand.call(|p| p.log_in(&PAD, "ada", ADAS));
                if good == 2
                    && let Ok(opened) = &done
                {
                    let login = opened.login;
                    let same = stand.call(|p| p.change_passphrase(&PAD, login, ADAS, ADAS));
                    assert_eq!(same, Ok(()));
                }
                stand.call(|p| p.gone(PAD.client));
                // What that took isn't part of the other's pause.
                let took = stand.world.borrow().now.since(begin);
                stand.wait(SECOND - took);
            } else {
                stand.wait(SECOND);
            }
            stand.settle();
            if n % 40 == 30 {
                stand.restart();
                stand.settle();
            }
            stand.wait(pause / 2);
        }
        seen
    };
    let nobodys = run("nobody", 1);
    let answers = |of: fn(&Refused) -> bool| nobodys.iter().filter(|(a, _)| of(a)).count();
    assert!(answers(|a| *a == Refused::Wrong(0)) > 20);
    assert!(answers(|a| matches!(a, Refused::Wrong(1..))) > 20);
    assert!(answers(|a| matches!(a, Refused::Wait(_))) > 10);
    for (who, seen) in [("ada", run("ada", 1)), ("ada, who changes", run("ada", 2))] {
        for (n, (one, other)) in seen.iter().zip(&nobodys).enumerate() {
            assert_eq!(one, other, "{who}, try {n}");
        }
    }
}

/// What makes a name wait goes with time, and so does the row of a name that
/// nobody has.
#[test]
fn a_count_falls_with_time_and_the_row_goes() {
    let mut stand = Stand::founded(1);
    for name in ["ada", "nobody"] {
        patient(&mut stand, name, 7);
    }
    let counts = |stand: &Stand| {
        let world = stand.world.borrow();
        let row = world.person(&ada()).unwrap();
        let unknown: Vec<_> = world.unknown().iter().map(|(_, r)| r.wrong_tries).collect();
        (row.wait_tries, row.wrong_tries, unknown)
    };
    assert_eq!(counts(&stand), (7, 7, vec![7]));
    stand.wait(5 * MINUTE);
    stand.settle();
    assert_eq!(counts(&stand), (6, 7, vec![6]));
    stand.wait(25 * MINUTE);
    stand.settle();
    assert_eq!(counts(&stand), (1, 7, vec![1]));
    // Whoever logs in hears of all of them.
    let opened = stand.call(|p| p.log_in(&PAD, "ada", ADAS)).unwrap();
    assert_eq!(opened.wrong_tries, 7);
    assert_eq!(counts(&stand), (1, 0, vec![1]));
    stand.wait(5 * MINUTE);
    stand.settle();
    assert_eq!(counts(&stand), (0, 0, vec![]));
}

/// If many counts fall at once, as they do some time after a start, they are
/// stored a few at a time, and none is left out.
#[test]
fn many_counts_fall_in_small_changes() {
    let mut stand = Stand::founded(1);
    for n in 0..40 {
        stand.person(&format!("user{n}"), BENS);
        wrong(&mut stand, &format!("user{n}"));
        stand.wait(6 * MINUTE);
    }
    stand.restart();
    stand.settle();
    let waiting = |stand: &Stand| {
        let world = stand.world.borrow();
        let people = world.people();
        people.iter().filter(|(_, row)| row.wait_tries > 0).count()
    };
    assert_eq!(waiting(&stand), 40);
    stand.wait(5 * MINUTE);
    let commits = stand.world.borrow().commits;
    stand.settle();
    assert_eq!(waiting(&stand), 0);
    assert_eq!(stand.world.borrow().commits - commits, 3);
}

/// Before the wait is over nobody's passphrase is checked, not even the right
/// one. Nothing is written, and it doesn't count.
#[test]
fn a_wait_costs_nothing_and_tells_nothing() {
    let mut stand = Stand::founded(1);
    for name in ["ada", "nobody"] {
        for _ in 0..5 {
            assert_eq!(wrong(&mut stand, name), Refused::Wrong(0));
        }
        assert_eq!(wrong(&mut stand, name), Refused::Wrong(5));
        let commits = stand.world.borrow().commits;
        for typed in [BAD, ADAS, ""] {
            let (done, calls) = stand.watch(|p| p.log_in(&PAD, name, typed));
            assert_eq!(done, Err(Refused::Wait(5)));
            assert_eq!(calls, [Call::IsRestored]);
        }
        let (done, calls) = stand.watch(|p| p.first_passphrase(&PAD, name, &code(), BENS));
        assert_eq!(
            (done, calls),
            (Err(Refused::Wait(5)), vec![Call::IsRestored])
        );
        assert_eq!(stand.world.borrow().commits, commits);
        stand.wait(4 * SECOND);
        assert_eq!(wrong(&mut stand, name), Refused::Wait(1));
        stand.wait(SECOND);
        assert_eq!(wrong(&mut stand, name), Refused::Wrong(10));
        stand.wait(10 * SECOND);
    }
    let opened = stand.call(|p| p.log_in(&PAD, "ada", ADAS)).unwrap();
    assert_eq!(opened.wrong_tries, 7);
    // The next one tells of none. The wait goes on where it was, as it does
    // for a name that nobody has.
    let opened = stand.call(|p| p.log_in(&PAD, "ada", ADAS)).unwrap();
    assert_eq!(opened.wrong_tries, 0);
    for name in ["ada", "nobody"] {
        assert_eq!(wrong(&mut stand, name), Refused::Wrong(20));
    }
}

/// A restart ends no wait: the last one begins again. It also forgets no
/// count.
#[test]
fn a_restart_ends_no_wait() {
    let mut stand = Stand::founded(1);
    for name in ["ada", "nobody"] {
        patient(&mut stand, name, 8);
    }
    assert_eq!(wrong(&mut stand, "ada"), Refused::Wrong(40));
    stand.wait(39 * SECOND);
    stand.restart();
    stand.settle();
    let Refused::Wait(left) = wrong(&mut stand, "ada") else {
        panic!("no wait")
    };
    assert!((39..=40).contains(&left), "{left}");
    let Refused::Wait(left) = wrong(&mut stand, "nobody") else {
        panic!("no wait")
    };
    assert!((19..=20).contains(&left), "{left}");
    // The pad's wait too.
    stand.wait(MINUTE);
    patient(&mut stand, "somebody", 4);
    assert_eq!(stand.world.borrow().pad().wrong_tries, 21);
    stand.restart();
    stand.settle();
    assert!(matches!(wrong(&mut stand, "another"), Refused::Wait(4..=5)));
}

/// Somebody with an account of their own fills the table of unknown names, and
/// logs in between two guesses at Ada's. Neither gives a guess more.
#[test]
fn an_attacker_gains_nothing() {
    // How many guesses at Ada's passphrase there are in 6 hours.
    let guesses = |fills: usize, logs_in: bool| {
        let mut stand = Stand::founded(1);
        stand.person("eve", BENS);
        let begin = stand.world.borrow().now;
        let mut guesses = 0;
        let mut names = 0;
        for _ in 0..2_000 {
            if stand.world.borrow().now.since(begin) > 6 * 60 * MINUTE {
                break;
            }
            stand.settle();
            let wait_s = match wrong(&mut stand, "ada") {
                Refused::Wrong(wait) => {
                    guesses += 1;
                    wait
                }
                Refused::Wait(wait) => wait,
                no => panic!("{no:?}"),
            };
            for _ in 0..fills {
                names += 1;
                wrong(&mut stand, &format!("made up {names}"));
            }
            if logs_in && let Ok(opened) = stand.call(|p| p.log_in(&PAD, "eve", BENS)) {
                stand.call(|p| p.log_out(&PAD, opened.login));
            }
            stand.wait(u64::from(wait_s.max(1)) * SECOND);
        }
        // All of them are in her own row, whatever went on in the table.
        assert_eq!(count(&stand), guesses);
        assert!(stand.world.borrow().unknown().len() <= UNKNOWN);
        guesses
    };
    let alone = guesses(0, false);
    assert!((72..=84).contains(&alone), "{alone}");
    assert_eq!(guesses(0, true), alone);
    assert!(guesses(3, false) <= alone);
    assert!(guesses(3, true) <= alone);
}

/// Trying many names doesn't help either: the pad has a count of its own, and
/// a good login takes nothing from it.
#[test]
fn many_names_make_the_whole_pad_wait() {
    let mut stand = Stand::founded(1);
    for n in 0..20 {
        assert_eq!(wrong(&mut stand, &format!("name {n}")), Refused::Wrong(0));
        assert!(stand.call(|p| p.log_in(&PAD, "ada", ADAS)).is_ok() || n > 14);
        stand.call(|p| p.gone(PAD.client));
    }
    assert_eq!(wrong(&mut stand, "name 20"), Refused::Wrong(5));
    assert_eq!(stand.world.borrow().pad().wrong_tries, 21);
    let done = stand.call(|p| p.log_in(&PAD, "ada", ADAS));
    assert_eq!(done, Err(Refused::Wait(5)));
    // Only time lowers it.
    stand.wait(5 * SECOND);
    assert!(stand.call(|p| p.log_in(&PAD, "ada", ADAS)).is_ok());
    assert_eq!(stand.world.borrow().pad().wrong_tries, 21);
    stand.wait(25 * MINUTE);
    stand.settle();
    assert_eq!(stand.world.borrow().pad().wrong_tries, 16);
    stand.wait(DAY);
    stand.settle();
    assert_eq!(stand.world.borrow().pad().wrong_tries, 0);
}

/// The table is small, and its oldest row goes first.
#[test]
fn the_oldest_unknown_name_goes_first() {
    let mut stand = Stand::founded(1);
    // What is stored for a name: the row that was written last.
    let try_one = |stand: &mut Stand, name: &str| -> [u8; 32] {
        wrong(stand, name);
        stand.wait(5 * MINUTE);
        let world = stand.world.borrow();
        let rows = world.unknown();
        let (_, newest) = rows.iter().max_by_key(|(_, row)| row.turn).unwrap();
        world::octets(&newest.name)
    };
    let stored = |stand: &Stand| -> Vec<[u8; 32]> {
        let world = stand.world.borrow();
        let rows = world.unknown();
        rows.iter()
            .map(|(_, row)| world::octets(&row.name))
            .collect()
    };
    let names: Vec<_> = (0..UNKNOWN)
        .map(|n| try_one(&mut stand, &format!("name {n}")))
        .collect();
    assert_eq!(stored(&stand), names);
    // It has its row already.
    assert_eq!(try_one(&mut stand, "name 0"), names[0]);
    assert_eq!(stored(&stand), names);
    // `name 1` is the oldest now, and `name 0` stays.
    let new = try_one(&mut stand, "a new one");
    assert!(!names.contains(&new));
    let now = stored(&stand);
    assert_eq!(now.len(), UNKNOWN);
    assert!(now.contains(&names[0]) && now.contains(&new));
    assert!(!now.contains(&names[1]));
    // It comes back in place of the next.
    assert_eq!(try_one(&mut stand, "name 1"), names[1]);
    assert!(!stored(&stand).contains(&names[2]));
}

/// The try is on the disk before anything is hashed.
#[test]
fn a_try_is_counted_before_it_is_checked() {
    let mut stand = Stand::founded(1);
    let (_, calls) = stand.watch(|p| p.log_in(&PAD, "ada", ADAS));
    let at = |call: fn(&Call) -> bool| calls.iter().position(call).unwrap();
    assert!(at(|c| matches!(c, Call::Commit(_))) < at(|c| matches!(c, Call::Derive(..))));
    // A crash right after the hash has counted it.
    for (name, typed) in [("ada", BAD), ("ada", ADAS)] {
        let before = count(&stand);
        // Before and after each of: restored, 2 random, commit and the hash,
        // and before the memory is reserved. The last of the eleven.
        stand.world.borrow_mut().crash_in = Some(10);
        assert!(stand.run(|p| p.log_in(&PAD, name, typed)).is_err());
        assert!(matches!(
            stand.world.borrow().calls.last(),
            Some(Call::Derive(..))
        ));
        assert_eq!(count(&stand), before + 1);
        stand.settle();
    }
    let opened = stand.call(|p| p.log_in(&PAD, "ada", ADAS)).unwrap();
    assert_eq!(opened.wrong_tries, 2);
}

/// Nothing is checked that can't be counted first.
#[test]
fn a_store_that_fails_checks_nothing() {
    for fault in [Fault::Refused, Fault::Lost] {
        let mut stand = Stand::founded(1);
        // The commit is the fifth call.
        stand.world.borrow_mut().fault_in = Some((4, fault));
        let (done, calls) = stand.watch(|p| p.log_in(&PAD, "ada", BAD));
        let hashed = calls.iter().any(|c| matches!(c, Call::Derive(..)));
        if fault == Fault::Refused {
            assert_eq!(done, Err(Refused::NotNow(WaitsFor::STORAGE)));
            assert!(!hashed);
            assert_eq!(count(&stand), 0);
        } else {
            // It looked, and found it stored.
            assert_eq!(done, Err(Refused::Wrong(0)));
            assert!(hashed);
            assert_eq!(count(&stand), 1);
        }
    }
}

#[test]
fn a_call_that_waits_for_something_counts_nothing() {
    let fails = |change: &dyn Fn(&mut World), why| {
        let mut stand = Stand::founded(1);
        change(&mut stand.world.borrow_mut());
        let commits = stand.world.borrow().commits;
        for (name, typed) in [("ada", ADAS), ("ada", BAD), ("nobody", BAD)] {
            let done = stand.call(|p| p.log_in(&PAD, name, typed));
            assert_eq!(done, Err(why));
            let done = stand.call(|p| p.first_passphrase(&PAD, name, &code(), BENS));
            assert_eq!(done, Err(why));
        }
        assert_eq!(stand.world.borrow().commits, commits);
    };
    fails(&|w| w.restored = true, Refused::Restored);
    fails(&|w| w.has_memory = false, Refused::NotNow(WaitsFor::MEMORY));
    fails(
        &|w| w.random_fails = true,
        Refused::NotNow(WaitsFor::RANDOM),
    );
    // Zeros are no random octets, whatever the service says.
    fails(
        &|w| w.random_is_empty = true,
        Refused::NotNow(WaitsFor::RANDOM),
    );
    fails(
        &|w| w.tree_is_fresh = false,
        Refused::NotNow(WaitsFor::TREE),
    );
    // A new passphrase needs its salt.
    for (random_fails, random_is_empty) in [(true, false), (false, true)] {
        let mut stand = Stand::founded(1);
        let login = stand.call(|p| p.log_in(&PAD, "ada", ADAS)).unwrap().login;
        let commits = {
            let mut world = stand.world.borrow_mut();
            (world.random_fails, world.random_is_empty) = (random_fails, random_is_empty);
            world.commits
        };
        let done = stand.call(|p| p.change_passphrase(&PAD, login, ADAS, NEW));
        assert_eq!(done, Err(Refused::NotNow(WaitsFor::RANDOM)));
        assert_eq!(stand.world.borrow().commits, commits);
    }
    // Before it has read its object.
    let mut stand = Stand::founded(1);
    stand.restart();
    let done = stand.call(|p| p.log_in(&PAD, "ada", ADAS));
    assert_eq!(done, Err(Refused::NotNow(WaitsFor::START)));
}

/// Only who proved to be that person hears that they are suspended. It opens
/// nothing, and it is no wrong try.
#[test]
fn a_suspended_person_learns_it_from_the_right_passphrase_alone() {
    let mut stand = Stand::founded(1);
    let ben = stand.person("ben", BENS);
    stand.call(|p| p.suspend(&ada(), &ben)).unwrap();
    assert_eq!(wrong(&mut stand, "ben"), Refused::Wrong(0));
    let done = stand.call(|p| p.log_in(&PAD, "ben", BENS));
    assert_eq!(done, Err(Refused::Suspended));
    assert_eq!(
        stand.world.borrow().person(&ben).unwrap().wrong_tries,
        1,
        "the wrong one is still told"
    );
    stand.call(|p| p.resume(&ada(), &ben)).unwrap();
    let opened = stand.call(|p| p.log_in(&PAD, "ben", BENS)).unwrap();
    assert_eq!(opened.wrong_tries, 1);
}

#[test]
fn somebody_who_was_removed_is_an_unknown_name() {
    let mut stand = Stand::founded(1);
    let ben = stand.person("ben", BENS);
    stand.call(|p| p.remove_person(&ada(), &ben)).unwrap();
    stand.settle();
    let (done, calls) = stand.watch(|p| p.log_in(&PAD, "ben", BENS));
    assert_eq!(done, Err(Refused::Wrong(0)));
    let (_, others) = stand.watch(|p| p.log_in(&PAD, "nobody", BENS));
    assert_eq!(calls, others);
    assert_eq!(stand.world.borrow().unknown().len(), 2);
}

#[test]
fn a_code_ends_after_seven_days() {
    let mut stand = Stand::founded(1);
    let begin = i64::try_from(stand.world.borrow().now.0 / SECOND).unwrap();
    let made = stand.call(|p| p.create_person(&ada(), "ben")).unwrap();
    assert_eq!(made.ends, NOW + begin + 7 * 86_400);
    let typed = made.code.text().as_str().to_owned();
    stand.wait(7 * DAY);
    stand.settle();
    let done = stand.call(|p| p.first_passphrase(&PAD, "ben", &typed, BENS));
    assert_eq!(done, Err(Refused::CodeEnded));
    // Only to who has the right one.
    let done = stand.call(|p| p.first_passphrase(&PAD, "ben", &code(), BENS));
    assert_eq!(done, Err(Refused::Wrong(0)));
    // The day before it was good. Without a date nobody can say.
    let made = stand.call(|p| p.make_code(&ada(), &made.person)).unwrap();
    let typed = made.code.text().as_str().to_owned();
    stand.wait(6 * DAY);
    stand.settle();
    stand.world.borrow_mut().date = None;
    let done = stand.call(|p| p.first_passphrase(&PAD, "ben", &typed, BENS));
    assert_eq!(done, Err(Refused::NotNow(WaitsFor::TIME)));
    stand.world.borrow_mut().date = Some(NOW);
    let opened = stand
        .call(|p| p.first_passphrase(&PAD, "ben", &typed, BENS))
        .unwrap();
    assert_eq!(opened.wrong_tries, 1);
}

/// Sets the node's date so many days forward, or back.
fn date_goes(stand: &mut Stand, days: i64) {
    let mut world = stand.world.borrow_mut();
    world.date = world.date.map(|date| date + days * 86_400);
}

/// **A code that is over stays so when the date goes back,** as it does when
/// an administrator corrects it: whether somebody came with the code while it
/// was over, or nobody did.
#[test]
fn a_code_that_is_over_never_works_again() {
    for somebody_came in [true, false] {
        let mut stand = Stand::founded(1);
        let made = stand.call(|p| p.create_person(&ada(), "ben")).unwrap();
        let typed = made.code.text().as_str().to_owned();
        let try_it = |stand: &mut Stand| {
            let done = stand.call(|p| p.first_passphrase(&PAD, "ben", &typed, BENS));
            done.map(|_| ())
        };
        stand.wait(8 * DAY);
        if somebody_came {
            assert_eq!(try_it(&mut stand), Err(Refused::CodeEnded));
        } else {
            stand.settle();
        }
        let ended = stand.world.borrow().store.clone();
        for days in [-7, -30, 400, -363] {
            date_goes(&mut stand, days);
            assert_eq!(try_it(&mut stand), Err(Refused::CodeEnded), "{days}");
            stand.settle();
        }
        // It was no wrong try, and is stored once.
        assert!(stand.world.borrow().store == ended);
        let made = stand.call(|p| p.make_code(&ada(), &made.person)).unwrap();
        let typed = made.code.text().as_str().to_owned();
        let done = stand.call(|p| p.first_passphrase(&PAD, "ben", &typed, BENS));
        assert_eq!(done.unwrap().wrong_tries, 0);
    }
}

/// The date was wrong by years when the code was made, and is corrected. Then
/// nobody can say when the seven days end, and the code is over: at once, and
/// after those years.
#[test]
fn a_code_from_a_wrong_date_is_over_with_it() {
    for works in [true, false] {
        let mut stand = Stand::founded(1);
        date_goes(&mut stand, 3 * 365);
        let made = stand.call(|p| p.create_person(&ada(), "ben")).unwrap();
        let typed = made.code.text().as_str().to_owned();
        let try_it = |stand: &mut Stand| {
            let done = stand.call(|p| p.first_passphrase(&PAD, "ben", &typed, BENS));
            done.map(|_| ())
        };
        // The administrator puts it right.
        let login = stand.call(|p| p.log_in(&PAD, "ada", ADAS)).unwrap().login;
        let right = Date {
            seconds: NOW,
            nanos: 0,
        };
        let done = stand.call(|p| p.confirm_time(&PAD, login, right, 1, true));
        assert_eq!(done, Ok(()));
        // The next step of the provider's own ends it, or whoever comes.
        if works {
            stand.settle();
        } else {
            assert_eq!(try_it(&mut stand), Err(Refused::CodeEnded));
        }
        for _ in 0..4 {
            stand.wait(365 * DAY);
            assert_eq!(try_it(&mut stand), Err(Refused::CodeEnded));
            stand.settle();
        }
    }
}

/// A date that is set anew may be a little behind, and no code ends for that.
#[test]
fn a_date_that_is_a_little_behind_ends_no_code() {
    for (back, is_good) in [(3_500, true), (3_700, false)] {
        let mut stand = Stand::founded(1);
        let made = stand.call(|p| p.create_person(&ada(), "ben")).unwrap();
        let typed = made.code.text().as_str().to_owned();
        stand.world.borrow_mut().date = Some(NOW - back);
        stand.settle();
        let done = stand.call(|p| p.first_passphrase(&PAD, "ben", &typed, BENS));
        assert_eq!(done.is_ok(), is_good, "{done:?}");
    }
}

/// If many codes are over at once, they are stored a few at a time.
#[test]
fn many_codes_end_in_small_changes() {
    let mut stand = Stand::founded(1);
    for n in 0..40 {
        let name = format!("user{n}");
        stand.call(|p| p.create_person(&ada(), &name)).unwrap();
    }
    stand.wait(8 * DAY);
    let commits = stand.world.borrow().commits;
    stand.settle();
    assert_eq!(stand.world.borrow().commits - commits, 3);
    let world = stand.world.borrow();
    let ends = |(_, row): &(usize, stored::StoredPerson<'_>)| {
        let code = row.code.as_ref().unwrap();
        code.ends.as_ref().map(|date| date.seconds)
    };
    let people = world.people();
    // The first administrator's has none.
    assert_eq!(people.iter().filter(|p| ends(p) == Some(0)).count(), 40);
}

/// The first administrator's code has no end, and needs no date.
#[test]
fn the_first_code_is_good_for_ever_and_without_a_date() {
    let mut stand = Stand::new(1);
    stand.wait(4_000 * DAY);
    stand.settle();
    stand.world.borrow_mut().date = None;
    let opened = stand
        .call(|p| p.first_passphrase(&PAD, "ada", &code(), ADAS))
        .unwrap();
    assert!(opened.no_date);
    assert_eq!(opened.ask.unwrap().time.unwrap().seconds, NOW);
}

/// A new code is also the answer to a stolen passphrase.
#[test]
fn a_new_code_ends_the_passphrase_and_the_logins() {
    let mut stand = Stand::founded(1);
    let ben = stand.person("ben", BENS);
    let open = stand.call(|p| p.log_in(&PAD, "ben", BENS)).unwrap();
    wrong(&mut stand, "ben");
    let made = stand.call(|p| p.make_code(&ada(), &ben)).unwrap();
    assert_eq!(stand.last_note(), Note::CodeMade(ben, ada()));
    // The login is over for tokens too, and in no list.
    let key = world::public(world::PROGRAM_KEY).to_bytes();
    let done = stand.call(|p| p.renew(&PAD, open.login, &key[..], "aspis.pdp/1/@ask"));
    assert_eq!(done.unwrap_err(), Refused::Ended(Ending::REPLACED));
    let (logins, _) = stand.call(|p| p.logins(&ada(), 0)).unwrap();
    assert!(logins.iter().all(|login| login.person != ben));
    let done = stand.call(|p| p.change_passphrase(&PAD, open.login, BENS, NEW));
    assert_eq!(done, Err(Refused::Ended(Ending::REPLACED)));
    let done = stand.call(|p| p.log_in(&PAD, "ben", BENS));
    assert_eq!(done, Err(Refused::Wrong(0)));
    let typed = made.code.text().as_str().to_owned();
    let opened = stand
        .call(|p| p.first_passphrase(&PAD, "ben", &typed, NEW))
        .unwrap();
    // The person hears who made it and when, and of the wrong tries before
    // and after.
    let code = opened.new_code.unwrap();
    assert_eq!((code.by, code.name.as_deref()), (Some(ada()), Some("ada")));
    assert_eq!(code.made, Some(made.ends - 7 * 86_400));
    assert_eq!(opened.wrong_tries, 2);
}

/// Who is suspended logs in again afterwards, also if it lasted a moment.
#[test]
fn a_suspension_ends_the_logins_for_good() {
    let mut stand = Stand::founded(1);
    let ben = stand.person("ben", BENS);
    let open = stand.call(|p| p.log_in(&PAD, "ben", BENS)).unwrap();
    stand.call(|p| p.suspend(&ada(), &ben)).unwrap();
    stand.call(|p| p.resume(&ada(), &ben)).unwrap();
    let done = stand.call(|p| p.change_passphrase(&PAD, open.login, BENS, NEW));
    assert_eq!(done, Err(Refused::Ended(Ending::PERSON)));
    assert!(stand.call(|p| p.log_in(&PAD, "ben", BENS)).is_ok());
}

#[test]
fn a_change_of_the_passphrase_ends_the_other_logins() {
    let mut stand = Stand::founded(1);
    let logins: Vec<_> = (0..3)
        .map(|_| stand.call(|p| p.log_in(&PAD, "ada", ADAS)).unwrap().login)
        .collect();
    stand.wait(23 * 60 * MINUTE);
    wrong(&mut stand, "ada");
    let change = |stand: &mut Stand, old: &str, new: &str| {
        stand.call(|p| p.change_passphrase(&PAD, logins[1], old, new))
    };
    assert_eq!(change(&mut stand, BAD, NEW), Err(Refused::Wrong(0)));
    assert_eq!(count(&stand), 2);
    let short = change(&mut stand, ADAS, "short");
    assert_eq!(short, Err(Refused::BadPassphrase(Weakness::TOO_SHORT)));
    assert_eq!(change(&mut stand, ADAS, NEW), Ok(()));
    assert_eq!(stand.last_note(), Note::PassphraseChanged(ada()));
    // The old one is gone, for good.
    assert_eq!(change(&mut stand, ADAS, NEW), Err(Refused::Wrong(0)));
    for login in [logins[0], logins[2]] {
        let done = stand.call(|p| p.change_passphrase(&PAD, login, NEW, ADAS));
        assert_eq!(done, Err(Refused::Ended(Ending::REPLACED)));
    }
    // Its 24 hours began anew.
    stand.wait(23 * 60 * MINUTE);
    assert_eq!(change(&mut stand, NEW, BENS), Ok(()));
    // The next login still tells of the wrong tries.
    let opened = stand.call(|p| p.log_in(&PAD, "ada", BENS)).unwrap();
    assert_eq!(opened.wrong_tries, 3);
}

/// Guessing through an open login waits as at the pad.
#[test]
fn a_change_counts_and_waits_as_a_login_does() {
    let mut stand = Stand::founded(1);
    let login = stand.call(|p| p.log_in(&PAD, "ada", ADAS)).unwrap().login;
    let mut last = Refused::Suspended;
    for _ in 0..6 {
        last = stand
            .call(|p| p.change_passphrase(&PAD, login, BAD, NEW))
            .unwrap_err();
    }
    assert_eq!(last, Refused::Wrong(5));
    for typed in [BAD, ADAS] {
        let done = stand.call(|p| p.change_passphrase(&PAD, login, typed, NEW));
        assert_eq!(done, Err(Refused::Wait(5)));
        assert_eq!(wrong(&mut stand, "ada"), Refused::Wait(5));
    }
    assert_eq!(count(&stand), 6);
    assert_eq!(stand.world.borrow().pad().wrong_tries, 6);
}

/// A login belongs to the program that opened it.
#[test]
fn a_login_is_good_for_its_own_program_alone() {
    let mut stand = Stand::founded(1);
    let login = stand.call(|p| p.log_in(&PAD, "ada", ADAS)).unwrap().login;
    let unknown = Err(Refused::Ended(Ending::UNKNOWN));
    let change = |stand: &mut Stand, caller: &Caller, login| {
        stand.call(|p| p.change_passphrase(caller, login, ADAS, NEW))
    };
    assert_eq!(change(&mut stand, &OTHER, login), unknown);
    assert_eq!(change(&mut stand, &PAD, login ^ 1), unknown);
    assert_eq!(change(&mut stand, &PAD, 0), unknown);
    // Nobody else can end it.
    stand.call(|p| p.log_out(&OTHER, login));
    stand.call(|p| p.gone(OTHER.client));
    assert_eq!(change(&mut stand, &PAD, login), Ok(()));
    stand.call(|p| p.log_out(&PAD, login));
    stand.call(|p| p.log_out(&PAD, login));
    assert_eq!(change(&mut stand, &PAD, login), unknown);
}

#[test]
fn a_login_is_over_after_24_hours_and_after_a_restart() {
    let mut stand = Stand::founded(1);
    let login = stand.call(|p| p.log_in(&PAD, "ada", ADAS)).unwrap().login;
    let is_over = |stand: &mut Stand| {
        stand.call(|p| {
            p.confirm_time(
                &PAD,
                login,
                Date {
                    seconds: NOW,
                    nanos: 0,
                },
                1,
                false,
            )
        })
    };
    stand.wait(DAY - SECOND);
    assert_eq!(is_over(&mut stand), Ok(()));
    stand.wait(SECOND);
    assert_eq!(is_over(&mut stand), Err(Refused::Ended(Ending::TOO_OLD)));
    let login = stand.call(|p| p.log_in(&PAD, "ada", ADAS)).unwrap().login;
    stand.restart();
    stand.settle();
    let done = stand.call(|p| p.change_passphrase(&PAD, login, ADAS, NEW));
    assert_eq!(done, Err(Refused::Ended(Ending::UNKNOWN)));
}

#[test]
fn there_is_room_for_so_many_logins() {
    let mut stand = Stand::founded(1);
    stand.call(|p| p.gone(PAD.client));
    for n in 0..OWN_LOGINS {
        assert!(stand.call(|p| p.log_in(&PAD, "ada", ADAS)).is_ok(), "{n}");
    }
    let full = Err(Refused::NotNow(WaitsFor::LOGINS));
    assert_eq!(stand.call(|p| p.log_in(&PAD, "ada", ADAS)), full);
    assert_eq!(count(&stand), 0, "it was no wrong try");
    // Who doesn't know the passphrase doesn't hear of it.
    assert_eq!(wrong(&mut stand, "ada"), Refused::Wrong(0));
    let mut open = OWN_LOGINS;
    let mut n = 0;
    while open < LOGINS && n < 100 {
        n += 1;
        let name = format!("user{n}");
        stand.person(&name, BENS);
        for _ in 0..OWN_LOGINS {
            stand.call(|p| p.log_in(&PAD, &name, BENS)).unwrap();
            open += 1;
        }
    }
    // Now it is full for everybody, before anything is looked at.
    let commits = stand.world.borrow().commits;
    for name in ["user1", "nobody"] {
        assert_eq!(stand.call(|p| p.log_in(&PAD, name, BENS)), full);
    }
    assert_eq!(stand.world.borrow().commits, commits);
    stand.call(|p| p.gone(PAD.client));
    assert!(stand.call(|p| p.log_in(&PAD, "ada", ADAS)).is_ok());
}

/// A person whose name isn't theirs alone can't log in: nobody can say who it
/// is.
#[test]
fn two_people_with_one_name_are_nobody() {
    let mut stand = Stand::founded(1);
    let record = world::person_record(
        world::tree::person(77),
        Some("ada"),
        PrincipalKind::PERSON,
        &[],
    );
    stand.tree(|tree| {
        tree.put(record);
    });
    let done = stand.call(|p| p.log_in(&PAD, "ada", ADAS));
    assert_eq!(done, Err(Refused::Wrong(0)));
    // The same if both have a passphrase, whichever comes last in the tree.
    let mut stand = Stand::founded(1);
    let ben = stand.person("ben", BENS);
    let record = world::person_record(ben, Some("ada"), PrincipalKind::PERSON, &[]);
    stand.tree(|tree| {
        tree.put(record);
    });
    for typed in [ADAS, BENS] {
        let done = stand.call(|p| p.log_in(&PAD, "ada", typed));
        assert_eq!(done, Err(Refused::Wrong(0)));
    }
}

/// The tree may change while the passphrase is hashed. It counts as it is
/// afterwards.
#[test]
fn whoever_is_suspended_or_removed_meanwhile_gets_no_login() {
    let revoked = |world: &mut World, ben| {
        world.tree_now().revoke_id(&ben);
    };
    let is_suspended = |world: &mut World, ben| {
        let path = aspis_tree::Key::Principal(ben).path();
        world.tree_now().put((path, suspended(ben)));
    };
    type Change = fn(&mut World, aspis_object_id::ObjectId);
    let cases: [(Change, Refused, u32); 2] = [
        (is_suspended, Refused::Suspended, 0),
        (revoked, Refused::Wrong(0), 1),
    ];
    for (change, answer, counted) in cases {
        let mut stand = Stand::founded(1);
        let ben = stand.person("ben", BENS);
        stand.world.borrow_mut().during_derive = Some(Box::new(move |w| change(w, ben)));
        let done = stand.call(|p| p.log_in(&PAD, "ben", BENS));
        assert_eq!(done, Err(answer));
        let world = stand.world.borrow();
        assert_eq!(world.person(&ben).unwrap().wrong_tries, counted);
        assert_eq!(world.pad().wrong_tries, counted);
    }
}

/// The same while the old passphrase is hashed for a change. Whoever changes
/// theirs has an open login, so they hear that it is over, and their proof was
/// no wrong try.
#[test]
fn whoever_is_suspended_or_removed_meanwhile_changes_no_passphrase() {
    let revoked = |world: &mut World, ben| {
        world.tree_now().revoke_id(&ben);
    };
    let is_suspended = |world: &mut World, ben| {
        let path = aspis_tree::Key::Principal(ben).path();
        world.tree_now().put((path, suspended(ben)));
    };
    type Change = fn(&mut World, aspis_object_id::ObjectId);
    for change in [revoked as Change, is_suspended] {
        let mut stand = Stand::founded(1);
        let ben = stand.person("ben", BENS);
        let login = stand.call(|p| p.log_in(&PAD, "ben", BENS)).unwrap().login;
        let store = stand.world.borrow().store.clone();
        stand.world.borrow_mut().during_derive = Some(Box::new(move |w| change(w, ben)));
        let done = stand.call(|p| p.change_passphrase(&PAD, login, BENS, NEW));
        assert_eq!(done, Err(Refused::Ended(Ending::PERSON)));
        world::is_declared("change_passphrase", &done.unwrap_err());
        assert!(stand.world.borrow().store == store, "something was changed");
        // It is over for good, and not only for this call.
        let done = stand.call(|p| p.change_passphrase(&PAD, login, BENS, NEW));
        assert_eq!(done, Err(Refused::Ended(Ending::PERSON)));
    }
}

/// The store fails when the new passphrase is stored, and says nothing any
/// more. Nobody is told that nothing was changed, or later that somebody else
/// used the code.
#[test]
fn a_store_that_fails_in_the_middle_is_said_so() {
    for fault in [Fault::Refused, Fault::Lost] {
        for method in ["log_in", "first_passphrase", "change_passphrase"] {
            let mut stand = Stand::founded(1);
            let made = stand.call(|p| p.create_person(&ada(), "ben")).unwrap();
            let typed = made.code.text().as_str().to_owned();
            let login = stand.call(|p| p.log_in(&PAD, "ada", ADAS)).unwrap().login;
            let call = |stand: &mut Stand| {
                stand.watch(|p| match method {
                    "log_in" => p.log_in(&PAD, "ada", ADAS).map(|_| ()),
                    "first_passphrase" => {
                        let done = p.first_passphrase(&PAD, "ben", &typed, BENS);
                        done.map(|_| ())
                    }
                    _ => p.change_passphrase(&PAD, login, ADAS, NEW),
                })
            };
            // The second commit, and then nothing can be read for a while.
            stand.world.borrow_mut().blind_at = Some((2, fault));
            let (done, calls) = call(&mut stand);
            assert_eq!(done, Err(Refused::Unfinished), "{method}");
            world::is_declared(method, &done.unwrap_err());
            assert!(calls.contains(&Call::Read(0, 1)), "it looked");
            // It serves nobody until it has read all again.
            assert!(!stand.provider.serves(), "{method}");
            let done = stand.call(|p| p.log_in(&PAD, "ada", ADAS));
            assert_eq!(done, Err(Refused::NotNow(WaitsFor::START)));
            stand.wait(MINUTE);
            stand.settle();
            let is_stored = fault == Fault::Lost;
            let works = |stand: &mut Stand, name, typed| {
                let done = stand.call(|p| p.log_in(&PAD, name, typed));
                done.map(|opened| opened.wrong_tries)
            };
            match method {
                // The try counts if the second change isn't there.
                "log_in" => {
                    let told = u32::from(!is_stored);
                    assert_eq!(works(&mut stand, "ada", ADAS), Ok(told));
                }
                "first_passphrase" if is_stored => {
                    assert_eq!(works(&mut stand, "ben", BENS), Ok(0));
                    let (done, _) = call(&mut stand);
                    assert_eq!(done, Err(Refused::CodeUsed));
                }
                "first_passphrase" => {
                    assert!(works(&mut stand, "ben", BENS).is_err());
                    let (done, _) = call(&mut stand);
                    assert_eq!(done, Ok(()));
                }
                _ => {
                    let (right, other) = if is_stored { (NEW, ADAS) } else { (ADAS, NEW) };
                    assert!(works(&mut stand, "ada", right).is_ok());
                    assert!(works(&mut stand, "ada", other).is_err());
                }
            }
        }
    }
}

/// An open login is over as soon as its person isn't active.
#[test]
fn a_login_ends_with_the_account() {
    let mut stand = Stand::founded(1);
    let ben = stand.person("ben", BENS);
    let opened = stand.call(|p| p.log_in(&PAD, "ben", BENS)).unwrap();
    stand.tree(|tree| {
        tree.put((aspis_tree::Key::Principal(ben).path(), suspended(ben)));
    });
    for _ in 0..2 {
        let done = stand.call(|p| p.change_passphrase(&PAD, opened.login, BENS, NEW));
        assert_eq!(done, Err(Refused::Ended(Ending::PERSON)));
    }
}

fn suspended(id: aspis_object_id::ObjectId) -> Vec<u8> {
    use aspis_tree::record::{Entry, PrincipalRecord};
    let (_, record) = world::person_record(id, Some("ben"), PrincipalKind::PERSON, &[]);
    let Ok(Entry::Principal(read)) = aspis_tree::record::decode(&record) else {
        panic!("no person")
    };
    let changed = PrincipalRecord {
        state: PrincipalState::SUSPENDED,
        ..read
    };
    world::entry(&Entry::Principal(changed)).1
}

// ---- The time -------------------------------------------------------------------

#[test]
fn without_a_date_an_administrator_is_asked() {
    let mut stand = Stand::founded(1);
    let ben = stand.person("ben", BENS);
    stand.world.borrow_mut().date = None;
    let adas = stand.call(|p| p.log_in(&PAD, "ada", ADAS)).unwrap();
    assert!(adas.no_date);
    let ask = adas.ask.unwrap();
    let bens = stand.call(|p| p.log_in(&PAD, "ben", BENS)).unwrap();
    assert_eq!((bens.no_date, bens.ask), (true, None));

    let time = ask.time.unwrap();
    let confirm = |stand: &mut Stand, login, back| {
        stand.call(|p| p.confirm_time(&PAD, login, time, ask.at, back))
    };
    let refused = Err(Refused::NotAdministrator);
    assert_eq!(confirm(&mut stand, bens.login, false), refused);
    assert_eq!(stand.world.borrow().confirms, []);
    assert_eq!(confirm(&mut stand, adas.login, false), Ok(()));
    assert_eq!(stand.last_note(), Note::TimeConfirmed(ada(), false));
    assert_eq!(confirm(&mut stand, adas.login, true), Ok(()));
    let world = stand.world.borrow();
    assert_eq!(
        world.confirms,
        [(time, ask.at, false), (time, ask.at, true)]
    );
    drop(world);
    // By the group in the tree, and not by who they were at the login.
    let group = world::administrators();
    stand.call(|p| p.join(&ada(), &ben, &group)).unwrap();
    assert_eq!(confirm(&mut stand, bens.login, false), Ok(()));
}

#[test]
fn a_time_that_is_not_taken_says_why() {
    let mut stand = Stand::founded(1);
    let login = stand.call(|p| p.log_in(&PAD, "ada", ADAS)).unwrap().login;
    let some = Date {
        seconds: 7,
        nanos: 8,
    };
    let mut confirm = |answer| {
        stand.world.borrow_mut().confirm = Err(answer);
        stand
            .call(|p| p.confirm_time(&PAD, login, some, 9, false))
            .unwrap_err()
    };
    let before = NotConfirmed::BeforeBuild(some);
    assert_eq!(confirm(before), Refused::BeforeBuild(some));
    let before = NotConfirmed::BeforeFloor(some);
    assert_eq!(confirm(before), Refused::BeforeFloor(some));
    // The clock is read again, so that the person sees what it says now.
    let Refused::ClockMoved(clock) = confirm(NotConfirmed::Moved) else {
        panic!("no clock")
    };
    assert_eq!(clock.time.unwrap().seconds, NOW);
    let not_now = confirm(NotConfirmed::NotNow);
    assert_eq!(not_now, Refused::NotNow(WaitsFor::TIME));
    // Nobody knows, and the caller hears that.
    assert_eq!(confirm(NotConfirmed::Unknown), Refused::Unfinished);
}

// ---- The cost ---------------------------------------------------------------------

/// Somebody whose hash cost less gets one of today's cost, at their next good
/// login and not before. The memory is the same for both, so nobody learns
/// from it whose hash is old.
#[test]
fn a_cheaper_hash_is_replaced_at_the_next_login() {
    let old = SealCost::check(64 << 10, 1).unwrap();
    let mut stand = Stand::over(World::new(1), old);
    let opened = stand.call(|p| p.first_passphrase(&PAD, "ada", &code(), ADAS));
    assert!(opened.is_ok());
    let stored = |stand: &Stand| {
        let world = stand.world.borrow();
        let row = world.person(&ada()).unwrap();
        let Some(stored::Credential::Passphrase(p)) = row.credential else {
            panic!("no passphrase")
        };
        let (salt, hash): ([u8; 16], [u8; 32]) = (world::octets(&p.salt), world::octets(&p.hash));
        (salt, hash, p.memory_kib, p.passes)
    };
    let before = stored(&stand);
    assert_eq!((before.2, before.3), (64 << 10, 1));

    stand.cost = new_cost().unwrap();
    stand.restart();
    stand.settle();
    assert_eq!(wrong(&mut stand, "ada"), Refused::Wrong(0));
    assert_eq!(stored(&stand), before);
    let (opened, calls) = stand.watch(|p| p.log_in(&PAD, "ada", ADAS));
    assert_eq!(opened.unwrap().wrong_tries, 1);
    let after = stored(&stand);
    assert_eq!((after.2, after.3), (64 << 10, 3));
    assert!(before.0 != after.0 && before.1 != after.1);
    let reserved = calls.iter().filter(|c| matches!(c, Call::Reserve(..)));
    assert_eq!(reserved.collect::<Vec<_>>(), [&Call::Reserve(64 << 10, 3)]);
    // It is the same passphrase, and isn't hashed anew again.
    let (opened, _) = stand.watch(|p| p.log_in(&PAD, "ada", ADAS));
    assert!(opened.is_ok());
    assert_eq!(stored(&stand), after);
}

/// At least one login takes the real cost.
#[test]
fn a_login_with_the_real_cost() {
    let mut stand = Stand::over(World::new(1), new_cost().unwrap());
    stand
        .call(|p| p.first_passphrase(&PAD, "ada", &code(), ADAS))
        .unwrap();
    assert_eq!(wrong(&mut stand, "ada"), Refused::Wrong(0));
    let begin = std::time::Instant::now();
    let (opened, calls) = stand.watch(|p| p.log_in(&PAD, "ada", ADAS));
    println!("a login with the real cost took {:?}", begin.elapsed());
    assert_eq!(opened.unwrap().wrong_tries, 1);
    assert!(calls.contains(&Call::Reserve(64 << 10, 3)));
    assert!(calls.contains(&Call::Derive(ADAS.len(), 64 << 10, 3)));
}
