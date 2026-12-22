// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! No turn passes `LONGEST_TURN_MS` of the model's clock, whichever call or
//! page is slow or never comes. `Sim::end_turn` asks that of every turn of
//! every test, and `Sim::enter` that no page is touched after a commit. The
//! tests here look for the worst.

mod common;

use aspis_authz::{Authz, SetError, error::WaitsFor, limits::*, service::Phase, world::SECOND};
use common::{model::*, papers::*, records::*, sim::*};

const MS: u64 = SECOND / 1000;

fn founded() -> Life<Cheap> {
    Life::founded(1, cheap(TREE))
}

fn some_set() -> Asks {
    let object = object(1);
    let grant = GrantAt::new(object, Place(1, 1, 0, 0), 2, 0);
    let head = Head::new(object, 1, 1);
    Asks::new([
        head.put(None),
        grant.put(None),
        Ask::put(person_path(1), person_record(1, true), None),
    ])
    .next(2)
}

/// How long a call may take at most.
fn limit(op: Op) -> u64 {
    match op {
        Op::Read(_) | Op::Write(_) => PAGE_LIMIT - 1,
        Op::Entropy | Op::Date => SMALL_LIMIT,
        Op::Node | Op::PublicKey | Op::Sign => KEY_LIMIT,
        _ => STORAGE_LIMIT,
    }
}

/// Runs `act` on a life from `make` again and again, with each of its calls
/// slow in turn, and all that follow it as slow as they may be. Gives the
/// longest turn.
fn slow_at_each<T>(
    make: impl Fn() -> Life<Cheap>,
    act: impl Fn(&mut Authz<Machine, Cheap>) -> T,
) -> u64 {
    let mut life = make();
    life.machine.sim().all_well();
    life.turn(&act).well();
    let calls = life.machine.look().trace.len();
    assert!(calls > 0);
    let mut longest = 0;
    for n in 0..calls {
        for slow in [1_000 * MS, 4_900 * MS, 14_000 * MS, 14_990 * MS, u64::MAX] {
            for after in [MS, u64::MAX] {
                let mut life = make();
                life.machine.sim().longest = 0;
                life.machine.sim().reset(move |i, op| {
                    let page = matches!(op, Op::Read(_) | Op::Write(_));
                    match i {
                        _ if i == n && slow == u64::MAX && !page => Fate::Silent { done: true },
                        // It never comes.
                        _ if i == n && slow == u64::MAX => Fate::Refused,
                        _ if i == n => Fate::Well(slow.min(limit(op))),
                        _ if i > n && !page => Fate::Well(after.min(limit(op) - 1)),
                        _ => Fate::Well(MS),
                    }
                });
                life.turn(&act);
                longest = longest.max(life.machine.look().longest);
            }
        }
    }
    longest
}

#[test]
fn no_turn_is_too_long_whichever_call_is_slow() {
    let one = some_set();
    let submit = slow_at_each(founded, |s| one.submit(s, &ALL).is_ok());
    let found = slow_at_each(|| Life::new(1, cheap(TREE)), |s| genesis().found(s).is_ok());
    // A volume whose former identity nobody can name, and a person who says
    // that there was no realm on it, or whose state it is.
    let unknown = |other: bool| {
        move || {
            let mut life = Life::<Cheap>::new(1, cheap(TREE));
            if !other {
                life.machine.sim().wipe();
            }
            life.machine.sim().moves(8, None);
            life.machine.sim().identity.lost_slot = true;
            life.restart(true);
            life.idle();
            assert_eq!(life.service.phase(), Phase::Unknown);
            life
        }
    };
    let (node, was) = (authority(8), authority(9));
    let first = slow_at_each(unknown(false), |s| s.settle(&CEREMONY, node, None).is_ok());
    let moved = slow_at_each(unknown(true), |s| {
        s.settle(&CEREMONY, node, Some(was)).is_ok()
    });
    let list_of = crl(2);
    let newer = slow_at_each(founded, |s| set_crl(s, &CEREMONY, list_of).is_ok());
    let (next, set) = (tree(2, NEXT), some_set());
    let replaced = slow_at_each(
        || {
            let life = founded();
            life.machine.sim().signer = cheap(NEXT);
            life
        },
        |s| replace_key(s, &CEREMONY, &set, next, list_of).is_ok(),
    );
    let list = slow_at_each(founded, |s| s.list(&REPLICA, 1, &[], None).is_ok());
    let path = person_path(0).octets();
    let prove = slow_at_each(founded, |s| s.prove(&REPLICA, path).is_ok());
    println!(
        "longest turns in ms: submit {}, found {}, no realm {}, a move {}, a CRL {}, a key {}, \
         list {}, prove {}",
        submit / MS,
        found / MS,
        first / MS,
        moved / MS,
        newer / MS,
        replaced / MS,
        list / MS,
        prove / MS
    );
    // The model's checks of signatures take no time, so what is kept for one
    // must be left. The rest is nearly used up, or the search missed the
    // worst. A reader's turn is the first part of one, with a page that never
    // comes.
    let most = LONGEST_TURN_MS * MS - VERIFY;
    assert!(submit > most - SECOND && submit <= most, "{submit}");
    assert!(found <= most && newer <= most && replaced <= most);
    // What nothing follows may take the rest.
    assert!(first.max(moved) <= FIRST_PART + STORAGE_LIMIT);
    assert!(list <= FIRST_PART + PAGE_LIMIT && prove <= FIRST_PART + PAGE_LIMIT);
}

/// The pieces of a start and of the other work of its own.
#[test]
fn no_piece_of_a_start_is_too_long() {
    let restarted = || {
        let mut life = founded();
        life.restart(true);
        life
    };
    let mut life = restarted();
    life.recover();
    let calls = life.machine.look().trace.len();
    for n in 0..calls {
        for never in [false, true] {
            let mut life = restarted();
            life.machine.sim().reset(move |i, op| match op {
                Op::Read(_) | Op::Write(_) if i == n && never => Fate::Refused,
                _ if i == n && never => Fate::Silent { done: false },
                Op::Read(_) | Op::Write(_) => Fate::Well(MS),
                _ => Fate::Well(limit(op)),
            });
            life.idle();
            assert_eq!(life.service.phase(), Phase::Serving);
            life.check();
        }
    }
}

/// A disk that needs a second for each page: the set is refused in time, and
/// goes through on a faster one.
#[test]
fn a_slow_disk_refuses_a_set_in_time() {
    let mut life = founded();
    life.machine.sim().reset(|_, _| Fate::Well(SECOND));
    let set = some_set();
    let done = life.send(&ALL, &set);
    assert_eq!(done, Err(SetError::NotNow(WaitsFor::TIME)));
    let took = life.machine.look().longest;
    assert!(
        (FIRST_PART..=FIRST_PART + 2 * SECOND).contains(&took),
        "{took}"
    );
    assert!(!life.machine.look().trace.contains(&Op::Commit));
    life.check();
    life.machine.sim().all_well();
    assert_eq!(life.send(&ALL, &set), Ok((2, true)));
    life.check();
}

/// The first part ends just before the commit: nothing is committed.
#[test]
fn no_commit_begins_late() {
    let mut life = founded();
    life.machine.sim().all_well();
    let set = some_set();
    life.send(&ALL, &set).unwrap();
    let calls = life.machine.look().trace.clone();
    let commit = calls.iter().position(|op| *op == Op::Commit).unwrap();
    for (last, taken) in [(15_100, false), (14_000, true)] {
        let mut life = founded();
        life.machine.sim().reset(move |i, _| match i + 1 == commit {
            true => Fate::Well(last * MS),
            false => Fate::Well(MS),
        });
        let done = life.send(&ALL, &set);
        assert_eq!(done.is_ok(), taken, "{done:?}");
        let sim = life.machine.look();
        assert_eq!(sim.trace.contains(&Op::Commit), taken);
    }
}

/// After a slow commit there is no time left to sign.
#[test]
fn a_late_set_is_unsigned() {
    let mut life = founded();
    let mut late = false;
    life.machine.sim().reset(move |_, op| match op {
        Op::Commit => Fate::Well(29 * SECOND),
        Op::Write(_) if !std::mem::replace(&mut late, true) => Fate::Well(10 * SECOND),
        _ => Fate::Well(MS),
    });
    let set = some_set();
    let done = life.turn(|s| set.submit(s, &ALL)).well();
    assert_eq!(done, Err(SetError::Unsigned(2)));
    assert!(!life.machine.look().trace.contains(&Op::Sign));
    assert!(life.settle(&set));
    life.recover();
    life.check();
}

/// The service's own work: a look at the date, a sweep, the two trees of a
/// pass for what has expired, the set that deletes it, and an erasure.
#[test]
fn no_piece_of_upkeep_is_too_long() {
    let ready = || {
        let mut life = founded();
        life.machine.sim().signer = cheap(NEXT);
        let path = aspis_tree::Key::Realm.path();
        let days = |days| realm_record(realm(), days);
        let shorter = Asks::new([Ask::put(path, days(7), Some(days(365)))]);
        assert_eq!(life.new_key(&shorter, tree(2, NEXT), EMPTY_CRL), Ok(2));
        let mut grant = GrantAt::new(object(1), Place(1, 1, 0, 0), 3, 0);
        grant.expires = life.machine.look().today();
        let set = Asks::new([
            Head::new(object(1), 1, 1).put(None),
            grant.put(None),
            Ask::put(person_path(1), person_record(1, true), None),
        ]);
        life.make(&ALL, &set.next(3));
        let gone = Ask::Revoke(person_path(1).octets().to_vec());
        life.make(&ALL, &Asks::new([gone]));
        life.machine.sim().now += 10 * 86_400 * SECOND;
        life
    };
    let mut life = ready();
    life.machine.sim().all_well();
    life.idle();
    assert_eq!((life.log.removed.len(), life.collected.len()), (1, 1));
    // Their entries are new, so nothing is erased before they are old.
    assert_eq!((life.log.newest, life.log.erased), (6, 0));
    let later = || {
        let mut life = ready();
        life.machine.sim().all_well();
        life.idle();
        life.machine.sim().now += 10 * 86_400 * SECOND;
        life
    };
    let mut life = later();
    life.idle();
    assert_eq!((life.log.newest, life.log.erased), (7, 6));
    let mut longest = Vec::new();
    for before in 0..16 {
        let made = || {
            let mut life = if before < 8 { ready() } else { later() };
            life.machine.sim().all_well();
            for _ in 0..before % 8 {
                life.turn(|s| s.background()).well();
            }
            life
        };
        // The last ones have nothing to do, which takes no call.
        let mut last = made();
        last.machine.sim().all_well();
        last.turn(|s| s.background()).well();
        if last.machine.look().trace.is_empty() {
            continue;
        }
        longest.push(slow_at_each(made, |s| s.background()) / MS);
    }
    println!("longest pieces of upkeep in ms: {longest:?}");
    let most = LONGEST_TURN_MS - VERIFY / MS;
    assert!(longest.len() >= 8 && longest.iter().all(|ms| *ms <= most));
}
