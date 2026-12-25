// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Every call that changes something, with a crash before and after each of
//! its calls to the outside, and with each of those failing in every way.
//! What is found afterwards is all or nothing.

mod world;

use aspis_object_id::ObjectId;
use aspis_provider::{Provider, login::Refused, manage::NotDone};
use aspis_tree::record::PrincipalState;
use world::{ADAS, BAD, BENS, Fault, MINUTE, NEW, Node, PAD, Stand, ada, administrators, helpers};

/// More steps than any call has.
const STEPS: u32 = 120;

/// What a call works on: Ben has a passphrase and an open login, and Eve has a
/// code.
struct Cast {
    ben: ObjectId,
    login: u64,
    eve: ObjectId,
    eves_code: String,
}

fn cast() -> (Stand, Cast) {
    let mut stand = Stand::founded(1);
    let ben = stand.person("ben", BENS);
    let login = stand.call(|p| p.log_in(&PAD, "ben", BENS)).unwrap().login;
    let made = stand.call(|p| p.create_person(&ada(), "eve")).unwrap();
    stand.call(|p| p.join(&ada(), &ada(), &helpers())).unwrap();
    let cast = Cast {
        ben,
        login,
        eve: made.person,
        eves_code: made.code.text().as_str().to_owned(),
    };
    stand.settle();
    (stand, cast)
}

/// How a call ended.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum End {
    /// It says that it is done.
    Done,
    /// It says that nothing was changed, or that it was refused.
    Not,
    /// It says that nobody knows, or it said nothing.
    Unknown,
}

fn login_end<T: core::fmt::Debug>(done: Result<T, Refused>) -> End {
    match done {
        Ok(_) => End::Done,
        // The store may have it all the same: the answer says that nothing
        // may be relied on, and the count is what tells.
        Err(Refused::NotNow(_)) => End::Unknown,
        Err(no) => panic!("{no:?}"),
    }
}

fn manage_end<T: core::fmt::Debug>(done: Result<T, NotDone>) -> End {
    match done {
        Ok(_) => End::Done,
        Err(NotDone::Unfinished) => End::Unknown,
        Err(_) => End::Not,
    }
}

type Call = fn(&mut Provider<Node>, &Cast) -> End;
/// Whether it is done, by what is durable. It panics if only half of it is.
type IsDone = fn(&mut Stand, &Cast) -> bool;

fn row(stand: &Stand, who: &ObjectId) -> (bool, u32) {
    let world = stand.world.borrow();
    let row = world.person(who).unwrap();
    (row.credential.is_some(), row.wrong_tries)
}

/// Whether somebody can log in with this. They wait first.
fn works(stand: &mut Stand, name: &str, typed: &str) -> bool {
    stand.wait(30 * MINUTE);
    stand.settle();
    stand.call(|p| p.log_in(&PAD, name, typed)).is_ok()
}

fn state(stand: &Stand, name: &str) -> Option<(PrincipalState, Vec<ObjectId>)> {
    let named = stand.world.borrow().named(name);
    named.map(|(_, state, groups)| (state, groups))
}

const CALLS: [(&str, Call, IsDone); 12] = [
    (
        "log_in",
        |p, _| login_end(p.log_in(&PAD, "ben", BENS)),
        |stand, _| works(stand, "ben", BENS),
    ),
    (
        "first_passphrase",
        |p, cast| login_end(p.first_passphrase(&PAD, "eve", &cast.eves_code, NEW)),
        |stand, cast| {
            let (has, _) = row(stand, &cast.eve);
            assert_eq!(works(stand, "eve", NEW), has);
            // The code is used in the same change, and never works again.
            let code = &cast.eves_code;
            let again = stand.call(|p| p.first_passphrase(&PAD, "eve", code, BENS));
            assert_eq!(again.is_ok(), !has);
            if has {
                assert_eq!(again, Err(Refused::CodeUsed));
            }
            has
        },
    ),
    (
        "change_passphrase",
        |p, cast| login_end(p.change_passphrase(&PAD, cast.login, BENS, NEW)),
        |stand, _| {
            let (old, new) = (works(stand, "ben", BENS), works(stand, "ben", NEW));
            assert_ne!(old, new);
            new
        },
    ),
    (
        "create_person",
        |p, _| manage_end(p.create_person(&ada(), "carl")),
        |stand, _| state(stand, "carl").is_some(),
    ),
    (
        "make_code",
        |p, cast| manage_end(p.make_code(&ada(), &cast.ben)),
        |stand, cast| {
            let (has, _) = row(stand, &cast.ben);
            assert_eq!(works(stand, "ben", BENS), has);
            !has
        },
    ),
    (
        "suspend",
        |p, cast| manage_end(p.suspend(&ada(), &cast.ben)),
        |stand, _| state(stand, "ben").unwrap().0 == PrincipalState::SUSPENDED,
    ),
    (
        "remove_person",
        |p, cast| manage_end(p.remove_person(&ada(), &cast.ben)),
        |stand, _| state(stand, "ben").is_none(),
    ),
    (
        "create_group",
        |p, _| manage_end(p.create_group(&ada(), "new")),
        |stand, _| {
            let flat = stand.world.borrow().flat.clone();
            let is_new = |octets: &Vec<u8>| {
                use aspis_tree::record::{Entry, decode};
                matches!(decode(octets), Ok(Entry::Group(g)) if *g.name == *"new")
            };
            flat.records.values().any(is_new)
        },
    ),
    (
        "remove_group",
        |p, _| manage_end(p.remove_group(&ada(), &world::empty_group())),
        |stand, _| {
            let path = aspis_tree::Key::Principal(world::empty_group()).path();
            !stand.world.borrow().flat.records.contains_key(&path)
        },
    ),
    (
        "join",
        |p, cast| manage_end(p.join(&ada(), &cast.ben, &administrators())),
        |stand, cast| stand.world.borrow().is_administrator(&cast.ben),
    ),
    (
        "leave",
        |p, _| manage_end(p.leave(&ada(), &ada(), &helpers())),
        |stand, _| !state(stand, "ada").unwrap().1.contains(&helpers()),
    ),
    (
        "log_out",
        |p, cast| {
            p.log_out(&PAD, cast.login);
            End::Done
        },
        |_, _| true,
    ),
];

#[test]
fn a_crash_leaves_all_or_nothing() {
    for (name, call, is_done) in CALLS {
        let mut crashes = 0;
        for step in 0..STEPS {
            let (mut stand, cast) = cast();
            stand.world.borrow_mut().crash_in = Some(step);
            let end = stand.run(|p| call(p, &cast));
            stand.calm();
            if name != "remove_person" || is_done(&mut stand, &cast) {
                stand.is_sound();
            }
            let done = is_done(&mut stand, &cast);
            // Whoever was told that it is done finds it so, after any crash.
            if let Ok(end) = end {
                assert_eq!((end, done), (End::Done, true), "{name}, step {step}");
                break;
            }
            crashes += 1;
            assert!(works(&mut stand, "ada", ADAS), "{name}, step {step}");
            stand.is_sound();
        }
        assert!(crashes < STEPS, "{name}");
        assert_eq!(crashes == 0, name == "log_out", "{name}");
    }
}

/// The same with one call that fails instead of a crash, in each way. Then
/// what the caller hears is true.
#[test]
fn what_the_caller_hears_is_true() {
    for (name, call, is_done) in CALLS {
        for fault in [Fault::Refused, Fault::Lost, Fault::Late, Fault::Others] {
            for at in 0..STEPS {
                let (mut stand, cast) = cast();
                stand.world.borrow_mut().fault_in = Some((at, fault));
                let end = stand.call(|p| call(p, &cast));
                let hit = stand.world.borrow().fault_in.is_none();
                if !hit {
                    break;
                }
                stand.calm();
                stand.is_sound();
                let done = is_done(&mut stand, &cast);
                match end {
                    End::Done => assert!(done, "{name}, {fault:?}, call {at}"),
                    End::Not => assert!(!done, "{name}, {fault:?}, call {at}"),
                    End::Unknown => {}
                }
                // One set that comes in between is no reason to give up.
                if fault == Fault::Others {
                    assert_eq!(end, End::Done, "{name}, call {at}");
                }
            }
        }
    }
}

/// No crash hides a wrong try whose result somebody could have seen.
#[test]
fn a_crash_never_takes_a_wrong_try_back() {
    for step in 0..STEPS {
        let (mut stand, cast) = cast();
        for _ in 0..3 {
            assert!(stand.call(|p| p.log_in(&PAD, "ben", BAD)).is_err());
        }
        stand.world.borrow_mut().calls.clear();
        stand.world.borrow_mut().crash_in = Some(step);
        let done = stand.run(|p| p.log_in(&PAD, "ben", BAD));
        let hashed = {
            let world = stand.world.borrow();
            let mut calls = world.calls.iter();
            calls.any(|c| matches!(c, world::Call::Derive(..)))
        };
        stand.calm();
        let (_, count) = row(&stand, &cast.ben);
        if hashed {
            assert_eq!(count, 4, "step {step}");
        } else {
            assert!((3..=4).contains(&count), "step {step}");
        }
        if done.is_ok() {
            return;
        }
    }
    panic!("it never ended");
}

/// A crash while the provider starts, or does what it does by itself, does no
/// harm either: it begins again.
#[test]
fn a_crash_in_its_own_work_does_no_harm() {
    for step in 0..STEPS {
        let (mut stand, _) = cast();
        // A person of whom nobody knows whether the tree has them.
        stand.world.borrow_mut().loses = [None, None, Some(MINUTE / 2)].to_vec();
        let done = stand.call(|p| p.create_person(&ada(), "carl"));
        assert_eq!(done.unwrap_err(), NotDone::Unfinished);
        stand.restart();
        stand.world.borrow_mut().crash_in = Some(step);
        let mut crashed = false;
        for _ in 0..60 {
            crashed |= stand.run(Provider::work).is_err();
            stand.wait(3 * MINUTE / 60);
        }
        stand.calm();
        stand.is_sound();
        assert!(state(&stand, "carl").is_some());
        assert!(works(&mut stand, "ada", ADAS));
        if !crashed {
            assert!(step > 10);
            return;
        }
    }
    panic!("it never ended");
}
