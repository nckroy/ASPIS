// SPDX-FileCopyrightText: 2026-2027 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The pad, its client and its tokens against the real provider: from the
//! one-time code to the end of a login, with every message lost in every way.

mod common;
#[path = "common/half.rs"]
mod half;
#[path = "../../provider-sessions/tests/common/mod.rs"]
mod node;
#[path = "common/real.rs"]
mod real;

use aspis_interfaces::aspis::login::v1::types::Ending;
use aspis_login::{
    pad::{Opens, What},
    said::{No, Over, Said},
    taste::STANDS_EVERY,
    texts::{self, Why},
};
use aspis_provider::outside::Note;
use aspis_session::{Kernel as _, testing::Op};
use common::{DOWN, ENTER, SECOND, TAB, text_of};
use node::{
    outside::{ADAS, BAD, BENS, ada, first_code},
    wrong::{Sent, Wrong, each, sent},
};
use real::Real;

const MINUTE: u64 = 60;

fn picture(real: &Real) -> String {
    text_of(&real.pad.picture())
}

/// The whole way: the code, a new passphrase, tokens that a manager takes, their
/// renewal, a lock, the way back, and the logout.
#[test]
fn from_the_code_to_the_logout() {
    let mut real = Real::logged_in();
    assert_eq!(real.open(), 1);
    assert_eq!(real.me(), Ok(ada().octets()));
    // The tokens hold for 10 minutes. These are later ones.
    for _ in 0..5 {
        real.wait(5 * MINUTE);
        assert_eq!(real.me(), Ok(ada().octets()));
    }
    assert!(real.over.is_empty());

    let first = real.pad.who().unwrap().login;
    let now = real.now();
    real.pad.lock(now, Why::ByHand);
    assert!(picture(&real).contains("ada is logged in."));
    // The person's programs go on meanwhile.
    real.wait(11 * MINUTE);
    assert_eq!(real.me(), Ok(ada().octets()));
    assert!(matches!(real.log_in("", ADAS), Some(Opens::Unlocks(_))));
    let second = real.pad.who().unwrap().login;
    assert_ne!(first, second);
    assert_eq!((real.open(), real.work.keeps()), (1, Some(second)));
    assert_eq!(real.me(), Ok(ada().octets()));

    let now = real.now();
    real.pad.log_out(now);
    real.goes_on();
    assert_eq!((real.open(), real.work.keeps()), (0, None));
    assert!(!real.work.has_tokens());
    assert!(real.me().is_err());
    assert_eq!(real.work.client().logins(), 0);

    // The code is used up, and the first pad says how many tries were wrong.
    let code = first_code().text().as_str().to_owned();
    real.f12();
    real.types("ada");
    real.tap(TAB);
    for text in [&*code, BAD, BAD] {
        real.types(text);
        real.tap(ENTER);
    }
    assert!(picture(&real).contains(texts::CODE_USED[0]));
    assert_eq!(real.log_in("ada", BAD), None);
    let Some(Opens::Begins(notices)) = real.log_in("ada", ADAS) else {
        panic!("{}", picture(&real));
    };
    assert_eq!(notices.len(), 1);
    assert!(
        notices[0].starts_with("There was 1 wrong try"),
        "{notices:?}"
    );
    assert_eq!(real.open(), 1);
}

/// **An unknown name looks and costs the same as a wrong passphrase:** the same
/// words, the same pictures, the same waits and the same calls.
#[test]
fn an_unknown_name_shows_nothing() {
    let see = |name: &str, phrase: &str| {
        let mut real = Real::logged_in();
        let now = real.now();
        real.pad.log_out(now);
        real.goes_on();
        let mut seen = Vec::new();
        for _ in 0..8 {
            real.of.k.take_ops();
            assert_eq!(real.log_in(name, phrase), None);
            // What went to the provider, and how long each message was. The names
            // are as long as each other.
            let ops = real.of.k.take_ops();
            let messages = ops.iter().map(|op| match op {
                Op::Call(m) | Op::Send(m) | Op::NbSend(m) => m.octets.len(),
                _ => 0,
            });
            seen.push((
                picture(&real),
                messages.collect::<Vec<_>>(),
                real.pad.next().map(|at| at - real.now()),
            ));
            real.wait(30);
        }
        seen
    };
    let wrong = see("ada", BAD);
    assert!(wrong[0].0.contains(texts::WRONG[0]));
    assert!(
        wrong[7].0.contains("The next try is checked in"),
        "{}",
        wrong[7].0
    );
    assert!(wrong == see("eve", BAD));
}

/// Whoever types the passphrase first and the name after it gets the same answers,
/// and it is as good.
#[test]
fn the_order_of_the_boxes_makes_no_difference() {
    let see = |name: &str, phrase: &str, is_back: bool| {
        let mut real = Real::logged_in();
        let now = real.now();
        real.pad.log_out(now);
        real.goes_on();
        real.of.k.take_ops();
        match is_back {
            true => real.fills_back(name, phrase),
            false => real.fills(name, phrase),
        }
        real.goes_on();
        let before = picture(&real).replace("eve", "ada");
        real.tap(ENTER);
        let octets = real.of.k.take_ops().into_iter().map(|op| match op {
            Op::Call(m) | Op::Send(m) | Op::NbSend(m) => m.octets.len(),
            _ => 0,
        });
        let octets: Vec<_> = octets.filter(|long| *long > 0).collect();
        assert!(!real.pad.has_typed());
        (before, picture(&real), octets, real.opened().is_some())
    };
    let wrong = see("ada", BAD, false);
    assert!(!wrong.3 && wrong.1.contains(texts::WRONG[0]));
    for (name, is_back) in [("ada", true), ("eve", false), ("eve", true)] {
        assert!(wrong == see(name, BAD, is_back), "{name} {is_back}");
    }
    for is_back in [false, true] {
        assert!(see("ada", ADAS, is_back).3);
    }
}

/// Somebody else's passphrase doesn't open the screen. Their login is ended, and
/// nothing says that it was theirs.
#[test]
fn a_locked_screen_is_one_person_s() {
    let mut real = Real::logged_in();
    let now = real.now();
    real.pad.lock(now, Why::Idle);
    let mine = real.pad.who().unwrap().login;
    assert_eq!(real.log_in("", BAD), None);
    let wrong = picture(&real);
    // As if the name were somebody else's since the login.
    real.f12();
    real.types(ADAS);
    real.key(ENTER, aspis_login::pad::Action::Down, "");
    let call = real.pad.next_call().unwrap();
    let Some((number, Said::Opened(mut opened))) = real.work.does(call) else {
        panic!("no login");
    };
    opened.person = [9; 32];
    real.answers(number, Said::Opened(opened));
    assert_eq!(real.opened(), None);
    assert_eq!(picture(&real), wrong);
    real.goes_on();
    assert_eq!((real.open(), real.pad.who().unwrap().login), (1, mine));
    assert!(real.pad.is_locked());
}

/// An answer that comes after F12 opens nothing, and its login is ended.
#[test]
fn an_answer_that_comes_too_late_is_nobody_s() {
    let mut real = Real::logged_in();
    let now = real.now();
    real.pad.log_out(now);
    real.goes_on();
    real.fills("ada", ADAS);
    real.key(ENTER, aspis_login::pad::Action::Down, "");
    let call = real.pad.next_call().unwrap();
    assert!(matches!(call.what, What::LogIn { .. }));
    let (number, said) = real.work.does(call).unwrap();
    assert!(matches!(said, Said::Opened(_)));
    assert_eq!(real.open(), 1);
    let now = real.now();
    real.pad.press(now);
    real.answers(number, said);
    real.goes_on();
    assert_eq!(real.opened(), None);
    assert!(real.pad.who().is_none());
    assert_eq!((real.open(), real.work.client().logins()), (0, 0));
}

/// Runs a login with something wrong at one of its messages. Whatever comes of it,
/// the provider and the pad agree about it afterwards, and the next try works.
fn with_something_wrong(real: &mut Real, wrong: Wrong, unlocks: bool) -> Sent {
    if real.pad.who().is_some() && !unlocks {
        let now = real.now();
        real.pad.log_out(now);
        real.goes_on();
    } else if real.pad.who().is_some() {
        let now = real.now();
        real.pad.lock(now, Why::Idle);
        real.goes_on();
    }
    let had = real.pad.who().map(|who| who.login);
    real.fills("ada", ADAS);
    let serving = real.serving.clone();
    wrong.arm(&real.of.k, move || serving.borrow_mut().restart());
    real.tap(ENTER);
    let sent = sent(&real.of.k);
    let opened = real.opened();
    let who = real.pad.who().map(|who| who.login);
    match opened {
        Some(_) => assert_ne!(who, had, "{wrong:?}"),
        None => {
            assert!(who == had || who.is_none(), "{wrong:?}");
            assert_eq!(real.pad.is_locked(), who.is_some(), "{wrong:?}");
        }
    }
    // Once all is quiet.
    real.wait(2 * STANDS_EVERY / SECOND);
    let most = usize::from(real.pad.who().is_some());
    assert!(real.open() <= most, "{wrong:?}: {} open", real.open());
    if real.pad.who().is_some() && !real.pad.is_locked() {
        assert_eq!(real.open(), 1, "{wrong:?}");
        assert_eq!(real.me(), Ok(ada().octets()), "{wrong:?}");
    }
    if real.pad.who().is_none() || real.pad.is_locked() {
        assert!(
            real.log_in("ada", ADAS).is_some(),
            "{wrong:?}: {}",
            picture(real)
        );
    }
    assert_eq!(real.open(), 1, "{wrong:?}");
    sent
}

#[test]
fn a_login_with_every_message_lost() {
    each(3, |wrong| {
        with_something_wrong(&mut Real::logged_in(), wrong, false)
    });
}

#[test]
fn an_unlock_with_every_message_lost() {
    each(3, |wrong| {
        with_something_wrong(&mut Real::logged_in(), wrong, true)
    });
}

/// **An answer to a renewal that is lost locks nothing.** The next one is asked.
/// Only a new run of the provider locks the screen, since it knows of no login.
#[test]
fn a_renewal_with_every_message_lost() {
    each(4, |wrong| {
        let mut real = Real::logged_in();
        // The renewal is due after 5 minutes, and a look each minute.
        real.wait(5 * MINUTE - 10);
        let serving = real.serving.clone();
        wrong.arm(&real.of.k, move || serving.borrow_mut().restart());
        real.wait(80);
        let sent = sent(&real.of.k);
        // The next look, if the last call had nothing to do with the login.
        real.wait(70);
        let is_restart = matches!(wrong, Wrong::Restart(n, _) if sent.calls > n);
        let is_gone = matches!(wrong, Wrong::Lost(_, aspis_session::testing::Fault::Gone));
        if is_restart {
            assert_eq!(real.over.len(), 1, "{wrong:?}");
            assert_eq!(real.over[0].1, Over::Gone, "{wrong:?}");
            assert!(real.pad.is_locked());
        } else if !is_gone {
            assert_eq!(real.over, [], "{wrong:?}");
            assert_eq!(real.me(), Ok(ada().octets()), "{wrong:?}");
        }
        assert_eq!(real.pad.is_locked(), !real.over.is_empty());
        sent
    });
}

/// **A shell that hangs keeps its copies of sessions after the logout, and they
/// end with their token:** in 10 minutes at the latest, since nobody renews one
/// then. The window manager can end neither the shell nor a copy.
#[test]
fn a_copy_that_a_shell_keeps_ends_with_its_token() {
    let mut real = Real::logged_in();
    // Tokens as fresh as they can be.
    while real.work.next().is_none_or(|at| at > real.now() + SECOND) {
        real.wait(1);
    }
    real.wait(2);
    let mut kept = real.people().unwrap();
    assert_eq!(real.who(&mut kept), Some(ada().octets()));
    let now = real.now();
    real.pad.log_out(now);
    real.goes_on();
    assert_eq!((real.open(), real.work.has_tokens()), (0, false));
    let mut lasts = 0;
    while real.who(&mut kept).is_some() {
        lasts = (real.now() - now) / SECOND;
        assert!(lasts <= 10 * MINUTE, "{lasts} s");
        real.wait(5);
    }
    println!("the copy lasted {lasts} s after the logout");
    // Nobody gets a new one.
    assert!(real.people().is_err());
}

/// Nothing that was typed is left where requests lie that are too long for a
/// message, and the search finds what somebody puts there.
#[test]
fn the_memory_for_requests_has_nothing_typed() {
    let mut real = Real::logged_in();
    assert_eq!(real.log_in("", BAD), None);
    let now = real.now();
    real.pad.lock(now, Why::ByHand);
    assert_eq!(real.log_in("", BAD), None);
    assert!(real.log_in("", ADAS).is_some());
    let code = first_code().text().as_str().to_owned();
    let has = |real: &Real, typed: &str| {
        let k = &real.of.k;
        let window = k.map(k.slot(half::REQUESTS), 0, 1, false).unwrap();
        let mut page = vec![0; 4_096];
        assert!(window.read(0, &mut page));
        k.unmap(&window);
        page.windows(typed.len()).any(|w| w == typed.as_bytes())
    };
    for typed in [ADAS, BAD, &code] {
        assert!(!has(&real, typed));
    }
    let k = &real.of.k;
    let window = k.map(k.slot(half::REQUESTS), 0, 1, true).unwrap();
    assert!(k.write(&window, 9, ADAS.as_bytes()));
    k.unmap(&window);
    assert!(has(&real, ADAS));
}

/// The window manager ends and starts again: nobody is logged in, here or at the
/// provider.
#[test]
fn a_crash_leaves_nobody_logged_in() {
    let mut real = Real::logged_in();
    real.crash();
    assert!(real.pad.who().is_none() && !real.pad.is_open());
    assert_eq!((real.open(), real.work.keeps()), (0, None));
    assert!(real.log_in("ada", ADAS).is_some());
    assert_eq!((real.open(), real.me()), (1, Ok(ada().octets())));
}

/// How the screen hears that the login is over, and how soon.
#[test]
fn what_ends_a_login_is_heard_within_ten_seconds() {
    let hears = |real: &mut Real, over: Over| {
        real.over.clear();
        let login = real.pad.who().unwrap().login;
        real.wait(STANDS_EVERY / SECOND + 1);
        assert_eq!(real.over, [(login, over)]);
        assert!(!real.work.has_tokens() && real.me().is_err());
        assert_eq!(real.open(), 0);
    };
    let mut real = Real::logged_in();
    // The provider ends.
    real.restart();
    hears(&mut real, Over::Gone);
    assert!(picture(&real).contains(texts::why(Why::Over(Over::Gone))[0]));
    assert!(matches!(real.log_in("", ADAS), Some(Opens::Unlocks(_))));

    // Her passphrase was changed elsewhere, and opens the screen from now on.
    real.changes_passphrase(ADAS, BENS);
    hears(&mut real, Over::Replaced);
    assert_eq!(real.log_in("", ADAS), None);
    assert!(matches!(real.log_in("", BENS), Some(Opens::Unlocks(_))));

    // The 24 hours are over, though there are tokens.
    let typed = real.now();
    let hours = 24 * 60 * MINUTE;
    real.over.clear();
    real.serving
        .borrow()
        .town
        .node
        .pass((hours - 5 * MINUTE) * 1_000);
    // The provider is back before the window manager asks.
    real.serving.borrow().idle(5);
    real.wait(20);
    assert_eq!(real.over, []);
    assert_eq!(real.me(), Ok(ada().octets()));
    while real.over.is_empty() {
        real.wait(20);
        assert!(real.now() - typed <= (hours + 2 * MINUTE) * SECOND);
    }
    assert!(real.now() - typed >= hours * SECOND);
    assert_eq!(real.over[0].1, Over::TooOld);
    assert!(real.pad.is_locked());
}

/// Who is suspended is logged out, and not only locked.
#[test]
fn whoever_is_suspended_is_logged_out() {
    let mut real = Real::logged_in();
    real.suspend();
    real.wait(STANDS_EVERY / SECOND + 1);
    assert_eq!(real.over.last().unwrap().1, Over::Person);
    assert!(real.pad.who().is_none() && real.open() == 0);
    assert_eq!(real.log_in("ada", ADAS), None);
    assert!(picture(&real).contains(texts::SUSPENDED[0]));
}

/// **Tokens that end without new ones lock the screen,** and not before.
#[test]
fn without_a_key_the_tokens_end() {
    let mut real = Real::logged_in();
    let began = real.now();
    real.keys.c.takes.set(0);
    real.keys.c.key.set(0);
    // The key service has another key now, for which nobody has a token.
    assert!(real.me().is_err());
    while real.over.is_empty() {
        real.wait(10);
        assert!(real.now() - began < 11 * MINUTE * SECOND, "it goes on");
    }
    assert!(real.now() - began > 9 * MINUTE * SECOND);
    assert_eq!(real.over[0].1, Over::NoToken);
    assert!(real.pad.is_locked() && real.open() == 0);
    // The provider knows the key by the program, not by its octets.
    real.keys.c.key.set(2);
    assert!(real.log_in("", ADAS).is_some());
    assert_eq!(real.me(), Ok(ada().octets()));
}

/// **The key service ends under a login, and the next command works all the same.**
/// Its session with the window manager is gone, and nobody hears of that.
#[test]
fn a_new_key_service_costs_no_command() {
    let mut real = Real::logged_in();
    for _ in 0..3 {
        assert_eq!(real.me(), Ok(ada().octets()));
        real.keys.restart();
    }
    assert_eq!(real.me(), Ok(ada().octets()));
    assert_eq!(real.over, []);
    // For another key nobody has a token yet.
    real.keys.c.key.set(0);
    real.keys.restart();
    assert!(real.me().is_err());
}

/// The date is changed under a login: it gets new tokens, and locks nothing.
#[test]
fn a_step_of_the_date_brings_new_tokens() {
    let mut real = Real::logged_in();
    for step in [3 * 3_600, -2 * 3_600] {
        let (date, now) = {
            let serving = real.serving.borrow();
            let clock = &serving.town.clock.c;
            let date = clock.date.get().unwrap() + step;
            clock.date.set(Some(date));
            (date, serving.town.node.now())
        };
        assert!(date + now as i64 / 1_000 > 0);
        // The provider and the decision point hear of it at their next look.
        real.serving.borrow().idle(70);
        let _ = real.me();
        real.wait(STANDS_EVERY / SECOND);
        assert_eq!(real.over, [], "{step}");
        let date = real.date().unwrap();
        assert!(real.work.shows(date).is_some(), "{step}");
    }
}

/// A node without a date asks an administrator, and then goes on.
#[test]
fn an_administrator_sets_the_date() {
    let mut real = Real::logged_in();
    let now = real.now();
    real.pad.log_out(now);
    real.goes_on();
    let first = {
        let serving = real.serving.borrow();
        let clock = &serving.town.clock.c;
        let first = clock.date.take().unwrap();
        clock.hardware.set(Some(first));
        first
    };
    real.restart();
    // Ada is asked. F12 there ends her login.
    assert_eq!(real.log_in("ada", ADAS), None);
    assert!(
        picture(&real).contains(texts::NO_DATE),
        "{}",
        picture(&real)
    );
    assert_eq!(real.open(), 1);
    real.f12();
    assert_eq!(real.open(), 0);
    assert_eq!(real.log_in("ada", ADAS), None);
    real.tap(ENTER);
    assert!(
        matches!(real.opened(), Some(Opens::Begins(_))),
        "{}",
        picture(&real)
    );
    assert!(real.work.date_is_new());
    let confirmed = real.serving.borrow().town.clock.c.confirms.borrow().clone();
    assert_eq!(confirmed.len(), 1);
    let (time, _, at, go_back) = confirmed[0];
    assert_eq!((time, go_back), (first + at as i64 / 1_000, false));
    real.wait(10);
    assert!(!real.work.date_is_new());
    assert!(real.work.has_tokens());
}

/// The date is lost while an administrator is logged in, and the screen locks. Their
/// passphrase opens it all the same: they needn't vouch for a date, which they may
/// not know, to get back to their work. The next login asks for it.
#[test]
fn a_lost_date_locks_no_administrator_out() {
    for has_clock in [true, false] {
        let mut real = Real::logged_in();
        {
            let serving = real.serving.borrow();
            let clock = &serving.town.clock.c;
            let date = clock.date.take().unwrap();
            clock.hardware.set(has_clock.then_some(date));
        }
        let now = real.now();
        real.pad.lock(now, Why::Idle);
        let Some(Opens::Unlocks(notices)) = real.log_in("", ADAS) else {
            panic!("{has_clock}: {}", picture(&real));
        };
        assert_eq!(notices, [texts::UNDATED]);
        assert_eq!(real.open(), 1);
        let now = real.now();
        real.pad.log_out(now);
        assert_eq!(real.log_in("ada", ADAS), None);
        assert!(picture(&real).contains(texts::NO_DATE));
    }
}

/// A date before the last one that the node had needs a second yes.
#[test]
fn a_date_before_the_floor_needs_a_second_yes() {
    let mut real = Real::logged_in();
    let now = real.now();
    real.pad.log_out(now);
    real.goes_on();
    {
        let serving = real.serving.borrow();
        let clock = &serving.town.clock.c;
        clock.date.set(None);
        clock
            .refuses
            .set(Some(node::clock::No::BeforeFloor(node::town::DATE)));
    }
    real.restart();
    assert_eq!(real.log_in("ada", ADAS), None);
    real.types("2027-01-02 03:04");
    real.tap(ENTER);
    assert!(
        picture(&real).starts_with(texts::BACK),
        "{}",
        picture(&real)
    );
    real.serving.borrow().town.clock.c.refuses.set(None);
    real.tap(DOWN);
    real.tap(ENTER);
    assert!(real.opened().is_some());
    let confirms = real.serving.borrow().town.clock.c.confirms.borrow().clone();
    assert!(confirms.last().unwrap().3, "{confirms:?}");
}

/// The provider isn't there, or was restored: the pad says so, asks again by
/// itself, and has a field once it can.
#[test]
fn it_waits_for_the_provider() {
    let mut real = Real::new();
    real.serving.borrow().town.keys.c.locked.set(true);
    real.restart();
    real.f12();
    real.wait(12);
    assert!(
        picture(&real).starts_with(texts::RESTORED),
        "{}",
        picture(&real)
    );
    real.types(ADAS);
    assert!(!real.pad.has_typed());
    real.serving.borrow().town.keys.c.locked.set(false);
    real.restart();
    real.wait(12);
    assert!(picture(&real).contains(texts::NAME), "{}", picture(&real));
}

/// What the provider says of a login that nobody has, in each of its states. The
/// pad rests on that.
#[test]
fn a_look_costs_nothing() {
    let mut real = Real::logged_in();
    let notes = real.notes().len();
    let (of, slot) = (real.of.caller(), real.of.k.slot(1));
    let long = aspis_session::Long {
        copier: real.of.k.copier(6),
        answer: Vec::leak(vec![0; aspis_login::client::ANSWER]),
        out: None,
    };
    let mut client = aspis_login::client::Client::new(&of, slot, long);
    for _ in 0..50 {
        assert_eq!(client.look(), No::Ended(Ending::UNKNOWN));
    }
    let login = real.pad.who().unwrap().login;
    // Another session knows nothing of it.
    assert_eq!(client.stands(login), Err(No::Gone));
    drop(client);
    assert_eq!(real.notes().len(), notes);
    assert_eq!(real.open(), 1);
    assert!(!real.notes().contains(&Note::CodeCameAgain(ada())));
    real.wait(1);
    assert!(real.over.is_empty());
}
