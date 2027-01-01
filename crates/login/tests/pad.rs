// SPDX-FileCopyrightText: 2026-2027 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The pad by itself: every state with every key and every answer, and each rule
//! of its own.

mod common;

use aspis_interfaces::aspis::login::v1::types::{Ending, WaitsFor, Weakness};
use aspis_login::{
    pad::{Action, Opens, What},
    picture::{Look, Picture},
    said::{Clock, No, Opened, Over, Said},
    taste::{FIELD, LOOK_AGAIN},
    texts::{self, Why},
};
use common::*;

/// The pictures of all states, for a person to look at, and for a change to show.
#[test]
fn each_state_has_its_picture() {
    let mut all = String::from(
        "SPDX-FileCopyrightText: 2026-2027 Nicole Roy\nSPDX-License-Identifier: MPL-2.0\n\n\
         Every state of the login pad, and what it says of each answer. A box is in\n\
         brackets, and has a line at its end if it has the keys.\n\
         `BLESS=1 cargo test -p aspis-login --test pad` writes this.\n",
    );
    for state in State::ALL {
        let rig = Rig::at(state);
        let picture = rig.pad.picture();
        all += &format!("\n==== {state:?}\n{}\n", text_of(&picture));
        for line in &picture.lines {
            if line.look == Look::Title {
                all += &format!("(Title: {})\n", *line.text);
            }
        }
    }
    // What it says of each answer, each text once.
    let mut told = Vec::new();
    for state in [State::Checking, State::CheckingNew, State::Setting] {
        for no in all_no() {
            let mut rig = Rig::at(state);
            let asked = rig.asked();
            assert_eq!(rig.answer(asked, Said::No(no)), None);
            let text = text_of(&rig.pad.picture());
            if !told.contains(&text) {
                all += &format!("\n==== {no:?} at {state:?}\n{text}\n");
                told.push(text);
            }
        }
    }
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/data/pictures.txt");
    if std::env::var_os("BLESS").is_some() {
        std::fs::write(path, &all).unwrap();
    }
    let kept = std::fs::read_to_string(path).unwrap_or_default();
    assert!(kept == all, "the pictures aren't those of {path}");
}

/// **A pad has a field to type in only while letters go there,** and the same
/// fields, empty and with nobody's keys, while what was typed is checked. The name
/// on a locked screen is known, so it is none.
#[test]
fn a_field_is_there_while_letters_go_into_it() {
    let fields = |picture: &Picture| -> Vec<(&str, bool)> {
        let all = picture.fields.iter();
        all.map(|field| (field.label, field.is_typed)).collect()
    };
    let one = [(texts::NAME, true), (texts::PASSPHRASE, true)];
    let back = [(texts::NAME, false), (texts::PASSPHRASE, true)];
    let new = [(texts::NEW_ONE, true), (texts::ONCE_MORE, true)];
    let date = [(texts::DATE, true)];
    for state in State::ALL {
        let rig = Rig::at(state);
        let picture = rig.pad.picture();
        let want: &[_] = match state {
            State::Name | State::Secret | State::Checking => &one,
            State::New | State::Again | State::CheckingNew | State::LockedNew => &new,
            State::LockedSecret | State::LockedChecking => &back,
            State::Date | State::Setting => &date,
            _ => &[],
        };
        assert_eq!(fields(&picture), want, "{state:?}");
        let takes = !want.is_empty() && !rig.pad.is_checking();
        let here = picture.fields.iter().filter(|field| field.is_here);
        assert_eq!(here.count(), usize::from(takes), "{state:?}");
        if rig.pad.is_checking() {
            let typed = picture.fields.iter().filter(|field| field.is_typed);
            assert!(typed.clone().all(|field| field.shown.is_empty()));
        }
    }
}

/// **Below two boxes nothing moves, whatever is said there:** a message takes the
/// place of one sentence. The rules for a new passphrase stay while somebody chooses
/// another one.
#[test]
fn a_message_moves_nothing() {
    let short = "x";
    let same = "n".repeat(26);
    // The state, what is typed there, and what is said after Enter or without it.
    let all = [
        (State::Name, "n".repeat(64), false, texts::NAME_TOO_LONG),
        (State::Secret, "\u{e9}".into(), false, texts::NOT_TYPED),
        (State::Secret, short.into(), true, texts::NOT_SENT),
        (State::New, "\u{e9}".into(), false, texts::NOT_TYPED),
        (State::New, CODE.into(), true, texts::LIKE_A_CODE),
        (
            State::New,
            short.into(),
            true,
            texts::weak(Weakness::TOO_SHORT),
        ),
        (State::New, same, true, texts::weak(Weakness::FEW_DIFFERENT)),
        (State::Again, short.into(), true, texts::NOT_THE_SAME),
        (
            State::LockedNew,
            short.into(),
            true,
            texts::weak(Weakness::TOO_SHORT),
        ),
    ];
    for (state, typed, enters, said) in all {
        let mut rig = Rig::at(state);
        let before = rig.pad.picture();
        rig.types(&typed);
        if enters {
            rig.tap(ENTER);
        }
        let after = rig.pad.picture();
        assert_eq!(*after.lines[0].text, said[0], "{state:?}");
        assert_eq!(below(&before), below(&after), "{state:?}");
    }
    for (state, said) in [
        (State::Secret, texts::NO_NAME),
        (State::Again, texts::EMPTY_BOX),
    ] {
        let mut rig = Rig::at(state);
        let before = rig.pad.picture();
        clears(&mut rig, 0);
        rig.choose(1);
        rig.types(short);
        rig.tap(ENTER);
        let after = rig.pad.picture();
        assert_eq!(*after.lines[0].text, said[0], "{state:?}");
        assert_eq!(below(&before), below(&after), "{state:?}");
    }
    let weak = (0..=Weakness::LISTED.0 + 1).map(|n| texts::weak(Weakness(n)));
    assert!(weak.into_iter().all(|rows| rows.len() == 1));

    // F12 while a new passphrase was stored.
    let mut rig = Rig::at(State::CheckingNew);
    rig.begin();
    let lines = |rig: &Rig| rig.pad.picture().lines.len();
    assert!(text_of(&rig.pad.picture()).contains(texts::STOPPED_NEW[0]));
    assert_eq!(lines(&rig), lines(&Rig::at(State::Name)));

    // On a lock the reason stands there, in one row or in two.
    let overs = [Over::Gone, Over::TooOld, Over::Replaced, Over::NoToken];
    for why in [Why::ByHand, Why::Idle, Why::Display]
        .into_iter()
        .chain(overs.map(Why::Over))
    {
        let mut rig = Rig::windows();
        rig.pad.lock(rig.now, why);
        rig.turn();
        rig.begin();
        let before = lines(&rig);
        assert_eq!(before, texts::why(why).len());
        rig.types(short);
        rig.tap(ENTER);
        assert!(text_of(&rig.pad.picture()).contains(texts::NOT_SENT[0]));
        assert_eq!(lines(&rig), before, "{why:?}");
    }
}

/// What stands below the first line, which a message takes the place of.
fn below(picture: &Picture) -> Vec<String> {
    let rest = picture.lines[1..].iter().map(|line| line.text.to_string());
    rest.chain([picture.keys.into()]).collect()
}

/// Empties this box with Backspace.
fn clears(rig: &mut Rig, nth: usize) {
    rig.choose(nth);
    for _ in 0..130 {
        rig.tap(BACK);
    }
    assert_eq!(rig.boxes().0[nth], "");
}

const fn marks(text: &str) -> usize {
    if text.len() < FIELD {
        text.len()
    } else {
        FIELD
    }
}

/// Goes from one box to another.
type Goes = fn(&mut Rig);
const TO_NEXT: [Goes; 2] = [|rig| rig.tap(TAB), |rig| rig.choose(1)];
const TO_FIRST: [Goes; 2] = [|rig| rig.back_tab(), |rig| rig.choose(0)];

/// **Tab, Shift-Tab and a click lead from box to box, and each keeps its text.** Of a
/// secret nobody sees more than marks, wherever the keys are. Tab doesn't go round,
/// and the name on a locked screen is no box.
#[test]
fn the_keys_go_from_box_to_box() {
    let star = |text: &str| "*".repeat(marks(text));
    // A state with two boxes, the one with the keys, and what is in them.
    let all = [
        (State::Name, 0, [String::new(), String::new()]),
        (State::Secret, 1, [NAME.into(), String::new()]),
        (State::New, 0, [String::new(), String::new()]),
        (State::Again, 1, [star(NEW), star(NEW)]),
        (State::LockedSecret, 1, [NAME.into(), star(PHRASE)]),
    ];
    for (state, here, has) in all {
        let is_locked = state == State::LockedSecret;
        let what = format!("{state:?}");
        let is = |rig: &Rig, at: usize, has: &[String]| {
            assert_eq!(rig.boxes(), (has.to_vec(), Some(at)), "{what}");
        };
        let mut rig = Rig::at(state);
        rig.calls.clear();
        is(&rig, here, &has);
        for (next, first) in TO_NEXT.into_iter().zip(TO_FIRST) {
            // There and back, also from a box that is empty. It stops at both ends.
            let first_box = usize::from(is_locked);
            for _ in 0..3 {
                next(&mut rig);
                is(&rig, 1, &has);
            }
            for _ in 0..3 {
                first(&mut rig);
                is(&rig, first_box, &has);
            }
        }
        // Each key is the box's that has them, and the other one stays as it is.
        rig.choose(0);
        rig.types("yz");
        rig.tap(BACK);
        rig.choose(1);
        rig.types("vw");
        let typed = |nth: usize, more: &str| match (nth, state) {
            (0, State::LockedSecret) => has[0].clone(),
            (0, State::Name | State::Secret) => format!("{}{more}", has[0]),
            _ => "*".repeat((has[nth].len() + more.len()).min(FIELD)),
        };
        let second = if is_locked { "yvw" } else { "vw" };
        is(&rig, 1, &[typed(0, "y"), typed(1, second)]);
        text_of(&rig.pad.picture());
        assert!(rig.calls.is_empty(), "{what}: nobody was asked anything");
        rig.tap(ESCAPE);
        assert!(!rig.pad.has_typed(), "{what}");
        let empty = match is_locked {
            true => vec![NAME.to_string(), String::new()],
            false => vec![String::new(); 2],
        };
        is(&rig, first_of(&rig), &empty);
    }
}

/// Where an entry begins.
fn first_of(rig: &Rig) -> usize {
    usize::from(rig.pad.is_locked())
}

/// A Tab counts when it goes down, and alone or with Shift. With another key held it
/// does nothing, and a click elsewhere than in the two boxes neither.
#[test]
fn only_a_tab_by_itself_changes_the_box() {
    for state in [State::Name, State::Secret, State::New, State::Again] {
        let mut rig = Rig::at(state);
        let was = rig.boxes();
        for shift in [0, SHIFT] {
            for action in [Action::Repeat, Action::Up] {
                rig.held(shift, TAB, action, "");
            }
            for held in [CONTROL, ALT, META, CONTROL | ALT] {
                rig.held(shift | held, TAB, Action::Down, "\t");
            }
        }
        for nth in [2, 9, usize::MAX] {
            rig.choose(nth);
        }
        assert_eq!(rig.boxes(), was, "{state:?}");
    }
    // Elsewhere neither has anything to do.
    for state in State::ALL {
        let mut rig = Rig::at(state);
        if rig.boxes().0.len() == 2 && !rig.pad.is_checking() {
            continue;
        }
        let (was, is_open) = (text_of(&rig.pad.picture()), rig.pad.is_open());
        rig.calls.clear();
        for nth in [0, 1, 2] {
            rig.choose(nth);
        }
        rig.tap(TAB);
        rig.back_tab();
        assert_eq!(text_of(&rig.pad.picture()), was, "{state:?}");
        assert_eq!(
            (rig.pad.is_open(), rig.calls.len()),
            (is_open, 0),
            "{state:?}"
        );
    }
}

/// **Enter in the last box with the other one empty sends nothing,** costs no try and
/// loses nothing, and the pad says so. Without a name the keys stay at the
/// passphrase, and from the new one's repetition they go to the new one. With the
/// empty box filled, the same Enter sends both.
#[test]
fn enter_with_an_empty_box_sends_nothing() {
    for name in ["", "   "] {
        for next in TO_NEXT {
            let mut rig = Rig::at(State::Name);
            rig.types(name);
            next(&mut rig);
            // Nothing in either: nothing happens.
            rig.tap(ENTER);
            assert_eq!(rig.boxes().1, Some(1));
            rig.types(PHRASE);
            rig.tap(ENTER);
            let typed = "*".repeat(PHRASE.len());
            assert_eq!(rig.boxes(), (vec![name.into(), typed], Some(1)));
            assert!(text_of(&rig.pad.picture()).contains(texts::NO_NAME[0]));
            assert!(rig.calls.is_empty());
            // The next key takes the message away, and the name goes in.
            rig.back_tab();
            assert!(!text_of(&rig.pad.picture()).contains(texts::NO_NAME[0]));
            rig.types(NAME);
            rig.tap(ENTER);
            assert_eq!(rig.boxes().1, Some(1));
            rig.tap(ENTER);
            let What::LogIn { name, phrase } = rig.calls.pop().unwrap().what else {
                panic!("no login");
            };
            assert_eq!((&*name, phrase.as_bytes()), (NAME, Some(PHRASE.as_bytes())));
            assert!(!rig.pad.has_typed());
        }
    }
    // A code without a name neither.
    let mut rig = Rig::at(State::Name);
    rig.tap(TAB);
    rig.types(CODE);
    rig.tap(ENTER);
    assert_eq!(rig.boxes().1, Some(1));
    rig.back_tab();
    rig.types(NAME);
    rig.tap(TAB);
    rig.tap(ENTER);
    assert!(text_of(&rig.pad.picture()).starts_with(texts::NEW_ONE));

    let mut rig = Rig::at(State::New);
    rig.tap(TAB);
    rig.types(NEW);
    rig.tap(ENTER);
    assert_eq!(
        rig.boxes(),
        (vec![String::new(), "*".repeat(NEW.len())], Some(0))
    );
    assert!(text_of(&rig.pad.picture()).contains(texts::EMPTY_BOX[0]));
    // Its own Enter checks the new one, and the other is still there.
    rig.types(NEW);
    rig.tap(ENTER);
    assert_eq!(rig.boxes(), (vec!["*".repeat(NEW.len()); 2], Some(1)));
    assert!(rig.calls.is_empty());
    rig.tap(ENTER);
    assert!(matches!(rig.calls.pop().unwrap().what, What::First { .. }));
}

/// **Enter never moves the keys from a box that shows marks to the one that shows its
/// letters.** Whoever presses it too early types on, or the passphrase once more.
#[test]
fn no_letter_behind_an_early_enter_is_shown() {
    for name in ["", "  "] {
        for next in TO_NEXT {
            let mut rig = Rig::at(State::Name);
            rig.types(name);
            next(&mut rig);
            let half = PHRASE.len() / 2;
            for part in [&PHRASE[..half], &PHRASE[half..], PHRASE] {
                rig.types(part);
                rig.tap(ENTER);
                let (shown, here) = rig.boxes();
                assert_eq!((&*shown[0], here), (name, Some(1)));
                assert!(shown[1].chars().all(|mark| mark == '*'));
            }
            assert!(rig.calls.is_empty());
        }
    }
}

/// **No way leads past the checks of a new passphrase.** What is refused at the last
/// Enter empties both boxes, and the code is still good.
#[test]
fn tab_leads_past_no_check() {
    let long = "a passphrase without an end, ".repeat(5);
    let refused = [
        ("short", texts::weak(Weakness::TOO_SHORT)),
        (&*long, texts::weak(Weakness::TOO_LONG)),
        ("nnnnnnnnnnnnnnnnnnnn", texts::weak(Weakness::FEW_DIFFERENT)),
        (CODE, texts::LIKE_A_CODE),
    ];
    for state in [State::New, State::LockedNew] {
        for next in TO_NEXT {
            for (typed, why) in refused {
                let mut rig = Rig::at(state);
                rig.types(typed);
                next(&mut rig);
                rig.types(typed);
                rig.tap(ENTER);
                let text = text_of(&rig.pad.picture());
                assert!(text.contains(why[0]), "{text}");
                assert_eq!(rig.boxes(), (vec![String::new(); 2], Some(0)));
                assert!(rig.calls.is_empty());
                // The code was kept.
                rig.types(NEW);
                next(&mut rig);
                rig.types(NEW);
                rig.tap(ENTER);
                let What::First { code, phrase, .. } = rig.calls.pop().unwrap().what else {
                    panic!("no first passphrase");
                };
                assert_eq!(code.as_bytes(), Some(CODE.as_bytes()));
                assert_eq!(phrase.as_bytes(), Some(NEW.as_bytes()));
            }
        }
    }
    // Somebody goes back and mends one of the two, so they aren't the same.
    let mut rig = Rig::at(State::Again);
    rig.back_tab();
    rig.types("s");
    rig.tap(ENTER);
    assert_eq!(rig.boxes().1, Some(1));
    rig.tap(ENTER);
    assert!(text_of(&rig.pad.picture()).contains(texts::NOT_THE_SAME[0]));
    assert_eq!(rig.boxes(), (vec![String::new(); 2], Some(0)));
    assert!(rig.calls.is_empty());
    // And back again: then they are.
    let mut rig = Rig::at(State::Again);
    rig.back_tab();
    rig.types("s");
    rig.tap(BACK);
    rig.tap(TAB);
    rig.tap(ENTER);
    assert!(matches!(rig.calls.pop().unwrap().what, What::First { .. }));
}

/// What is typed in any one of the boxes counts as typed, and F12, Escape and a lock
/// leave nothing in any, whichever has the keys.
#[test]
fn nothing_is_left_in_any_box() {
    let wipes: [Goes; 4] = [
        |rig| rig.tap(ESCAPE),
        |rig| rig.press(),
        |rig| rig.pad.shut(rig.now),
        |rig| rig.pad.lock(rig.now, Why::Idle),
    ];
    for state in [State::Name, State::New, State::LockedNew] {
        for filled in [0, 1] {
            for here in [0, 1] {
                for wipe in wipes {
                    let mut rig = Rig::at(state);
                    rig.choose(filled);
                    rig.types("z");
                    rig.choose(here);
                    assert!(rig.pad.has_typed());
                    assert_ne!(rig.boxes().0[filled], "");
                    wipe(&mut rig);
                    assert!(!rig.pad.has_typed(), "{state:?}");
                    let shown = rig.pad.picture().fields;
                    let typed = shown.iter().filter(|field| field.is_typed);
                    assert!(typed.clone().all(|field| field.shown.is_empty()));
                }
            }
        }
    }
}

/// **Nothing that the pad shows before an answer depends on the name,** and after it a
/// wrong name and a wrong passphrase look alike: after each key and each click, in
/// whichever order the boxes are filled. Nobody is asked before the last Enter.
#[test]
fn a_name_that_exists_looks_like_one_that_does_not() {
    /// Does each step, with the name and the passphrase as two of them.
    type Way = fn(&mut dyn FnMut(Goes), Goes, Goes);
    let ways: [Way; 3] = [
        |does, name, phrase| {
            does(name);
            does(|rig| rig.tap(ENTER));
            does(phrase);
        },
        |does, name, phrase| {
            does(|rig| rig.tap(TAB));
            does(phrase);
            does(|rig| rig.back_tab());
            does(name);
            does(|rig| rig.tap(TAB));
        },
        |does, name, phrase| {
            does(|rig| rig.choose(1));
            does(phrase);
            does(|rig| rig.tap(ENTER));
            does(|rig| rig.choose(0));
            does(name);
            does(|rig| rig.choose(1));
        },
    ];
    for way in ways {
        let see = |name: Goes, phrase: Goes| {
            let mut rig = Rig::at(State::Name);
            let mut seen = Vec::new();
            way(
                &mut |goes| {
                    goes(&mut rig);
                    assert!(rig.calls.is_empty());
                    let text = text_of(&rig.pad.picture());
                    // The names are as long as each other.
                    seen.push((text.replace("eve", NAME), rig.boxes().1, rig.pad.next()));
                },
                name,
                phrase,
            );
            rig.tap(ENTER);
            seen.push((text_of(&rig.pad.picture()), rig.boxes().1, rig.pad.next()));
            let asked = rig.asked();
            assert_eq!(rig.answer(asked, Said::No(No::Wrong(0))), None);
            seen.push((text_of(&rig.pad.picture()), rig.boxes().1, rig.pad.next()));
            rig.begin();
            seen.push((text_of(&rig.pad.picture()), rig.boxes().1, rig.pad.next()));
            seen
        };
        let of_ada = see(
            |rig| rig.types(NAME),
            |rig| rig.types("somebody else's words"),
        );
        let of_eve = see(
            |rig| rig.types("eve"),
            |rig| rig.types("somebody else's words"),
        );
        assert!(of_ada == of_eve);
    }
}

/// What is said of a date is next to the box that it was typed into, and not behind
/// the example. All below it stays.
#[test]
fn a_message_about_a_date_is_next_to_its_box() {
    let of = |rig: &Rig| -> Vec<String> {
        let picture = rig.pad.picture();
        picture.lines.iter().map(|l| l.text.to_string()).collect()
    };
    let before = of(&Rig::at(State::Date));
    let mut rig = Rig::at(State::Date);
    rig.types("tomorrow");
    rig.tap(ENTER);
    let after = of(&rig);
    assert_eq!(after[0], texts::NO_SUCH_DATE[0]);
    assert_eq!(before[1..], after[1..]);
    for no in all_no() {
        let mut rig = Rig::at(State::Setting);
        let asked = rig.asked();
        rig.answer(asked, Said::No(no));
        let picture = rig.pad.picture();
        // It may be a page without a box, or one without a clock.
        if picture.fields.is_empty() || of(&rig)[1] != before[1] {
            continue;
        }
        assert_ne!(of(&rig)[0], texts::NO_DATE, "{no:?}");
        assert_eq!(of(&rig)[1..], before[1..], "{no:?}");
    }
}

/// Of a long passphrase nobody sees how long it is, and of its letters nothing.
#[test]
fn a_long_passphrase_is_so_many_marks() {
    for state in [State::Secret, State::New, State::Again, State::LockedSecret] {
        let mut rig = Rig::at(state);
        for _ in 0..200 {
            rig.tap(BACK);
        }
        for typed in 1..=128 {
            rig.types("x");
            let picture = rig.pad.picture();
            let here = picture.fields.iter().find(|field| field.is_here).unwrap();
            assert_eq!(*here.shown, "*".repeat(typed.min(FIELD)));
        }
    }
}

/// **No key opens anything,** and none sends what wasn't asked for.
#[test]
fn no_key_opens_a_state() {
    let texts = ["", "a", " ", "\n", "\u{1b}", "é", "12", "several words"];
    let usages = [
        ENTER, 0x7_0058, TAB, ESCAPE, BACK, UP, DOWN, LETTER, 0x7_0045, 0,
    ];
    let held = [0, SHIFT].into_iter();
    let keys: Vec<_> = held.flat_map(|m| usages.map(|usage| (m, usage))).collect();
    for state in State::ALL {
        // A click opens and sends nothing either.
        for nth in 0..3 {
            let mut rig = Rig::at(state);
            let what = |rig: &Rig| {
                let login = rig.pad.who().map(|who| who.login);
                (login, rig.pad.is_locked(), rig.pad.is_open())
            };
            let before = what(&rig);
            rig.calls.clear();
            rig.choose(nth);
            assert_eq!(what(&rig), before, "{state:?}");
            assert!(rig.calls.iter().all(|c| matches!(c.what, What::Look)));
        }
        for (modifiers, usage) in keys.iter().copied() {
            for text in texts {
                for action in [Action::Down, Action::Repeat, Action::Up] {
                    let mut rig = Rig::at(state);
                    let had = rig.pad.who().map(|who| who.login);
                    let (is_locked, is_open) = (rig.pad.is_locked(), rig.pad.is_open());
                    let before = text_of(&rig.pad.picture());
                    rig.calls.clear();
                    rig.held(modifiers, usage, action, text);
                    let what = format!("{state:?} {modifiers} {usage:#x} {text:?} {action:?}");
                    assert_eq!(rig.pad.who().map(|who| who.login), had, "{what}");
                    assert_eq!(rig.pad.is_locked(), is_locked, "{what}");
                    assert_eq!(rig.pad.is_open(), is_open, "{what}");
                    let after = text_of(&rig.pad.picture());
                    // One field at most is sent, and only by Enter.
                    let sends = matches!(usage, ENTER | 0x7_0058)
                        && action == Action::Down
                        && matches!(state, State::Again | State::Date | State::LockedSecret);
                    let sent = rig.calls.iter().filter(|c| !matches!(c.what, What::Look));
                    assert_eq!(sent.count(), usize::from(sends), "{what}");
                    let takes = matches!(
                        state,
                        State::Name
                            | State::Secret
                            | State::New
                            | State::Again
                            | State::Date
                            | State::Floor
                            | State::LockedSecret
                            | State::LockedNew
                    );
                    if !takes || action == Action::Up {
                        assert_eq!(before, after, "{what}");
                    }
                }
            }
        }
    }
}

/// Every state with every answer. **The screen opens by a login that was asked
/// for, and by nothing else.** A login that isn't used is ended.
#[test]
fn only_the_answer_that_is_waited_for_opens() {
    for state in State::ALL {
        let now = Rig::at(state).now;
        for said in all_said(now) {
            for is_ours in [true, false] {
                let mut rig = Rig::at(state);
                let is_under_way = matches!(
                    state,
                    State::Checking | State::CheckingNew | State::Setting | State::LockedChecking
                );
                let number = match (is_ours, is_under_way) {
                    (true, true) => rig.asked(),
                    (true, false) => continue,
                    (false, _) => 1_000_000,
                };
                rig.calls.clear();
                let had = rig.pad.who().cloned();
                let opens = rig.answer(number, said.clone());
                let what = format!("{state:?} {said:?} {is_ours}");
                let ends: Vec<_> = rig
                    .calls
                    .iter()
                    .filter_map(|call| match call.what {
                        What::End { login } => Some(login),
                        _ => None,
                    })
                    .collect();
                text_of(&rig.pad.picture());
                let Said::Opened(o) = &said else {
                    let may = is_ours && state == State::Setting && said == Said::Done;
                    assert_eq!(opens.is_some(), may, "{what}");
                    if !may {
                        assert!(rig.pad.who() == had.as_ref(), "{what}");
                    }
                    continue;
                };
                let is_same = had.is_none() || o.person == [1; 32];
                // Without a date nobody begins a login by it, and everybody comes back.
                let lacks = o.no_date && had.is_none();
                let may = is_ours && state != State::Setting && is_same && !lacks;
                assert_eq!(opens.is_some(), may, "{what}");
                let is_held = is_ours && state != State::Setting && lacks && o.ask.is_some();
                assert_eq!(ends.contains(&o.login), !may && !is_held, "{what}");
                if may {
                    let who = rig.pad.who().unwrap();
                    assert_eq!((who.login, who.person), (o.login, o.person));
                    // The one before is over, after the new one was taken.
                    let old: Vec<_> = had.iter().map(|who| who.login).collect();
                    assert_eq!(ends, old, "{what}");
                    let keep = |c: &aspis_login::pad::Call| matches!(c.what, What::Keep { login } if login == o.login);
                    assert_eq!(rig.calls.iter().position(keep), Some(0), "{what}");
                } else {
                    assert!(rig.pad.who() == had.as_ref(), "{what}");
                }
            }
        }
    }
}

/// F12 wipes what was typed and makes the answer nobody's, whenever it comes.
#[test]
fn f12_begins_again_from_every_state() {
    for state in State::ALL {
        if state == State::Windows {
            // It leads to the choices, which aren't the pad's.
            continue;
        }
        let mut rig = Rig::at(state);
        let asked = matches!(
            state,
            State::Checking | State::CheckingNew | State::LockedChecking
        )
        .then(|| rig.asked());
        rig.press();
        assert!(rig.pad.is_open());
        assert!(!rig.pad.has_typed(), "{state:?}");
        if let Some(asked) = asked {
            assert!(!rig.pad.waits_for(asked));
            assert_eq!(rig.answer(asked, says(opened(50, 1))), None);
            let end = |c: &aspis_login::pad::Call| matches!(c.what, What::End { login: 50 });
            assert!(rig.calls.iter().any(end));
        }
        if matches!(state, State::Date | State::Setting | State::Floor) {
            let end = |c: &aspis_login::pad::Call| matches!(c.what, What::End { login: 9 });
            assert!(rig.calls.iter().any(end), "{state:?}");
        }
    }
}

/// What wasn't sent when F12 came isn't sent afterwards.
#[test]
fn a_request_that_still_waits_is_taken_back() {
    let mut rig = Rig::at(State::LockedSecret);
    rig.pad.key(
        rig.now,
        &aspis_login::pad::Key {
            usage: ENTER,
            action: Action::Down,
            modifiers: 0,
            text: "",
        },
    );
    rig.pad.press(rig.now);
    rig.calls.clear();
    rig.takes();
    assert!(rig.calls.iter().all(|c| matches!(c.what, What::Look)));
}

/// A wrong name, a wrong passphrase and a wrong code are told alike, and somebody
/// else's login on a locked screen is told as a wrong passphrase is.
#[test]
fn wrong_is_wrong() {
    let picture = |state, said| {
        let mut rig = Rig::at(state);
        let asked = rig.asked();
        assert_eq!(rig.answer(asked, said), None);
        text_of(&rig.pad.picture())
    };
    let wrong = || Said::No(No::Wrong(0));
    assert_eq!(
        picture(State::Checking, wrong()),
        picture(State::CheckingNew, wrong())
    );
    assert_eq!(
        picture(State::LockedChecking, wrong()),
        picture(State::LockedChecking, says(opened(8, 2)))
    );
}

/// The next try has to wait, and nothing that is typed meanwhile counts.
#[test]
fn a_wait_counts_down() {
    let mut rig = Rig::at(State::Counts);
    for left in (1..=20).rev() {
        let text = text_of(&rig.pad.picture());
        assert!(text.contains(&texts::next_try(left)), "{left}: {text}");
        rig.types("x");
        assert!(!rig.pad.has_typed());
        assert_eq!(rig.pad.next(), Some(rig.now + SECOND));
        rig.wait(SECOND - 1);
        assert_eq!(text_of(&rig.pad.picture()), text);
        rig.wait(1);
    }
    assert!(text_of(&rig.pad.picture()).contains(texts::NAME));
    rig.types("x");
    assert!(rig.pad.has_typed());
}

/// The pad asks by itself whether the provider is ready, and only while there is
/// nothing to lose.
#[test]
fn it_looks_until_the_provider_is_ready() {
    let mut rig = Rig::at(State::NotNow);
    for _ in 0..5 {
        assert!(rig.calls.is_empty());
        rig.wait(LOOK_AGAIN - 1);
        assert!(rig.calls.is_empty());
        rig.wait(1);
        rig.looks(No::NotNow(WaitsFor::TREE));
        let text = text_of(&rig.pad.picture());
        assert!(text.contains(texts::waits(WaitsFor::TREE)[0]));
    }
    rig.wait(LOOK_AGAIN);
    rig.looks(No::Ended(Ending::UNKNOWN));
    rig.wait(100 * SECOND);
    assert!(rig.calls.is_empty());
    assert_eq!(rig.pad.next(), None);
}

/// No field on a node that was restored, also if that shows late.
#[test]
fn a_restored_node_takes_nothing() {
    for state in [
        State::Name,
        State::Secret,
        State::Again,
        State::LockedSecret,
    ] {
        let mut rig = Rig::at(state);
        rig.press();
        rig.types("x");
        rig.looks(No::Restored);
        assert!(!rig.pad.has_typed());
        let picture = rig.pad.picture();
        assert!(picture.fields.is_empty());
        assert!(text_of(&picture).starts_with(texts::RESTORED));
        rig.types(PHRASE);
        rig.tap(ENTER);
        assert!(!rig.pad.has_typed() && rig.calls.is_empty());
    }
}

/// What has the form of a code is one, however it is written, and no new
/// passphrase may have it.
#[test]
fn a_code_leads_to_a_new_passphrase() {
    let codes = [
        CODE.to_owned(),
        CODE.to_uppercase().replace('-', " "),
        CODE.replace('-', ""),
    ];
    for code in codes {
        let mut rig = Rig::at(State::Secret);
        rig.types(&code);
        rig.tap(ENTER);
        assert!(text_of(&rig.pad.picture()).starts_with(texts::NEW_ONE));
        // Not a code again.
        rig.types(CODE);
        rig.tap(ENTER);
        let text = text_of(&rig.pad.picture());
        assert!(text.contains(texts::LIKE_A_CODE[0]), "{text}");
        // Nor a weak one, which is said before anything is sent.
        rig.types("short");
        rig.tap(ENTER);
        rig.types("aaaaaaaaaaaaaaaaaaaaaaaa");
        rig.tap(ENTER);
        assert!(rig.calls.iter().all(|c| matches!(c.what, What::Look)));
        // The second one has to be the same.
        rig.types(NEW);
        rig.tap(ENTER);
        rig.types(&NEW[1..]);
        rig.tap(ENTER);
        let text = text_of(&rig.pad.picture());
        assert!(text.contains(texts::NOT_THE_SAME[0]), "{text}");
        for _ in 0..2 {
            rig.types(NEW);
            rig.tap(ENTER);
        }
        let first = rig.calls.pop().unwrap();
        let What::First { name, code, phrase } = first.what else {
            panic!("{first:?}");
        };
        assert_eq!(&*name, NAME);
        let code = std::str::from_utf8(code.as_bytes().unwrap()).unwrap();
        assert!(aspis_ceremony::code::Code::read(code.as_bytes()).is_some());
        assert_eq!(phrase.as_bytes().unwrap(), NEW.as_bytes());
        assert!(!rig.pad.has_typed());
    }
}

/// One that nobody can have costs no try.
#[test]
fn what_is_no_passphrase_is_not_sent() {
    for typed in ["short".to_owned(), "x".repeat(129)] {
        let mut rig = Rig::at(State::Secret);
        rig.types(&typed);
        rig.tap(ENTER);
        assert!(rig.calls.is_empty());
        assert!(text_of(&rig.pad.picture()).contains(texts::NOT_SENT[0]));
    }
}

/// Escape and Backspace, and the longest name.
#[test]
fn the_fields_can_be_corrected() {
    let mut rig = Rig::at(State::Name);
    rig.types("adax");
    rig.tap(BACK);
    rig.tap(ENTER);
    rig.types("x");
    rig.tap(ESCAPE);
    assert!(!rig.pad.has_typed());
    let long = "n".repeat(63);
    rig.types(&long);
    rig.types("n");
    let text = text_of(&rig.pad.picture());
    assert!(text.contains(texts::NAME_TOO_LONG[0]));
    rig.tap(TAB);
    rig.types(PHRASE);
    rig.tap(ENTER);
    let What::LogIn { name, phrase } = rig.calls.pop().unwrap().what else {
        panic!("no login");
    };
    assert_eq!(*name, *long);
    assert_eq!(phrase.as_bytes().unwrap(), PHRASE.as_bytes());
}

/// The machine's clock goes on while the pad asks, and Enter alone says that it
/// is right.
#[test]
fn an_administrator_confirms_the_clock() {
    let mut rig = Rig::at(State::Date);
    assert!(text_of(&rig.pad.picture()).contains("2026-12-24 12:00 UTC"));
    let began = rig.now;
    assert_eq!(rig.pad.next(), Some(began + 60 * SECOND));
    rig.wait(60 * SECOND);
    assert!(text_of(&rig.pad.picture()).contains("2026-12-24 12:01 UTC"));
    rig.types("tomorrow");
    rig.tap(ENTER);
    assert!(text_of(&rig.pad.picture()).contains(texts::NO_SUCH_DATE[0]));
    rig.tap(ESCAPE);
    rig.tap(ENTER);
    let call = rig.calls.pop().unwrap();
    let What::Confirm {
        login: 9,
        time: DATE,
        at,
        go_back: false,
    } = call.what
    else {
        panic!("{call:?}");
    };
    assert_eq!(at, began);
    let opens = rig.answer(call.number, Said::Done);
    assert_eq!(opens, Some(Opens::Begins(vec![])));
}

/// **The date goes back only after a second question, whose first answer is
/// no.**
#[test]
fn the_first_enter_never_sets_the_date_back() {
    let mut rig = Rig::at(State::Floor);
    rig.tap(ENTER);
    assert!(rig.calls.iter().all(|c| matches!(c.what, What::Look)));
    let text = text_of(&rig.pad.picture());
    assert!(text.starts_with(texts::DATE) && text.contains(texts::NO_DATE));

    let mut rig = Rig::at(State::Floor);
    rig.tap(DOWN);
    // One that is still held doesn't count.
    rig.key(ENTER, Action::Repeat, "");
    assert!(rig.calls.is_empty());
    rig.tap(ENTER);
    let call = rig.calls.pop().unwrap();
    assert!(matches!(
        call.what,
        What::Confirm {
            login: 9,
            go_back: true,
            ..
        }
    ));
    // The next question begins with no again.
    rig.answer(call.number, Said::No(No::BeforeFloor(DATE)));
    rig.tap(ENTER);
    let text = text_of(&rig.pad.picture());
    assert!(text.starts_with(texts::DATE) && text.contains(texts::NO_DATE));
}

/// A person without the right to say the date can't log in. **Whoever comes back to
/// their screen gets it, an administrator too,** who is asked for no date there and
/// is told how to set one.
#[test]
fn without_a_date_only_an_administrator_logs_in() {
    let undated = || {
        says(Opened {
            no_date: true,
            ..opened(8, 1)
        })
    };
    let mut rig = Rig::at(State::Checking);
    let asked = rig.asked();
    assert_eq!(rig.answer(asked, undated()), None);
    assert!(text_of(&rig.pad.picture()).contains(texts::NEEDS_A_DATE[0]));
    let mut rig = Rig::at(State::LockedChecking);
    let asked = rig.asked();
    assert_eq!(
        rig.answer(asked, undated()),
        Some(Opens::Unlocks(Vec::new()))
    );
    for time in [Some(DATE), None] {
        let mut rig = Rig::at(State::LockedChecking);
        let asked = rig.asked();
        let clock = Clock { time, at: rig.now };
        let said = says(Opened {
            ask: Some(clock),
            ..asks(8, 1, rig.now)
        });
        let told = Vec::from([texts::UNDATED.to_owned()]);
        assert_eq!(rig.answer(asked, said), Some(Opens::Unlocks(told)));
    }
}

/// A screen that was open when the node was restored says whose it is, and what
/// becomes of the windows. Nothing there takes a key.
#[test]
fn a_locked_screen_on_a_restored_node_says_whose_it_is() {
    let mut rig = Rig::at(State::LockedRestored);
    for _ in 0..2 {
        let text = text_of(&rig.pad.picture());
        assert!(text.starts_with(texts::RESTORED), "{text}");
        assert!(text.contains("ada was logged in."), "{text}");
        assert!(text.contains(texts::RESTORED_WINDOWS), "{text}");
        rig.press();
        rig.types("x");
        assert!(!rig.pad.has_typed());
    }
    // Before a login there is nobody to name.
    let rig = Rig::at(State::Restored);
    assert!(!text_of(&rig.pad.picture()).contains("was logged in"));
}

/// The lock says why, and what is true of the login.
#[test]
fn a_lock_says_why() {
    let overs = [
        Over::Gone,
        Over::TooOld,
        Over::Replaced,
        Over::Restored,
        Over::NoToken,
    ];
    let overs = overs.map(Why::Over);
    for why in [Why::ByHand, Why::Idle, Why::Display]
        .into_iter()
        .chain(overs)
    {
        let mut rig = Rig::windows();
        rig.pad.lock(rig.now, why);
        let text = text_of(&rig.pad.picture());
        assert!(text.contains(texts::why(why)[0]), "{text}");
        let is_over = matches!(why, Why::Over(_));
        assert_eq!(text.contains("ada was logged in."), is_over);
        assert_eq!(text.contains("ada is logged in."), !is_over);
        // One by hand on top changes nothing.
        rig.pad.lock(rig.now, Why::ByHand);
        assert_eq!(text_of(&rig.pad.picture()), text);
    }
    // The login ends while the screen is locked already.
    let mut rig = Rig::at(State::Locked);
    assert!(!rig.pad.is_over(8, Over::Gone));
    assert!(rig.pad.is_over(7, Over::Gone));
    rig.pad.lock(rig.now, Why::Over(Over::Gone));
    assert!(text_of(&rig.pad.picture()).contains("ada was logged in."));
}

/// A dm that isn't the first one says what is gone, before and after F12 and a
/// wrong try, until somebody has logged in. Then nobody has to know any more.
#[test]
fn a_new_dm_says_what_is_gone() {
    let says = |rig: &Rig| text_of(&rig.pad.picture()).contains(texts::LOST[0]);
    let mut rig = Rig::new();
    assert!(!says(&rig));
    rig.pad.has_started_again();
    assert!(says(&rig));
    let text = text_of(&rig.pad.picture());
    assert!(text.contains(texts::LOST[1]) && text.contains(texts::PRESS_TO_LOG_IN));
    // It is whole, and stands where the other two texts were.
    assert!(text.ends_with(&texts::LOST.join("\n")), "{text}");
    assert!(!text.contains(texts::DISKS[0]) && !text.contains(texts::TRIAL));
    // A wrong try leaves it there, and a login doesn't.
    let mut rig = Rig::at(State::Checking);
    rig.pad.has_started_again();
    let asked = rig.asked();
    assert_eq!(rig.answer(asked, Said::No(No::Wrong(0))), None);
    assert!(says(&rig));
    let mut rig = Rig::at(State::Checking);
    rig.pad.has_started_again();
    let asked = rig.asked();
    assert!(rig.answer(asked, crate::says(opened(7, 1))).is_some());
    rig.pad.log_out(rig.now);
    assert!(!says(&rig));
}

#[test]
fn a_logout_ends_the_login_and_leaves_nobody() {
    for state in [State::Windows, State::Locked, State::LockedSecret] {
        let mut rig = Rig::at(state);
        rig.pad.log_out(rig.now);
        rig.takes();
        assert!(rig.pad.who().is_none() && !rig.pad.is_locked() && !rig.pad.is_open());
        let end = |c: &aspis_login::pad::Call| matches!(c.what, What::End { login: 7 });
        assert!(rig.calls.iter().any(end));
        assert!(text_of(&rig.pad.picture()).starts_with(texts::PRESS_TO_LOG_IN));
    }
}
