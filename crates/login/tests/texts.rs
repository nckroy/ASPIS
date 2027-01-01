// SPDX-FileCopyrightText: 2026-2027 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The sentences: that each fits, that the guide and the pad say the same, and
//! that every error of the interface has its place.

mod common;

use std::collections::BTreeSet;

use aspis_interfaces::aspis::login::v1::{
    errors::{Error, detail as own},
    types::{Clock, Ending, WaitsFor, Weakness, u1::Date},
};
use aspis_login::{
    client::no,
    said::{Maker, NewCode, No, Opened, Over, Said},
    taste::COLUMNS,
    texts::{self, Why},
};
use common::*;
use idl_rt::{
    error::{CallError, Disposition, ErrorKind, Outcome},
    view::Unknown,
};

const IDL: &str = include_str!("../../../interfaces/aspis/login/v1.idl");

/// Every string of `texts.rs` is printable ASCII and fits a row.
#[test]
fn each_sentence_fits_a_row() {
    let source = include_str!("../src/texts.rs");
    // What comes last is said in a window, which is wider.
    let (on_pad, in_window) = source
        .split_once("// ---- The first pad after a login")
        .unwrap();
    let on_pad = on_pad.lines().map(|line| (line, COLUMNS));
    let in_window = in_window.lines().map(|line| (line, 64));
    let mut seen = 0;
    for (line, most) in on_pad.chain(in_window) {
        let line = line.trim();
        if line.starts_with("//") {
            continue;
        }
        for text in line.split('"').skip(1).step_by(2) {
            seen += 1;
            assert!(text.chars().all(|c| (' '..='~').contains(&c)), "{text:?}");
            // `{name}` and such are held to it below.
            assert!(text.len() <= most, "{} is {}", text, text.len());
        }
    }
    assert!(seen > 90, "{seen}");
}

/// Those with something in them, with the longest that there can be.
#[test]
fn what_is_filled_in_fits_too() {
    let name = "n".repeat(63);
    let opened = Opened {
        wrong_tries: u32::MAX,
        new_code: Some(NewCode {
            by: Some(Maker {
                name: Some(name.clone()),
            }),
            made: Some(253_402_300_799),
        }),
        ..opened(1, 1)
    };
    let whose = texts::whose(&name, texts::Why::Over(Over::Gone));
    let alone = [
        texts::next_try(u64::from(u32::MAX)),
        whose,
        texts::before_build(253_402_300_799),
        format!("  {} UTC", texts::date(i64::MAX)),
    ];
    for text in alone {
        assert!(text.chars().count() <= COLUMNS, "{text}");
    }
    // These are in a pad, which breaks its lines.
    let notices = texts::notices(&opened);
    assert_eq!(notices.len(), 3);
    assert_eq!(texts::date(253_402_300_799), "9999-12-31 23:59");
}

/// **A name that is too long says so,** in the sentences, in the bar and on the lock.
#[test]
fn a_long_name_ends_with_a_mark() {
    let whose = |name: &str| texts::whose(name, Why::Idle);
    let shown = |name: &str| {
        let mut rig = Rig::at(State::Checking);
        let asked = rig.asked();
        let name = name.to_string();
        let opened = Opened {
            name,
            ..opened(7, 1)
        };
        rig.answer(asked, says(opened));
        rig.pad.who().unwrap().name().to_string()
    };
    for long in 1..=63 {
        // Two names that only their last letter tells apart.
        let one = "n".repeat(long);
        let other = format!("{}m", "n".repeat(long - 1));
        for name in [&one, &other] {
            let (row, all) = (whose(name), shown(name));
            assert_eq!(row == format!("{name} is logged in."), long <= 43);
            assert_eq!(row.contains("… is logged in."), long > 43, "{row}");
            assert!(row.chars().count() <= COLUMNS, "{row}");
            assert_eq!(all == **name, long <= 48);
            assert_eq!(all.ends_with('…'), long > 48, "{all}");
            assert!(all.chars().count() <= 48, "{all}");
            // The sentence is made of what the pad keeps.
            assert_eq!(whose(&all), row);
        }
    }
    // Letters of several octets are never cut in two.
    let wide = "é".repeat(31);
    assert_eq!(whose(&wide), format!("{}… is logged in.", "é".repeat(21)));
}

/// The person hears of wrong tries and of whoever made a code.
#[test]
fn notices_say_what_happened() {
    let of = |wrong_tries, new_code| {
        texts::notices(&Opened {
            wrong_tries,
            new_code,
            ..opened(1, 1)
        })
        .join("|")
    };
    assert_eq!(of(0, None), "");
    assert!(of(1, None).starts_with("There was 1 wrong try with"));
    assert!(of(7, None).starts_with("There were 7 wrong tries with"));
    let code = |by, made| Some(NewCode { by, made });
    assert!(of(0, code(None, None)).starts_with("The realm's setup made your one-time code."));
    let eve = Maker {
        name: Some("eve".into()),
    };
    assert!(
        of(0, code(Some(eve), Some(DATE)))
            .starts_with("eve made your one-time code on 2026-12-24 12:00 UTC.")
    );
    assert!(of(0, code(Some(Maker { name: None }), None)).starts_with("Somebody who is gone"));
}

/// Every picture that somebody can get to see: of each state, after each answer, for
/// each reason to lock, and after what can't be typed.
fn pictures() -> Vec<String> {
    let mut all = Vec::new();
    let mut sees = |rig: &Rig| all.push(text_of(&rig.pad.picture()));
    for state in State::ALL {
        sees(&Rig::at(state));
        let mut rig = Rig::at(state);
        if state != State::Windows {
            rig.press();
            sees(&rig);
        }
    }
    for no in all_no() {
        for state in [State::Checking, State::CheckingNew, State::Setting] {
            let mut rig = Rig::at(state);
            let asked = rig.asked();
            rig.answer(asked, Said::No(no));
            sees(&rig);
        }
        let mut rig = Rig::new();
        rig.looks(no);
        sees(&rig);
    }
    let mut rig = Rig::at(State::Checking);
    let asked = rig.asked();
    rig.answer(
        asked,
        says(Opened {
            no_date: true,
            ..opened(8, 1)
        }),
    );
    sees(&rig);
    for why in [Why::ByHand, Why::Idle, Why::Display] {
        let mut rig = Rig::windows();
        rig.pad.lock(rig.now, why);
        sees(&rig);
    }
    // As the program has it: the pad hears of the end first.
    for over in OVERS {
        let mut rig = Rig::windows();
        assert!(rig.pad.is_over(7, over));
        rig.pad.lock(rig.now, Why::Over(over));
        sees(&rig);
    }
    let longest = "n".repeat(63);
    for (state, typed, enters) in [
        (State::Secret, "\u{e9}", false),
        (State::Name, &*longest, false),
        (State::Secret, "short", true),
        (State::New, CODE, true),
        (State::Again, "x", true),
    ] {
        let mut rig = Rig::at(state);
        rig.types(typed);
        if enters {
            rig.tap(ENTER);
        } else {
            rig.types("\u{e9}");
        }
        sees(&rig);
    }
    let mut rig = Rig::at(State::Name);
    rig.tap(TAB);
    rig.types(PHRASE);
    rig.tap(ENTER);
    sees(&rig);
    let mut rig = Rig::at(State::New);
    rig.tap(TAB);
    rig.types(NEW);
    rig.tap(ENTER);
    sees(&rig);
    all
}

const OVERS: [Over; 5] = [
    Over::Gone,
    Over::TooOld,
    Over::Replaced,
    Over::Restored,
    Over::NoToken,
];

/// Everything with which the pad can turn somebody away, hold them up or say why the
/// screen is locked, each as one text. **What is in no picture isn't among them.**
fn quoted() -> BTreeSet<String> {
    let waits = [
        WaitsFor::START,
        WaitsFor::STORAGE,
        WaitsFor::TREE,
        WaitsFor::KEYS,
        WaitsFor::RANDOM,
        WaitsFor::TIME,
        WaitsFor::MEMORY,
        WaitsFor::LOGINS,
        WaitsFor(99),
    ];
    let weak = [
        Weakness::TOO_SHORT,
        Weakness::TOO_LONG,
        Weakness::CHARACTER,
        Weakness::FEW_DIFFERENT,
        Weakness::LISTED,
        Weakness(99),
    ];
    let mut whys = vec![Why::ByHand, Why::Idle, Why::Display];
    whys.extend(OVERS.map(Why::Over));
    let rows = [
        texts::WRONG,
        texts::NOT_CHECKED,
        texts::SUSPENDED,
        texts::CODE_USED,
        texts::CODE_ENDED,
        texts::UNFINISHED,
        texts::UNFINISHED_NEW,
        texts::NO_ANSWER,
        texts::NO_ANSWER_NEW,
        texts::STOPPED_NEW,
        texts::NO_MEMORY,
        texts::NEEDS_A_DATE,
        texts::NOT_ADMINISTRATOR,
        texts::MOMENT,
        texts::AWAY,
        texts::NOT_TYPED,
        texts::NAME_TOO_LONG,
        texts::NOT_SENT,
        texts::NOT_THE_SAME,
        texts::EMPTY_BOX,
        texts::NO_NAME,
        texts::LIKE_A_CODE,
    ];
    let rows = rows.into_iter().chain(waits.map(texts::waits));
    let rows = rows
        .chain(weak.map(texts::weak))
        .chain(whys.into_iter().map(texts::why));
    let pictures = pictures();
    let is_seen = |rows: &texts::Rows| {
        let has = |picture: &String| rows.iter().all(|row| picture.contains(row));
        pictures.iter().any(has)
    };
    let (seen, unseen): (Vec<_>, Vec<_>) = rows.partition(is_seen);
    // The first needs a node without memory. The page of a restored node says more
    // than the second, and is there instead.
    let restored = texts::why(Why::Over(Over::Restored));
    assert_eq!(unseen, [texts::NO_MEMORY, restored]);
    let seen = seen.into_iter().chain([texts::NO_MEMORY]);
    let mut all: BTreeSet<String> = seen.map(|rows| rows.join(" ")).collect();
    all.insert(texts::next_try(20));
    all
}

/// The guide's tables of what the pad says have each of these sentences to the
/// letter, and no other. What it quotes elsewhere is the pad's too.
#[test]
fn the_guide_quotes_the_pad() {
    let guide = include_str!("../../../docs/guide/using-aspis.md");
    let mut found = BTreeSet::new();
    let mut lines = guide.lines();
    while let Some(line) = lines.next() {
        if line != "| The pad says | What it means |" {
            continue;
        }
        assert_eq!(lines.next(), Some("|---|---|"));
        for row in lines.by_ref().take_while(|l| l.starts_with('|')) {
            let said = row.split(" | ").next().unwrap();
            let said = said.trim_start_matches("| ").trim_end_matches(" |");
            assert!(found.insert(said.to_string()), "twice: {said}");
        }
    }
    let quoted = quoted();
    let missing: Vec<_> = quoted.difference(&found).collect();
    let made_up: Vec<_> = found.difference(&quoted).collect();
    assert!(missing.is_empty(), "the guide lacks {missing:#?}");
    assert!(made_up.is_empty(), "the pad never says {made_up:#?}");

    for text in [
        texts::PRESS_TO_LOG_IN,
        texts::PRESS_TO_OPEN,
        texts::CHECKING,
        texts::GOES_ON,
        texts::TYPED_IS_GONE,
        texts::RESTORED,
        texts::RESTORED_WINDOWS,
        texts::UNDATED,
        aspis_dm::person::REAL,
        texts::BACK,
        texts::TRIAL,
        &texts::LOST.join(" "),
    ] {
        assert!(guide.contains(&format!("\"{text}\"")), "{text}");
    }
    assert!(guide.contains(&format!("`{}`", texts::FORM)));
    assert!(texts::NOT_BACK.starts_with("No,"));
    assert!(texts::RESTORED_SAYS.contains(&"This pad takes no passphrase. Don't type one."));
    assert!(guide.contains("If the pad says that your code was already used"));
    assert!(guide.contains("a line to type in"));
    assert!(guide.contains("twice as long each time, up to 5 minutes"));
    let minutes = aspis_login::taste::LOCKS_AFTER / 60_000_000_000;
    assert!(guide.contains(&format!("By itself after {minutes} minutes")));
    let idle = texts::why(Why::Idle).concat();
    assert!(idle.contains(&format!("{minutes} minutes")));
}

fn u() -> Unknown<'static> {
    Unknown::default()
}

const AT: Date = Date {
    seconds: 5,
    nanos: 0,
};

/// One value for each error of the interface, and what the pad takes it for.
fn each() -> Vec<(Error<'static>, No)> {
    let clock = Clock {
        time: Some(AT),
        at: 3,
    };
    let seen = aspis_login::said::Clock {
        time: Some(5),
        at: 3,
    };
    vec![
        (
            Error::NotNow(own::NotNow {
                waits_for: WaitsFor::TREE,
                unknown_: u(),
            }),
            No::NotNow(WaitsFor::TREE),
        ),
        (
            Error::Wrong(own::Wrong {
                wait_s: 4,
                unknown_: u(),
            }),
            No::Wrong(4),
        ),
        (
            Error::Wait(own::Wait {
                wait_s: 6,
                unknown_: u(),
            }),
            No::Wait(6),
        ),
        (
            Error::Suspended(own::Suspended { unknown_: u() }),
            No::Suspended,
        ),
        (
            Error::Restored(own::Restored { unknown_: u() }),
            No::Restored,
        ),
        (
            Error::BadPassphrase(own::BadPassphrase {
                why: Weakness::LISTED,
                unknown_: u(),
            }),
            No::BadPassphrase(Weakness::LISTED),
        ),
        (
            Error::CodeUsed(own::CodeUsed { unknown_: u() }),
            No::CodeUsed,
        ),
        (
            Error::CodeEnded(own::CodeEnded { unknown_: u() }),
            No::CodeEnded,
        ),
        (
            Error::Ended(own::Ended {
                why: Ending::PERSON,
                unknown_: u(),
            }),
            No::Ended(Ending::PERSON),
        ),
        (Error::NoDate(own::NoDate { unknown_: u() }), No::NoDate),
        (
            Error::NotAdministrator(own::NotAdministrator { unknown_: u() }),
            No::NotAdministrator,
        ),
        (
            Error::BeforeBuild(own::BeforeBuild {
                build: AT,
                unknown_: u(),
            }),
            No::BeforeBuild(5),
        ),
        (
            Error::BeforeFloor(own::BeforeFloor {
                floor: AT,
                unknown_: u(),
            }),
            No::BeforeFloor(5),
        ),
        (
            Error::ClockMoved(own::ClockMoved {
                clock,
                unknown_: u(),
            }),
            No::ClockMoved(seen),
        ),
        (
            Error::BadScopes(own::BadScopes { unknown_: u() }),
            No::BadScopes,
        ),
        (Error::BadKey(own::BadKey { unknown_: u() }), No::BadKey),
        (
            Error::NotAProgram(own::NotAProgram { unknown_: u() }),
            No::NotAProgram,
        ),
        (
            Error::Unfinished(own::Unfinished { unknown_: u() }),
            No::Unfinished,
        ),
    ]
}

/// The name of a value, as the interface writes it.
fn name_of(value: &impl std::fmt::Debug) -> String {
    let text = format!("{value:?}");
    let word = text.split(['(', ' ', '{']).next().unwrap();
    let mut name = String::new();
    for c in word.chars() {
        if c.is_uppercase() && !name.is_empty() {
            name.push('_');
        }
        name.extend(c.to_lowercase());
    }
    name
}

/// **An error that the interface gets has to come here too,** or this fails. By
/// itself it would be one that nobody knows, which opens nothing either.
#[test]
fn every_error_of_the_interface_has_its_own_place() {
    let declared: Vec<_> = IDL
        .lines()
        .filter_map(|line| line.trim().strip_prefix("error "))
        .map(|rest| rest.split_once(" = ").unwrap().0.to_owned())
        .collect();
    let here: Vec<_> = each().iter().map(|(error, _)| name_of(error)).collect();
    assert_eq!(declared, here);
    for (error, want) in each() {
        let name = name_of(&error);
        assert_eq!(name_of(&want), name);
        for outcome in [Outcome::Refused, Outcome::Failed, Outcome::Indeterminate] {
            let e = CallError {
                outcome,
                disposition: Disposition::default(),
                kind: ErrorKind::App(error.clone()),
                raw: None,
                sent: None,
            };
            assert_eq!(no(&e), want);
        }
    }
}

/// The errors that a method declares.
fn declared(method: &str) -> Vec<String> {
    let (_, rest) = IDL.split_once(&format!(" {method}(")).unwrap();
    let (text, _) = rest.split_once(';').unwrap();
    let (_, errors) = text.split_once("error(").unwrap();
    let names = errors.trim_end_matches(')').split(',').map(str::trim);
    names.filter(|n| !n.is_empty()).map(String::from).collect()
}

/// Each error that a method declares gets a sentence of its own, and not that of
/// an answer that makes no sense.
#[test]
fn each_method_s_errors_are_told_apart() {
    let calls = [
        ("log_in", State::Checking),
        ("first_passphrase", State::CheckingNew),
        ("confirm_time", State::Setting),
    ];
    for (method, state) in calls {
        let says = |no: No| {
            let mut rig = Rig::at(state);
            let asked = rig.asked();
            assert_eq!(rig.answer(asked, Said::No(no)), None);
            text_of(&rig.pad.picture())
        };
        let odd = says(No::Odd);
        let names = declared(method);
        assert!(names.len() > 5, "{names:?}");
        for name in &names {
            // The login itself is over, and there is nothing more to say of it.
            if (method, &**name) == ("confirm_time", "ended") {
                continue;
            }
            let all = each();
            let (_, no) = all.iter().find(|(e, _)| name_of(e) == *name).unwrap();
            assert_ne!(says(*no), odd, "{method}: {name}");
        }
        // And one that it doesn't declare opens nothing: `only_the_answer_...`
        // in `pad.rs` has them all.
    }
}

/// Why a login is over, by what an answer says.
#[test]
fn what_ends_a_login() {
    let of = |no| Over::of(&no);
    assert_eq!(of(No::Ended(Ending::UNKNOWN)), Some(Over::Gone));
    assert_eq!(of(No::Ended(Ending::TOO_OLD)), Some(Over::TooOld));
    assert_eq!(of(No::Ended(Ending::PERSON)), Some(Over::Person));
    assert_eq!(of(No::Ended(Ending::REPLACED)), Some(Over::Replaced));
    assert_eq!(of(No::Ended(Ending(200))), Some(Over::Gone));
    for no in all_no() {
        let ends = matches!(no, No::Ended(_) | No::Gone | No::Restored);
        assert_eq!(of(no).is_some(), ends, "{no:?}");
    }
}
