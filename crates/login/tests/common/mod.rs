// SPDX-FileCopyrightText: 2026-2027 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A pad with a person before it, and all the states and answers that there are.

// Each test binary uses a part of it.
#![allow(dead_code)]

use aspis_input::usage::keys;
use aspis_interfaces::aspis::login::v1::types::{Ending, WaitsFor, Weakness};
use aspis_login::{
    pad::{Action, Call, Key, Opens, Pad, What},
    picture::Picture,
    said::{Clock, Maker, NewCode, No, Opened, Over, Said},
    taste::{COLUMNS, LINES, number},
    texts::Why,
};

pub const SECOND: u64 = 1_000_000_000;
/// 2026-12-24, 12:00.
pub const DATE: i64 = 1_798_113_600;

pub const NAME: &str = "ada";
pub const PHRASE: &str = "seven quiet otters read";
pub const CODE: &str = "c0de-0f7e-57c0-de0f-7e57-c0de-0f7e-0001";
pub const NEW: &str = "a candle by the slow river";
/// What nobody may find in a picture.
pub const SECRETS: [&str; 3] = [PHRASE, CODE, NEW];

pub const ENTER: u32 = number(keys::ENTER);
pub const TAB: u32 = number(keys::TAB);
pub const ESCAPE: u32 = number(keys::ESCAPE);
pub const BACK: u32 = number(keys::BACKSPACE);
pub const UP: u32 = number(keys::UP);
pub const DOWN: u32 = number(keys::DOWN);
/// What is held beside a key.
pub const SHIFT: u8 = aspis_pad::taste::SHIFT;
pub const CONTROL: u8 = aspis_pad::taste::CONTROL;
pub const ALT: u8 = aspis_pad::taste::ALT;
pub const META: u8 = aspis_pad::taste::META;
/// A key that types letters here, whichever.
pub const LETTER: u32 = 0x7_0004;

pub fn opened(login: u64, person: u8) -> Opened {
    Opened {
        login,
        person: [person; 32],
        name: String::from(if person == 1 { NAME } else { "ben" }),
        wrong_tries: 0,
        new_code: None,
        no_date: false,
        ask: None,
    }
}

/// An administrator's, on a node without a date.
pub fn asks(login: u64, person: u8, now: u64) -> Opened {
    Opened {
        no_date: true,
        ask: Some(Clock {
            time: Some(DATE),
            at: now,
        }),
        ..opened(login, person)
    }
}

pub fn says(opened: Opened) -> Said {
    Said::Opened(Box::new(opened))
}

/// Every refusal, each value that one may have, and one that nobody knows.
pub fn all_no() -> Vec<No> {
    let mut all = vec![
        No::Wrong(0),
        No::Wrong(1),
        No::Wrong(300),
        No::Wrong(u32::MAX),
        No::Wait(5),
        No::Suspended,
        No::Restored,
        No::CodeUsed,
        No::CodeEnded,
        No::NoDate,
        No::NotAdministrator,
        No::BeforeBuild(DATE),
        No::BeforeFloor(DATE + 86_400),
        No::BeforeFloor(i64::MIN),
        No::ClockMoved(Clock {
            time: Some(DATE),
            at: 0,
        }),
        No::ClockMoved(Clock { time: None, at: 0 }),
        No::BadScopes,
        No::BadKey,
        No::NotAProgram,
        No::Unfinished,
        No::Gone,
        No::Late,
        No::Lost,
        No::Odd,
    ];
    let to = |n: u8| (0..=n + 1).chain([255]);
    all.extend(to(WaitsFor::LOGINS.0).map(|n| No::NotNow(WaitsFor(n))));
    all.extend(to(Weakness::LISTED.0).map(|n| No::BadPassphrase(Weakness(n))));
    all.extend(to(Ending::REPLACED.0).map(|n| No::Ended(Ending(n))));
    all
}

/// Every answer: each kind of login, by the same person and by another one, and
/// everything else.
pub fn all_said(now: u64) -> Vec<Said> {
    let mut all = vec![Said::Done];
    for person in [1, 2] {
        let plain = || opened(77, person);
        all.push(says(plain()));
        all.push(says(asks(77, person, now)));
        all.push(says(Opened {
            no_date: true,
            ..plain()
        }));
        all.push(says(Opened {
            no_date: true,
            ask: Some(Clock {
                time: None,
                at: now,
            }),
            ..plain()
        }));
        all.push(says(Opened {
            wrong_tries: 3,
            new_code: Some(NewCode {
                by: Some(Maker {
                    name: Some("eve".into()),
                }),
                made: Some(DATE),
            }),
            ..plain()
        }));
    }
    all.extend(all_no().into_iter().map(Said::No));
    all
}

/// The pad and the calls that it has asked for.
pub struct Rig {
    pub pad: Pad,
    pub now: u64,
    pub calls: Vec<Call>,
}

impl Rig {
    /// Before the first key.
    pub fn new() -> Self {
        let mut rig = Rig {
            pad: Pad::new(),
            now: 100 * SECOND,
            calls: Vec::new(),
        };
        rig.turn();
        rig
    }

    pub fn turn(&mut self) {
        self.pad.turn(self.now);
        self.takes();
    }

    pub fn takes(&mut self) {
        while let Some(call) = self.pad.next_call() {
            self.calls.push(call);
        }
    }

    pub fn wait(&mut self, ns: u64) {
        self.now += ns;
        self.turn();
    }

    /// The number of the last call of this kind, which is then done.
    pub fn number(&mut self, is: impl Fn(&What) -> bool) -> u64 {
        self.takes();
        let at = self.calls.iter().rposition(|call| is(&call.what));
        self.calls.remove(at.expect("no such call")).number
    }

    pub fn answer(&mut self, number: u64, said: Said) -> Option<Opens> {
        let opens = self.pad.answer(self.now, number, said);
        self.takes();
        opens
    }

    /// The answer to the last look.
    pub fn looks(&mut self, no: No) {
        let number = self.number(|what| matches!(what, What::Look));
        assert_eq!(self.answer(number, Said::No(no)), None);
    }

    pub fn press(&mut self) {
        self.pad.press(self.now);
        self.takes();
    }

    /// F12, and the provider is ready.
    pub fn begin(&mut self) {
        self.press();
        if self.pad_waits() {
            self.looks(No::Ended(Ending::UNKNOWN));
        }
    }

    pub fn pad_waits(&self) -> bool {
        self.calls
            .iter()
            .any(|call| matches!(call.what, What::Look) && self.pad.waits_for(call.number))
    }

    pub fn key(&mut self, usage: u32, action: Action, text: &str) {
        self.held(0, usage, action, text);
    }

    /// The same with others held.
    pub fn held(&mut self, modifiers: u8, usage: u32, action: Action, text: &str) {
        let key = Key {
            usage,
            action,
            modifiers,
            text,
        };
        self.pad.key(self.now, &key);
        self.takes();
    }

    pub fn tap(&mut self, usage: u32) {
        self.key(usage, Action::Down, "");
        self.key(usage, Action::Up, "");
    }

    pub fn back_tab(&mut self) {
        for action in [Action::Down, Action::Up] {
            self.held(SHIFT, TAB, action, "");
        }
    }

    /// A click in the first box or in the second.
    pub fn choose(&mut self, nth: usize) {
        self.pad.choose(self.now, nth);
        self.takes();
    }

    /// What each box shows, and which of them has the keys.
    pub fn boxes(&self) -> (Vec<String>, Option<usize>) {
        let fields = self.pad.picture().fields;
        let shown = fields.iter().map(|field| field.shown.to_string());
        (
            shown.collect(),
            fields.iter().position(|field| field.is_here),
        )
    }

    pub fn types(&mut self, text: &str) {
        for c in text.chars() {
            self.key(LETTER, Action::Down, c.encode_utf8(&mut [0; 4]));
        }
    }

    /// The number of the request that is under way.
    pub fn asked(&mut self) -> u64 {
        self.number(|what| {
            matches!(
                what,
                What::LogIn { .. } | What::First { .. } | What::Confirm { .. }
            )
        })
    }

    /// Somebody has logged in, and has their windows.
    pub fn windows() -> Self {
        let mut rig = Rig::at(State::Checking);
        let asked = rig.asked();
        assert!(matches!(
            rig.answer(asked, says(opened(7, 1))),
            Some(Opens::Begins(_))
        ));
        rig.calls.clear();
        rig
    }

    pub fn at(state: State) -> Self {
        let mut rig = match state {
            State::Windows
            | State::Locked
            | State::LockedWaits
            | State::LockedSecret
            | State::LockedNew
            | State::LockedChecking
            | State::LockedRestored => Rig::windows(),
            _ => Rig::new(),
        };
        if state >= State::Locked {
            rig.pad.lock(rig.now, Why::Idle);
            rig.turn();
        }
        match state {
            State::Unknown | State::Windows | State::Locked => {}
            State::Closed => rig.looks(No::Ended(Ending::UNKNOWN)),
            State::NotNow => rig.looks(No::NotNow(WaitsFor::KEYS)),
            State::Restored => rig.looks(No::Restored),
            State::LockedRestored => {
                assert!(rig.pad.is_over(7, Over::Restored));
                rig.pad.lock(rig.now, Why::Over(Over::Restored));
                rig.turn();
            }
            State::Waits | State::LockedWaits => {
                rig.pad.is_over(7, Over::Gone);
                rig.press();
            }
            State::Name => rig.begin(),
            State::Secret => {
                rig.begin();
                rig.types(NAME);
                rig.tap(TAB);
            }
            State::New | State::LockedNew => {
                rig.begin();
                if state == State::New {
                    rig.types(NAME);
                    rig.tap(ENTER);
                }
                rig.types(CODE);
                rig.tap(ENTER);
            }
            State::Again | State::CheckingNew => {
                rig = Rig::at(State::New);
                rig.types(NEW);
                rig.tap(ENTER);
                rig.types(NEW);
                if state == State::CheckingNew {
                    rig.tap(ENTER);
                }
            }
            State::Checking => {
                rig = Rig::at(State::Secret);
                rig.types(PHRASE);
                rig.tap(ENTER);
            }
            State::LockedSecret | State::LockedChecking => {
                rig.begin();
                rig.types(PHRASE);
                if state == State::LockedChecking {
                    rig.tap(ENTER);
                }
            }
            State::Counts => {
                rig = Rig::at(State::Checking);
                let asked = rig.asked();
                rig.answer(asked, Said::No(No::Wrong(20)));
                rig.press();
            }
            State::Date => {
                rig = Rig::at(State::Checking);
                let asked = rig.asked();
                let said = says(asks(9, 1, rig.now));
                assert_eq!(rig.answer(asked, said), None);
            }
            State::Setting => {
                rig = Rig::at(State::Date);
                rig.types("2026-12-20 10:00");
                rig.tap(ENTER);
            }
            State::Floor => {
                rig = Rig::at(State::Setting);
                let asked = rig.asked();
                rig.answer(asked, Said::No(No::BeforeFloor(DATE)));
            }
        }
        rig
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum State {
    Unknown,
    Closed,
    NotNow,
    Restored,
    Waits,
    Counts,
    Name,
    Secret,
    New,
    Again,
    Checking,
    CheckingNew,
    Date,
    Setting,
    Floor,
    /// Somebody is logged in, and there is no pad.
    Windows,
    // From here on the screen is locked.
    Locked,
    LockedWaits,
    LockedSecret,
    LockedNew,
    LockedChecking,
    LockedRestored,
}

impl State {
    pub const ALL: [State; 22] = [
        State::Unknown,
        State::Closed,
        State::NotNow,
        State::Restored,
        State::Waits,
        State::Counts,
        State::Name,
        State::Secret,
        State::New,
        State::Again,
        State::Checking,
        State::CheckingNew,
        State::Date,
        State::Setting,
        State::Floor,
        State::Windows,
        State::Locked,
        State::LockedWaits,
        State::LockedSecret,
        State::LockedNew,
        State::LockedChecking,
        State::LockedRestored,
    ];
}

/// The picture as text, and that all of it has room.
pub fn text_of(picture: &Picture) -> String {
    let mut lines = Vec::new();
    for field in &picture.fields {
        let (label, shown) = (field.label, &*field.shown);
        assert!(!label.is_empty() && label.ends_with(':'), "{label}");
        lines.push(match (field.is_typed, field.is_here) {
            (true, true) => format!("{label} [{shown}_]"),
            (true, false) => format!("{label} [{shown}]"),
            (false, false) => format!("{label} {shown}"),
            (false, true) => panic!("{label} takes keys, and nobody can type there"),
        });
    }
    let here = picture.fields.iter().filter(|field| field.is_here).count();
    assert!(here <= 1, "{here} fields have the keys");
    let most = LINES[picture.fields.len()];
    lines.extend(picture.lines.iter().map(|line| line.text.to_string()));
    lines.extend(picture.choices.iter().map(|choice| {
        let mark = if choice.is_chosen { '>' } else { ' ' };
        format!("{mark} {}", choice.text)
    }));
    let chosen = picture.choices.iter().filter(|choice| choice.is_chosen);
    assert_eq!(chosen.count(), usize::from(!picture.choices.is_empty()));
    if !picture.keys.is_empty() {
        lines.push(picture.keys.to_string());
    }
    let below = &lines[picture.fields.len()..];
    assert!(below.len() <= most, "{} lines: {below:#?}", below.len());
    for line in below {
        assert!(line.chars().count() <= COLUMNS, "too long: {line}");
    }
    let text = lines.join("\n");
    for secret in SECRETS {
        assert!(!text.contains(secret), "a secret is in the picture");
    }
    text
}
