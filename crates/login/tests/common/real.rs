// SPDX-FileCopyrightText: 2026-2027 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The pad, with everything that is behind it ([`Half`]).

use core::ops::{Deref, DerefMut};

use aspis_login::{
    pad::{Action, Key, Opens, Pad},
    said::{Over, Said},
};

use crate::common::{BACK, ENTER, LETTER, SECOND, TAB};
use crate::half::Half;
use crate::node::outside::{ADAS, first_code};

pub struct Real {
    pub pad: Pad,
    /// What the pad gave back since somebody looked.
    pub opens: Vec<Opens>,
    /// Which logins the other half said to be over.
    pub over: Vec<(u64, Over)>,
    half: Half,
}

impl Deref for Real {
    type Target = Half;

    fn deref(&self) -> &Half {
        &self.half
    }
}

impl DerefMut for Real {
    fn deref_mut(&mut self) -> &mut Half {
        &mut self.half
    }
}

impl Real {
    /// Ada has her code, and nobody has pressed a key.
    pub fn new() -> Real {
        let mut real = Real {
            pad: Pad::new(),
            opens: Vec::new(),
            over: Vec::new(),
            half: Half::new(),
        };
        real.goes_on();
        real
    }

    /// Ada has used her code, and has her windows.
    pub fn logged_in() -> Real {
        let mut real = Real::new();
        let code = first_code().text().as_str().to_owned();
        real.f12();
        real.types("ada");
        real.tap(TAB);
        for text in [&*code, ADAS, ADAS] {
            real.types(text);
            real.tap(ENTER);
        }
        assert!(matches!(real.opened(), Some(Opens::Begins(_))));
        assert!(real.work.has_tokens());
        real
    }

    /// The window manager ends and starts again. Its sessions are closed for it.
    pub fn crash(&mut self) {
        self.half.crash();
        self.pad = Pad::new();
        self.opens.clear();
        self.over.clear();
        self.goes_on();
    }

    /// Everything that is to be done now is done.
    pub fn goes_on(&mut self) {
        for _ in 0..100 {
            let now = self.now();
            self.pad.turn(now);
            let Some(call) = self.pad.next_call() else {
                self.turns();
                if self.work.next().is_none_or(|at| at > self.now()) {
                    return;
                }
                continue;
            };
            if let Some((number, said)) = self.work.does(call) {
                self.answers(number, said);
            }
        }
        panic!("it never comes to rest");
    }

    pub fn answers(&mut self, number: u64, said: Said) {
        let opens = self.pad.answer(self.now(), number, said);
        self.opens.extend(opens);
    }

    /// The other half's own work. What the window manager does with a login that
    /// is over is done here too.
    pub fn turns(&mut self) {
        if let Some((login, over)) = self.half.turns() {
            self.over.push((login, over));
            let now = self.now();
            if self.pad.is_over(login, over) {
                match over {
                    Over::Person => self.pad.log_out(now),
                    _ => self.pad.lock(now, aspis_login::texts::Why::Over(over)),
                }
            }
        }
    }

    /// Nobody does anything for so many seconds, and everybody else does what is
    /// due.
    pub fn wait(&mut self, seconds: u64) {
        let end = self.now() + seconds * SECOND;
        loop {
            self.goes_on();
            let now = self.now();
            if now >= end {
                return;
            }
            let due = [self.pad.next(), self.work.next()];
            let next = due.into_iter().flatten().min().unwrap_or(end).min(end);
            self.passes(next.max(now + 1_000_000));
        }
    }

    pub fn f12(&mut self) {
        self.pad.press(self.now());
        self.goes_on();
    }

    pub fn key(&mut self, usage: u32, action: Action, text: &str) {
        self.held(0, usage, action, text);
    }

    fn held(&mut self, modifiers: u8, usage: u32, action: Action, text: &str) {
        let key = Key {
            usage,
            action,
            modifiers,
            text,
        };
        self.pad.key(self.now(), &key);
    }

    pub fn tap(&mut self, usage: u32) {
        self.key(usage, Action::Down, "");
        self.goes_on();
    }

    pub fn types(&mut self, text: &str) {
        for c in text.chars() {
            self.key(LETTER, Action::Down, c.encode_utf8(&mut [0; 4]));
        }
    }

    /// Types what the pad asks for, up to the last Enter, which it leaves out.
    pub fn fills(&mut self, name: &str, phrase: &str) {
        self.f12();
        if self.pad.who().is_none() {
            self.types(name);
            self.types("x");
            self.key(BACK, Action::Down, "");
            self.tap(TAB);
        }
        self.types(phrase);
    }

    /// The same with the passphrase first, and with a part of each typed later.
    pub fn fills_back(&mut self, name: &str, phrase: &str) {
        self.f12();
        assert!(self.pad.who().is_none());
        let (half, rest) = phrase.split_at(phrase.len() / 2);
        self.tap(TAB);
        self.types(half);
        self.held(aspis_pad::taste::SHIFT, TAB, Action::Down, "");
        self.types(name);
        let now = self.now();
        self.pad.choose(now, 1);
        self.types(rest);
    }

    pub fn log_in(&mut self, name: &str, phrase: &str) -> Option<Opens> {
        self.fills(name, phrase);
        self.tap(ENTER);
        self.opened()
    }

    /// What opened since somebody looked: one thing at most.
    pub fn opened(&mut self) -> Option<Opens> {
        assert!(self.opens.len() <= 1, "{:?}", self.opens);
        self.opens.pop()
    }
}
