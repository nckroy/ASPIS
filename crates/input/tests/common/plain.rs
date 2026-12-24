// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The crate's outputs and answers in the words of the model, and the crate's
//! form of the model's second layout. The fuzz target `input-events` includes
//! this file too.

#![allow(dead_code, reason = "each user takes a part")]

use aspis_input::input::Output;
use aspis_input::keys::To;
use aspis_input::layout::{Join, Key, Layout, Lock, Sign};
use aspis_input::source::Refusal;
use aspis_input::usage::Usage;
use aspis_interfaces::aspis::input::source::v1::{errors::Error, types::Lights};

use super::model::{Answer, Name, Out};

const fn letter(id: u8, plain: Sign, shifted: Sign, lock: Lock) -> Key {
    Key {
        usage: Usage::key(id),
        plain,
        shifted,
        lock,
    }
}

/// A layout with two accents, one of which joins with nothing. The model
/// knows what it types.
pub const ACCENTS: Layout = Layout {
    name: "a test's",
    keys: &[
        letter(0x04, Sign::Char('a'), Sign::Char('A'), Lock::Caps),
        letter(0x08, Sign::Char('e'), Sign::Char('E'), Lock::Caps),
        letter(0x1e, Sign::Char('1'), Sign::Char('!'), Lock::None),
        letter(0x34, Sign::Dead('\u{b4}'), Sign::Dead('"'), Lock::None),
        letter(0x5f, Sign::Char('7'), Sign::Char('7'), Lock::Num),
    ],
    joins: &[
        Join {
            dead: '\u{b4}',
            with: 'e',
            gives: '\u{e9}',
        },
        Join {
            dead: '\u{b4}',
            with: '\u{b4}',
            gives: '\u{b4}',
        },
    ],
};

fn name(usage: Usage) -> Name {
    (usage.page(), usage.id())
}

pub fn plain(output: &Output) -> Out {
    let dm = output.to() == To::Dm;
    let press = |press: &aspis_input::repeat::Press| {
        (
            name(press.usage),
            press.modifiers.bits(),
            press.text.chars().iter().collect::<String>(),
        )
    };
    match output {
        Output::Down(of) => {
            let (key, modifiers, text) = press(of);
            Out::Down(key, modifiers, text, dm)
        }
        Output::Repeat(of) => {
            let (key, modifiers, text) = press(of);
            Out::Repeat(key, modifiers, text, dm)
        }
        Output::Up {
            usage, modifiers, ..
        } => Out::Up(name(*usage), modifiers.bits(), dm),
        Output::Button {
            number,
            down,
            modifiers,
        } => Out::Button(*number, *down, modifiers.bits()),
        Output::Moved { x, y } => Out::Moved(*x, *y),
        Output::Wheel { steps } => Out::Wheel(*steps),
        Output::Lost => Out::Lost,
        Output::Attention => Out::Attention,
    }
}

/// What a driver is answered.
pub fn answer(got: Result<Lights, Refusal>) -> Answer {
    match got {
        Ok(lights) => Answer::Lights(lights.0),
        Err(refusal) => match Error::from(refusal) {
            Error::NotDescribed(_) => Answer::No(1),
            Error::AlreadyDescribed(_) => Answer::No(2),
            Error::BadDevice(_) => Answer::No(3),
            Error::TooManyDevices(_) => Answer::No(4),
            Error::TooFast(detail) => Answer::Wait(detail.retry_after_ms),
            _ => panic!("no such error"),
        },
    }
}
