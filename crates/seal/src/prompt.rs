// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The conversation at the prompt: what it says, what it does with each key,
//! and how it ends. It runs over a [`Machine`], which has the console, the
//! random numbers and the slow derivation, so it never sees Argon2.
//!
//! It waits for a person as long as it takes, and there is no limit on wrong
//! tries. A console that fails ends it. No character that was typed is ever
//! shown: each gives a `*`, up to [`MOST_STARS`] on a line.

use alloc::format;

use crate::phrase::{MOST, Weak};
use crate::{Phrase, Salt, Step};

/// A key, as the console reports it.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Key {
    /// A character. A carriage return and a line feed both end the line, and
    /// a line feed right after a carriage return is skipped. U+0008 and
    /// U+007F both take back one character, since some consoles report the
    /// one for the other.
    Char(char),
    /// A key without a character, such as an arrow. It does nothing.
    Other,
}

/// Prints no key, since it may be part of a passphrase.
impl core::fmt::Debug for Key {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Key(..)")
    }
}

/// The console failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ConsoleError;

/// What a try of a passphrase gave.
#[derive(Debug)]
pub enum Tried<T> {
    /// It opened the record.
    Right(T),
    /// It didn't.
    Wrong,
    /// The memory for a derivation can't be had.
    OutOfMemory,
}

/// What the prompt runs on.
pub trait Machine {
    /// What a right passphrase gives.
    type Opened;
    /// What a new passphrase gives.
    type Made;

    /// Forgets the keys that were pressed before the prompt showed.
    fn drop_keys(&mut self) -> Result<(), ConsoleError>;
    /// Waits for a key.
    fn key(&mut self) -> Result<Key, ConsoleError>;
    /// Shows `text`. A new line is `\r\n`.
    fn show(&mut self, text: &str) -> Result<(), ConsoleError>;
    /// 16 random octets, or `None` if the machine has none to give.
    fn random(&mut self) -> Option<[u8; 16]>;
    /// Tries a passphrase on the stored record.
    fn open(&mut self, passphrase: &[u8]) -> Tried<Self::Opened>;
    /// Derives from a new passphrase. `None` if the memory can't be had.
    fn make(&mut self, passphrase: &[u8], salt: &Salt) -> Option<Self::Made>;
}

/// Why the prompt ended without a passphrase. It has said so on the console,
/// if that works.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stop {
    /// The console failed.
    Console,
    /// A first start needs random numbers, and there are none.
    NoRandom,
    /// The memory for a derivation can't be had.
    OutOfMemory,
}

impl From<ConsoleError> for Stop {
    fn from(_: ConsoleError) -> Self {
        Self::Console
    }
}

/// A new passphrase, with the values that its envelope needs.
#[derive(Debug, PartialEq, Eq)]
pub struct New<M> {
    /// What [`Machine::make`] gave.
    pub made: M,
    /// The new salt.
    pub salt: Salt,
    /// The step of the next envelope.
    pub step: Step,
}

/// How a start with a stored record ended.
#[derive(Debug, PartialEq, Eq)]
pub enum Start<O, M> {
    /// The passphrase was right. The next envelope has this step, or there is
    /// none, because there were no random numbers. The data key then stays.
    Opened(O, Option<Step>),
    /// The passphrase was right, and the next envelope is under a new one.
    Changed(O, New<M>),
}

/// The salt and step that are stored now.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Stored {
    /// The salt.
    pub salt: Salt,
    /// The step.
    pub step: Step,
}

const FIRST: &str =
    "This disk is new. A passphrase will lock it, and everything the node stores.\r\n";
const CHOOSE: &str = "\
Choose one of 15 to 128 characters. Five or more random words are good.\r
Letters and spaces are safest: the keyboard may be read as an American one.\r
You need it at every start. IF IT IS FORGOTTEN, EVERYTHING ON THIS DISK IS\r
LOST. NOBODY CAN RESET IT.\r\n";
/// Shown before a new passphrase is asked for in place of an old one. The
/// disk's key stays the same, so an old copy of the lock still opens it.
const OLD_ONE: &str = "\
If somebody else knows the old passphrase, a new one may not keep them out of\r
this disk. Erase the disk instead.\r\n";
const TYPE: &str = "Type this node's passphrase to start it, or the word change to replace it.\r\n";
const TYPE_ALONE: &str = "Type this node's passphrase to start it.\r\n";
/// Shown once, after the first text. Most firmware always offers a console to
/// type on, with nothing attached to it too, so a keyboard that is missing
/// can't be noticed.
const NO_STAR: &str =
    "If no * shows when you type, attach a keyboard or a serial line, and start again.\r\n";
const PASSPHRASE: &str = "Passphrase: ";
const PRESENT: &str = "Present passphrase: ";
const NEW: &str = "New passphrase: ";
const AGAIN: &str = "Once more: ";
const CHECKING: &str = "Checking. This takes some seconds.\r\n";
const MAKING: &str = "Setting it up. This takes some seconds.\r\n";
const LOST: &str = "If it is lost, see \"A forgotten passphrase\" in the documentation.\r\n";
const LENGTH: &str = "A passphrase has 15 to 128 characters.\r\n";
const REFUSED: &str = "\r\nThat key can't be used. Only the letters, digits and signs of an American keyboard can.\r\n";
const DIFFER: &str = "The two differ. Choose again.\r\n";
const TOO_SHORT: &str = "That has fewer than 15 characters. Choose another.\r\n";
const TOO_LONG: &str = "That has more than 128 characters. Choose another.\r\n";
const FEW_DIFFERENT: &str = "That has fewer than five different characters. Choose another.\r\n";
const LISTED: &str = "That is one of the first that a thief tries. Choose another.\r\n";
const FIRST_NO_RANDOM: &str =
    "The firmware gives no random numbers, so no passphrase can be set. The node can't start.\r\n";
const CHANGE_NO_RANDOM: &str =
    "The firmware gives no random numbers, so the passphrase can't be changed now.\r\n";
const START_NO_RANDOM: &str =
    "The firmware gives no random numbers, so the data key stays the same.\r\n";
const NO_MEMORY: &str =
    "This machine doesn't have the memory that the passphrase needs. The node can't start.\r\n";
const CHANGED: &str =
    "The old one counts until the node has started and says that it was changed.\r\n";

/// The most stars a line shows: one more than a passphrase can have. More
/// characters than that are counted, but show nothing, so that a key that is
/// stuck, or a serial line that floods, can't make a line that takes long to
/// show again.
pub const MOST_STARS: usize = MOST + 1;

/// The word that replaces the passphrase. It is too short to be one.
const CHANGE: &str = "change";

/// The first start of a node, which has no record yet: asks for a new
/// passphrase, twice.
pub fn first_start<M: Machine>(on: &mut M) -> Result<New<M::Made>, Stop> {
    let mut talk = Talk::new(on);
    talk.on.drop_keys()?;
    let Some((salt, step)) = talk.values(None) else {
        talk.on.show(FIRST_NO_RANDOM)?;
        return Err(Stop::NoRandom);
    };
    talk.on.show(FIRST)?;
    talk.on.show(CHOOSE)?;
    talk.on.show(NO_STAR)?;
    talk.new_one(salt, step)
}

/// Every later start of a node that has a disk's lock and no slot: asks for
/// the passphrase until it is right. The word `change` isn't offered, and no
/// random numbers are drawn, since nothing here writes a new lock without a
/// key service.
pub fn unlock<M: Machine>(on: &mut M) -> Result<M::Opened, Stop> {
    let mut talk = Talk::new(on);
    talk.on.drop_keys()?;
    let mut tries = 0u32;
    let mut hint = NO_STAR;
    loop {
        talk.on.show(TYPE_ALONE)?;
        talk.on.show(core::mem::take(&mut hint))?;
        let phrase = talk.line(PASSPHRASE)?;
        if let Some(opened) = talk.try_it(&phrase, &mut tries)? {
            return Ok(opened);
        }
    }
}

/// Every later start: asks for the passphrase of the stored record until it
/// is right, and replaces it if the word `change` is typed first.
pub fn start<M: Machine>(on: &mut M, stored: &Stored) -> Result<Start<M::Opened, M::Made>, Stop> {
    let mut talk = Talk::new(on);
    talk.on.drop_keys()?;
    let mut tries = 0u32;
    let mut hint = NO_STAR;
    loop {
        talk.on.show(TYPE)?;
        talk.on.show(core::mem::take(&mut hint))?;
        let phrase = talk.line(PASSPHRASE)?;
        if !phrase.is(CHANGE) {
            let Some(opened) = talk.try_it(&phrase, &mut tries)? else {
                continue;
            };
            let step = talk.step(stored);
            if step.is_none() {
                talk.on.show(START_NO_RANDOM)?;
            }
            return Ok(Start::Opened(opened, step));
        }
        // Drawn first, so that nobody types three passphrases for nothing.
        let Some((salt, step)) = talk.values(Some(stored)) else {
            talk.on.show(CHANGE_NO_RANDOM)?;
            continue;
        };
        let opened = loop {
            let present = talk.line(PRESENT)?;
            if let Some(opened) = talk.try_it(&present, &mut tries)? {
                break opened;
            }
        };
        talk.on.show(OLD_ONE)?;
        talk.on.show(CHOOSE)?;
        let new = talk.new_one(salt, step)?;
        talk.on.show(CHANGED)?;
        return Ok(Start::Changed(opened, new));
    }
}

struct Talk<'a, M> {
    on: &'a mut M,
    /// The last key was a carriage return, so a line feed is its other half.
    returned: bool,
}

impl<'a, M: Machine> Talk<'a, M> {
    fn new(on: &'a mut M) -> Self {
        Self {
            on,
            returned: false,
        }
    }

    /// Reads one line behind `ask`.
    fn line(&mut self, ask: &str) -> Result<Phrase, Stop> {
        let mut phrase = Phrase::new();
        self.on.show(ask)?;
        loop {
            let key = self.on.key()?;
            let after_return = core::mem::replace(&mut self.returned, key == Key::Char('\r'));
            match key {
                Key::Char('\n') if after_return => {}
                Key::Char('\r' | '\n') => {
                    self.on.show("\r\n")?;
                    return Ok(phrase);
                }
                Key::Char('\u{8}' | '\u{7f}') => {
                    if phrase.pop() && phrase.typed() < MOST_STARS {
                        self.on.show("\u{8} \u{8}")?;
                    }
                }
                Key::Char(c) if phrase.push(c) => {
                    if phrase.typed() <= MOST_STARS {
                        self.on.show("*")?;
                    }
                }
                Key::Char(_) => {
                    // Said at once: left out without a word, it would make a
                    // passphrase that isn't what its owner believes.
                    self.on.show(REFUSED)?;
                    self.on.show(ask)?;
                    for _ in 0..phrase.typed().min(MOST_STARS) {
                        self.on.show("*")?;
                    }
                }
                Key::Other => {}
            }
        }
    }

    /// Tries `phrase`. `None` if it isn't the one.
    fn try_it(&mut self, phrase: &Phrase, tries: &mut u32) -> Result<Option<M::Opened>, Stop> {
        // One that can't be a passphrase costs no try and no wait.
        let Some(octets) = phrase.as_bytes() else {
            self.on.show(LENGTH)?;
            return Ok(None);
        };
        self.on.show(CHECKING)?;
        match self.on.open(octets) {
            Tried::Right(opened) => Ok(Some(opened)),
            Tried::Wrong => {
                *tries = tries.saturating_add(1);
                self.on.show(&format!(
                    "That isn't it (try {tries}). You can try as often as you like.\r\n"
                ))?;
                if *tries >= 3 {
                    self.on.show(LOST)?;
                }
                Ok(None)
            }
            Tried::OutOfMemory => {
                self.on.show(NO_MEMORY)?;
                Err(Stop::OutOfMemory)
            }
        }
    }

    /// Asks for a new passphrase, twice, until both are the same and nothing
    /// speaks against it.
    fn new_one(&mut self, salt: Salt, step: Step) -> Result<New<M::Made>, Stop> {
        loop {
            let phrase = self.line(NEW)?;
            if let Err(why) = phrase.check_new() {
                self.on.show(match why {
                    Weak::TooShort => TOO_SHORT,
                    Weak::TooLong => TOO_LONG,
                    Weak::FewDifferent => FEW_DIFFERENT,
                    Weak::Listed => LISTED,
                })?;
                continue;
            }
            if self.line(AGAIN)? != phrase {
                self.on.show(DIFFER)?;
                continue;
            }
            let Some(octets) = phrase.as_bytes() else {
                continue;
            };
            self.on.show(MAKING)?;
            let Some(made) = self.on.make(octets, &salt) else {
                self.on.show(NO_MEMORY)?;
                return Err(Stop::OutOfMemory);
            };
            return Ok(New { made, salt, step });
        }
    }

    /// A new step, which isn't the stored one.
    fn step(&mut self, stored: &Stored) -> Option<Step> {
        let step = Step::new(self.on.random()?).ok()?;
        (step != stored.step).then_some(step)
    }

    /// A new salt and a new step. A generator that repeats itself, or the
    /// stored values, counts as none.
    fn values(&mut self, stored: Option<&Stored>) -> Option<(Salt, Step)> {
        let salt = Salt::new(self.on.random()?).ok()?;
        let step = Step::new(self.on.random()?).ok()?;
        let fresh = salt.as_bytes() != step.as_bytes()
            && stored.is_none_or(|s| s.salt != salt && s.step != step);
        fresh.then_some((salt, step))
    }
}
