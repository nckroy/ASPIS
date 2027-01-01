// SPDX-FileCopyrightText: 2026-2027 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Who is there, and the pads that the attention key leads to.
//!
//! | What is up | How it comes | What F12 does then |
//! |---|---|---|
//! | [`Up::LogIn`] | At the start, and after a logout | The pad takes a name and a passphrase |
//! | [`Up::Windows`] | A login, or an entry that opened the screen | [`Up::Choices`] |
//! | [`Up::Choices`] | F12 in a login | It begins again |
//! | [`Up::Locked`] | The second choice, or `lock` | The pad takes the passphrase |
//! | [`Up::Trial`] | At the start of a test image ([`Person::trial`]) | Enter opens the windows |
//! | [`Up::Closed`] | For good, in a build that has no login ([`Person::closed`]) | Nothing |
//!
//! **No pad takes a letter before F12 was pressed,** and one press is good for
//! one entry. F12 while one is typed clears it, and the pad begins again. An
//! answer to an entry from before that is nobody's. What the pads of
//! [`Up::LogIn`] and [`Up::Locked`] say, ask and take is [`aspis_login::pad`]'s,
//! and [`relief`] draws all of them alike.
//!
//! **After F12 in a login nothing is locked and nothing is asked.** Letters do
//! nothing there, so a passphrase that is typed from habit goes nowhere.
//!
//! **A trial is no login, and says so.** A test image has a realm whose keys
//! everybody knows, so there is nothing that a passphrase could guard. Its pad
//! takes none, and shows no letter. Nothing leads from a login to a trial or back:
//! which one it is, dm was made with.

use aspis_input::usage::keys as usages;
use aspis_login::{
    pad::{self, Opens, Pad},
    picture::Picture,
    said::{Over, Said},
    texts::{self, Why},
};

use crate::{
    keys::number,
    look::{Letters, Sizes},
    relief,
    scene::Scene,
    typed::{Action, Key},
    windows::Area,
};

const ENTER: u32 = number(usages::ENTER);
const KEYPAD_ENTER: u32 = number(usages::KEYPAD_ENTER);
const ESCAPE: u32 = number(usages::ESCAPE);
const UP: u32 = number(usages::UP);
const DOWN: u32 = number(usages::DOWN);

/// What has the screen.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Up {
    /// The pad of a test image, on which nobody logs in.
    Trial,
    /// Nobody can log in.
    Closed,
    LogIn,
    Locked,
    Choices,
    Windows,
}

/// What a person chooses after F12 in a login.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Choice {
    /// Opens the windows of a trial.
    Begin,
    Back,
    Lock,
    LogOut,
}

/// In this order. The first one is chosen at the beginning.
const CHOICES: [(Choice, &str); 3] = [
    (Choice::Back, "Back to the windows"),
    (Choice::Lock, "Lock the screen"),
    (Choice::LogOut, "Log out"),
];

/// Those of a trial, which has nothing to lock and nobody to log out.
const OF_TRIAL: [(Choice, &str); 1] = [(Choice::Back, "Back to the windows")];

/// What dm was made for.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Way {
    LogIn,
    Trial,
    Closed,
}

impl Way {
    /// What is up before anybody is there.
    const fn first(self) -> Up {
        match self {
            Way::LogIn => Up::LogIn,
            Way::Trial => Up::Trial,
            Way::Closed => Up::Closed,
        }
    }
}

/// See the [module](self).
pub struct Person {
    way: Way,
    up: Up,
    /// The one for a login and for a lock. It knows who is logged in.
    pad: Pad,
    /// F12 was pressed for one of the others.
    is_open: bool,
    chosen: usize,
    /// dm ended, and in a trial whoever was there has to hear what is gone. The pad
    /// for a login says so itself.
    lost: bool,
}

/// Instead of a name, in the bar.
const NOBODY: &str = "Nobody is logged in";
/// **What the bar says while the pad for a login, for a lock or after F12 in a
/// login is there,** and never while windows are. No program can write in the bar or
/// cover it, so a pad without this above it is a program's.
pub const REAL: &str = "This is ASPIS's own pad";
/// In a trial, whoever asks for one of the two.
pub const NO_LOCK: &str = "This is a test image: there is no lock and no logout here.";

impl Default for Person {
    fn default() -> Self {
        Self::new()
    }
}

impl Person {
    /// Somebody has to log in.
    pub fn new() -> Self {
        Self::of(Way::LogIn)
    }

    /// Whoever is at the machine may open the windows. For a test image alone,
    /// whose sessions are those of a realm that everybody has the keys of.
    pub fn trial() -> Self {
        Self::of(Way::Trial)
    }

    /// Nobody can log in, and nothing is opened.
    pub fn closed() -> Self {
        Self::of(Way::Closed)
    }

    fn of(way: Way) -> Self {
        Self {
            way,
            up: way.first(),
            pad: Pad::new(),
            is_open: false,
            chosen: 0,
            lost: false,
        }
    }

    /// This dm isn't the node's first. The pad says so until somebody is there.
    pub fn has_started_again(&mut self) {
        self.lost = self.is_trial();
        self.pad.has_started_again();
    }

    pub fn up(&self) -> Up {
        self.up
    }

    /// The pad for a login and for a lock.
    pub fn pad(&self) -> &Pad {
        &self.pad
    }

    pub(crate) fn pad_mut(&mut self) -> &mut Pad {
        &mut self.pad
    }

    /// Whether that pad is up.
    fn is_for_pad(&self) -> bool {
        matches!(self.up, Up::LogIn | Up::Locked)
    }

    /// Whether somebody is logged in, also while the screen is locked. In a
    /// trial, whether the windows were opened.
    pub fn is_logged_in(&self) -> bool {
        self.up != self.way.first()
    }

    /// Whether this is a trial, whatever is up.
    pub fn is_trial(&self) -> bool {
        self.way == Way::Trial
    }

    /// Of whoever is logged in.
    pub fn name(&self) -> &str {
        self.pad.who().map_or("", |who| who.name())
    }

    /// What the bar says of who is there. Where nobody can log in, it says that.
    pub fn who(&self) -> &str {
        match self.way {
            Way::LogIn => self.name(),
            Way::Trial | Way::Closed => NOBODY,
        }
    }

    /// What the bar says of the pad below it: [`REAL`], or nothing.
    pub fn real(&self) -> &'static str {
        match (self.way, self.up) {
            (Way::LogIn, Up::LogIn | Up::Locked | Up::Choices) => REAL,
            _ => "",
        }
    }

    /// The attention key was pressed.
    pub fn press(&mut self, now: u64) {
        self.shut(now);
        if self.is_for_pad() {
            self.pad.press(now);
        } else {
            self.is_open = self.up != Up::Closed;
        }
    }

    /// Display SVG wants the attention key before it gives anybody the keys. So
    /// either somebody has just pressed it and dm hears of it next, or the
    /// screen was locked without dm.
    pub fn shut(&mut self, now: u64) {
        // Whatever was typed is wiped with this.
        if self.is_for_pad() {
            self.pad.shut(now);
        }
        self.is_open = false;
        self.chosen = 0;
        if self.up == Up::Windows {
            self.up = Up::Choices;
        }
    }

    /// The windows of a trial are opened. False if this is none, or they were.
    pub fn begin(&mut self) -> bool {
        let begins = self.up == Up::Trial;
        if begins {
            self.lost = false;
            self.windows();
        }
        begins
    }

    fn windows(&mut self) {
        self.up = Up::Windows;
        self.is_open = false;
        self.chosen = 0;
    }

    /// The screen is locked, whatever was there. Only in a login: a trial has no
    /// passphrase to open it with, so there it is as if F12 were to be pressed.
    pub fn lock(&mut self, now: u64, why: Why) {
        self.shut(now);
        if self.way == Way::LogIn && self.is_logged_in() {
            self.up = Up::Locked;
            self.pad.lock(now, why);
        }
    }

    /// Back to the windows, which were never locked.
    pub fn go_back(&mut self) {
        if self.up == Up::Choices {
            self.windows();
        }
    }

    pub fn log_out(&mut self, now: u64) {
        self.shut(now);
        self.up = self.way.first();
        self.pad.log_out(now);
    }

    /// The answer to a call of the pad's. Something is given back if the screen
    /// opens now: nothing else opens it.
    pub fn answer(&mut self, now: u64, number: u64, said: Said) -> Option<Opens> {
        let opens = self.pad.answer(now, number, said)?;
        self.windows();
        Some(opens)
    }

    /// Whether this is about the login that the screen has.
    pub fn is_over(&mut self, login: u64, over: Over) -> bool {
        self.pad.is_over(login, over)
    }

    /// Time has gone by.
    pub fn turn(&mut self, now: u64) {
        if self.is_for_pad() {
            self.pad.turn(now);
        }
    }

    /// When [`turn`](Self::turn) has something to do, or the pad looks different.
    pub fn next(&self) -> Option<u64> {
        self.is_for_pad().then(|| self.pad.next())?
    }

    /// Whether a pad waits for keys: F12 was pressed for it.
    pub fn is_open(&self) -> bool {
        match self.up {
            Up::LogIn | Up::Locked => self.pad.is_open(),
            Up::Trial | Up::Choices => self.is_open,
            Up::Closed | Up::Windows => false,
        }
    }

    /// A key on the pad.
    pub fn key(&mut self, now: u64, key: &Key) -> Option<Choice> {
        if !self.is_open() {
            return None;
        }
        match self.up {
            Up::Choices => return self.choose(key),
            Up::LogIn | Up::Locked => {
                let key = pad::Key {
                    usage: key.usage,
                    action: match key.action {
                        Action::Down => pad::Action::Down,
                        Action::Repeat => pad::Action::Repeat,
                        Action::Up => pad::Action::Up,
                    },
                    modifiers: key.modifiers,
                    text: key.text(),
                };
                self.pad.key(now, &key);
            }
            // Whatever else is typed there is shown nowhere and goes nowhere.
            Up::Trial if key.action == Action::Down => {
                return match key.usage {
                    ENTER | KEYPAD_ENTER => Some(Choice::Begin),
                    ESCAPE => Some(Choice::Back),
                    _ => None,
                };
            }
            Up::Trial | Up::Closed | Up::Windows => {}
        }
        None
    }

    /// A click on a pad of this size: one in a box to type in chooses that. The
    /// choices after F12 in a login take none.
    pub fn click(&mut self, now: u64, letters: &Letters, size: (i32, i32), at: (i32, i32)) {
        if !self.is_for_pad() || !self.is_open() {
            return;
        }
        // The boxes are those of this moment.
        self.pad.turn(now);
        if let Some(nth) = relief::field_at(&self.pad.picture(), letters, size, at) {
            self.pad.choose(now, nth);
        }
    }

    fn choices(&self) -> &'static [(Choice, &'static str)] {
        match self.is_trial() {
            true => &OF_TRIAL,
            false => &CHOICES,
        }
    }

    fn choose(&mut self, key: &Key) -> Option<Choice> {
        let choices = self.choices();
        if key.action == Action::Up {
            return None;
        }
        match key.usage {
            UP => self.chosen = self.chosen.saturating_sub(1),
            DOWN => self.chosen = (self.chosen + 1).min(choices.len() - 1),
            // One that is still held is from before.
            ENTER | KEYPAD_ENTER if key.action == Action::Down => {
                return choices.get(self.chosen).map(|(choice, _)| *choice);
            }
            ESCAPE => return Some(Choice::Back),
            _ => {}
        }
        None
    }

    /// What the pad says. Nothing here is a program's word.
    pub fn picture(&self) -> Picture {
        let mut page = Picture::new();
        match self.up {
            Up::Windows => {}
            Up::LogIn | Up::Locked => return self.pad.picture(),
            Up::Trial => {
                page.title("A test image");
                page.line("");
                page.line("This is a test image. Nobody is logged in, and nothing");
                page.line("here is checked by a passphrase.");
                page.line(match self.is_open {
                    true => "Do not type one. Press Enter.",
                    false => "Do not type one. Press F12.",
                });
                if self.lost {
                    page.line("");
                    page.lines(texts::LOST);
                }
            }
            Up::Closed => {
                page.title("Nobody can log in");
                page.line("");
                page.line("This version of ASPIS has no login yet, so nobody can use");
                page.line("this screen. The node works without it.");
                page.line("Do not type a passphrase.");
            }
            Up::Choices => {
                if self.is_trial() {
                    page.title("A test image");
                    page.line("");
                    page.line("This is a test image, and nobody is logged in.");
                    page.line("There is no lock and no logout here.");
                } else {
                    page.title("You are logged in");
                    page.line("");
                    page.line(&texts::whose(self.name(), Why::ByHand));
                    page.line("Nothing here needs a passphrase, and nothing is locked.");
                }
                for (nth, (_, what)) in self.choices().iter().enumerate() {
                    page.choice(what, nth == self.chosen);
                }
                page.keys = match self.is_open {
                    true if self.is_trial() => "Enter or Escape goes back.",
                    true => "The arrows choose, and Enter takes. Escape goes back.",
                    false => "Press F12 to choose.",
                };
            }
        }
        page
    }

    /// The document of the pad, and where its cursor is.
    pub fn scene(&self, sizes: &Sizes, size: (i32, i32)) -> (Scene, Option<Area>) {
        relief::page(&self.picture(), &sizes.pad, size)
    }
}
