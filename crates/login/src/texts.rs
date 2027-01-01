// SPDX-FileCopyrightText: 2026-2027 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! **Every sentence that a person reads on the login pad and on the lock's,**
//! and what the first pad after a login says besides. No other module has one.
//! All of them are printable ASCII, but for a person's name in them, and none is
//! longer than a row ([`COLUMNS`](crate::taste::COLUMNS)). The user guide quotes
//! some of them, and a test compares the two.
//!
//! No sentence says whether a name exists: a wrong name, a wrong passphrase and
//! a wrong code have the same one.

use alloc::{format, string::String, vec::Vec};

use aspis_interfaces::aspis::login::v1::types::{WaitsFor, Weakness};
use aspis_pad::clean::one_line;
use aspis_words::when::Moment;

use crate::said::{NewCode, Opened, Over};

/// Up to three rows.
pub type Rows = &'static [&'static str];

// ---- Titles ---------------------------------------------------------------

pub const RESTORED: &str = "This node was restored";
pub const NO_DATE: &str = "The node has no date";
pub const BACK: &str = "Set the date back?";

// ---- Before F12 -----------------------------------------------------------

pub const PRESS_TO_LOG_IN: &str = "Press F12 to log in.";
pub const PRESS_TO_OPEN: &str = "Press F12 to open the screen.";
pub const PRESS_EACH_TIME: Rows = &[
    "Press it each time before you type a passphrase. Nothing",
    "true asks for one before that.",
];
pub const DISKS: Rows = &[
    "The disk's passphrase is another one. The node asks for it",
    "only when it starts, and never here.",
];
pub const TRIAL: &str = "This realm is for trying out, and may be erased later.";

/// Instead of the last two texts, after an end of dm: nobody else can say it. The
/// shells ended with it, in the middle of whatever they did.
pub const LOST: Rows = &[
    "dm has started again, and all windows are gone. If a",
    "command was changing something, that may or may not have",
    "happened.",
];

// ---- The fields -----------------------------------------------------------

pub const NAME: &str = "Username:";
pub const PASSPHRASE: &str = "Passphrase:";
pub const NEW_ONE: &str = "New passphrase:";
pub const ONCE_MORE: &str = "Once more:";
/// Below the two, until there is something else to say.
pub const FIRST_TIME: Rows = &["The first time, type your one-time code as the passphrase."];
pub const FIELD_KEYS: &str = "Enter goes on. Escape clears all, and you begin again.";
/// Above that, if there are two boxes to type in.
pub const BOX_KEYS: &str = "Tab and Shift-Tab change the box. Each keeps its text.";
/// Behind a code, until there is something else to say. The rules stay below it.
pub const WAS_A_CODE: Rows = &["This was a one-time code. Now choose your own passphrase."];
pub const RULES: Rows = &[
    "It has 15 to 128 characters, at least 5 of them different.",
    "Do not use the one that opens the disk.",
];

// Below two boxes. Each is one row, so that it takes the place of what stands there
// and moves nothing.
pub const NOT_TYPED: Rows = &["A passphrase has no such character. It wasn't taken."];
pub const NAME_TOO_LONG: Rows = &["A name has at most 63 characters."];
pub const NOT_THE_SAME: Rows = &["The two weren't the same. Type both again."];
/// At Enter in the passphrase's box without a name. The keys stay where they are,
/// since the other box shows its letters.
pub const NO_NAME: Rows = &["Not sent: the name is empty. Shift-Tab leads to it."];
/// At the last Enter, if the first box of a new passphrase has nothing in it. The pad
/// goes there.
pub const EMPTY_BOX: Rows = &["This box is still empty, so nothing was sent."];
/// Nobody could log in with it.
pub const LIKE_A_CODE: Rows = &["That looks like a one-time code. Choose another one."];
/// Before it is asked: nobody has such a passphrase, so no try is spent.
pub const NOT_SENT: Rows = &["Not tried: a passphrase has 15 to 128 characters."];

/// What is wrong with a new passphrase.
pub fn weak(why: Weakness) -> Rows {
    match why {
        Weakness::TOO_SHORT => &["That is too short. It needs at least 15 characters."],
        Weakness::TOO_LONG => &["That is too long. It can have 128 characters at most."],
        Weakness::CHARACTER => &["That has a character that no passphrase can have."],
        Weakness::FEW_DIFFERENT => &["That needs at least 5 different characters."],
        Weakness::LISTED => &["That is one of those that anybody tries first."],
        _ => &["That can't be a passphrase here. Choose another one."],
    }
}

// ---- While it is checked, and what comes of it ------------------------------

pub const CHECKING: &str = "Checking. This can take some seconds.";
pub const CHECKING_STOPS: &str = "F12 stops it, and you begin again.";
pub const SETTING: &str = "Setting the date. This can take some seconds.";

/// A wrong name, a wrong passphrase and a wrong code.
pub const WRONG: Rows = &[
    "That isn't right. Press F12 and try again.",
    "Is Caps Lock on? The keyboard is read as an American one.",
];
pub const NOT_CHECKED: Rows = &["There were too many wrong tries, so this wasn't checked."];
/// Once F12 was pressed.
pub const LETTERS_LATER: &str = "What you type before that is dropped.";

/// How long it takes until the next try is checked.
pub fn next_try(seconds: u64) -> String {
    match seconds {
        1 => String::from("The next try is checked in 1 second."),
        n => format!("The next try is checked in {n} seconds."),
    }
}

pub const SUSPENDED: Rows = &[
    "This account is suspended.",
    "Ask an administrator of the realm.",
];
pub const CODE_USED: Rows = &[
    "That code was already used. If you didn't use it, tell an",
    "administrator at once: somebody else has your account.",
];
pub const CODE_ENDED: Rows = &["That code has ended. An administrator can make a new one."];
/// After a new passphrase, and after any other try.
pub const UNFINISHED_NEW: Rows = &[
    "The login service failed, and may have stored your",
    "passphrase. Press F12, and try the new passphrase first.",
];
pub const UNFINISHED: Rows = &[
    "The login service failed before it was done.",
    "Press F12 and try again.",
];
/// No answer, or one that makes no sense.
pub const NO_ANSWER: Rows = &["The login service gave no answer. Press F12 and try again."];
pub const NO_ANSWER_NEW: Rows = &[
    "The login service gave no answer. Press F12, and try the",
    "new passphrase first: it may be stored.",
];
/// F12 stopped the entry of a new passphrase that was sent already.
pub const STOPPED_NEW: Rows = &["If you just chose a passphrase, try it: it may be stored."];
/// Until the provider has said whether it is ready.
pub const MOMENT: Rows = &["One moment."];
pub const NO_MEMORY: Rows = &["There is no memory for that. Press F12 and try again."];
/// The person isn't an administrator, or somebody else's answer is needed.
pub const NEEDS_A_DATE: Rows = &[
    "The node has no date, so nobody can log in yet. An",
    "administrator has to log in first, and confirm the date.",
];
pub const NOT_ADMINISTRATOR: Rows = &[
    "Only an administrator can confirm the date.",
    "One of them has to log in first.",
];

/// What a call waits for that can't be done now.
pub fn waits(what: WaitsFor) -> Rows {
    match what {
        WaitsFor::START => &["The login service is still starting."],
        WaitsFor::STORAGE => &["The storage server doesn't answer, or the disk is full."],
        WaitsFor::TREE => &["The realm's list of people isn't there yet."],
        WaitsFor::KEYS => &["The key service doesn't answer yet."],
        WaitsFor::RANDOM => &["The service for random numbers doesn't answer yet."],
        WaitsFor::TIME => &["The time service doesn't answer yet."],
        WaitsFor::MEMORY => &["There is no memory free to check a passphrase with."],
        WaitsFor::LOGINS => &["Too many logins are open. One of them has to end first."],
        _ => &["The login service can't do that at the moment."],
    }
}
pub const AWAY: Rows = &["The login service isn't there yet."];
/// Behind these, while nothing is typed.
pub const GOES_ON: &str = "This goes on by itself as soon as it can.";
/// Behind them, once something was sent.
pub const TYPED_IS_GONE: &str = "What you typed is erased. Press F12 and try again.";

pub const RESTORED_SAYS: Rows = &[
    "Its disk was copied, or an older copy was put back. So the",
    "realm's keys are locked, and nobody can log in.",
    "This pad takes no passphrase. Don't type one.",
    "",
    "At first there is one way out: set up a new trial realm.",
];

/// Below it, if somebody's windows are behind the pad.
pub const RESTORED_WINDOWS: &str = "The windows stay locked as long as the keys are.";

// ---- The date -------------------------------------------------------------

pub const CLOCK_SAYS: &str = "The machine's clock says:";
pub const NO_CLOCK: &str = "The machine has no clock that could be read.";
pub const IS_IT_RIGHT: Rows = &[
    "If that is right, press Enter.",
    "If not, type the right one, in this form, and press Enter:",
];
pub const TYPE_IT: Rows = &["Type the date and the time, in this form, and press Enter:"];
pub const FORM: &str = "2026-12-30 21:45";
pub const ALL_UTC: &str = "All times are UTC, and not the time of where you are.";
pub const DATE: &str = "Date:";
pub const NO_SUCH_DATE: Rows = &["That is no date in this form. Type it again."];
pub const CLOCK_MOVED: Rows = &["The clock was changed meanwhile. Look at it again."];
pub const MAYBE_SET: Rows = &["Nobody knows whether the date was set. Answer once more."];
pub const HAS_HAD: &str = "This node has already had this date:";
pub const EARLIER: &str = "You say that it is earlier than that:";
pub const BACK_MEANS: Rows = &["Tokens and certificates that have ended could count again."];
pub const NOT_BACK: &str = "No, I'll type the date again";
pub const YES_BACK: &str = "Yes, set the date back";
pub const CHOICE_KEYS: &str = "The arrows choose, and Enter takes.";

/// The date is before this version was built.
pub fn before_build(build: i64) -> String {
    format!("That is before this version was made, on {}.", date(build))
}

/// A date as the pad shows it and takes it.
pub fn date(seconds: i64) -> String {
    match Moment::from_seconds(seconds) {
        Some(Moment { date, time }) => {
            format!("{date} {:02}:{:02}", time.hour, time.minute)
        }
        None => String::from("an unknown date"),
    }
}

// ---- The lock -------------------------------------------------------------

/// Why the screen is locked.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Why {
    /// Somebody chose it.
    ByHand,
    Idle,
    /// Display SVG started again.
    Display,
    Over(Over),
}

pub fn why(why: Why) -> Rows {
    match why {
        Why::ByHand => &["You locked it."],
        Why::Idle => &["It locked itself, since nobody used it for 15 minutes."],
        Why::Display => &["The screen's server started again."],
        Why::Over(Over::Gone) => &[
            "The login service ended, so nobody can say who is",
            "logged in.",
        ],
        Why::Over(Over::TooOld) => &["You typed your passphrase 24 hours ago."],
        Why::Over(Over::Replaced) => &["You have a new passphrase, or a code for one."],
        Why::Over(Over::Restored) => &["The node was restored."],
        Why::Over(Over::NoToken) => &["The login service didn't renew your login in time."],
        // It is no lock.
        Why::Over(Over::Person) => SUSPENDED,
    }
}

/// The most cells of a name in [`whose`], so that it is one row.
const NAME_IN_ROW: usize = 43;

/// A name that takes at most so many cells. **One that is longer ends with an
/// ellipsis,** so that nobody takes its beginning for somebody else's name.
pub(crate) fn short(name: &str, most: usize) -> String {
    let of = |most| one_line(name.as_bytes(), most);
    match of(most) {
        Ok(line) if !line.cut => line.text,
        Ok(_) => of(most.saturating_sub(1)).map_or(String::new(), |mut line| {
            // It has reserved the room for one more letter.
            line.text.push('…');
            line.text
        }),
        // Without memory nothing is shown.
        Err(_) => String::new(),
    }
}

/// Whose screen it is.
pub fn whose(name: &str, why: Why) -> String {
    let name = short(name, NAME_IN_ROW);
    match why {
        Why::Over(_) => format!("{name} was logged in."),
        Why::ByHand | Why::Idle | Why::Display => format!("{name} is logged in."),
    }
}

// ---- The first pad after a login --------------------------------------------

/// To an administrator who comes back to a locked screen on a node without a date.
/// It is said beside dm's line.
pub const UNDATED: &str = "The node has no date. To set one, log out and in again.";

/// What the first pad says of what happened since the last login: dm's own
/// lines, one for each row.
pub fn notices(opened: &Opened) -> Vec<String> {
    let mut all = Vec::new();
    match opened.wrong_tries {
        0 => {}
        1 => all.push(String::from(
            "There was 1 wrong try with your name since your last login.",
        )),
        n => all.push(format!(
            "There were {n} wrong tries with your name since your last login."
        )),
    }
    if let Some(NewCode { by, made }) = &opened.new_code {
        let when = made.map_or(String::new(), |made| format!(" on {} UTC", date(made)));
        let who = match by {
            None => "The realm's setup",
            Some(maker) => maker.name.as_deref().unwrap_or("Somebody who is gone"),
        };
        all.push(format!("{who} made your one-time code{when}."));
        all.push(String::from("It is used up now."));
    }
    all
}
