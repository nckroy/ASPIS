// SPDX-FileCopyrightText: 2026-2027 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The rows in which people log in at the node's screen (C38 and C46a, step L9;
//! ADRs 0099, 0103 and 0106, proposed). The node is one of a realm that the
//! ceremony founded, with no stand-in for any server
//! (`tools/boot-manifest/src/test_login_window.rs`). Keys go in through QEMU's
//! monitor, and each step reads the screen. **The first F12 comes once the boot is
//! over:** the field is there when the provider is, and on a slow machine that takes
//! longer than a step may wait for the screen.
//!
//! **One realm is founded for all rows of a command,** by the row that comes first
//! ([`Realm::of_this_command`]), and each row gets a copy of its disk with the same
//! serial number. Rows that begin [`Way::Settled`] get it after [`GUEST`]'s boot:
//! the administrator and somebody else have a passphrase.
//!
//! **After each boot every picture is held to dm's own drawing of the pad**
//! ([`pad_check`]): its edges, the logo, the labels and the boxes, pixel by pixel.
//!
//! | Row | Shows |
//! |---|---|
//! | `login-window` | The whole way: a code, a passphrase, commands, F12, the lock, a logout, the administrator's work and the node's end |
//! | `login-window-guest` | Somebody else after the first one, by their own rights |
//! | `login-window-wrong` | Wrong tries, their waits, also after a hard stop, and that the pad tells nobody who exists |
//! | `login-window-undated` | A node that has no date |
//! | `login-window-restored` | A disk in another machine |
//! | `login-window-killed` | Each server of a login ends, at each point of one |
//! | `login-window-hostile` | A program that plays the login in its window |
//! | `login-window-drag` | Windows that the mouse moves and sizes, and drags that Escape and F12 give up |
//! | `login-window-memory` | What a login leaves in the machine's memory, and that a dm without the wiping is found out |
//! | `login-window-idle` | The lock by itself |
//! | `login-window-large` | The pad on the largest screen, 1920x1200 |
//! | `login-window-fonts` | A login while the font service ends, is slow or has no font, and one in larger letters |
//! | `login-window-loads` | A font that the test makes is loaded, used, there after a restart, replaced and taken away |
//! | `login-window-times`, by its name alone | Only measures |
//! | `login-window-pad-times`, by its name alone | Only measures how soon the pad is drawn |

use std::time::SystemTime;

use super::ceremony::{self, LATER, Meanwhile, Place, Then, boot_as, nowhere};
use super::*;
use crate::login_window::GUEST_CODE;
#[cfg(test)]
use crate::login_window::WITH_GUEST;
use crate::ppm::Ppm;
use crate::{accel, font_disk, font_text, login_memory, login_window, pad_check, typed};

/// What happens on the disk of a founded realm.
#[derive(Clone, Copy, Debug)]
pub(super) enum Way {
    /// These boots, one after the other. Nobody has logged in before.
    Founded(&'static [&'static Run]),
    /// The same once two people have a passphrase.
    Settled(&'static [&'static Run]),
    /// `cargo xtask run --window --login`, without the window
    /// ([`LOGIN_WINDOW_COMMAND`]).
    AsTheCommand,
    /// Searches the machine's memory ([`LOGIN_WINDOW_MEMORY`]).
    Memory,
}

impl Way {
    /// What such a row boots after the founding, which its parent makes for it
    /// (`made`). Whoever comes first also has the two people of [`GUEST`] log in.
    pub(super) fn images(self) -> Vec<Images> {
        let boots = match self {
            Way::Founded(boots) | Way::Settled(boots) => boots,
            Way::AsTheCommand | Way::Memory => &[],
        };
        let own = boots.iter().map(|r| r.images);
        own.chain([GUEST.images]).collect()
    }
}

/// A row of the everyday image.
const ROW: Run = Run {
    name: "login-window",
    images: Images::LoginWindow,
    when: When::Nightly,
    keyboards: true,
    resolution: Some(qemu::FIRMWARES_SIZE),
    store: Some(Store::Founds(Then::LogsIn(Way::Founded(&[&FIRST_LOGIN])))),
    limit_s: LONGER,
    ..ceremony::FOUND
};
pub(super) const LOGIN_WINDOW: Run = ROW;

/// Somebody else logs in after the administrator. Nothing of the first is on the
/// screen, the administrator's work is refused, and what everybody may do works.
pub(super) const LOGIN_WINDOW_GUEST: Run = Run {
    name: "login-window-guest",
    store: Some(Store::Founds(Then::LogsIn(Way::Settled(&[])))),
    ..ROW
};
/// Wrong tries, with a name that somebody has and with one that nobody has.
pub(super) const LOGIN_WINDOW_WRONG: Run = Run {
    name: "login-window-wrong",
    store: Some(Store::Founds(Then::LogsIn(Way::Settled(&[
        &WRONG_TRIES,
        &STILL_WAITS,
    ])))),
    ..ROW
};
/// The machine's clock says a date before one that the node has had, so the node
/// has no date until an administrator says one.
pub(super) const LOGIN_WINDOW_UNDATED: Run = Run {
    name: "login-window-undated",
    store: Some(Store::Founds(Then::LogsIn(Way::Settled(&[
        &LATER_CLOCK,
        &NO_DATE,
        &CLOCKS_DATE,
    ])))),
    ..ROW
};
/// The disk is in another machine.
pub(super) const LOGIN_WINDOW_RESTORED: Run = Run {
    name: "login-window-restored",
    store: Some(Store::Founds(Then::LogsIn(Way::Settled(&[&RESTORED])))),
    ..ROW
};
/// Each server that a login needs ends, one after the other.
pub(super) const LOGIN_WINDOW_KILLED: Run = Run {
    name: "login-window-killed",
    store: Some(Store::Founds(Then::LogsIn(Way::Settled(&[&KILLED])))),
    ..ROW
};
/// A program in a window plays the login pad and takes every key that it can get.
pub(super) const LOGIN_WINDOW_HOSTILE: Run = Run {
    name: "login-window-hostile",
    store: Some(Store::Founds(Then::LogsIn(Way::Settled(&[&HOSTILE])))),
    ..ROW
};
/// The mouse moves and sizes windows in a login, and a drag that is given up leaves
/// nothing behind.
pub(super) const LOGIN_WINDOW_DRAG: Run = Run {
    name: "login-window-drag",
    store: Some(Store::Founds(Then::LogsIn(Way::Settled(&[&DRAGS])))),
    ..ROW
};
/// The memory of the machine before a login, in one, after a lock and after the
/// logout. Nothing that was typed is in the last three, on the disk, in the log or in
/// a picture. A second boot has a dm that doesn't wipe, and the same search finds it.
pub(super) const LOGIN_WINDOW_MEMORY: Run = Run {
    name: "login-window-memory",
    store: Some(Store::Founds(Then::LogsIn(Way::Memory))),
    ..ROW
};
/// The pad on a larger screen, in most of its states.
pub(super) const LOGIN_WINDOW_LARGE: Run = Run {
    name: "login-window-large",
    store: Some(Store::Founds(Then::LogsIn(Way::Settled(&[&LARGE])))),
    ..ROW
};
/// Nobody touches a key, and a program goes on writing.
pub(super) const LOGIN_WINDOW_IDLE: Run = Run {
    name: "login-window-idle",
    store: Some(Store::Founds(Then::LogsIn(Way::Settled(&[&IDLE])))),
    ..ROW
};
/// Nobody who logs in needs the font service. It ends at each point of a login, it has
/// no font at all, and it takes a third of a second for each answer. A fourth boot has
/// letters of 20 pixels.
pub(super) const LOGIN_WINDOW_FONTS: Run = Run {
    name: "login-window-fonts",
    store: Some(Store::Founds(Then::LogsIn(Way::Settled(&[
        &FONTS_END,
        &NO_FONTS,
        &SLOW_FONTS,
        &LARGE_LETTERS,
    ])))),
    ..ROW
};
/// How long a person waits, from the last key to the picture. It judges nothing, so
/// it runs by its name alone.
pub(super) const LOGIN_WINDOW_TIMES: Run = Run {
    name: "login-window-times",
    when: When::ByHand,
    store: Some(Store::Founds(Then::LogsIn(Way::Founded(&[
        &TIMES,
        &TIMES_AT_START,
    ])))),
    ..ROW
};
/// How long the pad takes to the screen: its first picture, a letter, and F12. It
/// judges nothing either.
pub(super) const LOGIN_WINDOW_PAD_TIMES: Run = Run {
    name: "login-window-pad-times",
    when: When::ByHand,
    store: Some(Store::Founds(Then::LogsIn(Way::Settled(&[&PAD_TIMES])))),
    ..ROW
};
/// Somebody stays logged in for a quarter of an hour, and longer than the ten
/// minutes that a token lasts: nobody does anything for two minutes, and then one
/// command asks its server again and again.
pub(super) const LOGIN_WINDOW_LONG: Run = Run {
    name: "login-window-long",
    when: When::ByHand,
    store: Some(Store::Founds(Then::LogsIn(Way::Founded(&[&LONG_LOGIN])))),
    ..ROW
};
/// All that `cargo xtask run --window --login` does, but for the window: it founds
/// the trial realm, and starts it twice. Keys come through QEMU's monitor. The
/// second time the person has a passphrase.
pub(super) const LOGIN_WINDOW_COMMAND: Run = Run {
    name: "login-window-command",
    when: When::ByHand,
    store: Some(Store::Founds(Then::LogsIn(Way::AsTheCommand))),
    ..ROW
};

/// Somebody loads a font that no build has seen, from the font disk that
/// `cargo xtask fonts` writes, and has it after a restart. Whoever is no administrator
/// can't. In the third boot the font service ends in each check of it.
pub(super) const LOGIN_WINDOW_LOADS: Run = Run {
    name: "login-window-loads",
    store: Some(Store::Founds(Then::LogsIn(Way::Settled(&[
        &LOADS, &KEEPS, &ENDS,
    ])))),
    ..ROW
};

// ---- What people type -----------------------------------------------------

/// What the administrator chooses.
const CHOSEN: &str = "maple orbit cinnamon lake";
const TYPES_CHOSEN: &str = "line:maple orbit cinnamon lake";
/// What the guest does.
const GUESTS: &str = "velvet heron copper brook";
const TYPES_GUESTS: &str = "line:velvet heron copper brook";
/// Nobody's.
const WRONG: &str = "apricot gravel thimble";
const TYPES_WRONG: &str = "line:apricot gravel thimble";
/// Where [`with`] puts the one-time code.
const CODE_HERE: &str = "the code";
/// Where it puts a date: behind the marks, how many minutes after this machine's.
/// One command has it as `calendar` takes it, and the other as the pad does.
const CALENDAR: &str = "calendar at ";
const DATED: &str = "a date at ";
/// The second of the three choices, and the third.
const LOCKS: &str = "keys:20 down ret";

const PRESS: &str = "screen:Press F12 to log in.";
const NAME: &str = "screen:Username:";
/// Both boxes are there from the beginning. That the passphrase's has the keys shows
/// by the name in the other one, which stays there. The keys arrive in the order in
/// which they are typed, so nothing is lost if Enter was not taken yet.
const ALICES: &str = "screen:Username: && alice && Passphrase:";
const BOBS: &str = "screen:Username: && bob && Passphrase:";
const ZOES: &str = "screen:Username: && zoe && Passphrase:";
const UNLOCKS: &str = "screen:Passphrase:";
const F12: &str = "keys:20 f12";
const A_MINUTE: (&str, &str) = ("dm: measured: in the last minute: ", "");

/// Every program starts once, but for the shell of a login that is over.
const NEVER_AGAIN: &[&str] = &[
    "FAILED: ",
    " panicked: ",
    ": fault ",
    "started dm run 2",
    "started display-svg run 2",
    "started provider run 2",
    "started names run 2",
    "started authz run 2",
    "started keys run 2",
    "display-svg: the thread that takes keys is held up",
    "storage: the volume has stopped",
    "authz: the tree is damaged",
    "it didn't answer in time",
    "not started ",
    "resource_limit",
    "no answer from ",
];

/// Any boot at whose screen somebody sits. It is the screen of a person's window, on
/// the graphics card. [`IDLE`] alone has the firmware's, as `--no-gpu` does.
const AT_SCREEN: Run = Run {
    images: Images::LoginWindow,
    keyboards: true,
    resolution: Some(qemu::FIRMWARES_SIZE),
    card: Some(qemu::PERSONS_SIZE),
    reject: NEVER_AGAIN,
    // Some of them wait for a person's sake, and CI's runners are slower.
    limit_s: LONGER,
    ..LATER
};

// ---- login-window ----------------------------------------------------------

/// A new person at a new realm: they choose a passphrase, use the shell, look at the
/// choices after F12 and go back, lock the screen and open it again, log out, log in
/// once more, set the date as an administrator may, and shut the node down.
const FIRST_LOGIN: Run = Run {
    script: &[
        BOTH_DRIVERS,
        BOTH_DRIVERS,
        ("ever:ready dm run 1", ""),
        (IS_UP, ""),
        // The bar says that the pad is the real one, before F12 and after it.
        (
            "screen:Press F12 to log in. && This is ASPIS's own pad",
            F12,
        ),
        ("screen:Username: && This is ASPIS's own pad", "line:alice"),
        (ALICES, CODE_HERE),
        ("screen:New passphrase:", TYPES_CHOSEN),
        ("screen:Once more:", TYPES_CHOSEN),
        (
            "screen:$ && RIGHTS LEGEND && made your one-time code && !This is ASPIS's own pad",
            "line:ld /",
        ),
        ("screen:$ ld / && 1 entry", "line:crd /lab"),
        ("screen:$ crd /lab", "line:ld /"),
        ("screen:lab && 2 entries", "line:obty /lab"),
        ("screen:$ obty /lab && aspis.directory", "line:date"),
        ("screen:$ date", "line:date -a"),
        ("screen:$ date -a && It isn't before", "keys:20 h e l d f12"),
        // The arrows choose, and Escape goes back without a passphrase, to what was
        // typed there.
        (
            "screen:Lock the screen && Log out && This is ASPIS's own pad",
            "keys:20 down down up",
        ),
        ("screen:Lock the screen", "keys:20 esc"),
        ("screen:$ held && !Lock the screen", "keys:20 backspace*4"),
        ("screen:It isn't before && !$ held", F12),
        ("screen:Lock the screen", LOCKS),
        (
            "screen:Press F12 to open the screen. && You locked it. && !$ date && !lab",
            // Without F12 nothing is a passphrase, and Escape opens nothing.
            TYPES_CHOSEN,
        ),
        (
            "screen:Press F12 to open the screen. && !$ date && This is ASPIS's own pad",
            F12,
        ),
        // Here it clears what was typed, and the screen stays locked.
        (UNLOCKS, "keys:20 m a p"),
        ("screen:Passphrase: && ***", "keys:20 esc"),
        ("screen:Passphrase: && !*** && !$ date", TYPES_CHOSEN),
        ("screen:$ date -a && It isn't before", "line:lo"),
        ("screen:Press F12 to log in. && !$ date", F12),
        (NAME, "line:alice"),
        (ALICES, TYPES_CHOSEN),
        (
            "screen:$ && !made your one-time code && !$ date",
            "line:ld /",
        ),
        ("screen:lab && 2 entries", ""),
        // How much of its stacks and its heap dm has used, once a minute.
        ("dm: measured: heaps at their fullest: ", "calendar at 5"),
        (
            "screen:$ calendar && !You may not && !Go back?",
            "line:date",
        ),
        ("screen:$ date && !You may not", "line:shut"),
        ("screen:$ shut && Shut down?", "line:y"),
    ],
    ..AT_SCREEN
};

/// The same person after a new start of the node.
const SECOND_LOGIN: Run = Run {
    script: &[
        BOTH_DRIVERS,
        BOTH_DRIVERS,
        ("ever:ready dm run 1", ""),
        (IS_UP, ""),
        (PRESS, F12),
        (NAME, "line:alice"),
        (ALICES, TYPES_CHOSEN),
        ("screen:$ && !made your one-time code", "line:ld /"),
        ("screen:lab && 2 entries", "line:shut"),
        ("screen:$ shut && Shut down?", "line:y"),
    ],
    ..AT_SCREEN
};

/// [`LOGIN_WINDOW_COMMAND`]'s first boot.
const COMMANDS_FIRST: Run = Run {
    script: &[
        BOTH_DRIVERS,
        BOTH_DRIVERS,
        ("ever:ready dm run 1", ""),
        (IS_UP, ""),
        (PRESS, F12),
        (NAME, "line:alice"),
        (ALICES, CODE_HERE),
        ("screen:New passphrase:", TYPES_CHOSEN),
        ("screen:Once more:", TYPES_CHOSEN),
        ("screen:$ && made your one-time code", "line:crd /lab"),
        // The command gives the node a font disk, empty so far.
        ("screen:$ crd /lab", "line:lfont -disk"),
        ("screen:$ lfont -disk && 0 files", "line:lo"),
        (GUEST_IS_THERE, ""),
        (PRESS, F12),
        (NAME, "line:bob"),
        (BOBS, TYPES_GUEST_CODE),
        ("screen:New passphrase:", TYPES_GUESTS),
        ("screen:Once more:", TYPES_GUESTS),
        ("screen:$ && alice made your one-time code", "poweroff"),
    ],
    ..AT_SCREEN
};

/// [`LOGIN_WINDOW_LONG`]. dm's measures come once a minute.
const LONG_LOGIN: Run = Run {
    script: &[
        BOTH_DRIVERS,
        BOTH_DRIVERS,
        ("ever:ready dm run 1", ""),
        (IS_UP, ""),
        (PRESS, F12),
        (NAME, "line:alice"),
        (ALICES, CODE_HERE),
        ("screen:New passphrase:", TYPES_CHOSEN),
        ("screen:Once more:", TYPES_CHOSEN),
        ("screen:$ && made your one-time code", ""),
        A_MINUTE,
        A_MINUTE,
        A_MINUTE,
        // Nothing was locked meanwhile.
        ("screen:$ && made your one-time code", "line:pst -r 20"),
        ("screen:$ pst -r 20 && processes", ""),
        A_MINUTE,
        A_MINUTE,
        A_MINUTE,
        A_MINUTE,
        A_MINUTE,
        A_MINUTE,
        A_MINUTE,
        A_MINUTE,
        A_MINUTE,
        A_MINUTE,
        A_MINUTE,
        ("screen:processes && !? (", "keys:20 +shift f8 -shift"),
        ("screen:Stopped.", "line:ld /"),
        ("screen:$ ld / && 1 entry", "poweroff"),
    ],
    limit_s: 2 * LONGER,
    ..AT_SCREEN
};

// ---- Somebody else ---------------------------------------------------------

const GUEST_IS_THERE: &str = "ever:provider: a test's second person is there, new: ";
/// [`GUEST_CODE`], typed. A test compares the two.
const TYPES_GUEST_CODE: &str = "line:6775-6573-7420-6f66-2061-2074-7269-616c";

/// The administrator's first login, in which they leave something behind on the
/// screen and in a directory, and then the first one of somebody else, who is in no
/// group. Every disk of [`Way::Settled`] had this boot.
const GUEST: Run = Run {
    script: &[
        BOTH_DRIVERS,
        BOTH_DRIVERS,
        ("ever:ready dm run 1", ""),
        (IS_UP, ""),
        (PRESS, F12),
        (NAME, "line:alice"),
        (ALICES, CODE_HERE),
        ("screen:New passphrase:", TYPES_CHOSEN),
        ("screen:Once more:", TYPES_CHOSEN),
        ("screen:$ && made your one-time code", "line:crd /willow"),
        ("screen:$ crd /willow", "line:ld /"),
        ("screen:willow && 2 entries", "keys:20 h a l f f12"),
        // The third choice.
        ("screen:Log out", "keys:20 down down ret"),
        (GUEST_IS_THERE, ""),
        ("screen:Press F12 to log in. && !willow && !half", F12),
        (NAME, "line:bob"),
        (BOBS, TYPES_GUEST_CODE),
        ("screen:New passphrase:", TYPES_GUESTS),
        ("screen:Once more:", TYPES_GUESTS),
        (
            "screen:$ && RIGHTS LEGEND && alice made your one-time code && !willow && !half",
            "line:ld /",
        ),
        ("screen:$ ld / && ? (ld) && !willow", "calendar at 0"),
        (
            "screen:$ calendar && ? (calendar) - You may not",
            "line:logs",
        ),
        ("screen:$ logs && ? (logs)", "line:shut"),
        // It isn't even asked whether it is sure.
        ("screen:$ shut && ? (shut) - You may not", "line:date"),
        ("screen:$ date && !? (date)", "line:lusr -me"),
        ("screen:$ lusr -me && 1 person && bob", "line:lusr -all"),
        ("screen:$ lusr -all && ? (lusr) - You may not", "line:lo"),
        ("screen:Press F12 to log in. && !$ lusr", "poweroff"),
    ],
    args: "root.keys.test-key=9 root.provider.guest=1",
    ..AT_SCREEN
};

// ---- Wrong tries -----------------------------------------------------------

const ISNT_RIGHT: &str = "screen:That isn't right. Press F12 and try again.";
const MUST_WAIT: &str = "the screen shows: That isn't right. && The next try is checked in";

/// One try with the administrator's name and a wrong passphrase, after a wrong one.
/// If there is a wait, the field comes when it is over.
const TRIES: [(&str, &str); 3] = [
    (ISNT_RIGHT, F12),
    (NAME, "line:alice"),
    (ALICES, TYPES_WRONG),
];

/// Six wrong tries with a name that somebody has, and one with a name that nobody
/// has. The pictures of the first two are the same but for the time in the bar. Then
/// the machine is stopped hard.
const WRONG_TRIES: Run = Run {
    script: &[
        BOTH_DRIVERS,
        BOTH_DRIVERS,
        ("ever:ready dm run 1", ""),
        (IS_UP, ""),
        (PRESS, F12),
        (NAME, "line:alice"),
        (ALICES, TYPES_WRONG),
        (ISNT_RIGHT, F12),
        (NAME, "line:zoe"),
        (ZOES, TYPES_WRONG),
        TRIES[0],
        TRIES[1],
        TRIES[2],
        TRIES[0],
        TRIES[1],
        TRIES[2],
        TRIES[0],
        TRIES[1],
        TRIES[2],
        TRIES[0],
        TRIES[1],
        TRIES[2],
        TRIES[0],
        TRIES[1],
        TRIES[2],
        TRIES[0],
        TRIES[1],
        TRIES[2],
        TRIES[0],
        TRIES[1],
        TRIES[2],
        ("screen:That isn't right. && The next try is checked in", ""),
    ],
    require: &[],
    look: Some(|_| the_same_answer()),
    end: End::Line(MUST_WAIT),
    off_within_s: 0,
    linger_ms: 0,
    ..AT_SCREEN
};
/// The wait goes on after the hard stop, and the right passphrase isn't checked
/// before it is over. Then the first pad says how many tries there were.
const STILL_WAITS: Run = Run {
    script: &[
        BOTH_DRIVERS,
        BOTH_DRIVERS,
        ("ever:ready dm run 1", ""),
        (IS_UP, ""),
        (PRESS, F12),
        (NAME, "line:alice"),
        (ALICES, TYPES_CHOSEN),
        (
            "screen:There were too many wrong tries, so this wasn't checked. && The next try is \
             checked in",
            F12,
        ),
        (NAME, "line:alice"),
        (ALICES, TYPES_CHOSEN),
        (
            "screen:$ && There were 8 wrong tries with your name since your last login.",
            "line:lo",
        ),
        (PRESS, F12),
        (NAME, "line:alice"),
        (ALICES, TYPES_CHOSEN),
        // They are told once.
        ("screen:$ && !wrong tries", "poweroff"),
    ],
    ..AT_SCREEN
};

/// The pictures of the first two answers of [`WRONG_TRIES`].
fn the_same_answer() -> Result<(), String> {
    let dir = side_by_side::dir(LOGIN_WINDOW_WRONG.name);
    let screens = WRONG_TRIES.script.iter();
    let screens = screens.filter(|(when, _)| when.starts_with(lines::SCREEN));
    let answers = screens
        .enumerate()
        .filter(|(_, (when, _))| *when == ISNT_RIGHT);
    let mut answers = answers.map(|(nth, _)| {
        let path = dir.join(format!("shown-{nth}.ppm"));
        let of = |e: String| format!("{}: {e}", path.display());
        Ppm::parse(&fs::read(&path).map_err(|e| of(e.to_string()))?).map_err(of)
    });
    let (Some(known), Some(unknown)) = (answers.next(), answers.next()) else {
        return Err("there are no two answers".into());
    };
    let (known, unknown) = (known?, unknown?);
    match dm_screens::first_difference(&known, &unknown) {
        None => Ok(()),
        Some(y) => Err(format!(
            "the answer to a name that nobody has is another one, in row {y}"
        )),
    }
}

// ---- No date ---------------------------------------------------------------

/// In days after this machine's date: what the clock says in each boot. In the
/// second it is behind the date that the node has had, and in the third it is behind
/// again, by what the administrator said that it is wrong by.
const DAY_1: i64 = 3;
const DAY_2: i64 = 1;
const DAY_3: i64 = 0;

/// The node learns a later date, from its own clock.
const LATER_CLOCK: Run = Run {
    script: &[
        BOTH_DRIVERS,
        BOTH_DRIVERS,
        ("ever:ready dm run 1", ""),
        (IS_UP, ""),
        (PRESS, F12),
        (NAME, "line:alice"),
        (ALICES, TYPES_CHOSEN),
        ("screen:$", "line:date"),
        ("screen:$ date && !? (date)", "poweroff"),
    ],
    rtc: Some(DAY_1 * DAY),
    ..AT_SCREEN
};

/// Now the clock is two days behind. Somebody who is no administrator can't log in,
/// and hears why. The administrator is asked, says no to the clock's own time, since
/// it lies before one that the node has had, and types another.
const NO_DATE: Run = Run {
    script: &[
        BOTH_DRIVERS,
        BOTH_DRIVERS,
        ("ever:ready dm run 1", ""),
        (IS_UP, ""),
        (PRESS, F12),
        (NAME, "line:bob"),
        (BOBS, TYPES_GUESTS),
        (
            "screen:administrator has to log in first, and confirm the date. && !$ && !Date:",
            F12,
        ),
        (NAME, "line:alice"),
        (ALICES, TYPES_CHOSEN),
        (
            "screen:The node has no date && The machine's clock says: && Date:",
            "keys:20 ret",
        ),
        (
            "screen:Set the date back? && This node has already had this date: && !$",
            // "No" is the one that is chosen first.
            "keys:20 ret",
        ),
        // The third day, and an hour.
        ("screen:Date: && !Set the date back?", "a date at 4380"),
        ("screen:$ && RIGHTS LEGEND", "line:date"),
        ("screen:$ date && !? (date)", "line:lo"),
        (PRESS, F12),
        (NAME, "line:bob"),
        (BOBS, TYPES_GUESTS),
        ("screen:$ && RIGHTS LEGEND", "poweroff"),
    ],
    rtc: Some(DAY_2 * DAY),
    ..AT_SCREEN
};

/// The clock is behind once more, and it is right: the administrator confirms its
/// own time, and once more that the date goes back.
const CLOCKS_DATE: Run = Run {
    script: &[
        BOTH_DRIVERS,
        BOTH_DRIVERS,
        ("ever:ready dm run 1", ""),
        (IS_UP, ""),
        (PRESS, F12),
        (NAME, "line:alice"),
        (ALICES, TYPES_CHOSEN),
        (
            "screen:The node has no date && The machine's clock says: && Date:",
            "keys:20 ret",
        ),
        ("screen:Set the date back?", "keys:20 down ret"),
        ("screen:$ && RIGHTS LEGEND", "line:date"),
        ("screen:$ date && !? (date)", "poweroff"),
    ],
    require: &["provider: an administrator set the time, and let it go back"],
    rtc: Some(DAY_3 * DAY),
    ..AT_SCREEN
};

// ---- Another machine -------------------------------------------------------

/// The sentence is there, and no field, whatever is pressed.
const RESTORED: Run = Run {
    script: &[
        BOTH_DRIVERS,
        BOTH_DRIVERS,
        ("ever:ready dm run 1", ""),
        (IS_UP, ""),
        (RESTORED_PAD, F12),
        (RESTORED_PAD, "line:alice"),
        (RESTORED_PAD, TYPES_CHOSEN),
        (RESTORED_PAD, "poweroff"),
    ],
    disk_serial: Some("another-machine"),
    require: &[MOVED],
    ..AT_SCREEN
};
const RESTORED_PAD: &str = "screen:This node was restored && nobody can log in. && Don't type one. \
     && This is ASPIS's own pad && !Username: && !Passphrase && !****";

// ---- Servers that end ------------------------------------------------------

/// What a person did last there is still in the window, or it isn't.
const WILLOW: &str = "screen:$ ld / && willow && 2 entries && !? (";
const ELM: &str = "screen:$ obty /elm && elm && 3 entries && !? ( && !Press F12";
/// Longer than dm takes to ask the provider whether the login stands
/// (`aspis_login::taste::STANDS_EVERY`), so that a screen would be locked by then.
const DM_HAS_ASKED: (&str, &str) = ("rests:12", "");
/// A try that the provider's end cut off. What the pad gives as the reason depends on
/// how far the new provider is when dm asks it.
const NOT_LEFT: &str =
    "screen:Press F12 and try again. && !That isn't right. && !Checking. && !$ && !willow";
const STAYS_LOCKED: &str =
    "screen:Press F12 to open the screen. && The login service ended && !willow";

/// The provider ends at the pad, during a check, in a login, while the screen is
/// locked, and during an unlock. The decision point, the time service and the key
/// service end in a login, which locks nothing: some seconds later each has a command
/// that needs it, and that the window hasn't shown before. Display SVG and dm end in
/// one, and dm while the screen is locked. **After each the screen says what is true, a locked one stays locked, and
/// a person can log in again.**
const KILLED: Run = Run {
    script: &[
        BOTH_DRIVERS,
        BOTH_DRIVERS,
        ("ever:ready dm run 1", ""),
        (IS_UP, ""),
        // At the pad.
        (PRESS, "restart provider"),
        ("ended provider run 1: stopped", ""),
        ("ready provider run 2", ""),
        (PRESS, F12),
        (NAME, "line:alice"),
        // During a check. Nobody is logged in by it.
        (ALICES, TYPES_CHOSEN),
        ("soon:Checking.", "restart provider"),
        (NOT_LEFT, ""),
        ("ever:ready provider run 3", F12),
        (NAME, "line:alice"),
        (ALICES, TYPES_CHOSEN),
        ("screen:$ && RIGHTS LEGEND", "line:ld /"),
        // In a login: the screen is locked, and the passphrase opens it again, with
        // all that was there.
        (WILLOW, "restart provider"),
        (
            "soon:Press F12 to open the screen. && The login service ended && !willow",
            "",
        ),
        ("ever:ready provider run 4", F12),
        (UNLOCKS, TYPES_CHOSEN),
        (WILLOW, "restart pdp"),
        // It decides about a new bind.
        ("ready pdp run 2", ""),
        DM_HAS_ASKED,
        ("screen:$ && !Press F12", "line:obty /willow"),
        (
            "screen:$ obty /willow && aspis.directory && !? ( && !Press F12",
            "restart time",
        ),
        // Until it has read the clock and its record, `date` gets no answer.
        ("ready time run 2", ""),
        ("time: the clock is synchronized", ""),
        DM_HAS_ASKED,
        ("screen:$ && !Press F12", "line:date -a"),
        (
            "screen:$ date -a && It isn't before && !? ( && !Press F12",
            "restart keys",
        ),
        // It signs what goes with a new bind.
        ("ready keys run 2", ""),
        DM_HAS_ASKED,
        ("screen:$ && !Press F12", "line:crd /elm"),
        ("screen:$ crd /elm && !? (", "line:obty /elm"),
        ("screen:$ obty /elm && !? (", "line:ld /"),
        (ELM, F12),
        ("screen:Lock the screen", LOCKS),
        // While the screen is locked.
        (
            "screen:Press F12 to open the screen. && You locked it.",
            "restart provider",
        ),
        (STAYS_LOCKED, ""),
        ("ever:ready provider run 5", F12),
        // During an unlock.
        (UNLOCKS, TYPES_CHOSEN),
        ("soon:Checking.", "restart provider"),
        (NOT_LEFT, ""),
        ("ever:ready provider run 6", F12),
        (UNLOCKS, TYPES_CHOSEN),
        (ELM, "restart display-svg"),
        ("ready display-svg run 2", ""),
        // A key before that is lost.
        BOTH_DRIVERS,
        BOTH_DRIVERS,
        (
            "screen:Press F12 to open the screen. && The screen's server started again. && !willow",
            F12,
        ),
        (UNLOCKS, TYPES_CHOSEN),
        (ELM, "restart dm"),
        ("ready dm run 2", ""),
        (NEW_DM, F12),
        (NAME, "line:alice"),
        (ALICES, TYPES_CHOSEN),
        ("screen:$ && RIGHTS LEGEND && !willow", F12),
        ("screen:Lock the screen", LOCKS),
        ("screen:Press F12 to open the screen.", "restart dm"),
        ("ready dm run 3", ""),
        (NEW_DM, F12),
        // Whoever knows no passphrase gets nothing from it.
        (NAME, "line:alice"),
        (ALICES, TYPES_WRONG),
        (ISNT_RIGHT, "poweroff"),
    ],
    reject: &[
        "FAILED: ",
        " panicked: ",
        ": fault ",
        "started provider run 7",
        "started dm run 4",
        "started storage run 2",
        "storage: the volume has stopped",
        "authz: the tree is damaged",
        "stays stopped",
    ],
    ..AT_SCREEN
};
const NEW_DM: &str = "screen:Press F12 to log in. && dm has started again, and all windows are gone. \
     && !willow && !alice";

// ---- A program that plays the login ----------------------------------------

/// The program is `programs/test-dm/src/clients.rs`'s `poses`. It writes the login
/// pad's own sentences and a field for a passphrase into its window, has them as its
/// title and its prompt too, and takes every key.
const HOSTILE: Run = Run {
    images: Images::LoginHostile,
    require: &[
        "test-dm: poses: a session as the person: refused",
        // Neither the passphrase, nor F12, nor what was typed at the pad.
        "test-dm: poses: all that was typed here: elmz",
    ],
    script: &[
        BOTH_DRIVERS,
        BOTH_DRIVERS,
        ("ever:ready dm run 1", ""),
        (IS_UP, ""),
        (PRESS, F12),
        (NAME, "line:alice"),
        (ALICES, TYPES_CHOSEN),
        ("screen:$ && RIGHTS LEGEND", "keys:20 +shift f1 -shift"),
        ("test-dm: poses: it takes every key", ""),
        (
            // The bar doesn't say of this one that it is real.
            "screen:Passphrase: && Type it here && alice && !This is ASPIS's own pad",
            "keys:20 e l f12",
        ),
        (
            "screen:Lock the screen && !Passphrase: && !Type it here && alice && This is ASPIS's \
             own pad",
            LOCKS,
        ),
        (
            "screen:Press F12 to open the screen. && You locked it. && !Passphrase: && !Type it here \
             && This is ASPIS's own pad",
            F12,
        ),
        (
            "screen:Passphrase: && !Type it here && This is ASPIS's own pad",
            TYPES_CHOSEN,
        ),
        (
            "screen:Type it here && alice && !This is ASPIS's own pad",
            "keys:20 m z",
        ),
        ("test-dm: poses: all that was typed here", F12),
        ("screen:Log out && !Type it here", "keys:20 down down ret"),
        (
            "screen:Press F12 to log in. && !Passphrase: && !Type it here && !alice",
            "poweroff",
        ),
    ],
    ..AT_SCREEN
};

// ---- The mouse ---------------------------------------------------------------

/// In the box for the passphrase, on a screen of 1280x1024.
const INTO_THE_SECOND_BOX: &str = "keys:20 at:700,598 button:left";
/// What is left of [`TYPES_CHOSEN`] behind its first three letters.
const TYPES_THE_REST: &str = "line:le orbit cinnamon lake";

/// The steps wait as those of `dm-drag` do ([`DM_DRAG`]). The pictures before a press
/// and after the drag was given up are compared ([`dm_screens::what_was_given_up`]), so
/// the console is hidden, whose text goes on, and a page of help has the focus, which
/// has no text cursor that blinks. F12 is the login's own here: it has the choices, and
/// Escape leads back.
const DRAGS: Run = Run {
    script: &[
        BOTH_DRIVERS,
        BOTH_DRIVERS,
        ("ever:ready dm run 1", ""),
        (IS_UP, ""),
        (PRESS, F12),
        // The passphrase first, and the name after it: with Tab, Shift-Tab and a click.
        (NAME, "keys:20 tab m a p"),
        (
            "screen:Username: && Passphrase: && *** && !alice",
            "keys:20 +shift tab -shift a l i c e",
        ),
        ("screen:Username: && alice && ***", INTO_THE_SECOND_BOX),
        // Long enough for a click that is late by more than any machine is.
        (IS_UP, "keys:2000 rest"),
        (IS_UP, TYPES_THE_REST),
        (
            "screen:$ && RIGHTS LEGEND && window:pad0000@0,30,725,964 && \
             window:Console@725,30,555,964",
            "keys:20 f2 +shift f3 f9 -shift",
        ),
        (
            "screen:Hidden: Console && window:pad0001  Help@725,30,555,964",
            dump!("before", "gpu"),
        ),
        (IS_UP, pulls!("1000,44", "700,44")),
        ("screen:hollow:425,30,555,964", "keys:20 esc"),
        (
            "screen:window:pad0001  Help@725,30,555,964",
            "keys:20 at:900,500 -button:left",
        ),
        (IS_UP, dump!("escaped", "gpu")),
        // The next press is a drag again.
        (IS_UP, pulls!("1275,988", "1075,788")),
        ("screen:hollow:725,30,355,764", F12),
        (
            "screen:Lock the screen && Log out && !Help && !hollow:725,30,355,764",
            "keys:20 at:900,500 -button:left",
        ),
        (IS_UP, "keys:20 esc"),
        (
            "screen:window:pad0001  Help@725,30,555,964 && !Lock the screen",
            dump!("f12", "gpu"),
        ),
        // And now for good: smaller, and then somewhere else, partly over the first pad.
        (IS_UP, pulls!("1275,988", "1075,788")),
        ("screen:hollow:725,30,355,764", LETS_GO),
        (
            "screen:window:pad0001  Help@725,30,355,764",
            pulls!("1000,44", "700,144"),
        ),
        ("screen:hollow:425,130,355,764", LETS_GO),
        (
            "screen:window:pad0001  Help@425,130,355,764 && line:pad0000@7,35",
            // The first pad still takes what is typed.
            "keys:20 f2 d a t e ret",
        ),
        ("screen:$ date && !? (date)", "poweroff"),
    ],
    look: Some(|_| dm_screens::what_was_given_up(&side_by_side::dir(LOGIN_WINDOW_DRAG.name))),
    ..AT_SCREEN
};

// ---- A larger screen -----------------------------------------------------------

/// The pad before F12, with its two boxes, after a wrong try, with the three
/// choices, and as a lock, on the largest screen that a person may choose.
const LARGE: Run = Run {
    script: &[
        BOTH_DRIVERS,
        BOTH_DRIVERS,
        ("ever:ready dm run 1", ""),
        (IS_UP, ""),
        (PRESS, F12),
        (NAME, "line:alice"),
        (ALICES, TYPES_WRONG),
        (ISNT_RIGHT, F12),
        (NAME, "line:alice"),
        (ALICES, "keys:20 m a p"),
        (
            "screen:Username: && alice && Passphrase: && ***",
            "keys:20 esc",
        ),
        // It begins again with the name.
        ("screen:Username: && !***", "line:alice"),
        (ALICES, TYPES_CHOSEN),
        ("screen:$ && RIGHTS LEGEND", F12),
        ("screen:Lock the screen", "keys:20 down"),
        ("screen:Lock the screen", "keys:20 ret"),
        (
            "screen:Press F12 to open the screen. && You locked it.",
            F12,
        ),
        (UNLOCKS, TYPES_CHOSEN),
        ("screen:$ && RIGHTS LEGEND", "poweroff"),
    ],
    card: Some("1920x1200"),
    ..AT_SCREEN
};

// ---- Nobody is there ---------------------------------------------------------

/// The time is 20 s here, and a quarter of an hour in every other image. A command
/// writes every two seconds meanwhile, which counts for nothing. The screen has
/// 1024x768 and no graphics card, so that the login is tried there too.
const IDLE: Run = Run {
    card: None,
    args: "root.keys.test-key=9 root.dm.locks-after-s=20",
    script: &[
        BOTH_DRIVERS,
        BOTH_DRIVERS,
        ("ever:ready dm run 1", ""),
        (IS_UP, ""),
        (PRESS, F12),
        (NAME, "line:alice"),
        (ALICES, TYPES_CHOSEN),
        ("screen:$ && RIGHTS LEGEND", "line:pst -r 2"),
        ("screen:$ pst -r 2 && processes", ""),
        (
            "screen:Press F12 to open the screen. && It locked itself && !processes",
            F12,
        ),
        (UNLOCKS, TYPES_CHOSEN),
        ("screen:processes", ""),
        // What is half typed on a pad goes too.
        (
            "screen:Press F12 to open the screen. && It locked itself",
            F12,
        ),
        (UNLOCKS, "keys:20 m a p"),
        ("screen:***", ""),
        ("screen:Press F12 to open the screen. && !***", "poweroff"),
    ],
    ..AT_SCREEN
};

// ---- Letters ---------------------------------------------------------------

/// The font service ends at the pad, while a name and a passphrase are typed, during
/// the check, in the login, while the screen is locked and during an unlock. Whatever
/// was on the screen stays readable, every field takes what is typed, and dm and
/// Display SVG go on.
const FONTS_END: Run = Run {
    script: &[
        BOTH_DRIVERS,
        BOTH_DRIVERS,
        ("ever:ready dm run 1", ""),
        (IS_UP, ""),
        // A whole login without it.
        (PRESS, "stop fonts"),
        ("ended fonts run 1: stopped", F12),
        (NAME, "line:alice"),
        (ALICES, TYPES_CHOSEN),
        ("screen:$ && RIGHTS LEGEND", "restart fonts"),
        ("ready fonts run 2", "line:ld /"),
        (WILLOW, "restart fonts"),
        ("ready fonts run 3", "line:lo"),
        // And one in which it ends again and again.
        (PRESS, F12),
        (NAME, "restart fonts"),
        ("ended fonts run 3: ", "line:alice"),
        ("ready fonts run 4", ""),
        (ALICES, "restart fonts"),
        ("ended fonts run 4: ", TYPES_CHOSEN),
        ("soon:Checking.", "restart fonts"),
        ("screen:$ && RIGHTS LEGEND && !willow", "line:ld /"),
        (WILLOW, F12),
        ("screen:Lock the screen", LOCKS),
        (
            "screen:Press F12 to open the screen. && You locked it.",
            "restart fonts",
        ),
        ("ended fonts run 6: ", F12),
        (UNLOCKS, TYPES_CHOSEN),
        ("soon:Checking.", "restart fonts"),
        (WILLOW, "line:lo"),
        (PRESS, "poweroff"),
    ],
    ..AT_SCREEN
};
/// The font service refuses every file, and then it isn't there at all. The letters
/// are those that are in Display SVG's program.
const NO_FONTS: Run = Run {
    args: "root.keys.test-key=9 root.fonts.lacks=all",
    require: &["fonts: the image has no noto-sans-mono-regular.ttf"],
    script: &[
        BOTH_DRIVERS,
        BOTH_DRIVERS,
        ("ever:ready dm run 1", ""),
        (IS_UP, ""),
        (PRESS, "stop fonts"),
        ("ended fonts run 1: stopped", F12),
        (NAME, "line:alice"),
        (ALICES, TYPES_CHOSEN),
        ("screen:$ && RIGHTS LEGEND", "line:ld /"),
        (WILLOW, F12),
        ("screen:Lock the screen", LOCKS),
        (
            "screen:Press F12 to open the screen. && You locked it.",
            F12,
        ),
        (UNLOCKS, TYPES_CHOSEN),
        (WILLOW, "line:lo"),
        (PRESS, "poweroff"),
    ],
    ..AT_SCREEN
};
/// Each answer of the font service takes a third of a second, so the pad is there before
/// its letters are, and the first commands bring new ones.
const SLOW_FONTS: Run = Run {
    args: "root.keys.test-key=9 root.fonts.slow-ms=300",
    script: &[
        BOTH_DRIVERS,
        BOTH_DRIVERS,
        ("ever:ready dm run 1", ""),
        (IS_UP, ""),
        (PRESS, F12),
        (NAME, "line:alice"),
        (ALICES, TYPES_CHOSEN),
        ("screen:$ && RIGHTS LEGEND", "line:ld /"),
        (WILLOW, F12),
        ("screen:Lock the screen", LOCKS),
        (
            "screen:Press F12 to open the screen. && You locked it.",
            F12,
        ),
        (UNLOCKS, TYPES_CHOSEN),
        (WILLOW, "line:lo"),
        (PRESS, "poweroff"),
    ],
    ..AT_SCREEN
};
/// Everything goes by the size of the letters: the pads, the bar, the windows, dm's line
/// and what is marked. The pad has its own size, so its letters are no larger.
const LARGE_LETTERS: Run = Run {
    args: "root.keys.test-key=9 root.dm.letters=20",
    script: &[
        BOTH_DRIVERS,
        BOTH_DRIVERS,
        ("ever:ready dm run 1", ""),
        (IS_UP, ""),
        (
            "screen:Press F12 to log in. && This is ASPIS's own pad",
            F12,
        ),
        (NAME, "line:alice"),
        (ALICES, TYPES_CHOSEN),
        ("screen:$ && RIGHTS LEGEND", "line:ld /"),
        (WILLOW, "keys:20 +shift f9 -shift"),
        ("screen:pad0001  Help", "keys:20 f1 l o g"),
        ("screen:Command: log", "keys:20 f5 left*2"),
        ("screen:Command: l && !Command: log", "keys:20 esc f12"),
        ("screen:Lock the screen", LOCKS),
        (
            "screen:Press F12 to open the screen. && You locked it.",
            F12,
        ),
        (UNLOCKS, TYPES_CHOSEN),
        ("screen:pad0001  Help", "poweroff"),
    ],
    ..AT_SCREEN
};

// ---- Fonts that people load --------------------------------------------------

/// A text in the bar names the font that the test makes, all the time, and then
/// `monospace` ([`font_text::SAMPLE`]). What stands behind `[blocks]` and `[turned]` is
/// in the letters of [`font_text::MADE`], and what has no such mark in Noto's.
const LOADS: Run = Run {
    args: WITH_SAMPLE,
    script: &[
        BOTH_DRIVERS,
        BOTH_DRIVERS,
        ("ever:ready dm run 1", ""),
        (IS_UP, ""),
        (
            "screen:Press F12 to log in. && Fonts come and go && ![blocks]",
            F12,
        ),
        (NAME, "line:alice"),
        (ALICES, TYPES_CHOSEN),
        ("screen:$ && RIGHTS LEGEND", "line:lfont -disk"),
        // The node has run for a while when the font comes to its disk.
        ("screen:$ lfont -disk && 0 files", "fonts:add blocks.ttf"),
        DISK_IS_READ_AGAIN,
        ("screen:$", "line:lfont -disk"),
        (
            "screen:blocks.ttf && 1 file && Fonts come and go && ![blocks]",
            "line:fl blocks.ttf",
        ),
        // The document that named it all along has it at once.
        (
            "screen:$ fl blocks.ttf && [blocks] Fonts come and go",
            "line:lfont",
        ),
        (
            "screen:$ lfont && Blocks && loaded && [blocks] Fonts come and go && !? (",
            "line:stfont Blocks",
        ),
        // And now every window.
        (
            "screen:[blocks] $ stfont Blocks && [blocks] Fonts come and go",
            "line:lfont",
        ),
        ("screen:[blocks] $ lfont && loaded   windows", "line:shut"),
        (
            "screen:[blocks] $ shut && [blocks] This node starts again",
            "line:y",
        ),
    ],
    ..AT_SCREEN
};
/// The font is there again before anybody logs in. Another one takes its place under
/// the open document, and then it is taken away, and nothing closes.
const KEEPS: Run = Run {
    args: WITH_SAMPLE,
    script: &[
        BOTH_DRIVERS,
        BOTH_DRIVERS,
        ("ever:ready dm run 1", ""),
        (IS_UP, ""),
        (
            "screen:[blocks] Press F12 to log in. && [blocks] Fonts come and go",
            F12,
        ),
        ("screen:[blocks] Username:", "line:alice"),
        (
            "screen:[blocks] Username: && [blocks] alice && [blocks] Passphrase:",
            TYPES_CHOSEN,
        ),
        ("screen:[blocks] $ && RIGHTS LEGEND", "fonts:add turned.ttf"),
        DISK_IS_READ_AGAIN,
        ("screen:[blocks] $", "line:fl turned.ttf"),
        (
            "screen:[turned] $ fl turned.ttf && [turned] Fonts come and go && RIGHTS LEGEND && \
             ![blocks]",
            "line:dlfont Blocks",
        ),
        (
            "screen:$ dlfont Blocks && Fonts come and go && RIGHTS LEGEND && ![turned] && \
             ![blocks] && !? (",
            "line:lfont",
        ),
        (
            "screen:$ lfont && chosen && The font that was chosen for windows isn't there",
            "line:stfont",
        ),
        ("screen:$ stfont", "line:lo"),
        // Everybody may look, and nothing else.
        (PRESS, F12),
        (NAME, "line:bob"),
        (BOBS, TYPES_GUESTS),
        ("screen:$ && RIGHTS LEGEND", "line:lfont -disk"),
        (
            "screen:blocks.ttf && turned.ttf && 2 files",
            "line:fl blocks.ttf",
        ),
        (
            "screen:$ fl blocks.ttf && ? (fl) - You may not",
            "line:stfont Blocks",
        ),
        ("screen:? (stfont) - You may not", "line:dlfont Blocks"),
        ("screen:? (dlfont) - You may not", "line:lfont"),
        (
            "screen:$ lfont && system   windows && !loaded && !chosen && Fonts come and go",
            "poweroff",
        ),
    ],
    require: &[
        "\"Blocks\" is loaded from \"turned.ttf\"",
        "\"Blocks\" is gone",
    ],
    ..AT_SCREEN
};
/// The font service ends in the check of whatever somebody loads. Nobody knows what
/// came of it, `lfont` says that nothing did, and the second time the file is refused,
/// whole as it is, and ends nothing. Nothing else on the node hears of it.
const ENDS: Run = Run {
    args: "root.keys.test-key=9 root.dm.sample=1 root.fonts.ends-in=loaded",
    script: &[
        BOTH_DRIVERS,
        BOTH_DRIVERS,
        ("ever:ready dm run 1", ""),
        (IS_UP, ""),
        ("screen:Press F12 to log in. && Fonts come and go", F12),
        (NAME, "line:alice"),
        (ALICES, TYPES_CHOSEN),
        ("screen:$ && RIGHTS LEGEND", "line:fl blocks.ttf"),
        ("ended fonts run 1: ", ""),
        ("ready fonts run 2", ""),
        (
            "screen:$ fl blocks.ttf && ?? (fl) && it may or may not have happened. Look with: lfont",
            "line:lfont",
        ),
        (
            "screen:$ lfont && system   windows && !loaded && Fonts come and go",
            "line:fl blocks.ttf",
        ),
        (
            "screen:This font ended the server for fonts. It won't be checked again. && \
             ![blocks]",
            "line:ld /",
        ),
        ("screen:$ ld / && willow && 2 entries", "poweroff"),
    ],
    reject: &[
        "FAILED: ",
        ": fault ",
        "started fonts run 3",
        "started dm run 2",
        "started display-svg run 2",
        "started node run 2",
        "started storage run 2",
    ],
    ..AT_SCREEN
};
/// `cargo xtask run --window --login`'s arguments, but for the text in the bar.
const WITH_SAMPLE: &str = "root.keys.test-key=9 root.dm.sample=1";
/// Longer than the font service keeps what it saw on the font disk.
const DISK_IS_READ_AGAIN: (&str, &str) = ("rests:3", "");

// ---- What is left in memory --------------------------------------------------

/// A passphrase of keys that no command here has, which [`typed`] looks for as keys
/// and as letters. It is `aspen4*`, three times.
const MEMORYS: &str = "aspen4*aspen4*aspen4*";
const TYPES_MEMORYS: &str = "keys:20 a s p e n 4 kp_multiply a s p e n 4 kp_multiply \
     a s p e n 4 kp_multiply ret";
/// The same twice, for both boxes of a new passphrase. In between it is gone back and
/// forth once.
const TYPES_MEMORYS_TWICE: &str = "keys:20 a s p e n 4 kp_multiply a s p e n 4 kp_multiply \
     a s p e n 4 kp_multiply tab +shift tab -shift tab a s p e n 4 kp_multiply \
     a s p e n 4 kp_multiply a s p e n 4 kp_multiply ret";
const DUMP_LOCKED: &str =
    r#"qemu:pmemsave {"val": 1073741824, "size": 1073741824, "filename": "locked.mem"}"#;
const DUMP_OUT: &str =
    r#"qemu:pmemsave {"val": 1073741824, "size": 1073741824, "filename": "out.mem"}"#;
/// The files, in the order of the run.
const MEMORIES: [&str; 4] = ["before.mem", "open.mem", "locked.mem", "out.mem"];

const MEMORY: Run = Run {
    script: &[
        BOTH_DRIVERS,
        BOTH_DRIVERS,
        ("ever:ready dm run 1", ""),
        (IS_UP, ""),
        (PRESS, "qemu:stop"),
        (IS_UP, DUMP_BEFORE),
        (IS_UP, "qemu:cont"),
        (IS_UP, F12),
        (NAME, "line:alice"),
        (ALICES, CODE_HERE),
        ("screen:New passphrase:", TYPES_MEMORYS_TWICE),
        ("screen:$ && made your one-time code", "qemu:stop"),
        (IS_UP, DUMP_OPEN),
        (IS_UP, "qemu:cont"),
        (IS_UP, F12),
        ("screen:Lock the screen", LOCKS),
        ("screen:Press F12 to open the screen.", F12),
        (UNLOCKS, TYPES_MEMORYS),
        ("screen:$ && made your one-time code", F12),
        ("screen:Lock the screen", LOCKS),
        ("screen:Press F12 to open the screen.", "qemu:stop"),
        (IS_UP, DUMP_LOCKED),
        (IS_UP, "qemu:cont"),
        (IS_UP, F12),
        (UNLOCKS, TYPES_MEMORYS),
        ("screen:$ && made your one-time code", "line:lo"),
        (PRESS, "qemu:stop"),
        (IS_UP, DUMP_OUT),
        (IS_UP, "qemu:cont"),
        (IS_UP, "poweroff"),
    ],
    ..AT_SCREEN
};
/// The same first login with a dm that leaves what was typed where it was.
const UNWIPED: Run = Run {
    args: "root.keys.test-key=9 root.dm.wipes=0",
    script: &[
        BOTH_DRIVERS,
        BOTH_DRIVERS,
        ("ever:ready dm run 1", ""),
        (IS_UP, ""),
        (PRESS, "qemu:stop"),
        (IS_UP, DUMP_BEFORE),
        (IS_UP, "qemu:cont"),
        (IS_UP, F12),
        (NAME, "line:alice"),
        (ALICES, CODE_HERE),
        ("screen:New passphrase:", TYPES_MEMORYS),
        ("screen:Once more:", TYPES_MEMORYS),
        ("screen:$ && made your one-time code", "qemu:stop"),
        (IS_UP, DUMP_OPEN),
        (IS_UP, "qemu:cont"),
        (IS_UP, "poweroff"),
    ],
    ..AT_SCREEN
};

// ---- Times -------------------------------------------------------------------

/// Every step that begins with `soon:` says how long it took since the last key. The
/// next step waits until nothing changes any more.
const TIMES: Run = Run {
    script: &[
        BOTH_DRIVERS,
        BOTH_DRIVERS,
        ("ever:ready dm run 1", ""),
        // All is at rest by then.
        A_MINUTE,
        (PRESS, F12),
        ("soon:Username:", ""),
        (NAME, "line:alice"),
        (ALICES, CODE_HERE),
        ("screen:New passphrase:", TYPES_CHOSEN),
        ("screen:Once more:", TYPES_CHOSEN),
        // The first login, with a code.
        ("soon:$ && made your one-time code", ""),
        ("screen:$ && made your one-time code", "line:ld /"),
        // The first commands. Each binds its server.
        ("soon:$ ld / && 1 entry", ""),
        ("screen:1 entry", "line:date"),
        ("soon:$ date && UTC && 2", ""),
        ("screen:$ date", "line:pst"),
        ("soon:$ pst && processes", ""),
        ("screen:processes", "line:obty /"),
        ("soon:$ obty / && aspis.directory", ""),
        ("screen:$ obty /", "line:lusr -me"),
        ("soon:$ lusr -me && 1 person", ""),
        ("screen:1 person", "line:ld /"),
        // The same once more.
        ("soon:$ ld / && 1 entry", ""),
        A_MINUTE,
        ("screen:1 entry", F12),
        ("soon:Lock the screen", ""),
        ("screen:Lock the screen", LOCKS),
        ("soon:Press F12 to open the screen.", ""),
        A_MINUTE,
        ("screen:Press F12 to open the screen.", F12),
        // The unlock.
        (UNLOCKS, TYPES_CHOSEN),
        ("soon:1 entry", ""),
        ("screen:1 entry", "line:lo"),
        ("soon:Press F12 to log in.", ""),
        A_MINUTE,
        (PRESS, F12),
        (NAME, "line:alice"),
        (ALICES, TYPES_CHOSEN),
        // A later login.
        ("soon:$", ""),
        A_MINUTE,
        ("screen:$", "restart provider"),
        // From the provider's end to the lock.
        ("soon:The login service ended", ""),
        ("ever:ready provider run 2", F12),
        // Right after a start of the provider, whose memory for a hash is new.
        (UNLOCKS, TYPES_CHOSEN),
        ("soon:$", ""),
        ("screen:$", "keys:20 +shift f1 -shift"),
        ("soon:pad0001 && $", ""),
        ("screen:pad0001 && $", "keys:20 +shift f1 -shift"),
        ("screen:pad0002 && $", "keys:20 +shift f1 -shift"),
        // With every window that there can be.
        ("screen:pad0003 && $", "line:shut"),
        ("screen:Shut down?", "line:y"),
    ],
    reject: &["FAILED: ", " panicked: ", ": fault ", "not started "],
    // It rests for most of the time.
    limit_s: 1_200,
    here_s: 1_200,
    ..AT_SCREEN
};
/// A login as soon as the pad takes one.
const TIMES_AT_START: Run = Run {
    script: &[
        BOTH_DRIVERS,
        BOTH_DRIVERS,
        ("ever:ready dm run 1", ""),
        (PRESS, F12),
        (NAME, "line:alice"),
        (ALICES, TYPES_CHOSEN),
        ("soon:$", ""),
        ("screen:$", "line:shut"),
        ("screen:Shut down?", "line:y"),
    ],
    ..AT_SCREEN
};

/// The letter goes into the first cell of the name's box. The area for F12 is where the
/// pad before this one was, all of which lies on this one too, so that the times of
/// both compare.
const PAD_TIMES: Run = Run {
    // The screen on which the pad before this one was measured.
    card: None,
    script: &[
        BOTH_DRIVERS,
        BOTH_DRIVERS,
        ("ever:ready dm run 1", ""),
        // All is at rest by then.
        A_MINUTE,
        (PRESS, F12),
        ("soon:Username:", ""),
        (NAME, TYPES_A_NAME),
        ("measured: a letter, ", "line:alice"),
        (ALICES, TYPES_CHOSEN),
        // From a pad with a prompt to the whole pad with the choices.
        (
            "screen:$ && RIGHTS LEGEND",
            "took:keys 20 274,271,476,256 f12 | esc",
        ),
        ("measured: the keys f12, ", "restart dm"),
        // From nothing: dm starts, and draws all for the first time.
        ("soon:Press F12 to log in. && dm has started again", ""),
        (IS_THERE_AGAIN, F12),
        ("soon:Username:", ""),
        (NAME, "restart dm"),
        ("soon:Press F12 to log in. && dm has started again", ""),
        (IS_THERE_AGAIN, F12),
        ("soon:Username:", ""),
        (NAME, "restart dm"),
        ("soon:Press F12 to log in. && dm has started again", ""),
        (IS_THERE_AGAIN, F12),
        ("soon:Username:", ""),
        (NAME, "poweroff"),
    ],
    reject: &["FAILED: ", " panicked: ", ": fault ", "not started "],
    limit_s: 1_200,
    here_s: 1_200,
    ..AT_SCREEN
};
/// A test holds the place to dm's own.
const TYPES_A_NAME: &str = "took:letter 30 421,408,9,19";
const IS_THERE_AGAIN: &str = "screen:Press F12 to log in. && dm has started again";

// ---- The realm and its disks ---------------------------------------------------

/// Where the realm of a command is. Each row is a process of its own
/// (`side_by_side`), so they share it as files: the node's disk after the founding,
/// the same once [`GUEST`] has run, and what a row has to know of it.
const REALM: &str = "login-realm";
const FOUNDED: &str = "founded.img";
const SETTLED: &str = "settled.img";
const NOTES: &str = "notes";
/// Whoever has the lock on this file may look at the others.
const LOCK: &str = "lock";

/// Removes the realm of an earlier command, which had other images. The parent does
/// that, before the first row.
pub(super) fn forget() -> Result<(), String> {
    let dir = out().join(REALM);
    for name in [NOTES, SETTLED, FOUNDED] {
        let file = dir.join(name);
        match fs::remove_file(&file) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
                return Err(format!("{}: {e}", file.display()));
            }
            _ => {}
        }
    }
    Ok(())
}

/// A founded realm, from which every row copies its disk.
#[derive(Debug, PartialEq, Eq)]
struct Realm {
    dir: PathBuf,
    /// The two secrets that the ceremony showed.
    secrets: [String; 2],
    node: String,
    serial: String,
}

impl Realm {
    /// The one of this command, for the row `r` in `at`. **The first row that asks
    /// founds it, in its own directory,** and the others wait for that. The first
    /// that needs two people with a passphrase has them log in.
    fn of_this_command(r: &Run, at: &Place, is_settled: bool) -> Result<Realm, String> {
        let dir = out().join(REALM);
        let of = |e: std::io::Error| format!("{}: {e}", dir.display());
        fs::create_dir_all(&dir).map_err(of)?;
        let lock = fs::File::create(dir.join(LOCK)).map_err(of)?;
        lock.lock().map_err(of)?;
        let notes = dir.join(NOTES);
        let realm = match fs::read_to_string(&notes) {
            Ok(text) => Realm::of_notes(&dir, &text).ok_or("the notes on the realm are cut off")?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let realm = Realm::founded(r, at, &dir)?;
                // Last, so whoever finds them finds the disk.
                fs::write(&notes, realm.notes()).map_err(of)?;
                realm
            }
            Err(e) => return Err(of(e)),
        };
        if is_settled && !realm.disk(true).exists() {
            realm.settles(at)?;
        }
        Ok(realm)
    }

    fn founded(r: &Run, at: &Place, dir: &Path) -> Result<Realm, String> {
        let done = at.founds(r, Meanwhile::Nothing, false)?;
        nowhere(&done.secrets, &at.dir, &[&done.founded.log])?;
        let realm = Realm {
            serial: qemu::serial_to_be(&at.names.disk).map_err(|e| e.to_string())?,
            node: login_window::arguments(done.founded.node.authority())?,
            secrets: done.secrets,
            dir: dir.into(),
        };
        realm.keeps(&at.names.disk, false)?;
        Ok(realm)
    }

    /// The disk after the founding, or the one on which two people have a passphrase.
    fn disk(&self, is_settled: bool) -> PathBuf {
        self.dir.join(if is_settled { SETTLED } else { FOUNDED })
    }

    fn keeps(&self, disk: &Path, is_settled: bool) -> Result<(), String> {
        let of = |e| format!("{}: {e}", disk.display());
        fs::rename(disk, self.disk(is_settled)).map_err(of)
    }

    fn notes(&self) -> String {
        let [recovery, code] = &self.secrets;
        let (node, serial) = (&self.node, &self.serial);
        format!("{recovery}\n{code}\n{node}\n{serial}\n")
    }

    fn of_notes(dir: &Path, text: &str) -> Option<Realm> {
        let lines: Vec<&str> = text.strip_suffix('\n')?.split('\n').collect();
        let [recovery, code, node, serial] = lines[..] else {
            return None;
        };
        Some(Realm {
            dir: dir.into(),
            secrets: [recovery, code].map(String::from),
            node: node.into(),
            serial: serial.into(),
        })
    }

    /// Boot `n` of a disk of the realm's, which is `r`.
    fn boots(&self, disk: &Disk<'_>, r: &Run, n: u32) -> Result<String, String> {
        let [_, code] = &self.secrets;
        let r = with(r, code);
        // A node that people load fonts on has a font disk, as the command gives it one.
        let has_fonts = r.args.split(' ').any(|arg| arg == font_text::SAMPLE);
        let fonts = has_fonts.then(|| font_disk::attached(&disk.dir.join(font_disk::NAME)));
        let fonts = fonts.transpose()?;
        let seen = boot_as(disk, &r, n, None, |o| qemu::Options {
            args: format!("{} {}", o.args, self.node),
            disk_serial: o.disk_serial.or(Some(self.serial.clone())),
            // The rows count from this machine's date, and QEMU's options from the
            // build's.
            rtc: r.rtc.map(|ahead| now() - qemu::from_build(0) + ahead),
            second: fonts.clone().or(o.second),
            ..o
        })?;
        disk.look_after(&r, n, &seen)?;
        pad_check::look(&side_by_side::dir(disk.run.name), r.args, r.script)?;
        r.look.map_or(Ok(()), |look| look(&seen))?;
        says_no_secret(&seen, &[CHOSEN, GUESTS, WRONG])?;
        nowhere(&self.secrets, &disk.dir, &[&seen])?;
        Ok(seen)
    }

    /// Has two people choose a passphrase, on a copy of the founded disk.
    fn settles(&self, at: &Place) -> Result<(), String> {
        let disk = Disk {
            run: &LOGIN_WINDOW_GUEST,
            image: at.dir.join(SETTLED),
            dir: at.dir.clone(),
        };
        copy(&self.disk(false), &disk.image)?;
        let of = |e| format!("the first login of two people: {e}");
        let seen = self.boots(&disk, &GUEST, 2).map_err(of)?;
        if seen.contains(GUEST_CODE) {
            return Err(of("the log has the guest's code".into()));
        }
        self.keeps(&disk.image, true)
    }
}

/// Seconds since 1970, by this machine.
fn now() -> i64 {
    let since = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH);
    since.map_or(0, |d| d.as_secs() as i64)
}

/// [`Then::LogsIn`].
pub(super) fn logs_in(r: &Run, at: &Place, way: Way) -> Result<String, String> {
    if let Way::AsTheCommand = way {
        return as_the_command(r, at);
    }
    let is_settled = matches!(way, Way::Settled(_));
    let realm = Realm::of_this_command(r, at, is_settled)?;
    // The founding's files are no concern of this row's.
    let at = Place::new(r)?;
    let disk = Disk {
        image: at.dir.join("first.img"),
        ..at.disk(r)
    };
    let boots = match way {
        Way::Settled(boots) | Way::Founded(boots) => boots,
        Way::Memory => return in_memory(&realm, &disk),
        Way::AsTheCommand => return Err("it has a realm of its own".into()),
    };
    copy(&realm.disk(is_settled), &disk.image)?;
    let mut all = String::new();
    for (n, r) in (3..).zip(boots) {
        all += &realm.boots(&disk, r, n)?;
    }
    Ok(all)
}

/// [`LOGIN_WINDOW_MEMORY`].
fn in_memory(realm: &Realm, disk: &Disk<'_>) -> Result<String, String> {
    let [before, after @ ..] = MEMORIES.map(|name| disk.dir.join(name));
    let [_, code] = &realm.secrets;
    copy(&realm.disk(false), &disk.image)?;
    // This looks for the code in every file that is left, and the memories are large.
    let (seen, left) = realm.boots_with_memories(disk, &MEMORY)?;
    let node = left.inside.as_ref().ok_or("no slot")?;
    let stored = login_memory::Stored::of(&disk.image, &left.keys, node, MEMORYS)?;
    let mut judged = Ok(());
    for file in after.iter().map(PathBuf::as_path).chain([&*disk.image]) {
        let is_memory = file != disk.image;
        judged = judged.and(stored.judge(file, code, MEMORYS, is_memory));
    }
    // It removes the memories.
    judged = judged.and(typed::not_in_memory(&before, &after));
    judged?;
    no_picture_has(&disk.dir, MEMORY.args, &["aspen", code])?;

    // The search finds what isn't wiped.
    copy(&realm.disk(false), &disk.image)?;
    let (_, left) = realm.boots_with_memories(disk, &UNWIPED)?;
    // The same passphrase has another hash.
    let node = left.inside.as_ref().ok_or("no slot")?;
    let stored = login_memory::Stored::of(&disk.image, &left.keys, node, MEMORYS)?;
    let open = disk.dir.join(MEMORIES[1]);
    let found = stored.judge(&open, code, MEMORYS, true);
    let keys = typed::not_in_memory(&before, &[open]);
    match (found, keys) {
        (Err(found), Err(keys)) => {
            eprintln!("xtask: of a dm that doesn't wipe the search found: {found}; {keys}");
            Ok(seen)
        }
        (found, keys) => Err(format!(
            "a dm that doesn't wipe wasn't found out: {found:?}, {keys:?}"
        )),
    }
}

impl Realm {
    /// [`boots`](Self::boots) without a look at the memories that it writes: their
    /// own search follows.
    fn boots_with_memories(&self, disk: &Disk<'_>, r: &Run) -> Result<(String, Left), String> {
        let [_, code] = &self.secrets;
        let r = with(r, code);
        let seen = boot_as(disk, &r, 3, None, |o| qemu::Options {
            args: format!("{} {}", o.args, self.node),
            disk_serial: Some(self.serial.clone()),
            ..o
        })?;
        let left = disk.look(3, &seen)?;
        pad_check::look(&side_by_side::dir(disk.run.name), r.args, r.script)?;
        typed::driver_says_little(&seen)?;
        for text in ["aspen", code] {
            if seen.contains(text) {
                return Err("the log has something that was typed".into());
            }
        }
        Ok((seen, left))
    }
}

/// Whether no picture of the run shows one of these texts.
fn no_picture_has(dir: &Path, args: &str, texts: &[&str]) -> Result<(), String> {
    let of = |e: String| format!("{}: {e}", dir.display());
    let files = fs::read_dir(dir).map_err(|e| of(e.to_string()))?;
    let mut count = 0;
    for file in files.flatten() {
        let name = file.file_name().display().to_string();
        if !name.starts_with("shown-") {
            continue;
        }
        let octets = fs::read(file.path()).map_err(|e| of(e.to_string()))?;
        let picture = Ppm::parse(&octets).map_err(of)?;
        count += 1;
        for line in font_text::lines_of_dm(args, &picture)? {
            if texts.iter().any(|t| line.text.contains(t)) {
                return Err(format!("{name} shows something that was typed"));
            }
        }
    }
    match count {
        0 => Err(of("no pictures".into())),
        _ => Ok(()),
    }
}

/// [`LOGIN_WINDOW_COMMAND`].
fn as_the_command(r: &Run, at: &Place) -> Result<String, String> {
    let options = || {
        let asked = ["--window", "--login"].map(String::from);
        qemu::Options::try_parse(&asked).map(|o| qemu::Options {
            hvf: accel::now(),
            ..o
        })
    };
    let place = login_window::Place::new(&at.dir)?;
    let realm = place.found(&side_by_side::work(r.name), &options()?)?;
    if place.realm()?.as_ref() != Some(&realm) {
        return Err("the second start wouldn't find the realm".into());
    }
    let disk = Disk {
        image: place.disk(),
        ..at.disk(r)
    };
    let start = |r: &Run, n: u32| {
        let mut o = options()?;
        place.boots(&realm, &at.dir, &mut o)?;
        // All that the command gives QEMU, but for the window.
        let r = Run {
            // Its arguments have the size already.
            card: None,
            gpu: o.gpu,
            ..with(r, &realm.code)
        };
        let seen = disk.boot_with(&disk.on(&r), n, |test| qemu::Options {
            args: o.args,
            images: o.images,
            disk: o.disk,
            resolution: o.resolution,
            gpus_size: o.gpus_size,
            smp: o.smp,
            memory: o.memory,
            network: o.network,
            hvf: o.hvf,
            second: o.second,
            ..test
        })?;
        pad_check::look(&side_by_side::dir(disk.run.name), r.args, r.script)?;
        Ok::<_, String>(seen)
    };
    let first = start(&COMMANDS_FIRST, 2)?;
    let second = start(&SECOND_LOGIN, 3)?;
    [&first, &second]
        .map(|seen| says_no_secret(seen, &[CHOSEN, GUESTS]))
        .into_iter()
        .collect::<Result<(), _>>()?;
    Ok(second)
}

/// `r`, whose script types this one-time code, and dates by this machine's clock.
fn with(r: &Run, code: &str) -> Run {
    // They live as long as this program, which makes each of these rows once.
    let date = |minutes: &str| {
        let minutes: i64 = minutes.parse().unwrap_or(0);
        qemu::rtc_base(now() + minutes * 60)
    };
    let steps = r.script.iter().map(|&(when, send)| {
        let typed = if send == CODE_HERE {
            format!("{}{code}", lines::UNSAID)
        } else if let Some(minutes) = send.strip_prefix(CALENDAR) {
            format!("line:calendar {}", date(minutes).replace('T', " "))
        } else if let Some(minutes) = send.strip_prefix(DATED) {
            let date = date(minutes).replace('T', " ");
            // Without the seconds, which the pad doesn't take.
            format!("line:{}", date.get(..16).unwrap_or_default())
        } else {
            return (when, send);
        };
        (when, &*typed.leak())
    });
    let steps: Vec<_> = steps.collect();
    Run {
        script: steps.leak(),
        ..*r
    }
}

fn says_no_secret(seen: &str, phrases: &[&str]) -> Result<(), String> {
    typed::driver_says_little(seen)?;
    phrases
        .iter()
        .try_for_each(|phrase| typed::is_said_nowhere(seen, phrase))
}

/// Every boot of these rows, for the tests.
#[cfg(test)]
pub(super) const ALL: [&Run; 27] = [
    &FIRST_LOGIN,
    &SECOND_LOGIN,
    &COMMANDS_FIRST,
    &LONG_LOGIN,
    &GUEST,
    &WRONG_TRIES,
    &STILL_WAITS,
    &LATER_CLOCK,
    &NO_DATE,
    &CLOCKS_DATE,
    &RESTORED,
    &KILLED,
    &HOSTILE,
    &DRAGS,
    &IDLE,
    &FONTS_END,
    &NO_FONTS,
    &SLOW_FONTS,
    &LARGE_LETTERS,
    &LOADS,
    &KEEPS,
    &ENDS,
    &MEMORY,
    &UNWIPED,
    &TIMES,
    &PAD_TIMES,
    &LARGE,
];
/// Those of them that have no graphics card.
#[cfg(test)]
pub(super) const ON_THE_FIRMWARES_SCREEN: [Run; 2] = [IDLE, PAD_TIMES];

#[cfg(test)]
mod tests {
    use super::*;

    /// The code and the dates are typed as their readers take them, and no step's
    /// mark is left.
    #[test]
    fn the_scripts_get_what_is_known_later() {
        for r in ALL {
            let code = "0011-2233-4455-6677-8899-aabb-ccdd-eeff";
            for (_, send) in with(r, code).script {
                assert!(![CODE_HERE].contains(send), "{send}");
                assert!(!send.starts_with(CALENDAR) && !send.starts_with(DATED));
                if let Some(date) = send.strip_prefix("line:calendar ") {
                    assert_eq!(date.len(), "2026-12-24 14:05:00".len(), "{date}");
                } else if let Some(date) = send.strip_prefix("line:20") {
                    assert_eq!(date.len(), "26-12-24 14:05".len(), "{date}");
                }
            }
        }
        assert_eq!(TYPES_GUEST_CODE.strip_prefix(lines::LINE), Some(GUEST_CODE));
        assert_eq!(GUEST.args, format!("root.keys.test-key=9 {WITH_GUEST}"));
        for (typed, phrase) in [
            (TYPES_CHOSEN, CHOSEN),
            (TYPES_GUESTS, GUESTS),
            (TYPES_WRONG, WRONG),
        ] {
            assert_eq!(typed.strip_prefix(lines::LINE), Some(phrase));
        }
        let keys = MEMORYS.replace('*', " kp_multiply ");
        let keys = keys.replace("aspen4", "a s p e n 4");
        assert_eq!(TYPES_MEMORYS, format!("keys:20 {keys}ret"));
        let twice = format!("keys:20 {keys}tab +shift tab -shift tab {keys}ret");
        assert_eq!(TYPES_MEMORYS_TWICE, twice);
    }

    /// No row presses F12 before the boot is over, but for the one that measures that:
    /// the field comes with the provider, however slow the machine is.
    #[test]
    fn nobody_begins_before_the_boot_is_over() {
        for r in ALL {
            let steps = r.script.iter();
            let first = steps.clone().position(|(_, send)| *send == F12);
            let is_up = steps
                .clone()
                .position(|(when, _)| [IS_UP, A_MINUTE.0].contains(when));
            assert!(is_up < first || first.is_none(), "{:?}", r.script.last());
            assert!(is_up.is_some());
            assert_ne!(r.script.last(), Some(&DM_HAS_ASKED));
        }
        let rests = DM_HAS_ASKED.0.strip_prefix(lines::RESTS).unwrap();
        let rests: u64 = rests.parse().unwrap();
        assert!(rests * 1_000_000_000 > aspis_login::taste::STANDS_EVERY);
    }

    /// What the steps look for on the pad is what the pad says. Each is a sentence,
    /// or a part of one, that no other module has.
    #[test]
    fn the_rows_wait_for_the_pads_own_sentences() {
        use aspis_login::texts;
        let source = include_str!("../../../crates/login/src/texts.rs");
        for text in [
            "Press F12 to log in.",
            "Press F12 to open the screen.",
            "You locked it.",
            "It locked itself",
            "The login service ended",
            "The screen's server started again.",
            "dm has started again, and all windows are gone.",
            "That isn't right. Press F12 and try again.",
            "There were too many wrong tries, so this wasn't checked.",
            "The next try is checked in",
            "wrong tries with your name since your last login.",
            "made your one-time code",
            "administrator has to log in first, and confirm the date.",
            "The machine's clock says:",
            "This node has already had this date:",
            "Set the date back?",
            "This node was restored",
            "nobody can log in.",
            "Don't type one.",
        ] {
            assert!(source.contains(text), "{text}");
        }
        let real = aspis_dm::person::REAL;
        for r in [&FIRST_LOGIN, &HOSTILE, &RESTORED] {
            assert!(r.script.iter().any(|(when, _)| when.contains(real)));
        }
        let again = "Press F12 and try again.";
        assert!(NOT_LEFT.contains(again) && texts::CHECKING.starts_with("Checking."));
        for said in [
            texts::TYPED_IS_GONE,
            texts::NO_ANSWER[0],
            texts::UNFINISHED[1],
        ] {
            assert!(said.ends_with(again), "{said}");
        }
        assert_eq!(PRESS, format!("screen:{}", texts::PRESS_TO_LOG_IN));
        assert_eq!(UNLOCKS, format!("screen:{}", texts::PASSPHRASE));
        assert_eq!(NAME, format!("screen:{}", texts::NAME));
        for (sign, name) in [(ALICES, "alice"), (BOBS, "bob"), (ZOES, "zoe")] {
            assert_eq!(sign, format!("{NAME} && {name} && {}", texts::PASSPHRASE));
        }
    }

    /// The first cell of the name, on this screen.
    #[test]
    fn a_letter_is_measured_where_it_is() {
        use aspis_dm::{look, relief, root};
        let pad = root::entry_area(&look::Sizes::default(), (1024, 768));
        let cell = [
            pad.x + relief::field_left(&look::LETTERS) + look::FIELD_ROOM,
            pad.y + look::FIELD_TOPS[0] + look::FIELD_STAND - look::LETTERS.stand,
            look::LETTERS.width,
            look::LETTERS.line,
        ];
        let cell = cell.map(|n| n.to_string()).join(",");
        assert_eq!(TYPES_A_NAME, format!("took:letter 30 {cell}"));
    }

    /// The click of [`DRAGS`] is in the box for the passphrase, and what is typed before
    /// and behind it is the passphrase.
    #[test]
    fn a_click_goes_into_the_second_box() {
        use aspis_dm::{look, relief, root};
        use aspis_login::texts;
        let screen = (1280, 1024);
        let pad = root::entry_area(&look::Sizes::default(), screen);
        let at = INTO_THE_SECOND_BOX.strip_prefix("keys:20 at:").unwrap();
        let (x, y) = at
            .strip_suffix(" button:left")
            .unwrap()
            .split_once(',')
            .unwrap();
        let at = [x, y].map(|n| n.parse::<i32>().unwrap());
        let mut picture = aspis_login::picture::Picture::new();
        picture.field(texts::NAME, "", true);
        picture.field(texts::PASSPHRASE, "", false);
        let size = (pad.wide, pad.high);
        let at = (at[0] - pad.x, at[1] - pad.y);
        assert_eq!(
            relief::field_at(&picture, &look::LETTERS, size, at),
            Some(1)
        );
        let rest = TYPES_THE_REST.strip_prefix("line:").unwrap();
        assert_eq!(TYPES_CHOSEN, format!("line:map{rest}"));
    }

    /// One wrong try of the eight belongs to a name that nobody has, and eight are
    /// the administrator's: the first, and one for each round.
    #[test]
    fn eight_tries_are_the_administrators() {
        let sends = |text: &str| {
            WRONG_TRIES
                .script
                .iter()
                .filter(|(_, s)| *s == text)
                .count()
        };
        assert_eq!((sends("line:alice"), sends("line:zoe")), (8, 1));
        assert_eq!(sends(TYPES_WRONG), 9);
        // The sixth waits 5 s, and each further one twice as long: 20 s after eight.
        let numbers = include_str!("../../../crates/provider/src/numbers.rs");
        let name = numbers.split("pub const NAME: Waits").nth(1).unwrap();
        assert!(name.contains("free: 5,\n    first_s: 5,"));
    }

    /// A row is a process that builds nothing, so its parent has to know all of it.
    #[test]
    fn the_hostile_programs_images_are_made_too() {
        let Some(Store::Founds(Then::LogsIn(way))) = LOGIN_WINDOW_HOSTILE.store else {
            panic!("no login");
        };
        assert_eq!(way.images(), [Images::LoginHostile, Images::LoginWindow]);
        assert_eq!(Way::Memory.images(), [Images::LoginWindow]);
        assert!(
            [&MEMORY, &UNWIPED]
                .iter()
                .all(|r| r.images == Images::LoginWindow)
        );
    }

    #[test]
    fn rows_read_the_same_realm() {
        let dir = Path::new("nowhere");
        let realm = Realm {
            dir: dir.into(),
            secrets: ["recovery key", "ABCD-EFGH"].map(String::from),
            node: "root.names.test-node=1 root.node.test-node=2".into(),
            serial: "61737069".into(),
        };
        let text = realm.notes();
        assert_eq!(Realm::of_notes(dir, &text), Some(realm));
        for cut in ["", "\n", text.trim_end(), &text[5..].replacen('\n', "", 1)] {
            assert_eq!(Realm::of_notes(dir, cut), None, "{cut:?}");
        }
    }
}
