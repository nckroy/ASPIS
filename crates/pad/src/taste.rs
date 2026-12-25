// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Every choice of looks and keys, each one constant or one table, so that
//! another one is a change of this file alone.
//!
//! Each says whose it is: **Apollo's**, as its manuals of 1988 have it; **dm's
//! plan's**; or a **default** of Claude's, which nobody else has decided.

use crate::{
    edit::{Motion, Reach},
    transcript::{Kind, Who},
};

/// Columns from one tab stop to the next. A default.
pub const TAB_STOP: usize = 8;

/// What stands for a character that isn't shown, U+FFFD. The console has a
/// letter for it, and the log uses the same. A default.
pub const MARK: char = char::REPLACEMENT_CHARACTER;

/// Whether a long line of the transcript goes on in a new row at the window's
/// edge. Apollo's: it doesn't, it runs on past the edge, and the view moves
/// sideways.
pub const TRANSCRIPT_WRAPS: bool = false;

/// Whether the input line goes on in a new row at the window's edge. dm's
/// plan: "as many lines as somebody needs". A default for how.
pub const INPUT_WRAPS: bool = true;

/// Whether a character that begins with `c` belongs to a word. Apollo's: a
/// letter, a digit, `$` or `_`. Letters and digits of every script are a
/// default.
pub fn in_word(c: char) -> bool {
    c.is_alphanumeric() || c == '$' || c == '_'
}

/// What can stand before a word as a part of it. Apollo's, whose `~` was a
/// person's own directory.
pub const WORD_BEGINS: char = '~';

/// Whether new output moves a view to the end that somebody has scrolled back.
/// Apollo's. That it doesn't while the view is held is Apollo's too. That it
/// doesn't while the cursor is in the transcript is a default: otherwise nobody
/// could mark a text there with the keyboard while a program writes.
pub const OUTPUT_MOVES_VIEW: bool = true;

/// Whether what a key removes goes into the copy buffer. Apollo's: words and
/// lines do, single characters don't.
pub fn is_copied(removed: Reach) -> bool {
    !matches!(removed, Reach::Before | Reach::At)
}

/// Whether copying and cutting take the mark away. A default.
pub const COPY_ENDS_MARK: bool = true;

/// How far a page moves a window of `rows` rows. A default: one row less, so
/// that the last one is still there as the first.
pub fn page(rows: usize) -> usize {
    rows.saturating_sub(1).max(1)
}

/// Which kinds of text are bold, once there is a bold font. A default. All text
/// is black, warnings and errors too: Apollo's.
pub fn is_bold(kind: Kind) -> bool {
    matches!(kind, Kind::Strong | Kind::Heading)
}

/// How a line is drawn as a whole.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Look {
    /// Black on the window's pale color.
    Text,
    /// White on the window's dark color, as its title is.
    Title,
}

/// How a line looks by who wrote it, whatever is in it. A default: dm's own
/// lines look like a title, which no program can ask for. Apollo made no
/// difference.
pub fn look(who: Who) -> Look {
    match who {
        Who::Dm => Look::Title,
        Who::Program | Who::Person => Look::Text,
    }
}

/// What a key or a command of dm's does with a pad. The table below has the
/// pad's own keys. dm's function keys and what is typed on its line come to the
/// same actions.
///
/// Numbers count down and to the right, as Apollo's commands do: `pp -1` goes
/// back a page.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    /// Hands the input over.
    Enter,
    /// A line end in the input.
    NewLine,
    /// Moves the cursor.
    Go(Motion),
    /// Moves it by a row, and in the input past its edge to an earlier line.
    Up,
    Down,
    /// Removes something from the input.
    Remove(Reach),
    /// Scroll the transcript, and leave the cursor where it is. `pp`, `pv` and
    /// `ph` on Apollo.
    Pages(i32),
    Lines(i32),
    Columns(i32),
    /// Show the transcript's beginning and its end: `pt` and `pb`.
    Top,
    Bottom,
    /// Bring the cursor to the first and the last character of the transcript.
    First,
    Last,
    /// From the input line into the transcript, and back.
    IntoTranscript,
    IntoInput,
    /// Begins to mark, `dr`.
    Mark,
    /// `xc`, `xd` and `xp`.
    Copy,
    Cut,
    Paste,
    Undo,
    /// Brings the line under the cursor into the input, or the last one that
    /// was entered.
    Again,
    /// Holds the view, or lets it go: `wh`.
    Hold,
    /// The last search once more, forward and backward: `//` and `\\`.
    SearchForward,
    SearchBackward,
    /// Cancels a mark and a search: `abrt`.
    Cancel,
    /// Cancels a mark if there is one, and else goes back to the input line.
    Back,
    /// For dm to tell the program: complete the word, and stop, `dq`.
    Complete,
    Stop,
}

/// The modifiers that count, with the bits of `aspis.surface/1`. Caps Lock and
/// Num Lock, which have bits above these, make no difference.
pub const SHIFT: u8 = 1;
pub const CONTROL: u8 = 2;
pub const ALT: u8 = 4;
pub const META: u8 = 8;

/// A key as `aspis.surface/1` names it: the page of the USB HID Usage Tables
/// in the upper 16 bits, the usage in the lower. This is one of the keyboard's
/// page.
const fn key(usage: u8) -> u32 {
    0x0007_0000 | usage as u32
}

const ENTER: u32 = key(0x28);
const ESCAPE: u32 = key(0x29);
const BACKSPACE: u32 = key(0x2a);
const TAB: u32 = key(0x2b);
const HOME: u32 = key(0x4a);
const PAGE_UP: u32 = key(0x4b);
const DELETE: u32 = key(0x4c);
const END: u32 = key(0x4d);
const PAGE_DOWN: u32 = key(0x4e);
const RIGHT: u32 = key(0x4f);
const LEFT: u32 = key(0x50);
const DOWN: u32 = key(0x51);
const UP: u32 = key(0x52);
/// The keypad's.
const KEYPAD_ENTER: u32 = key(0x58);

/// The key that has this letter on an American keyboard. A usage says where a
/// key is, and not what it types.
const fn letter(letter: u8) -> u32 {
    key(letter - b'A' + 0x04)
}

/// How far Shift with Left or Right moves the view. Apollo's boxed arrows did
/// 10 columns.
const SIDEWAYS: i32 = 10;

/// The pad's own keys: a key, exactly these modifiers, and what it does.
///
/// Function keys are dm's, and F12 is Display SVG's. None may stand here. A key
/// that isn't here and types something puts that into the input line.
pub const KEYS: &[(u32, u8, Action)] = &[
    // dm's plan, 4.7. Shift-Enter: a default.
    (ENTER, 0, Action::Enter),
    (KEYPAD_ENTER, 0, Action::Enter),
    (ENTER, SHIFT, Action::NewLine),
    (LEFT, 0, Action::Go(Motion::Left)),
    (RIGHT, 0, Action::Go(Motion::Right)),
    (UP, 0, Action::Up),
    (DOWN, 0, Action::Down),
    // A default: macOS keeps Control with the arrows.
    (LEFT, ALT, Action::Go(Motion::WordLeft)),
    (RIGHT, ALT, Action::Go(Motion::WordRight)),
    // Apollo's `tl` and `tr`, which had keys of their own. These: a default.
    (letter(b'A'), CONTROL, Action::Go(Motion::LineStart)),
    (letter(b'E'), CONTROL, Action::Go(Motion::LineEnd)),
    // Apollo's `ee` and `ed`. With Shift: a default, since it is often still
    // held.
    (BACKSPACE, 0, Action::Remove(Reach::Before)),
    (BACKSPACE, SHIFT, Action::Remove(Reach::Before)),
    (DELETE, 0, Action::Remove(Reach::At)),
    // Apollo's F6, F7 and LINE DEL, which are other keys here: a default. So is
    // the word before the cursor.
    (BACKSPACE, ALT, Action::Remove(Reach::WordBefore)),
    (DELETE, ALT, Action::Remove(Reach::WordAt)),
    (letter(b'K'), CONTROL, Action::Remove(Reach::ToLineEnd)),
    (letter(b'D'), CONTROL, Action::Remove(Reach::Line)),
    // dm's plan, 4.7. Apollo's keys moved by half a page.
    (PAGE_UP, 0, Action::Pages(-1)),
    (PAGE_DOWN, 0, Action::Pages(1)),
    (HOME, 0, Action::Top),
    (END, 0, Action::Bottom),
    // Apollo's.
    (UP, SHIFT, Action::Lines(-1)),
    (DOWN, SHIFT, Action::Lines(1)),
    (LEFT, SHIFT, Action::Columns(-SIDEWAYS)),
    (RIGHT, SHIFT, Action::Columns(SIDEWAYS)),
    (letter(b'T'), CONTROL, Action::First),
    (letter(b'B'), CONTROL, Action::Last),
    // A default. On Apollo the arrows alone did it, which bring earlier lines
    // here.
    (UP, ALT, Action::IntoTranscript),
    (DOWN, ALT, Action::IntoInput),
    // Apollo's.
    (letter(b'R'), CONTROL, Action::SearchForward),
    (letter(b'U'), CONTROL, Action::SearchBackward),
    (letter(b'X'), CONTROL, Action::Cancel),
    (letter(b'Q'), CONTROL, Action::Stop),
    // A default.
    (ESCAPE, 0, Action::Back),
    // dm's plan, 4.7.
    (TAB, 0, Action::Complete),
];

/// What a key does with these modifiers, or none if it isn't the pad's.
pub fn action(usage: u32, modifiers: u8) -> Option<Action> {
    let held = modifiers & (SHIFT | CONTROL | ALT | META);
    KEYS.iter()
        .find(|(key, with, _)| (*key, *with) == (usage, held))
        .map(|(.., action)| *action)
}
