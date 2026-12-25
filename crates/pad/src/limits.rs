// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Every bound of a pad, with its reason. Past one, a text is refused with an
//! error that holds none of it, or it is stored in a way that says so. Nothing
//! is cut in silence.
//!
//! What a transcript and an input line may hold are parameters of their
//! constructors, so that tests can reach them. [`Transcript::PAD`] and
//! [`Input::PAD`] are what a pad has.

/// Most code points of one character. A person can put any number of marks on a
/// letter, and all of them are one character by UAX #29. A longer one is cut
/// into several, so that no step ever works on more than this. The longest
/// emoji have 10.
pub const CLUSTER_CHARS: usize = 16;
/// Most octets of one character, which follows from that.
pub const CLUSTER_OCTETS: usize = 4 * CLUSTER_CHARS;

/// Most octets of text in one stored line, after cleaning. A longer line goes
/// on in the next. So a program that never ends its line can't make a line
/// that has to be read whole to show a part of it.
pub const LINE_TEXT: usize = 4_096;
/// Most spans of one stored line that aren't plain text without a name. What
/// follows them is plain.
pub const LINE_SPANS: usize = 64;
/// Most octets of what one span names. A path has at most 512
/// (`aspis.directory/1`), and an escaped one twice that. Past it the text
/// stays, and names nothing.
pub const NAME: usize = 1_024;
/// Most octets that all spans of one stored line name together.
pub const LINE_NAMES: usize = 4_096;

/// Most octets of a prompt. It stands before the input on its first row, and
/// is no place for a story.
pub const PROMPT: usize = 128;

/// Most octets that can be copied at once: as much as a transcript has.
pub const COPIED: usize = 1 << 20;
/// Most octets of a text to search for.
pub const SOUGHT: usize = 256;
/// A search looks at so many octets of the transcript and no more, or at one
/// line, before it lets its caller do something else. Apollo's looked for keys
/// every 10 lines.
pub const SEARCH_STEP: usize = 64 << 10;

/// Fewest columns that a text is laid out in: a wide character has two.
pub const LEAST_COLUMNS: usize = 2;
/// Most columns. A window as wide as a screen of 3,840 pixels has 426.
pub const MOST_COLUMNS: usize = 512;

/// Most rows of a window. A screen of 2,160 pixels has 113 of dm's. Whatever is
/// worked out for a window is for so many rows of at most [`LINE_TEXT`] octets.
pub const MOST_ROWS: usize = 512;
/// How many rows above and below a window a picture has too, so that a drawer
/// needs no new text for a small scroll.
pub const BEYOND: usize = 8;
/// Most pieces of one row. Each becomes an element of a drawing, and Display
/// SVG takes 8,192 for a document: so 16 windows of some rows with this many
/// stay below it. The last piece of a row that needs more has all the rest.
pub const ROW_PIECES: usize = 64;
/// How far a row's number may be from 0 before a drawer is told to begin anew:
/// at 19 pixels each, a place stays below the 524,288 that Display SVG's
/// numbers reach.
pub const ROW_NUMBERS: i64 = 10_000;

/// What a transcript may hold. The oldest lines go when a new one needs room.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Transcript {
    /// Octets of all that is stored: text, spans, names, and what a line needs
    /// for itself. It is one block, taken once. So the memory for a pad is
    /// known before a program writes anything.
    pub octets: usize,
    /// Lines as they are stored: a long one counts as often as it was cut.
    pub lines: usize,
}

impl Transcript {
    /// A pad's (dm's plan, 4.4). With 16 pads that is 16 MiB.
    pub const PAD: Transcript = Transcript {
        octets: 1 << 20,
        lines: 10_000,
    };
}

/// What an input line and what belongs to it may hold.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Input {
    /// Octets of the text that is being typed, with its line ends. What would
    /// go past it is refused whole.
    pub text: usize,
    /// Lines that were entered and that no program has taken yet, and their
    /// octets together. Past either, Enter is refused and the text stays.
    pub waiting: usize,
    pub waiting_octets: usize,
    /// Earlier lines to bring back, and their octets together. The oldest go.
    pub earlier: usize,
    pub earlier_octets: usize,
    /// What can be taken back, in sets, and the octets of the text that was
    /// removed. The oldest sets go, and always whole. Apollo had 128 entries
    /// for an input pad.
    pub undo: usize,
    pub undo_octets: usize,
}

impl Input {
    /// A pad's.
    pub const PAD: Input = Input {
        text: 64 << 10,
        waiting: 16,
        waiting_octets: 64 << 10,
        earlier: 100,
        earlier_octets: 64 << 10,
        undo: 128,
        undo_octets: 128 << 10,
    };
}
