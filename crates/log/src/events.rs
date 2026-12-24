// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What the root server says in its own ring that the log service keeps once
//! more, as a crash or boot record: lines with an event's number (C74a).
//!
//! The root server alone sees how every server ends. So the log service
//! believes these from the root server's ring, and from no other, where the
//! same numbers are only numbers.
//!
//! Each event is a line of text that a person can read, in a form that
//! [`Event::read`] reads again:
//!
//! | Number | Line |
//! |---|---|
//! | [`BOOT`] | `boot: 2 starts in a row did not settle` |
//! | [`ENDED`] | `ended storage run 2, starts again: panic at src/main.rs:10` |
//! | [`ENDING`] | `ending: power-off, the power button` |
//! | [`COPIED`] | `copied storage run 2: copy 5 kept` |

use core::fmt;

/// The node started.
pub const BOOT: u32 = 1;
/// A server ended.
pub const ENDED: u32 = 2;
/// The node is being shut down.
pub const ENDING: u32 = 3;
/// What became of the copy of a server's memory.
pub const COPIED: u32 = 4;

/// What comes after a server's end.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Next {
    /// It starts again.
    Again,
    /// It was started too often, and is left alone.
    GivenUp,
    /// The node starts again.
    Reboot,
}

impl Next {
    const ALL: [Next; 3] = [Next::Again, Next::GivenUp, Next::Reboot];

    /// The words for it in a line.
    pub const fn words(self) -> &'static str {
        match self {
            Next::Again => "starts again",
            Next::GivenUp => "given up",
            Next::Reboot => "the node starts again",
        }
    }
}

/// A line with an event's number.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Event<'a> {
    /// How many starts in a row before this one didn't settle.
    Boot { unsettled: u32 },
    /// `what` says how it ended.
    Ended {
        entry: &'a str,
        run: u16,
        next: Next,
        what: &'a str,
    },
    /// `what` has the kind, the reason, and who asked.
    Ending { what: &'a str },
    /// `what` names the copy, or says why there is none.
    Copied {
        entry: &'a str,
        run: u16,
        what: &'a str,
    },
}

impl fmt::Display for Event<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Event::Boot { unsettled } => {
                write!(f, "boot: {unsettled} starts in a row did not settle")
            }
            Event::Ended {
                entry,
                run,
                next,
                what,
            } => write!(f, "ended {entry} run {run}, {}: {what}", next.words()),
            Event::Ending { what } => write!(f, "ending: {what}"),
            Event::Copied { entry, run, what } => write!(f, "copied {entry} run {run}: {what}"),
        }
    }
}

impl<'a> Event<'a> {
    /// The number that goes with the line.
    pub const fn number(&self) -> u32 {
        match self {
            Event::Boot { .. } => BOOT,
            Event::Ended { .. } => ENDED,
            Event::Ending { .. } => ENDING,
            Event::Copied { .. } => COPIED,
        }
    }

    /// Reads the line of an event. `None` if it isn't in its form. A `what`
    /// that was cut is still one.
    pub fn read(number: u32, text: &'a str) -> Option<Event<'a>> {
        match number {
            BOOT => {
                let rest = text.strip_prefix("boot: ")?;
                let (n, rest) = rest.split_once(' ')?;
                let unsettled = decimal(n)?;
                (rest == "starts in a row did not settle").then_some(Event::Boot { unsettled })
            }
            ENDED => {
                let (entry, rest) = subject(text.strip_prefix("ended ")?)?;
                let (run, rest) = rest.split_once(", ")?;
                let run = u16::try_from(decimal(run)?).ok()?;
                Next::ALL.iter().find_map(|next| {
                    let what = rest.strip_prefix(next.words())?.strip_prefix(": ")?;
                    Some(Event::Ended {
                        entry,
                        run,
                        next: *next,
                        what,
                    })
                })
            }
            ENDING => Some(Event::Ending {
                what: text.strip_prefix("ending: ")?,
            }),
            COPIED => {
                let (entry, rest) = subject(text.strip_prefix("copied ")?)?;
                let (run, what) = rest.split_once(": ")?;
                let run = u16::try_from(decimal(run)?).ok()?;
                Some(Event::Copied { entry, run, what })
            }
            _ => None,
        }
    }
}

/// A server's name, and what follows ` run `.
fn subject(text: &str) -> Option<(&str, &str)> {
    let (entry, rest) = text.split_once(" run ")?;
    let right = !entry.is_empty() && entry.len() <= 32 && !entry.contains(' ');
    right.then_some((entry, rest))
}

/// A number as it is printed: digits alone, and no zero before others.
fn decimal(text: &str) -> Option<u32> {
    let digits = text.bytes().all(|b| b.is_ascii_digit());
    let plain = text == "0" || !text.starts_with('0');
    (digits && plain).then(|| text.parse().ok()).flatten()
}
