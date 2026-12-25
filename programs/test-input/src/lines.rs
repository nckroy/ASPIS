// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The lines that wait for the log. The ring takes few at once from one
//! writer, and a server that waited for it would keep its drivers waiting.

use core::fmt;

use aspis_driver::Log;
use aspis_input::keys::HOST_REPEAT;
use aspis_input::usage::{Modifiers, Usage};
use aspis_interfaces::aspis::input::source::v1::types::Reason;

use crate::flood::Sum;
use crate::names::{name, with};
use crate::show::Repeats;

/// What the server says.
#[derive(Clone, Copy)]
pub enum Line {
    Key {
        key: Usage,
        down: bool,
    },
    Button {
        number: u16,
        down: bool,
    },
    Place {
        x: u32,
        y: u32,
    },
    Wheel(i32),
    /// The clients hear that keys may be missing.
    Missing,
    /// A driver says that events are lost. So many keys and buttons are down
    /// then.
    Lost {
        reason: Reason,
        held: u32,
    },
    /// A driver begins a session. So many are down then, and so many devices
    /// have one.
    Session {
        keyboard: bool,
        pointer: bool,
        held: u32,
        devices: usize,
    },
    Ended {
        held: u32,
    },
    /// So many keys went down in all, and so many are.
    Count {
        keys: u32,
        held: u32,
    },
    Flood(&'static str, Sum),
    Quiet(&'static str),
    /// `show`'s: a key went down, with these modifiers held.
    Pressed {
        key: Usage,
        with: Modifiers,
    },
    /// It went up. So the host repeated it meanwhile.
    Released {
        key: Usage,
        repeats: Repeats,
    },
    /// It went down again so late that it is a new press, and its up never
    /// came.
    NeverUp(Usage),
    /// A repeat of it took this long.
    SlowRepeat {
        key: Usage,
        ms: u64,
    },
    /// So many lines had no room.
    LeftOut(u32),
}

impl fmt::Display for Line {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let way = |down| if down { "down" } else { "up" };
        match *self {
            Line::Key { key, down } => {
                write!(f, "{} {} ({:#04x})", way(down), name(key), key.id())
            }
            Line::Button { number, down } => write!(f, "{} button {number}", way(down)),
            Line::Place { x, y } => write!(f, "at {x}, {y}"),
            Line::Wheel(steps) => write!(f, "wheel {steps}"),
            Line::Missing => f.write_str("keys may be missing"),
            Line::Lost { reason, held } => {
                let why = match reason {
                    Reason::NO_BUFFERS => "no buffers",
                    Reason::RESET => "a reset",
                    Reason::TOO_FAST => "too fast",
                    Reason::UNREADABLE => "unreadable",
                    _ => "an unknown reason",
                };
                write!(f, "lost, for {why}; {held} held")
            }
            Line::Session {
                keyboard,
                pointer,
                held,
                devices,
            } => {
                let what = match (keyboard, pointer) {
                    (true, false) => "keyboard",
                    (false, true) => "pointer",
                    _ => "keyboard with a pointer",
                };
                write!(f, "a session of a {what}; {held} held, devices: {devices}")
            }
            Line::Ended { held } => write!(f, "a session ended; {held} held"),
            Line::Count { keys, held } => write!(f, "{keys} keys so far; {held} held"),
            Line::Flood(name, sum) => write!(f, "{name}: {sum}"),
            Line::Quiet(name) => write!(f, "{name}: quiet again"),
            Line::Pressed { key, with: held } => {
                f.write_str(name(key))?;
                with(f, held)?;
                write!(f, " ({:#04x})", key.id())
            }
            Line::Released { key, repeats } => {
                write!(f, "{} up", name(key))?;
                let (first, others) = repeats.ms();
                match (repeats.count, others) {
                    (0, _) => Ok(()),
                    (n, Some([shortest, longest, average])) => write!(
                        f,
                        ", {n} repeats: after {first} ms, then {shortest} to {longest} ms, \
                         {average} on average"
                    ),
                    (_, None) => write!(f, ", 1 repeat: after {first} ms"),
                }
            }
            Line::NeverUp(key) => write!(f, "{} never went up", name(key)),
            Line::SlowRepeat { key, ms } => write!(
                f,
                "slow: a repeat of {} took {ms} ms, and from {} ms on it is a new press",
                name(key),
                HOST_REPEAT / 1_000_000
            ),
            Line::LeftOut(n) => write!(f, "{n} lines had no room here"),
        }
    }
}

/// How many wait at most.
const MOST: usize = 64;

/// The lines that the log hasn't taken yet, oldest first.
pub struct Lines {
    log: Log,
    lines: [Option<Line>; MOST],
    len: usize,
    /// How many of the newest weren't given to [`Lines::fresh`] yet.
    fresh: usize,
    /// How many [`Lines::offer`] had no room for.
    left_out: u32,
}

impl Lines {
    pub const fn new(log: Log) -> Lines {
        Lines {
            log,
            lines: [None; MOST],
            len: 0,
            fresh: 0,
            left_out: 0,
        }
    }

    /// Adds one. A test that needs more than there is room for is wrong.
    pub fn push(&mut self, line: Line) {
        assert!(self.add(line), "too many lines wait for the log");
    }

    /// Adds one, if there is room. For `show`: a person types what they like.
    pub fn offer(&mut self, line: Line) {
        // The last place is for the word on those that had none.
        if self.len + 1 >= MOST {
            self.left_out = self.left_out.saturating_add(1);
        } else {
            if self.left_out > 0 && self.add(Line::LeftOut(self.left_out)) {
                self.left_out = 0;
            }
            self.add(line);
        }
    }

    fn add(&mut self, line: Line) -> bool {
        let Some(to) = self.lines.get_mut(self.len) else {
            return false;
        };
        *to = Some(line);
        self.len += 1;
        self.fresh += 1;
        true
    }

    /// Those that came since this was last asked, for the screen. It is asked
    /// before [`Lines::flush`].
    pub fn fresh(&mut self) -> impl Iterator<Item = Line> {
        let from = self.len - core::mem::take(&mut self.fresh).min(self.len);
        self.lines.into_iter().take(self.len).skip(from).flatten()
    }

    /// Gives the log what it takes. Whether any are left.
    pub fn flush(&mut self) -> bool {
        while let Some(Some(line)) = self.lines.first() {
            if !self.log.try_say(format_args!("{line}")) {
                return true;
            }
            self.lines.rotate_left(1);
            self.len -= 1;
            if let Some(last) = self.lines.get_mut(self.len) {
                *last = None;
            }
        }
        false
    }
}
