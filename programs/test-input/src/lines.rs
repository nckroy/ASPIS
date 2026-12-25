// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The lines that wait for the log. The ring takes few at once from one
//! writer, and a server that waited for it would keep its drivers waiting.

use core::fmt;

use aspis_driver::Log;
use aspis_input::usage::Usage;
use aspis_interfaces::aspis::input::source::v1::types::Reason;

use crate::flood::Sum;
use crate::names::name;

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
}

impl Lines {
    pub const fn new(log: Log) -> Lines {
        Lines {
            log,
            lines: [None; MOST],
            len: 0,
        }
    }

    /// Adds one. A test that needs more than there is room for is wrong.
    pub fn push(&mut self, line: Line) {
        match self.lines.get_mut(self.len) {
            Some(to) => {
                *to = Some(line);
                self.len += 1;
            }
            None => panic!("too many lines wait for the log"),
        }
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
