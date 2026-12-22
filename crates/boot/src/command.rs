// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The boot monitor's commands (ADR 0073, rule 11; C19), which a test
//! build's root server reads from the UART.
//!
//! A line is words with spaces between them, and there is no grammar file:
//! ABNF describes protocols, and never what a person types (ADR 0031).
//! [`Input`] makes lines of what the UART received, and [`parse`] takes one
//! line, without its line ending. It looks at the
//! words alone: whether there is an entry of a name, and whether it can be
//! started, is for whoever runs the command.

use crate::check::is_segment;
use crate::manifest::consts::MAX_NAME;

/// The most records `log` shows: its answer goes through the log ring's
/// rate limit too.
pub const MAX_LOG: u8 = 16;

/// The longest line, without its ending: a command and an entry's name have
/// room to spare.
pub const MAX_LINE: usize = 80;
const _: () = assert!("restart ".len() + MAX_NAME as usize <= MAX_LINE);

/// Lines from the octets that the UART received, some at a time. A line
/// ends with a carriage return, a line feed, or both.
#[derive(Clone, Debug)]
pub struct Input {
    line: [u8; MAX_LINE],
    len: usize,
    /// The rest of the line is dropped: some of it is.
    drops: bool,
}

/// What an octet ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Got<'a> {
    /// A whole line, which may be empty.
    Line(&'a [u8]),
    /// A line that is longer than [`MAX_LINE`], or that some octets were
    /// lost of. It is dropped.
    Dropped,
}

impl Default for Input {
    fn default() -> Input {
        Input::new()
    }
}

impl Input {
    pub const fn new() -> Input {
        Input {
            line: [0; MAX_LINE],
            len: 0,
            drops: false,
        }
    }

    /// Takes the next octet.
    pub fn take(&mut self, octet: u8) -> Option<Got<'_>> {
        if matches!(octet, b'\r' | b'\n') {
            let len = core::mem::take(&mut self.len);
            if core::mem::take(&mut self.drops) {
                return Some(Got::Dropped);
            }
            return Some(Got::Line(self.line.get(..len).unwrap_or(&[])));
        }
        match self.line.get_mut(self.len) {
            Some(to) => {
                *to = octet;
                self.len += 1;
            }
            None => self.drops = true,
        }
        None
    }

    /// Octets were lost after the last one taken. What is there of the line
    /// is dropped with all that comes up to the next line ending: with its
    /// start or its middle lost, a line could be another command.
    pub fn lost(&mut self) {
        self.drops = true;
    }
}

/// Each command as it is typed, and what it does, for `help`.
pub const HELP: [(&str, &str); 9] = [
    ("help", "lists the commands"),
    ("entries", "shows each entry's state, run and last report"),
    ("jobs", "shows the pages of each entry's jobs"),
    ("log <n>", "shows the last n records, at most 16"),
    ("start <entry>", "starts an entry that starts on request"),
    ("stop <entry>", "ends an entry's process"),
    ("restart <entry>", "ends it, and starts it again"),
    ("fault <entry>", "makes its main thread fault"),
    ("reboot", "reboots the node"),
];

/// A command.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Command<'a> {
    Help,
    Entries,
    Jobs,
    /// This many records, from 1 to [`MAX_LOG`].
    Log(u8),
    Start(&'a str),
    Stop(&'a str),
    Restart(&'a str),
    Fault(&'a str),
    Reboot,
}

/// Why a line isn't a command. Its [`core::fmt::Display`] is the monitor's
/// answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Bad {
    /// It holds no word. The monitor answers nothing.
    Empty,
    /// It holds an octet that isn't printable ASCII, or a tab.
    Text,
    /// Its first word is no command.
    Unknown,
    /// The command needs a word after it.
    Missing,
    /// There are more words than the command takes.
    TooMany,
    /// The word can't be an entry's name.
    Name,
    /// The word isn't a number from 1.
    Number,
}

impl core::fmt::Display for Bad {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Bad::Empty => "nothing to do",
            Bad::Text => "a line is printable ASCII, with spaces between words",
            Bad::Unknown => "no such command: try help",
            Bad::Missing => "that command needs a word after it",
            Bad::TooMany => "too many words",
            Bad::Name => "that can't be an entry's name",
            Bad::Number => "that isn't a number from 1",
        })
    }
}

/// The command on `line`, which has no line ending.
pub fn parse(line: &[u8]) -> Result<Command<'_>, Bad> {
    let line = core::str::from_utf8(line)
        .ok()
        .filter(|l| l.bytes().all(|b| matches!(b, b' '..=b'~')))
        .ok_or(Bad::Text)?;
    let mut words = line.split(' ').filter(|w| !w.is_empty());
    let name = words.next().ok_or(Bad::Empty)?;
    let mut word = || words.next().ok_or(Bad::Missing);
    let command = match name {
        "help" => Command::Help,
        "entries" => Command::Entries,
        "jobs" => Command::Jobs,
        "log" => Command::Log(count(word()?)?),
        "start" => Command::Start(entry(word()?)?),
        "stop" => Command::Stop(entry(word()?)?),
        "restart" => Command::Restart(entry(word()?)?),
        "fault" => Command::Fault(entry(word()?)?),
        "reboot" => Command::Reboot,
        _ => return Err(Bad::Unknown),
    };
    match words.next() {
        None => Ok(command),
        Some(_) => Err(Bad::TooMany),
    }
}

/// A word that can be an entry's name (the manifest's first check).
fn entry(word: &str) -> Result<&str, Bad> {
    if is_segment(word) && word.len() <= MAX_NAME as usize {
        Ok(word)
    } else {
        Err(Bad::Name)
    }
}

/// A number of records, of any length: a larger one is [`MAX_LOG`].
fn count(word: &str) -> Result<u8, Bad> {
    if !word.bytes().all(|b| b.is_ascii_digit()) {
        return Err(Bad::Number);
    }
    let n = word.bytes().fold(0u8, |n, b| {
        n.saturating_mul(10).saturating_add(b - b'0').min(MAX_LOG)
    });
    // A capped prefix only grows, so the digits after it change nothing.
    if n == 0 { Err(Bad::Number) } else { Ok(n) }
}
