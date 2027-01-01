// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The commands that are about the shell itself: `wd`, `help`, `stcode` and
//! `lo`. They stay here once the others are programs.

use alloc::{collections::VecDeque, string::String, vec::Vec};

use aspis_commands::{
    path,
    run::{Halt, Run, Told, said},
    sentences::MISTAKE,
    text::To,
    world::World,
};
use aspis_session::Kernel;
use aspis_words::{
    NoMemory,
    check::{Asked, Value},
    ending::{Ending, Reason},
    fold::fold,
    help::{self, Key},
    screen::{Kind, Line, Span, shown},
    shell::SHELL,
    table::Kind as Takes,
    when::Moment,
    written::word,
};

use crate::{
    hands::Hands,
    limits::{KEPT, UNKNOWN},
};

/// What the shell remembers of a login, or of its own run if that was shorter.
#[derive(Default)]
pub struct Memory {
    /// The working directory, if somebody set one. Else it is `/`.
    pub directory: Vec<u8>,
    /// The last error.
    last: Option<Error>,
    /// What ended `??`, the newest last.
    unknown: VecDeque<Error>,
    /// How many more there were before those.
    older: u64,
}

/// An error, for `stcode`.
#[derive(Clone)]
enum Error {
    /// A line had a fault. **Nothing of it is kept:** it may have been a
    /// passphrase.
    Line { at: u64 },
    Command {
        /// The command with the names that it worked on.
        text: Text,
        ending: Ending,
        request: Option<[u8; 16]>,
        at: u64,
    },
}

/// A command as it can be typed again, wherever the person is by then.
#[derive(Clone, Default)]
struct Text {
    text: String,
    /// Nothing is missing. **Only then it can be chosen:** without an option or a
    /// name it would be another command.
    is_whole: bool,
}

/// Where a person starts.
const START: &[u8] = b"/";

const NOTHING_YET: &str = "Nothing has failed since this shell began.";
const NO_UNKNOWN: &str = "Every change since this shell began has an answer.";
const A_LINE: &str = "A line couldn't be read, so nothing of it ran. The shell keeps no such line.";

impl Memory {
    pub fn directory(&self) -> &[u8] {
        if self.directory.is_empty() {
            START
        } else {
            &self.directory
        }
    }

    /// A line had a fault at this count.
    pub fn faulty(&mut self, at: u64) {
        self.last = Some(Error::Line { at });
    }

    /// How the commands of a line ended, which was entered in this working
    /// directory. The first that failed is the last error, since the others
    /// follow from it.
    pub fn ended(&mut self, line: &[Asked], directory: &[u8], each: &[Told], at: u64) {
        let mut is_first = true;
        for (asked, told) in line.iter().zip(each) {
            if !told.ending.severity.is_told() {
                continue;
            }
            let error = Error::Command {
                // Without memory it lacks its names.
                text: named(asked, directory).unwrap_or_default(),
                ending: told.ending,
                request: told.request,
                at,
            };
            if told.ending.is_unknown() {
                if self.unknown.len() >= UNKNOWN {
                    self.unknown.pop_front();
                    self.older += 1;
                }
                self.unknown.push_back(error.clone());
            }
            if core::mem::take(&mut is_first) {
                self.last = Some(error);
            }
        }
    }
}

/// A command with the names that it works on and the options that are only a
/// name, such as `-r`. Those are the table's. **Other words of it aren't kept.**
///
/// A path is whole, since the working directory may be another one when somebody
/// reads this. A name for which there is no room is left out, and never cut:
/// what is left of it would name something else.
fn named(asked: &Asked, directory: &[u8]) -> Result<Text, NoMemory> {
    let mut text = String::new();
    let mut is_whole = true;
    write!(To(&mut text), "{}", asked.command.name)?;
    for given in &asked.options {
        if given.value.is_none() {
            write!(To(&mut text), " -{}", given.option.name)?;
        } else {
            is_whole = false;
        }
    }
    let mut missing = 0;
    let each = &asked.command.arguments.each;
    for (n, value) in asked.arguments.iter().enumerate() {
        let kind = each.get(n).or(each.last()).map(|argument| argument.kind);
        let name = match (kind, value) {
            (Some(Takes::Path), Value::Octets(path)) => word(&path::whole(directory, path)?)?,
            // Where a link leads, and an entry's new name, begin nowhere.
            (Some(Takes::Target | Takes::Entry), Value::Octets(name)) => word(name)?,
            _ => {
                is_whole = false;
                continue;
            }
        };
        if missing > 0 || text.len() + 1 + name.len() > KEPT {
            missing += 1;
        } else {
            write!(To(&mut text), " {name}")?;
        }
    }
    if missing > 0 {
        is_whole = false;
        let names = if missing == 1 { "name" } else { "names" };
        write!(To(&mut text), " (and {missing} {names} too long to keep)")?;
    }
    Ok(Text { text, is_whole })
}

/// Runs a command of the shell's own. None if it has none of this name. `keys`
/// are the function keys, which dm's table has.
pub fn call<'a, K: Kernel + 'a>(
    run: &mut Run<'_, 'a, K, Hands<'a, K>>,
    memory: &mut Memory,
    keys: &[Key<'_>],
) -> Option<Result<(), Halt>> {
    Some(match run.asked().command.name {
        "wd" => wd(run, memory),
        "help" => topic(run, keys),
        "stcode" => stcode(run, memory),
        "lo" => lo(run),
        _ => return None,
    })
}

fn wd<'a, K: Kernel + 'a>(
    run: &mut Run<'_, 'a, K, Hands<'a, K>>,
    memory: &mut Memory,
) -> Result<(), Halt> {
    if let Some(typed) = run.argument(0) {
        let directory = path::directory(run, typed)?;
        // Of a line that was stopped at the close of its session, the pad says
        // so. Then it has done nothing.
        run.step()?;
        memory.directory = directory;
        run.did();
        return Ok(());
    }
    run.did_to(run.setting().directory)
}

fn topic<'a, K: Kernel + 'a>(
    run: &mut Run<'_, 'a, K, Hands<'a, K>>,
    keys: &[Key<'_>],
) -> Result<(), Halt> {
    let lines = match run.argument(0) {
        None => help::list(&SHELL),
        Some(b"keys") => help::keys(keys.iter().copied()),
        Some(b"pipes") => help::pipes(),
        Some(name) => {
            let mut commands = SHELL.commands.iter();
            let command = commands.find(|command| command.name.as_bytes() == name);
            help::help(command.ok_or(said(MISTAKE))?)
        }
    };
    run.shows(lines)
}

fn lo<'a, K: Kernel + 'a>(run: &mut Run<'_, 'a, K, Hands<'a, K>>) -> Result<(), Halt> {
    let opts = run.sends(&[])?;
    match run.world().log_out(&opts) {
        Ok(()) => {
            run.did();
            Ok(())
        }
        Err(failure) => Err(run.failure(failure)),
    }
}

/// When it was: the date now, less the time since. The node's own count goes on
/// evenly, so nothing has to be asked when an error happens.
struct When {
    now: Option<Moment>,
    count: u64,
    hz: u64,
}

impl When {
    fn of(&self, at: u64) -> Result<String, NoMemory> {
        let seconds = self.count.saturating_sub(at) / self.hz.max(1);
        let since = i64::try_from(seconds).unwrap_or(i64::MAX);
        let then = self
            .now
            .and_then(|now| Moment::from_seconds(now.seconds().saturating_sub(since)));
        let mut text = String::new();
        match then {
            Some(then) => write!(To(&mut text), "{} {} UTC", then.date, then.time)?,
            None => write!(To(&mut text), "{seconds} s ago")?,
        }
        Ok(text)
    }
}

fn stcode<'a, K: Kernel + 'a>(
    run: &mut Run<'_, 'a, K, Hands<'a, K>>,
    memory: &Memory,
) -> Result<(), Halt> {
    let lists = run.asked().has("u");
    let is_empty = if lists {
        memory.unknown.is_empty()
    } else {
        memory.last.is_none()
    };
    // Without an error there is no need for a date.
    let when = When {
        now: if is_empty { None } else { run.date() },
        count: run.world().kernel().now(),
        hz: run.world().caller().timing.hz,
    };
    run.step()?;
    run.shows(if lists {
        unknown(memory, &when)
    } else {
        last(memory, &when)
    })
}

fn last(memory: &Memory, when: &When) -> Result<Vec<Line>, NoMemory> {
    let mut lines = Vec::new();
    let (text, ending, request, at) = match &memory.last {
        None => return sentence(NOTHING_YET),
        Some(Error::Line { at }) => {
            let mut lines = sentence(A_LINE)?;
            field(&mut lines, "time", &when.of(*at)?, Kind::Plain)?;
            return Ok(lines);
        }
        Some(Error::Command {
            text,
            ending,
            request,
            at,
        }) => (text, ending, request, at),
    };
    lines.try_reserve(1)?;
    let mut line = name("command")?;
    line.push(command(text)?);
    lines.push(line);
    field(&mut lines, "ended", ending.severity.word(), Kind::Plain)?;
    match ending.reason {
        Some(Reason::Error(key)) => match help::error(&key) {
            Some(error) => {
                let mut name = String::new();
                write!(To(&mut name), "{}.{}", error.interface, error.name)?;
                field(&mut lines, "error", &name, Kind::Plain)?;
                field(
                    &mut lines,
                    "says",
                    &shown(error.says.as_bytes())?,
                    Kind::Plain,
                )?;
            }
            None => {
                let mut name = String::from("0x");
                for octet in key.interface {
                    write!(To(&mut name), "{octet:02x}")?;
                }
                write!(To(&mut name), "/{}, code {}", key.major, key.code)?;
                field(&mut lines, "error", &name, Kind::Plain)?;
            }
        },
        Some(Reason::Said(says)) => field(&mut lines, "says", says, Kind::Plain)?,
        None => {}
    }
    if ending.is_unknown() {
        field(&mut lines, "changed", "nobody knows", Kind::Error)?;
    }
    if let Some(id) = request {
        let mut text = String::new();
        for octet in id {
            write!(To(&mut text), "{octet:02x}")?;
        }
        field(&mut lines, "request", &text, Kind::Plain)?;
    }
    field(&mut lines, "time", &when.of(*at)?, Kind::Plain)?;
    Ok(lines)
}

fn unknown(memory: &Memory, when: &When) -> Result<Vec<Line>, NoMemory> {
    if memory.unknown.is_empty() {
        return sentence(NO_UNKNOWN);
    }
    let mut lines = Vec::new();
    lines.try_reserve_exact(memory.unknown.len() + 1)?;
    if memory.older > 0 {
        let mut text = String::new();
        write!(To(&mut text), "{} older ones are gone", memory.older)?;
        lines.push(one(text, Kind::Dim)?);
    }
    for error in &memory.unknown {
        if let Error::Command { text, at, .. } = error {
            let mut time = when.of(*at)?;
            write!(To(&mut time), "   ")?;
            let mut line = one(time, Kind::Plain)?;
            line.try_reserve(1)?;
            line.push(command(text)?);
            lines.push(line);
        }
    }
    Ok(lines)
}

/// A command, which can be chosen and typed again if it is whole.
fn command(Text { text, is_whole }: &Text) -> Result<Span, NoMemory> {
    Ok(Span {
        text: copy(text)?,
        kind: Kind::Command,
        names: is_whole.then(|| copy(text)).transpose()?,
    })
}

/// The width of a field's name with what is behind it.
const NAME: usize = 10;

/// A field's name. There is room for one part more.
fn name(name: &str) -> Result<Line, NoMemory> {
    let mut padded = String::new();
    write!(To(&mut padded), "{name:NAME$}")?;
    one(padded, Kind::Dim)
}

fn field(to: &mut Vec<Line>, of: &str, text: &str, kind: Kind) -> Result<(), NoMemory> {
    let mut line = name(of)?;
    line.push(Span::new(copy(text)?, kind));
    fold(line, NAME, to)
}

fn sentence(text: &str) -> Result<Vec<Line>, NoMemory> {
    let mut lines = Vec::new();
    lines.try_reserve(1)?;
    lines.push(one(copy(text)?, Kind::Plain)?);
    Ok(lines)
}

fn one(text: String, kind: Kind) -> Result<Line, NoMemory> {
    let mut line = Vec::new();
    line.try_reserve(2)?;
    line.push(Span::new(text, kind));
    Ok(line)
}

fn copy(text: &str) -> Result<String, NoMemory> {
    let mut to = String::new();
    to.try_reserve_exact(text.len())?;
    to.push_str(text);
    Ok(to)
}
