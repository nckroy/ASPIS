// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! How a command ends: with a record and never with a number, and what the pad
//! says of it.
//!
//! ```text
//! ?? (crd) "lab/x" - No answer came in time. (aspis.rpc)
//!    it may or may not have happened. Look with: ld lab
//!    done: "lab/w"
//!    not tried: "lab/y"
//! ```
//!
//! The form is Apollo's: a question mark, the command, the name, the reason, and
//! who says so. **Two question marks are ours, and mean that nobody knows.**
//!
//! That `unknown` is never lost follows from three things:
//!
//! - [`Work`] knows whether a change was sent that nobody has answered yet.
//!   Whatever ends the command then, also a person who stops it or a lack of
//!   memory, it says so.
//! - A change without an answer is never anything else (ADR 0065, rule 5). **A
//!   call that only looks is no change,** so if that one has no answer nobody
//!   needs to look, and there is one question mark.
//! - Of several endings the worst counts, and whether something changed is kept
//!   beside it ([`Whole`]).

use alloc::{string::String, vec::Vec};
use core::fmt;

use aspis_object_id::ObjectId;
use idl_rt::error::{AppError, CallError, ErrorKey, ErrorKind, Outcome};

use crate::{
    NoMemory,
    fault::Fault,
    filter::Stop,
    fold::folded,
    help,
    limits::{SORTED, SORTED_LINES},
    pipe::{Unfit, print},
    screen::{Kind, Line, Span, copy, push},
    table::{Command, Look},
    written::{in_double, word},
};

/// How bad an ending is, from the least to the worst. All but `Unknown` are
/// Apollo's.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Severity {
    Ok,
    True,
    False,
    Warning,
    Error,
    OutputInvalid,
    /// Nobody knows whether it happened.
    Unknown,
    /// The command or the shell has made a mistake.
    InternalFatal,
}

impl Severity {
    pub fn word(self) -> &'static str {
        match self {
            Severity::Ok => "ok",
            Severity::True => "true",
            Severity::False => "false",
            Severity::Warning => "warning",
            Severity::Error => "error",
            Severity::OutputInvalid => "output invalid",
            Severity::Unknown => "unknown",
            Severity::InternalFatal => "internal fatal",
        }
    }

    /// Whether the pad says something of it.
    pub fn is_told(self) -> bool {
        self >= Severity::Warning
    }
}

/// Whether something is different now. What isn't known weighs more than what
/// is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Changed {
    No,
    Yes,
    Unknown,
}

/// Why a command ended, if there is something to say.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reason {
    /// An interface's error.
    Error(ErrorKey),
    /// Our own sentence.
    Said(&'static str),
}

/// The record that every command ends with.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ending {
    pub severity: Severity,
    pub changed: Changed,
    pub reason: Option<Reason>,
}

impl Ending {
    /// Whether a person has to look what is the case now.
    pub fn is_unknown(&self) -> bool {
        self.severity == Severity::Unknown
            || self.severity == Severity::InternalFatal && self.changed == Changed::Unknown
    }

    /// What to say if there is no memory for a message.
    pub fn in_short(&self) -> &'static str {
        if self.is_unknown() {
            "?? - it may or may not have happened, and there is no memory to say more"
        } else {
            "? - it failed, and there is no memory to say more"
        }
    }
}

/// The ending of a whole line.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Whole {
    pub severity: Severity,
    pub changed: Changed,
}

impl Whole {
    /// The worst of a line's commands, in both respects.
    pub fn of<'e>(endings: impl IntoIterator<Item = &'e Ending>) -> Self {
        let nothing = Whole {
            severity: Severity::Ok,
            changed: Changed::No,
        };
        endings.into_iter().fold(nothing, |whole, ending| Whole {
            severity: whole.severity.max(ending.severity),
            changed: whole.changed.max(ending.changed),
        })
    }
}

/// A call that brought no result.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Failure {
    pub outcome: Outcome,
    pub key: ErrorKey,
}

impl Failure {
    pub fn of<E: AppError>(error: &CallError<'_, E>) -> Self {
        Failure {
            outcome: error.outcome,
            key: match &error.kind {
                ErrorKind::App(own) => own.key(),
                ErrorKind::Rpc(system) => system.key(),
                ErrorKind::Foreign(other) => other.key,
            },
        }
    }
}

/// What ended a command.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Why {
    /// It is through with everything.
    Done,
    Failed(Failure),
    /// A person stopped it.
    Stopped,
    /// Something that no call said, such as that the node has no date.
    Said(Severity, &'static str),
    /// A line that it couldn't hand on.
    Unfit(Unfit),
    /// A filter ended so.
    Filter(Stop),
}

/// The ending, and what the pad says of it: nothing if all went well.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Report {
    pub ending: Ending,
    /// Without memory for them, [`Ending::in_short`] is there.
    pub lines: Result<Vec<Line>, NoMemory>,
}

/// A command at work. With several names each is one call, in their order, and
/// **the first that doesn't succeed ends the command.**
///
/// ```text
/// for each name:  … calls that only read …  sends()  the call  did()
/// at the end:     ends(why)
/// ```
#[derive(Clone, Debug)]
pub struct Work<'a> {
    command: &'static Command,
    /// What it works on, each by the word that a person typed.
    names: &'a [&'a [u8]],
    done: usize,
    /// Whether a change was sent, and no answer to it has come.
    sent: bool,
    changed: bool,
}

impl<'a> Work<'a> {
    pub fn new(command: &'static Command, names: &'a [&'a [u8]]) -> Self {
        Work {
            command,
            names,
            done: 0,
            sent: false,
            changed: false,
        }
    }

    /// Something that changes the next name is sent now. The shell tells dm just
    /// before, so that dm can say `??` if the shell ends.
    pub fn sends(&mut self) {
        self.sent = true;
    }

    /// The answer came, and it happened. For a command that only reads: this name
    /// is through.
    pub fn did(&mut self) {
        self.changed |= self.sent;
        self.sent = false;
        self.done += 1;
    }

    /// The answer came, and it refused the change: nothing happened. The command
    /// goes on with the same name, as after a second question. If it ends
    /// instead, [`Why::Failed`] says all of this.
    pub fn refused(&mut self) {
        self.sent = false;
    }

    /// Whether a change is out that nobody has answered.
    pub fn is_sent(&self) -> bool {
        self.sent
    }

    /// The command ends.
    pub fn ends(self, why: Why) -> Report {
        let (severity, now, reason) = self.judge(why);
        let before = if self.changed {
            Changed::Yes
        } else {
            Changed::No
        };
        let ending = Ending {
            severity,
            changed: now.max(before),
            reason,
        };
        let lines = match reason {
            Some(reason) if severity.is_told() => self.lines(&ending, now, why, reason),
            _ => Ok(Vec::new()),
        };
        Report { ending, lines }
    }

    /// How bad it is, whether the change that is out has happened, and why.
    fn judge(&self, why: Why) -> (Severity, Changed, Option<Reason>) {
        let open = if self.sent {
            Changed::Unknown
        } else {
            Changed::No
        };
        let said = |severity: Severity, text| {
            // Whatever it was, there is no answer.
            let least = if self.sent {
                Severity::Unknown
            } else {
                severity
            };
            (severity.max(least), open, Some(Reason::Said(text)))
        };
        match why {
            Why::Failed(Failure { outcome, key }) => {
                let (severity, changed) = match outcome {
                    Outcome::Refused | Outcome::Unreachable => (Severity::Error, Changed::No),
                    Outcome::Failed => (Severity::Error, open),
                    Outcome::Indeterminate if self.sent => (Severity::Unknown, open),
                    Outcome::Indeterminate => (Severity::Error, open),
                };
                (severity, changed, Some(Reason::Error(key)))
            }
            Why::Done | Why::Filter(Stop::Done) => {
                if self.sent {
                    said(Severity::InternalFatal, "It ended without waiting.")
                } else if self.done < self.names.len() {
                    said(Severity::InternalFatal, "It ended too early.")
                } else {
                    (Severity::Ok, Changed::No, None)
                }
            }
            Why::Stopped if self.sent => said(Severity::Unknown, "You stopped it."),
            Why::Stopped => said(Severity::Warning, "You stopped it."),
            Why::Said(severity, text) => said(severity, text),
            Why::Filter(Stop::InputCut) => said(
                Severity::OutputInvalid,
                "What it got was cut, so it shows nothing.",
            ),
            Why::Filter(Stop::Much) => {
                const { assert!(SORTED == 1 << 20 && SORTED_LINES == 65_536) }
                said(
                    Severity::Error,
                    "It sorts 1 MiB and 65536 lines at most, so it shows nothing.",
                )
            }
            Why::Unfit(unfit) | Why::Filter(Stop::Unfit(unfit)) => match unfit {
                Unfit::NoMemory => said(Severity::Error, "There is no memory for it."),
                Unfit::Long => said(Severity::Error, "A line is too long for a pipe."),
                Unfit::Column(_) => said(
                    Severity::InternalFatal,
                    "A column has what it can't have. That is a mistake in ASPIS.",
                ),
            },
        }
    }

    fn lines(
        &self,
        ending: &Ending,
        now: Changed,
        why: Why,
        reason: Reason,
    ) -> Result<Vec<Line>, NoMemory> {
        let kind = if ending.severity == Severity::Warning {
            Kind::Warning
        } else {
            Kind::Error
        };
        let (mark, under) = if ending.is_unknown() {
            ("??", "   ")
        } else {
            ("?", "  ")
        };
        let say = |to: &mut Line, text: fmt::Arguments<'_>| push(to, span(kind, text)?);
        let mut lines = Vec::new();

        // A name for which nothing was begun yet is one that wasn't tried.
        let begun = usize::from(self.sent || why != Why::Stopped);
        let (done, rest) = self.names.split_at_checked(self.done).unwrap_or_default();
        let (about, untried) = rest.split_at_checked(begun).unwrap_or_default();

        let mut line = Vec::new();
        say(&mut line, format_args!("{mark} ({}) ", self.command.name))?;
        for name in about {
            push(&mut line, named(name)?)?;
            say(&mut line, format_args!(" "))?;
        }
        match reason {
            Reason::Said(text) => say(&mut line, format_args!("- {text}"))?,
            Reason::Error(key) => match help::error(&key) {
                Some(error) => {
                    let who = error.interface.split('/').next().unwrap_or("");
                    say(&mut line, format_args!("- {} ({who})", error.says))?;
                }
                None => {
                    let who = ObjectId::from_octets(key.interface);
                    let code = key.code;
                    say(
                        &mut line,
                        format_args!("- An error that this command doesn't know: {code} ({who})"),
                    )?;
                }
            },
        }
        push(&mut lines, line)?;

        let mut line = Vec::new();
        if !self.command.changes {
            // It can't have changed anything, and nobody asks.
        } else if now == Changed::Unknown {
            let what = if ending.is_unknown() {
                "it may or may not have happened"
            } else {
                "it may have changed something"
            };
            say(&mut line, format_args!("{under}{what}"))?;
            if let Some(look) = look(self.command, about.first().copied())? {
                say(&mut line, format_args!(". Look with: "))?;
                push(&mut line, look)?;
            }
        } else if self.changed {
            say(&mut line, format_args!("{under}nothing more happened"))?;
        } else {
            say(&mut line, format_args!("{under}nothing happened"))?;
        }
        if !line.is_empty() {
            push(&mut lines, line)?;
        }

        // Of a command that only reads, everybody sees what it did.
        if self.command.changes {
            for (what, names) in [("done:", done), ("not tried:", untried)] {
                if names.is_empty() {
                    continue;
                }
                let mut line = Vec::new();
                say(&mut line, format_args!("{under}{what}"))?;
                for name in names {
                    say(&mut line, format_args!(" "))?;
                    push(&mut line, named(name)?)?;
                }
                push(&mut lines, line)?;
            }
        }
        folded(lines)
    }
}

fn span(kind: Kind, text: fmt::Arguments<'_>) -> Result<Span, NoMemory> {
    let mut to = String::new();
    print(&mut to, text)?;
    Ok(Span::new(to, kind))
}

/// A name as it can be typed back.
fn named(name: &[u8]) -> Result<Span, NoMemory> {
    Ok(Span {
        text: in_double(name)?,
        kind: Kind::Path,
        names: Some(word(name)?),
    })
}

/// The line with which a person looks whether it happened.
fn look(command: &Command, about: Option<&[u8]>) -> Result<Option<Span>, NoMemory> {
    let mut line = String::new();
    match command.look {
        Look::No => return Ok(None),
        Look::With(text) => print(&mut line, format_args!("{text}"))?,
        Look::Directory => {
            let Some(directory) = about.and_then(directory) else {
                return Ok(None);
            };
            print(&mut line, format_args!("ld"))?;
            if !directory.is_empty() {
                print(&mut line, format_args!(" {}", word(directory)?))?;
            }
        }
    }
    Ok(Some(Span {
        names: Some(copy(&line)?),
        text: line,
        kind: Kind::Command,
    }))
}

/// The directory of a path, as far as its text says: empty for the working
/// directory, and none if the path ends with `.` or `..`.
fn directory(path: &[u8]) -> Option<&[u8]> {
    let end = path.iter().rposition(|c| *c != b'/')?;
    let path = path.get(..=end)?;
    let name = path.iter().rposition(|c| *c == b'/').map_or(0, |at| at + 1);
    let (directory, last) = path.split_at_checked(name)?;
    if matches!(last, b"." | b"..") {
        return None;
    }
    // Its slashes at the end go, but for the root's: `//` is another one than
    // `/`, and three and more are `/` (`aspis_names::resolve`).
    let end = directory.iter().rposition(|c| *c != b'/');
    let root = match directory.len() {
        len @ 0..=2 => len,
        _ => 1,
    };
    directory.get(..end.map_or(root, |end| end + 1))
}

/// What the pad says of a line that has a fault. Nothing of it ran. `by` is who
/// read it, such as `shell`.
pub fn fault(by: &str, fault: &Fault) -> Result<Vec<Line>, NoMemory> {
    let mut lines = Vec::new();
    for text in [
        format_args!("? ({by}) - {fault}"),
        format_args!("  nothing happened"),
    ] {
        let mut line = Vec::new();
        push(&mut line, span(Kind::Error, text)?)?;
        push(&mut lines, line)?;
    }
    folded(lines)
}
