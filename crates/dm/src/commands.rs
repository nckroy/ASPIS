// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! dm's own commands: a table for [`aspis_words`], and what each line means.
//!
//! **A key and a typed line come to the same** ([`read`]). A line has the form
//! of the shell's, without `|`. A search alone is written as on Apollo,
//! `/text/` and `\text\`, and so it is looked at first.
//!
//! The names are from Apollo's *Display Manager Command Reference*, but for
//! `wfull`, `ag` and `help`, which are ASPIS's.

use alloc::{borrow::ToOwned, format, string::String, vec::Vec};

use aspis_pad::{Refused, search, search::Direction, taste::Action, wiped::Wiped};
use aspis_words::{
    check::{Asked, Value, Wants, check},
    help,
    parse::parse,
    screen::Line,
    table::{
        Argument, Arguments, Command, Gives, Kind, Look, NONE, OPTION, Opt, Place, Table, Task,
        Whose,
    },
};

use crate::{
    limits::SCROLLED,
    windows::{Change, Sides},
};

/// What a line asks dm to do. Most of it is for the window that had the focus.
#[derive(Debug)]
pub enum Does {
    /// The line was empty.
    Nothing,
    /// To dm's line, `tdm`.
    ToLine,
    /// A new pad with a shell, `cp`.
    NewPad,
    /// To the next window, `tn`, or the one before, `tlw`.
    Next {
        back: bool,
    },
    /// `wp`: to the front or to the back. Without either, whichever makes a
    /// difference.
    Order {
        front: Option<bool>,
    },
    Hide,
    /// Shows the window whose title begins so, or the one that was hidden last.
    Show(Option<Wiped>),
    /// `wi`: hides the window, or shows the last one if there is none to hide.
    HideOrShow,
    /// `wge` and `wme`.
    Change(Change),
    Fill,
    /// Something in the pad.
    Text(Action),
    /// `wh`. Without either, it changes over.
    Hold(Option<bool>),
    Close {
        /// What runs is stopped first.
        stops: bool,
    },
    /// Looks for a text, or for the last one again.
    Search(Direction, Option<Wiped>),
    /// The alarm is accepted.
    Accept {
        /// And the window that called comes to the front.
        pops: bool,
    },
    /// `kd` alone and `help keys`.
    ShowKeys,
    ShowKey(Wiped),
    ChangeKey(Wiped, Wiped),
    LogOut,
    /// These lines are to be read, under this title.
    Read(String, Vec<Line>),
}

/// A command of the display manager's that does nothing to an object.
const COMMAND: Command = Command {
    name: "",
    whose: Whose::DisplayManager,
    task: Task::Pad,
    does: "",
    arguments: NONE,
    options: &[],
    prints: &[],
    changes: false,
    place: Place::First,
    at_end: false,
    calls: &[],
    look: Look::No,
    examples: &[],
};

const WITHOUT: Opt = Opt {
    whose: Whose::DisplayManager,
    gives: Gives::Nothing,
    ..OPTION
};

const COUNT: Arguments = Arguments {
    each: &[Argument {
        name: "n",
        of: "a number",
        kind: Kind::Number {
            least: -SCROLLED,
            most: SCROLLED,
            otherwise: None,
        },
    }],
    needed: 1,
    more: false,
};

/// dm's commands.
pub static TABLE: Table = Table {
    commands: &[
        Command {
            name: "tdm",
            does: "Goes to this line.",
            ..COMMAND
        },
        Command {
            name: "cp",
            does: "Opens a new pad for commands.",
            ..COMMAND
        },
        Command {
            name: "tn",
            does: "Goes to the next window.",
            ..COMMAND
        },
        Command {
            name: "tlw",
            does: "Goes to the window before.",
            ..COMMAND
        },
        Command {
            name: "wp",
            does: "Brings the window to the front. If it is there already, puts it to the back.",
            options: &[
                Opt {
                    name: "b",
                    does: "Always to the back.",
                    not_with: &["t"],
                    ..WITHOUT
                },
                Opt {
                    name: "t",
                    does: "Always to the front.",
                    ..WITHOUT
                },
            ],
            examples: &["wp", "wp -b"],
            ..COMMAND
        },
        Command {
            name: "wi",
            does: "Hides the window, whose program goes on. If there is none, shows the one that \
                   was hidden last.",
            arguments: Arguments {
                each: &[Argument {
                    name: "title",
                    of: "a title's beginning",
                    kind: Kind::Text,
                }],
                needed: 0,
                more: false,
            },
            options: &[
                Opt {
                    name: "i",
                    does: "Always hides.",
                    not_with: &["w"],
                    ..WITHOUT
                },
                Opt {
                    name: "w",
                    does: "Shows the window with this title, or the one that was hidden last.",
                    ..WITHOUT
                },
            ],
            examples: &["wi", "wi -w", "wi -w pad0001"],
            ..COMMAND
        },
        Command {
            name: "wge",
            does: "Changes the window's size. With the mouse, pull one of its sides or its lower \
                   right corner. Or press F4 and then arrows: Enter keeps it, and Escape goes \
                   back. On a Mac laptop hold fn with F4.",
            ..COMMAND
        },
        Command {
            name: "wme",
            does: "Moves the window. With the mouse, pull its title. Or press Shift-F4 and then \
                   arrows: Enter keeps its place, and Escape goes back. On a Mac laptop hold fn \
                   with F4.",
            ..COMMAND
        },
        Command {
            name: "wfull",
            whose: Whose::Ours,
            does: "Fills the screen between the bar and this line. Once more, and the window goes \
                   back.",
            ..COMMAND
        },
        Command {
            name: "wh",
            does: "Holds the view while the program goes on, or lets it go.",
            options: &[
                Opt {
                    name: "off",
                    does: "Always lets it go.",
                    not_with: &["on"],
                    ..WITHOUT
                },
                Opt {
                    name: "on",
                    does: "Always holds it.",
                    ..WITHOUT
                },
            ],
            ..COMMAND
        },
        Command {
            name: "wc",
            does: "Closes the window. It asks first if a program runs there.",
            options: &[Opt {
                name: "q",
                does: "Stops what runs there first.",
                ..WITHOUT
            }],
            ..COMMAND
        },
        Command {
            name: "dq",
            does: "Stops what this pad runs.",
            ..COMMAND
        },
        Command {
            name: "dr",
            does: "Begins to mark text at the cursor.",
            ..COMMAND
        },
        Command {
            name: "xc",
            does: "Copies what is marked.",
            ..COMMAND
        },
        Command {
            name: "xd",
            does: "Cuts what is marked out of the input line.",
            ..COMMAND
        },
        Command {
            name: "xp",
            does: "Puts what was copied into the input line.",
            ..COMMAND
        },
        Command {
            name: "undo",
            does: "Takes the last change of the input line back.",
            ..COMMAND
        },
        Command {
            name: "ag",
            whose: Whose::Ours,
            does: "Puts the line under the cursor into the input line, or the last one that was \
                   entered.",
            ..COMMAND
        },
        Command {
            name: "pp",
            does: "Scrolls by so many pages. A negative number scrolls back.",
            arguments: COUNT,
            examples: &["pp 1", "pp -1"],
            ..COMMAND
        },
        Command {
            name: "pv",
            does: "Scrolls by so many lines. A negative number scrolls back.",
            arguments: COUNT,
            examples: &["pv -5"],
            ..COMMAND
        },
        Command {
            name: "ph",
            does: "Moves the view to the right by so many columns. A negative number moves it back.",
            arguments: COUNT,
            examples: &["ph 10"],
            ..COMMAND
        },
        Command {
            name: "pt",
            does: "Shows the beginning.",
            ..COMMAND
        },
        Command {
            name: "pb",
            does: "Shows the end.",
            ..COMMAND
        },
        Command {
            name: "aa",
            does: "Accepts the alarm.",
            ..COMMAND
        },
        Command {
            name: "ap",
            does: "Accepts the alarm, and brings the window that called to the front.",
            ..COMMAND
        },
        Command {
            name: "kd",
            does: "Shows what the function keys do, or one of them, or changes one until you log \
                   out. f1 is F1, and f1s is F1 with Shift.",
            arguments: Arguments {
                each: &[
                    Argument {
                        name: "key",
                        of: "a function key",
                        kind: Kind::Text,
                    },
                    Argument {
                        name: "command",
                        of: "a command in quotes",
                        kind: Kind::Text,
                    },
                ],
                needed: 0,
                more: false,
            },
            examples: &["kd", "kd f5s", "kd f5s 'wp -b'"],
            ..COMMAND
        },
        Command {
            name: "lo",
            does: "Logs you out. The windows and what is in them are gone then.",
            ..COMMAND
        },
        Command {
            name: "help",
            whose: Whose::Ours,
            does: "Lists these commands, or explains one. help keys shows the function keys.",
            arguments: Arguments {
                each: &[Argument {
                    name: "topic",
                    of: "a topic",
                    kind: Kind::Topic,
                }],
                needed: 0,
                more: false,
            },
            examples: &["help", "help wp", "help keys"],
            ..COMMAND
        },
    ],
    pipes: false,
    topics: &["keys"],
    elsewhere: &[
        "ld", "crd", "chn", "dlt", "crl", "dll", "obty", "date", "calendar", "netstat", "pst",
        "logs", "lusr", "shut", "fpat", "srf", "flen", "wd", "stcode",
    ],
    belongs: "belongs in a pad",
    familiar: &[
        ("exit", "lo"),
        ("logout", "lo"),
        ("man", "help"),
        ("quit", "wc"),
    ],
    says: &[],
};

/// `/text/` or `\text\`: which way, and what is between the two signs. None if
/// it doesn't begin like that.
fn sought(line: &str) -> Option<Result<Does, String>> {
    let line = line.trim_matches([' ', '\t']);
    let sign = line.chars().next().filter(|c| ['/', '\\'].contains(c))?;
    let direction = match sign {
        '/' => Direction::Forward,
        _ => Direction::Backward,
    };
    let Some(text) = line.strip_prefix(sign).and_then(|l| l.strip_suffix(sign)) else {
        return Some(Err(format!(
            "A search ends as it begins: {sign}text{sign}. / looks forward, and \\ backward."
        )));
    };
    if text.is_empty() {
        return Some(Ok(Does::Search(direction, None)));
    }
    Some(match search::plain(text) {
        Ok(text) => Ok(Does::Search(direction, Some(text))),
        Err(Refused::IsPattern) => Err(
            "Put an @ before each of these signs, which are kept for patterns: \
             % $ ? * [ ] { } @"
                .to_owned(),
        ),
        Err(refused) => Err(crate::line::refused(refused).to_owned()),
    })
}

/// The help on something, as [`Does::Read`].
fn page(title: String, lines: Result<Vec<Line>, aspis_words::NoMemory>) -> Result<Does, String> {
    match lines {
        Ok(lines) => Ok(Does::Read(title, lines)),
        Err(_) => Err(NO_MEMORY.to_owned()),
    }
}

pub(crate) const NO_MEMORY: &str = "There is no memory for that.";

/// What a line means, or what is wrong with it. Nothing has happened yet.
pub fn read(line: &str) -> Result<Does, String> {
    if let Some(search) = sought(line) {
        return search;
    }
    let fault = |fault| format!("{fault}");
    let line = parse(line).map_err(fault)?;
    let asked = check(&line, &TABLE).map_err(fault)?;
    match asked.first() {
        Some(asked) => does(asked),
        None => Ok(Does::Nothing),
    }
}

/// The argument at this place, if it is a text.
fn text(asked: &Asked, nth: usize) -> Option<Wiped> {
    match asked.arguments.get(nth)? {
        Value::Octets(octets) => Some(String::from_utf8_lossy(octets).into_owned().into()),
        _ => None,
    }
}

fn number(asked: &Asked) -> i32 {
    match asked.arguments.first() {
        // The table's bounds are far within.
        Some(Value::Number(n)) => i32::try_from(*n).unwrap_or(0),
        _ => 0,
    }
}

fn does(asked: &Asked) -> Result<Does, String> {
    let name = asked.command.name;
    match asked.wants {
        Wants::Run => {}
        Wants::Help => return page(format!("Help: {name}"), help::help(asked.command)),
        Wants::Usage => return page(format!("Help: {name}"), help::usage(asked.command)),
        Wants::Version => {
            let version = help::version(asked.command, aspis_version::NAME);
            return page(format!("Help: {name}"), version);
        }
    }
    // One or the other of two options, or neither.
    let either = |yes: &str, no: &str| match (asked.has(yes), asked.has(no)) {
        (true, _) => Some(true),
        (_, true) => Some(false),
        _ => None,
    };
    Ok(match name {
        "tdm" => Does::ToLine,
        "cp" => Does::NewPad,
        "tn" => Does::Next { back: false },
        "tlw" => Does::Next { back: true },
        "wp" => Does::Order {
            front: either("t", "b"),
        },
        "wi" => match (either("w", "i"), text(asked, 0)) {
            (Some(true), title) => Does::Show(title),
            (_, Some(_)) => return Err("A title goes with -w: wi -w title.".to_owned()),
            (Some(false), None) => Does::Hide,
            (None, None) => Does::HideOrShow,
        },
        "wge" => Does::Change(Change::Size(Sides::LOWER_RIGHT)),
        "wme" => Does::Change(Change::Move),
        "wfull" => Does::Fill,
        "wh" => Does::Hold(either("on", "off")),
        "wc" => Does::Close {
            stops: asked.has("q"),
        },
        "dq" => Does::Text(Action::Stop),
        "dr" => Does::Text(Action::Mark),
        "xc" => Does::Text(Action::Copy),
        "xd" => Does::Text(Action::Cut),
        "xp" => Does::Text(Action::Paste),
        "undo" => Does::Text(Action::Undo),
        "ag" => Does::Text(Action::Again),
        "pp" => Does::Text(Action::Pages(number(asked))),
        "pv" => Does::Text(Action::Lines(number(asked))),
        "ph" => Does::Text(Action::Columns(number(asked))),
        "pt" => Does::Text(Action::Top),
        "pb" => Does::Text(Action::Bottom),
        "aa" => Does::Accept { pops: false },
        "ap" => Does::Accept { pops: true },
        "kd" => match (text(asked, 0), text(asked, 1)) {
            (None, _) => Does::ShowKeys,
            (Some(key), None) => Does::ShowKey(key),
            (Some(key), Some(command)) => Does::ChangeKey(key, command),
        },
        "lo" => Does::LogOut,
        "help" => match text(asked, 0) {
            None => return page("Help".to_owned(), help::list(&TABLE)),
            Some(topic) if &*topic == "keys" => Does::ShowKeys,
            Some(topic) => {
                let topic = topic.as_str();
                let mut commands = TABLE.commands.iter();
                match commands.find(|command| command.name == topic) {
                    Some(command) => return page(format!("Help: {topic}"), help::help(command)),
                    None => return Err(format!("There is no help on {topic}.")),
                }
            }
        },
        // The test `every_command_does_something` reads each row.
        _ => return Err(format!("{name} isn't built yet.")),
    })
}
