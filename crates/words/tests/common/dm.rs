// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A small table without pipes, in the manner of dm's. Its rows are dm's own
//! matter: these two only show that a table can be another one, and take
//! numbers.

use aspis_words::table::{
    Argument, Arguments, Command, Gives, Kind, Look, NONE, OPTION, Opt, Place, Table, Task, Whose,
};

const COUNT: Arguments = Arguments {
    each: &[Argument {
        name: "n",
        of: "a number",
        kind: Kind::Number {
            least: -1000,
            most: 1000,
            otherwise: None,
        },
    }],
    needed: 1,
    more: false,
};

pub const COMMAND: Command = Command {
    name: "",
    whose: Whose::DisplayManager,
    task: Task::Pad,
    does: "",
    arguments: NONE,
    options: &[],
    prints: &[],
    changes: false,
    place: Place::First,
    calls: &[],
    look: Look::No,
    examples: &[],
};

pub static DM: Table = Table {
    commands: &[
        Command {
            name: "pp",
            does: "Scrolls by pages.",
            arguments: COUNT,
            ..COMMAND
        },
        Command {
            name: "pv",
            does: "Scrolls by lines.",
            arguments: COUNT,
            ..COMMAND
        },
        Command {
            name: "wp",
            does: "Brings a window to the front, or puts it to the back.",
            options: &[
                Opt {
                    name: "t",
                    does: "To the front.",
                    gives: Gives::Nothing,
                    ..OPTION
                },
                Opt {
                    name: "b",
                    does: "To the back.",
                    not_with: &["t"],
                    ..OPTION
                },
            ],
            ..COMMAND
        },
    ],
    pipes: false,
    topics: &["keys"],
    elsewhere: &["ld", "pst"],
    belongs: "belongs in a pad",
    familiar: &[],
    says: &[],
};
