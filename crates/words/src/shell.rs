// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The shell's commands. What each does is the shell's own matter, or, later, a
//! program's.
//!
//! **Whose the names are:** Apollo's, but for those that say `Ours`. All that a
//! name means here is Claude's default, near to what it meant there.
//!
//! Constants only, and no crate but this one, so that the build can take this
//! file too. The columns are kept in `columns.lock`.

use crate::{limits, table::*, taste};

/// The interface of the node manager, which has the sessions with the node's
/// own servers and asks the policy about each person. No person gets one of
/// those.
const NODE: &str = "aspis.node/1";

/// The levels of a log's lines, from the least to the worst.
pub const LEVELS: &[&str] = &["debug", "info", "notice", "warning", "error", "panic"];

const DIRECTORY: &str = "aspis.directory/1";

const fn call(interface: &'static str, methods: &'static [&'static str]) -> Call {
    Call {
        interface,
        methods,
        is_there: true,
    }
}

const PATHS: &[Argument] = &[Argument {
    name: "path",
    of: "a directory",
    kind: Kind::Path,
}];

const LINKS: &[Argument] = &[Argument {
    name: "path",
    of: "a link",
    kind: Kind::Path,
}];

const FAMILY: &[Argument] = &[Argument {
    name: "family",
    of: "a font's name",
    kind: Kind::Text,
}];

/// `-a`, all columns.
const ALL: Opt = Opt {
    name: "a",
    does: "Shows all columns.",
    gives: Gives::All,
    ..OPTION
};

/// `-r n`, again and again.
const AGAIN: Opt = Opt {
    name: "r",
    value: Some((
        "seconds",
        Kind::Number {
            least: 1,
            most: limits::AGAIN,
            otherwise: None,
        },
    )),
    does: "Shows it again every so many seconds, until you stop it.",
    endless: true,
    ..OPTION
};

/// A column that is always there and always has a value.
const COLUMN: Column = Column {
    name: "",
    shown: Shown::Always,
    may_lack: false,
    holds: Holds::Text,
    means: Means::Words(""),
};

const COMMAND: Command = Command {
    name: "",
    whose: Whose::Aegis,
    task: Task::Names,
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

pub static SHELL: Table = Table {
    commands: COMMANDS,
    pipes: true,
    topics: &["keys", "pipes"],
    // `lo` is in both.
    elsewhere: &[
        "tdm", "cp", "tn", "tlw", "wp", "wi", "wge", "wme", "wfull", "wh", "wc", "dq", "dr", "xc",
        "xd", "xp", "undo", "ag", "pp", "pv", "ph", "pt", "pb", "aa", "ap", "kd",
    ],
    belongs: "is a command for windows. Press F1, and type it on the line at the bottom",
    familiar: taste::FAMILIAR,
    says: SAYS,
};

const COMMANDS: &[Command] = &[
    Command {
        name: "ld",
        does: "Lists a directory, or describes what isn't one. Without a path it lists the working \
               directory.",
        arguments: Arguments {
            each: PATHS,
            needed: 0,
            more: true,
        },
        options: &[
            ALL,
            Opt {
                name: "c",
                does: "Shows the names alone.",
                gives: Gives::Only("name"),
                ..OPTION
            },
            Opt {
                name: "ent",
                does: "Shows the entry itself, and not what is in it.",
                ..OPTION
            },
            Opt {
                name: "lt",
                does: "Shows where links lead.",
                gives: Gives::Also("target"),
                ..OPTION
            },
            Opt {
                name: "nhd",
                does: "Leaves the header out.",
                ..OPTION
            },
        ],
        prints: &[Rows {
            with: None,
            counts: Some(("entry", "entries")),
            columns: &[
                Column {
                    name: "name",
                    holds: Holds::Path,
                    means: Means::Words("The entry's name in its directory."),
                    ..COLUMN
                },
                Column {
                    name: "kind",
                    holds: Holds::Word,
                    means: Means::Item("aspis.collection/1.member_kind"),
                    ..COLUMN
                },
                Column {
                    name: "object",
                    shown: Shown::WithAll,
                    may_lack: true,
                    holds: Holds::Id,
                    means: Means::Item("aspis.collection/1.row.object"),
                },
                Column {
                    name: "position",
                    shown: Shown::WithAll,
                    // Only what a directory lists has one.
                    may_lack: true,
                    holds: Holds::Number,
                    means: Means::Item("aspis.collection/1.row.position"),
                },
                Column {
                    name: "target",
                    shown: Shown::Asked,
                    may_lack: true,
                    holds: Holds::Path,
                    means: Means::Words("Where a link leads."),
                },
            ],
        }],
        calls: &[
            call(DIRECTORY, &["walk", "open_collection"]),
            call("aspis.collection/1", &["list"]),
        ],
        examples: &["ld /services", "ld -col name,kind | fpat collection"],
        ..COMMAND
    },
    Command {
        name: "crd",
        does: "Makes directories.",
        arguments: Arguments {
            each: PATHS,
            needed: 1,
            more: true,
        },
        changes: true,
        calls: &[call(DIRECTORY, &["open", "make_directory"])],
        look: Look::Directory,
        examples: &["crd lab", "crd lab/drafts \"my notes\""],
        ..COMMAND
    },
    Command {
        name: "chn",
        does: "Gives an entry another name in its directory.",
        arguments: Arguments {
            each: &[
                Argument {
                    name: "path",
                    of: "an entry",
                    kind: Kind::Path,
                },
                Argument {
                    name: "new_name",
                    of: "a name",
                    kind: Kind::Entry,
                },
            ],
            needed: 2,
            more: false,
        },
        changes: true,
        calls: &[call(DIRECTORY, &["open", "rename"])],
        look: Look::Directory,
        examples: &["chn lab/drafts old_drafts", "chn \"my notes\" notes"],
        ..COMMAND
    },
    Command {
        name: "dlt",
        does: "Deletes directories. Each has to be empty.",
        arguments: Arguments {
            each: PATHS,
            needed: 1,
            more: true,
        },
        options: &[Opt {
            name: "l",
            does: "Names what it deletes.",
            ..OPTION
        }],
        changes: true,
        calls: &[call(DIRECTORY, &["open", "unlink"])],
        look: Look::Directory,
        examples: &["dlt lab/old_drafts", "dlt -l lab/drafts notes"],
        ..COMMAND
    },
    Command {
        name: "crl",
        does: "Makes a symbolic link.",
        arguments: Arguments {
            each: &[
                Argument {
                    name: "link",
                    of: "a link",
                    kind: Kind::Path,
                },
                Argument {
                    name: "target",
                    of: "a target",
                    kind: Kind::Target,
                },
            ],
            needed: 2,
            more: false,
        },
        changes: true,
        calls: &[call(DIRECTORY, &["open", "link_symbolic", "link_variant"])],
        look: Look::Directory,
        examples: &["crl log /services/log", "crl lab/node \"/$(NODE)\""],
        ..COMMAND
    },
    Command {
        name: "dll",
        does: "Deletes links, and not what they lead to.",
        arguments: Arguments {
            each: LINKS,
            needed: 1,
            more: true,
        },
        changes: true,
        calls: &[call(DIRECTORY, &["walk", "open", "unlink"])],
        look: Look::Directory,
        examples: &["dll log", "dll \"odd@:0aname\""],
        ..COMMAND
    },
    Command {
        name: "obty",
        does: "Shows the type of an object.",
        arguments: Arguments {
            each: &[Argument {
                name: "path",
                of: "an object",
                kind: Kind::Path,
            }],
            needed: 1,
            more: true,
        },
        options: &[Opt {
            whose: Whose::Ours,
            ..ALL
        }],
        prints: &[Rows {
            with: None,
            counts: None,
            columns: &[
                Column {
                    name: "path",
                    holds: Holds::Path,
                    means: Means::Words("The path, as you gave it."),
                    ..COLUMN
                },
                Column {
                    name: "type",
                    may_lack: true,
                    holds: Holds::Word,
                    means: Means::Words("What sort of object it is."),
                    ..COLUMN
                },
                Column {
                    name: "object",
                    shown: Shown::WithAll,
                    may_lack: true,
                    holds: Holds::Id,
                    means: Means::Words("Its ID."),
                },
                Column {
                    name: "interfaces",
                    shown: Shown::WithAll,
                    may_lack: true,
                    holds: Holds::Text,
                    means: Means::Item("aspis.base/1.object_info.interfaces"),
                },
            ],
        }],
        calls: &[
            call(DIRECTORY, &["walk"]),
            call("aspis.base/1", &["describe"]),
        ],
        examples: &["obty /services", "obty -a /services | fpat aspis.base"],
        ..COMMAND
    },
    Command {
        name: "date",
        task: Task::Node,
        does: "Shows the date and the time in UTC, or that the node has none.",
        options: &[
            Opt {
                name: "a",
                whose: Whose::Ours,
                does: "Shows how sure the node is too.",
                ..OPTION
            },
            Opt {
                name: "d",
                does: "Shows the date.",
                ..OPTION
            },
            Opt {
                name: "t",
                does: "Shows the time.",
                ..OPTION
            },
        ],
        calls: &[call(NODE, &["time"])],
        examples: &["date", "date -a"],
        ..COMMAND
    },
    Command {
        name: "calendar",
        task: Task::Node,
        does: "Vouches for the date and the time, in UTC. Only an administrator can. It asks once \
               more before the clock goes back.",
        arguments: Arguments {
            each: &[Argument {
                name: "date time",
                of: "a date and a time",
                kind: Kind::DateAndTime,
            }],
            needed: 1,
            more: false,
        },
        changes: true,
        calls: &[call(NODE, &["set_time"])],
        look: Look::With("date -a"),
        examples: &[
            "calendar 2026-12-24 14:05:00",
            "calendar 2026-12-24T14:05:00Z",
        ],
        ..COMMAND
    },
    Command {
        name: "netstat",
        task: Task::Node,
        does: "Shows the network link, the node's addresses and its name servers.",
        prints: &[Rows {
            with: None,
            counts: None,
            columns: &[
                Column {
                    name: "what",
                    holds: Holds::Word,
                    means: Means::Words("The link, an address of the node's, or a name server."),
                    ..COLUMN
                },
                Column {
                    name: "value",
                    means: Means::Words("The address, or whether the link is up."),
                    ..COLUMN
                },
                Column {
                    name: "state",
                    may_lack: true,
                    holds: Holds::Word,
                    means: Means::Item("aspis.net.udp/1.address_state"),
                    ..COLUMN
                },
            ],
        }],
        calls: &[call(NODE, &["network"])],
        examples: &["netstat", "netstat -col value,state | fpat -x preferred"],
        ..COMMAND
    },
    Command {
        name: "pst",
        task: Task::Node,
        does: "Shows the processes. For now these are the node's servers.",
        options: &[
            Opt {
                whose: Whose::Ours,
                ..ALL
            },
            AGAIN,
            Opt {
                name: "s",
                whose: Whose::Ours,
                does: "Shows the servers alone.",
                ..OPTION
            },
        ],
        prints: &[Rows {
            with: None,
            counts: Some(("process", "processes")),
            columns: &[
                Column {
                    name: "name",
                    holds: Holds::Name,
                    means: Means::Item("aspis.node/1.server.name"),
                    ..COLUMN
                },
                Column {
                    name: "state",
                    holds: Holds::Word,
                    means: Means::Item("aspis.node/1.server.state"),
                    ..COLUMN
                },
                Column {
                    name: "since",
                    may_lack: true,
                    holds: Holds::Time,
                    means: Means::Item("aspis.node/1.server.since"),
                    ..COLUMN
                },
                Column {
                    name: "note",
                    may_lack: true,
                    means: Means::Item("aspis.node/1.server.note"),
                    ..COLUMN
                },
                Column {
                    name: "kind",
                    shown: Shown::WithAll,
                    holds: Holds::Word,
                    means: Means::Item("aspis.node/1.server.kind"),
                    ..COLUMN
                },
                Column {
                    name: "run",
                    shown: Shown::WithAll,
                    holds: Holds::Number,
                    means: Means::Item("aspis.node/1.server.run"),
                    ..COLUMN
                },
                Column {
                    name: "restarts",
                    shown: Shown::WithAll,
                    holds: Holds::Number,
                    means: Means::Item("aspis.node/1.server.restarts"),
                    ..COLUMN
                },
                Column {
                    name: "ended",
                    shown: Shown::WithAll,
                    may_lack: true,
                    means: Means::Item("aspis.node/1.server.ended"),
                    ..COLUMN
                },
            ],
        }],
        calls: &[call(NODE, &["servers"])],
        examples: &["pst -s", "pst -s -col name,state | fpat -x running"],
        ..COMMAND
    },
    Command {
        name: "logs",
        whose: Whose::Ours,
        task: Task::Node,
        does: "Shows the newest lines of the log, of one writer or of all.",
        arguments: Arguments {
            each: &[Argument {
                name: "writer",
                of: "a server",
                kind: Kind::Server,
            }],
            needed: 0,
            more: false,
        },
        options: &[
            Opt {
                name: "last",
                whose: Whose::Ours,
                value: Some((
                    "n",
                    Kind::Number {
                        least: 1,
                        most: limits::LAST,
                        otherwise: Some(taste::LAST),
                    },
                )),
                does: "Shows so many lines.",
                ..OPTION
            },
            Opt {
                name: "level",
                whose: Whose::Ours,
                value: Some(("word", Kind::OneOf(LEVELS))),
                does: "Shows lines of this level and of worse ones.",
                ..OPTION
            },
            Opt {
                name: "since",
                whose: Whose::Ours,
                value: Some(("time", Kind::Since)),
                does: "Shows lines from this time on, in UTC. A time alone is one of today.",
                ..OPTION
            },
            AGAIN,
        ],
        prints: &[Rows {
            with: None,
            counts: None,
            columns: &[
                Column {
                    name: "time",
                    may_lack: true,
                    holds: Holds::Time,
                    means: Means::Words("When it was written, if the node had a date."),
                    ..COLUMN
                },
                Column {
                    name: "level",
                    holds: Holds::Word,
                    means: Means::Words("How bad it is."),
                    ..COLUMN
                },
                Column {
                    name: "writer",
                    holds: Holds::Name,
                    means: Means::Words("Who wrote it: a server, or the kernel."),
                    ..COLUMN
                },
                Column {
                    name: "text",
                    means: Means::Words("What it says."),
                    ..COLUMN
                },
            ],
        }],
        calls: &[call(NODE, &["logs"])],
        examples: &[
            "logs storage -last 50",
            "logs -level warning -since 14:00 | fpat -i network",
        ],
        ..COMMAND
    },
    Command {
        name: "lusr",
        task: Task::Node,
        does: "Shows who is logged in. Others than you are shown to administrators alone.",
        options: &[
            Opt {
                name: "me",
                does: "Shows you alone.",
                ..OPTION
            },
            Opt {
                name: "all",
                whose: Whose::Ours,
                does: "Shows everybody who has an account.",
                not_with: &["me"],
                ..OPTION
            },
        ],
        prints: &[
            Rows {
                with: Some("all"),
                counts: Some(("person", "people")),
                columns: &[
                    PERSON,
                    Column {
                        name: "state",
                        holds: Holds::Word,
                        means: Means::Words("Whether the account can be used."),
                        ..COLUMN
                    },
                ],
            },
            Rows {
                with: None,
                counts: Some(("person", "people")),
                columns: &[
                    PERSON,
                    Column {
                        name: "node",
                        holds: Holds::Name,
                        means: Means::Words("The node where the person is logged in."),
                        ..COLUMN
                    },
                    Column {
                        name: "since",
                        may_lack: true,
                        holds: Holds::Time,
                        means: Means::Item("aspis.people/1.open_login.since"),
                        ..COLUMN
                    },
                ],
            },
        ],
        calls: &[call("aspis.people/1", &["logins", "accounts", "me"])],
        examples: &["lusr -me", "lusr -all -col name | srf"],
        ..COMMAND
    },
    Command {
        name: "lfont",
        whose: Whose::Ours,
        task: Task::Node,
        does: "Lists the node's fonts, and says which one windows use.",
        options: &[Opt {
            name: "disk",
            whose: Whose::Ours,
            does: "Lists the files on the font disk instead. fl loads one.",
            ..OPTION
        }],
        prints: &[
            Rows {
                with: Some("disk"),
                counts: Some(("file", "files")),
                columns: &[
                    Column {
                        name: "file",
                        holds: Holds::Name,
                        means: Means::Words("The file's name, for fl."),
                        ..COLUMN
                    },
                    Column {
                        name: "octets",
                        holds: Holds::Number,
                        means: Means::Words("How long it is."),
                        ..COLUMN
                    },
                    Column {
                        name: "state",
                        may_lack: true,
                        holds: Holds::Word,
                        means: Means::Words("Whether the node has loaded this very file."),
                        ..COLUMN
                    },
                ],
            },
            Rows {
                with: None,
                counts: None,
                columns: &[
                    Column {
                        name: "family",
                        holds: Holds::Name,
                        means: Means::Words("The font's name, for stfont, dlfont and documents."),
                        ..COLUMN
                    },
                    Column {
                        name: "weight",
                        may_lack: true,
                        holds: Holds::Number,
                        means: Means::Item("aspis.node/1.font.weight"),
                        ..COLUMN
                    },
                    Column {
                        name: "slant",
                        may_lack: true,
                        holds: Holds::Word,
                        means: Means::Words("Whether it stands upright or leans."),
                        ..COLUMN
                    },
                    Column {
                        name: "width",
                        may_lack: true,
                        holds: Holds::Word,
                        means: Means::Words(
                            "Whether its letters are all equally wide. Windows need one that is \
                             fixed.",
                        ),
                        ..COLUMN
                    },
                    Column {
                        name: "from",
                        may_lack: true,
                        holds: Holds::Word,
                        means: Means::Words("Whether it came with the system or was loaded."),
                        ..COLUMN
                    },
                    Column {
                        name: "use",
                        may_lack: true,
                        holds: Holds::Word,
                        means: Means::Words(
                            "Whether windows use it, or only would, since it isn't there.",
                        ),
                        ..COLUMN
                    },
                ],
            },
        ],
        calls: &[call(NODE, &["fonts", "font_disk"])],
        examples: &["lfont", "lfont -disk"],
        ..COMMAND
    },
    Command {
        name: "fl",
        whose: Whose::DisplayManager,
        task: Task::Node,
        does: "Loads a font from the font disk, and shows its name. The node then has it until \
               somebody takes it away. Only an administrator can.",
        arguments: Arguments {
            each: &[Argument {
                name: "file",
                of: "a file on the font disk",
                kind: Kind::Text,
            }],
            needed: 1,
            more: false,
        },
        changes: true,
        calls: &[call(NODE, &["load_font", "font_task"])],
        look: Look::With("lfont"),
        examples: &["fl courier.ttf"],
        ..COMMAND
    },
    Command {
        name: "stfont",
        whose: Whose::Ours,
        task: Task::Node,
        does: "Has windows use another font, for everybody on this node. Without a name they use \
               the system's own again. Only an administrator can.",
        arguments: Arguments {
            each: FAMILY,
            needed: 0,
            more: false,
        },
        changes: true,
        calls: &[call(NODE, &["choose_font", "font_task"])],
        look: Look::With("lfont"),
        examples: &["stfont \"Courier Prime\"", "stfont"],
        ..COMMAND
    },
    Command {
        name: "dlfont",
        whose: Whose::Ours,
        task: Task::Node,
        does: "Takes a font away that somebody loaded, in all its weights. Only an administrator \
               can.",
        arguments: Arguments {
            each: FAMILY,
            needed: 1,
            more: false,
        },
        changes: true,
        calls: &[call(NODE, &["remove_font", "font_task"])],
        look: Look::With("lfont"),
        examples: &["dlfont \"Courier Prime\""],
        ..COMMAND
    },
    Command {
        name: "shut",
        whose: Whose::DisplayManager,
        task: Task::Node,
        does: "Shuts the node down. It asks first. To start again, the node needs the passphrase \
               of its disk.",
        options: &[
            Opt {
                name: "nq",
                does: "Doesn't ask.",
                ..OPTION
            },
            Opt {
                name: "r",
                whose: Whose::Ours,
                does: "Starts the node again.",
                ..OPTION
            },
        ],
        changes: true,
        calls: &[call(NODE, &["shutdown"])],
        examples: &["shut", "shut -r"],
        ..COMMAND
    },
    Command {
        name: "fpat",
        task: Task::Text,
        does: "Hands on the lines that have one of the texts.",
        arguments: Arguments {
            each: &[Argument {
                name: "text",
                of: "a text to look for",
                kind: Kind::Sought,
            }],
            needed: 1,
            more: true,
        },
        options: &[
            Opt {
                name: "a",
                does: "Hands on the lines that have all of the texts.",
                not_with: &["x"],
                ..OPTION
            },
            Opt {
                name: "c",
                does: "Shows only how many lines there are.",
                not_with: &["l"],
                at_end: true,
                ..OPTION
            },
            Opt {
                name: "i",
                does: "Takes capitals and small letters for the same.",
                ..OPTION
            },
            Opt {
                name: "l",
                does: "Puts its number before each line.",
                ..OPTION
            },
            Opt {
                name: "rm",
                value: Some((
                    "n",
                    Kind::Number {
                        least: 1,
                        most: limits::FOUND,
                        otherwise: None,
                    },
                )),
                does: "Stops after so many lines.",
                ..OPTION
            },
            Opt {
                name: "x",
                does: "Hands on the lines that have none of the texts.",
                ..OPTION
            },
        ],
        place: Place::Behind,
        examples: &[
            "pst -s -col name,state | fpat -x running",
            "lusr -all | fpat 'ada@@example.org'",
        ],
        ..COMMAND
    },
    Command {
        name: "srf",
        task: Task::Text,
        does: "Sorts lines.",
        options: &[
            Opt {
                name: "f",
                does: "Takes capitals and small letters for the same.",
                ..OPTION
            },
            Opt {
                name: "num",
                whose: Whose::Ours,
                does: "Sorts by the number that each line begins with.",
                ..OPTION
            },
            Opt {
                name: "r",
                does: "Sorts backwards.",
                ..OPTION
            },
        ],
        place: Place::Behind,
        at_end: true,
        examples: &[
            "ld -col position,name | srf -num -r",
            "logs -col writer | srf",
        ],
        ..COMMAND
    },
    Command {
        name: "flen",
        task: Task::Text,
        does: "Counts lines, words and characters.",
        options: &[
            Opt {
                name: "c",
                does: "Counts characters.",
                ..OPTION
            },
            Opt {
                name: "l",
                does: "Counts lines.",
                ..OPTION
            },
            Opt {
                name: "w",
                does: "Counts words.",
                ..OPTION
            },
        ],
        place: Place::Behind,
        at_end: true,
        examples: &["ld | flen -l", "logs -level error -last 1000 | flen -l"],
        ..COMMAND
    },
    Command {
        name: "wd",
        task: Task::Pad,
        does: "Shows the working directory, or sets it.",
        arguments: Arguments {
            each: PATHS,
            needed: 0,
            more: false,
        },
        calls: &[call(DIRECTORY, &["walk"])],
        examples: &["wd", "wd /services"],
        ..COMMAND
    },
    Command {
        name: "help",
        task: Task::Pad,
        does: "Lists the commands, or explains one.",
        arguments: Arguments {
            each: &[Argument {
                name: "topic",
                of: "a topic",
                kind: Kind::Topic,
            }],
            needed: 0,
            more: false,
        },
        examples: &["help", "help ld"],
        ..COMMAND
    },
    Command {
        name: "stcode",
        task: Task::Pad,
        does: "Explains the last error in full.",
        options: &[Opt {
            name: "u",
            whose: Whose::Ours,
            does: "Lists what ended without an answer since you logged in.",
            ..OPTION
        }],
        examples: &["stcode", "stcode -u"],
        ..COMMAND
    },
    Command {
        name: "lo",
        whose: Whose::DisplayManager,
        task: Task::Pad,
        does: "Logs you out. The pads and what is in them are gone then.",
        changes: true,
        calls: &[call("aspis.pad/1", &["log_out"])],
        examples: &["lo"],
        ..COMMAND
    },
];

const PERSON: Column = Column {
    name: "name",
    holds: Holds::Name,
    means: Means::Words("The person's name."),
    ..COLUMN
};

/// What errors mean for a person, where the interface's own comment is for
/// programmers. **No sentence says whether something changed:** the command's
/// ending does, since it knows whether anything could.
const SAYS: &[(&str, &str)] = &[
    (
        "aspis.directory/1.no_such_entry",
        "One of the path's names isn't there.",
    ),
    (
        "aspis.directory/1.not_a_directory",
        "Something on the path has to be a directory, and isn't one.",
    ),
    (
        "aspis.directory/1.invalid_path",
        "No name, path or link can be written so.",
    ),
    (
        "aspis.directory/1.is_a_directory",
        "It is a directory. dlt deletes one.",
    ),
    (
        "aspis.directory/1.directory_full",
        "There is no room for more in the directory, or in the store that keeps it.",
    ),
    (
        "aspis.directory/1.damaged",
        "What is stored of a directory on the path is damaged, or is too much to read.",
    ),
    (
        "aspis.directory/1.not_supported",
        "This directory takes no such change from anybody.",
    ),
    (
        "aspis.directory/1.limit_reached",
        "The node has as many directories or links as it can.",
    ),
    (
        "aspis.directory/1.storage_failed",
        "The storage of a directory on the path failed.",
    ),
    (
        "aspis.directory/1.not_ready",
        "The server isn't ready yet. It may work later.",
    ),
    (
        "aspis.node/1.before_build",
        "The time is before this ASPIS was built.",
    ),
    (
        "aspis.node/1.before_floor",
        "The time is before one that somebody vouched for already.",
    ),
    (
        "aspis.node/1.bad_moment",
        "The answer came too long after the question. Ask again.",
    ),
    (
        "aspis.node/1.loading",
        "The node still reads what it knows of the time. That takes 2 minutes at most.",
    ),
    (
        "aspis.node/1.clock_moved",
        "The node's clock moved meanwhile, as when the machine sleeps. Ask again.",
    ),
    (
        "aspis.node/1.no_date",
        "The node has no date, so it can't tell which lines are that new.",
    ),
    (
        "aspis.node/1.no_answer",
        "A server that this needs gave no answer.",
    ),
    (
        "aspis.people/1.not_now",
        "The server isn't ready yet. It may work later.",
    ),
    (
        "aspis.people/1.not_a_person",
        "Only a person who is logged in can ask this.",
    ),
    (
        "aspis.node/1.under_way",
        "Another shutdown runs already, and goes on.",
    ),
    (
        "aspis.node/1.fonts_busy",
        "Another font is just being loaded, taken away or chosen. Ask again in a moment.",
    ),
    (
        "aspis.node/1.no_font_task",
        "The server for fonts started again meanwhile, so nobody knows what came of it.",
    ),
    // The system errors, which every call can end with.
    (
        "aspis.rpc/1.malformed",
        "One of the two couldn't read what the other sent. That is a mistake in ASPIS.",
    ),
    ("aspis.rpc/1.too_large", "It is too long for one call."),
    (
        "aspis.rpc/1.protocol_unsupported",
        "The server doesn't speak this command's version of calls.",
    ),
    (
        "aspis.rpc/1.version_unsupported",
        "The server has no version of its interface that this command knows.",
    ),
    (
        "aspis.rpc/1.no_such_interface",
        "It isn't an object of this sort.",
    ),
    (
        "aspis.rpc/1.no_such_method",
        "The server can't do this yet. It is older than this command.",
    ),
    (
        "aspis.rpc/1.field_too_new",
        "The server is older than this command, and doesn't know a part of what was asked.",
    ),
    (
        "aspis.rpc/1.value_too_new",
        "The session is older than this command, and doesn't take a part of what was asked.",
    ),
    (
        "aspis.rpc/1.no_such_object",
        "It isn't there, or you may not see it.",
    ),
    ("aspis.rpc/1.bind_refused", "You may not do this."),
    (
        "aspis.rpc/1.token_rejected",
        "Your login isn't accepted. It may have ended.",
    ),
    (
        "aspis.rpc/1.tree_too_stale",
        "What this node knows of the realm's rights is too old. It may work later.",
    ),
    (
        "aspis.rpc/1.session_ended",
        "The session with the server ended.",
    ),
    (
        "aspis.rpc/1.method_not_granted",
        "You may not do this here.",
    ),
    ("aspis.rpc/1.deadline_passed", "No answer came in time."),
    (
        "aspis.rpc/1.canceled",
        "It was stopped before an answer came.",
    ),
    ("aspis.rpc/1.unreachable", "The server can't be reached."),
    ("aspis.rpc/1.indeterminate", "No answer came."),
    (
        "aspis.rpc/1.overloaded",
        "The server has too much to do. It may work later.",
    ),
    ("aspis.rpc/1.no_memory", "There isn't enough memory for it."),
    (
        "aspis.rpc/1.resource_limit",
        "The server does no more of this at once.",
    ),
    (
        "aspis.rpc/1.capability_not_remotable",
        "This can't be asked of another node.",
    ),
    (
        "aspis.rpc/1.capability_rights",
        "The command was handed too few rights. That is a mistake in ASPIS.",
    ),
    (
        "aspis.rpc/1.local_only",
        "This works only on the node itself.",
    ),
    (
        "aspis.rpc/1.stream_expired",
        "It changed too fast to follow. Ask again.",
    ),
    (
        "aspis.rpc/1.no_such_stream",
        "The server knows nothing of this list any more. Ask again.",
    ),
    (
        "aspis.rpc/1.request_id_conflict",
        "Two calls had one number. That is a mistake in ASPIS.",
    ),
    (
        "aspis.rpc/1.internal",
        "Something went wrong in the server.",
    ),
];
