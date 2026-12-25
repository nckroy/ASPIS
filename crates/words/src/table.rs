// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The form of a table of commands. The shell has one
//! ([`SHELL`](crate::shell::SHELL)), and dm has its own. A row says all that
//! the check, completion and help need, so that none of them knows a command.
//!
//! **Constants only, and no other crate,** so that a build script can take this
//! file too. A name such as `aspis.collection/1.member_kind` stands for an item
//! of an interface. The build looks it up, takes the first paragraph of its
//! comment for the help, and stops if there is none.

use core::fmt;

/// The commands of one place where lines are typed.
#[derive(Debug)]
pub struct Table {
    pub commands: &'static [Command],
    /// Whether `|` hands text from one command to the next.
    pub pipes: bool,
    /// What `help` knows beside the commands' names.
    pub topics: &'static [&'static str],
    /// Commands of another table that people type here, and what to tell them.
    pub elsewhere: &'static [&'static str],
    pub belongs: &'static str,
    /// Names from other systems, and which command does the same.
    pub familiar: &'static [(&'static str, &'static str)],
    /// What an error means, for those whose comment is for programmers: its
    /// item, and a sentence for a person. All others have the comment's first
    /// paragraph.
    pub says: &'static [(&'static str, &'static str)],
}

/// One command. Its name is its own in its table.
pub struct Command {
    pub name: &'static str,
    pub whose: Whose,
    /// Where `help` lists it.
    pub task: Task,
    /// What it does, in a sentence or two.
    pub does: &'static str,
    pub arguments: Arguments,
    /// Its own options. [`ALONE`] belong to every command, and [`OF_ROWS`] to
    /// each that prints a table.
    pub options: &'static [Opt],
    /// The tables that it can print, or none if it prints none.
    pub prints: &'static [Rows],
    /// Whether it changes something. Then it stands alone on its line, so that
    /// nothing hides how it ended.
    pub changes: bool,
    pub place: Place,
    /// What it asks of others. It gets sessions for these alone.
    pub calls: &'static [Call],
    /// How somebody looks whether it happened, if no answer came.
    pub look: Look,
    /// Lines for its help.
    pub examples: &'static [&'static str],
}

/// Two are the same if they have the same name.
impl PartialEq for Command {
    fn eq(&self, other: &Self) -> bool {
        self.name == other.name
    }
}

impl Eq for Command {}

impl fmt::Debug for Command {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name)
    }
}

/// Where a name comes from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Whose {
    /// Apollo's Aegis shell.
    Aegis,
    /// Apollo's Display Manager.
    DisplayManager,
    /// ASPIS's.
    Ours,
}

/// The parts of `help`'s list.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Task {
    /// Directories and what is in them.
    Names,
    /// The node, its servers and its people.
    Node,
    /// Lines of text, after a `|`.
    Text,
    /// The pad and the shell themselves.
    Pad,
}

/// How to look whether a change happened.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Look {
    /// It changes nothing, or there is no way.
    No,
    /// `ld` with the directory of the path that it was about.
    Directory,
    /// This line.
    With(&'static str),
}

/// Where a command may stand in a pipe.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Place {
    /// First, or alone. It reads nothing.
    First,
    /// After a `|`: a filter.
    Behind,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Arguments {
    pub each: &'static [Argument],
    /// How many it can't do without.
    pub needed: usize,
    /// Whether the last one may come again and again.
    pub more: bool,
}

/// No arguments.
pub const NONE: Arguments = Arguments {
    each: &[],
    needed: 0,
    more: false,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Argument {
    /// What the help calls it.
    pub name: &'static str,
    /// What a person has in mind with it, such as `a directory`.
    pub of: &'static str,
    pub kind: Kind,
}

/// What a value is: how it is checked, and what Tab offers for it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// A path to something (ADR 0078).
    Path,
    /// The name of an entry, without a path.
    Entry,
    /// Where a link leads. It needn't be there.
    Target,
    /// Any text.
    Text,
    /// A plain text to look for. The signs of Apollo's patterns
    /// ([`PATTERN_SIGNS`]) need an `@` before them, so that patterns can come
    /// later.
    Sought,
    /// The name of a server in the boot manifest, or `kernel`.
    Server,
    /// One of these words.
    OneOf(&'static [&'static str]),
    /// A whole number with its bounds, and what holds if nobody says one.
    Number {
        least: i64,
        most: i64,
        otherwise: Option<i64>,
    },
    /// A date and a time: two words, or one as a pipe has it.
    DateAndTime,
    /// A time of today, a date, or both in one word.
    Since,
    /// Names of columns, with a comma between two.
    Columns,
    /// A command, or one of the table's topics.
    Topic,
}

/// Apollo's signs for patterns. `aspis-pad`'s search has the same.
pub const PATTERN_SIGNS: &[u8] = b"%$?*[]{}@";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Opt {
    /// Without its `-`.
    pub name: &'static str,
    pub whose: Whose,
    /// What the help calls its value, and what that is.
    pub value: Option<(&'static str, Kind)>,
    pub does: &'static str,
    pub gives: Gives,
    /// Options that make no sense beside it. One of the two says so.
    pub not_with: &'static [&'static str],
}

/// What an option does to the columns.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Gives {
    Nothing,
    /// Those of [`Shown::WithAll`] too.
    All,
    /// This one too.
    Also(&'static str),
    /// This one alone.
    Only(&'static str),
    /// Those that its value names.
    Named,
}

/// One form of a command's table.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rows {
    /// The option that asks for this form. The one without comes last.
    pub with: Option<&'static str>,
    pub columns: &'static [Column],
    /// What one row is and what several are, for the total under the table. None
    /// if a total says nothing.
    pub counts: Option<(&'static str, &'static str)>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Column {
    pub name: &'static str,
    pub shown: Shown,
    /// Whether a row can be without it. A pipe then has `-`, which looks like a
    /// value of just that. What is given back to a command always has one.
    pub may_lack: bool,
    pub holds: Holds,
    pub means: Means,
}

/// When a column is there without being named.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Shown {
    /// Always. **These never change:** none is added, taken away, renamed or
    /// moved, since somebody keeps lines that count on them.
    Always,
    /// With `-a`. New ones come at the end.
    WithAll,
    /// Only with an option of its own, or by its name.
    Asked,
}

/// What a column has in it, which says how the screen shows it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Holds {
    /// A name that can be given back to a command.
    Name,
    /// A path that can, or an entry's name in the directory that is shown.
    Path,
    /// Words that a server or a person wrote.
    Text,
    /// A line of the command's own, which has others' names and texts in it in
    /// their written form only. No table has this.
    Own,
    /// One of an interface's own words, such as a state.
    Word,
    Time,
    Number,
    /// An object's ID.
    Id,
}

/// Where the help has a column's meaning from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Means {
    /// The comment of this item.
    Item(&'static str),
    /// These words, since no comment says it for a person.
    Words(&'static str),
    /// These words, until the interface is there to say it.
    Until(&'static str, &'static str),
}

/// What a command asks of a manager.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Call {
    /// Such as `aspis.directory/1`.
    pub interface: &'static str,
    pub methods: &'static [&'static str],
    /// The interface that passes it on, if the shell can't ask itself.
    pub through: Option<&'static str>,
    /// Whether the interface is in the tree. If it isn't, the build doesn't
    /// look for it.
    pub is_there: bool,
}

/// Options of every command. Each is alone on its line, but for the name.
pub const ALONE: &[Opt] = &[
    Opt {
        name: "help",
        does: "Explains the command, its options, columns and errors.",
        ..OPTION
    },
    Opt {
        name: "usage",
        does: "Shows the command's form.",
        ..OPTION
    },
    Opt {
        name: "version",
        does: "Shows which build of ASPIS this is.",
        ..OPTION
    },
];

/// Options of every command that prints a table.
pub const OF_ROWS: &[Opt] = &[
    Opt {
        name: "col",
        whose: Whose::Ours,
        value: Some(("name,name", Kind::Columns)),
        does: "Shows these columns, in this order.",
        gives: Gives::Named,
        ..OPTION
    },
    Opt {
        name: "tab",
        whose: Whose::Ours,
        does: "Shows what a pipe would get: a tab between two fields, and no header.",
        ..OPTION
    },
];

/// An option of Apollo's without a value.
pub const OPTION: Opt = Opt {
    name: "",
    whose: Whose::Aegis,
    value: None,
    does: "",
    gives: Gives::Nothing,
    not_with: &[],
};

impl Command {
    /// All of its options: its own, then those of a table, then the three that
    /// every command has.
    pub fn all_options(&self) -> impl Iterator<Item = &'static Opt> + Clone + use<> {
        let of_rows = if self.prints.is_empty() { &[] } else { OF_ROWS };
        self.options.iter().chain(of_rows).chain(ALONE)
    }

    pub fn option(&self, name: &str) -> Option<&'static Opt> {
        self.all_options().find(|option| option.name == name)
    }

    /// Argument `n`, counted from 0, if it takes one more.
    pub fn argument(&self, n: usize) -> Option<&'static Argument> {
        let last = self.arguments.each.len().checked_sub(1)?;
        let n = if self.arguments.more { n.min(last) } else { n };
        self.arguments.each.get(n)
    }
}
