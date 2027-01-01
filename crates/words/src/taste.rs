// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Every choice of looks, words and numbers that somebody may want to change,
//! each one constant or one table. Constants only, and no other crate, so that
//! a build script can take this file too.
//!
//! All of it is a default of Claude's, unless it says otherwise. What a message
//! says stands in `fault`.

/// How many characters of a word that was typed a message repeats.
pub const SHOWN_WORD: usize = 60;
/// What stands where such a word was cut.
pub const CUT: &str = "..";

/// How many names a message gives for one that there isn't.
pub const NEAR: usize = 3;

/// How many lines `logs` shows if nobody says it.
pub const LAST: i64 = 20;

/// Names from other systems, and which of ours does the same. They are only
/// told, **and never run.** Everything else that is near is found by comparing
/// letters.
pub const FAMILIAR: &[(&str, &str)] = &[
    ("cd", "wd"),
    ("dir", "ld"),
    ("dmesg", "logs"),
    ("exit", "lo"),
    ("grep", "fpat"),
    ("halt", "shut"),
    ("ifconfig", "netstat"),
    ("ln", "crl"),
    ("logout", "lo"),
    ("ls", "ld"),
    ("man", "help"),
    ("mkdir", "crd"),
    ("mv", "chn"),
    ("poweroff", "shut"),
    ("ps", "pst"),
    ("pwd", "wd"),
    ("reboot", "shut"),
    ("rename", "chn"),
    ("rm", "dlt"),
    ("rmdir", "dlt"),
    ("shutdown", "shut"),
    ("sort", "srf"),
    ("who", "lusr"),
];

/// The blanks between two columns on the screen. At least 2: a value with two
/// blanks side by side stands in quotes, so that it can't pass for two values.
pub const GAP: usize = 3;
/// Signs with which a line of ASPIS's own begins: a message, and the line that
/// somebody typed. A total begins with a digit, and what belongs to a message
/// with a blank. Another's text that begins a line so stands in quotes.
pub const BEGINS: &str = "?$";
/// The longest line of a sentence, in columns ([`fold`](crate::fold)): a pad has 80
/// letters in a line, as it is made.
pub const PROSE: usize = 79;
/// The widest that a column gets on the screen. A wider value runs on, and moves
/// what comes after it in its line.
pub const WIDEST: usize = 40;
/// What stands for no value, in a pipe and on the screen.
pub const LACKS: &str = "-";
/// The widest first part of a line of the help that has its text beside it.
pub const HANGS: usize = 20;
