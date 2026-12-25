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
