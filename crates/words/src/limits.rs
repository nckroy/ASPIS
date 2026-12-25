// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Every bound of this crate, with its reason. Constants only, and no other
//! crate, so that a build script can take this file too.

/// The longest line, in code points (ADR 0105). Apollo's had 1,024
/// characters. With 4,096 a path of 512 octets fits however it is written, and
/// so do several.
pub const LINE: usize = 4096;
/// Most words in a line, with the commands' names.
pub const WORDS: usize = 64;
/// Most commands in a line, handing text from one to the next.
pub const COMMANDS: usize = 8;
/// The longest name of a command or of an option, in letters.
pub const NAME: usize = 32;

/// The longest name of a server, in octets: the boot manifest's.
pub const SERVER: usize = 32;
/// Most lines that `logs -last` takes: as many as a pad keeps.
pub const LAST: i64 = 10_000;
/// The longest time between two rounds of `-r`, in seconds.
pub const AGAIN: i64 = 3_600;
/// Most lines that `fpat -rm` takes.
pub const FOUND: i64 = 1_000_000;

/// Most choices that a completion shows. Behind them it says how many more
/// there are.
pub const CHOICES: usize = 200;
