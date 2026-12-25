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

/// The longest line in a pipe, in octets, without its end. A log's text has up
/// to 1,024 octets, and up to 4,096 as it is written. A test works out the
/// longest line of each table. **A longer one is an error, and never cut.**
pub const ROW: usize = 8_192;
/// What waits between two commands, in octets with the lines' ends.
pub const WAITING: usize = 64 << 10;
/// Most lines that a filter takes, most that it hands on, and most that `srf`
/// compares, in one step.
pub const STEP: usize = 64;
/// What `srf` keeps, in octets with the lines' ends, and in lines. It needs 16
/// octets more for each line.
pub const SORTED: usize = 1 << 20;
pub const SORTED_LINES: usize = 64 << 10;

/// The widths of a table's columns on the screen follow from so many rows at its
/// beginning, or fewer if they have so many octets together (K16). Then each row
/// is shown as it comes.
pub const SIZED_ROWS: usize = 100;
pub const SIZED_OCTETS: usize = 64 << 10;
/// Most code points of one character on the screen. What has more is cut into
/// several, as in a pad (`aspis_pad::limits::CLUSTER_CHARS`).
pub const CLUSTER: usize = 16;
