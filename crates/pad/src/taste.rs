// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Every choice of looks and keys, each one constant or one table, so that
//! another one is a change of this file alone.
//!
//! Each says whose it is: **Apollo's**, as its manuals of 1988 have it; **dm's
//! plan's**; or a **default** of Claude's, which nobody else has decided.

/// Columns from one tab stop to the next. A default.
pub const TAB_STOP: usize = 8;

/// What stands for a character that isn't shown, U+FFFD. The console has a
/// letter for it, and the log uses the same. A default.
pub const MARK: char = char::REPLACEMENT_CHARACTER;

/// Whether the input line goes on in a new row at the window's edge. dm's
/// plan: "as many lines as somebody needs". A default for how.
pub const INPUT_WRAPS: bool = true;

/// Whether a character that begins with `c` belongs to a word. Apollo's: a
/// letter, a digit, `$` or `_`. Letters and digits of every script are a
/// default.
pub fn in_word(c: char) -> bool {
    c.is_alphanumeric() || c == '$' || c == '_'
}

/// What can stand before a word as a part of it. Apollo's, whose `~` was a
/// person's own directory.
pub const WORD_BEGINS: char = '~';
