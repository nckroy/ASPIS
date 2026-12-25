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
