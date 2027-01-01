// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The program's two threads: their core, their shares and their priority, in
//! one place for the program and for the boot manifest's row.
//!
//! **Little is enough.** To check one of the shipped files takes 1.2 to 3.7 ms on
//! the development machine, so the first font is there after some 80 ms, and all
//! four after a quarter of a second. After that the service has something to do
//! only when a letter is shown for the first time.

/// The core of both, modulo the cores online: not the one of the display and of
/// the keys.
pub const CORE: u16 = 0;
/// That of Display SVG's first thread. The one that asks has a lower one, but the
/// boot manifest has one priority at which an entry calls all its managers, and none
/// of them may answer below that (rule 4 of `aspis_boot::check`). What it takes from
/// the others on that core is bounded by the shares.
pub const PRIORITY: u8 = 150;
/// That of the thread that checks files. It calls the storage server, the entropy
/// service and the font disk's driver, all of which answer above it.
pub const CHECKS_PRIORITY: u8 = 130;

/// The period of both shares, in microseconds.
pub const PERIOD_US: u32 = 20_000;
/// What the thread that answers gets in each, and the one that checks files.
pub const ANSWERS_US: u32 = 1_000;
pub const CHECKS_US: u32 = 1_000;
/// The entry's share.
pub const WHOLE_US: u32 = ANSWERS_US + CHECKS_US;

/// In how long it must answer that it lives (ADR 0082, rule 7). Its longest
/// answer makes the outlines of one block, which has at most 32 letters.
pub const LIVENESS_MS: u32 = 20_000;
