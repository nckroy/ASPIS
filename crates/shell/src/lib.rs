// SPDX-FileCopyrightText: 2026-2027 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The shell that runs in a pad (C87, step dm 5; ADR 0105): what each
//! of its two threads decides, without the kernel's own calls, so that both run
//! on the host. The program `shell` makes the threads.
//!
//! | Module | Has |
//! |---|---|
//! | [`watch`] | the first thread: lines, Tabs, STOP, the time of a line |
//! | [`work`] | the second: it runs a line, or completes one |
//! | [`hands`] | what a command gets from the second: sessions, the screen, a question |
//! | [`own`] | the commands that are about the shell itself |
//! | [`tab`] | what Tab does |
//! | [`between`] | what the two threads share |
//! | [`pad`] | `aspis.pad/1`, and what dm's errors mean here |
//!
//! # What must always hold
//!
//! - **The shell has no right of its own.** Its one session is dm's, and dm gives
//!   it what the person who is logged in may have. Whatever is typed, it never
//!   asks for more than the command's row in the table says, but for the date
//!   where it shows times (`aspis.node`'s group `time`). It holds nothing once
//!   the line has ended.
//! - **No change ends without a word.** dm hears of it before it is sent, and
//!   hears that it ended once that stands in the pad. If the shell dies between,
//!   dm says that nobody knows.
//! - **The first thread never waits for a line.** So a STOP is always seen.
//! - **What was typed isn't kept.** `stcode` keeps the names that a command
//!   worked on and its options without a value, and nothing at all of a line
//!   that couldn't be read, since that may be a passphrase. Freed memory is
//!   cleared by the program's heap, and messages by
//!   [`Hands::end`](hands::Hands::end) and [`Pad::wipe`](pad::Pad::wipe).

#![no_std]
#![forbid(unsafe_code)]
#![deny(
    clippy::indexing_slicing,
    clippy::panic,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::unreachable
)]

extern crate alloc;

pub mod between;
pub mod hands;
pub mod limits;
pub mod own;
pub mod pad;
pub mod shares;
pub mod tab;
pub mod watch;
pub mod work;
