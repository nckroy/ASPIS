// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The logic of Display SVG, the display server, without a screen and without
//! the kernel, tested on the host (C45a, steps D1 and D2; ADR 0010; ADR 0011;
//! ADR 0103, Proposed): the surfaces and their owners, the limits for each
//! client, the turns and budgets for drawing, all surfaces in one picture, the
//! kernel's text, the arrow and the text cursor, the events, the focus, and the
//! attention key with the pad for passphrases.
//!
//! # Two halves
//!
//! | Half | Its thread | Has |
//! |---|---|---|
//! | [`Desk`] | The one that takes keys | Who the window manager is, the surfaces, the answers to their holders, their events, the focus, where the pointer and the text cursor are, and the [`Mode`]. Beside it is the [`ConsoleText`] |
//! | [`Studio`] | The one that draws | The documents, their memory, whose turn it is, and when the arrow and the text cursor are there. Beside it are the [`Pictures`], which go to the [`Glass`] |
//!
//! They tell each other [`ToStudio`] and [`ToDesk`], and never wait for each
//! other. So a key is never held up by a document. The program
//! (`programs/display-svg`, step D3) hands the messages over, in order.
//!
//! **An answer that needs a document comes later.** [`Desk::change`] and
//! [`Desk::measure`] take the question and say [`Refusal::Checking`]. The
//! holder asks again with the same number, and gets the answer once the studio
//! has given it.
//!
//! # The loop of the thread that draws
//!
//! One pass, again and again:
//!
//! 1. [`Studio::take`] for every message that waits.
//! 2. [`Studio::time`] with the time as it is now.
//! 3. If the driver has given its buffer back: [`Studio::presented`], if there
//!    was a whole frame in it. Then, if [`Studio::may_put`], and a frame waits
//!    or [`Pictures::wants_put`]: [`Pictures::put`] with [`Studio::arrow`], and
//!    the driver gets the buffer. If a frame waits and it may not go any more:
//!    [`Studio::drop_frame`].
//! 4. **One** [`Studio::turn`]. After [`Turn::Frame`] a frame waits.
//! 5. [`Studio::next_message`] until there is none.
//!
//! It sleeps only after [`Turn::Idle`], until a message, the time that 2 said, or
//! the buffer. **It never turns twice without a look at the rest:** a round is up
//! to a second of drawing in QEMU, and in that time the arrow would stand still
//! and the attention key would hide nothing. A turn is one [`limits::PIECE`] and
//! what one piece and one check go past that. The longest that was seen there
//! took 164 ms on the clock, while three clients asked for all they could.
//!
//! # Secrets
//!
//! **Each key goes to one reader at most,** and to nobody while the screen is
//! locked or waits for a pad ([`Mode`]). What was typed into the pad, or into a
//! window, lies in one place, which is wiped once its reader has asked for what
//! follows. No `Debug` shows a key or a client's words.
//!
//! # Nobody is trusted
//!
//! - A client's octets are checked, and their memory is counted, before
//!   anything is taken or changed.
//! - All sizes and counts are bounded by [`limits`], and all sums saturate.
//! - The window manager says for which client a surface is, and each client's
//!   surfaces share its memory, its turns and its budget. What the window
//!   manager itself needs is kept free.
//!
//! Nothing here calls the kernel, reads a clock, or panics on what a client
//! says. Time is a number that is handed in.

#![no_std]
#![forbid(unsafe_code)]
#![deny(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic
)]

extern crate alloc;

pub mod arrivals;
mod arrow;
pub mod batch;
mod console;
mod desk;
mod document;
mod events;
mod key;
mod kind;
pub mod layer;
pub mod limits;
pub mod look;
mod message;
mod person;
mod pictures;
mod rate;
mod refusal;
pub mod serve;
pub mod shares;
mod studio;
mod svg;
#[cfg(feature = "testing")]
#[allow(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "it is for tests alone"
)]
pub mod testing;
mod watch;

pub use arrow::ArrowImage;
pub use console::{Cell, ConsoleText, Next, cell_height};
pub use desk::{Bell, Described, Desk, Listening, Mode, Owner, Point, Whose};
pub use document::{
    Block, Bound, Cursor, Damage, Document, Easel, Fixed, Font, Handle, Hit, Inside, PIXEL,
    Painted, Placed, Price, Problem, Refused, Size, Width,
};
pub use events::Pointer;
pub use key::{Action, KEY_TEXT, Key};
pub use kind::{CONSOLE, Kind, MANAGER};
pub use message::{By, Limit, Message, Question, ToDesk, ToStudio, Unchanged, Under, Words};
pub use pictures::{Glass, Pictures};
pub use refusal::{NotDone, Refusal, TooMany};
pub use studio::{Studio, Turn};
pub use svg::Svg;
pub use watch::{AtWork, LONGEST_PASS_NS};
