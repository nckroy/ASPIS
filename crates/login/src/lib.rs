// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! How a person logs in at the screen (ADR 0099, rules 15 to 21, proposed):
//! what the pad after the attention key asks, says and does with an answer,
//! and what the program around it asks of the realm's provider.
//!
//! | Module | What |
//! |---|---|
//! | [`pad`] | The state machine. Keys, answers and the time go in. A [`picture`] and calls come out. It knows no screen, no session and no clock |
//! | [`picture`] | What the pad shows, as fields, lines and choices, without a place for any of them |
//! | [`said`] | What the provider answers, as the pad takes it |
//! | [`texts`] | Every sentence that a person reads |
//! | [`taste`] | Every default of looks, keys and times |
//! | [`idle`] | When the screen locks by itself |
//! | [`client`] | The client of `aspis.login/1`, over sessions |
//! | [`tokens`] | The tokens of the login, their renewal, and the proof for each bind |
//! | [`work`] | What the thread that calls the provider does: the pad's calls, one after another, and the tokens between them |
//!
//! **Two halves that never wait for each other.** The pad is on the thread that
//! has the keys and the screen. It hands out a [`pad::Call`], and goes on. The
//! other half is on a thread that may wait: [`work::Work`] makes the call, and
//! brings the answer with the call's number.
//!
//! **What must hold, whatever fails in between:**
//!
//! 1. Nobody is logged in without the answer `opened` to the very request that
//!    the pad waits for. An error, a lost answer or a value that nobody knows
//!    is a refusal.
//! 2. A locked screen is opened only by the same person's passphrase, or by a
//!    new code of theirs.
//! 3. A login that nobody waits for is ended. Once all is quiet, the provider
//!    has at most one login of this program.
//! 4. What was typed is in one request and nowhere else afterwards.
//!
//! **This crate logs nothing at all.**

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod client;
pub mod idle;
pub mod pad;
pub mod picture;
pub mod said;
pub mod taste;
pub mod texts;
pub mod tokens;
pub mod work;
