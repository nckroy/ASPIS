// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The realm's signed tokens (ADR 0015; ADR 0099): what a program shows when
//! it binds to an object.
//!
//! | Token | It says | Signed by |
//! |---|---|---|
//! | Access token | Which person this is, for a few minutes | The realm's provider |
//! | Workload identity token (WIT) | Which program this is, and which key it holds | The realm's provider |
//! | Workload proof token (WPT), a proof | That the program holds that key, for one bind | The program |
//!
//! - **Writing.** [`AccessSpec`], [`WorkloadSpec`] and [`ProofSpec`] give an
//!   [`Unsigned`] token with the digest that the key service signs, and
//!   [`Unsigned::finish`] takes the signature.
//! - **Checking.** A [`Checker`] has the realm's name and its token keys.
//!   It checks an access token and a WIT each on its own, so that a manager
//!   may remember them, and then each new proof against them.
//!
//! Every token has one exact text (`grammars/token.abnf`), so the reader
//! compares and never interprets. **Every refusal means no.** It says which
//! token and why ([`Refused`]), and nothing of what the token said.
//!
//! The library has no clock, draws no random number and calls nobody. The
//! caller gives the time ([`Now`]) and 16 random octets for each token
//! ([`TokenId`]), and remembers which proofs were used
//! ([`Proof::remember_until`], [`Forgotten`]).
//!
//! It is `no_std`, needs a heap, and forbids `unsafe`, because it reads
//! input from across a trust boundary (ADR 0068, rule 2).

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

mod base64url;
mod check;
mod date;
mod forgotten;
mod form;
mod names;
mod refused;
mod scopes;
#[cfg(feature = "testing")]
pub mod testing;
mod work;
mod write;

pub use check::{AccessToken, Checker, KeysError, Proof, WorkloadToken};
pub use date::{MAX_DATE, MAX_LEEWAY, MIN_LEEWAY, Now};
pub use forgotten::Forgotten;
pub use names::{Bind, Login, Thumbprint, TokenHash, TokenId};
pub use refused::{Kind, Problem, Reason, Refused};
pub use scopes::{MAX_SCOPE_TEXT, MAX_SCOPES, Scopes};
pub use write::{AccessSpec, ProofSpec, Token, Unsigned, WorkloadSpec, WriteError};
