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
//! It is `no_std`, needs a heap, and forbids `unsafe`, because it reads
//! input from across a trust boundary (ADR 0068, rule 2).

#![no_std]
#![forbid(unsafe_code)]
