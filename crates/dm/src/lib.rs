// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What dm, ASPIS's display manager, decides, without a screen, a kernel or a
//! clock (C46a; ADR 0011).
//!
//! - [`pads`]: the pads, the programs that run in them, and what each may do.
//! - [`typed`]: the keys of a program that takes them itself.
//! - [`next`]: in how long the next shell starts.
//! - [`errands`]: what dm asks of managers for whoever is logged in, on a
//!   second thread, so that the first never waits.
//! - [`heard`]: what Display SVG tells, read, and handed on.
//! - [`ahead`]: the sessions that are bound before a shell asks.
//! - [`serve`]: `aspis.pad/1`, which programs call.
//! - [`programs`]: `aspis.pad.programs/1`, by which the process manager hears how
//!   many programs dm wants, and says which have ended.
//! - [`windows`]: where windows are, and which one has the focus.
//! - [`keys`]: the function keys, and what each does.
//! - [`commands`]: dm's own commands, and [`line`](mod@line), where they are
//!   typed.
//! - [`scene`]: what a surface shows, what Display SVG has of it, and the
//!   difference.
//! - [`root`]: the document of the whole screen, and [`paint`], that of a pad.
//! - [`screen`]: what dm asks of Display SVG, with one change of a surface
//!   under way at most.
//! - [`person`]: who is there, and what the attention key leads to. [`relief`]
//!   draws the pads for it, with the [`logo`].
//! - [`order`]: what several streams say, in the order in which it was typed.
//! - [`dm`]: all of it together: events in, calls out.
//! - [`look`]: every color and every size.
//! - [`limits`]: every bound, with its reason.
//! - [`shares`]: the program's threads, with their shares of a core and their heaps.
//!
//! **People type passphrases into the wrong line.** So nothing here logs what
//! somebody typed, no `Debug` shows it, and it is wiped when it ends.

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod ahead;
pub mod commands;
pub mod dm;
pub mod errands;
pub mod heard;
pub mod keys;
pub mod limits;
pub mod line;
pub mod logo;
pub mod look;
pub mod next;
pub mod order;
pub mod pads;
pub mod paint;
pub mod person;
pub mod programs;
mod rate;
pub mod relief;
pub mod root;
pub mod scene;
pub mod screen;
pub mod serve;
pub mod shares;
pub mod typed;
pub mod windows;
