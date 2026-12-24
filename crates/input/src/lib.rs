// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The logic of keyboards and pointers, tested on the host.
//!
//! - [`usage`]: the common form of keys, buttons and axes, which every
//!   driver pushes: the usages of the HID Usage Tables 1.7;
//! - [`evdev`]: for the drivers of virtio devices, the way from Linux's codes
//!   to usages;
//! - [`room`]: for them too, whether a device may have dropped events;
//! - [`keys`]: which keys and buttons are down, and that none stays down;
//! - [`layout`]: what they type;
//! - [`repeat`]: that a held key repeats, by the time given;
//! - [`system`]: the one table of the system's own keys;
//! - [`mod@pointer`]: where the pointer is;
//! - [`source`]: the server's side of `aspis.input.source`: which of a
//!   driver's calls are taken, in which order, and how much of them.
//!
//! [`input::Input`] joins them, for the server that has the keyboard and the
//! pointer.
//!
//! **What was typed may be a passphrase.** No type here prints a key or a
//! text with `Debug`, and no error names one. The state holds the keys that
//! are down and no history, and each is overwritten when it ends. What a
//! caller is given is the caller's to overwrite.
//!
//! Nothing here calls the kernel, allocates, reads a clock, or panics on
//! what a driver says.

#![no_std]
#![forbid(unsafe_code)]
#![deny(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic
)]

pub mod evdev;
pub mod input;
pub mod keys;
pub mod layout;
pub mod pointer;
pub mod repeat;
pub mod room;
pub mod source;
pub mod system;
pub mod usage;
