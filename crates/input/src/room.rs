// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! For the drivers of virtio's input device: whether it may have dropped a
//! group of events.
//!
//! The device gives no sign when it drops one, but it may do so only if the
//! driver's buffers don't suffice, and then it should drop the group whole
//! (VIRTIO 1.4, section 5.8.6.2). QEMU does exactly that. So the driver can
//! see from its own count when a drop was possible:
//!
//! - It posts [`BUFFERS`] buffers. A group takes at most [`GROUP`] of them.
//!   So a drop needs more than [`FULL`] buffers that the device has used and
//!   the driver hasn't posted again.
//! - Each of those was taken from the queue in the poll before, or will be in
//!   the next one, if a poll posts again all that it took.
//!
//! So whenever two polls in a row took more than [`FULL`] buffers together,
//! the driver says `lost`, **after** the events of the second one: what was
//! dropped came after most of them. It may say so when nothing was dropped.
//! Then a person has to press again what they hold.

use crate::evdev::GROUP;

/// How many buffers the driver posts.
pub const BUFFERS: usize = 64;

/// How many buffers can be away with no group dropped.
pub const FULL: usize = BUFFERS - GROUP;

/// Counts what the polls took.
#[derive(Debug)]
pub struct Room {
    /// What the poll before took.
    before: usize,
}

impl Room {
    /// For a queue that was just filled with [`BUFFERS`] buffers.
    pub const fn new() -> Room {
        Room { before: 0 }
    }

    /// Whether the device may have dropped a group, after a poll that took
    /// this many buffers and posted all of them again. The driver counts each
    /// poll, also one that took none.
    #[must_use]
    pub fn may_have_lost(&mut self, took: usize) -> bool {
        let both = self.before.saturating_add(took);
        self.before = took;
        both > FULL
    }
}

impl Default for Room {
    fn default() -> Room {
        Room::new()
    }
}
