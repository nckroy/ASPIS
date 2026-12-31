// SPDX-FileCopyrightText: 2026 Timothy Middelkoop
// SPDX-License-Identifier: MPL-2.0

//! What the loader asks of the VideoCore's firmware: power for the controller of the USB-C port, which has
//! none when the loader starts, though the board may just have been loaded through it; and a picture on the
//! screen, whose memory the kernel then draws in.
//!
//! A question is a message in memory whose address goes through a mailbox, and the firmware writes its
//! answer over it (Raspberry Pi's "Mailbox property interface"). `main.rs` has the mailbox's registers.

use bootinfo::{Framebuffer, PAGE_SIZE, pixel_format};

/// A message, which the mailbox needs on a multiple of 16 octets.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(C, align(16))]
pub struct Message<const N: usize>(pub [u32; N]);

/// The channel for messages of this kind, in the low four bits that the address leaves free.
const PROPERTIES: u32 = 8;
/// Where the VideoCore sees the first GiB of memory, past its caches.
const VIDEOCORE: u32 = 0xc000_0000;
const ANSWERED: u32 = 0x8000_0000;

const SET_POWER: u32 = 0x0002_8001;
const USB: u32 = 3;
/// On, and the answer comes once it is.
const ON_AND_WAIT: u32 = 3;

const GET_SIZE: u32 = 0x0004_0003;
const SET_SIZE: u32 = 0x0004_8003;
const SET_VIRTUAL_SIZE: u32 = 0x0004_8004;
const SET_DEPTH: u32 = 0x0004_8005;
const SET_ORDER: u32 = 0x0004_8006;
const ALLOCATE: u32 = 0x0004_0001;
const GET_PITCH: u32 = 0x0004_0008;
const DEPTH: u32 = 32;
/// Blue in the lowest octet.
const BGR: u32 = 0;

impl Message<8> {
    /// Asks for the USB controller's power.
    pub const USB_POWER: Self = Message([
        32, // octets
        0,  // a question
        SET_POWER,
        8, // octets of what follows, for question and answer
        0,
        USB,
        ON_AND_WAIT,
        0, // no more questions
    ]);

    /// Asks how large the picture is that the screen shows.
    pub const SIZE: Self = Message([32, 0, GET_SIZE, 8, 0, 0, 0, 0]);

    /// Whether this is the answer that the controller is there and has power.
    pub fn has_power(&self) -> bool {
        // The state: bit 0 is on, and bit 1 that there is no such device.
        let [_, ANSWERED, SET_POWER, _, _, USB, state, _] = self.0 else {
            return false;
        };
        state & 3 == 1
    }

    /// The answer to [`Message::SIZE`]. `None` without a screen, or for a size that no screen has.
    pub fn size(&self) -> Option<(u32, u32)> {
        let [_, ANSWERED, GET_SIZE, _, _, width, height, _] = self.0 else {
            return None;
        };
        let good = |n| (1..=MOST).contains(&n);
        (good(width) && good(height)).then_some((width, height))
    }
}

/// The most pixels of a line, and the most lines: past what the board can show.
const MOST: u32 = 8_192;

impl Message<32> {
    /// Asks for a picture of this size, with 32 bits a pixel, and the memory for it.
    #[rustfmt::skip]
    pub const fn picture(width: u32, height: u32) -> Self {
        Message([
            128, 0,
            SET_SIZE, 8, 0, width, height,
            SET_VIRTUAL_SIZE, 8, 0, width, height,
            SET_DEPTH, 4, 0, DEPTH,
            SET_ORDER, 4, 0, BGR,
            ALLOCATE, 8, 0, PAGE_SIZE as u32, 0,
            GET_PITCH, 4, 0, 0,
            0, 0, 0,
        ])
    }

    /// The picture that the firmware made, as the kernel is told of it. `None` if the answer isn't one, or
    /// isn't what the question asked for.
    pub fn framebuffer(&self) -> Option<Framebuffer> {
        #[rustfmt::skip]
        let [
            _, ANSWERED,
            SET_SIZE, _, _, _, _,
            SET_VIRTUAL_SIZE, _, _, width, height,
            SET_DEPTH, _, _, DEPTH,
            SET_ORDER, _, _, BGR,
            ALLOCATE, _, _, base, size,
            GET_PITCH, _, _, pitch,
            ..,
        ] = self.0 else {
            return None;
        };
        let base = u64::from(base & !VIDEOCORE);
        let line = width.checked_mul(DEPTH / 8)?;
        let good = (1..=MOST).contains(&width)
            && (1..=MOST).contains(&height)
            && pitch >= line
            && pitch.is_multiple_of(DEPTH / 8)
            && base > 0
            && base.is_multiple_of(PAGE_SIZE)
            && u64::from(size) >= u64::from(pitch) * u64::from(height);
        good.then_some(Framebuffer {
            base,
            // Whole pages, all of which the firmware gave.
            size: u64::from(size) & !(PAGE_SIZE - 1),
            width,
            height,
            stride: pitch / (DEPTH / 8),
            format: pixel_format::BGRX8888,
            red_mask: 0x00ff_0000,
            green_mask: 0x0000_ff00,
            blue_mask: 0x0000_00ff,
            reserved_mask: 0xff00_0000,
        })
        .filter(|f| f.size >= u64::from(pitch) * u64::from(height))
    }
}

/// What goes into the mailbox for a message at `at`, and comes out of it with the answer. `None` if the
/// VideoCore can't reach it there.
pub fn letter(at: u64) -> Option<u32> {
    let at = u32::try_from(at).ok()?;
    (at < 1 << 30 && at.is_multiple_of(16)).then_some(at | VIDEOCORE | PROPERTIES)
}
