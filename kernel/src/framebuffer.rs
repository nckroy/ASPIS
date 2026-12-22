// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The boot framebuffer's kernel object: who draws on the screen the
//! firmware set up, and whether a panic may (C24; ADR 0042, rule 6; ADR
//! 0080, rule 7; ADR 0009, rule 4).
//!
//! **The states** only go forward ([`State`]):
//!
//! | State | The kernel's console | A panic |
//! |---|---|---|
//! | `Kernel` | Draws | On the text rows, below the title |
//! | `Claimed` | Draws nothing | On the whole screen, over whatever is there |
//! | `Retired` | Draws nothing | Isn't drawn |
//!
//! In every state the log ring and the UART get what they always get.
//!
//! **The capability** (`kcap::cap::Cap::BootFramebuffer`) names no memory:
//! the pixels are the framebuffer's memory object, a boot memory object of
//! its own (`crate::vm::boot`). Its original, with every right, is in
//! originals slot 23, and root slot 15 holds a copy with read and write
//! ([`place`]). A machine whose boot information has no framebuffer has
//! neither.
//!
//! **The calls** (`aspis.kernel.boot_framebuffer`), with the capability in
//! x0. Each checks in this order: the capability's kind, its right, the
//! caller's IPC buffer if it needs one, then the state. Nothing changes
//! before every check has passed.
//!
//! - **claim** (0x1101), the write right: moves `Kernel` to `Claimed`, and
//!   writes the console's state into the caller's IPC buffer, from its
//!   buffer words on (`kipc::msg::buffer::BUFFER_WORDS`), a word a field of
//!   the interface's `console`, in order. In `Claimed` it changes nothing
//!   and writes the same state with `on_screen` 0, so that a driver that
//!   starts again claims again. In `Retired` it is "invalid argument", as
//!   it is with no IPC buffer.
//! - **retire** (0x1102), the write right: moves any state to `Retired`.
//! - **state** (0x1103), the read right: x1 the state.
//! - **info** (0x1104), the read right: x1 to x6 the width, the height and
//!   the stride in pixels, the format, the first pixel's offset in the
//!   memory object, and where the framebuffer ends there.
//!
//! **Locks.** The calls and the console run under the kernel lock, so a
//! claim falls between two records, never inside one. The panic path takes
//! no lock: it reads the state, one atomic, after it has stopped the other
//! cores.

use crate::ipc::buffer::{write_word, written};
use crate::sched::object::Tcb;
use crate::syscall::{results, status};
use bootinfo::{Framebuffer, PAGE_SIZE, pixel_format};
use core::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering};
use kcap::cap::Cap;
use kcap::rights::Rights;
use kipc::msg::{self, Status};

/// Who draws (module docs). The values are the interface's `state`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum State {
    /// The kernel draws its console.
    Kernel = 0,
    /// A display driver has claimed the display. The kernel no longer
    /// draws, but a panic still takes the screen.
    Claimed = 1,
    /// A driver has changed the scan-out. Never drawn on again.
    Retired = 2,
}

static STATE: AtomicU8 = AtomicU8::new(State::Kernel as u8);

/// The state now. It takes no lock.
pub fn state() -> State {
    match STATE.load(Ordering::Acquire) {
        0 => State::Kernel,
        1 => State::Claimed,
        _ => State::Retired,
    }
}

/// Moves forward to `to`. Moving backward, or nowhere, is refused with the
/// state as it is.
pub fn advance(to: State) -> Result<(), State> {
    let mut cur = STATE.load(Ordering::Acquire);
    loop {
        if to as u8 <= cur {
            return Err(state());
        }
        match STATE.compare_exchange(cur, to as u8, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => return Ok(()),
            Err(now) => cur = now,
        }
    }
}

/// The words of the interface's `console`, one a field.
const CONSOLE_WORDS: usize = 11;
/// `on_screen`'s, the last.
const ON_SCREEN: usize = CONSOLE_WORDS - 1;

/// The words of `info`'s results.
const INFO_WORDS: usize = 6;

// A caller's IPC buffer has room for it.
const _: () =
    assert!(CONSOLE_WORDS as u64 * msg::WORD <= msg::buffer::USER_DATA - msg::buffer::BUFFER_WORDS);

/// What the first claim returned. Written once, under the kernel lock,
/// before the state is `Claimed`.
static CLAIMED: [AtomicU64; CONSOLE_WORDS] = [const { AtomicU64::new(0) }; CONSOLE_WORDS];

/// `info`'s results, from the boot information, and whether it has a
/// framebuffer. Written once, by [`note`].
static INFO: [AtomicU64; INFO_WORDS] = [const { AtomicU64::new(0) }; INFO_WORDS];
static PRESENT: AtomicBool = AtomicBool::new(false);

/// The interface's `pixel_format`.
mod format {
    pub const BGRX8888: u64 = 1;
    pub const RGBX8888: u64 = 2;
    pub const OTHER: u64 = 3;
}

/// The interface's `pixel_format` of a framebuffer: how a pixel's octets
/// lie in memory. A firmware may describe one of the two known formats by
/// its masks. The reserved bits are part of that: UEFI gives no pixel size,
/// and with none reserved the same colors are a pixel of three octets.
fn format_of(fb: &Framebuffer) -> u64 {
    let masks = [fb.red_mask, fb.green_mask, fb.blue_mask, fb.reserved_mask];
    match (fb.format, masks) {
        (pixel_format::BGRX8888, _) => format::BGRX8888,
        (pixel_format::RGBX8888, _) => format::RGBX8888,
        (pixel_format::BITMASK, [0xff_0000, 0xff00, 0xff, 0xff00_0000]) => format::BGRX8888,
        (pixel_format::BITMASK, [0xff, 0xff00, 0xff_0000, 0xff00_0000]) => format::RGBX8888,
        _ => format::OTHER,
    }
}

/// `info`'s results for `fb`. The memory object starts at the page the
/// framebuffer starts in (`crate::mm::boot_objects`).
pub fn info_of(fb: &Framebuffer) -> [u64; INFO_WORDS] {
    let offset = fb.base % PAGE_SIZE;
    [
        u64::from(fb.width),
        u64::from(fb.height),
        u64::from(fb.stride),
        format_of(fb),
        offset,
        offset.saturating_add(fb.size),
    ]
}

/// Keeps the boot information's framebuffer, if it has one, for [`place`]
/// and `info`. `mm::init` calls it once, before the other cores start.
pub fn note(fb: Option<Framebuffer>) {
    let Some(fb) = fb else { return };
    for (to, w) in INFO.iter().zip(info_of(&fb)) {
        to.store(w, Ordering::Relaxed);
    }
    PRESENT.store(true, Ordering::Release);
}

/// Places the capabilities, if there is a framebuffer (module docs).
/// `mm::seal` calls it once.
pub fn place() {
    if PRESENT.load(Ordering::Acquire) {
        crate::cap::boot::place_boot_framebuffer(Cap::BootFramebuffer {
            rights: Rights::ALL,
        });
    }
}

/// Checks that the capability at `addr` is the boot framebuffer's, with the
/// right `need`.
fn object(t: Tcb, addr: u64, need: Rights) -> Result<(), Status> {
    match crate::ipc::syscall::lookup(t, addr)?.1 {
        Cap::BootFramebuffer { rights } if rights.contains(need) => Ok(()),
        Cap::BootFramebuffer { .. } => Err(Status::MissingRight),
        _ => Err(Status::WrongKind),
    }
}

/// The console now, in the words of the interface's `console`. Without a
/// console, because the pixels' format is unknown or the screen too small,
/// the sizes are 0.
fn console_now() -> [u64; CONSOLE_WORDS] {
    let (_, head) = crate::log::bounds();
    let mut on = klog::screen::OnScreen {
        position: head,
        ..Default::default()
    };
    let mut cell = (0, 0);
    let mut drawing = false;
    crate::with_console(|c| {
        on = c.on_screen(head);
        cell = c.cell();
        drawing = crate::log::shows_on_screen();
    });
    [
        on.position,
        u64::from(on.line),
        u64::from(on.columns),
        u64::from(on.rows),
        u64::from(on.first_row),
        u64::from(on.cursor_column),
        u64::from(on.cursor_row),
        u64::from(cell.0),
        u64::from(cell.1),
        crate::log::threshold() as u64,
        u64::from(drawing),
    ]
}

/// `boot_framebuffer/claim` (module docs).
pub fn claim(t: Tcb, x: &[u64; 8]) {
    let r = (|| {
        object(t, x[0], Rights::WRITE)?;
        let pa = match crate::ipc::object::ipc(t).buf_pa {
            0 => return Err(Status::InvalidArgument),
            pa => pa,
        };
        let words = match state() {
            State::Kernel => {
                let now = console_now();
                for (to, w) in CLAIMED.iter().zip(now) {
                    to.store(w, Ordering::Relaxed);
                }
                // Under the kernel lock nothing else moves it.
                advance(State::Claimed).map_err(|_| Status::InvalidArgument)?;
                now
            }
            State::Claimed => {
                let mut then: [u64; CONSOLE_WORDS] =
                    core::array::from_fn(|i| CLAIMED[i].load(Ordering::Relaxed));
                then[ON_SCREEN] = 0;
                then
            }
            State::Retired => return Err(Status::InvalidArgument),
        };
        for (i, w) in words.into_iter().enumerate() {
            write_word(pa, msg::buffer::BUFFER_WORDS + i as u64 * msg::WORD, w);
        }
        written(t);
        Ok([])
    })();
    results::<0>(t, r);
}

/// `boot_framebuffer/retire` (module docs).
pub fn retire(t: Tcb, x: &[u64; 8]) {
    let r = object(t, x[0], Rights::WRITE).map(|()| {
        // Refused only when it is retired already.
        let _ = advance(State::Retired);
    });
    status(t, r);
}

/// `boot_framebuffer/state` (module docs).
pub fn read_state(t: Tcb, x: &[u64; 8]) {
    let r = object(t, x[0], Rights::READ).map(|()| [state() as u64]);
    results(t, r);
}

/// `boot_framebuffer/info` (module docs).
pub fn info(t: Tcb, x: &[u64; 8]) {
    let r = object(t, x[0], Rights::READ).map(|()| shape());
    results(t, r);
}

/// `info`'s results.
fn shape() -> [u64; INFO_WORDS] {
    core::array::from_fn(|i| INFO[i].load(Ordering::Relaxed))
}

/// Whether the boot information has a framebuffer.
#[cfg(aspis_test_build)]
pub fn present() -> bool {
    PRESENT.load(Ordering::Acquire)
}

/// Puts the state back to `Kernel` after a test. No kernel does that: only
/// a test build has it.
#[cfg(aspis_test_build)]
pub fn put_back() {
    STATE.store(State::Kernel as u8, Ordering::Release);
}

/// The color of a screen that something other than the kernel drew on, for
/// `test.panic=claimed` and `test.panic=retired`. The kernel draws nothing
/// in it, and `xtask` looks for it in the picture (`xtask/src/main.rs`).
#[cfg(aspis_test_build)]
pub const TEST_COLOR: crate::console::Rgb = crate::console::Rgb(0x20, 0xd0, 0x60);

/// Takes the screen as a display driver would, before a forced panic: the
/// whole of it in [`TEST_COLOR`], and the state moved to `to`.
#[cfg(aspis_test_build)]
pub fn before_forced_panic(to: State) {
    crate::with_console(|c| c.fill(TEST_COLOR));
    assert_eq!(advance(to), Ok(()));
}
