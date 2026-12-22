// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The server's lines in the kernel's log.
//!
//! It logs what it refuses to go on with, what a hostile job did, and what
//! only a bug can cause. Nothing that a job may cause as often as it likes
//! gets a line each time. A line that the ring doesn't take is dropped, and
//! the next one says how many were.

use core::fmt::{self, Write as _};
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering::Relaxed};

use aspis_rt::interfaces::log_ring::v1 as log_ring;
use aspis_rt::kernel::LogRing;
use aspis_rt::time;
use idl_rt::kernel::Slot;

pub use log_ring::types::Level;

/// The longest line, in octets, as the kernel takes it.
const LINE: usize = 512;

/// The capability's address, or 0 before [`open`].
static RING: AtomicU64 = AtomicU64::new(0);
/// The lines dropped since the last that was written.
static DROPPED: AtomicU32 = AtomicU32::new(0);

/// Logs a line at a level: `log!(INFO, "job {number} was cut off")`.
macro_rules! log {
    ($level:ident, $($text:tt)+) => {
        $crate::log::line($crate::log::Level::$level, format_args!($($text)+))
    };
}

struct Line {
    octets: [u8; LINE],
    len: usize,
}

impl fmt::Write for Line {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        for c in s.chars() {
            let c = if c.is_control() { ' ' } else { c };
            let end = self.len + c.len_utf8();
            let to = self.octets.get_mut(self.len..end).ok_or(fmt::Error)?;
            c.encode_utf8(to);
            self.len = end;
        }
        Ok(())
    }
}

/// Lines are written with the capability at this address from now on.
pub fn open(ring: u64) {
    RING.store(ring, Relaxed);
}

/// Writes a line, with the number of those dropped before it. False if the
/// ring didn't take it.
fn write(level: Level, dropped: u32, text: fmt::Arguments<'_>) -> bool {
    let ring = RING.load(Relaxed);
    if ring == 0 {
        return false;
    }
    let mut line = Line {
        octets: [0; LINE],
        len: 0,
    };
    // A line too long is cut.
    let _ = match dropped {
        0 => Ok(()),
        n => write!(line, "({n} lines dropped) "),
    }
    .and_then(|()| line.write_fmt(text));
    let text = line.octets.get(..line.len).unwrap_or(&[]);
    // Whole characters were written, so this is always text.
    let text = core::str::from_utf8(text).unwrap_or("?");
    log_ring::Calls::write(&LogRing::from(Slot(ring)), level, text).is_ok()
}

/// Writes a line, for `log!`.
pub fn line(level: Level, text: fmt::Arguments<'_>) {
    let dropped = DROPPED.swap(0, Relaxed);
    if !write(level, dropped, text) {
        DROPPED.fetch_add(dropped.saturating_add(1), Relaxed);
    }
}

/// How long a panic tries to say why, at most: 20 times, 100 ms apart.
const LAST_TRIES: u32 = 20;
const LAST_WAIT_NS: u64 = 100_000_000;

/// The panic function: logs why, and ends the process, which stops the node
/// (the crate's docs).
pub fn panic(info: &core::panic::PanicInfo<'_>) -> ! {
    for _ in 0..LAST_TRIES {
        let said = match info.location() {
            Some(l) => write(
                Level::ERROR,
                0,
                format_args!("panic: {} ({}:{})", info.message(), l.file(), l.line()),
            ),
            None => write(Level::ERROR, 0, format_args!("panic: {}", info.message())),
        };
        if said || RING.load(Relaxed) == 0 {
            break;
        }
        let _ = time::sleep(LAST_WAIT_NS);
    }
    aspis_rt::exit::panic(info)
}
