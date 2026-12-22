// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What the root server says, on the kernel's log ring (ADR 0042, rule 5).
//!
//! Every thread writes with `log!`, through one capability whose badge
//! says that it is the root server ([`Writer::RootServer`]). A line is never
//! waited for: the kernel refuses one when the badge has written too much
//! lately, and the line is then **dropped, and counted on the next**.

use core::fmt::{self, Write as _};
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering::Relaxed};

use aspis_boot::badge::Writer;
use aspis_rt::interfaces::{
    cnode::v1::{self as cnode, plain::SlotName, types::Rights},
    log_ring::v1 as log_ring,
};
use aspis_rt::kernel::{CNode, LogRing};
use aspis_rt::slots::CSlot;
use aspis_rt::start::Start;
use aspis_rt::time;
use idl_rt::kernel::Slot;

pub use log_ring::types::Level;

/// The longest line, in octets, as the kernel takes it.
const LINE: usize = 512;

/// The capability's address, or 0 before [`open`].
static RING: AtomicU64 = AtomicU64::new(0);
/// The lines dropped since the last that was written.
static DROPPED: AtomicU32 = AtomicU32::new(0);

/// Logs a line at a level: `log!(INFO, "started {name}")`.
macro_rules! log {
    ($level:ident, $($text:tt)+) => {
        $crate::log::line($crate::log::Level::$level, format_args!($($text)+))
    };
}

/// A line as it is written: what fits, with no control character.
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

/// Makes the capability that the lines are written with, in the slot `to`:
/// a copy of the boot's with the write right alone, and the root server's
/// badge.
pub fn open(start: &Start<'_>, to: &CSlot) {
    let (Some(from), Some(badge)) = (start.cap("log_ring"), Writer::RootServer.badge()) else {
        panic!("the boot gave no log ring");
    };
    let root = CNode::from(Slot(start.block.self_.root_cnode));
    let from = SlotName {
        cnode: start.block.self_.root_cnode,
        index: from,
        depth: 64,
    };
    if let Err(e) = cnode::Calls::mint(&root, to.index, to.depth, from, Rights::WRITE, badge) {
        panic!("can't copy the log ring's capability: {e:?}");
    }
    RING.store(to.address, Relaxed);
}

/// Writes a line. False if the ring refused it.
fn write(level: Level, dropped: u32, text: fmt::Arguments<'_>) -> bool {
    match RING.load(Relaxed) {
        0 => false,
        a => write_to(&LogRing::from(Slot(a)), level, dropped, text),
    }
}

/// Writes a line with `ring`, a capability of the caller's own. It says
/// first how many were dropped before it. False if the ring refused it.
pub fn write_to(ring: &LogRing, level: Level, dropped: u32, text: fmt::Arguments<'_>) -> bool {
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
    log_ring::Calls::write(ring, level, text).is_ok()
}

/// Writes a line, for `log!`.
pub fn line(level: Level, text: fmt::Arguments<'_>) {
    let dropped = DROPPED.swap(0, Relaxed);
    if !write(level, dropped, text) {
        DROPPED.fetch_add(dropped.saturating_add(1), Relaxed);
    }
}

/// How many more lines a thread logs about what one run does as often as it
/// likes. All of the root server's lines share one rate limit, so a process
/// without such a bound could silence the lines about the others.
pub struct Few(u8);

impl Few {
    pub const fn new(lines: u8) -> Few {
        Few(lines)
    }

    /// Logs a line about the run `run` of the entry `name`, if there is one
    /// left; and after the last, that it was the last of `whose` lines.
    pub fn line(
        &mut self,
        level: Level,
        (name, run): (&str, u16),
        whose: &str,
        text: fmt::Arguments<'_>,
    ) {
        let Some(left) = self.0.checked_sub(1) else {
            return;
        };
        self.0 = left;
        line(level, text);
        if left == 0 {
            log!(
                NOTICE,
                "{name} run {run} says much: that was {whose} last line of it"
            );
        }
    }
}

/// How long a panic tries to say why, at most: 20 times, 100 ms apart. In
/// that time the ring takes 2 KiB.
const LAST_TRIES: u32 = 20;
const LAST_WAIT_NS: u64 = 100_000_000;

/// The panic function: logs why, and ends the thread, which stops the node
/// (the crate's docs). The kernel's report then follows the line.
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
