// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The kernel log ring and console output (ADR 0042).
//!
//! The ring is a fixed-size ring of variable-length records in kernel
//! memory, 256 KiB by default (rule 1). Each record holds a sequence number
//! counting from zero at boot, the kernel's clock (the virtual count, from
//! `timer::now`), a level, the CPU that wrote it, a short ASCII source tag
//! and up to 1024 bytes of UTF-8 text (rule 2). Writing never blocks, and
//! the oldest records are overwritten (rule 3). The ring keeps every level;
//! the UART and the framebuffer show records at or above `log.level` (rule
//! 4).
//!
//! **Writers.** The ring's logic is `klog`'s, tested on the host with a
//! model of writers and lagging readers (`crates/klog`): a writer reserves
//! its record's bytes with one atomic update of the ring's head, so no
//! writer waits for another (rule 3), marks the record as being written,
//! fills it, and commits it by writing its first word last, with release;
//! a reader stops at a record not yet committed. The oldest position only
//! moves forward, by compare-and-swap. Every record but the panic path's
//! is also written under the kernel lock (C12; `crate::smp::lock`), with
//! exceptions masked, so records land in sequence order and the UART lines
//! and the console of two cores never interleave; [`log`] checks that the
//! lock is held once the other cores have started. The panic path writes
//! without the lock (rule 7), after it has stopped the other cores or
//! waited a bounded time for them, and writes even over a record half
//! written.
//!
//! **Readers.** The kernel's tests read the ring ([`for_each`]), and since
//! C17a so do processes, through a log-ring capability (rule 5;
//! `crate::log_ring`): [`read`] reads the record after a ring position, in
//! O(1), under the kernel lock, and [`committed`] counts the commits, so
//! the log ring's event count can follow them.
//!
//! **User records** (C19a; rules 2, 3 and 5). A holder of the ring's write
//! right adds records through `log_ring/write` (`crate::syscall::log`), and
//! [`user`] writes them, under the kernel lock as all are. Their tag is
//! `user:` and the badge of the capability used, which no tag of the
//! kernel's starts with, and each badge writes within a limit
//! (`klog::limit`). The UART shows them as it shows the kernel's own, with
//! their tag. The framebuffer never shows them (rule 4): a full screen
//! scrolls by copying all of its text, under the kernel lock, which costs
//! far more than the record's octets and grows with the screen, so a
//! server could hold up every core with it.

use core::fmt::{self, Write as _};
use core::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering};

pub use klog::limit::Busy;
pub use klog::{At, DEFAULT_SIZE, Invalid, Level, MAX_SIZE, MAX_TEXT, Piece, Record};

/// The ring (`klog::Ring`): all zeros to start with, so it takes no space
/// in the image, and of the default size until [`configure`] runs.
static RING: klog::Ring<{ MAX_SIZE / 8 }> = klog::Ring::new();
static THRESHOLD: AtomicU8 = AtomicU8::new(Level::Info as u8);
static TO_UART: AtomicBool = AtomicBool::new(true);
static TO_FB: AtomicBool = AtomicBool::new(true);
/// When each bucket of user records is full again (`klog::limit`), used
/// under the kernel lock.
static USER_LIMITS: [AtomicU64; klog::limit::BUCKETS] =
    [const { AtomicU64::new(0) }; klog::limit::BUCKETS];

// The badge a capability holds is the badge a tag shows.
const _: () = assert!(kcap::cap::LOG_BADGE_BITS == klog::USER_BADGE_BITS);

/// Sets the ring's size and where records go. Call once, before any
/// record is written that should survive; earlier records are dropped. A
/// size that isn't a power of two from 4 KiB to [`MAX_SIZE`] is the
/// default.
pub fn configure(size: usize, threshold: Level, uart: bool, fb: bool) {
    RING.configure(size);
    THRESHOLD.store(threshold as u8, Ordering::Relaxed);
    TO_UART.store(uart, Ordering::Relaxed);
    TO_FB.store(fb, Ordering::Relaxed);
}

pub fn size() -> usize {
    RING.size()
}

/// The least serious level that the UART and the framebuffer show.
pub fn threshold() -> u8 {
    THRESHOLD.load(Ordering::Relaxed)
}

/// Whether the arguments have the kernel's records shown on the framebuffer
/// (`console`), while the kernel draws there (`crate::framebuffer`).
pub fn shows_on_screen() -> bool {
    TO_FB.load(Ordering::Relaxed)
}

/// Changes what [`shows_on_screen`] says, for a test, which puts it back.
#[cfg(aspis_test_build)]
pub fn set_shows_on_screen(shown: bool) {
    TO_FB.store(shown, Ordering::Relaxed);
}

/// What color a record's text is drawn in, on a console whose text is `fg`.
pub fn color(level: Level, fg: crate::console::Rgb) -> crate::console::Rgb {
    match level {
        Level::Warning | Level::Error | Level::Panic => crate::console::WARNING,
        Level::Debug => crate::console::DIM,
        _ => fg,
    }
}

/// The record at a ring position, for `klog::screen::replay`.
#[cfg(aspis_test_build)]
pub fn next(position: u64) -> Option<klog::screen::Item<&'static str, &'static str>> {
    RING.next(position)
}

/// Appends a record and returns its sequence number (module docs, ADR
/// 0042, rule 3; `klog::Ring::push`), with this core's index and the
/// virtual count.
pub fn push(level: Level, tag: &str, text: &str) -> u64 {
    append(level, tag, text).seq
}

/// [`push`], with the record's position too.
fn append(level: Level, tag: &str, text: &str) -> klog::Written {
    let cpu = crate::sched::percore::index() as u16;
    RING.push(level, cpu, tag, text, crate::timer::now)
}

/// How many records have been committed since boot (C17a).
pub fn committed() -> u64 {
    RING.committed()
}

/// The ring's positions now: the oldest whole record's, and the head's,
/// where the next record goes. Both only grow.
pub fn bounds() -> (u64, u64) {
    RING.bounds()
}

/// What lies at `pos`, a ring position between the oldest and the head
/// (C17a; `klog::Ring::read_at`). O(1): it reads one record. Records are
/// written under the kernel lock, as its callers hold it, so none changes
/// under it; only the panic path writes without the lock, and it stops
/// the system.
#[cfg_attr(not(aspis_test_build), allow(dead_code))]
pub fn read_at(pos: u64) -> At<'static> {
    RING.read_at(pos)
}

/// `log_ring/read`'s decision, under the kernel lock (C17a;
/// `klog::Ring::read`; `crate::syscall::log`): the record after `after`, or
/// the oldest, with its text from `offset`, written word by word with
/// `put` into `room` octets.
pub fn read(
    after: Option<u64>,
    offset: u64,
    room: usize,
    put: impl FnMut(usize, u64),
) -> Result<Piece, Invalid> {
    RING.read(after, offset, room, put)
}

/// Calls `f` for every record still in the ring, oldest first.
#[cfg_attr(not(aspis_test_build), allow(dead_code))]
pub fn for_each(f: impl FnMut(&Record<'_>)) {
    RING.for_each(f)
}

/// A fixed buffer to format one record's text into.
pub struct Line {
    buf: [u8; MAX_TEXT],
    len: usize,
}

impl Line {
    pub const fn new() -> Self {
        Self {
            buf: [0; MAX_TEXT],
            len: 0,
        }
    }

    pub fn as_str(&self) -> &str {
        core::str::from_utf8(&self.buf[..self.len]).unwrap_or("")
    }
}

impl fmt::Write for Line {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let room = MAX_TEXT - self.len;
        let mut n = s.len().min(room);
        while !s.is_char_boundary(n) {
            n -= 1;
        }
        self.buf[self.len..self.len + n].copy_from_slice(&s.as_bytes()[..n]);
        self.len += n;
        Ok(())
    }
}

/// Writes a record of the kernel's to the ring, and to the UART and the
/// framebuffer if its level is at or above the threshold.
pub fn log(level: Level, tag: &str, args: fmt::Arguments<'_>) {
    debug_assert!(
        !tag.starts_with(klog::USER_TAG),
        "a record of the kernel's tagged as a user's"
    );
    let mut line = Line::new();
    let _ = line.write_fmt(args);
    write(
        level,
        tag,
        line.as_str(),
        TO_FB.load(Ordering::Relaxed),
        None,
    );
}

/// [`log`], but the UART has only until `until`, a time of the count, to
/// take the line (`crate::uart::write_until`): for a take-down of the
/// machine, which nothing may hold up (`crate::power`). The ring has all of
/// the record whatever the UART took.
pub fn log_until(level: Level, tag: &str, until: u64, args: fmt::Arguments<'_>) {
    let mut line = Line::new();
    let _ = line.write_fmt(args);
    let screen = TO_FB.load(Ordering::Relaxed);
    write(level, tag, line.as_str(), screen, Some(until));
}

/// Writes a record for the holder of a log-ring capability with this badge
/// (module docs), if its bucket has room for it: else nothing is written,
/// and nothing taken. `text` is a user record's (`klog::user_text`).
pub fn user(level: Level, badge: u64, text: &str) -> Result<(), Busy> {
    let tag = klog::user_tag(badge);
    let tag = tag.as_str();
    let full_at = &USER_LIMITS[klog::limit::bucket(badge)];
    let next = klog::limit::take(
        full_at.load(Ordering::Relaxed),
        crate::timer::now(),
        crate::timer::frequency(),
        klog::record_octets(tag.len(), text.len()),
    )?;
    full_at.store(next, Ordering::Relaxed);
    write(level, tag, text, false, None);
    Ok(())
}

/// Writes a record, and shows it ([`log`]): on the framebuffer only with
/// `screen`, which a user record never has (module docs), and on the UART
/// for as long as it takes, or until `until`.
fn write(level: Level, tag: &str, text: &str, screen: bool, until: Option<u64>) {
    assert!(
        crate::smp::online_count() <= 1 || crate::smp::lock::in_kernel_state(),
        "a log record written without the kernel lock"
    );
    let at = append(level, tag, text).position;
    if (level as u8) < THRESHOLD.load(Ordering::Relaxed) {
        return;
    }
    if TO_UART.load(Ordering::Relaxed) {
        for part in [tag, ": ", text, "\n"] {
            match until {
                None => crate::uart::write(part),
                Some(until) => crate::uart::write_until(part, until),
            }
        }
    }
    if screen {
        crate::with_console(|c| {
            let fg = c.fg;
            c.fg = color(level, fg);
            c.record(at);
            c.write_str(text);
            c.write_str("\n");
            c.fg = fg;
        });
    }
}

/// When the bucket of the capabilities with this badge is full again.
#[cfg(aspis_test_build)]
pub fn user_limit(badge: u64) -> u64 {
    USER_LIMITS[klog::limit::bucket(badge)].load(Ordering::Relaxed)
}

#[macro_export]
macro_rules! klog {
    ($level:ident, $tag:expr, $($arg:tt)*) => {
        $crate::log::log($crate::log::Level::$level, $tag, format_args!($($arg)*))
    };
}

#[cfg(aspis_test_build)]
mod tests {
    use super::*;

    crate::kernel_test!(log_ring_keeps_records_in_order, {
        let before = RING.next_seq();
        let a = push(Level::Info, "test", "first");
        let b = push(Level::Debug, "test", "second");
        assert_eq!(b, a + 1);
        assert!(a >= before);
        let mut seen = 0;
        for_each(|r| {
            if r.seq == a {
                assert_eq!(r.text, "first");
                seen += 1;
            }
            if r.seq == b {
                assert_eq!((r.text, r.level), ("second", Level::Debug));
                seen += 1;
            }
        });
        assert_eq!(seen, 2);
    });

    // C19a: a server's record never draws on the framebuffer, whatever its
    // level, since a line end on a full screen copies the whole text area
    // under the kernel lock. Counted, not timed, so a slow host can't fail
    // it: a record of the kernel's at the same level draws its line.
    crate::kernel_test!(a_servers_record_draws_nothing_on_the_screen, {
        const BADGE: u64 = 0x71;
        let mut drawable = false;
        crate::with_console(|_| drawable = true);
        let drawn = || crate::console::LINE_ENDS.load(Ordering::Relaxed);
        let before = drawn();
        log(Level::Error, "test", format_args!("a line of the kernel's"));
        let shown = drawable && TO_FB.load(Ordering::Relaxed);
        assert_eq!(drawn() - before, u64::from(shown), "the kernel's record");
        let (before, seq) = (drawn(), RING.next_seq());
        // The longest text, which wraps, and the shortest.
        const LONG: [u8; klog::MAX_USER_TEXT] = [b'x'; klog::MAX_USER_TEXT];
        for text in [core::str::from_utf8(&LONG).unwrap(), "x"] {
            assert_eq!(user(Level::Error, BADGE, text), Ok(()));
        }
        assert_eq!(RING.next_seq(), seq + 2, "records in the ring");
        assert_eq!(drawn(), before, "a server's record moved the screen");
    });

    // C17a: a walk by position from the oldest record reaches the head,
    // reading each record once, and a position that isn't a record's
    // start, or isn't in the ring, reads as nothing.
    crate::kernel_test!(log_ring_reads_by_position, {
        let committed_before = committed();
        let a = push(Level::Info, "pos", "first");
        let b = push(Level::Notice, "pos", "second");
        assert!(committed() >= committed_before + 2);
        let (oldest, head) = bounds();
        let (mut at, mut seen) = (oldest, 0);
        while at < head {
            match read_at(at) {
                At::Record(r, next) => {
                    if r.seq == a {
                        assert_eq!((r.tag, r.text, r.level), ("pos", "first", Level::Info));
                        seen += 1;
                    }
                    if r.seq == b {
                        assert_eq!((r.text, r.level), ("second", Level::Notice));
                        seen += 1;
                    }
                    assert!(next > at);
                    at = next;
                }
                At::Pad(next) => at = next,
                At::Writing | At::Invalid => panic!("position {at:#x} holds no record"),
            }
        }
        assert_eq!((at, seen), (head, 2));
        assert!(matches!(read_at(head), At::Invalid));
        assert!(matches!(read_at(oldest + 4), At::Invalid));
        if oldest > 0 {
            assert!(matches!(read_at(oldest - 8), At::Invalid));
        }
    });

    crate::kernel_test!(log_ring_wraps_and_drops_the_oldest, {
        let size = size();
        const BYTES: [u8; 200] = [b'x'; 200];
        let text = core::str::from_utf8(&BYTES).unwrap();
        let first = push(Level::Info, "wrap", text);
        let mut last = first;
        for _ in 0..(size / 200 + 10) {
            last = push(Level::Info, "wrap", text);
        }
        let (mut count, mut lowest, mut previous) = (0u64, u64::MAX, None);
        for_each(|r| {
            if let Some(p) = previous {
                assert_eq!(
                    r.seq,
                    p + 1,
                    "sequence numbers have no gaps inside the ring"
                );
            }
            previous = Some(r.seq);
            lowest = lowest.min(r.seq);
            count += 1;
        });
        assert!(lowest > first, "the oldest records were overwritten");
        assert_eq!(previous, Some(last));
        assert!(count as usize * 200 <= size);
    });
}
