// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The kernel log ring's logic, kept apart from the kernel so it is tested
//! on the host (C17a; ADR 0042, rules 1 to 3 and 5; kernel specification,
//! "The log ring"): where a record goes, which records it overwrites, the
//! pad at a lap's end, and what a read at a ring position returns.
//!
//! The kernel holds one [`Ring`] in a static (`kernel/src/log.rs`), and
//! `log_ring/read` reads it through [`Ring::read`]
//! (`kernel/src/syscall/log.rs`). The crate holds no lock: every record
//! but the panic path's is written under the kernel lock, and every read
//! is made under it (ADR 0052, rule 2; module docs of `kernel/src/log.rs`).
//! `tests/model.rs` drives a ring with writers and lagging readers, through
//! `aspis-rt`'s own stream reader, against an oracle.
//!
//! **The ring.** A fixed-size ring of variable-length records, 256 KiB by
//! default (rule 1). Each record holds a sequence number counting from
//! zero at boot, the kernel's clock, a level, the CPU that wrote it, a
//! short ASCII source tag and up to 1024 octets of UTF-8 text (rule 2).
//! Writing never blocks, and the oldest records are overwritten (rule 3).
//!
//! **Positions.** A ring position counts the octets ever reserved: a
//! record at position `p` lies at `p % size` in the ring, and positions
//! only grow, so a position names one record for good. The head is where
//! the next record goes, and the oldest is the oldest whole record's (or a
//! pad's) position. A record that doesn't fit before the ring's end is put
//! at the next lap's start, after a pad to the end.
//!
//! **Writers.** A writer reserves its record's octets with one atomic
//! update of the head, so no writer waits for another (rule 3), drops the
//! records they overwrite, marks the record as being written, fills it,
//! and commits it by writing its first word last, with release; a reader
//! stops at a record not yet committed. The oldest position only moves
//! forward, by compare-and-swap.
//!
//! **User records** (C19a). `log_ring/write` adds a record for a holder of
//! the write right. The kernel makes its tag from the capability's badge
//! ([`user_tag`]), so a server can't pose as the kernel, takes only one
//! line of text with no control character ([`user_text`]), and limits how
//! much each badge writes ([`limit`]).
//!
//! **The console** (C24). [`screen`] says where the kernel's console puts
//! each record's text, and lays it out again from the ring for whoever
//! draws after the kernel.

#![no_std]

pub mod limit;
pub mod screen;

use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

/// The ring's size unless the kernel's arguments set another (rule 1).
pub const DEFAULT_SIZE: usize = 256 * 1024;
/// The largest ring the kernel's arguments may ask for (rule 1).
pub const MAX_SIZE: usize = 1024 * 1024;
/// The smallest size a ring may have.
pub const MIN_SIZE: usize = 4096;
/// The longest text a record keeps, in octets (rule 2).
pub const MAX_TEXT: usize = 1024;
/// The longest tag a record keeps, in octets (rule 2).
pub const MAX_TAG: usize = 16;
/// A record's header: its first word, its sequence number, its ticks, and
/// a word of the tag's and the text's lengths.
pub const HEADER: usize = 32;
/// What a user record's tag starts with, and no tag of the kernel's own
/// ([`user_tag`]).
pub const USER_TAG: &str = "user:";
/// The bits of a badge that [`user_tag`] shows: what is left of
/// [`MAX_TAG`], in hexadecimal digits.
pub const USER_BADGE_BITS: u32 = 4 * (MAX_TAG - USER_TAG.len()) as u32;
/// The longest text of a user record, in octets.
pub const MAX_USER_TEXT: usize = 512;
const KIND_RECORD: u8 = 1;
const KIND_PAD: u8 = 2;
/// A record whose writer hasn't committed it yet.
const KIND_WRITING: u8 = 3;

/// A record's level (rule 2).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
pub enum Level {
    Debug = 0,
    Info = 1,
    Notice = 2,
    Warning = 3,
    Error = 4,
    Panic = 5,
}

impl Level {
    pub fn from_name(s: &str) -> Option<Self> {
        Some(match s {
            "debug" => Self::Debug,
            "info" => Self::Info,
            "notice" => Self::Notice,
            "warning" => Self::Warning,
            "error" => Self::Error,
            "panic" => Self::Panic,
            _ => return None,
        })
    }

    pub fn from_u8(v: u8) -> Self {
        match v {
            0 => Self::Debug,
            1 => Self::Info,
            2 => Self::Notice,
            3 => Self::Warning,
            4 => Self::Error,
            _ => Self::Panic,
        }
    }
}

/// A record read back from the ring.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Record<'a> {
    pub seq: u64,
    /// The core that wrote it, by its index in the core table.
    pub cpu: u16,
    pub ticks: u64,
    pub level: Level,
    pub tag: &'a str,
    pub text: &'a str,
}

/// What lies at a ring position ([`Ring::read_at`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum At<'a> {
    /// A committed record, and the position just past it.
    Record(Record<'a>, u64),
    /// A pad to the ring's end, and the position past it, where the next
    /// lap starts.
    Pad(u64),
    /// A record not yet committed.
    Writing,
    /// Nothing a reader can take for a record or a pad: a position that
    /// isn't a record's start.
    Invalid,
}

/// Where [`Ring::push`] put a record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Written {
    /// The record's sequence number.
    pub seq: u64,
    /// Its ring position, which names it for good.
    pub position: u64,
}

/// What one `log_ring/read` returns, in its result words' order
/// (`aspis.kernel.log_ring`'s `read::Out`; [`Ring::read`]).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Piece {
    /// The record's end position, the position to read next, its resume
    /// token; with no record, the position to read again.
    pub position: u64,
    /// The octets of text written.
    pub written: u64,
    /// The text's whole length.
    pub length: u64,
    /// Whether a record was written.
    pub present: bool,
    /// Whether records before it were lost.
    pub lost: bool,
}

impl Piece {
    /// The result words, x1 to x5.
    pub fn words(&self) -> [u64; 5] {
        [
            self.position,
            self.written,
            self.length,
            u64::from(self.present),
            u64::from(self.lost),
        ]
    }
}

/// The octets of the ring that a record of a `tag` and a `text` this long
/// takes, neither longer than a record keeps.
pub const fn record_octets(tag: usize, text: usize) -> u64 {
    (HEADER + tag + text).next_multiple_of(8) as u64
}

/// A user record's tag ([`user_tag`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Tag {
    octets: [u8; MAX_TAG],
    len: usize,
}

impl Tag {
    pub fn as_str(&self) -> &str {
        // ASCII, as `user_tag` made it.
        core::str::from_utf8(&self.octets[..self.len]).unwrap_or(USER_TAG)
    }
}

/// The tag of a record written through a log-ring capability with this
/// badge, 0 for none: `user:` and the badge in lowercase hexadecimal, with
/// no leading zeros, such as `user:2a`, and `user:0`. A badge has at most
/// [`USER_BADGE_BITS`] bits (`kcap`), so its digits fit.
pub fn user_tag(badge: u64) -> Tag {
    debug_assert!(badge >> USER_BADGE_BITS == 0, "a badge the tag can't show");
    let mut t = Tag {
        octets: [0; MAX_TAG],
        len: USER_TAG.len(),
    };
    t.octets[..USER_TAG.len()].copy_from_slice(USER_TAG.as_bytes());
    let digits = (u64::BITS - badge.leading_zeros()).div_ceil(4).max(1);
    for d in (0..digits.min(USER_BADGE_BITS / 4)).rev() {
        t.octets[t.len] = b"0123456789abcdef"[(badge >> (4 * d) & 15) as usize];
        t.len += 1;
    }
    t
}

/// `octets` as a user record's text: 1 to [`MAX_USER_TEXT`] octets of
/// UTF-8 with no control character, neither C0, DEL nor C1, so it is one
/// line, which can't pose as another record's, or drive a terminal, where
/// the kernel shows it. None otherwise.
pub fn user_text(octets: &[u8]) -> Option<&str> {
    if octets.is_empty() || octets.len() > MAX_USER_TEXT {
        return None;
    }
    let s = core::str::from_utf8(octets).ok()?;
    (!s.chars().any(char::is_control)).then_some(s)
}

/// A read the ring refuses: "invalid argument".
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Invalid;

/// A log ring of at most `WORDS` words (module docs). Its storage and its
/// state are all zeros to start with, so a static ring takes no space in
/// the kernel's image; its size is [`DEFAULT_SIZE`], or less if the
/// storage is smaller, until [`Ring::configure`] sets another.
#[repr(C, align(8))]
pub struct Ring<const WORDS: usize> {
    storage: UnsafeCell<[u64; WORDS]>,
    /// The size in octets; 0 for the default.
    size: AtomicUsize,
    /// Octets ever reserved; the write position is `head % size`.
    head: AtomicU64,
    /// The position (same scale as `head`) of the oldest whole record.
    oldest: AtomicU64,
    seq: AtomicU64,
    /// Records committed since boot: one more after each commit, with
    /// release (C17a; `kernel/src/log_ring.rs`'s `publish`).
    committed: AtomicU64,
    /// The position of the last pad a writer dropped, plus one; 0 for none
    /// ([`Ring::dropped_pad`]).
    pad_dropped: AtomicU64,
}

// SAFETY: each writer writes only the octets it reserved (module docs),
// and readers see a record only once its writer committed it.
unsafe impl<const WORDS: usize> Sync for Ring<WORDS> {}

impl<const WORDS: usize> Default for Ring<WORDS> {
    fn default() -> Self {
        Self::new()
    }
}

/// A record's or pad's first word: length, kind, level and CPU.
const fn first_word(len: u64, kind: u8, level: u8, cpu: u16) -> u64 {
    len | (kind as u64) << 32 | (level as u64) << 40 | (cpu as u64) << 48
}

/// The little-endian word at `at` in `r`; 0 past its end.
fn le_word(r: &[u8], at: usize) -> u64 {
    r.get(at..at + 8)
        .and_then(|b| b.try_into().ok())
        .map_or(0, u64::from_le_bytes)
}

impl<const WORDS: usize> Ring<WORDS> {
    /// The largest size the storage holds.
    pub const CAPACITY: usize = WORDS * 8;

    /// An empty ring, of the default size (type docs).
    pub const fn new() -> Self {
        Ring {
            storage: UnsafeCell::new([0; WORDS]),
            size: AtomicUsize::new(0),
            head: AtomicU64::new(0),
            oldest: AtomicU64::new(0),
            seq: AtomicU64::new(0),
            committed: AtomicU64::new(0),
            pad_dropped: AtomicU64::new(0),
        }
    }

    /// Sets the ring's size, a power of two from [`MIN_SIZE`] to the
    /// storage's capacity, or else the default, and empties it. Call once,
    /// before any record is written that should survive. Sequence numbers
    /// and the commit count go on.
    pub fn configure(&self, size: usize) {
        let size = if size.is_power_of_two() && (MIN_SIZE..=Self::CAPACITY).contains(&size) {
            size
        } else {
            0
        };
        self.size.store(size, Ordering::Relaxed);
        self.head.store(0, Ordering::Relaxed);
        self.oldest.store(0, Ordering::Relaxed);
        self.pad_dropped.store(0, Ordering::Relaxed);
    }

    /// The ring's size in octets.
    pub fn size(&self) -> usize {
        match self.size.load(Ordering::Relaxed) {
            0 => DEFAULT_SIZE.min(Self::CAPACITY),
            s => s,
        }
    }

    fn base(&self) -> *mut u8 {
        self.storage.get().cast()
    }

    /// The first word of the record or pad at `at`: its length, kind, level
    /// and CPU, as one atomic load, so a reader sees a record whole or not
    /// at all.
    fn word(&self, at: usize) -> u64 {
        debug_assert!(at + 8 <= self.size() && at.is_multiple_of(8));
        // SAFETY: `at + 8 <= size <= CAPACITY`, checked by callers; records
        // and pads start at multiples of 8, and the storage is 8-aligned.
        unsafe { (*(self.base().add(at) as *const AtomicU64)).load(Ordering::Acquire) }
    }

    fn set_word(&self, at: usize, w: u64) {
        debug_assert!(at + 8 <= self.size() && at.is_multiple_of(8));
        // SAFETY: as for `word`; the caller reserved the octets.
        unsafe { (*(self.base().add(at) as *const AtomicU64)).store(w, Ordering::Release) }
    }

    /// Appends a record and returns its sequence number and its position
    /// (module docs; ADR 0042, rule 3): the writer reserves its octets with one atomic update
    /// of the head, drops the records they overwrite, marks the record as
    /// being written, fills it, and commits it by writing its first word
    /// last. `now` reads the clock, once the octets are reserved. The tag
    /// keeps at most [`MAX_TAG`] octets, and the text at most
    /// [`MAX_TEXT`], each cut at a character's boundary.
    pub fn push(
        &self,
        level: Level,
        cpu: u16,
        tag: &str,
        text: &str,
        now: impl FnOnce() -> u64,
    ) -> Written {
        let size = self.size() as u64;
        // Each cut at a character's boundary, so a record's tag and text
        // read back as UTF-8, whole: a tag cut inside a character would
        // read as empty.
        let mut tag_len = tag.len().min(MAX_TAG);
        while !tag.is_char_boundary(tag_len) {
            tag_len -= 1;
        }
        let tag = &tag.as_bytes()[..tag_len];
        let mut text_len = text.len().min(MAX_TEXT);
        while !text.is_char_boundary(text_len) {
            text_len -= 1;
        }
        let text = &text.as_bytes()[..text_len];
        let need = record_octets(tag.len(), text.len());

        // Reserve: the record's octets, after a pad to the ring's end if it
        // doesn't fit before it. Positions are multiples of 8, so a pad has
        // room for its first word.
        let (start, pad) = loop {
            let head = self.head.load(Ordering::Acquire);
            let pos = head % size;
            let (start, pad) = if pos + need > size {
                (head + (size - pos), Some(pos))
            } else {
                (head, None)
            };
            if self
                .head
                .compare_exchange_weak(head, start + need, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                break (start, pad);
            }
        };
        // Drop the records this one overwrites, reading their lengths
        // before anything here is written. The oldest position only moves
        // forward, by compare-and-swap, so a later writer never moves it
        // back.
        loop {
            let oldest = self.oldest.load(Ordering::Acquire);
            let mut o = oldest;
            let mut pad_at = None;
            while o + size < start + need {
                let w = self.word((o % size) as usize);
                if (w >> 32) as u8 == KIND_PAD {
                    pad_at = Some(o);
                }
                o += (w & 0xffff_ffff).max(8);
            }
            if o == oldest
                || self
                    .oldest
                    .compare_exchange(oldest, o, Ordering::AcqRel, Ordering::Acquire)
                    .is_ok()
            {
                if let Some(p) = pad_at {
                    self.pad_dropped.store(p + 1, Ordering::Release);
                }
                break;
            }
        }

        let at = (start % size) as usize;
        // Marked as being written first, so no reader takes the last lap's
        // octets here for a record.
        self.set_word(at, first_word(need, KIND_WRITING, 0, 0));
        if let Some(pos) = pad {
            self.set_word(pos as usize, first_word(size - pos, KIND_PAD, 0, 0));
        }
        let seq = self.seq.fetch_add(1, Ordering::Relaxed);
        let mut h = [0u8; HEADER];
        h[8..16].copy_from_slice(&seq.to_le_bytes());
        h[16..24].copy_from_slice(&now().to_le_bytes());
        h[24] = tag.len() as u8;
        h[26..28].copy_from_slice(&(text.len() as u16).to_le_bytes());
        // SAFETY: `at + need <= size <= CAPACITY`, and these octets are
        // this writer's, reserved above.
        unsafe {
            let p = self.base().add(at);
            core::ptr::copy_nonoverlapping(h.as_ptr().add(8), p.add(8), HEADER - 8);
            core::ptr::copy_nonoverlapping(tag.as_ptr(), p.add(HEADER), tag.len());
            core::ptr::copy_nonoverlapping(text.as_ptr(), p.add(HEADER + tag.len()), text.len());
        }
        // The commit, with release: a reader that sees it sees the record.
        self.set_word(at, first_word(need, KIND_RECORD, level as u8, cpu));
        self.committed.fetch_add(1, Ordering::Release);
        Written {
            seq,
            position: start,
        }
    }

    /// How many records have been committed since boot (C17a).
    pub fn committed(&self) -> u64 {
        self.committed.load(Ordering::Acquire)
    }

    /// The sequence number the next record gets.
    pub fn next_seq(&self) -> u64 {
        self.seq.load(Ordering::Relaxed)
    }

    /// The ring's positions now: the oldest whole record's, and the head's,
    /// where the next record goes. Both only grow.
    pub fn bounds(&self) -> (u64, u64) {
        (
            self.oldest.load(Ordering::Acquire),
            self.head.load(Ordering::Acquire),
        )
    }

    /// The position of the last pad a writer dropped, if the oldest record
    /// starts right past it, at the lap its pad ended ([`Ring::read`]): a
    /// reader whose position is the pad's has lost no record, though its
    /// position is before the oldest.
    pub fn dropped_pad(&self) -> Option<u64> {
        let size = self.size() as u64;
        let p = self.pad_dropped.load(Ordering::Acquire).checked_sub(1)?;
        let end = p + (size - p % size);
        (self.oldest.load(Ordering::Acquire) == end).then_some(p)
    }

    /// What lies at `pos`, a ring position (the scale of
    /// [`Ring::bounds`]) between the oldest and the head. O(1): it reads
    /// one record.
    ///
    /// A position that a caller made up, not a record's start, may land
    /// anywhere in the ring. Every length is checked against the ring's
    /// size and the record's own, so such a read stays inside the ring and
    /// gives the caller only octets of other records, which the read right
    /// lets it read anyway. A tag or text that isn't UTF-8, which only
    /// such a position finds, reads as empty.
    ///
    /// Records are written under the kernel lock, as the kernel's callers
    /// hold it, so none changes under it; only the panic path writes
    /// without the lock, and it stops the system.
    pub fn read_at(&self, pos: u64) -> At<'_> {
        let size = self.size() as u64;
        let (oldest, head) = self.bounds();
        if pos < oldest || pos >= head || !pos.is_multiple_of(8) {
            return At::Invalid;
        }
        let at = (pos % size) as usize;
        let w = self.word(at);
        let len = w & 0xffff_ffff;
        let kind = (w >> 32) as u8;
        if kind == KIND_WRITING {
            return At::Writing;
        }
        if len < 8 || !len.is_multiple_of(8) || at as u64 + len > size {
            return At::Invalid;
        }
        match kind {
            KIND_PAD => At::Pad(pos + len),
            KIND_RECORD if len as usize >= HEADER => {
                // SAFETY: `at + len <= size <= CAPACITY` (checked above),
                // in the ring's storage; a committed record, whose first
                // word's acquire load ordered its octets, and which no
                // writer changes while the kernel lock is held (above).
                let r: &[u8] =
                    unsafe { core::slice::from_raw_parts(self.base().add(at), len as usize) };
                let tag_len = r[24] as usize;
                let text_len = u16::from_le_bytes([r[26], r[27]]) as usize;
                if tag_len > MAX_TAG || text_len > MAX_TEXT || HEADER + tag_len + text_len > r.len()
                {
                    return At::Invalid;
                }
                let tag = &r[HEADER..HEADER + tag_len];
                let text = &r[HEADER + tag_len..HEADER + tag_len + text_len];
                let rec = Record {
                    seq: le_word(r, 8),
                    cpu: (w >> 48) as u16,
                    ticks: le_word(r, 16),
                    level: Level::from_u8((w >> 40) as u8),
                    tag: core::str::from_utf8(tag).unwrap_or(""),
                    text: core::str::from_utf8(text).unwrap_or(""),
                };
                At::Record(rec, pos + len)
            }
            _ => At::Invalid,
        }
    }

    /// Calls `f` for every record still in the ring, oldest first, up to
    /// the first record not yet committed.
    pub fn for_each(&self, mut f: impl FnMut(&Record<'_>)) {
        let (mut at, head) = self.bounds();
        while at < head {
            match self.read_at(at) {
                At::Record(r, next) => {
                    f(&r);
                    at = next;
                }
                At::Pad(next) => at = next,
                // A record still being written ends the walk: what follows
                // it isn't committed in order yet.
                At::Writing | At::Invalid => break,
            }
        }
    }

    /// What a read after `after` finds ([`Ring::read`]): its position, past
    /// at most one pad, whether records before it were lost, and what lies
    /// there, [`At::Writing`] at the head.
    fn find(&self, after: Option<u64>) -> Result<(u64, bool, At<'_>), Invalid> {
        let (oldest, head) = self.bounds();
        let (mut from, lost) = match after {
            None => (oldest, false),
            Some(a) if a > head => return Err(Invalid),
            Some(a) if a < oldest => (oldest, self.dropped_pad() != Some(a)),
            Some(a) => (a, false),
        };
        let mut at = if from < head {
            self.read_at(from)
        } else {
            At::Writing
        };
        if let At::Pad(next) = at {
            from = next;
            at = if from < head {
                self.read_at(from)
            } else {
                At::Writing
            };
        }
        Ok((from, lost, at))
    }

    /// The record that [`Ring::read`] finds at `position`, for
    /// [`screen::replay`]: none at the head, or at no record's start.
    pub fn next(&self, position: u64) -> Option<screen::Item<&str, &str>> {
        match self.find(Some(position)) {
            Ok((_, lost, At::Record(r, end))) => Some(screen::Item {
                level: r.level,
                tag: r.tag,
                text: r.text,
                position: end,
                lost,
            }),
            _ => None,
        }
    }

    /// `log_ring/read` (kernel specification, "The log ring";
    /// `kernel/src/syscall/log.rs`): the record after `after`, a ring
    /// position, or with none the oldest, with its text from `offset`.
    /// `put(i, w)` writes word `i` of the record's layout into the
    /// caller's buffer ([`encode`]), which holds `room` octets.
    ///
    /// - A position before the oldest reads the oldest, and reports that
    ///   records were lost, unless only a pad lay between them: a reader
    ///   that read a lap's last record holds the position of the pad after
    ///   it, and a writer may drop that pad while the next lap's first
    ///   record stays ([`Ring::dropped_pad`]).
    /// - A position past the head is [`Invalid`]. A pad at the position is
    ///   skipped, at most one, since past it the next lap starts with a
    ///   record or the head.
    /// - An offset past the text's end writes the record with none of its
    ///   text: a stream's later piece finds a shorter record when the one
    ///   it was reading was overwritten, and starts again.
    pub fn read(
        &self,
        after: Option<u64>,
        offset: u64,
        room: usize,
        put: impl FnMut(usize, u64),
    ) -> Result<Piece, Invalid> {
        let (from, lost, at) = self.find(after)?;
        match at {
            At::Record(rec, next) => {
                // An offset past the text's end writes none of it. A
                // stream asks for a later piece with the position it read
                // the first from, and if the record there was overwritten
                // in between, the record it now finds may be shorter: its
                // prefix, written as for any piece, tells the stream to
                // start again. A refusal would end the stream instead.
                let offset = usize::try_from(offset).unwrap_or(usize::MAX);
                let written = encode(&rec, offset, room, put);
                Ok(Piece {
                    position: next,
                    written: written as u64,
                    length: rec.text.len() as u64,
                    present: true,
                    lost,
                })
            }
            // Nothing there yet: read the same position again later.
            At::Writing | At::Pad(_) => Ok(Piece {
                position: from,
                lost,
                ..Piece::default()
            }),
            At::Invalid => Err(Invalid),
        }
    }
}

/// Writes `rec`, with its text from `offset`, as `log_ring/read` puts it
/// in the caller's buffer: `put(i, w)` writes word `i` of `room` octets.
/// The interface's `log_record` layout, little-endian words
/// (`idl_rt::kernel`): the sequence number, the ticks, the level and the
/// core, a word each; the tag, a length word and its octets padded to a
/// word; then the text's length word, its whole length, and its octets
/// from `offset`, as many as the room holds, padded to a word. Returns the
/// octets of text written: none for an offset past the text's end.
pub fn encode(
    rec: &Record<'_>,
    offset: usize,
    room: usize,
    mut put: impl FnMut(usize, u64),
) -> usize {
    let mut w = 0;
    let mut word = |v: u64| {
        put(w, v);
        w += 1;
    };
    word(rec.seq);
    word(rec.ticks);
    word(rec.level as u64);
    word(u64::from(rec.cpu));
    word(rec.tag.len() as u64);
    octets(&mut word, rec.tag.as_bytes());
    word(rec.text.len() as u64);
    let used = (6 + rec.tag.len().div_ceil(8)) * 8;
    let room = room.saturating_sub(used);
    let text = rec.text.as_bytes().get(offset..).unwrap_or_default();
    let piece = &text[..text.len().min(room)];
    octets(&mut word, piece);
    piece.len()
}

/// Writes `octets` as words with `word`, padded with zeros to a word.
fn octets(word: &mut impl FnMut(u64), octets: &[u8]) {
    for chunk in octets.chunks(8) {
        let mut b = [0u8; 8];
        b[..chunk.len()].copy_from_slice(chunk);
        word(u64::from_le_bytes(b));
    }
}
