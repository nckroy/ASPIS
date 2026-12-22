// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A seeded model test of the log ring and its reader (C17a; ADR 0042,
//! rules 3 and 5; kernel specification, "The log ring").
//!
//! Writers append records of random lengths, from empty to longer than a
//! read's room and longer than the text a record keeps, so the ring wraps
//! with pads and overwrites its oldest records. Readers at random lags read
//! through `aspis-rt`'s own stream reader (`aspis_rt::kernel::Stream`), on
//! the host backend, which answers `log_ring/read` with the ring's own
//! decision ([`klog::Ring::read`]) and `log_ring/wait` with an event count
//! the writers advance. Writers also run between a read's pieces. An oracle
//! that lays records out on its own checks, for every reader:
//!
//! - every record the ring still holds is delivered whole, in order,
//!   exactly once, at its own end position;
//! - loss is reported if and only if records the reader had not read were
//!   skipped, and each one skipped was overwritten;
//! - a reader always makes progress: a read with no writer running
//!   returns nothing only when the reader has read everything, and a wait
//!   blocks only then.
//!
//! The ring's oldest position is checked against the oracle's after every
//! write, and its walk ([`klog::Ring::for_each`]) now and then.
//!
//! 300 seeds per change; `KSCHED_RUNS_SCALE` times as many nightly, as for
//! the other seeded host tests.

use std::cell::RefCell;
use std::rc::Rc;

use aspis_kil_format::word::Error;
use aspis_rt::buffer::{Page, install_buffer};
use aspis_rt::host::{Call, clear_backend, set_backend};
use aspis_rt::interfaces::log_ring::v1 as log_ring;
use aspis_rt::kernel::{Item, LogRing, LogStream};
use idl_rt::kernel::{Slot, buffer};
use klog::{Level, Ring};
use log_ring::Calls as _;

/// 16 KiB of storage: rings of 4, 8 and 16 KiB, so records of up to a
/// KiB wrap the ring often.
type TestRing = Ring<2048>;

const LOG_RING: u16 = 0x0110;
const TARGET: u64 = 9;

/// The number of seeded runs: 300 per change, times `KSCHED_RUNS_SCALE`
/// if it is set, as the nightly workflow sets it for every seeded host
/// test.
fn runs() -> u64 {
    let scale = std::env::var("KSCHED_RUNS_SCALE")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(1)
        .max(1);
    300u64.saturating_mul(scale)
}

/// SplitMix64.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }

    fn chance(&mut self, per_mille: u64) -> bool {
        self.below(1000) < per_mille
    }
}

/// A record as the oracle laid it out.
#[derive(Clone, Debug)]
struct Rec {
    start: u64,
    end: u64,
    level: Level,
    cpu: u16,
    ticks: u64,
    tag: String,
    text: String,
}

/// What a reader has read, as the oracle follows it.
#[derive(Clone, Copy, Debug, Default)]
struct Follow {
    /// The sequence number the reader is owed next; None until its first
    /// read from the oldest, which sets it to the oldest record held then.
    expected: Option<u64>,
}

/// The ring, the oracle, and the readers' state, shared with the backend.
struct Model {
    ring: Box<TestRing>,
    size: u64,
    /// The oracle's own head: every octet reserved.
    head: u64,
    /// Every record written; a record's sequence number is its index.
    recs: Vec<Rec>,
    /// The first record the ring may still hold: every record before it
    /// was overwritten.
    first_held: usize,
    /// The ring's event count.
    published: u64,
    ticks: u64,
    rng: Rng,
    /// The chance, per mille, that writers run before a read.
    meddle: u64,
    follow: Vec<Follow>,
    /// The reader making the current call.
    current: usize,
    /// Waits in the current `wait_next`.
    waits: u32,
    /// Counts, for the run's summary.
    pads: u64,
    lost_items: u64,
    long_items: u64,
}

const LETTERS: &[char] = &['a', 'b', 'z', ' ', 'é', '€', '𝄞', '\n'];

impl Model {
    /// Whether the ring still holds record `seq`: no octet of a later lap
    /// has been reserved over it.
    fn held(&self, seq: usize) -> bool {
        self.head <= self.recs[seq].start + self.size
    }

    /// Writes one record of a random length, lays it out in the oracle,
    /// and checks the ring's bounds against the oracle's.
    fn write_one(&mut self) {
        let room = self.size - self.head % self.size;
        let r = &mut self.rng;
        // Tags are ASCII (rule 2), but now and then one isn't, to check
        // that a tag cut to what a record keeps stays whole characters.
        let tag_len = r.below(21) as usize;
        let tag: String = (0..tag_len)
            .map(|i| match r.below(40) {
                0 => 'é',
                1 => '€',
                _ => char::from(b'a' + ((i as u64 + r.below(3)) % 26) as u8),
            })
            .collect();
        // Now and then a server's record, with the tag the kernel gives it.
        let tag = match r.below(6) {
            0 => String::from(klog::user_tag(r.next() >> (20 + r.below(44))).as_str()),
            _ => tag,
        };
        let ascii_tag = tag.len().min(klog::MAX_TAG);
        // Short, around a read's room, longer than a record keeps, and
        // ending exactly at the ring's end or just past it.
        let fit = (room as usize).checked_sub(klog::HEADER + ascii_tag);
        let (chars, plain) = match (r.below(12), fit) {
            (0..=3, _) => (r.below(40), false),
            (4..=5, _) => (r.below(800), false),
            (6..=8, _) => (800 + r.below(260), false),
            (9, _) => (1000 + r.below(200), false),
            (_, Some(f)) if f <= klog::MAX_TEXT && tag.is_ascii() => {
                (f as u64 + r.below(2) * (1 + r.below(8)), true)
            }
            _ => (r.below(1100), false),
        };
        let text: String = (0..chars)
            .map(|_| {
                if plain || r.chance(900) {
                    char::from(b'a' + r.below(26) as u8)
                } else {
                    LETTERS[r.below(LETTERS.len() as u64) as usize]
                }
            })
            .collect();
        let level = Level::from_u8(r.below(6) as u8);
        let cpu = r.below(8) as u16;

        // The oracle's layout: the tag and the text cut to what a record
        // keeps, at a character's boundary.
        let mut tag_kept = String::new();
        for c in tag.chars() {
            if tag_kept.len() + c.len_utf8() > klog::MAX_TAG {
                break;
            }
            tag_kept.push(c);
        }
        let mut kept = String::new();
        for c in text.chars() {
            if kept.len() + c.len_utf8() > klog::MAX_TEXT {
                break;
            }
            kept.push(c);
        }
        let need = (klog::HEADER + tag_kept.len() + kept.len()).next_multiple_of(8) as u64;
        let pos = self.head % self.size;
        if pos + need > self.size {
            self.head += self.size - pos;
            self.pads += 1;
        }
        let start = self.head;
        self.head += need;
        self.ticks += 1 + self.rng.below(5);
        let ticks = self.ticks;

        let w = self.ring.push(level, cpu, &tag, &text, || ticks);
        assert_eq!(w.seq, self.recs.len() as u64, "sequence numbers count up");
        assert_eq!(w.position, start, "the record's position");
        self.recs.push(Rec {
            start,
            end: start + need,
            level,
            cpu,
            ticks,
            tag: tag_kept,
            text: kept,
        });
        while !self.held(self.first_held) {
            self.first_held += 1;
        }
        let (oldest, head) = self.ring.bounds();
        assert_eq!(head, self.head, "the ring's head is the oracle's");
        assert!(
            oldest <= self.recs[self.first_held].start,
            "a record the ring still holds is dropped: oldest {oldest}, record {} at {}",
            self.first_held,
            self.recs[self.first_held].start
        );
        if self.first_held > 0 {
            assert!(
                self.recs[self.first_held - 1].start < oldest,
                "an overwritten record is still the oldest"
            );
        }
        if self.rng.chance(30) {
            self.check_walk();
        }
    }

    /// The ring's walk gives exactly the records it still holds, whole.
    fn check_walk(&self) {
        let mut seq = self.first_held;
        self.ring.for_each(|r| {
            let rec = &self.recs[seq];
            assert_eq!(r.seq, seq as u64);
            assert_eq!(
                (r.level, r.cpu, r.ticks, r.tag, r.text),
                (
                    rec.level,
                    rec.cpu,
                    rec.ticks,
                    rec.tag.as_str(),
                    rec.text.as_str()
                )
            );
            seq += 1;
        });
        assert_eq!(seq, self.recs.len(), "the walk reaches the head");
    }

    /// Writes 1 to 4 records, and advances the event count once, as the
    /// exit path's publish does (`kernel/src/log_ring.rs`).
    fn write_batch(&mut self) {
        for _ in 0..=self.rng.below(4) {
            self.write_one();
        }
        self.published += 1;
    }

    /// The first record the ring still holds, or the next to be written.
    fn oldest_held(&self) -> u64 {
        self.first_held as u64
    }

    /// Whether the current reader has read every record written.
    fn caught_up(&self) -> bool {
        self.follow[self.current].expected == Some(self.recs.len() as u64)
    }

    /// `log_ring/read` and `log_ring/wait`, as the kernel answers them.
    fn serve(&mut self, c: &mut Call<'_>, page: Page) -> u64 {
        assert_eq!((c.interface, c.target), (LOG_RING, TARGET));
        match c.method {
            1 => {
                if self.meddle > 0 && self.rng.chance(self.meddle) {
                    self.write_batch();
                }
                let after = match c.input[0] {
                    0 => None,
                    _ => Some(c.input[1]),
                };
                if after.is_none() {
                    // A read from the oldest owes the reader every record
                    // from the oldest held now.
                    let held = self.oldest_held();
                    let f = &mut self.follow[self.current];
                    f.expected.get_or_insert(held);
                }
                let room = buffer::ROOM;
                let put = |i: usize, w: u64| {
                    assert!(8 * (i + 1) <= room, "word {i} is past the room");
                    page.write_word(buffer::BUFFER_WORDS + 8 * i, w);
                };
                match self.ring.read(after, c.input[2], room, put) {
                    Ok(p) => {
                        c.output.copy_from_slice(&p.words());
                        0
                    }
                    Err(klog::Invalid) => {
                        if std::env::var("KLOG_DEBUG").is_ok() {
                            eprintln!(
                                "invalid: after {after:?} offset {} bounds {:?} head {} pad {:?} at {:?}",
                                c.input[2],
                                self.ring.bounds(),
                                self.head,
                                self.ring.dropped_pad(),
                                after.map(|a| self.ring.read_at(a.max(self.ring.bounds().0)))
                            );
                        }
                        Error::own(7).word()
                    }
                }
            }
            2 => {
                let count = c.input[0];
                if self.published <= count {
                    // The reader blocks: only with nothing left to read.
                    assert!(
                        self.caught_up(),
                        "reader {} waits past count {count} with records to read: \
                         owed {:?}, {} written",
                        self.current,
                        self.follow[self.current].expected,
                        self.recs.len()
                    );
                    // Writers run on another core until the count passes.
                    while self.published <= count {
                        self.write_batch();
                    }
                }
                self.waits += 1;
                assert!(
                    self.waits < 64,
                    "reader {} makes no progress through waits",
                    self.current
                );
                c.output[0] = self.published;
                0
            }
            m => panic!("method {m}"),
        }
    }

    /// Checks an item the current reader's stream returned.
    fn check_item(&mut self, item: &Item<log_ring::plain::LogRecord>) {
        let f = self.follow[self.current];
        let expected = f
            .expected
            .expect("an item before the stream's first read set what it owes");
        let s = item.value.sequence;
        assert!(
            s >= expected,
            "record {s} delivered again, or out of order: {expected} owed"
        );
        assert!(
            (s as usize) < self.recs.len(),
            "record {s} was never written"
        );
        let rec = &self.recs[s as usize];
        assert_eq!(
            (
                item.value.ticks,
                item.value.level.0,
                item.value.cpu,
                item.value.tag.as_str(),
                item.value.text.as_str(),
            ),
            (
                rec.ticks,
                rec.level as u8,
                rec.cpu,
                rec.tag.as_str(),
                rec.text.as_str()
            ),
            "record {s} isn't delivered whole"
        );
        assert_eq!(item.position, rec.end, "record {s}'s resume token");
        assert_eq!(
            item.lost,
            s > expected,
            "record {s} with {expected} owed: loss reported {}",
            item.lost
        );
        for k in expected..s {
            assert!(
                !self.held(k as usize),
                "record {k} is skipped though the ring holds it"
            );
        }
        if item.lost {
            self.lost_items += 1;
        }
        if rec.text.len() + rec.tag.len() > 800 {
            self.long_items += 1;
        }
        self.follow[self.current].expected = Some(s + 1);
    }
}

/// One page, page-aligned, as the thread's IPC buffer.
#[repr(C, align(4096))]
struct PageMem([u8; 4096]);

/// A page installed as the calling thread's IPC buffer until dropped.
struct TestPage(*mut PageMem);

impl TestPage {
    fn install() -> TestPage {
        let p = Box::into_raw(Box::new(PageMem([0; 4096])));
        // SAFETY: a page-aligned page, valid until `drop` frees it, after
        // uninstalling it; only this thread's calls use it, and no `Page`
        // taken from it is used after the drop: the backend that keeps a
        // copy is cleared first.
        unsafe { install_buffer(p.cast()) };
        TestPage(p)
    }
}

impl Drop for TestPage {
    fn drop(&mut self) {
        clear_backend();
        // SAFETY: none: uninstalls.
        unsafe { install_buffer(std::ptr::null_mut()) };
        // SAFETY: made by `Box::into_raw` in `install`, and no longer
        // installed.
        drop(unsafe { Box::from_raw(self.0) });
    }
}

/// Prints the seed of a run that panics.
struct Seed(u64);

impl Drop for Seed {
    fn drop(&mut self) {
        if std::thread::panicking() {
            eprintln!("klog model: seed {:#x} failed", self.0);
        }
    }
}

/// A stream from `after`, on the test's ring capability.
fn stream(after: Option<u64>) -> LogStream {
    LogRing::from(Slot(TARGET))
        .read(after)
        .expect("a stream is made with no call")
}

/// What one run saw, summed over the runs.
#[derive(Default, Debug)]
struct Totals {
    records: u64,
    items: u64,
    lost_items: u64,
    long_items: u64,
    pads: u64,
}

fn run(seed: u64, totals: &mut Totals) {
    let _seed = Seed(seed);
    let page = TestPage::install();
    let mut rng = Rng(seed);
    let size = [4096u64, 8192, 16384][rng.below(3) as usize];
    let ring = Box::new(TestRing::new());
    ring.configure(size as usize);
    assert_eq!(ring.size() as u64, size);
    let readers = 1 + rng.below(3) as usize;
    let meddle = [0, 50, 200, 400][rng.below(4) as usize];
    let model = Rc::new(RefCell::new(Model {
        ring,
        size,
        head: 0,
        recs: Vec::new(),
        first_held: 0,
        published: 0,
        ticks: 0,
        rng: Rng(seed ^ 0x5eed),
        meddle,
        follow: vec![Follow::default(); readers],
        current: 0,
        waits: 0,
        pads: 0,
        lost_items: 0,
        long_items: 0,
    }));
    let m = model.clone();
    let p = Page::current().expect("installed");
    set_backend(move |c: &mut Call<'_>| m.borrow_mut().serve(c, p));

    // Readers start at the oldest; some start late, after records were
    // written, and some read much less often than others.
    let mut streams: Vec<LogStream> = (0..readers).map(|_| stream(None)).collect();
    let speeds: Vec<u64> = (0..readers).map(|_| 1 + rng.below(20)).collect();
    let writer_weight = 5 + rng.below(30);
    let total: u64 = speeds.iter().sum::<u64>() + writer_weight;
    let steps = 300 + rng.below(500);
    for _ in 0..steps {
        let mut pick = rng.below(total);
        if pick < writer_weight {
            model.borrow_mut().write_batch();
            continue;
        }
        pick -= writer_weight;
        let mut i = 0;
        while pick >= speeds[i] {
            pick -= speeds[i];
            i += 1;
        }
        model.borrow_mut().current = i;
        match rng.below(20) {
            // A fresh stream from where the reader left off, as a program
            // that resumes from a saved token.
            0 => {
                let at = streams[i].position();
                streams[i] = stream(at);
            }
            // A new reader, from the oldest record.
            1 => {
                streams[i] = stream(None);
                model.borrow_mut().follow[i] = Follow::default();
            }
            // A reader that resumes from a token it saved long ago, or
            // from 0, the ring's first position: any record's end, the
            // records after it owed again, however stale the token.
            2 => {
                let mut md = model.borrow_mut();
                let n = md.recs.len() as u64;
                let (at, owed) = match rng.below(n + 1) {
                    0 => (0, 0),
                    k => (md.recs[k as usize - 1].end, k),
                };
                streams[i] = stream(Some(at));
                md.follow[i].expected = Some(owed);
            }
            3..=6 => {
                model.borrow_mut().waits = 0;
                let item = streams[i].wait_next().expect("wait_next");
                model.borrow_mut().check_item(&item);
                totals.items += 1;
            }
            _ => {
                let before = model.borrow().recs.len();
                let got = streams[i].try_next().expect("try_next");
                let mut md = model.borrow_mut();
                match got {
                    Some(item) => {
                        md.check_item(&item);
                        totals.items += 1;
                    }
                    // Nothing, though no writer ran: only when the reader
                    // has read everything.
                    None if md.recs.len() == before => assert!(
                        md.caught_up(),
                        "reader {i} reads nothing with records to read: owed {:?}, {} written",
                        md.follow[i].expected,
                        md.recs.len()
                    ),
                    None => {}
                }
            }
        }
    }

    // Writers stop: every reader reads to the end.
    model.borrow_mut().meddle = 0;
    for (i, s) in streams.iter_mut().enumerate() {
        model.borrow_mut().current = i;
        let mut n = 0;
        while let Some(item) = s.try_next().expect("try_next") {
            model.borrow_mut().check_item(&item);
            totals.items += 1;
            n += 1;
            assert!(n <= 10_000, "reader {i} never ends");
        }
        let md = model.borrow();
        assert!(
            md.caught_up(),
            "reader {i} stops short: owed {:?}, {} written",
            md.follow[i].expected,
            md.recs.len()
        );
    }
    let md = model.borrow();
    md.check_walk();
    totals.records += md.recs.len() as u64;
    totals.lost_items += md.lost_items;
    totals.long_items += md.long_items;
    totals.pads += md.pads;
    drop(md);
    drop(page);
}

#[test]
fn the_room_is_the_kernels() {
    assert_eq!(
        buffer::ROOM as u64,
        kipc::msg::buffer::USER_DATA - kipc::msg::buffer::BUFFER_WORDS
    );
    assert_eq!(buffer::BUFFER_WORDS as u64, kipc::msg::buffer::BUFFER_WORDS);
}

#[test]
fn readers_get_every_record_the_ring_holds() {
    let mut totals = Totals::default();
    for seed in 0..runs() {
        run(0xc17a_1000 + seed, &mut totals);
    }
    eprintln!("klog model: {} runs, {totals:?}", runs());
    // The runs reach what they are for: wraps, losses and records in
    // pieces.
    assert!(totals.pads > 0 && totals.lost_items > 0 && totals.long_items > 0);
}

/// `klog::encode`, the kernel's writer of `log_ring/read`'s record, makes
/// only what the strict decoder takes (`idl_rt::kernel`): its padding after
/// the tag and after the text's piece is zero, whatever the buffer held
/// before. A record that fits is decoded whole, and re-encodes to the same
/// octets; one that doesn't fit, read in pieces, gives each piece a prefix
/// the generated `read_item_prefix` reads.
#[test]
fn the_kernels_record_is_what_the_strict_decoder_reads() {
    let text = "abcdefghijklmnopqrstuvwxyz0123456789".repeat(40);
    let tags = "0123456789abcdef";
    for tag_len in 0..=16 {
        for text_len in (0..=48).chain([919, 920, 1024]) {
            let rec = klog::Record {
                seq: 7 + text_len as u64,
                cpu: 3,
                ticks: 1_000,
                level: Level::Warning,
                tag: &tags[..tag_len],
                text: &text[..text_len],
            };
            for offset in [0, 1, 7, 8, 9, text_len] {
                // A buffer left dirty by earlier calls.
                let mut area = [0xa5u8; buffer::ROOM];
                let written = klog::encode(&rec, offset, buffer::ROOM, |i, w| {
                    area[8 * i..8 * i + 8].copy_from_slice(&w.to_le_bytes());
                });
                let pre = log_ring::buffer::read_item_prefix(&area).expect("a prefix");
                let piece = &area[pre..pre + written];
                assert_eq!(piece, &text.as_bytes()[offset.min(text_len)..][..written]);
                let pad = written.next_multiple_of(8) - written;
                assert!(area[pre + written..][..pad].iter().all(|&o| o == 0));
                if offset == 0 && written == text_len {
                    let (v, used) =
                        idl_rt::kernel::decode_span::<log_ring::plain::LogRecord>(&area)
                            .expect("the whole record decodes");
                    assert_eq!(used, pre + written + pad);
                    assert_eq!(
                        (v.sequence, v.ticks, v.level.0, v.cpu),
                        (rec.seq, 1_000, Level::Warning as u8, 3)
                    );
                    assert_eq!((v.tag.as_str(), v.text.as_str()), (rec.tag, rec.text));
                    let mut again = [0u8; buffer::ROOM];
                    assert_eq!(idl_rt::kernel::encode(&v, &mut again), Ok(used));
                    assert_eq!(again[..used], area[..used]);
                }
            }
        }
    }
}
