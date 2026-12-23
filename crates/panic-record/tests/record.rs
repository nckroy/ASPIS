// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The panic region's records (ADR 0082, rule 8): what is written is read,
//! what was cut off or changed isn't, and nothing in the region makes the
//! reader panic.

use std::cell::{Cell, RefCell};

use aspis_panic_record::*;

const OWNERS: [Owner; 2] = [Owner::RootServer, Owner::Kernel];

/// A panic's report, as the kernel's panic path hands it over.
const MESSAGE: [&str; 2] = ["KERNEL PANIC: ", "a test (kernel/src/main.rs:12)"];
const REPORT: [&str; 4] = [
    "kernel build 00112233",
    "backtrace, as offsets from the kernel's start:",
    "  #0  +0x0001a2c4 aspis_kernel::sched::run::baz+0x44",
    "  #1  +0x0004011c kernel_main+0x1ec",
];

/// The two counts that this number holds: the low half is `failed`. A region
/// that an earlier root server wrote has one count of 32 bits there.
fn both(n: u32) -> Counts {
    Counts {
        failed: n as u16,
        short: (n >> 16) as u16,
    }
}

fn region(fill: u8) -> Vec<u8> {
    vec![fill; REGION_BYTES]
}

/// Writes the message, commits, and does the same with the report.
fn write_report<M: Memory>(mem: M, owner: Owner) -> Writer<M> {
    let mut w = Writer::begin(mem, owner);
    assert!(w.line(&MESSAGE));
    w.commit();
    for l in REPORT {
        assert!(w.line(&[l]));
    }
    w.commit();
    w
}

fn text(mem: &impl Memory, owner: Owner) -> Result<Vec<String>, Refused> {
    let r = read(mem, owner)?;
    Ok(r.lines(mem).map(|l| l.as_str().to_string()).collect())
}

fn report() -> Vec<String> {
    let mut all = vec![MESSAGE.concat()];
    all.extend(REPORT.map(String::from));
    all
}

struct Random(u64);

impl Random {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
}

#[test]
fn the_place_is_fixed_whatever_the_firmware_keeps() {
    // QEMU's `virt`, and with its first pages kept by the firmware.
    assert_eq!(place(0x4000_0000), Some(0x4800_0000));
    assert_eq!(place(0x4020_1000), Some(0x4800_0000));
    // A machine whose RAM begins at 0.
    assert_eq!(place(0), Some(0x0800_0000));
    assert_eq!(place(0x8_0000), Some(0x0800_0000));
    assert_eq!(place(u64::MAX), Some(0xffff_ffff_c800_0000));
}

/// The records lie beside each other in the region, and hold what the format
/// says. Octet by octet, so the format can't change by itself.
#[test]
fn the_format_is_as_written_down() {
    assert_eq!(Owner::RootServer.offset(), 0);
    assert_eq!(Owner::Kernel.offset(), 4096);
    assert_eq!(Owner::RootServer.capacity(), 4064);
    assert_eq!(Owner::Kernel.capacity(), 12256);
    let end = Owner::Kernel.offset() + Owner::Kernel.bytes();
    assert_eq!((end, REGION_BYTES), (16384, 16384));

    let mut b = region(0xff);
    let mut w = Writer::begin(Buffer(&mut b), Owner::RootServer);
    assert!(w.line(&["ab", "c"]));
    w.commit();
    set_counts(&mut Buffer(&mut b), both(3));
    assert_eq!(b[..8], *b"ASPISRB1");
    assert_eq!(b[8..20], [1, 0, 0, 0, 0, 0, 0, 0, 4, 0, 0, 0]);
    let number = |at: usize| u32::from_le_bytes(b[at..at + 4].try_into().unwrap());
    // Python: zlib.crc32(b[0:20] + b"abc\n").
    assert_eq!(number(20), 0x469f_7058);
    // Python: zlib.crc32(b[0:12] + b[24:28]).
    assert_eq!((number(24), number(28)), (3, 0xf877_b2ce));
    assert_eq!(b[32..36], *b"abc\n");
    // Nothing past the word that the text ends in.
    assert!(b[40..].iter().all(|&o| o == 0xff));
    // The kernel's has no counts.
    write_report(Buffer(&mut b), Owner::Kernel);
    let at = Owner::Kernel.offset();
    assert_eq!(b[at..at + 16], *b"ASPISPN1\x01\0\0\0\0\0\0\0");
    assert_eq!(b[at + 24..at + 32], [0; 8]);
}

#[test]
fn what_is_written_is_read() {
    for owner in OWNERS {
        for fill in [0, 0xff, b'\n'] {
            let mut b = region(fill);
            assert_eq!(text(&Buffer(&mut b), owner), Err(Refused::Nothing));
            write_report(Buffer(&mut b), owner);
            assert_eq!(text(&Buffer(&mut b), owner), Ok(report()));
            // The other's record is still not there, and its pages are as
            // they were.
            let other = OWNERS[usize::from(owner == OWNERS[0])];
            assert_eq!(text(&Buffer(&mut b), other), Err(Refused::Nothing));
            let pages = &b[other.offset()..other.offset() + other.bytes()];
            assert!(pages.iter().all(|&o| o == fill));
            clear(&mut Buffer(&mut b), owner);
            assert_eq!(text(&Buffer(&mut b), owner), Err(Refused::Nothing));
        }
    }
}

/// The root server's counts need no record, and no record changes them.
#[test]
fn the_counts_stand_alone() {
    for fill in [0, 0x5a, 0xff] {
        let mut b = region(fill);
        assert_eq!(counts(&Buffer(&mut b)), None);
        for n in [0, 1, 3, 0x2_0001, 0xffff, u32::MAX] {
            let n = both(n);
            set_counts(&mut Buffer(&mut b), n);
            assert_eq!(counts(&Buffer(&mut b)), Some(n));
            for owner in OWNERS {
                write_report(Buffer(&mut b), owner);
                assert_eq!(text(&Buffer(&mut b), owner), Ok(report()));
                assert_eq!(counts(&Buffer(&mut b)), Some(n));
                clear(&mut Buffer(&mut b), owner);
                assert_eq!(counts(&Buffer(&mut b)), Some(n));
            }
        }
    }
}

/// One more boot is one more of each count, up to the most there is.
#[test]
fn the_counts_never_wrap() {
    let mut c = Counts::default();
    for n in 1..=u32::from(u16::MAX) + 2 {
        c = c.one_more();
        let n = n.min(u16::MAX.into()) as u16;
        assert_eq!(
            c,
            Counts {
                failed: n,
                short: n
            }
        );
    }
    let c = Counts {
        failed: 2,
        short: u16::MAX,
    };
    assert_eq!(c.one_more(), Counts { failed: 3, ..c });
}

/// A line that is put together is as one that is given in parts, and is cut at
/// the same place.
#[test]
fn a_line_can_be_put_together() {
    let owner = Owner::RootServer;
    let most = owner.capacity();
    for len in [0, 5, most - 7, most - 6, most - 5, most + 9] {
        let long = "x".repeat(len);
        let (mut a, mut b) = (region(1), region(1));
        let mut w = Writer::begin(Buffer(&mut a), owner);
        let fits = w.text(format_args!("run {}: {long}", 3));
        w.commit();
        let mut w = Writer::begin(Buffer(&mut b), owner);
        assert_eq!(w.line(&["run ", "3", ": ", &long]), fits);
        w.commit();
        assert_eq!(fits, len + 8 <= most, "{len}");
        assert!(a == b, "{len}");
    }
}

/// A new record takes the old one away at once, a longer one too.
#[test]
fn a_new_record_replaces_the_old_one() {
    let mut b = region(0);
    write_report(Buffer(&mut b), Owner::Kernel);
    let mut w = Writer::begin(Buffer(&mut b), Owner::Kernel);
    assert!(w.line(&["short"]));
    w.commit();
    let short = Ok(vec!["short".into()]);
    assert_eq!(text(&Buffer(&mut b), Owner::Kernel), short);
    let _ = Writer::begin(Buffer(&mut b), Owner::Kernel);
    assert_eq!(text(&Buffer(&mut b), Owner::Kernel), Err(Refused::Nothing));
}

/// Text that doesn't fit is cut, and every length up to the end is whole.
#[test]
fn a_record_never_grows_past_its_pages() {
    for owner in OWNERS {
        let most = owner.capacity();
        for len in (0..20).chain(most - 12..most + 12) {
            let mut b = region(0xee);
            let mut w = Writer::begin(Buffer(&mut b), owner);
            let long = "x".repeat(len);
            assert_eq!(w.line(&[&long]), len < most, "{len}");
            let more = w.line(&["y"]);
            assert_eq!(more, len + 1 + 2 <= most, "{len}");
            // Once something was cut, nothing follows.
            assert!(more || !w.line(&[""]));
            w.commit();
            let r = read(&Buffer(&mut b), owner).unwrap();
            assert!(r.len() <= most && r.len() > len.min(most - 1));
            let first = r.lines(&Buffer(&mut b)).next().unwrap();
            assert_eq!(first.as_str(), &long[..len.min(LINE)]);
            let end = owner.offset() + owner.bytes();
            assert!(b[end..].iter().all(|&o| o == 0xee));
        }
    }
}

/// Whatever the text holds, a line is printable ASCII and has an end.
#[test]
fn a_line_is_printable_and_bounded() {
    let mut b = region(0);
    let long = "z".repeat(LINE + 1);
    let mut w = Writer::begin(Buffer(&mut b), Owner::Kernel);
    for l in ["a\x1b[2Jb\r", "gr\u{fc}n", "", "one\ntwo", &long, "after"] {
        assert!(w.line(&[l]));
    }
    w.commit();
    let lines = text(&Buffer(&mut b), Owner::Kernel).unwrap();
    let want = ["a?[2Jb?", "gr??n", "", "one", "two", &long[1..], "after"];
    assert_eq!(lines, want);
}

/// Any octet of a whole record that changes makes it no record. One past the
/// text changes nothing, and one of the counts only the counts.
#[test]
fn every_changed_octet_is_refused_or_harmless() {
    for owner in OWNERS {
        let mut b = region(0);
        write_report(Buffer(&mut b), owner);
        set_counts(&mut Buffer(&mut b), both(0x7_0001));
        let end = HEADER + read(&Buffer(&mut b), owner).unwrap().len();
        for at in 0..end + 64 {
            for flip in [1, 0x20, 0x80, 0xff] {
                b[owner.offset() + at] ^= flip;
                let of_count = owner == Owner::RootServer && (24..32).contains(&at);
                match text(&Buffer(&mut b), owner) {
                    Err(_) => assert!(at < end && !of_count, "{at}"),
                    Ok(t) => assert!((at >= end || of_count) && t == report(), "{at}"),
                }
                let counts = counts(&Buffer(&mut b));
                assert_eq!(counts, (!of_count).then_some(both(0x7_0001)), "{at}");
                b[owner.offset() + at] ^= flip;
            }
        }
        // Another version, whose checksum is right.
        b[owner.offset() + 8] = 2;
        assert_eq!(text(&Buffer(&mut b), owner), Err(Refused::Version(2)));
        // A length past the record's end is refused before it is read by.
        b[owner.offset() + 8] = 1;
        for len in [owner.capacity() as u32 + 1, 1 << 31, u32::MAX] {
            b[owner.offset() + 16..owner.offset() + 20].copy_from_slice(&len.to_le_bytes());
            assert_eq!(text(&Buffer(&mut b), owner), Err(Refused::TooLong(len)));
        }
    }
}

/// What reached the memory's interface.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Event {
    Store(usize, u64),
    Order,
}

/// Memory that keeps every store and every barrier, in order.
struct Recorded<'a> {
    now: &'a mut [u8],
    events: &'a mut Vec<Event>,
}

impl Memory for Recorded<'_> {
    fn load(&self, at: usize) -> u64 {
        u64::from_le_bytes(self.now[at..at + 8].try_into().unwrap())
    }

    fn store(&mut self, at: usize, word: u64) {
        assert!(at.is_multiple_of(8));
        self.now[at..at + 8].copy_from_slice(&word.to_le_bytes());
        self.events.push(Event::Store(at, word));
    }

    fn order(&mut self) {
        self.events.push(Event::Order);
    }
}

/// What `f` does to a memory that holds `start`.
fn recorded(start: &[u8], f: impl FnOnce(Recorded<'_>)) -> Vec<Event> {
    let (mut now, mut events) = (start.to_vec(), Vec::new());
    f(Recorded {
        now: &mut now,
        events: &mut events,
    });
    // The last store is in RAM when the writer is done.
    assert_eq!(events.last(), Some(&Event::Order));
    events
}

/// How many of a stretch's subsets are tried when they are too many for all.
const SUBSETS: usize = 400;

/// Every way in which the machine may stop while it does `events` to `start`.
/// The memory keeps to barriers and to nothing else: all of the stores before
/// the last barrier have reached the RAM, and any of those after it. A store
/// that `tears` says so of may also have got there in part. `look` is given
/// what is in RAM, the number of barriers before, and how many stores of the
/// stretch are there.
fn stops(
    start: &[u8],
    events: &[Event],
    tears: impl Fn(usize) -> bool,
    mut look: impl FnMut(&[u8], usize, usize),
) {
    let mut random = Random(82);
    let mut ram = start.to_vec();
    for (n, stretch) in events.split(|e| *e == Event::Order).enumerate() {
        let stores: Vec<(usize, u64)> = stretch
            .iter()
            .map(|e| match e {
                Event::Store(at, word) => (*at, *word),
                Event::Order => unreachable!(),
            })
            .collect();
        let few = stores.len() < 10;
        let len = stores.len();
        // All of them where they are few. Else each start of the stretch,
        // each store alone and each one left out, and some at random.
        let tries = if few { 1 << len } else { 3 * len + SUBSETS };
        for t in 0..tries {
            let mut there: Vec<bool> = (0..len)
                .map(|i| match t {
                    _ if few => t >> i & 1 != 0,
                    t if t < len => i < t,
                    t if t < 2 * len => i == t - len,
                    t if t < 3 * len => i != t - 2 * len,
                    _ => random.below(2) == 0,
                })
                .collect();
            for torn in [false, true] {
                let mut b = ram.clone();
                for (&(at, word), there) in stores.iter().zip(&mut there) {
                    let cut = match torn && tears(at) {
                        true => 1 + random.below(8),
                        false => 8,
                    };
                    if *there {
                        b[at..at + cut].copy_from_slice(&word.to_le_bytes()[..cut]);
                    }
                }
                look(&b, n, there.iter().filter(|t| **t).count());
            }
        }
        for (at, word) in stores {
            ram[at..at + 8].copy_from_slice(&word.to_le_bytes());
        }
    }
}

/// What a region may hold when the kernel panics: nothing, anything, another
/// report, and three that begin as the new one does. One of these is, with
/// the message's last word filled up, still whole when the message is in.
fn before() -> Vec<Vec<u8>> {
    let of = |lines: &[&str]| {
        let mut b = region(0);
        let mut w = Writer::begin(Buffer(&mut b), Owner::Kernel);
        lines.iter().for_each(|l| assert!(w.line(&[l])));
        w.commit();
        b
    };
    let message = MESSAGE.concat();
    let len = message.len() + 1;
    let filled = "\0".repeat(len.next_multiple_of(8) - len) + "another backtrace";
    vec![
        region(0),
        region(0xa5),
        of(&["what the boot before had to say"; 40]),
        of(&[&message, "kernel build 00112233", "another backtrace"]),
        of(&[&message, &filled]),
        of(&[&message]),
    ]
}

/// The machine stops at any moment of a write, whatever of it is in RAM by
/// then. Then the message is there, or the whole report, or nothing, and what
/// was there stays. What the region held before is there until the first store
/// alone.
#[test]
fn a_write_that_is_cut_off_gives_the_message_or_nothing() {
    let owner = Owner::Kernel;
    for start in before() {
        let old = text(&Buffer(&mut start.clone()), owner);
        let events = recorded(&start, |mem| {
            write_report(mem, owner);
        });
        // Nothing, the message, the report: it never goes back.
        let (mut floor, mut reached) = (0, 0);
        let mut last = 0;
        let is_text = |at| at >= owner.offset() + HEADER;
        stops(&start, &events, is_text, |b, n, stores| {
            if n != last {
                (last, floor) = (n, reached);
            }
            let now = text(&Buffer(&mut b.to_vec()), owner);
            let stage = match &now {
                now if *now == old && (n, stores) == (0, 0) => return,
                Err(_) => 0,
                Ok(t) if *t == report()[..1] => 1,
                Ok(t) if *t == report() => 2,
                other => panic!("after {n} barriers and {stores} stores: {other:?}"),
            };
            assert!(
                stage >= floor,
                "after {n} barriers and {stores} stores: {floor}, then {stage}"
            );
            reached = reached.max(stage);
        });
        assert_eq!(reached, 2);
    }
}

/// Both counts change in one step, whatever else is written around it, and the
/// record beside it stays whole.
#[test]
fn a_reset_leaves_the_old_counts_or_the_new_ones() {
    let owner = Owner::RootServer;
    for old in [None, Some(0), Some(2), Some(u32::MAX)].map(|o| o.map(both)) {
        let mut start = region(0x5a);
        write_report(Buffer(&mut start), owner);
        if let Some(old) = old {
            set_counts(&mut Buffer(&mut start), old);
        }
        for new in [0, 1, 0x3_0003, 0x5a5a_5a5a].map(both) {
            let events = recorded(&start, |mut mem| set_counts(&mut mem, new));
            stops(
                &start,
                &events,
                |_| false,
                |b, n, stores| {
                    let b = &mut b.to_vec();
                    let want = if (n, stores) == (0, 0) {
                        old
                    } else {
                        Some(new)
                    };
                    assert_eq!(counts(&Buffer(b)), want);
                    assert_eq!(text(&Buffer(b), owner), Ok(report()));
                },
            );
        }
        // The reason for a reboot: a new record beside the counts.
        let events = recorded(&start, |mem| {
            write_report(mem, owner);
        });
        stops(
            &start,
            &events,
            |at| at >= HEADER,
            |b, _, _| {
                assert_eq!(counts(&Buffer(&mut b.to_vec())), old);
            },
        );
    }
}

/// Memory in which somebody else clears the kernel's record just before the
/// store or barrier numbered `at`.
struct Cleared<'a> {
    mem: &'a RefCell<Vec<u8>>,
    at: usize,
    count: &'a Cell<usize>,
}

impl Cleared<'_> {
    fn step(&self) {
        let n = self.count.replace(self.count.get() + 1);
        if n == self.at {
            clear(&mut Buffer(&mut self.mem.borrow_mut()), Owner::Kernel);
        }
    }
}

impl Memory for Cleared<'_> {
    fn load(&self, at: usize) -> u64 {
        Buffer(&mut self.mem.borrow_mut()).load(at)
    }

    fn store(&mut self, at: usize, word: u64) {
        self.step();
        Buffer(&mut self.mem.borrow_mut()).store(at, word);
    }

    fn order(&mut self) {
        self.step();
    }
}

/// The root server clears the last report while the kernel panics on another
/// core, so its store lands anywhere among the kernel's, or right behind them.
/// The panic path commits once more when the other cores have stopped.
#[test]
fn a_clearing_that_comes_too_late_loses_no_report() {
    let owner = Owner::Kernel;
    let mut lost = 0;
    for at in 0..1_000 {
        let mut b = region(0);
        write_report(Buffer(&mut b), owner);
        let (b, count) = (RefCell::new(b), Cell::new(0));
        let mem = Cleared {
            mem: &b,
            at,
            count: &count,
        };
        let mut w = write_report(mem, owner);
        let steps = count.get();
        // What a reset right now would leave.
        lost += usize::from(text(&Buffer(&mut b.borrow_mut()), owner).is_err());
        w.commit();
        assert_eq!(text(&Buffer(&mut b.borrow_mut()), owner), Ok(report()));
        if at == steps {
            assert!(lost > 0, "the last commit has something to do");
            return;
        }
    }
    panic!("the report has no end");
}

/// 100,000 records with up to 8 changes each, most of them in the header:
/// the reader says no, or gives lines that hold to their bounds.
#[test]
fn no_change_makes_the_reader_panic() {
    let mut r = Random(73);
    let (mut b, mut refused) = (region(0), 0);
    for n in 0..100_000 {
        let owner = OWNERS[n % 2];
        let mut w = Writer::begin(Buffer(&mut b), owner);
        for _ in 0..r.below(6) {
            let len = r.below(80);
            w.line(&[&"abcdefgh".repeat(10)[..len]]);
        }
        w.commit();
        let whole = read(&Buffer(&mut b), owner).unwrap();
        for _ in 0..=r.below(8) {
            let most = if r.below(3) == 0 { 400 } else { HEADER };
            b[owner.offset() + r.below(most)] = r.next() as u8;
        }
        let mem = Buffer(&mut b);
        match read(&mem, owner) {
            Err(_) => refused += 1,
            // Every change was past the text, or changed nothing.
            Ok(now) => assert_eq!(now, whole),
        }
        // A record that says it is whole and isn't: its lines are read all
        // the same, as if something changed them after the check.
        let mut lines = 0;
        for l in whole.lines(&mem) {
            let l = l.as_str();
            assert!(l.len() <= LINE && l.bytes().all(|o| (b' '..=b'~').contains(&o)));
            lines += 1;
        }
        assert!(lines <= whole.len());
    }
    assert!((50_000..100_000).contains(&refused), "{refused}");
}
