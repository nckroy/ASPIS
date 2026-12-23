// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The panic region's records (ADR 0082, rule 8): what is written is read,
//! what was cut off or changed isn't, and nothing in the region makes the
//! reader panic.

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

fn region(fill: u8) -> Vec<u8> {
    vec![fill; REGION_BYTES]
}

/// Writes the message, commits, and does the same with the report.
fn write_report<M: Memory>(mem: M, owner: Owner, count: u32) {
    let mut w = Writer::begin(mem, owner, count);
    assert!(w.line(&MESSAGE));
    w.commit();
    for l in REPORT {
        assert!(w.line(&[l]));
    }
    w.commit();
}

fn text(mem: &impl Memory, owner: Owner) -> Result<(u32, Vec<String>), Refused> {
    let r = read(mem, owner)?;
    let lines = r.lines(mem).map(|l| l.as_str().to_string()).collect();
    Ok((r.count(), lines))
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
    let mut w = Writer::begin(Buffer(&mut b), Owner::RootServer, 3);
    assert!(w.line(&["ab", "c"]));
    w.commit();
    assert_eq!(b[..8], *b"ASPISRB1");
    assert_eq!(b[8..20], [1, 0, 0, 0, 3, 0, 0, 0, 4, 0, 0, 0]);
    // Python: zlib.crc32(b[0:20] + b"abc\n").
    let sum = u32::from_le_bytes(b[20..24].try_into().unwrap());
    assert_eq!(sum, 0x3101_a2a8);
    assert_eq!(b[24..36], *b"\0\0\0\0\0\0\0\0abc\n");
    // Nothing past the word that the text ends in.
    assert!(b[40..].iter().all(|&o| o == 0xff));
}

#[test]
fn what_is_written_is_read() {
    for owner in OWNERS {
        for fill in [0, 0xff, b'\n'] {
            let mut b = region(fill);
            assert_eq!(text(&Buffer(&mut b), owner), Err(Refused::Nothing));
            write_report(Buffer(&mut b), owner, 2);
            assert_eq!(text(&Buffer(&mut b), owner), Ok((2, report())));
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

/// The root server's count needs no text.
#[test]
fn a_count_alone_is_a_record() {
    let mut b = region(0x5a);
    let mut w = Writer::begin(Buffer(&mut b), Owner::RootServer, u32::MAX);
    w.commit();
    let r = read(&Buffer(&mut b), Owner::RootServer).unwrap();
    assert!(r.is_empty() && r.count() == u32::MAX);
    assert_eq!(r.lines(&Buffer(&mut b)).count(), 0);
}

/// A new record takes the old one away at once, a longer one too.
#[test]
fn a_new_record_replaces_the_old_one() {
    let mut b = region(0);
    write_report(Buffer(&mut b), Owner::Kernel, 0);
    let mut w = Writer::begin(Buffer(&mut b), Owner::Kernel, 0);
    assert!(w.line(&["short"]));
    w.commit();
    assert_eq!(
        text(&Buffer(&mut b), Owner::Kernel),
        Ok((0, vec!["short".into()]))
    );
    let _ = Writer::begin(Buffer(&mut b), Owner::Kernel, 0);
    assert_eq!(text(&Buffer(&mut b), Owner::Kernel), Err(Refused::Checksum));
}

/// Text that doesn't fit is cut, and every length up to the end is whole.
#[test]
fn a_record_never_grows_past_its_pages() {
    for owner in OWNERS {
        let most = owner.capacity();
        for len in (0..20).chain(most - 12..most + 12) {
            let mut b = region(0xee);
            let mut w = Writer::begin(Buffer(&mut b), owner, 0);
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
    let mut w = Writer::begin(Buffer(&mut b), Owner::Kernel, 0);
    for l in ["a\x1b[2Jb\r", "gr\u{fc}n", "", "one\ntwo", &long, "after"] {
        assert!(w.line(&[l]));
    }
    w.commit();
    let (_, lines) = text(&Buffer(&mut b), Owner::Kernel).unwrap();
    let want = ["a?[2Jb?", "gr??n", "", "one", "two", &long[1..], "after"];
    assert_eq!(lines, want);
}

/// Any octet of a whole record that changes makes it no record. One past the
/// text changes nothing.
#[test]
fn every_changed_octet_is_refused_or_harmless() {
    for owner in OWNERS {
        let mut b = region(0);
        write_report(Buffer(&mut b), owner, 1);
        let end = HEADER + read(&Buffer(&mut b), owner).unwrap().len();
        for at in 0..end + 64 {
            for flip in [1, 0x20, 0x80, 0xff] {
                b[owner.offset() + at] ^= flip;
                match text(&Buffer(&mut b), owner) {
                    Err(_) => assert!(at < end, "{at}"),
                    Ok(t) => assert!(at >= end && t == (1, report()), "{at}"),
                }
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

/// Memory that keeps every store, in order.
struct Recorded<'a> {
    now: &'a mut [u8],
    stores: &'a mut Vec<(usize, u64)>,
}

impl Memory for Recorded<'_> {
    fn load(&self, at: usize) -> u64 {
        u64::from_le_bytes(self.now[at..at + 8].try_into().unwrap())
    }

    fn store(&mut self, at: usize, word: u64) {
        assert!(at.is_multiple_of(8));
        self.now[at..at + 8].copy_from_slice(&word.to_le_bytes());
        self.stores.push((at, word));
    }

    fn order(&mut self) {}
}

/// The machine stops at any moment: after each store, and for a store of
/// text after each of its octets. Then the message is there, or the whole
/// report, or nothing. What was there before is there until the first store.
#[test]
fn a_write_that_is_cut_off_gives_the_message_or_nothing() {
    let owner = Owner::Kernel;
    let mut old = region(0);
    let mut w = Writer::begin(Buffer(&mut old), owner, 0);
    for _ in 0..40 {
        w.line(&["what the boot before had to say"]);
    }
    w.commit();
    let was = text(&Buffer(&mut old), owner);
    assert!(was.is_ok());

    for start in [region(0), region(0xa5), old] {
        let (mut b, mut stores) = (start.clone(), Vec::new());
        let recorded = Recorded {
            now: &mut b,
            stores: &mut stores,
        };
        write_report(recorded, owner, 0);

        let before = text(&Buffer(&mut start.clone()), owner);
        let mut b = start;
        // Nothing, the message, the report: it never goes back.
        let mut stage = 0;
        for (n, (at, word)) in stores.iter().enumerate() {
            let octets = word.to_le_bytes();
            let is_text = *at >= owner.offset() + HEADER;
            for cut in if is_text { 0..=8 } else { 8..=8 } {
                b[*at..at + cut].copy_from_slice(&octets[..cut]);
                let now = match text(&Buffer(&mut b), owner) {
                    Err(_) => 0,
                    Ok((0, t)) if t == report()[..1] => 1,
                    Ok((0, t)) if t == report() => 2,
                    other => panic!("store {n}, octet {cut}: {other:?}, not {before:?}"),
                };
                assert!(now >= stage, "store {n}, octet {cut}: {stage}, then {now}");
                stage = now;
            }
        }
        assert_eq!(stage, 2);
    }
}

/// 100,000 records with up to 8 changes each, most of them in the header:
/// the reader says no, or gives lines that hold to their bounds.
#[test]
fn no_change_makes_the_reader_panic() {
    let mut r = Random(73);
    let (mut b, mut refused) = (region(0), 0);
    for n in 0..100_000 {
        let owner = OWNERS[n % 2];
        let mut w = Writer::begin(Buffer(&mut b), owner, n as u32);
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
