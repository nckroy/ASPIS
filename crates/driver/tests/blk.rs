// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The disk driver's requests, against a disk that has a write cache, and
//! that goes silent, refuses, breaks the rules or loses its cache when a
//! test says so.

mod common;

use std::cell::RefCell;
use std::collections::{BTreeMap, VecDeque};
use std::rc::Rc;

use aspis_driver::Buffer;
use aspis_driver::blk::{
    BOOT, BUFFER, Disk, Ended, Error, FLUSH_MS, LONGEST_MS, PAGES, REQUEST_MS, SECTOR, SHAPE,
    STORE, feature, kind, status,
};
use aspis_gpt::{Guid, NewPartition};
use aspis_virtio::Fault;
use aspis_virtio::model::MEMORY;

use common::{Back, Bus, Model, Request, each};

type Sector = [u8; SECTOR];

/// What the disk does with a request.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Mood {
    /// It serves it at once.
    Serves,
    /// It serves it after this many milliseconds.
    After(u64),
    /// It serves it, and never says so.
    ServesInSilence,
    /// It does nothing.
    Silent,
    /// It answers with this status, and did nothing.
    Says(u8),
    /// It serves it, but says that it wrote no octet.
    Short,
    /// It says that it finished a request that isn't out.
    Breaks,
}

/// A disk: what it keeps, and what is only in its cache.
struct Inner {
    sectors: u64,
    kept: BTreeMap<u64, Sector>,
    cache: BTreeMap<u64, Sector>,
    serial: Vec<u8>,
    size_max: u32,
    /// What it does with the next requests, one each. After those it serves.
    moods: VecDeque<Mood>,
    held: Vec<(Request, u64)>,
    /// Whether a reset keeps the cache.
    keeps_cache: bool,
    /// The kinds of the requests that it was sent.
    seen: Vec<u32>,
}

#[derive(Clone)]
struct Drive(Rc<RefCell<Inner>>);

const SECTORS: u64 = 2_048;

impl Drive {
    fn new() -> Drive {
        Drive(Rc::new(RefCell::new(Inner {
            sectors: SECTORS,
            kept: BTreeMap::new(),
            cache: BTreeMap::new(),
            serial: b"scratch-1".to_vec(),
            size_max: 1 << 20,
            moods: VecDeque::new(),
            held: Vec::new(),
            keeps_cache: false,
            seen: Vec::new(),
        })))
    }

    fn with<R>(&self, f: impl FnOnce(&mut Inner) -> R) -> R {
        f(&mut self.0.borrow_mut())
    }

    /// What it does with the next requests.
    fn then(&self, moods: &[Mood]) {
        self.with(|d| d.moods.extend(moods));
    }

    /// The kinds of the requests since the last look.
    fn seen(&self) -> Vec<u32> {
        self.with(|d| std::mem::take(&mut d.seen))
    }

    fn kept(&self, sector: u64) -> Sector {
        self.with(|d| d.kept.get(&sector).copied().unwrap_or([0; SECTOR]))
    }
}

impl Inner {
    fn sector(&self, n: u64) -> Sector {
        let there = self.cache.get(&n).or_else(|| self.kept.get(&n));
        there.copied().unwrap_or([0; SECTOR])
    }

    /// Does the request. Its status, and how many octets it wrote.
    fn serve(&mut self, bus: &mut Bus<'_>, r: &Request) -> (u8, u32) {
        let (kind, sector) = header(bus, r);
        let data = r.parts[1..r.parts.len() - 1].iter();
        let mut wrote = 0;
        for &(at, octets, writable) in data {
            assert_eq!(writable, kind != kind::OUT, "the data's direction");
            if kind == kind::GET_ID {
                let mut id = self.serial.clone();
                id.resize(octets, 0);
                bus.store(at, &id);
                wrote += octets;
                continue;
            }
            assert!(octets <= self.size_max as usize);
            assert!(octets.is_multiple_of(SECTOR));
            let count = (octets / SECTOR) as u64;
            assert!(sector + count <= self.sectors, "past the disk");
            for n in 0..count {
                let at = at + n as usize * SECTOR;
                if kind == kind::OUT {
                    let new = bus.load(at, SECTOR).try_into().unwrap();
                    self.cache.insert(sector + n, new);
                } else {
                    bus.store(at, &self.sector(sector + n));
                    wrote += SECTOR;
                }
            }
        }
        match kind {
            kind::IN | kind::OUT | kind::GET_ID => {}
            kind::FLUSH => self.kept.append(&mut self.cache),
            _ => panic!("a request of kind {kind}"),
        }
        (status::OK, wrote as u32 + 1)
    }

    fn finish(&mut self, bus: &mut Bus<'_>, r: &Request, (said, octets): (u8, u32)) {
        let &(at, 1, true) = r.parts.last().unwrap() else {
            panic!("no place for the status: {r:?}");
        };
        bus.store(at, &[said]);
        bus.finish(r, octets);
    }
}

/// A request's kind and sector.
fn header(bus: &Bus<'_>, r: &Request) -> (u32, u64) {
    let (at, 16, false) = r.parts[0] else {
        panic!("no header: {r:?}");
    };
    let h = bus.load(at, 16);
    assert_eq!(h[4..8], [0; 4], "the reserved octets");
    let kind = u32::from_le_bytes(h[..4].try_into().unwrap());
    (kind, u64::from_le_bytes(h[8..].try_into().unwrap()))
}

impl Back for Drive {
    fn configuration(&mut self) -> Vec<u8> {
        let d = self.0.borrow();
        let mut c = d.sectors.to_le_bytes().to_vec();
        c.extend(d.size_max.to_le_bytes());
        c
    }

    fn work(&mut self, bus: &mut Bus<'_>, now: u64) {
        let d = &mut *self.0.borrow_mut();
        while let Some(r) = bus.take(0) {
            d.seen.push(header(bus, &r).0);
            match d.moods.pop_front().unwrap_or(Mood::Serves) {
                Mood::Serves => {
                    let done = d.serve(bus, &r);
                    d.finish(bus, &r, done);
                }
                Mood::After(ms) => d.held.push((r, now + ms)),
                Mood::ServesInSilence => _ = d.serve(bus, &r),
                Mood::Silent => {}
                Mood::Says(s) => d.finish(bus, &r, (s, 1)),
                Mood::Short => {
                    let (said, _) = d.serve(bus, &r);
                    d.finish(bus, &r, (said, 0));
                }
                Mood::Breaks => {
                    let mut r = r;
                    r.misname();
                    bus.finish(&r, 1);
                }
            }
        }
        let due: Vec<_> = {
            let (due, later) = d.held.drain(..).partition(|(_, at)| *at <= now);
            d.held = later;
            due
        };
        for (r, _) in due {
            let done = d.serve(bus, &r);
            d.finish(bus, &r, done);
        }
    }

    fn reset(&mut self) {
        let d = &mut *self.0.borrow_mut();
        d.held.clear();
        if !d.keeps_cache {
            d.cache.clear();
        }
    }
}

/// The client's buffer, and what the driver did with it as a whole.
struct Shared {
    octets: Vec<u8>,
    /// Whether some client has it, as far as the driver knows.
    given: bool,
}

impl Buffer for Shared {
    fn take_back(&mut self) {
        self.given = false;
    }
    fn clear(&mut self) {
        assert!(!self.given, "cleared while a client has it");
        self.octets.fill(0);
    }
    fn read(&mut self, at: usize, to: &mut [u8]) {
        to.copy_from_slice(&self.octets[at..at + to.len()]);
    }
    fn write(&mut self, at: usize, from: &[u8]) {
        self.octets[at..at + from.len()].copy_from_slice(from);
    }
}

type Driver = Disk<Model<Drive, 1>, Shared>;

fn model(drive: &Drive) -> Model<Drive, 1> {
    Model::new(SHAPE, drive.clone(), feature::FLUSH | feature::SIZE_MAX)
}

fn start_with(model: Model<Drive, 1>) -> Result<Driver, Ended> {
    let buffer = Shared {
        octets: vec![0x55; BUFFER],
        given: false,
    };
    Disk::start(model, buffer)
}

fn start(drive: &Drive) -> Driver {
    let d = start_with(model(drive)).expect("it starts");
    drive.seen();
    d
}

/// The client of most tests.
const ME: u64 = 7;

fn opened(drive: &Drive) -> Driver {
    let mut d = start(drive);
    d.open(ME).expect("it opens");
    d
}

const SOME: Error = Error::DeviceFailed { all: false };
const ALL: Error = Error::DeviceFailed { all: true };

#[test]
fn the_memory_is_the_manifests() {
    assert_eq!(PAGES, 66);
    assert_eq!(SHAPE.parts.iter().sum::<u64>(), PAGES);
    assert!(MEMORY < PAGES as usize * 4096);
}

#[test]
fn it_reads_what_it_wrote() {
    let drive = Drive::new();
    let mut d = opened(&drive);
    assert!(d.buffer.octets.iter().all(|&o| o == 0));
    for (i, o) in d.buffer.octets.iter_mut().enumerate() {
        *o = (i / 7) as u8;
    }
    let written = d.buffer.octets.clone();
    // The whole buffer, and the last sectors of the disk.
    d.write(ME, SECTORS - 512, 512, 0).expect("a write");
    assert_eq!(drive.kept(SECTORS - 1), [0; SECTOR], "nothing flushed yet");
    d.flush(ME).expect("a flush");
    assert_eq!(drive.kept(SECTORS - 1), written[BUFFER - SECTOR..]);
    d.buffer.octets.fill(0);
    d.read(ME, SECTORS - 512, 512, 0).expect("a read");
    assert!(d.buffer.octets == written);
    // Two sectors to another place in the buffer, and no octet beside them.
    d.buffer.octets.fill(0xaa);
    d.read(ME, SECTORS - 510, 2, 5 * 512).expect("a read");
    let mut expected = vec![0xaa; BUFFER];
    expected[5 * 512..7 * 512].copy_from_slice(&written[2 * 512..4 * 512]);
    assert!(d.buffer.octets == expected);
    assert_eq!(
        drive.seen(),
        [kind::OUT, kind::FLUSH, kind::IN, kind::IN].to_vec()
    );
}

#[test]
fn what_is_out_of_range() {
    let drive = Drive::new();
    let mut d = opened(&drive);
    let refused = [
        (0, 0, 0),
        (0, 513, 0),
        (0, u32::MAX, 0),
        (SECTORS, 1, 0),
        (SECTORS - 1, 2, 0),
        (u64::MAX, 1, 0),
        (u64::MAX, 2, 0),
        (u64::MAX - 7, 8, 0),
        (0, 1, 1),
        (0, 1, 256),
        (0, 1, BUFFER as u32),
        (0, 2, BUFFER as u32 - 512),
        (0, 512, 512),
        (0, 1, u32::MAX),
        (0, 1, u32::MAX - 511),
    ];
    for (sector, sectors, offset) in refused {
        let what = format!("{sector} {sectors} {offset}");
        let r = d.read(ME, sector, sectors, offset);
        assert_eq!(r, Err(Error::OutOfRange), "{what}");
        let r = d.write(ME, sector, sectors, offset);
        assert_eq!(r, Err(Error::OutOfRange), "{what}");
    }
    assert!(drive.seen().is_empty(), "the disk saw a request");
    d.read(ME, SECTORS - 1, 1, BUFFER as u32 - 512)
        .expect("the last sector, in the buffer's last");
}

/// Where nothing translates, a request has one page.
#[test]
fn the_most_sectors() {
    let drive = Drive::new();
    let translated = opened(&drive).info(ME);
    assert_eq!((translated.max_sectors, translated.sectors), (512, SECTORS));
    let mut m = model(&drive);
    m.translated = false;
    let mut d = start_with(m).expect("it starts");
    d.open(ME).expect("it opens");
    assert_eq!(d.info(ME).max_sectors, 8);
    assert_eq!(d.read(ME, 0, 9, 0), Err(Error::OutOfRange));
    d.read(ME, 0, 8, BUFFER as u32 - 4096).expect("a page");

    // A disk with a shorter request says so.
    drive.with(|d| d.size_max = 3 * 512 + 511);
    assert_eq!(start(&drive).info(ME).max_sectors, 3);
    drive.with(|d| d.size_max = 511);
    let e = start_with(model(&drive)).err();
    assert_eq!(e, Some(Ended::Fault(Fault::Configuration)));
    let d = start_with(Model::new(SHAPE, drive, feature::FLUSH)).expect("it starts");
    assert_eq!(d.info(ME).max_sectors, 512);
}

#[test]
fn a_disk_that_cant_be_written() {
    let drive = Drive::new();
    assert!(!start(&drive).info(ME).read_only);
    // It is read-only, or it can't flush.
    for offers in [feature::FLUSH | feature::READ_ONLY, 0] {
        let m = Model::new(SHAPE, drive.clone(), offers);
        let mut d = start_with(m).expect("it starts");
        d.open(ME).expect("it opens");
        drive.seen();
        assert!(d.info(ME).read_only);
        assert_eq!(d.write(ME, 0, 1, 0), Err(Error::ReadOnly));
        // Nothing waits to be flushed.
        d.flush(ME).expect("a flush of nothing");
        assert!(drive.seen().is_empty());
        d.read(ME, 0, 1, 0).expect("a read");
        drive.seen();
    }
}

/// One that has it, and every one that doesn't.
#[test]
fn the_latest_open_has_the_disk() {
    let drive = Drive::new();
    let mut d = start(&drive);
    let not_open = Err(Error::NotOpen);
    assert!(!d.info(1).open);
    assert_eq!(d.read(1, 0, 1, 0), not_open);
    d.open(1).expect("it opens");
    assert!(d.info(1).open && !d.info(2).open);
    d.buffer.octets.fill(0x11);
    d.buffer.given = true;
    d.write(1, 3, 1, 0).expect("a write");
    drive.seen();

    d.open(2).expect("it opens");
    assert!(!d.info(1).open && d.info(2).open);
    assert_eq!(d.read(1, 0, 1, 0), not_open);
    assert_eq!(d.write(1, 0, 1, 0), not_open);
    assert_eq!(d.flush(1), not_open);
    // Nothing of the last client is left for the next one.
    assert!(d.buffer.octets.iter().all(|&o| o == 0));
    assert!(d.device.memory().iter().all(|&o| o == 0));
    assert!(drive.seen().is_empty());
    // The disk was reset, and nothing was flushed.
    d.read(2, 3, 1, 0).expect("a read");
    assert_eq!(d.buffer.octets[..512], [0; 512]);
    d.open(1).expect("it opens");
    assert_eq!(d.read(2, 0, 1, 0), not_open);
}

/// A read that is too late, with nothing written since the flush, leaves
/// nothing in doubt.
#[test]
fn a_late_read_after_a_flush() {
    for mood in [Mood::Silent, Mood::Short, Mood::Breaks, Mood::Says(3)] {
        let drive = Drive::new();
        let mut d = opened(&drive);
        d.write(ME, 0, 1, 0).expect("a write");
        d.flush(ME).expect("a flush");
        let resets = d.device.resets;
        drive.then(&[mood]);
        assert_eq!(d.read(ME, 0, 1, 0), Err(SOME));
        assert_eq!(d.device.resets, resets + 1, "{mood:?}");
        d.write(ME, 1, 1, 0).expect("the next write");
        d.flush(ME).expect("the next flush");
        d.read(ME, 0, 1, 0).expect("the next read");
    }
}

/// With a write outstanding, the next write or flush says it, once, and
/// doesn't reach the disk.
#[test]
fn a_late_read_after_a_write() {
    for flushes in [false, true] {
        let drive = Drive::new();
        let mut d = opened(&drive);
        d.write(ME, 0, 1, 0).expect("a write");
        drive.then(&[Mood::Silent, Mood::Silent]);
        assert_eq!(d.read(ME, 0, 1, 0), Err(SOME));
        // Not by a read, however many there are.
        assert_eq!(d.read(ME, 0, 1, 0), Err(SOME));
        d.read(ME, 0, 1, 0).expect("a read");
        drive.seen();
        let next = if flushes {
            d.flush(ME)
        } else {
            d.write(ME, 1, 1, 0)
        };
        assert_eq!(next, Err(ALL));
        assert!(drive.seen().is_empty(), "it reached the disk");
        d.write(ME, 1, 1, 0).expect("the write after it");
        d.flush(ME).expect("the flush after it");
    }
}

/// `open` starts with a clean count, whichever flag was set.
#[test]
fn an_open_clears_what_was_in_doubt() {
    for reads in [false, true] {
        let drive = Drive::new();
        let mut d = opened(&drive);
        d.write(ME, 0, 1, 0).expect("a write");
        if reads {
            drive.then(&[Mood::Silent]);
            assert_eq!(d.read(ME, 0, 1, 0), Err(SOME));
        }
        d.open(ME).expect("it opens again");
        // Not dirty: a reset leaves no doubt.
        drive.then(&[Mood::Silent]);
        assert_eq!(d.read(ME, 0, 1, 0), Err(SOME));
        d.write(ME, 1, 1, 0).expect("a write");
        d.flush(ME).expect("a flush");
    }
}

#[test]
fn a_write_that_fails() {
    // The disk refuses it: only its own sectors are unknown.
    let drive = Drive::new();
    let mut d = opened(&drive);
    let resets = d.device.resets;
    d.write(ME, 0, 1, 0).expect("a write");
    drive.then(&[
        Mood::Says(status::FAILED),
        Mood::Says(status::UNSUPPORTED),
        Mood::Says(status::FAILED),
    ]);
    assert_eq!(d.write(ME, 1, 1, 0), Err(SOME));
    assert_eq!(d.write(ME, 1, 1, 0), Err(SOME));
    assert_eq!(d.read(ME, 1, 1, 0), Err(SOME));
    assert_eq!(d.device.resets, resets, "a reset for a refusal");
    // Earlier writes still wait for a flush.
    drive.then(&[Mood::Silent]);
    assert_eq!(d.read(ME, 1, 1, 0), Err(SOME));
    assert_eq!(d.flush(ME), Err(ALL));

    // It needed a reset: all of them are in doubt, told once.
    d.write(ME, 0, 1, 0).expect("a write");
    drive.then(&[Mood::Silent]);
    assert_eq!(d.write(ME, 1, 1, 0), Err(ALL));
    d.flush(ME).expect("a flush");
    assert_eq!(drive.kept(0), [0; SECTOR]);
}

#[test]
fn a_flush_that_fails() {
    for mood in [Mood::Says(status::FAILED), Mood::Silent, Mood::Breaks] {
        let drive = Drive::new();
        let mut d = opened(&drive);
        d.write(ME, 0, 1, 0).expect("a write");
        drive.then(&[mood]);
        assert_eq!(d.flush(ME), Err(ALL), "{mood:?}");
        d.flush(ME).expect("told once");
        // The disk is clean, so a late read leaves no doubt.
        drive.then(&[Mood::Silent]);
        assert_eq!(d.read(ME, 0, 1, 0), Err(SOME));
        d.flush(ME).expect("a flush");
    }
}

/// How long each request may take, and that an answer that is there when the
/// time is over counts.
#[test]
fn the_limits_of_time() {
    let drive = Drive::new();
    let mut d = opened(&drive);
    let took = |d: &mut Driver, f: &dyn Fn(&mut Driver) -> Result<(), Error>| {
        let before = d.device.now();
        (f(d), d.device.now() - before)
    };
    let read = |d: &mut Driver| d.read(ME, 0, 1, 0);
    let flush = |d: &mut Driver| d.flush(ME);
    drive.then(&[Mood::After(REQUEST_MS), Mood::After(FLUSH_MS)]);
    assert_eq!(took(&mut d, &read), (Ok(()), REQUEST_MS));
    assert_eq!(took(&mut d, &flush), (Ok(()), FLUSH_MS));
    drive.then(&[Mood::Silent, Mood::Silent]);
    assert_eq!(took(&mut d, &read), (Err(SOME), REQUEST_MS));
    assert_eq!(took(&mut d, &flush), (Err(ALL), FLUSH_MS));
    // The clock jumps while the driver doesn't run, and the disk is done.
    d.device.ring(|r| r.reset_looks = 900);
    drive.then(&[Mood::Silent]);
    let (r, ms) = took(&mut d, &flush);
    assert_eq!(r, Err(ALL));
    assert!((FLUSH_MS + 899..=LONGEST_MS).contains(&ms), "{ms} ms");
}

/// Interrupts that come for nothing, such as another device's, take none of
/// the time that a request has, and they don't keep the core busy.
#[test]
fn interrupts_for_nothing() {
    for wakes in [0, 1, 7, 499] {
        let drive = Drive::new();
        let mut d = opened(&drive);
        d.device.wakes = Some(wakes);
        let took = |d: &mut Driver, f: &dyn Fn(&mut Driver) -> Result<(), Error>| {
            let before = (d.device.now(), d.device.waits);
            let r = f(d);
            let (ms, waits) = (d.device.now() - before.0, d.device.waits - before.1);
            assert!(u64::from(waits) <= ms + 1, "{waits} waits in {ms} ms");
            (r, ms)
        };
        let read = |d: &mut Driver| d.read(ME, 0, 1, 0);
        let write = |d: &mut Driver| d.write(ME, 0, 1, 0);
        let flush = |d: &mut Driver| d.flush(ME);
        // It is slow, and in time.
        drive.then(&[Mood::After(REQUEST_MS - 600), Mood::After(FLUSH_MS - 600)]);
        for (f, limit) in [
            (&write as &dyn Fn(&mut Driver) -> _, REQUEST_MS),
            (&flush, FLUSH_MS),
        ] {
            let (r, ms) = took(&mut d, f);
            assert_eq!(r, Ok(()), "a wake after {wakes} ms");
            assert!((limit - 600..limit).contains(&ms), "{ms} ms");
        }
        assert_eq!((d.device.resets, d.device.lines.len()), (2, 0));
        // The limit holds all the same.
        drive.then(&[Mood::Silent]);
        let (r, ms) = took(&mut d, &read);
        assert_eq!(r, Err(SOME));
        assert!((REQUEST_MS..REQUEST_MS + 2).contains(&ms), "{ms} ms");
    }
}

/// A clock that stands still ends no request that the disk answers, and a
/// disk that doesn't answer is still given up.
#[test]
fn a_clock_that_stands_still() {
    let drive = Drive::new();
    let mut d = opened(&drive);
    d.device.stopped = true;
    assert_eq!(d.read(ME, 0, 1, 0), Ok(()));
    drive.then(&[Mood::Silent]);
    let before = d.device.waits;
    assert_eq!(d.read(ME, 0, 1, 0), Err(SOME));
    assert!((100..5_000).contains(&(d.device.waits - before)));
}

/// A disk that doesn't come back, or as another one, ends the driver.
#[test]
fn a_disk_that_is_gone() {
    let drive = Drive::new();
    let mut d = opened(&drive);
    d.device.ring(|r| r.reset_looks = u32::MAX);
    drive.then(&[Mood::Silent]);
    let gone = Ended::Fault(Fault::Reset);
    assert_eq!(d.read(ME, 0, 1, 0), Err(Error::Ended(gone)));
    assert_eq!(d.open(ME), Err(gone));
    assert!(!d.info(ME).open);

    for size in [SECTORS - 1, SECTORS + 1] {
        let drive = Drive::new();
        let mut d = opened(&drive);
        drive.with(|d| d.sectors = size);
        // Until its next reset the driver goes by what it knows.
        d.read(ME, 0, 1, 0).expect("a read");
        drive.then(&[Mood::Silent]);
        let changed = Err(Error::Ended(Ended::Changed));
        assert_eq!(d.read(ME, 0, 1, 0), changed);
    }
    let m = model(&drive);
    m.ring(|r| r.reset_looks = u32::MAX);
    assert_eq!(start_with(m).err(), Some(gone));
}

#[test]
fn a_disk_that_needs_a_reset() {
    let drive = Drive::new();
    let mut d = opened(&drive);
    drive.then(&[Mood::Silent]);
    // The status register says so, once.
    let before = d.device.now();
    let force = [5 | 1 << 3, 0, 0x14, 0, 0x4f, 0, 0, 0];
    d.device.ring(|r| {
        r.changes = Box::leak(Box::new(force));
        r.change();
    });
    assert_eq!(d.read(ME, 0, 1, 0), Err(SOME));
    assert_eq!(d.device.now(), before, "it waited");
    d.read(ME, 0, 1, 0).expect("the next one");
}

#[test]
fn the_serial_number() {
    let number = |d: &mut Driver| {
        let s = d.serial().expect("an answer");
        s.map(|s| s.as_bytes().to_vec())
    };
    let drive = Drive::new();
    let mut d = start_with(model(&drive)).expect("it starts");
    assert_eq!(drive.seen(), [kind::GET_ID]);
    // Whoever asks, and with no `open`. The disk isn't asked again.
    drive.with(|d| d.serial = b"another".to_vec());
    assert_eq!(number(&mut d).as_deref(), Some(&b"scratch-1"[..]));
    d.open(ME).expect("it opens");
    assert_eq!(number(&mut d).as_deref(), Some(&b"scratch-1"[..]));
    assert!(drive.seen().is_empty());

    // All 20 octets, none, and a disk that has no such request.
    let long = b"0123456789abcdefghij";
    drive.with(|d| d.serial = long.to_vec());
    assert_eq!(number(&mut start(&drive)).as_deref(), Some(&long[..]));
    drive.with(|d| d.serial.clear());
    assert_eq!(number(&mut start(&drive)), None);
    drive.then(&[Mood::Says(status::UNSUPPORTED)]);
    let mut d = start(&drive);
    drive.with(|d| d.serial = long.to_vec());
    assert_eq!(number(&mut d), None, "the same answer for the whole run");
}

/// A disk that doesn't answer the request for its serial number is used all
/// the same, and asked again.
#[test]
fn a_disk_silent_about_its_serial_number() {
    let drive = Drive::new();
    drive.then(&[Mood::Silent, Mood::Silent, Mood::Says(status::FAILED)]);
    let mut d = start_with(model(&drive)).expect("it starts");
    assert_eq!(d.serial(), Err(SOME));
    assert_eq!(d.serial(), Err(SOME));
    assert_eq!(drive.seen().len(), 3, "each asks the disk");
    assert!(d.serial().expect("an answer").is_some());
    assert_eq!(d.device.lines.len(), 3, "{:?}", d.device.lines);

    // Its reset counts as a read's.
    drive.then(&[Mood::Silent, Mood::Serves, Mood::Silent]);
    let mut d = start_with(model(&drive)).expect("it starts");
    d.open(ME).expect("it opens");
    d.write(ME, 0, 1, 0).expect("a write");
    assert_eq!(d.serial(), Err(SOME));
    assert_eq!(d.flush(ME), Err(ALL));
    d.flush(ME).expect("a flush");
}

/// A disk that fails for good doesn't fill the log.
#[test]
fn it_logs_so_many_failures() {
    let drive = Drive::new();
    let mut d = opened(&drive);
    drive.then(&[Mood::Says(status::FAILED); 100]);
    for _ in 0..100 {
        assert_eq!(d.read(ME, 0, 1, 0), Err(SOME));
    }
    assert_eq!(d.device.lines.len(), 65);
    assert_eq!(d.device.lines[64], "logs no more failures");
}

/// What the storage server's adapter knows of its writes (C22): a small
/// model of it. It holds a write to be lost until a flush answers ok, and
/// opens the disk again whenever it isn't sure that it has it.
struct Client {
    who: u64,
    /// What it wrote since the last flush that answered ok, and what it
    /// knows to be durable.
    waiting: BTreeMap<u64, Sector>,
    durable: BTreeMap<u64, Sector>,
    /// How often it was told that writes may be lost.
    told: u32,
}

/// What a call came to.
enum Outcome {
    Said(Result<(), Error>),
    /// The driver ended before it answered.
    Unknown,
}

impl Client {
    /// Every write since the last flush may be lost.
    fn doubts(&mut self) {
        for sector in std::mem::take(&mut self.waiting).into_keys() {
            // Not even what was there before is sure.
            self.durable.remove(&sector);
        }
        self.told += 1;
    }

    fn wrote(&mut self, sector: u64, data: &[u8], outcome: &Outcome) {
        for (n, s) in (sector..).zip(data.as_chunks::<SECTOR>().0) {
            self.waiting.insert(n, *s);
        }
        match outcome {
            Outcome::Said(Ok(())) => {}
            // These sectors alone are unknown.
            Outcome::Said(Err(Error::DeviceFailed { all: false })) => {
                for n in (sector..).take(data.len() / SECTOR) {
                    self.waiting.remove(&n);
                    self.durable.remove(&n);
                }
            }
            _ => self.doubts(),
        }
    }

    fn flushed(&mut self, drive: &Drive, outcome: &Outcome) {
        match outcome {
            Outcome::Said(Ok(())) => {
                self.durable.append(&mut self.waiting);
                self.holds(drive);
            }
            _ => self.doubts(),
        }
    }

    /// What it takes for durable is on the disk. So a write that was lost
    /// was told before.
    fn holds(&self, drive: &Drive) {
        for (&n, s) in &self.durable {
            assert!(drive.kept(n) == *s, "sector {n} was lost without a word");
        }
    }

    /// What a read may give for a sector, if the client knows it.
    fn knows(&self, sector: u64) -> Option<&Sector> {
        self.waiting
            .get(&sector)
            .or_else(|| self.durable.get(&sector))
    }
}

/// One step of the client's, or the driver's end before it.
#[derive(Clone, Copy, Debug)]
enum Step {
    Read(u64, u32),
    Write(u64, u32, u8),
    Flush,
    Serial,
}

/// A run of the client's steps over a disk that misbehaves. Before step
/// `ends`, or in the middle of it, the driver ends and starts again.
fn adapter(drive: &Drive, steps: &[(Step, Mood)], ends: usize, middle: bool) -> Client {
    let mut c = Client {
        who: 1,
        waiting: BTreeMap::new(),
        durable: BTreeMap::new(),
        told: 0,
    };
    let mut d = start(drive);
    d.open(c.who).expect("it opens");
    for (n, &(step, mood)) in steps.iter().enumerate() {
        if n == ends && !middle {
            // The run is gone, and the session with it.
            d = start(drive);
        }
        if !d.info(c.who).open {
            c.doubts();
            c.who += 1;
            d.open(c.who).expect("it opens");
        }
        drive.then(&[mood]);
        let sure = |r| match n == ends && middle {
            true => Outcome::Unknown,
            false => Outcome::Said(r),
        };
        match step {
            Step::Read(at, count) => {
                let r = d.read(c.who, at, count, 0);
                if r.is_ok() {
                    for (n, s) in (at..at + u64::from(count)).zip(d.buffer.octets.chunks(SECTOR)) {
                        if let Some(known) = c.knows(n) {
                            // The driver has reset the disk, and says so at
                            // the next write or flush: until then a read
                            // may give what was there before.
                            let lost = s != known && c.waiting.contains_key(&n);
                            assert!(s == known || lost, "sector {n} of a read");
                        }
                    }
                }
                assert!(matches!(r, Ok(()) | Err(SOME)), "a read says {r:?}");
            }
            Step::Write(at, count, with) => {
                let data: Vec<u8> = (0..count as usize * SECTOR)
                    .map(|i| (i / SECTOR) as u8 ^ with)
                    .collect();
                d.buffer.octets[..data.len()].copy_from_slice(&data);
                let r = d.write(c.who, at, count, 0);
                c.wrote(at, &data, &sure(r));
            }
            Step::Flush => {
                let r = d.flush(c.who);
                if n == ends && middle {
                    c.doubts();
                } else {
                    c.flushed(drive, &sure(r));
                }
            }
            Step::Serial => {
                let r = d.serial();
                assert!(matches!(r, Ok(Some(_)) | Err(SOME)), "a serial says {r:?}");
            }
        }
        drive.with(|d| d.moods.clear());
        if n == ends && middle {
            d = start(drive);
        }
        c.holds(drive);
    }
    // At the end the disk behaves, and nothing stays in doubt for good: at
    // most one more answer says so.
    if !d.info(c.who).open {
        c.doubts();
        c.who += 1;
        d.open(c.who).expect("it opens");
    }
    if let Err(e) = d.flush(c.who) {
        assert_eq!(e, ALL);
        c.doubts();
        d.flush(c.who).expect("told once");
    }
    c.flushed(drive, &Outcome::Said(Ok(())));
    c
}

/// A lost write is always told, by a write, by a flush, or by the session's
/// end, and never by a read. The driver ends at every step, before it and
/// in the middle of it.
#[test]
fn the_storage_adapter() {
    const STEPS: usize = 12;
    each(300, |rng| {
        let good = rng.once_in(4);
        let keeps_cache = rng.once_in(4);
        let steps: Vec<_> = (0..STEPS)
            .map(|_| {
                let (at, count) = (rng.below(6), 1 + rng.below(3) as u32);
                let step = match rng.below(10) {
                    0..3 => Step::Read(at, count),
                    3..7 => Step::Write(at, count, rng.next() as u8),
                    7..9 => Step::Flush,
                    _ => Step::Serial,
                };
                let mood = match rng.below(12) {
                    _ if good => Mood::Serves,
                    0 => Mood::Silent,
                    1 => Mood::ServesInSilence,
                    2 => Mood::Says(status::FAILED),
                    3 => Mood::Short,
                    4 => Mood::After(rng.below(2 * FLUSH_MS)),
                    _ => Mood::Serves,
                };
                (step, mood)
            })
            .collect();
        for ends in 0..=STEPS {
            for middle in [false, true] {
                let drive = Drive::new();
                drive.with(|d| d.keeps_cache = keeps_cache);
                let c = adapter(&drive, &steps, ends, middle);
                if good && ends == STEPS {
                    assert_eq!(c.told, 0, "a disk that works leaves no doubt");
                }
            }
        }
    });
}

// A disk with two places (ADR 0111).

/// The table's sectors at the disk's start, and at its end.
const FRONT: u64 = aspis_gpt::FRONT_SECTORS as u64;
const BACK: u64 = SECTORS - aspis_gpt::BACK_SECTORS as u64;
/// Where the store is on it, first and last.
const STORE_AT: (u64, u64) = (1_000, 1_899);

/// Writes a table with these partitions, each first and last, all of them stores but
/// the first one.
fn partition(drive: &Drive, places: &[(u64, u64)]) {
    let parts: Vec<_> = (1..)
        .zip(places)
        .map(|(n, &(first, last))| NewPartition {
            kind: match n {
                1 => Guid::EFI_SYSTEM,
                _ => Guid::ASPIS_STORE,
            },
            unique: Guid::new(n),
            first,
            last,
            attributes: 0,
            name: "p",
        })
        .collect();
    let mut front = [0; aspis_gpt::FRONT_SECTORS * SECTOR];
    let mut back = [0; aspis_gpt::BACK_SECTORS * SECTOR];
    aspis_gpt::write(SECTORS, Guid::new(9), &parts, &mut front, &mut back).expect("a table");
    put(drive, 0, &front);
    put(drive, BACK, &back);
}

fn put(drive: &Drive, first: u64, octets: &[u8]) {
    let sectors = (first..).zip(octets.as_chunks::<SECTOR>().0);
    drive.with(|d| d.kept.extend(sectors.map(|(n, s)| (n, *s))));
}

/// Changes a sector that has a header, and makes its checksum right again.
fn reseal(drive: &Drive, sector: u64, change: impl FnOnce(&mut Sector)) {
    let mut header = drive.kept(sector);
    change(&mut header);
    header[16..20].fill(0);
    let sum = aspis_gpt::crc32(&header[..92]);
    header[16..20].copy_from_slice(&sum.to_le_bytes());
    put(drive, sector, &header);
}

fn usual() -> Drive {
    let drive = Drive::new();
    partition(&drive, &[(40, 99), STORE_AT]);
    drive
}

fn start_shared(drive: &Drive) -> Result<Driver, Ended> {
    let [store, boot] = [0x55, 0x66].map(|o| Shared {
        octets: vec![o; BUFFER],
        given: false,
    });
    Disk::start_shared(model(drive), store, boot)
}

/// The client of each role, and the driver with a turn for it.
const CLIENTS: [(u32, u64); 2] = [(STORE, 11), (BOOT, 22)];

fn turn(d: &mut Driver, role: u32) -> &mut Driver {
    assert!(d.turn_to(Some(role)));
    d
}

fn both_open(drive: &Drive) -> Driver {
    let mut d = start_shared(drive).expect("it starts");
    for (role, who) in CLIENTS {
        turn(&mut d, role).open(who).expect("it opens");
    }
    drive.seen();
    d
}

/// The first and the last sectors of each area, and what is beside them.
#[test]
fn each_has_its_area() {
    let drive = usual();
    let mut d = both_open(&drive);
    let (first, last) = STORE_AT;
    let end = SECTORS - 1;
    for (role, who, reads, not, writes, not_written) in [
        (
            STORE,
            11,
            &[
                (0, 1),
                (0, 512),
                (FRONT, 1),
                (first, 1),
                (last, 2),
                (end, 1),
            ][..],
            &[(end, 2), (SECTORS, 1)][..],
            &[(first, 1), (first, 512), (last, 1), (last - 1, 2)][..],
            &[
                (0, 1),
                (1, 1),
                (FRONT, 1),
                (first - 1, 1),
                (first - 1, 2),
                (last, 2),
                (last + 1, 1),
                (end, 1),
            ][..],
        ),
        (
            BOOT,
            22,
            &[(0, 1), (0, 512), (first - 1, 1), (BACK, 33), (end, 1)][..],
            &[
                (first - 1, 2),
                (first, 1),
                (last, 1),
                (last + 1, 1),
                (BACK - 1, 1),
                (BACK - 1, 2),
                (end, 2),
            ][..],
            &[(FRONT, 1), (FRONT, 512), (first - 1, 1), (first - 2, 2)][..],
            &[
                (0, 1),
                (1, 1),
                (FRONT - 1, 1),
                (FRONT - 1, 2),
                (first - 1, 2),
                (first, 1),
                (last + 1, 1),
                (BACK, 1),
                (end, 1),
            ][..],
        ),
    ] {
        let d = turn(&mut d, role);
        assert_eq!(d.info(who).sectors, SECTORS, "the whole disk's");
        for &(sector, count) in not {
            let r = d.read(who, sector, count, 0);
            assert_eq!(r, Err(Error::OutOfRange), "{role} reads {sector}, {count}");
        }
        for &(sector, count) in not_written {
            let r = d.write(who, sector, count, 0);
            assert_eq!(r, Err(Error::OutOfRange), "{role} writes {sector}, {count}");
        }
        assert!(drive.seen().is_empty(), "the disk saw a request");
        for &(sector, count) in reads {
            let r = d.read(who, sector, count, 0);
            assert_eq!(r, Ok(()), "{role} reads {sector}, {count}");
        }
        for &(sector, count) in writes {
            let r = d.write(who, sector, count, 0);
            assert_eq!(r, Ok(()), "{role} writes {sector}, {count}");
        }
        drive.seen();
    }
}

/// Each role has its place, any other none, and a disk with one place asks for none.
#[test]
fn a_role_without_a_place() {
    let drive = usual();
    let mut d = both_open(&drive);
    for role in [None, Some(0), Some(3), Some(u32::MAX)] {
        assert!(!d.turn_to(role), "{role:?}");
    }
    for (role, who) in CLIENTS {
        for (_, other) in CLIENTS {
            assert_eq!(turn(&mut d, role).info(other).open, who == other);
        }
    }
    // The other's session has nothing here.
    assert_eq!(d.read(11, 0, 1, 0), Err(Error::NotOpen));

    let mut d = opened(&drive);
    for role in [None, Some(STORE), Some(BOOT), Some(3)] {
        assert!(d.turn_to(role) && d.info(ME).open, "{role:?}");
        d.write(ME, 0, 1, 0).expect("the whole disk");
        d.write(ME, STORE_AT.0 - 1, 2, 0).expect("the whole disk");
    }
}

/// An `open` ends nothing of the other client's: not its session, nor its buffer, nor
/// what it wrote and didn't flush.
#[test]
fn an_open_leaves_the_other_client_alone() {
    for [(role, who), (other, later)] in [CLIENTS, [CLIENTS[1], CLIENTS[0]]] {
        let drive = usual();
        let mut d = start_shared(&drive).expect("it starts");
        let started = d.device.resets;
        let at = if role == STORE { STORE_AT.0 } else { FRONT };
        turn(&mut d, role).open(who).expect("it opens");
        assert_eq!(d.device.resets, started + 1, "the first one");
        d.its_buffer().octets.fill(0x77);
        d.its_buffer().given = true;
        d.write(who, at, 1, 0).expect("a write");

        // It comes, and comes again, as after its end.
        for later in [later, later + 1] {
            let d = turn(&mut d, other);
            d.its_buffer().octets.fill(0x88);
            d.open(later).expect("it opens");
            assert!(d.info(later).open);
            assert!(d.its_buffer().octets.iter().all(|&o| o == 0));
        }
        assert!(!d.info(later).open);
        assert_eq!(d.device.resets, started + 1, "{role}");
        let d = turn(&mut d, role);
        assert!(d.info(who).open && d.its_buffer().given);
        assert!(d.its_buffer().octets.iter().all(|&o| o == 0x77));
        d.flush(who).expect("a flush");
        assert_eq!(drive.kept(at), [0x77; SECTOR]);

        // Its own next `open` doesn't cost the other one anything either.
        d.write(who, at, 1, 0).expect("a write");
        d.open(who + 1).expect("it opens");
        assert_eq!(d.device.resets, started + 1);
        assert!(turn(d, other).info(later + 1).open);
    }
}

/// What one client asks when the disk fails.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Asks {
    Read,
    Write,
    Flush,
    Serial,
}

/// A failure that may have lost what the other client wrote is told to that one too:
/// once, by its next write or flush, and without a word to the disk.
#[test]
fn a_failure_is_told_to_both() {
    for [(role, who), (other, writer)] in [CLIENTS, [CLIENTS[1], CLIENTS[0]]] {
        for asks in [Asks::Read, Asks::Write, Asks::Flush, Asks::Serial] {
            for (mood, wrote, flushes) in [Mood::Silent, Mood::Says(status::FAILED)]
                .into_iter()
                .flat_map(|m| [(m, true, true), (m, true, false), (m, false, true)])
            {
                let what = format!("{role} {asks:?} {mood:?} {wrote} {flushes}");
                let drive = usual();
                if asks == Asks::Serial {
                    // So that it is asked for again.
                    let moods = [Mood::Serves; 34];
                    drive.then(&[Mood::Says(status::FAILED)]);
                    drive.then(&moods);
                }
                let mut d = both_open(&drive);
                let of = |role| if role == STORE { STORE_AT.0 } else { FRONT };
                turn(&mut d, other);
                if wrote {
                    d.write(writer, of(other), 1, 0).expect("a write");
                }
                turn(&mut d, role);
                drive.with(|d| d.moods.clear());
                drive.then(&[mood]);
                let reset = mood == Mood::Silent;
                let (r, expected) = match asks {
                    Asks::Read => (d.read(who, 0, 1, 0), SOME),
                    Asks::Serial => (d.serial().map(|_| ()), SOME),
                    Asks::Write => {
                        let r = d.write(who, of(role), 1, 0);
                        (r, Error::DeviceFailed { all: reset })
                    }
                    Asks::Flush => (d.flush(who), ALL),
                };
                assert_eq!(r, Err(expected), "{what}");
                // It heard all there is to hear.
                d.write(who, of(role), 1, 0).expect(&what);
                d.flush(who).expect(&what);

                let d = turn(&mut d, other);
                d.read(writer, 0, 1, 0).expect("a read says nothing");
                drive.seen();
                let next = |d: &mut Driver| match flushes {
                    true => d.flush(writer),
                    false => d.write(writer, of(other), 1, 0),
                };
                // A flush that fails is a failure of what it was to make durable.
                if wrote && (reset || asks == Asks::Flush) {
                    assert_eq!(next(d), Err(ALL), "{what}");
                    assert!(drive.seen().is_empty(), "{what}: it reached the disk");
                }
                next(d).expect(&what);
                d.flush(writer).expect(&what);
            }
        }
    }
}

/// A flush makes the other client's writes durable as well, and says so to its
/// caller alone.
#[test]
fn a_flush_is_its_callers() {
    let drive = usual();
    let mut d = both_open(&drive);
    turn(&mut d, STORE).write(11, 1_000, 1, 0).expect("a write");
    turn(&mut d, BOOT).write(22, FRONT, 1, 0).expect("a write");
    d.flush(22).expect("a flush");
    drive.then(&[Mood::Silent]);
    assert_eq!(d.read(22, 0, 1, 0), Err(SOME));
    d.write(22, FRONT, 1, 0)
        .expect("nothing of its is in doubt");
    assert_eq!(turn(&mut d, STORE).flush(11), Err(ALL));
    d.flush(11).expect("told once");
}

/// Without a store that is certain, nobody writes, and whoever has the store's role
/// reads all, to say what is wrong.
#[test]
fn a_disk_without_a_store() {
    let none = |change: &dyn Fn(&Drive)| {
        let drive = usual();
        change(&drive);
        let d = both_open(&drive);
        assert_eq!(d.device.lines.len(), 1, "{:?}", d.device.lines);
        assert!(d.device.lines[0].contains("no certain store"));
        (drive, d)
    };
    let changes: [&dyn Fn(&Drive); 4] = [
        &|drive| drive.with(|d| d.kept.clear()),
        &|drive| partition(drive, &[(40, 99)]),
        &|drive| partition(drive, &[(40, 99), (1_000, 1_100), (1_200, 1_300)]),
        &|drive| {
            [1, SECTORS - 1]
                .iter()
                .for_each(|&n| put(drive, n, &[0; SECTOR]))
        },
    ];
    for change in changes {
        let (drive, mut d) = none(change);
        for sector in [0, FRONT, 1_000, SECTORS - 1] {
            let d = turn(&mut d, STORE);
            assert_eq!(d.write(11, sector, 1, 0), Err(Error::OutOfRange));
            d.read(11, sector, 1, 0).expect("a read");
            let d = turn(d, BOOT);
            assert_eq!(d.write(22, sector, 1, 0), Err(Error::OutOfRange));
            assert_eq!(d.read(22, sector, 1, 0), Err(Error::OutOfRange));
        }
        assert!(!drive.seen().contains(&kind::OUT));
    }
}

/// The backup stands in for a first table that is wrong or can't be read. If the
/// disk doesn't say what is there, the driver doesn't start.
#[test]
fn a_table_that_cant_be_read() {
    let areas = |d: &mut Driver| {
        for (role, who) in CLIENTS {
            turn(d, role).open(who).expect("it opens");
        }
        d.write(22, FRONT - 1, 1, 0).expect_err("the table");
        d.write(22, FRONT, 1, 0).expect("the boot area");
        d.write(22, 999, 1, 0).expect("the boot area");
        d.write(22, 1_000, 1, 0).expect_err("the store");
        turn(d, STORE).write(11, 1_000, 1, 0).expect("the store");
    };
    let drive = usual();
    put(&drive, 1, &[0; SECTOR]);
    // Even if that says that a partition may be where the first table is.
    reseal(&drive, SECTORS - 1, |h| h[40] = 2);
    areas(&mut start_shared(&drive).expect("it starts"));

    // Its first request is for the serial number, and the second for sector 0.
    let bad = |mood| {
        let good = [Mood::Serves; 2];
        let drive = usual();
        drive.then(&good);
        drive.then(&[mood]);
        areas(&mut start_shared(&drive).expect("by the backup"));

        let drive = usual();
        drive.then(&[Mood::Serves, mood]);
        assert_eq!(start_shared(&drive).err(), Some(Ended::Table));
        // Wrong, and then unread: the store may be there.
        let drive = usual();
        put(&drive, 1, &[0; SECTOR]);
        drive.then(&good);
        drive.then(&[Mood::Serves, mood]);
        assert_eq!(start_shared(&drive).err(), Some(Ended::Table));
    };
    bad(Mood::Silent);
    bad(Mood::Says(status::FAILED));
}

/// What a client knows after the other one's requests: a flush of that one makes its
/// own writes durable too, and doesn't tell it.
fn learns(c: &mut Client, drive: &Drive) {
    for (&n, s) in &c.waiting {
        if drive.kept(n) == *s {
            c.durable.insert(n, *s);
        }
    }
    c.holds(drive);
}

/// The two of them at a disk that misbehaves, each of whom hears of every write of
/// its own that was lost. The driver ends before one of the steps.
#[test]
fn two_adapters() {
    const STEPS: usize = 24;
    each(3_000, |rng| {
        let drive = usual();
        let (good, ends) = (rng.once_in(4), rng.below(2 * STEPS as u64) as usize);
        drive.with(|d| d.keeps_cache = rng.once_in(4));
        let mut clients = [11, 22].map(|who| Client {
            who,
            waiting: BTreeMap::new(),
            durable: BTreeMap::new(),
            told: 0,
        });
        let mut d = start_shared(&drive).expect("it starts");
        for step in 0..=STEPS + 2 {
            if step == ends {
                d = start_shared(&drive).expect("it starts");
            }
            let last = step > STEPS;
            let i = if last {
                step - STEPS - 1
            } else {
                rng.below(2) as usize
            };
            let (c, role) = (&mut clients[i], CLIENTS[i].0);
            turn(&mut d, role);
            if !d.info(c.who).open || rng.once_in(16) {
                c.doubts();
                c.who += 100;
                d.open(c.who).expect("it opens");
            }
            let base = if role == STORE { STORE_AT.0 } else { FRONT };
            let (at, count) = (base + rng.below(6), 1 + rng.below(3) as u32);
            let mood = match rng.below(12) {
                _ if good || last => Mood::Serves,
                0 => Mood::Silent,
                1 => Mood::ServesInSilence,
                2 => Mood::Says(status::FAILED),
                3 => Mood::Short,
                4 => Mood::After(rng.below(2 * FLUSH_MS)),
                _ => Mood::Serves,
            };
            drive.then(&[mood]);
            match rng.below(10) {
                _ if last => {
                    // At most one more answer says that something is in doubt.
                    if d.flush(c.who).is_err() {
                        c.doubts();
                        d.flush(c.who).expect("told once");
                    }
                    c.flushed(&drive, &Outcome::Said(Ok(())));
                }
                0..3 => {
                    let r = d.read(c.who, at, count, 0);
                    assert!(matches!(r, Ok(()) | Err(SOME)), "a read says {r:?}");
                    for (n, s) in
                        (at..at + u64::from(count)).zip(d.its_buffer().octets.chunks(SECTOR))
                    {
                        let known = r.is_ok().then(|| c.knows(n)).flatten();
                        let lost = c.waiting.contains_key(&n);
                        assert!(known.is_none_or(|k| s == k || lost), "sector {n}");
                    }
                }
                3..7 => {
                    let data: Vec<u8> = (0..count as usize * SECTOR)
                        .map(|_| rng.next() as u8)
                        .collect();
                    d.its_buffer().octets[..data.len()].copy_from_slice(&data);
                    let r = d.write(c.who, at, count, 0);
                    c.wrote(at, &data, &Outcome::Said(r));
                }
                7..9 => {
                    let r = d.flush(c.who);
                    c.flushed(&drive, &Outcome::Said(r));
                }
                _ => assert!(d.serial().is_ok()),
            }
            drive.with(|d| d.moods.clear());
            for c in &mut clients {
                learns(c, &drive);
            }
        }
    });
}
