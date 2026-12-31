// SPDX-FileCopyrightText: 2026 Timothy Middelkoop
// SPDX-License-Identifier: MPL-2.0

//! An SD card behind `aspis.block`: what a client is told when the card fails,
//! goes or is changed. The card is the model of `aspis-sdcard`'s own tests.

#[allow(dead_code)]
#[path = "../../sdcard/tests/model/mod.rs"]
mod model;

use std::fmt;

use aspis_driver::Buffer;
use aspis_driver::blk::{BOOT, BUFFER, Disk, Ended, Error, LONGEST_MS, SECTOR, STORE};
use aspis_driver::sd::{Port, Sd};
use aspis_gpt::{Guid, NewPartition};
use aspis_sdcard::{Failed, Host};

use model::{Fault, Model, SECTORS};

struct Slot {
    model: Model,
    lines: Vec<String>,
}

impl Host for Slot {
    fn read(&mut self, at: u32) -> u32 {
        self.model.read(at)
    }
    fn write(&mut self, at: u32, value: u32) {
        self.model.write(at, value);
    }
    fn now_us(&mut self) -> u64 {
        self.model.now_us()
    }
    fn wait(&mut self, us: u64) {
        self.model.wait(us);
    }
}

impl Port for Slot {
    fn log(&mut self, line: fmt::Arguments<'_>) {
        self.lines.push(line.to_string());
    }
}

struct Shared(Vec<u8>);

impl Buffer for Shared {
    fn take_back(&mut self) {}
    fn clear(&mut self) {
        self.0.fill(0);
    }
    fn read(&mut self, at: usize, to: &mut [u8]) {
        to.copy_from_slice(&self.0[at..at + to.len()]);
    }
    fn write(&mut self, at: usize, from: &[u8]) {
        self.0[at..at + from.len()].copy_from_slice(from);
    }
}

type Driver = Disk<Sd<Slot>, Shared>;

const ME: u64 = 7;
const SOME: Error<Failed> = Error::DeviceFailed { all: false };
const ALL: Error<Failed> = Error::DeviceFailed { all: true };

fn start(model: Model) -> Result<Driver, Ended<Failed>> {
    let lines = Vec::new();
    Disk::start(Sd::new(Slot { model, lines }), Shared(vec![0x55; BUFFER]))
}

fn opened() -> Driver {
    let mut d = start(Model::new()).expect("it starts");
    d.open(ME).expect("it opens");
    d
}

fn card(d: &mut Driver) -> &mut Model {
    &mut d.device.port().model
}

#[test]
fn it_reads_what_it_wrote() {
    let mut d = opened();
    let i = d.info(ME);
    assert_eq!((i.sectors, i.max_sectors), (SECTORS, 512));
    assert!(i.open && !i.read_only);
    for (n, o) in d.buffer.0.iter_mut().enumerate() {
        *o = (n / 7) as u8;
    }
    let written = d.buffer.0.clone();
    // The whole buffer, and the last sectors of the card.
    d.write(ME, SECTORS - 512, 512, 0).expect("a write");
    d.flush(ME).expect("a flush");
    d.buffer.0.fill(0);
    d.read(ME, SECTORS - 512, 512, 0).expect("a read");
    assert!(d.buffer.0 == written);
    // Two sectors to another place, and no octet beside them.
    d.buffer.0.fill(0xaa);
    d.read(ME, SECTORS - 510, 2, 5 * 512).expect("a read");
    let mut expected = vec![0xaa; BUFFER];
    expected[5 * SECTOR..7 * SECTOR].copy_from_slice(&written[2 * SECTOR..4 * SECTOR]);
    assert!(d.buffer.0 == expected);
    assert!(d.device.port().lines.is_empty());
}

/// The maker, the name and the number, and the same after a start.
#[test]
fn the_serial_number() {
    let mut d = opened();
    for _ in 0..2 {
        let s = d.serial().unwrap().unwrap();
        assert_eq!(s.as_bytes(), b"1b474432533512345678");
        d.open(ME).unwrap();
    }
}

/// What is in doubt after a failure: a read's is said by the next write or flush,
/// once, and a write's at once.
#[test]
fn a_request_that_fails() {
    let mut d = opened();
    let fails = |d: &mut Driver, index| card(d).fault = Some((index, None, Fault::Silent));
    fails(&mut d, 17);
    assert_eq!(d.read(ME, 0, 1, 0), Err(SOME));
    d.write(ME, 0, 1, 0).expect("nothing was in doubt");
    fails(&mut d, 17);
    assert_eq!(d.read(ME, 0, 1, 0), Err(SOME));
    assert_eq!(d.flush(ME), Err(ALL));
    d.flush(ME).expect("told once");

    fails(&mut d, 24);
    assert_eq!(d.write(ME, 0, 1, 0), Err(ALL));
    // The card couldn't keep what it took.
    card(&mut d).fault = Some((13, None, Fault::State(1 << 21)));
    assert_eq!(d.write(ME, 0, 1, 0), Err(ALL));
    d.write(ME, 0, 1, 0).expect("a write");
    card(&mut d).fault = Some((13, None, Fault::NoAnswer));
    assert_eq!(d.flush(ME), Err(ALL));
    d.flush(ME).expect("a flush");
    assert_eq!(d.device.port().lines.len(), 5);
}

/// A card that is busy for good doesn't start again either, and ends the driver.
/// No call is longer than that, and the manifest reckons with it.
#[test]
fn the_longest_call() {
    let mut d = opened();
    card(&mut d).busy_us = u64::MAX / 2_000;
    let before = card(&mut d).now;
    let late = Error::Ended(Ended::Fault(Failed::Late));
    assert_eq!(d.write(ME, 0, 1, 0), Err(late));
    let ms = (card(&mut d).now - before) / 1_000_000;
    assert!(ms < LONGEST_MS, "{ms} ms");
}

/// A card that is taken out ends the driver, and so does another one in its
/// place, of the same size too. Nothing is written to that one.
#[test]
fn a_card_that_is_gone() {
    let gone = Error::Ended(Ended::Fault(Failed::NoCard));
    let mut d = opened();
    card(&mut d).present = false;
    assert_eq!(d.read(ME, 0, 1, 0), Err(gone));

    let mut d = opened();
    let m = card(&mut d);
    // The new one was never started, and knows nothing of its address.
    m.identity[12] ^= 1;
    m.fault = Some((24, None, Fault::NoAnswer));
    assert_eq!(d.write(ME, 0, 1, 0), Err(Error::Ended(Ended::Changed)));
    assert!(card(&mut d).kept.is_empty());

    let mut m = Model::new();
    m.present = false;
    assert_eq!(start(m).err(), Some(Ended::Fault(Failed::NoCard)));
}

#[test]
fn a_card_that_cant_be_written() {
    let mut m = Model::new();
    m.protected = true;
    let mut d = start(m).expect("it starts");
    d.open(ME).expect("it opens");
    assert!(d.info(ME).read_only);
    assert_eq!(d.write(ME, 0, 1, 0), Err(Error::ReadOnly));
    d.flush(ME).expect("a flush of nothing");
}

/// A card as a Raspberry Pi 4 starts from (ADR 0111): the systems are in front of the
/// store. A failure at one client's request leaves the other one's write in doubt.
#[test]
fn a_card_with_two_places() {
    const CHOICE: u64 = 4_099;
    const STORE_AT: (u64, u64) = (1_050_624, 34_605_055);
    let part = |kind, unique, first, last| NewPartition {
        kind,
        unique: Guid::new(unique),
        first,
        last,
        attributes: 0,
        name: "p",
    };
    let parts = [
        part(Guid::EFI_SYSTEM, 1, 2_048, 133_119),
        part(Guid::ASPIS_STORE, 2, STORE_AT.0, STORE_AT.1),
        part(Guid::EFI_SYSTEM, 3, 133_120, 591_871),
        part(Guid::EFI_SYSTEM, 4, 591_872, STORE_AT.0 - 1),
    ];
    let mut front = [0; aspis_gpt::FRONT_SECTORS * SECTOR];
    let mut back = [0; aspis_gpt::BACK_SECTORS * SECTOR];
    aspis_gpt::write(SECTORS, Guid::new(5), &parts, &mut front, &mut back).expect("a table");
    let mut model = Model::new();
    for (first, octets) in [(0, &front[..]), (SECTORS - 33, &back[..])] {
        let sectors = (first..).zip(octets.as_chunks::<SECTOR>().0);
        model.kept.extend(sectors.map(|(n, s)| (n, *s)));
    }
    let slot = Slot {
        model,
        lines: Vec::new(),
    };
    let [store, boot] = [(); 2].map(|()| Shared(vec![0x55; BUFFER]));
    let mut d = Disk::start_shared(Sd::new(slot), store, boot).expect("it starts");
    assert!(d.device.port().lines.is_empty());

    for (role, first, last) in [(STORE, STORE_AT.0, STORE_AT.1), (BOOT, 34, STORE_AT.0 - 1)] {
        assert!(d.turn_to(Some(role)));
        d.open(role.into()).expect("it opens");
        for (sector, r) in [
            (first - 1, Err(Error::OutOfRange)),
            (first, Ok(())),
            (last, Ok(())),
            (last + 1, Err(Error::OutOfRange)),
        ] {
            assert_eq!(d.write(role.into(), sector, 1, 0), r, "{role} {sector}");
        }
        d.flush(role.into()).expect("a flush");
    }
    assert_eq!(
        d.read(BOOT.into(), STORE_AT.0, 1, 0),
        Err(Error::OutOfRange)
    );

    d.turn_to(Some(STORE));
    d.write(STORE.into(), STORE_AT.0, 1, 0).expect("a write");
    d.turn_to(Some(BOOT));
    card(&mut d).fault = Some((24, None, Fault::Silent));
    assert_eq!(d.write(BOOT.into(), CHOICE, 1, 0), Err(ALL));
    d.write(BOOT.into(), CHOICE, 1, 0).expect("told once");
    d.turn_to(Some(STORE));
    assert_eq!(d.flush(STORE.into()), Err(ALL));
    d.flush(STORE.into()).expect("told once");
}
