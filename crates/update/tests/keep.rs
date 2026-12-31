// SPDX-FileCopyrightText: 2026 Timothy Middelkoop
// SPDX-License-Identifier: MPL-2.0

//! Which system is on trial, and the one sector that keeps it: at a disk that has
//! what it should, that has something else, and that fails at each request.

use std::collections::BTreeMap;

use aspis_storage::disk::{BlockSession, Failed, Info, Opened, Serial};
use aspis_update::*;
use bootinfo::StartedSystem;

type Sector = [u8; SECTOR];

/// A disk and its driver, which says what each request comes to.
struct Disk {
    info: Info,
    buffer: Sector,
    sectors: BTreeMap<u64, Sector>,
    /// Every write that reached the disk.
    writes: Vec<(u64, Sector)>,
    /// The request that fails, counted from 0 over all of them, with why, and whether
    /// it is done all the same.
    fails: Option<(usize, Failed, bool)>,
    requests: usize,
    flushed: bool,
    /// The disk says that it wrote, and has this.
    keeps: Option<Sector>,
}

impl Disk {
    fn with(choice: Sector) -> Disk {
        Disk {
            info: Info {
                sectors: 1 << 26,
                max_sectors: 512,
                read_only: false,
                open: true,
            },
            buffer: [0; SECTOR],
            sectors: [(CHOICE, choice)].into(),
            writes: Vec::new(),
            fails: None,
            requests: 0,
            flushed: true,
            keeps: None,
        }
    }

    /// One request, and what it does unless it fails.
    fn ask<T>(&mut self, does: impl FnOnce(&mut Disk) -> T) -> Result<T, Failed> {
        let n = self.requests;
        self.requests += 1;
        match self.fails {
            Some((at, why, done)) if at == n => {
                if done {
                    does(self);
                }
                Err(why)
            }
            _ => Ok(does(self)),
        }
    }

    fn choice(&self) -> Sector {
        self.sectors[&CHOICE]
    }
}

impl BlockSession for Disk {
    fn begin(&mut self) {}
    fn connect(&mut self) -> Result<Opened, Failed> {
        self.ask(|d| Opened {
            info: d.info,
            buffer: 256 << 10,
        })
    }
    fn info(&mut self) -> Result<Info, Failed> {
        self.ask(|d| d.info)
    }
    fn read(&mut self, sector: u64, sectors: u32) -> Result<(), Failed> {
        assert_eq!((sector, sectors), (CHOICE, 1));
        self.ask(|d| d.buffer = d.choice())
    }
    fn write(&mut self, sector: u64, sectors: u32) -> Result<(), Failed> {
        assert_eq!(sectors, 1);
        self.ask(|d| {
            let new = d.keeps.unwrap_or(d.buffer);
            d.sectors.insert(sector, new);
            d.writes.push((sector, d.buffer));
            d.flushed = false;
        })
    }
    fn flush(&mut self) -> Result<(), Failed> {
        self.ask(|d| d.flushed = true)
    }
    fn serial(&mut self) -> Result<Option<Serial>, Failed> {
        panic!("nobody asks");
    }
    fn copy_out(&mut self, into: &mut [u8]) -> Result<(), Failed> {
        into.copy_from_slice(&self.buffer[..into.len()]);
        Ok(())
    }
    fn copy_in(&mut self, from: &[u8]) -> Result<(), Failed> {
        self.buffer[..from.len()].copy_from_slice(from);
        Ok(())
    }
}

/// [`keep`], and how often it waited.
fn kept(disk: &mut Disk, running: System) -> (Result<Kept, NotKept>, u32) {
    let mut pauses = 0;
    let r = keep(disk, running, || pauses += 1);
    (r, pauses)
}

const BOTH: [System; 2] = [System::A, System::B];

/// As `tools/card.py` of aspis-pi writes it on a card, and the bootloader read it on
/// 2026-12-30.
#[test]
fn the_text_is_the_bootloaders() {
    let text = "[all]\ntryboot_a_b=1\nboot_partition=2\n[tryboot]\nboot_partition=3\n";
    let a = System::A.text();
    assert_eq!(&a[..text.len()], text.as_bytes());
    assert!(a[text.len()..].iter().all(|&o| o == b'\n'));
    let b = System::B.text();
    let differ: Vec<_> = (0..SECTOR).filter(|&i| a[i] != b[i]).collect();
    assert_eq!(differ, [35, 62]);
    assert_eq!((b[35], b[62]), (b'3', b'2'));
}

/// Only a or b, and only if it was started for one time.
#[test]
fn who_is_on_trial() {
    let of = |partition, once| on_trial(Some(StartedSystem { partition, once }));
    assert_eq!(of(2, true), Ok(System::A));
    assert_eq!(of(3, true), Ok(System::B));
    assert_eq!(of(2, false), Err(NoTrial::Usual(System::A)));
    assert_eq!(of(3, false), Err(NoTrial::Usual(System::B)));
    // The recovery system, after a trial that couldn't start; and a computer's.
    for partition in [0, 1, 4, 62, u32::MAX] {
        for once in [false, true] {
            assert_eq!(of(partition, once), Err(NoTrial::Neither(partition)));
        }
    }
    assert_eq!(on_trial(None), Err(NoTrial::Unknown));
}

#[test]
fn it_writes_one_sector() {
    for system in BOTH {
        let mut disk = Disk::with(system.other().text());
        assert_eq!(kept(&mut disk, system), (Ok(Kept::Now), 0));
        assert_eq!(disk.writes, [(CHOICE, system.text())]);
        assert!(disk.flushed);
        // The next run finds it done.
        assert_eq!(kept(&mut disk, system), (Ok(Kept::Before), 0));
        assert_eq!(disk.writes.len(), 1);
    }
}

/// Any other octet, wherever it is, and nothing is written.
#[test]
fn another_text_stays() {
    let other = System::A.text();
    let mut wrong: Vec<Sector> = (0..SECTOR)
        .map(|i| {
            let mut text = other;
            text[i] ^= 1;
            text
        })
        .collect();
    wrong.extend([[0; SECTOR], [b'\n'; SECTOR]]);
    for text in wrong {
        let mut disk = Disk::with(text);
        assert_eq!(kept(&mut disk, System::B), (Err(NotKept::Unexpected), 0));
        assert!(disk.writes.is_empty() && disk.choice() == text);
    }
}

#[test]
fn a_disk_with_no_place_for_it() {
    let changes: [fn(&mut Info); 3] = [
        |i| i.read_only = true,
        |i| i.sectors = CHOICE,
        |i| i.open = false,
    ];
    let expected = [
        NotKept::NoPlace,
        NotKept::NoPlace,
        NotKept::Unread(Failed::Lost),
    ];
    for (change, why) in changes.into_iter().zip(expected) {
        let mut disk = Disk::with(System::A.text());
        change(&mut disk.info);
        assert_eq!(kept(&mut disk, System::B).0, Err(why));
        assert!(disk.writes.is_empty());
    }
    // The driver knows no store on it, so it lets nobody read, or nobody write.
    for at in [1, 3] {
        let mut disk = Disk::with(System::A.text());
        disk.fails = Some((at, Failed::OutOfRange, false));
        assert_eq!(kept(&mut disk, System::B), (Err(NotKept::NoPlace), 0));
        assert!(disk.writes.is_empty());
    }
}

/// Each request fails once, done or not: the next try makes it good, and it says
/// that it kept the system.
#[test]
fn a_failure_at_each_request() {
    let whys = [
        Failed::Lost,
        Failed::Late,
        Failed::Device { all: false },
        Failed::Device { all: true },
    ];
    // Opened, read, asked, written, flushed, and read back.
    for at in 0..6 {
        for why in whys {
            for done in [false, true] {
                let mut disk = Disk::with(System::A.text());
                disk.fails = Some((at, why, done));
                let what = format!("{at} {why:?} {done}");
                assert_eq!(kept(&mut disk, System::B), (Ok(Kept::Now), 1), "{what}");
                assert_eq!(disk.choice(), System::B.text(), "{what}");
                assert!(disk.flushed, "{what}");
                let right = |w: &(u64, Sector)| *w == (CHOICE, System::B.text());
                assert!(disk.writes.iter().all(right), "{what}");
            }
        }
    }
}

/// A disk that fails for good is given up, and one that lies about its write too.
#[test]
fn a_disk_that_does_not_do_it() {
    struct Dead(u32);
    impl BlockSession for Dead {
        fn begin(&mut self) {}
        fn connect(&mut self) -> Result<Opened, Failed> {
            self.0 += 1;
            Err(Failed::Late)
        }
        fn info(&mut self) -> Result<Info, Failed> {
            unreachable!()
        }
        fn read(&mut self, _: u64, _: u32) -> Result<(), Failed> {
            unreachable!()
        }
        fn write(&mut self, _: u64, _: u32) -> Result<(), Failed> {
            unreachable!()
        }
        fn flush(&mut self) -> Result<(), Failed> {
            unreachable!()
        }
        fn serial(&mut self) -> Result<Option<Serial>, Failed> {
            unreachable!()
        }
        fn copy_out(&mut self, _: &mut [u8]) -> Result<(), Failed> {
            unreachable!()
        }
        fn copy_in(&mut self, _: &[u8]) -> Result<(), Failed> {
            unreachable!()
        }
    }
    let mut dead = Dead(0);
    let r = keep(&mut dead, System::A, || {});
    assert_eq!((r, dead.0), (Err(NotKept::Unread(Failed::Late)), TRIES));

    let mut disk = Disk::with(System::A.text());
    disk.keeps = Some([0; SECTOR]);
    assert_eq!(kept(&mut disk, System::B), (Err(NotKept::NotAsWritten), 0));
    // The same, found by the next try.
    let mut disk = Disk::with(System::A.text());
    disk.keeps = Some([0; SECTOR]);
    disk.fails = Some((4, Failed::Late, false));
    assert_eq!(kept(&mut disk, System::B), (Err(NotKept::NotAsWritten), 1));
}
