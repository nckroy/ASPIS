// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The client of the scratch disk's driver. **It alone writes to a disk,**
//! and only to that one, which it knows by its serial number before it
//! writes anything.
//!
//! 1. The disk's facts, and what each session may do: the one that opened it
//!    last has it, and a grant with the reading group alone writes nothing.
//! 2. [`RUNS`] runs of sectors, written, flushed and read back, by seed; the
//!    last sector, and one past it.
//! 3. The driver is started again between a flush and a read.
//! 4. The driver ends while a read is in flight. QEMU slows the disk, so that
//!    the read takes some 8 s, and the root server stops the driver at once.
//!    The next run finds the disk's data as it was. What the disk writes
//!    meanwhile must reach nobody's memory: that is for `t-pages`.

use aspis_driver::{Process, now_ms, say, sleep_ms, stay};
use aspis_session::Binder;
use idl_rt::error::Outcome;
use idl_rt::error::RpcError;

use block::errors::Error;

use crate::disk::{BUFFER, Disk, Failed, SECTOR, until};
use aspis_interfaces::aspis::block::v1 as block;

/// The serial number that `xtask` gives the scratch disk, and its sectors.
const SERIAL: &[u8] = b"ASPIS-SCRATCH-1";
const SECTORS: u64 = 16 << 11;

/// How many runs of sectors, how many of them before each flush, and how many
/// sectors of the disk are for one.
const RUNS: u64 = 256;
const BATCH: u64 = 8;
const APART: u64 = SECTORS / RUNS;

/// A whole buffer, in sectors, and where the two of the last test are.
const WHOLE: u32 = BUFFER / SECTOR as u32;
const FIRST: u64 = 0;
const SECOND: u64 = 4_096;

const TRIES: u32 = 3;

/// xorshift64*.
struct Rng(u64);

impl Rng {
    fn below(&mut self, n: u64) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        (self.0.wrapping_mul(0x2545_f491_4f6c_dd1d) >> 16) % n
    }
}

fn is_not_open(r: Result<(), Failed<'_>>) -> bool {
    matches!(r, Err(e) if matches!(e.app(), Some(Error::NotOpen(_))))
}

fn is_out_of_range(r: Result<(), Failed<'_>>) -> bool {
    matches!(r, Err(e) if matches!(e.app(), Some(Error::OutOfRange(_))))
}

/// Who may do what.
fn sessions<'c>(p: &mut Process<'c, '_>, disk: &mut Disk<'c>) {
    let serial = disk.serial();
    let Some((octets, len)) = serial else {
        panic!("the disk has no serial number");
    };
    // Nothing is written to any other disk.
    assert_eq!(&octets[..len], SERIAL, "this isn't the scratch disk");
    assert_eq!(disk.sectors, SECTORS);
    assert!(is_not_open(disk.read(0, 1, 0)), "a read without an open");
    assert!(is_not_open(disk.write(0, 1, 0)), "a write without an open");
    disk.open(p);
    assert!(disk.is_open());
    disk.put(9, 1, 0, 1);
    disk.flush();

    // Another session, that may only read, takes it over.
    let mut b = Binder::new(p.caller, p.named("reading"));
    let Some(mut reader) = Disk::bind(&mut b, Some(&["read".into()])) else {
        panic!("no session to read with");
    };
    match reader.write(9, 1, 0) {
        Err(e) if matches!(e.rpc(), Some(RpcError::MethodNotGranted(_))) => {}
        r => panic!("a write through a grant to read: {r:?}"),
    }
    reader.open(p);
    match reader.write(9, 1, 0) {
        Err(e) if matches!(e.rpc(), Some(RpcError::MethodNotGranted(_))) => {}
        r => panic!("a write through a grant to read, after an open: {r:?}"),
    }
    assert!(!disk.is_open() && reader.is_open());
    assert!(is_not_open(disk.read(9, 1, 0)), "a read after a takeover");
    assert!(is_not_open(disk.write(9, 1, 0)), "a write after a takeover");
    reader.check(9, 1, 512, 1);
    disk.open(p);
    assert!(disk.is_open() && !reader.is_open());
    assert!(is_not_open(reader.read(9, 1, 0)), "a read of the old one");
    disk.check(9, 1, 0, 1);
    say!(
        p,
        "the disk goes to who opens it, and the reader can't write"
    );
}

/// Where run `n` is, how many sectors it has, and its two places in the
/// buffer.
fn plan(n: u64) -> (u64, u32, u32, u32) {
    let mut rng = Rng(n * 2 + 1);
    // A few long ones among many short ones.
    let most = if n % 32 == 5 { APART } else { 8 };
    let sectors = 1 + rng.below(most);
    // The runs go over the disk in no order that it could guess.
    let part = n * 77 % RUNS;
    let first = part * APART + rng.below(APART - sectors + 1);
    let mut place = || rng.below(u64::from(WHOLE) - sectors + 1) as u32 * SECTOR as u32;
    (first, sectors as u32, place(), place())
}

fn runs(p: &Process<'_, '_>, disk: &mut Disk<'_>) {
    let start = now_ms();
    for batch in 0..RUNS / BATCH {
        let batch = batch * BATCH..(batch + 1) * BATCH;
        for n in batch.clone() {
            let (first, sectors, from, _) = plan(n);
            disk.put(first, sectors, from, n);
        }
        disk.flush();
        for n in batch {
            let (first, sectors, _, to) = plan(n);
            disk.check(first, sectors, to, n);
        }
    }
    say!(
        p,
        "{RUNS} runs were written, flushed and read back in {} ms",
        now_ms() - start
    );
}

fn the_end(disk: &mut Disk<'_>) {
    let last = SECTORS - 1;
    disk.put(last, 1, BUFFER - SECTOR as u32, 7);
    disk.flush();
    disk.check(last, 1, 0, 7);
    for (sector, sectors) in [(SECTORS, 1), (last, 2), (u64::MAX, 1)] {
        assert!(is_out_of_range(disk.read(sector, sectors, 0)), "{sector}");
        assert!(is_out_of_range(disk.write(sector, sectors, 0)), "{sector}");
    }
    let past = disk.max_sectors + 1;
    assert!(is_out_of_range(disk.read(0, past, 0)), "{past} sectors");
    disk.check(last, 1, 512, 7);
}

/// A session with the next run, which has the disk.
fn again<'c>(p: &mut Process<'c, '_>, b: &mut Binder<'c, aspis_session::Rt>) -> Disk<'c> {
    let mut disk = until("the next run", || Disk::bind(b, None));
    disk.open(p);
    disk
}

/// Asks for a slow disk, and waits until a read is no longer done at once.
fn slowed(p: &Process<'_, '_>, disk: &mut Disk<'_>) {
    say!(p, "needs a slow disk");
    until("a slow disk", || {
        let start = now_ms();
        disk.check(FIRST, 32, 0, 100);
        (now_ms() - start >= 200).then_some(())
    });
}

/// Reads until the driver ends in the middle of it, for 3 tries at most, and
/// returns a session with the run after that.
///
/// The client sends a request again when its server has ended, and the next
/// run answers that it doesn't know the session. The outcome then says
/// whether the run before had the request: it is unknown, or nothing ran. A
/// read that the driver gave up has an error of the disk.
fn in_flight<'c>(
    p: &mut Process<'c, '_>,
    b: &mut Binder<'c, aspis_session::Rt>,
    mut disk: Disk<'c>,
) -> Disk<'c> {
    for n in 1..=TRIES {
        slowed(p, &mut disk);
        // It may go at once, and then the next one waits for some 8 s.
        disk.check(FIRST, WHOLE, 0, 100);
        // The check has used up this thread's budget for now, and the driver
        // must have the read before the root server stops it.
        sleep_ms(200);
        say!(p, "sends a read that waits, try {n}");
        let r = disk.long_read(SECOND, WHOLE);
        let cut = matches!(&r, Err(e) if e.outcome == Outcome::Indeterminate
            && matches!(e.rpc(), Some(RpcError::SessionEnded(_))));
        if !cut {
            say!(p, "the driver ended too late, or too soon: {r:?}");
            disk.gone();
        }
        disk = again(p, b);
        if cut {
            say!(p, "the driver ended in the middle of a read");
            return disk;
        }
    }
    panic!("the driver never ended in the middle of a read");
}

pub fn run(p: &mut Process<'_, '_>) -> u64 {
    p.ready();
    let mut b = Binder::new(p.caller, p.named("block"));
    let mut disk = until("the driver", || Disk::bind(&mut b, None));
    sessions(p, &mut disk);
    runs(p, &mut disk);
    the_end(&mut disk);

    disk.put(FIRST, WHOLE, 0, 100);
    disk.put(SECOND, WHOLE, 0, 200);
    disk.flush();
    say!(p, "flushed, and the driver may end");
    disk.gone();
    let mut disk = again(p, &mut b);
    disk.check(SECOND, WHOLE, 0, 200);
    say!(p, "the next run reads what was flushed");
    if disk.max_sectors < WHOLE {
        say!(p, "no request is long enough to end the driver in one");
        stay();
    }

    let mut disk = in_flight(p, &mut b, disk);
    for (sector, seed) in [(SECOND, 200), (FIRST, 100), (SECOND, 200)] {
        disk.check(sector, WHOLE, 0, seed);
    }
    say!(p, "the data is right after the driver ended in a read");
    stay()
}
