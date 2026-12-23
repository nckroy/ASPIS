// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The client of the scratch disk's driver for the fault runs. It writes,
//! flushes and reads back, for good, while drivers end around it, and it
//! holds the disk to what `aspis.block` says:
//!
//! - what a `flush` made durable is there, whatever ended since;
//! - a sector whose write was in doubt holds what it had before or what one
//!   of the writes in doubt gave it, and nothing else.
//!
//! **This process can be ended by a fault,** when the driver's run ends while
//! it fills or reads the shared buffer, which goes with that run
//! (`aspis.block`, "The buffer"). The script then starts it again, as the
//! root server will restart the storage server (C73). So what it knows of
//! each region is in its keep memory: what is durable is noted after the
//! flush, and what is tried before the write.

use aspis_boot::check::KEEP_MEMORY;
use aspis_driver::{Process, say};
use aspis_rt::kernel::Memory;
use aspis_rt::window::Rw;
use aspis_session::Binder;
use idl_rt::kernel::Slot;

use crate::disk::{Disk, Lost, SECTOR, data, until};
use crate::passes::Passes;

const SERIAL: &[u8] = b"ASPIS-SCRATCH-1";

/// The regions, how many sectors each has, and how far apart they are.
const REGIONS: u64 = 24;
const EACH: u32 = 16;
const BASE: u64 = 1_024;
const APART: u64 = 1_111;

/// What one flush covers, and how many of them are in a pass.
const BATCH: usize = 6;
const BATCHES: usize = 4;

/// How many writes of a region can be in doubt at once: each end of a driver
/// adds one at most.
const TRIED: u64 = 12;

const OCTETS: u32 = EACH * SECTOR as u32;

/// The window onto this entry's page of keep memory.
pub fn kept(p: &mut Process<'_, '_>) -> Rw {
    let memory = Memory::from(Slot(p.named(KEEP_MEMORY).address));
    match Rw::map_in(p.addresses(1), memory, 0) {
        Ok(k) => k,
        Err((_, e)) => panic!("can't map the keep memory: {e:?}"),
    }
}

/// What is known of the disk. Word 0 is the last seed used. Each region has
/// 16 words: the seed of what is durable, or 0 where nothing was written and
/// the disk is zero, how many writes are in doubt, and their seeds.
struct Kept(Rw);

impl Kept {
    fn word(&self, at: u64) -> u64 {
        match self.0.read_word(8 * at) {
            Some(w) => w,
            None => panic!("no word {at} in the keep memory"),
        }
    }

    fn set(&self, at: u64, to: u64) {
        assert!(self.0.write_word(8 * at, to), "no word {at}");
    }

    fn at(region: u64) -> u64 {
        16 * (region + 1)
    }

    fn next_seed(&self) -> u64 {
        let seed = self.word(0) + 1;
        self.set(0, seed);
        seed
    }

    /// Before the write.
    fn tries(&self, region: u64, seed: u64) {
        let (at, n) = (Kept::at(region), self.word(Kept::at(region) + 1));
        assert!(n < TRIED, "{n} writes of region {region} are in doubt");
        self.set(at + 2 + n, seed);
        self.set(at + 1, n + 1);
    }

    /// After a write that was answered, and the flush after it.
    fn durable(&self, region: u64, seed: u64) {
        let at = Kept::at(region);
        self.set(at, seed);
        self.set(at + 1, 0);
    }

    /// Whether `sector`, the `n`th of a region, holds what it may.
    fn allows(&self, region: u64, n: u32, sector: &[u8; SECTOR]) -> bool {
        let at = Kept::at(region);
        let number = first(region) + u64::from(n);
        let is = |seed: u64| match seed {
            0 => sector == &[0; SECTOR],
            _ => sector == &data(number, seed),
        };
        is(self.word(at)) || (0..self.word(at + 1)).any(|t| is(self.word(at + 2 + t)))
    }
}

fn first(region: u64) -> u64 {
    BASE + region * APART
}

/// Reads one region, and holds it to what is known.
fn look(disk: &mut Disk<'_>, kept: &Kept, region: u64) -> Result<(), Lost> {
    disk.try_read(first(region), EACH, 0)?;
    for n in 0..EACH {
        let sector = disk.sector(n * SECTOR as u32);
        assert!(
            kept.allows(region, n, &sector),
            "sector {n} of region {region} holds what nobody wrote there"
        );
    }
    Ok(())
}

/// Writes some regions anew, and flushes them.
fn writes(disk: &mut Disk<'_>, kept: &Kept) -> Result<(), Lost> {
    let mut batch = [(0, 0); BATCH];
    for (n, one) in batch.iter_mut().enumerate() {
        let seed = kept.next_seed();
        // 5 and 24 have no common divisor: each region has its turn, and no
        // batch has one twice.
        let region = seed * 5 % REGIONS;
        *one = (region, seed);
        kept.tries(region, seed);
        disk.try_put(first(region), EACH, n as u32 * OCTETS, seed)?;
    }
    disk.try_flush()?;
    for (region, seed) in batch {
        kept.durable(region, seed);
    }
    Ok(())
}

/// Works until the driver is gone.
fn works(
    p: &Process<'_, '_>,
    disk: &mut Disk<'_>,
    kept: &Kept,
    passes: &mut Passes,
) -> Result<(), Lost> {
    loop {
        for region in 0..REGIONS {
            look(disk, kept, region)?;
        }
        if kept.word(0) >= REGIONS {
            passes.one(p, format_args!("the disk has all that was flushed"));
        }
        for _ in 0..BATCHES {
            writes(disk, kept)?;
        }
    }
}

pub fn run(p: &mut Process<'_, '_>) -> u64 {
    p.ready();
    let kept = Kept(kept(p));
    let mut b = Binder::new(p.caller, p.named("block"));
    let mut passes = Passes::default();
    loop {
        let mut disk = until("the driver", || Disk::bind(&mut b, None));
        let lost = disk.try_open(p).and_then(|()| {
            // Nothing is written to any other disk.
            match disk.try_serial()? {
                Some((octets, len)) => assert_eq!(&octets[..len], SERIAL),
                None => panic!("the disk has no serial number"),
            }
            works(p, &mut disk, &kept, &mut passes)
        });
        say!(p, "lost the driver: {lost:?}");
    }
}
