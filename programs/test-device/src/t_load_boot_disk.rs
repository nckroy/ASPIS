// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A client of the boot disk's driver for the fault runs. Like
//! `t-block-read`, its grant and its code only read. It reads the same part
//! of the disk again and again, which must be the same each time, whatever
//! run of the driver reads it, and whatever run of this one looks.

use aspis_driver::{Process, say};
use aspis_rt::window::Rw;
use aspis_session::Binder;

use crate::disk::{BUFFER, Disk, Lost, SECTOR, until};
use crate::passes::Passes;
use crate::t_load_disk::kept;

/// FNV-1a, over words of 64 bits.
const BASIS: u64 = 0xcbf2_9ce4_8422_2325;
const PRIME: u64 = 0x0000_0100_0000_01b3;

/// Reads until the driver is gone.
fn reads(p: &Process<'_, '_>, disk: &mut Disk<'_>, kept: &Rw, passes: &mut Passes) -> Lost {
    loop {
        let mut sum = BASIS;
        // The first request is the only one that ends in the first sector.
        let step = disk.max_sectors.min(64);
        for first in (0..BUFFER / SECTOR as u32).step_by(step as usize) {
            if let Err(l) = disk.try_read(first.into(), step, 0) {
                return l;
            }
            for n in 0..step {
                let sector = disk.sector(n * SECTOR as u32);
                for word in sector.as_chunks::<8>().0 {
                    sum = (sum ^ u64::from_le_bytes(*word)).wrapping_mul(PRIME);
                }
            }
        }
        match kept.read_word(0) {
            Some(0) => assert!(kept.write_word(0, sum)),
            before => assert_eq!(before, Some(sum), "the boot disk changed"),
        }
        passes.one(p, format_args!("the boot disk is the same"));
    }
}

pub fn run(p: &mut Process<'_, '_>) -> u64 {
    p.ready();
    let kept = kept(p);
    let mut b = Binder::new(p.caller, p.named("block"));
    let mut passes = Passes::default();
    let groups = ["read".into()];
    loop {
        let mut disk = until("the driver", || Disk::bind(&mut b, Some(&groups)));
        let lost = match disk.try_open(p) {
            Ok(()) => reads(p, &mut disk, &kept, &mut passes),
            Err(l) => l,
        };
        say!(p, "lost the driver: {lost:?}");
    }
}
