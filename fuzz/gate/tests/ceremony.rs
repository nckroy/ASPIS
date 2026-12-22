// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What `aspis-ceremony` allocates when it reads its disk, which anybody can
//! have written (C35). It is here for the counting allocator. It is one test
//! in a program of its own, since the count is the whole program's.

use std::convert::Infallible;

use aspis_ceremony::disk::{Area, Disk, DiskError, HEADER, SECTOR, read};
use aspis_crypto::hash::sha3_256;

#[global_allocator]
static ALLOC: fuzz_alloc::Bounded = fuzz_alloc::Bounded::unlimited();

/// The ceremony's disk, which allocates nothing.
struct Fixed(Vec<u8>);

impl Disk for Fixed {
    type Error = Infallible;

    fn read(&mut self, first: u32, to: &mut [u8]) -> Result<(), Infallible> {
        let at = first as usize * SECTOR;
        to.copy_from_slice(&self.0[at..at + to.len()]);
        Ok(())
    }

    fn write(&mut self, _: u32, _: &[u8]) -> Result<(), Infallible> {
        panic!("nothing is written")
    }
}

/// Reads `area` when it holds `body` under a header that says `length`, and
/// gives what came of it and the most octets that were live meanwhile.
fn reading(area: Area, length: u32, body: &[u8]) -> (Option<DiskError<Infallible>>, usize) {
    let mut disk = Fixed(vec![0; 768 * SECTOR]);
    let head = [
        &area.magic()[..],
        &1_u16.to_be_bytes(),
        &length.to_be_bytes(),
        &sha3_256(body),
    ];
    let octets = [&head.concat()[..], body].concat();
    let at = area.first() as usize * SECTOR;
    disk.0[at..at + octets.len()].copy_from_slice(&octets);
    fuzz_alloc::reset_peak();
    let base = fuzz_alloc::live();
    let found = read(&mut disk, area);
    let peak = fuzz_alloc::peak().saturating_sub(base);
    (found.err(), peak)
}

#[test]
fn nothing_is_allocated_beyond_the_bodys_length() {
    let garbage: Vec<_> = (0..65_536_u32)
        .map(|i| (i.wrapping_mul(2_654_435_761) >> 24) as u8)
        .collect();
    for area in [Area::Answers, Area::Results] {
        let body = &garbage[..area.capacity().min(garbage.len())];
        // No list of a type of the ceremony's is decoded into memory, so
        // the body is all there is, even when it is no record.
        let (error, peak) = reading(area, body.len() as u32, body);
        assert_eq!(error, Some(DiskError::Body));
        assert_eq!(peak, body.len(), "{area:?}");
    }
    for area in Area::ALL {
        let most = (area.sectors() as usize * SECTOR - HEADER) as u32;
        for length in [0, most + 1, u32::MAX] {
            let (error, peak) = reading(area, length, &[1; 64]);
            assert_eq!(error, Some(DiskError::Length));
            assert_eq!(peak, 0, "{area:?}: nothing is made for {length}");
        }
        // The hash is wrong for a longer body than the one that is there.
        let (error, peak) = reading(area, most, &[1; 64]);
        assert_eq!(error, Some(DiskError::Hash));
        assert_eq!(peak, most as usize);
    }
}
