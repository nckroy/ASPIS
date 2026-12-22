// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Takes new memory after a driver ended while its disk was still at work,
//! and looks at it for longer than the disk needs. The disk may write to
//! nothing but the memory that the driver's entry keeps, so what is here
//! stays as it is.
//!
//! The pages that the driver's run gave back are among the first that the
//! kernel gives out again. What the disk writes has no word that is 0
//! (`disk::data`), so one word of each sector tells.

use aspis_driver::{Process, now_ms, say, sleep_ms, stay};
use aspis_rt::kernel::Memory;
use aspis_rt::window::Rw;
use idl_rt::kernel::Slot;

/// How many pages, and how long it looks at them, and how often.
const PAGES: u64 = 1_024;
const LOOK_MS: u64 = 12_000;
const EVERY_MS: u64 = 100;

const PAGE: u64 = 4_096;
const SECTOR: u64 = 512;
/// What it writes at the start of each page, so that the page is there.
const MARK: u64 = 0x5041_4745_5041_4745;

fn complain(at: u64, what: &[u8], since: u64) -> ! {
    let after = now_ms() - since;
    let page = at / PAGE;
    let what = what.first_chunk::<8>();
    panic!("page {page} was written to: {what:x?} at {at:#x}, after {after} ms");
}

/// What there is at the start of the sector at `at`.
fn first(at: u64) -> u64 {
    if at.is_multiple_of(PAGE) { MARK } else { 0 }
}

/// Looks at one word of each sector.
fn look(memory: &Rw, since: u64) {
    for at in (0..memory.len()).step_by(SECTOR as usize) {
        match memory.read_word(at) {
            Some(w) if w == first(at) => {}
            w => complain(at, &w.unwrap_or_default().to_ne_bytes(), since),
        }
    }
}

/// Looks at every octet.
fn look_well(memory: &Rw, since: u64) {
    let mut sector = [0; SECTOR as usize];
    for at in (0..memory.len()).step_by(SECTOR as usize) {
        assert!(memory.read(at, &mut sector));
        let (start, rest) = sector.split_at(8);
        if start != first(at).to_ne_bytes() || rest.iter().any(|&o| o != 0) {
            complain(at, &sector, since);
        }
    }
}

pub fn run(p: &mut Process<'_, '_>) -> u64 {
    // The root server is asked to stop the driver just before it is asked to
    // start this. The driver's end comes first, and then this memory is new.
    sleep_ms(200);
    let slot = p.slot();
    if let Err(e) = p.start.untyped.make_memory(PAGES, &slot) {
        panic!("no memory: {e:?}");
    }
    let object = Memory::from(Slot(slot.address));
    let memory = match Rw::map_in(p.addresses(PAGES), object, 0) {
        Ok(m) => m,
        Err((_, e)) => panic!("can't map it: {e:?}"),
    };
    for page in 0..PAGES {
        assert!(memory.write_word(page * PAGE, MARK));
    }
    let start = now_ms();
    look(&memory, start);
    p.ready();
    say!(p, "has {PAGES} new pages, all zero");
    let mut looks = 0;
    while now_ms() - start < LOOK_MS {
        look(&memory, start);
        looks += 1;
        sleep_ms(EVERY_MS);
    }
    say!(p, "looked {looks} times in {LOOK_MS} ms");
    look_well(&memory, start);
    say!(p, "the new pages stayed as they were");
    stay()
}
