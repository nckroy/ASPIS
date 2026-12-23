// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A client that has an object mapped while the storage server is started
//! again. The object goes with the server's run, so the next access ends the
//! client. The root server then starts it again by itself (C73), and it finds
//! what it committed.

use aspis_rt::interfaces::address_space::v1 as space;

use super::{Said, Stored, must};
use crate::{PAGE, Process, sleep_ms, stay};

const OBJECT: u32 = 1;
/// How long nothing may have changed on the volume until it has nothing more
/// to write: two checkpoints, 5 s after one another
/// (`aspis_storage::clock::CHECKPOINT_SECONDS`), and some time for both.
const QUIET_MS: u64 = 12_000;
/// How long it waits for a restart, 100 ms at a time.
const LOOKS: u32 = 1_200;

/// It is the last entry that changes anything, so what it says of the volume
/// holds for all.
pub fn run(p: &mut Process<'_, '_>) -> ! {
    let mut s = Stored::new(p, 1);
    let id = s.id(OBJECT);
    let o = match s.open(id, 0) {
        // Its run before this one ended by the fault, after the commit.
        Ok(o) => {
            s.check(&o, 0..1, 1);
            say!(p, "found its object after its own restart");
            p.ready();
            stay()
        }
        Err(e) if e.said == Said::NoSuchObject => must(s.create(id, PAGE, 0), "create"),
        Err(e) => panic!("open: {e:?}"),
    };
    s.fill(&o, 0..1, 1);
    s.commit(&[id]);
    let area = p.addresses(1);
    let own = area.space();
    let memory = aspis_rt::kernel::Memory::from(idl_rt::kernel::Slot(o.memory.address));
    let there = match aspis_rt::window::Rw::map_in(area, memory, 0) {
        Ok(w) => w,
        Err((_, e)) => panic!("can't map: {e:?}"),
    };
    let first = there.read_word(0);
    p.ready();
    sleep_ms(QUIET_MS);
    say!(p, "the volume has nothing more to write");
    for _ in 0..LOOKS {
        // Where a load would fault, this is an error.
        if space::Calls::read_memory(&own, there.address(), 8).is_err() {
            say!(p, "its object is gone, and it reads it");
            let is = there.read_word(0);
            panic!("the object is there: {is:?}, {first:?}");
        }
        sleep_ms(100);
    }
    panic!("the storage server wasn't started again");
}
