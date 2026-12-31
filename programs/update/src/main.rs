// SPDX-FileCopyrightText: 2026 Timothy Middelkoop
// SPDX-License-Identifier: MPL-2.0

//! The update program (ADR 0111): on a machine whose own bootloader chooses between
//! two systems, it makes the one that runs the normal one, if that was started for
//! one time and the node works. What it decides and what it writes is
//! `aspis_update`'s.
//!
//! 1. It is ready at once, and nobody waits for it.
//! 2. It reads in the boot information which system runs. If that isn't on trial, it
//!    says so and does nothing more.
//! 3. It waits until the root server says that the node works, for as long as that
//!    takes. A node that restarts before is the old system again.
//! 4. Only then it opens the disk, and writes one sector.
//!
//! **The driver lets it at the systems alone,** by the role of its grant: it can
//! neither read nor write the store.

#![no_std]
#![no_main]
#![forbid(unsafe_code)]

use aspis_driver::{Process, say, sleep_ms, stay, with};
use aspis_rt::interfaces::eventcount::v1::Calls as _;
use aspis_rt::interfaces::memory::v1::Calls as _;
use aspis_rt::kernel::{Eventcount, Memory};
use aspis_rt::slots::CSlot;
use aspis_rt::start::Start;
use aspis_rt::window::{Area, Ro, Rw};
use aspis_storage::calls::{Buffers, Driver};
use aspis_update::{Kept, keep, on_trial};
use bootinfo::{BootInfo, StartedSystem};
use idl_rt::kernel::Slot;

/// How long it waits before it tries again: a disk's driver that ended is there again
/// by then.
const AGAIN_MS: u64 = 10_000;

/// The first page of the disk driver's buffer.
struct Buffer(Option<Area>);

impl Buffers for Buffer {
    type Buffer = Rw;

    fn map(&mut self, memory: CSlot) -> Option<Rw> {
        match Rw::map_in(self.0.take()?, Memory::from(Slot(memory.address)), 0) {
            Ok(window) => Some(window),
            Err((area, _)) => {
                self.0 = Some(area);
                None
            }
        }
    }

    fn copy_out(&mut self, buffer: &Rw, into: &mut [u8]) -> bool {
        buffer.read(0, into)
    }

    fn copy_in(&mut self, buffer: &Rw, from: &[u8]) -> bool {
        buffer.write(0, from)
    }

    fn unmap(&mut self, buffer: Rw) {
        self.0 = buffer.unmap().ok();
    }
}

/// What the loader said about the system that runs. A boot information that can't be
/// read says nothing, as one without the record.
fn started(p: &mut Process<'_, '_>) -> Option<StartedSystem> {
    let object = Memory::from(Slot(p.named("information").address));
    let pages = object.info().ok()?.pages;
    let window = Ro::map_in(p.addresses(pages), object, 0).ok()?;
    BootInfo::parse(window.keep()).ok()?.started_system()
}

fn run(p: &mut Process<'_, '_>) -> u64 {
    p.ready();
    let system = match on_trial(started(p)) {
        Ok(system) => system,
        Err(why) => {
            say!(p, "{why}");
            stay();
        }
    };
    say!(
        p,
        "on trial: {system} was started for one time, and is kept once the node works"
    );
    let works = Eventcount::from(Slot(p.named("works").address));
    if let Err(e) = works.wait(1, None) {
        panic!("can't wait until the node works: {e:?}");
    }
    let buffer = Buffer(Some(p.addresses(1)));
    let mut session = Driver::named(p.caller, p.named("disk"), buffer, "update");
    match keep(&mut session, system, || sleep_ms(AGAIN_MS)) {
        Ok(Kept::Now) => say!(p, "kept: {system} is the normal one from now on"),
        Ok(Kept::Before) => say!(p, "kept already: {system} is the normal one"),
        Err(why) => say!(p, "{system} is {why}"),
    }
    drop(session);
    stay()
}

fn main(start: &mut Start<'_>) -> u64 {
    with(start, "update", run)
}

aspis_rt::entry!(main);
