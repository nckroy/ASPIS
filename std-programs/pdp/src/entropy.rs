// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The process's key for its hash maps, from its own generator, which the
//! entropy service seeds (ADR 0076, rule 8; ADR 0090, rule 8).
//!
//! Nothing here makes a hash map: the session, the generator and the glue are
//! `no_std` crates, which have none.

use aspis_call::limits::Timing;
use aspis_pdp::life::{KEY, Life, Machine};
use aspis_random::{DRAW, Page, Random, Service};
use aspis_rt::kernel::Memory;
use aspis_rt::slots::CSlot;
use aspis_rt::start::Start;
use aspis_rt::window::{Area, Copier, Rw};
use aspis_session::{Caller, Rt, Space};
use idl_rt::kernel::Slot;
use std::cell::RefCell;
use zeroize::Zeroizing;

/// The grant's name among the process's capabilities.
pub const GRANT: &str = "entropy";

/// How long the draw may take, with all that comes before it.
const WITHIN_MS: u64 = 30_000;

pub use aspis_rt::exit::RESTORED;

/// The status of a process that got no key: not in time, or it was refused, or
/// nobody could say how often the machine was restored.
const NO_ANSWER: u64 = 4;

/// The page with the generation, which the kernel reads for the process. When
/// the service is gone, so is its page. The kernel says so with an error, where
/// a read through a mapping of the process's own would be a fault, and end it
/// without the status that says why.
struct Generation {
    copier: RefCell<Copier>,
    /// The page's object.
    object: Option<u64>,
}

impl Page for Generation {
    fn map(&mut self, object: CSlot) -> bool {
        self.object = Some(object.address);
        if self.word().is_none() {
            self.object = None;
        }
        self.object.is_some()
    }

    fn word(&self) -> Option<u64> {
        let object = Memory::from(Slot(self.object?));
        let mut word = [0; 8];
        let mut copier = self.copier.borrow_mut();
        copier.copy(object, 0, &mut word, || true).ok()?;
        Some(u64::from_ne_bytes(word))
    }

    fn unmap(&mut self) {
        self.object = None;
    }
}

/// The machine as the process sees it, through the entropy service.
pub struct Here<'a> {
    random: Random<'a, Rt, Generation, Rw>,
    /// Until when the draw may take.
    by: u64,
}

impl Machine for Here<'_> {
    /// The count outlives the service: the root server made it, and it stays
    /// where it is while there is no service to move it. The page with the
    /// generation is the service's own. So where that can be read, there is
    /// somebody who sees a restore.
    fn restores(&mut self) -> Option<u64> {
        let watch = self.random.service().watch()?;
        watch.generation()?;
        watch.restores()
    }

    fn draw(&mut self, key: &mut [u8; KEY]) -> bool {
        self.random.fill(key, Some(self.by)).is_ok()
    }
}

/// What the process has beside its key.
pub struct Process<'p, 's> {
    pub start: &'p mut Start<'s>,
    pub caller: &'p Caller<'p, Rt>,
}

/// Draws the key of the process's hash maps through the grant [`GRANT`], and
/// then has `run` do the rest, whose status it returns. It gets the addresses
/// that nothing uses yet. Before that nothing may have made a hash map.
pub fn run(
    start: &mut Start<'_>,
    run: impl FnOnce(Life<Here<'_>>, Process<'_, '_>, Area) -> u64,
) -> u64 {
    let grant = start.cap(GRANT).and_then(|a| start.slot(a));
    let grant = grant.expect("no grant for the entropy service");
    let hz = aspis_rt::time::frequency().expect("no clock");
    let space = Space::new(&mut start.slots);
    let caller = Caller {
        kernel: Rt::new().expect("no IPC buffer"),
        space: &space,
        prefix: aspis_rt::id::request_prefix,
        timing: Timing::at(hz),
    };

    // A page for the generator's state, and two through which the kernel reads
    // the generation: a copier needs one more than it reads.
    let area = start.area().expect("the free addresses");
    let (own, rest) = area.split(1).expect("an address");
    let (seen, area) = rest.expect("more addresses").split(2).expect("addresses");
    let area = area.expect("the rest of the addresses");
    let object = space.alloc().expect("a free slot");
    let made = start.untyped.make_memory(1, &object);
    made.expect("a page for the generator's state");
    let own = Rw::map_in(own, Memory::from(Slot(object.address)), 0);
    let own = own.map_err(|(_, e)| e).expect("the state's page");

    let seen = Generation {
        copier: RefCell::new(Copier::new(seen)),
        object: None,
    };
    let service = Service::new(&caller, grant, DRAW, "pdp", seen);
    let mut random = Random::new(service, own);
    let by = random.service().within(WITHIN_MS);
    if random.service().watch_points(by).is_err() {
        return NO_ANSWER;
    }
    let mut key = Zeroizing::new([0; KEY]);
    let Some(life) = Life::begin(Here { random, by }, &mut key) else {
        return NO_ANSWER;
    };
    let mut halves = Zeroizing::new([0u64; 2]);
    let (parts, _) = key.as_chunks::<8>();
    for (to, part) in halves.iter_mut().zip(parts) {
        *to = u64::from_ne_bytes(*part);
    }
    aspis_std_glue::set_hash_key(*halves).expect("the first key");
    drop((key, halves));
    let caller = &caller;
    run(life, Process { start, caller }, area)
}
