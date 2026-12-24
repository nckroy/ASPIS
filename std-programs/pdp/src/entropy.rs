// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The process's key for its hash maps, from its own generator, which the
//! entropy service seeds (ADR 0076, rule 8; ADR 0090, rule 8).
//!
//! Nothing here makes a hash map: the session, the generator and the glue are
//! `no_std` crates, which have none.

use aspis_call::limits::Timing;
use aspis_pdp::life::{KEY, Life, Machine};
use aspis_random::{DRAW, Mapped, Random, Service};
use aspis_rt::kernel::Memory;
use aspis_rt::start::Start;
use aspis_rt::window::Rw;
use aspis_session::{Caller, Rt, Space};
use idl_rt::kernel::Slot;
use zeroize::Zeroizing;

/// The grant's name among the process's capabilities.
pub const GRANT: &str = "entropy";

/// How long the draw may take, with all that comes before it.
const WITHIN_MS: u64 = 30_000;

/// The status of a process whose machine was restored, or resumed, since it
/// drew its key.
pub const RESTORED: u64 = 5;
/// That of one that got no key: not in time, or it was refused, or nobody could
/// say how often the machine was restored.
const NO_ANSWER: u64 = 4;

/// The machine as the process sees it, through the entropy service.
pub struct Here<'a> {
    random: Random<'a, Rt, Mapped, Rw>,
    /// Until when the draw may take.
    by: u64,
}

impl Machine for Here<'_> {
    /// The count is an object of the service's, and the kernel reads it. If
    /// the service is gone and its objects with it, the kernel has an error for
    /// the process, and there is no count. **The page with the generation isn't
    /// looked at.** It is gone with the same service, but a read of it would
    /// then be a fault, which ends the process without its status.
    fn restores(&mut self) -> Option<u64> {
        self.random.service().watch()?.restores()
    }

    fn draw(&mut self, key: &mut [u8; KEY]) -> bool {
        self.random.fill(key, Some(self.by)).is_ok()
    }
}

/// Draws the key of the process's hash maps through the grant [`GRANT`], and
/// then has `run` do the rest, whose status it returns. Before that nothing
/// may have made a hash map.
pub fn run(start: &mut Start<'_>, run: impl FnOnce(&mut Life<Here<'_>>) -> u64) -> u64 {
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

    // A page for the generator's state, and one for the generation.
    let area = start.area().expect("the free addresses");
    let (own, rest) = area.split(1).expect("an address");
    let (seen, _) = rest.expect("more addresses").split(1).expect("an address");
    let object = space.alloc().expect("a free slot");
    let made = start.untyped.make_memory(1, &object);
    made.expect("a page for the generator's state");
    let own = Rw::map_in(own, Memory::from(Slot(object.address)), 0);
    let own = own.map_err(|(_, e)| e).expect("the state's page");

    let service = Service::new(&caller, grant, DRAW, "pdp", Mapped::new(seen));
    let mut random = Random::new(service, own);
    let by = random.service().within(WITHIN_MS);
    if random.service().watch_points(by).is_err() {
        return NO_ANSWER;
    }
    let mut key = Zeroizing::new([0; KEY]);
    let Some(mut life) = Life::begin(Here { random, by }, &mut key) else {
        return NO_ANSWER;
    };
    let mut halves = Zeroizing::new([0u64; 2]);
    let (parts, _) = key.as_chunks::<8>();
    for (to, part) in halves.iter_mut().zip(parts) {
        *to = u64::from_ne_bytes(*part);
    }
    aspis_std_glue::set_hash_key(*halves).expect("the first key");
    drop((key, halves));
    run(&mut life)
}
