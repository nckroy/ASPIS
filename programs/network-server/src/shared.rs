// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What lies between the threads: the heap, the rings, the questions and
//! the jobs, and the eventcounts that wake each of them.

use aspis_driver::Process;
use aspis_network_server::desk::Desk;
use aspis_network_server::rings::Ring;
use aspis_network_server::serving::WORKERS;
use aspis_network_server::store::Store;
use aspis_rpc::calls::Job;
use aspis_rpc::peers::limits::HEAP as ENGINE_HEAP;
use aspis_rpc::peers::{Answer, Question};
use aspis_rpc::threads::Back;
use aspis_rt::handoff::Handoff;
use aspis_rt::heap::crossing::{Crossing, Sizes, total};
use aspis_rt::heap::{Clearing, ThreadPointer};
use aspis_rt::slots::CSlot;
use aspis_rt::untyped::Object;
use aspis_rt::window::Rw;
use aspis_session::{Kernel, Rt};

use crate::identity;

// Both crates have the number, since `aspis-network-server` can't see
// `aspis-rpc`.
const _: () = assert!(WORKERS == aspis_rpc::calls::limits::WORKERS);

/// The arenas, by their threads. A block may be freed by any of them.
pub const ENGINE_ARENA: usize = 0;
pub const MAIN_ARENA: usize = 1;
pub const ASKER_ARENA: usize = 2;
/// The first worker's. The others' come after it.
pub const WORKER_ARENA: usize = 3;
pub const ARENAS: usize = WORKER_ARENA + WORKERS;
/// For the message of a call, its answer, and the names in it. A long body is
/// in the worker's room.
const SMALL: usize = 64 << 10;

pub struct Arenas;

impl Sizes<ARENAS> for Arenas {
    const OCTETS: [usize; ARENAS] = {
        let mut all = [SMALL; ARENAS];
        all[ENGINE_ARENA] = ENGINE_HEAP;
        all[ASKER_ARENA] = identity::HEAP;
        all
    };
}

/// Every block is cleared when it is freed.
#[global_allocator]
pub static HEAP: Clearing<Crossing<ThreadPointer, Arenas, ARENAS, { total::<Arenas, ARENAS>() }>> =
    Clearing::new(Crossing::new());

/// Datagrams from the engine, and to it.
pub static OUT: Ring = Ring::new();
pub static IN: Ring = Ring::new();

/// The random octets that the engine takes.
pub static RANDOM: Store = Store::new();
/// Where the asker has put a copy of the eventcount that counts restores.
pub static RESTORES: Handoff<CSlot> = Handoff::new();
/// The engine wants another copy: its own says nothing any more.
pub static NO_RESTORES: Handoff<()> = Handoff::new();

/// The engine's questions that may wait at once: three for each connection.
/// One that finds no place is asked again after a while, like one that nobody
/// answers.
pub const QUESTIONS: usize = 32;
pub static ASKED: Desk<Question, (u64, Answer), QUESTIONS> = Desk::new();

/// A job with the room for its long answer, which comes back with the result.
pub type Work = (Job<CSlot>, Option<Rw>);
/// Each worker has the place of its number.
pub static JOBS: Desk<Work, Back<Rw>, WORKERS> = Desk::new();

/// The eventcounts that wake each thread. Whoever has left something for a
/// thread advances its own.
#[derive(Clone, Copy)]
pub struct Bells {
    /// Bound to the engine's thread, so that it ends its receive.
    pub engine: CSlot,
    pub net: CSlot,
    pub asker: CSlot,
    pub workers: [CSlot; WORKERS],
    /// How many threads have started.
    pub ready: CSlot,
}

impl Bells {
    pub fn make(p: &mut Process<'_, '_>) -> Bells {
        let mut one = || p.make(Object::Eventcount);
        Bells {
            engine: one(),
            net: one(),
            asker: one(),
            workers: [(); WORKERS].map(|()| one()),
            ready: one(),
        }
    }
}

/// Advances an eventcount of this process's.
pub fn ring(kernel: &Rt, bell: CSlot) {
    assert!(kernel.advance(bell), "the kernel refused an eventcount");
}

/// The count of one.
pub fn count(kernel: &Rt, bell: CSlot) -> u64 {
    match kernel.count(bell) {
        Some(n) => n,
        None => panic!("the kernel refuses an eventcount"),
    }
}
