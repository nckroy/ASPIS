// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The threads that call this node's managers for other nodes. Each does one
//! job at a time, and may wait for as long as the job says.
//!
//! **The room for a long answer goes with the job,** to the worker and back
//! to the engine. It is a window onto the memory that a long request of the
//! job's is in, and there is one window, so only one of the two can touch it.

use aspis_driver::Calls;
use aspis_network_server::serving::WORKERS;
use aspis_rpc::threads::{Back, Worker};
use aspis_rt::slots::CSlot;
use aspis_rt::window::{Area, Copier};
use aspis_session::{Kernel, kernel::WaitError};

#[cfg(feature = "test-identity")]
use crate::measure;
use crate::shared::{Bells, HEAP, JOBS, WORKER_ARENA, count, ring};
use crate::threads::{Place, begin};

/// The deepest call is a manager's. It has used 24 KB.
pub const STACK: u64 = 64 << 10;

pub struct Given {
    /// Where it maps a manager's memory, a piece at a time.
    pub copier: Area,
    /// How it asks the engine.
    pub asks: CSlot,
    pub bells: Bells,
}

pub static GIVEN: [Place<Given>; WORKERS] = [const { Place::new() }; WORKERS];

pub extern "C" fn thread(number: u64) -> ! {
    let number = usize::try_from(number).unwrap_or(usize::MAX);
    match GIVEN.get(number) {
        Some(place) => begin(place, |caller, given| run(caller, number, given)),
        None => panic!("there is no worker {number}"),
    }
}

fn run(caller: &Calls<'_>, number: usize, given: Given) {
    let Given {
        copier,
        asks,
        bells,
    } = given;
    let kernel = caller.kernel;
    let claimed = HEAP.inner().claim(WORKER_ARENA + number);
    assert!(claimed, "no heap for worker {number}");
    let bell = bells.workers[number];
    let mut worker = Worker::new(caller.clone(), Copier::new(copier), asks);
    ring(&kernel, bells.ready);
    loop {
        let seen = count(&kernel, bell);
        if let Some((job, room)) = JOBS.take(number) {
            #[cfg(feature = "test-identity")]
            let start = measure::taken(number, &kernel);
            let done = worker.run(&job.what, room.as_ref());
            #[cfg(feature = "test-identity")]
            measure::done(&job.what, start, &kernel);
            let back = Back {
                worker: number,
                number: job.number,
                done,
                room,
            };
            drop(job);
            let gone = JOBS.answer(number, back);
            assert!(gone.is_ok(), "the place of a job had an answer");
            ring(&kernel, bells.engine);
            continue;
        }
        match kernel.wait_count(bell, seen.saturating_add(1), None) {
            Ok(_) | Err(WaitError::TimedOut | WaitError::Canceled) => {}
            Err(e) => panic!("worker {number}'s wait: {e:?}"),
        }
    }
}
