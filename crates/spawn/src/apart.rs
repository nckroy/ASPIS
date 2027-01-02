// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The end of a process in two parts, for a spawner that may not wait while its
//! memory is cleared (ADR 0113, proposed).
//!
//! [`Spawner::teardown`] revokes the process's memory, and the kernel clears each
//! page that comes back, on the time of whoever asks. A process with a job of its
//! own can end in another way: somebody else ends that job, which clears the same
//! pages on their time. So the spawner does this:
//!
//! 1. it stops the job, so that nothing of the process runs,
//! 2. calls [`Spawner::let_go`], which takes no longer however large the process is,
//! 3. has the job ended, by another thread,
//! 4. and then calls [`Spawner::take_back`], which has the slots again.

use aspis_rt::slots::CSlot;

use crate::{Held, KernelError, Origin, Process, Spawner, delete};

/// What a spawner still holds of a process that it [let go](Spawner::let_go): slots
/// with capabilities to what the process is made of. The end of its job empties
/// them.
#[derive(Debug)]
#[must_use = "its slots are lost if nobody takes them back"]
pub struct Remains {
    memory: CSlot,
    held: Held,
}

impl Spawner<'_> {
    /// The first half of a teardown (module docs): unmaps the spawner's window onto
    /// the startup block, and deletes its copies of the executable and of the own
    /// job. Nothing of the process's memory is given back. Every step runs even if
    /// one fails, and the first failure is returned.
    pub fn let_go(&mut self, p: Process) -> (Result<(), KernelError>, Remains) {
        let mut done = Ok(());
        match p.block.unmap() {
            Ok(area) => self.give_block_page(area),
            Err(e) => done = Err(e.into()),
        }
        let mut held = Held::new();
        for slot in [p.thread, p.sched_context, p.eventcount, p.address_space] {
            held.push(slot, Origin::Memory);
        }
        for slot in [Some(p.executable), p.own_job].into_iter().flatten() {
            match delete(&slot) {
                Ok(()) => _ = self.slots.free(&slot),
                Err(e) => done = done.and(Err(e.into())),
            }
        }
        let memory = p.memory;
        (done, Remains { memory, held })
    }

    /// The second half, once the process's job has ended: the spawner has its slots
    /// again. Before that the process would go on, and nobody could end it but by
    /// its job.
    pub fn take_back(&mut self, r: Remains) -> Result<(), KernelError> {
        let mut done = Ok(());
        let held = r.held.list.into_iter().flatten().map(|(slot, _)| slot);
        for slot in held.chain([r.memory]) {
            // The kernel deletes from an empty slot without complaint.
            match delete(&slot) {
                Ok(()) => _ = self.slots.free(&slot),
                Err(e) => done = done.and(Err(e.into())),
            }
        }
        done
    }
}
