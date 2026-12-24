// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What wakes the worker besides a call: the eventcount that a turn wants to
//! wait on ([`Wait`]). It is another server's each time, so it is bound to the
//! worker's thread for one wait and let go at the next.

use aspis_driver::Calls;
use aspis_network_time::{LEAST_WAIT, Wait};
use aspis_rt::interfaces::thread::v1 as thread;
use aspis_rt::kernel::Thread;
use aspis_rt::slots::CSlot;
use aspis_session::Kernel;
use idl_rt::kernel::Slot;

pub struct Bell<'c> {
    caller: &'c Calls<'c>,
    /// The worker's own thread.
    thread: Thread,
}

impl<'c> Bell<'c> {
    pub fn new(caller: &'c Calls<'c>, thread: CSlot) -> Bell<'c> {
        Bell {
            caller,
            thread: Thread::from(Slot(thread.address)),
        }
    }

    /// Has the thread wake as `wait` says, in place of what it had before. It
    /// returns until when to receive.
    ///
    /// The count is read after the binding, so that what came in between is
    /// seen. If the count is there already, a receive only looks: whoever asks
    /// this server gets an answer, however fast the counts go up.
    ///
    /// An eventcount that can't be bound has gone with its server, and the
    /// next turn finds that out.
    pub fn hang(&self, wait: &Wait) -> u64 {
        // The thread may have none, or one that is gone.
        let _ = thread::Calls::unbind_eventcount(&self.thread);
        let Some((events, target)) = wait.on else {
            return wait.until;
        };
        let bound = thread::Calls::bind_eventcount(&self.thread, Slot(events.address)).is_ok();
        let kernel = &self.caller.kernel;
        match kernel.count(events).filter(|_| bound) {
            Some(count) if count < target => wait.until,
            Some(_) => kernel.now(),
            None => {
                let least = self.caller.timing.counts(LEAST_WAIT);
                kernel.now().saturating_add(least)
            }
        }
    }
}
