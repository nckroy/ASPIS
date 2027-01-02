// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The thread that hears from the kernel how a program ended. A process ends with
//! a fault (`aspis_rt::exit`), and so does one that crashed.
//!
//! The messages have an endpoint of their own. On the one that the programs call,
//! the call protocol would take such a badge for a session's.
//!
//! **There is one message at a time.** The thread hands it to the first one, and
//! answers the kernel once that one is done with it. The program's job is stopped
//! by then. So its thread stays where it is, and the next one can't come from it.

use core::sync::atomic::{AtomicU64, Ordering};

use aspis_driver::Process;
use aspis_process_manager::limits::ROOMS;
use aspis_process_manager::shares::FAULTS;
use aspis_rt::handoff::Handoff;
use aspis_rt::interfaces::{
    address_space::v1 as space, endpoint::v1 as endpoint, reply::v1 as reply,
};
use aspis_rt::kernel::{AddressSpace, Endpoint, Reply};
use aspis_rt::slots::CSlot;
use aspis_rt::untyped::Object;
use aspis_session::Rt;
use idl_rt::kernel::Slot;

use crate::threads;

/// A program's message.
#[derive(Clone, Copy, Debug)]
pub struct Fault {
    pub room: usize,
    pub run: u64,
    /// Where it was, and the kernel's word for why. A program may send something
    /// here itself, which ends it too: then there is neither.
    pub at: Option<(u64, u64)>,
}

/// The badge has the room in its lowest octet, and the run above it.
const RUN_SHIFT: u32 = 8;
const _: () = assert!(ROOMS < 1 << RUN_SHIFT);

/// The badge of a run's messages.
pub fn badge(room: usize, run: u64) -> u64 {
    run << RUN_SHIFT | room as u64
}

#[derive(Clone, Copy)]
struct Given {
    endpoint: CSlot,
    reply: CSlot,
    bell: CSlot,
}

static GIVEN: Handoff<Given> = Handoff::new();
static FAULT: Handoff<Fault> = Handoff::new();
/// How many messages the first thread is done with.
static SETTLED: AtomicU64 = AtomicU64::new(0);

/// Starts the thread, which rings `bell` for each message. Returns the endpoint,
/// of which each program gets a copy with its badge.
pub fn start(p: &mut Process<'_, '_>, bell: CSlot) -> CSlot {
    let endpoint = p.make(Object::Endpoint);
    let given = Given {
        endpoint,
        reply: p.make(Object::Reply),
        bell,
    };
    assert!(GIVEN.put(given).is_ok(), "a second thread for faults");
    threads::start(p, FAULTS, thread);
    endpoint
}

/// The first thread: has `f` deal with the message that waits, if there is one.
/// Then the next may come.
pub fn settle(f: impl FnOnce(Fault)) {
    if let Some(fault) = FAULT.take() {
        f(fault);
        SETTLED.fetch_add(1, Ordering::Release);
        let _ = <AddressSpace as space::Calls>::word_wake(SETTLED.as_ptr() as u64, 1);
    }
}

extern "C" fn thread(_: u64) -> ! {
    let (Some(given), Some(kernel)) = (GIVEN.take(), Rt::new()) else {
        panic!("the thread for faults was given nothing");
    };
    let on = Endpoint::from(Slot(given.endpoint.address));
    let to = Reply::from(Slot(given.reply.address));
    let mut settled = 0;
    loop {
        // It names no slots, so a message brings no capability.
        let message = match endpoint::Calls::recv(&on, to.slot(), &[], None) {
            Ok(message) => message,
            Err(e) => panic!("the programs' messages can't be received: {e:?}"),
        };
        let fault = Fault {
            room: (message.badge % (1 << RUN_SHIFT)) as usize,
            run: message.badge >> RUN_SHIFT,
            at: kmsg::decode_fault(message.data.as_slice()).map(|(site, _)| (site.pc, site.esr)),
        };
        assert!(FAULT.put(fault).is_ok(), "two messages at once");
        threads::ring(&kernel, given.bell);
        while SETTLED.load(Ordering::Acquire) == settled {
            let word = SETTLED.as_ptr() as u64;
            // It returns at once if the word has changed.
            let _ = <AddressSpace as space::Calls>::word_wait(word, 8, settled, None);
        }
        settled += 1;
        // If the sender is gone, or wanted no answer, there is nobody to answer.
        let _ = reply::Calls::reply(&to, &reply::plain::Message::default());
    }
}
