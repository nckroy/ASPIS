// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! K: the kernel's messages about the entries, faults and memory requests,
//! each with the badge that says which run it is of
//! (`aspis_boot::badge::Message`).
//!
//! They have an endpoint of their own. On S's, the call protocol would take
//! such a badge for a session's, and answer a fault as one that has ended.
//!
//! Step 4 of C19 adds what K does with a message, and its copies of the
//! jobs. Until then no message can come: no entry starts.

use aspis_boot::badge::Run;
use aspis_boot::cells::{Handling, Keeper, Work};
use aspis_boot::check::ROOT_SHARES;
use aspis_rt::handoff::Handoff;
use aspis_rt::interfaces::{endpoint::v1 as endpoint, reply::v1 as reply};
use aspis_rt::kernel::{Endpoint, Reply};
use idl_rt::kernel::Slot;

use crate::cells;
use crate::threads::{HIGH, Seat, Spec};

/// What K starts with.
pub static SEAT: Handoff<Seat> = Handoff::new();

/// K.
pub const SPEC: Spec = Spec {
    name: "watch",
    stack: 64 << 10,
    priority: HIGH,
    share: ROOT_SHARES[2],
    entry,
};

extern "C" fn entry(_: u64) -> ! {
    let Some(seat) = SEAT.take() else {
        panic!("the kernel's messages thread starts with nothing");
    };
    run(&seat)
}

fn run(seat: &Seat) -> ! {
    let on = Endpoint::from(Slot(seat.endpoint.address));
    let mut keeper = Keeper::default();
    loop {
        // It names no slots, so a message brings no capability.
        match endpoint::Calls::recv(&on, Slot(seat.reply.address), &[], None) {
            // The bell of its desk.
            Ok(d) if d.advance => cells::KERNEL.work(|work, run| do_work(&mut keeper, work, run)),
            Ok(d) => message(&mut keeper, seat, d.badge),
            Err(e) => panic!("the kernel's messages can't be received: {e:?}"),
        }
    }
}

/// Does what B asks. Whether it could.
fn do_work(keeper: &mut Keeper, work: Work, run: Run) -> bool {
    match work {
        // Step 4 copies the job's capability into K's slot of the row.
        Work::Adopt => false,
        Work::Drop => {
            // There is a copy to delete once step 4 makes one.
            keeper.release(run);
            true
        }
        // S's.
        Work::Issue | Work::End => false,
    }
}

/// Handles one message. Step 4 stops the job and tells B, or lends.
fn message(keeper: &mut Keeper, seat: &Seat, badge: u64) {
    match keeper.message(badge) {
        Handling::Nothing => log!(WARNING, "a message with the badge {badge:#x}"),
        Handling::Reply | Handling::End(_) | Handling::Lend(_) => {
            let to = Reply::from(Slot(seat.reply.address));
            if let Err(e) = reply::Calls::reply(&to, &reply::plain::Message::default()) {
                log!(WARNING, "a message's answer: {e:?}");
            }
        }
    }
}
