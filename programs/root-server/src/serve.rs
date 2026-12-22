// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The loop of a thread that serves sessions, written once for every
//! interface the root server serves.
//!
//! Each interface has its own endpoint (ADR 0073, rule 6), and so its own
//! thread: `aspis.manager`'s is S ([`crate::manager`]), the device manager's
//! is D ([`crate::devices`]), and `aspis.root`'s is P ([`crate::shutdown`]).
//! So a request to shut down never waits behind a child's requests. Such a
//! thread serves, does the work on its desk, and **waits for nobody**.

use aspis_boot::badge::Run;
use aspis_boot::cells::Work;
use aspis_call::MAX_INLINE;
use aspis_call::authorize::Bootstrap;
use aspis_call::limits::{Limits, Served, Timing};
use aspis_call::server::Service;
use aspis_rt::slots::CSlot;
use aspis_rt::{id, time};
use aspis_session::{Caller, Parts, Rt, Server, Space, Turn};

use crate::cells::Desk;
use crate::threads::Seat;

/// The stack of such a thread. The server's tables take some 190 KB, and
/// twice that for a moment as it starts.
pub const STACK: u64 = 1 << 20;

/// The tables of every such server: what 33 accounts of sessions that no
/// bind made need, one for each entry and the server's own. A service with
/// fewer clients declares lower [`Limits`], and leaves some empty.
pub type Tables<'s> = Server<'s, Rt, Bootstrap, 0, 34, 68, 0, 128, 0>;

/// What such a thread serves.
pub trait Desked: Service<CSlot> {
    /// Does what B asks: [`Work::Issue`] or [`Work::End`]. Whether it could.
    fn work(&mut self, server: &mut Tables<'_>, work: Work, run: Run) -> bool;

    /// Runs after every turn: the answer to its message has gone out, and the
    /// next message hasn't come in.
    fn after(&mut self) {}

    /// Looks at the slots that the thread has free, after a piece of work.
    #[cfg(aspis_test_build)]
    fn count(&mut self, work: Work, run: Run, free: u64) {
        let _ = (work, run, free);
    }
}

/// Serves for good. `limits` count the slots that `seat` still has, and
/// those of its endpoint and its reply object.
pub fn run<V: Desked>(
    seat: Seat,
    served: &'static [Served],
    limits: Limits,
    mut service: V,
    desk: &Desk,
) -> ! {
    let Seat {
        endpoint,
        reply,
        mut slots,
    } = seat;
    let (Some(kernel), Ok(hz)) = (Rt::new(), time::frequency()) else {
        panic!("a serving thread has no IPC buffer, or no clock");
    };
    let space = Space::new(&mut slots);
    let caller = Caller {
        kernel,
        space: &space,
        prefix: id::request_prefix,
        timing: Timing::at(hz),
    };
    let parts = Parts {
        endpoint,
        reply,
        limits,
        // Its clients' sessions end with the node, as it does.
        epoch: 0,
        served,
        long: None,
    };
    let mut server = match Tables::start(parts, &caller, Bootstrap) {
        Ok(s) => s,
        Err(e) => panic!("a serving thread's server doesn't start: {e:?}"),
    };
    let mut buf = [0; MAX_INLINE];
    loop {
        match server.turn(&mut service, &mut buf) {
            // A turn without a deadline doesn't time out.
            Turn::Message | Turn::TimedOut => {}
            // The bell of its desk.
            Turn::Advance(_) => desk.work(|work, run| {
                let done = service.work(&mut server, work, run);
                #[cfg(aspis_test_build)]
                service.count(work, run, space.available());
                done
            }),
            Turn::Stop(why) => panic!("a serving thread stopped: {why:?}"),
        }
        service.after();
    }
}
