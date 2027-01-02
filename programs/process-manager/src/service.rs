// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What this process serves, all on one endpoint:
//!
//! | Interface | To | |
//! |---|---|---|
//! | `aspis.manager/1` | its programs | `aspis_process_manager::serve` |
//! | `aspis.status/1` | the node manager, for `pst` | `aspis_process_manager::status` |
//! | `aspis.lifecycle/1` | the root server | whether it lives, and its end |
//!
//! No answer has a capability or is longer than a message, so the tables are small.

use aspis_call::authorize::{Bootstrap, Objects};
use aspis_call::limits::{Bound, Limits, Served, Table};
use aspis_call::server::{Host, Service};
use aspis_driver::no_streams;
use aspis_driver::server::{Itself, LIFECYCLE, idle_after};
use aspis_interfaces::aspis::{
    manager::v1 as manager,
    status::v1::{self as status, errors::Error, methods::entries},
};
use aspis_process_manager::limits::ROOMS;
use aspis_process_manager::machine::Machine;
use aspis_process_manager::serve::{Around, NotConfigured, Runs, Serves, Share};
use aspis_process_manager::status::Page;
use aspis_rt::interfaces::sched_control::v1::{self as sched_control, errors::Error as Refusal};
use aspis_rt::kernel::SchedControl;
use aspis_rt::slots::CSlot;
use aspis_session::{Kernel, Rt, Server};
use idl_rt::channel::{Ctx, Fail, Request, Responder};
use idl_rt::kernel::Slot;
use idl_rt::view::{Seq, Unknown};

use crate::outside::{Out, World};

/// Where each is in [`SERVED`].
pub const MANAGER: u8 = 0;
const STATUS: u8 = 1;

pub static SERVED: [Served; 3] = [
    Served {
        meta: &manager::META,
        highest_minor: manager::MINOR,
    },
    Served {
        meta: &status::META,
        highest_minor: status::MINOR,
    },
    LIFECYCLE,
];

/// Clients with a grant: the node manager, and one more.
const GRANTS: usize = 2;
/// Those without: the programs, and the root server.
const ISSUED: usize = ROOMS + 1;
/// And the server itself.
const ACCOUNTS: usize = 1 + GRANTS + ISSUED;
const BADGES: usize = 4;
const CELLS: usize = 4 * ACCOUNTS;
const MARKS: usize = ACCOUNTS;

pub const LIMITS: Limits = Limits {
    slots: 64,
    runtime_slots: 16,
    grants: GRANTS as u8,
    issued: ISSUED as u8,
    badges: Bound {
        floor: 2,
        max: BADGES as u8,
    },
    held: Bound { floor: 0, max: 0 },
    streams: Bound { floor: 0, max: 0 },
    cells: Table {
        total: CELLS as u16,
        floor: 2,
        max: 8,
    },
    marks: Table {
        total: MARKS as u16,
        floor: 1,
        max: 1,
    },
    badges_per_session: BADGES as u8,
    cells_per_badge: 4,
    marks_per_badge: 1,
    streams_per_session: 0,
    spilled_per_account: 0,
    spare_replies: 0,
    expiry_per_message: 4,
};

/// The tables that [`LIMITS`] needs.
pub type Tables<'s> =
    Server<'s, Rt, Bootstrap, GRANTS, ACCOUNTS, { ACCOUNTS * BADGES }, 0, CELLS, MARKS>;

/// All that the first thread has, as the server of its clients.
pub struct Desk<'a> {
    pub world: World<'a>,
    pub machine: Machine,
    pub runs: Runs,
    /// The control of the programs' core.
    pub control: SchedControl,
    /// The root server asked this process to stop.
    pub stops: bool,
    /// The last answer of the list of programs.
    pub page: Page,
}

no_streams!(Desk<'_>);

impl Service<CSlot> for Desk<'_> {
    fn objects(&self) -> &dyn Objects {
        &Itself
    }

    fn dispatch(
        &mut self,
        host: &mut dyn Host<CSlot>,
        which: u8,
        req: Request<'_, CSlot>,
        resp: &mut dyn Responder<Cap = CSlot>,
    ) {
        match which {
            MANAGER => {
                let payer = host.session().payer;
                let mut programs = Serves {
                    room: self.world.rooms.iter().position(|k| k.payer == payer),
                    runs: &mut self.runs,
                    around: &mut Near {
                        world: &mut self.world,
                        machine: &mut self.machine,
                        control: self.control,
                    },
                };
                manager::dispatch(&mut programs, req, resp);
            }
            STATUS => status::dispatch(self, req, resp),
            _ => idle_after(req, resp, &mut || self.stops = true),
        }
    }
}

impl status::Server for Desk<'_> {
    type Cap = CSlot;

    fn entries<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        req: entries::Request<'a>,
    ) -> Result<entries::Reply<'a>, Fail<'a, Error<'a>>> {
        let timing = self.world.caller.timing;
        let count = |ms: u64| timing.counts(ms.saturating_mul(1_000_000));
        self.page = Page::new(self.machine.programs(), req.from, count);
        Ok(entries::Reply {
            entries: Seq::Slice(self.page.entries()),
            next: self.page.next,
            unknown_: Unknown::default(),
        })
    }
}

/// What a program's call needs.
struct Near<'n, 'a> {
    world: &'n mut World<'a>,
    machine: &'n mut Machine,
    control: SchedControl,
}

impl Around for Near<'_, '_> {
    type Cap = CSlot;

    fn keep(&mut self, room: usize, _: u64, session: &CSlot) -> bool {
        let to = self.world.rooms.get(room).map(|k| k.lifecycle);
        to.is_some_and(|to| self.world.caller.kernel.move_to(*session, to).is_ok())
    }

    fn configure(&mut self, context: &CSlot, share: Share) -> Result<(), NotConfigured> {
        // The context stays where it came, and the runtime deletes it.
        let done = sched_control::Calls::configure(
            &self.control,
            Slot(context.address),
            share.budget_us,
            share.period_us,
            share.extra_refills,
            share.badge,
            0,
        );
        done.map(drop).map_err(|e| match e.app() {
            Some(Refusal::AtLimit(_)) => NotConfigured::OverShare,
            Some(Refusal::Busy(_)) => NotConfigured::Busy,
            _ => NotConfigured::Invalid,
        })
    }

    fn is_ready(&mut self, room: usize, run: u64) -> bool {
        let mut out = Out {
            world: self.world,
            server: None,
        };
        self.machine.is_ready(&mut out, room, run)
    }
}

/// For the end of sessions, which has no stream to tell of.
pub struct Nobody;

no_streams!(Nobody);

impl Service<CSlot> for Nobody {
    fn objects(&self) -> &dyn Objects {
        &Itself
    }

    fn dispatch(
        &mut self,
        _: &mut dyn Host<CSlot>,
        _: u8,
        _: Request<'_, CSlot>,
        _: &mut dyn Responder<Cap = CSlot>,
    ) {
    }
}
