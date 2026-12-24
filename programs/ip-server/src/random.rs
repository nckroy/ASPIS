// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The worker's random octets, and whether they are still its own (ADR 0076,
//! rule 8).
//!
//! The root server's count of restores says whether the node was restored.
//! It outlives the entropy service, and to read it takes one kernel call. No
//! eventcount wakes the worker for it, since the one that its thread can have
//! is the driver's.
//!
//! **A draw counts only if no restore came in between:** otherwise the
//! octets may be from before it.

use aspis_driver::{Calls, Process, sleep_ms};
use aspis_ip_server::Fresh;
use aspis_random::{DRAW, Error, Mapped, Service, Waits};
use aspis_rt::slots::CSlot;
use aspis_session::{Kernel, Rt};

/// How long the first draw may take. The row of the entry waits for the gate,
/// so the service has octets then. No client waits yet, so one try has all of
/// it: a bind that is cut off starts again from nothing.
const FIRST_MS: u64 = 5_000;
const PAUSE_MS: u64 = 100;
/// How long each other draw may take, with all of its requests. A client may
/// wait for it, so it is no more than [`aspis_ip_server::Machine::fresh`]
/// allows. It is no less either: when the entropy service was started again,
/// it has to hold a whole bind.
const AGAIN_MS: u64 = 1_000;

/// Both limits, in milliseconds.
#[derive(Clone, Copy)]
pub struct Limits {
    first_ms: u64,
    again_ms: u64,
}

impl Limits {
    /// The two above, or for a boot test so many times shorter ones
    /// (`main.rs`'s `hurry`).
    pub fn divided_by(n: u64) -> Limits {
        Limits {
            first_ms: FIRST_MS / n,
            again_ms: AGAIN_MS / n,
        }
    }
}

pub struct Octets<'c> {
    caller: &'c Calls<'c>,
    service: Service<'c, Rt, Mapped>,
    /// The restores when the worker's octets were drawn. None while there are
    /// none.
    at: Option<u64>,
    /// How often the service has found itself in another machine. None if it
    /// can't tell.
    machines: Option<u32>,
    again_ms: u64,
}

struct Drawn {
    octets: [u8; 32],
    at: u64,
    machines: Option<u32>,
}

impl<'c> Octets<'c> {
    /// The first draw, through the grant `entropy`. The run ends without it.
    pub fn draw(p: &mut Process<'c, '_>, limits: Limits) -> (Octets<'c>, [u8; 32]) {
        let Limits { first_ms, again_ms } = limits;
        let page = Mapped::new(p.addresses(1));
        let grant: CSlot = p.named("entropy");
        let mut octets = Octets {
            caller: p.caller,
            service: Service::new(p.caller, grant, DRAW, p.name, page),
            at: None,
            machines: None,
            again_ms,
        };
        let limit = octets.service.within(first_ms);
        loop {
            match octets.once(limit) {
                Ok(d) => {
                    octets.at = Some(d.at);
                    octets.machines = d.machines;
                    return (octets, d.octets);
                }
                Err(e) if octets.caller.kernel.now() >= limit => {
                    panic!("no random octets in {first_ms} ms: {e:?}")
                }
                Err(_) => sleep_ms(PAUSE_MS),
            }
        }
    }

    /// The restores so far. None if the service has to say again where they
    /// are counted.
    fn restores(&self) -> Option<u64> {
        self.service.watch()?.restores()
    }

    /// One draw, with an answer to each of its requests before `by`.
    fn once(&mut self, by: u64) -> Result<Drawn, Error> {
        self.service.watch_points(by)?;
        let before = self.restores();
        let mut octets = [0; 32];
        self.service.generate(&mut octets, by)?;
        // After the octets, so it knows of every restore that they do.
        let status = self.service.status(by)?;
        match (before, self.restores()) {
            (Some(before), Some(after)) if before == after => Ok(Drawn {
                octets,
                at: after,
                machines: status.detects_new_machine.then_some(status.new_machines),
            }),
            _ => Err(Error::NotYet(Waits::Reseed)),
        }
    }

    /// [`aspis_ip_server::Machine::fresh`].
    pub fn fresh(&mut self) -> Fresh {
        if self.at.is_some() && self.at == self.restores() {
            return Fresh::Same;
        }
        self.at = None;
        let by = self.service.within(self.again_ms);
        let Ok(d) = self.once(by) else {
            return Fresh::NotYet;
        };
        // One that can't tell counts as the same machine.
        let copied = match (self.machines, d.machines) {
            (Some(before), Some(now)) => before != now,
            _ => false,
        };
        self.at = Some(d.at);
        self.machines = d.machines;
        Fresh::Drawn {
            octets: d.octets,
            copied,
        }
    }
}
