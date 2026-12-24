// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The boot's seed, the restore eventcount and the processes' request-ID
//! prefixes (ADR 0021; ADR 0071, rule 1; ADR 0076).
//!
//! C21 owns this file.

use aspis_boot::badge::own_grant_numbers;
use aspis_boot::prefixes::{Draw, Gate, Prefixes};
use aspis_interfaces::aspis::entropy::v1 as entropy;
use aspis_object_id::well_known::ENTROPY_SERVICE;
use aspis_random::{DRAW, Error, Service as Random};
use aspis_rt::interfaces::cnode::v1::types::Rights;
use aspis_rt::interfaces::eventcount::v1::Calls as _;
use aspis_rt::kernel::Eventcount;
use aspis_rt::slots::{CSlot, Slots};
use aspis_rt::untyped::{Object, Pool};
use idl_rt::kernel::Slot;

use crate::boot::now_ms;
use crate::entry::Starts;
use crate::grants::{self, Lost};
use crate::routes::{Answer, Boot};
use crate::slots::delete;

/// How long the root server's grant and the first bind may take, and how
/// long the service may take to fill the stock.
const GRANT_MS: u64 = 10_000;
const DRAW_MS: u64 = 2_000;

/// Where the prefixes of the processes to come are from: the stock
/// (`aspis_boot::prefixes`), and the root server's own grant of the entropy
/// service, which fills it.
pub struct Supply {
    prefixes: Prefixes,
    /// What the plan said last.
    gate: Gate,
    grant: Option<CSlot>,
    /// How many of the grant's numbers are gone
    /// ([`own_grant_numbers`]).
    used: usize,
    /// Why the last request brought nothing, which the log has said.
    failed: Option<Error>,
}

impl Supply {
    pub const NEW: Supply = Supply {
        prefixes: Prefixes::NEW,
        gate: Gate::None,
        grant: None,
        used: 0,
        failed: None,
    };
}

/// Has `f` use the stock and the service. Both are [`Starts`]' own, so the
/// supply is out of it meanwhile.
fn with<R>(
    on: &mut Starts<'_>,
    f: impl FnOnce(&mut Prefixes, Gate, &mut Service<'_, '_>) -> R,
) -> R {
    let mut supply = core::mem::replace(&mut on.supply, Supply::NEW);
    let Supply {
        prefixes,
        gate,
        grant,
        used,
        failed,
    } = &mut supply;
    let service = &mut Service {
        on,
        grant,
        used,
        failed,
    };
    let r = f(prefixes, *gate, service);
    on.supply = supply;
    r
}

/// Takes what the plan says of the gate, before each step. When the gate has
/// opened, or the stock is low, this fills the stock. Returns when it is to
/// be called again at the latest, in ms, if nothing else happens.
pub fn look(on: &mut Starts<'_>, gate: Gate) -> Option<u64> {
    let opens = gate == Gate::Open && on.supply.gate != gate;
    on.supply.gate = gate;
    if gate != Gate::Open
        && let Some(grant) = on.supply.grant.take()
    {
        // The service that gave it has ended. The next one knows no grants,
        // and all numbers are free.
        delete(&grant);
        on.slots.own.free(grant);
        on.supply.used = 0;
    }
    if on.supply.prefixes.due(gate).is_some() {
        with(on, |prefixes, gate, service| prefixes.look(gate, service));
    }
    if opens {
        let left = on.supply.prefixes.left();
        log!(
            INFO,
            "the entropy service's gate is open: {left} random request-ID prefixes are there"
        );
    }
    on.supply.prefixes.due(gate)
}

/// The request-ID prefix of this boot's `spawn`th process, counted from 1:
/// that number until the gate opens, and 64 random bits from then on (ADR
/// 0071, rule 1).
///
/// None fails the start: a process without one, or with another's, could
/// have its calls taken for another's.
pub fn prefix(on: &mut Starts<'_>, spawn: u64) -> Option<[u8; 8]> {
    with(on, |prefixes, gate, service| {
        prefixes.next(spawn, gate, service)
    })
}

/// The entropy service, as the stock asks it: on the boot thread, with a
/// deadline for each call. The grant stays, and each draw binds a session of
/// its own, since there is one in 32 starts.
struct Service<'s, 'b> {
    on: &'s Starts<'b>,
    grant: &'s mut Option<CSlot>,
    used: &'s mut usize,
    failed: &'s mut Option<Error>,
}

impl Draw for Service<'_, '_> {
    fn draw(&mut self, out: &mut [u8]) -> bool {
        let Some(grant) = self.grant() else {
            return false;
        };
        let caller = grants::caller(&self.on.slots.own, DRAW_MS);
        let mut service = Random::new(&caller, grant, DRAW, "root-server", ());
        let by = service.within(DRAW_MS);
        let Err(e) = service.generate(out, by) else {
            if self.failed.take().is_some() {
                log!(INFO, "there are random request-ID prefixes again");
            }
            return true;
        };
        drop(service);
        // Once for each reason, since it is asked again without end.
        if self.failed.replace(e) != Some(e) {
            log!(WARNING, "no request-ID prefixes: {e}");
        }
        // The grant stays: each number makes one, and there are three.
        false
    }

    fn now_ms(&self) -> u64 {
        now_ms()
    }
}

impl Service<'_, '_> {
    /// The root server's own grant, which it mints for itself at the first
    /// use.
    fn grant(&mut self) -> Option<CSlot> {
        if self.grant.is_some() {
            return *self.grant;
        }
        let role = Some(ENTROPY_SERVICE);
        let manager = self.on.m.entries.iter().position(|e| e.role == role)?;
        for number in own_grant_numbers().skip(*self.used) {
            match grants::mint_own(self.on, manager, number, &entropy::ID, GRANT_MS) {
                Ok(slot) => {
                    *self.grant = Some(slot);
                    return Some(slot);
                }
                Err(Lost::Number) => *self.used += 1,
                Err(Lost::All) => return None,
            }
        }
        None
    }
}

/// The route of the firmware's seed. A machine whose firmware gives none
/// has it [`Answer::Absent`]. So has every run after the first that got it:
/// a seed is used once.
///
/// Nobody here reads the page, or maps it. Its next holder may write to it
/// too, to erase what it has read.
pub fn seed(boot: &Boot) -> Answer {
    Answer::of(boot.seed.get(), Rights(Rights::READ.0 | Rights::WRITE.0))
}

/// The seed's one entry runs, with a copy of the seed. The root server's own
/// goes, so the entry alone has it.
pub fn given(boot: &Boot) {
    if let Some(slot) = boot.seed.take() {
        delete(&slot);
        log!(INFO, "the seed is given, and nobody else has it");
    }
}

/// Makes the restore eventcount from the root server's own memory, once. So
/// it outlives every run of every entry: whoever restored the machine may
/// tell while the entropy service starts.
pub fn make_restore<const N: usize>(slots: &mut Slots, memory: &mut Pool<N>) -> CSlot {
    let Some(s) = slots.alloc() else {
        panic!("no slot for the restore eventcount");
    };
    if let Err(e) = memory.retype(Object::Eventcount, 1, &s) {
        panic!("can't make the restore eventcount: {e:?}");
    }
    s
}

/// How often the machine was restored in this boot, as far as anybody told.
/// The plan compares it across a run (`Plan::restored`).
pub fn restores(boot: &Boot) -> u64 {
    match Eventcount::from(Slot(boot.restore.address)).read() {
        Ok(n) => n,
        Err(e) => panic!("the restore eventcount can't be read: {e:?}"),
    }
}

/// The route of the restore eventcount, to read and to advance. The checks
/// let the entropy service have it, and one other entry.
pub fn restore(boot: &Boot) -> Answer {
    let rights = Rights(Rights::READ.0 | Rights::WRITE.0);
    Answer::of(Some(boot.restore), rights)
}
