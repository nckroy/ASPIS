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
use aspis_rt::slots::{CSlot, Slots};
use aspis_rt::untyped::{Object, Pool};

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
}

impl Supply {
    pub const NEW: Supply = Supply {
        prefixes: Prefixes::NEW,
        gate: Gate::None,
        grant: None,
        used: 0,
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
    } = &mut supply;
    let r = f(prefixes, *gate, &mut Service { on, grant, used });
    on.supply = supply;
    r
}

/// Takes what the plan says of the gate, before each step. When the gate has
/// opened, this fills the stock.
pub fn look(on: &mut Starts<'_>, gate: Gate) {
    if on.supply.gate == gate {
        return;
    }
    on.supply.gate = gate;
    let left = with(on, |prefixes, gate, service| {
        prefixes.look(gate, service);
        prefixes.left()
    });
    if gate == Gate::Open {
        log!(
            INFO,
            "the entropy service's gate is open: {left} random request-ID prefixes are there"
        );
    }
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
            return true;
        };
        drop(service);
        log!(WARNING, "no request-ID prefixes: {e}");
        if e == Error::Gone {
            // A service that started again knows no grants.
            self.forget(grant);
        }
        false
    }
}

impl Service<'_, '_> {
    fn forget(&mut self, grant: CSlot) {
        delete(&grant);
        self.on.slots.own.free(grant);
        *self.grant = None;
    }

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

/// The route of the restore eventcount, to read and to advance. The checks
/// let the entropy service have it, and one other entry.
pub fn restore(boot: &Boot) -> Answer {
    let rights = Rights(Rights::READ.0 | Rights::WRITE.0);
    Answer::of(Some(boot.restore), rights)
}
