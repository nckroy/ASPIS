// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What the service's logic reads and signals outside of itself: the
//! eventcounts, and the page with the generation (ADR 0076, rules 4, 8 and
//! 9).

use aspis_driver::Process;
use aspis_entropy::source::{ROWS, USED};
use aspis_entropy::{Kind, Outside, Signal};
use aspis_rt::kernel::Memory;
use aspis_rt::slots::CSlot;
use aspis_rt::untyped::Object;
use aspis_rt::window::Rw;
use aspis_session::{Kernel, Rt};
use idl_rt::cap::Rights;
use idl_rt::kernel::Slot;

/// The eventcounts that clients wait on, and the memory object of the
/// generation's page.
#[derive(Clone, Copy)]
pub struct Points {
    pub gate: CSlot,
    pub physical: CSlot,
    pub reseeded: CSlot,
    pub restore: CSlot,
    pub generation: CSlot,
    /// Each source's demand, by its row.
    pub demand: [CSlot; ROWS],
}

impl Points {
    /// Makes them, but for the restore eventcount: the root server made it,
    /// and gives it to the service (the resource `restore_signal`).
    pub fn make(p: &mut Process<'_, '_>) -> Points {
        let generation = p.slot();
        if let Err(e) = p.start.untyped.make_memory(1, &generation) {
            panic!("no page for the generation: {e:?}");
        }
        Points {
            gate: p.make(Object::Eventcount),
            physical: p.make(Object::Eventcount),
            reseeded: p.make(Object::Eventcount),
            restore: p.named("restore"),
            generation,
            demand: USED.map(|_| p.make(Object::Eventcount)),
        }
    }

    /// Copies of them with the read right alone, for clients.
    pub fn read_only(&self, p: &Process<'_, '_>) -> Points {
        let copy = |from| {
            let to = p.slot();
            if let Err(e) = p.caller.kernel.copy(from, to, Rights::READ) {
                panic!("no copy to read: {e:?}");
            }
            to
        };
        Points {
            gate: copy(self.gate),
            physical: copy(self.physical),
            reseeded: copy(self.reseeded),
            restore: copy(self.restore),
            generation: copy(self.generation),
            demand: self.demand.map(copy),
        }
    }

    /// The generation's page, mapped to write. It says 0: no gate yet.
    pub fn page(&self, p: &mut Process<'_, '_>) -> Rw {
        let object = Memory::from(Slot(self.generation.address));
        let page = match Rw::map_in(p.addresses(1), object, 0) {
            Ok(w) => w,
            Err((_, e)) => panic!("can't map the generation's page: {e:?}"),
        };
        // A write makes it resident, so no client ever waits for it.
        assert!(page.store_word_release(0, 0), "the page is too short");
        page
    }

    /// The demand of a source of this kind. None for one that the service
    /// doesn't use.
    pub fn demand(&self, kind: Kind) -> Option<&CSlot> {
        self.demand.get(kind.row()?)
    }
}

/// Where the logic's signals go.
pub struct Signals {
    pub kernel: Rt,
    /// None for the requests that only warm the code up: their signals go
    /// nowhere, and no restore ever comes.
    pub to: Option<(Points, Rw)>,
}

/// An operation of the service's own on what it made itself failed, which is
/// a bug.
fn refused(what: &str) -> ! {
    panic!("the kernel refused the service {what}")
}

impl Outside for Signals {
    fn restores(&mut self) -> u64 {
        let Some((points, _)) = &self.to else {
            return 0;
        };
        match self.kernel.count(points.restore) {
            Some(n) => n,
            None => refused("the count of restores"),
        }
    }

    fn signal(&mut self, signal: Signal) {
        let Some((points, page)) = &self.to else {
            return;
        };
        let count = match signal {
            Signal::Demand(kind) => points.demand(kind).copied(),
            Signal::Gate => Some(points.gate),
            Signal::Physical => Some(points.physical),
            Signal::Reseeded => Some(points.reseeded),
            Signal::Restore => Some(points.restore),
            Signal::Generation(n) => {
                // One store: a client sees the old number or the new one.
                if !page.store_word_release(0, n) {
                    refused("the generation's page");
                }
                return;
            }
        };
        if let Some(count) = count
            && !self.kernel.advance(count)
        {
            refused("an eventcount");
        }
    }
}
