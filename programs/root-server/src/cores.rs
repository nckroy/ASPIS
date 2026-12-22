// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The cores online, each with its scheduling control.
//!
//! The kernel numbers its cores from 0, and one that didn't come up leaves
//! a hole. The manifest's core numbers are taken modulo the count of those
//! online, so everything here goes by a core's **place** among them.

use aspis_boot::check::MAX_CORES;
use aspis_rt::interfaces::cnode::v1::{self as cnode, types::Kind};
use aspis_rt::kernel::{CNode, SchedControl};
use aspis_rt::slots::Slots;
use aspis_rt::start::Start;
use idl_rt::kernel::Slot;

/// The radix of the CNode that holds the controls (kernel specification,
/// "What the root server receives").
const RADIX: u8 = 7;

/// One core.
#[derive(Clone, Copy)]
pub struct Core {
    /// The kernel's number for it.
    pub number: u64,
    pub control: SchedControl,
}

/// The cores online, in the kernel's order. The first is the boot core.
pub struct Cores {
    all: [Option<Core>; MAX_CORES],
    len: usize,
}

impl Cores {
    /// Those whose control the boot gave.
    pub fn of(start: &Start<'_>) -> Cores {
        let self_ = &start.block.self_;
        let Some(at) = start.cap("sched_control") else {
            panic!("the boot gave no scheduling control");
        };
        let Ok(slots) = Slots::over(self_, at, RADIX) else {
            panic!("the scheduling controls' slots don't fit");
        };
        let root = CNode::from(Slot(self_.root_cnode));
        let mut cores = Cores {
            all: [None; MAX_CORES],
            len: 0,
        };
        let controls = (0..MAX_CORES as u64).filter_map(|number| {
            let slot = slots.slot(number)?;
            let there = cnode::Calls::identify(&root, slot.index, slot.depth).ok()?;
            (there.kind == Kind::SCHED_CONTROL).then(|| Core {
                number,
                control: SchedControl::from(Slot(slot.address)),
            })
        });
        for (to, core) in cores.all.iter_mut().zip(controls) {
            *to = Some(core);
            cores.len += 1;
        }
        cores
    }

    /// How many are online.
    pub fn len(&self) -> usize {
        self.len
    }

    /// Each with its place.
    pub fn iter(&self) -> impl Iterator<Item = (usize, Core)> + '_ {
        self.all.iter().flatten().copied().enumerate()
    }

    /// Their controls, each at its core's place.
    pub fn controls(&self) -> Controls {
        let first = self.boot().control;
        let mut all = [first; MAX_CORES];
        for (to, (_, core)) in all.iter_mut().zip(self.iter()) {
            *to = core.control;
        }
        Controls { all, len: self.len }
    }

    /// The boot core, on which every thread of the root server's runs.
    pub fn boot(&self) -> Core {
        match self.iter().next() {
            Some((_, core)) => core,
            None => panic!("no core has a scheduling control"),
        }
    }
}

/// What [`Cores::controls`] gives: a list, as the spawn engine takes it.
pub struct Controls {
    all: [SchedControl; MAX_CORES],
    len: usize,
}

impl Controls {
    pub fn list(&self) -> &[SchedControl] {
        self.all.get(..self.len).unwrap_or(&[])
    }
}
