// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Where each BAR goes in the bridge's window.
//!
//! The PCIe driver makes one device memory object for each BAR, from the one
//! untyped capability of the window, and no kernel call tells it where an
//! object lies. So the plan works out each address by the kernel's own rule
//! ([`next`]), and the driver makes the objects in the plan's order and
//! nothing else before, between or after them. If one can't be made, the
//! driver ends: the next would lie in its place.
//!
//! Largest first leaves no gap, since every size is a power of two. Every
//! memory BAR of a function is placed, also those its driver never gets:
//! memory decoding turns on for all of them at once. The expansion ROM isn't
//! placed: `open` turns it off.
//!
//! Where the window is too small, the unit that asks for the most is left
//! out first. So a device that asks for much can't push out one that asks
//! for little.

use crate::{BARS, Bar, Fault, MAX_BAR, UNITS, Units};

/// Most BARs in a plan.
pub const STEPS: usize = UNITS * BARS;

/// The part of the bridge's memory window that BARs get.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Window {
    bus: u32,
    size: u64,
}

impl Window {
    /// A window of `size` octets at `bus` on the bus. It must be a power of
    /// two of at least a page, so that it is one piece of untyped memory;
    /// below 4 GiB; not at 0, which is a BAR without an address; and on a
    /// multiple of its size, or of the largest BAR's.
    pub fn new(bus: u64, size: u64) -> Option<Window> {
        let good = size.is_power_of_two()
            && size >= 4096
            && bus != 0
            && bus.is_multiple_of(size.min(MAX_BAR))
            && bus.checked_add(size)? <= 1 << 32;
        good.then_some(Window {
            bus: bus as u32,
            size,
        })
    }

    pub fn size(&self) -> u64 {
        self.size
    }
}

/// One device memory object to make, of `2^bits` octets.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Step {
    /// Whose it is: the unit's index, and the BAR's.
    pub unit: u8,
    pub bar: u8,
    pub bits: u8,
    /// Where it lies in the window.
    pub offset: u64,
}

/// The objects to make, in order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Plan {
    steps: [Step; STEPS],
    len: usize,
}

impl Plan {
    pub fn steps(&self) -> &[Step] {
        self.steps.get(..self.len).unwrap_or(&[])
    }
}

/// The kernel's rule for where a retype puts an object of `2^bits` octets,
/// in a piece whose `watermark` octets are used: at the next multiple of its
/// size. Returns the place and the new watermark (`kmem`'s
/// `Untyped::retype`, which the tests hold this to).
pub fn next(watermark: u64, bits: u8) -> Option<(u64, u64)> {
    let size = 1u64.checked_shl(u32::from(bits))?;
    let start = watermark.checked_next_multiple_of(size)?;
    Some((start, start.checked_add(size)?))
}

impl Units {
    /// Places the BARs of every unit that can be used, and gives each its
    /// address. Units whose BARs don't fit become unusable, before any
    /// object is made.
    pub fn place(&mut self, window: Window) -> Plan {
        // Each round leaves one more unit out, so this many are enough.
        for _ in 0..UNITS {
            match self.fit(window) {
                Ok(plan) => {
                    self.set(window, &plan);
                    return plan;
                }
                Err(unit) => {
                    if let Some(u) = self.get_mut(unit) {
                        u.function.fault = Some(Fault::NoRoom);
                    }
                }
            }
        }
        self.fit(window).unwrap_or(Plan {
            steps: [Step::default(); STEPS],
            len: 0,
        })
    }

    /// The plan for the units that can be used, or, if they don't all fit,
    /// the one whose objects take the most octets, and the last of those that
    /// take as many.
    fn fit(&self, window: Window) -> Result<Plan, usize> {
        let mut plan = Plan {
            steps: [Step::default(); STEPS],
            len: 0,
        };
        for (n, unit) in self.usable() {
            for (i, bar) in unit.function.bars.iter().enumerate() {
                let Bar::Memory(m) = bar else { continue };
                if let Some(step) = plan.steps.get_mut(plan.len) {
                    *step = Step {
                        unit: n as u8,
                        bar: i as u8,
                        bits: m.bits(),
                        offset: 0,
                    };
                    plan.len += 1;
                }
            }
        }
        let greediest = self.usable().max_by_key(|(_, u)| u.function.octets());
        let greediest = greediest.map_or(0, |(n, _)| n);
        let mut watermark = 0;
        if let Some(steps) = plan.steps.get_mut(..plan.len) {
            // Largest first, then by unit and BAR, so the order is one.
            steps.sort_unstable_by_key(|s| (core::cmp::Reverse(s.bits), s.unit, s.bar));
            for step in steps {
                let (start, end) = next(watermark, step.bits)
                    .filter(|&(_, end)| end <= window.size)
                    .ok_or(greediest)?;
                step.offset = start;
                watermark = end;
            }
        }
        Ok(plan)
    }

    fn set(&mut self, window: Window, plan: &Plan) {
        for step in plan.steps() {
            let unit = self.get_mut(usize::from(step.unit));
            let bar = unit.and_then(|u| u.function.bars.get_mut(usize::from(step.bar)));
            if let Some(Bar::Memory(m)) = bar {
                // The window ends at 4 GiB at the most.
                m.address = Some(window.bus.wrapping_add(step.offset as u32));
            }
        }
    }
}
