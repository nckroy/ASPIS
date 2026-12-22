// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What a start finds: this machine's own disk, or one that needs a new
//! identity (ADR 0087, rules 3 and 4).
//!
//! **Only what can be seen counts.** A copied disk without a serial, on a
//! platform that doesn't number a machine's generations, looks like the
//! original.

use crate::slot::Signs;

/// What one sign says.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Sign {
    /// The machine is the same, as far as this sign can tell. It says nothing
    /// at all if there was none and is none.
    Same,
    /// It is there for the first time. A machine that didn't change can get
    /// one with a newer hypervisor or ASPIS, so it is taken into the slot.
    Adopt,
    /// It is another, or it is gone, so the machine is another.
    Another,
}

/// Compares a sign with the one in the slot.
pub fn sign<T: PartialEq>(stored: Option<&T>, seen: Option<&T>) -> Sign {
    match (stored, seen) {
        (None, None) => Sign::Same,
        (None, Some(_)) => Sign::Adopt,
        (Some(_), None) => Sign::Another,
        (Some(a), Some(b)) if a == b => Sign::Same,
        (Some(_), Some(_)) => Sign::Another,
    }
}

/// What the slot holds.
#[derive(Clone, Copy, Debug)]
pub enum Stored<'a> {
    /// Something that can't be used: damaged, or a later version's.
    Unusable,
    /// Nothing.
    Empty,
    /// An identity.
    Identity {
        /// An earlier run decided already that it needs a new one.
        must_renew: bool,
        /// The signs of the machine that wrote it.
        signs: &'a Signs,
    },
}

/// What the start sees around it.
#[derive(Clone, Default, Debug)]
pub struct Seen {
    /// The entropy service noticed a new machine earlier in this boot.
    pub new_machine: bool,
    /// Some authority has a counter.
    pub counters: bool,
    /// This machine's signs.
    pub signs: Signs,
}

/// Why the node gets a new identity.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Why {
    /// The volume never had one.
    First,
    /// The volume was restored without its slot. Its keys are lost.
    SlotLost,
    /// An earlier run decided it.
    Decided,
    /// A sign says that this is another machine.
    Moved,
}

/// What to do.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Case {
    /// Nothing, and never write over the slot.
    Fail,
    /// Stop for this boot. The next start makes a new identity.
    Stop,
    /// Make a new identity.
    Renew(Why),
    /// Go on with the slot's.
    GoOn {
        /// Whether there is a sign to take into the slot.
        adopt: bool,
    },
}

/// The case that holds. The first one that applies counts.
pub fn case(stored: Stored<'_>, seen: &Seen) -> Case {
    let (must_renew, signs) = match stored {
        Stored::Unusable => return Case::Fail,
        _ if seen.new_machine => return Case::Stop,
        Stored::Empty if seen.counters => return Case::Renew(Why::SlotLost),
        Stored::Empty => return Case::Renew(Why::First),
        Stored::Identity { must_renew, signs } => (must_renew, signs),
    };
    if must_renew {
        return Case::Renew(Why::Decided);
    }
    let each = [
        sign(signs.disk_serial.as_ref(), seen.signs.disk_serial.as_ref()),
        sign(
            signs.vm_generation.as_ref(),
            seen.signs.vm_generation.as_ref(),
        ),
    ];
    if each.contains(&Sign::Another) {
        return Case::Renew(Why::Moved);
    }
    Case::GoOn {
        adopt: each.contains(&Sign::Adopt),
    }
}
