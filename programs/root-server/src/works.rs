// SPDX-FileCopyrightText: 2026 Timothy Middelkoop
// SPDX-License-Identifier: MPL-2.0

//! The eventcount that says that the node works (ADR 0111, rule 7). When that is,
//! is `aspis_boot::works`'s. **A table that gives it to nobody has none of this.**

use aspis_boot::manifest::types::{Manifest, Resource};
use aspis_rt::interfaces::cnode::v1::types::Rights;
use aspis_rt::interfaces::eventcount::v1::Calls as _;
use aspis_rt::kernel::Eventcount;
use aspis_rt::slots::{CSlot, Slots};
use aspis_rt::untyped::{Object, Pool};
use idl_rt::kernel::Slot;

use crate::routes::{Answer, Boot};

/// Makes it from the root server's own memory, once, if an entry gets it. So it
/// outlives every run of that entry, and a later run still finds what it says.
pub fn make<const N: usize>(
    m: &Manifest<'_>,
    slots: &mut Slots,
    memory: &mut Pool<N>,
) -> Option<CSlot> {
    let mut entries = m.entries.iter();
    if !entries.any(|e| e.routes.iter().any(|r| r.resource == Resource::NodeWorks)) {
        return None;
    }
    let Some(s) = slots.alloc() else {
        panic!("no slot for the eventcount of a node that works");
    };
    if let Err(e) = memory.retype(Object::Eventcount, 1, &s) {
        panic!("can't make the eventcount of a node that works: {e:?}");
    }
    Some(s)
}

/// Its route, to read alone.
pub fn route(boot: &Boot) -> Answer {
    Answer::of(boot.works, Rights::READ)
}

/// Says that the node works.
pub fn tell(boot: &Boot) {
    log!(INFO, "the node works");
    let Some(count) = &boot.works else {
        return;
    };
    if let Err(e) = Eventcount::from(Slot(count.address)).advance() {
        log!(ERROR, "nobody hears that the node works: {e:?}");
    }
}
