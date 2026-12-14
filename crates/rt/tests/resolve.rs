// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! `cspace::resolve` against the kernel's own lookups (K75; kernel
//! specification, "Capability spaces and lookup"): for every address an
//! invocation resolves (`kcap::lookup::lookup_cap`), the index and depth
//! it gives name the same slot for a CNode operation
//! (`kcap::lookup::lookup_slot`), which `cnode/identify` is. The space is
//! the boot layout's root, radix 7 behind a 50-bit guard, so its slots sit
//! at depth 57, with a recorded CNode in one slot that fills the rest of
//! the address.

use std::collections::BTreeMap;

use aspis_rt::cspace::{self, Layout};
use idl_rt::kernel::Slot as Address;
use kcap::SlotRef;
use kcap::cap::Cap;
use kcap::lookup;
use kcap::rights::Rights;
use kcap::slot::{self, Mem, Slot};

/// Sparse slot memory: slots never written read as empty.
#[derive(Default)]
struct Slots(BTreeMap<u64, [u64; 4]>);

impl Mem for Slots {
    fn read(&self, s: SlotRef) -> [u64; 4] {
        self.0.get(&s.0).copied().unwrap_or([0; 4])
    }
    fn write(&mut self, s: SlotRef, words: [u64; 4]) {
        self.0.insert(s.0, words);
    }
    fn clear(&mut self, _pa: u64, _len: u64) {}
    fn corrupt(&self, s: SlotRef) -> ! {
        panic!("slot {:#x} is corrupt", s.0)
    }
    fn read_word(&self, _pa: u64) -> u64 {
        0
    }
    fn write_word(&mut self, _pa: u64, _value: u64) {}
}

fn put(m: &mut Slots, at: SlotRef, cap: Cap) {
    slot::write(
        m,
        at,
        &Slot {
            cap,
            prev: None,
            next: None,
            depth: 0,
            barrier: None,
        },
    );
}

fn endpoint(ptr: u64) -> Cap {
    Cap::Endpoint {
        ptr,
        rights: Rights::ALL,
        badge: 0,
        binding: None,
    }
}

const ROOT_PTR: u64 = 0x10_0000;
const CHILD_PTR: u64 = 0x20_0000;

#[test]
fn identify_names_the_slot_an_invocation_reaches() {
    let mut m = Slots::default();
    let root = Cap::CNode {
        ptr: ROOT_PTR,
        radix: 7,
        guard_size: 50,
        guard: 0,
    };
    // Root slot 14 holds an endpoint, as the boot layout's log ring is
    // there; slot 3 a CNode of radix 4 behind a 3-bit guard of 5, whose
    // slot 9 holds an endpoint.
    put(&mut m, SlotRef(ROOT_PTR).offset(14), endpoint(0x30_0000));
    let child = Cap::CNode {
        ptr: CHILD_PTR,
        radix: 4,
        guard_size: 3,
        guard: 5,
    };
    put(&mut m, SlotRef(ROOT_PTR).offset(3), child);
    put(&mut m, SlotRef(CHILD_PTR).offset(9), endpoint(0x40_0000));
    assert_eq!(cspace::resolve(14 << 7), None, "no root recorded");
    cspace::install_root(Address(0x700), 7, 50, 0).unwrap();
    cspace::record(&Layout {
        address: 3,
        depth: 57,
        radix: 4,
        guard_size: 3,
        guard: 5,
    })
    .unwrap();
    // A root slot, with and without bits left over below it, and the
    // child's slot, through its guard.
    for address in [14 << 7, 14 << 7 | 0x55, 3 << 7 | 5 << 4 | 9] {
        let (reached, _) = lookup::lookup_cap(&m, root, address).expect("invocation");
        let (index, depth) = cspace::resolve(address).expect("resolve");
        let named = lookup::lookup_slot(&m, root, index, u32::from(depth))
            .unwrap_or_else(|e| panic!("{address:#x} at {index:#x}/{depth}: {e:?}"));
        assert_eq!(named, reached, "address {address:#x}");
    }
    assert_eq!(cspace::resolve(14 << 7), Some((14, 57)));
    assert_eq!(
        cspace::resolve(3 << 7 | 5 << 4 | 9),
        Some((3 << 7 | 5 << 4 | 9, 64))
    );
    // Depth 64 from the root, what identify used to take, doesn't name a
    // root slot that isn't a CNode.
    assert!(lookup::lookup_slot(&m, root, 14 << 7, 64).is_err());
}
