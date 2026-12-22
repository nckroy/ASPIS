// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! C20a's capabilities (ADR 0075, rules 2 and 3; kernel specification K85):
//! their encodings; device control and its narrower copies; devices, whose
//! last capability becomes a zombie that clears the DMA mappings' copies of
//! their memory objects; and the SMMUv3's tables, which only RAM makes.
//! `interrupts.rs` tests the tables a revocation keeps, beside the ITS's.
//!
//! Every scenario that can be preempted runs never preempted, preempted
//! after every unit, and preempted at random, and must end the same way.

mod common;

use common::{Log, MODES, Mode, SMMU_SLOT, World, budget, its_slot, key, ram, sl};
use kcap::SlotRef;
use kcap::cap::{Binding, Cap, DEVICE_SLOTS, Kind, SlotArray, SmmuRole, ZombieKind};
use kcap::derive::{DeriveError, derive};
use kcap::mdb;
use kcap::ops::{self, Error, MintData, copy, identify, mint, move_cap, narrow_device_control};
use kcap::rights::Rights;
use kmem::untyped::{ObjectType, RetypeError};

const TOP: u64 = 1 << 48;

fn round_trip(c: Cap) {
    assert!(c.is_valid(), "{c:x?}");
    assert_eq!(Cap::decode(c.encode()), Some(c), "{c:x?}");
}

#[test]
fn encodings_round_trip_and_refuse_everything_else() {
    // Device control: tag 24, its range in word 1.
    for (first, last) in [
        (0, 0),
        (0, u32::MAX),
        (0x10, 0x10),
        (0x1_0008, 0x1_00ff),
        (u32::MAX, u32::MAX),
    ] {
        let c = Cap::DeviceControl { first, last };
        round_trip(c);
        assert_eq!(c.encode(), [24, first as u64 | (last as u64) << 32]);
        assert_eq!(Cap::decode([24 | 1 << 5, c.encode()[1]]), None);
        assert_eq!(Cap::decode([24 | 1 << 63, c.encode()[1]]), None);
    }
    let backwards = Cap::DeviceControl { first: 2, last: 1 };
    assert!(!backwards.is_valid());
    assert_eq!(Cap::decode(backwards.encode()), None);
    // A device: tag 25, its size, its pointer in place.
    for bits in 13u8..=21 {
        for ptr in [0, 1 << bits, TOP - (1 << bits)] {
            let c = Cap::Device { ptr, bits };
            round_trip(c);
            assert_eq!(c.encode(), [25 | (bits as u64) << 5 | ptr, 0]);
            for n in [0, 1, DEVICE_SLOTS] {
                let z = Cap::Zombie {
                    kind: ZombieKind::Device { bits },
                    ptr,
                    n,
                };
                round_trip(z);
                // Code 9: bit 0 of the low field, and bit 56.
                assert_eq!((z.encode()[0] >> 5 & 7, z.encode()[0] >> 56), (1, 1));
                assert_eq!(z.object(), Some((ptr, 1 << bits)));
                assert_eq!(z.kind(), Kind::Null);
            }
        }
    }
    // An SMMU table: tag 26, as an ITS table's words.
    for role in [
        SmmuRole::StreamTable,
        SmmuRole::CommandQueue,
        SmmuRole::EventQueue,
    ] {
        for bits in 12u8..=22 {
            for ptr in [0, 1 << bits, TOP - (1 << bits)] {
                round_trip(Cap::SmmuTable { ptr, bits, role });
            }
        }
    }
    let zombie = |bits, ptr, n| Cap::Zombie {
        kind: ZombieKind::Device { bits },
        ptr,
        n,
    };
    let table = |bits, ptr| Cap::SmmuTable {
        ptr,
        bits,
        role: SmmuRole::EventQueue,
    };
    // Sizes out of range, misaligned objects, a zombie past its slots.
    for c in [
        Cap::Device { ptr: 0, bits: 12 },
        Cap::Device { ptr: 0, bits: 22 },
        Cap::Device {
            ptr: 0x2000,
            bits: 14,
        },
        table(11, 0),
        table(23, 0),
        table(13, 0x1000),
        zombie(12, 0, 0),
        zombie(22, 0, 0),
        zombie(14, 0x2000, 0),
        zombie(13, 0x2000, DEVICE_SLOTS + 1),
    ] {
        assert!(!c.is_valid(), "{c:x?}");
        assert_eq!(Cap::decode(c.encode()), None, "{c:x?}");
    }
    // A role of 3, and stray bits.
    let [w0, _] = table(12, 0x1000).encode();
    assert_eq!(Cap::decode([w0 & !(3 << 5) | 3 << 5, 0]), None);
    for c in [
        Cap::Device {
            ptr: TOP - 0x2000,
            bits: 13,
        },
        table(12, TOP - 0x1000),
    ] {
        let [w0, w1] = c.encode();
        for bit in [49, 56, 63] {
            assert_eq!(Cap::decode([w0 | 1 << bit, w1]), None, "{c:x?} bit {bit}");
        }
        assert_eq!(Cap::decode([w0, 1]), None, "{c:x?}");
    }
    assert_eq!(Cap::decode([w0_of_device() | 1 << 11, 0]), None);
    assert_eq!(Cap::decode([w0_of_device() | 1 << 12, 0]), None);
}

fn w0_of_device() -> u64 {
    Cap::Device {
        ptr: 0x4000_0000,
        bits: 13,
    }
    .encode()[0]
}

#[test]
fn a_dma_mappings_copy_is_a_memory_objects_only() {
    let mo = Cap::MemoryObject {
        ptr: 0x4000_0200,
        rights: Rights::ALL,
        binding: None,
        page: 0,
    };
    let b = mo.with_binding(Binding::Dma).unwrap();
    round_trip(b);
    assert_eq!(b.encode()[0] >> 9 & 15, 11);
    assert!(b.is_binding() && b.same_object(&mo));
    assert_eq!(b.binding(), Some(Binding::Dma));
    assert!(!Binding::Dma.is_thread_role());
    assert_eq!(Binding::Dma.thread_slot(), 0);
    // It keeps no page, and copies as a plain capability.
    let [w0, _] = b.encode();
    assert_eq!(Cap::decode([w0, 1]), None);
    assert_eq!(derive(&b, false), Ok(mo));
    // Codes 12 to 15 name nothing.
    for code in 12u64..16 {
        assert_eq!(Cap::decode([w0 & !(15 << 9) | code << 9, 0]), None);
    }
    // No other kind takes the role, device memory least of all: a device
    // reaches anonymous memory alone (ADR 0075, rule 4).
    let others = [
        Cap::DeviceMemory {
            base: 0,
            bits: 12,
            rights: Rights::ALL,
            non_cacheable: false,
            pages: 0,
            binding: None,
        },
        Cap::Pager {
            ptr: 0x200,
            rights: Rights::ALL,
        },
        Cap::Endpoint {
            ptr: 0x40,
            rights: Rights::ALL,
            badge: 0,
            binding: None,
        },
        Cap::Device { ptr: 0, bits: 13 },
    ];
    for c in others {
        assert_eq!(c.with_binding(Binding::Dma), None, "{c:x?}");
    }
    let bad = Cap::DeviceMemory {
        base: 0,
        bits: 12,
        rights: Rights::ALL,
        non_cacheable: false,
        pages: 0,
        binding: Some(Binding::Dma),
    };
    assert!(!bad.is_valid());
    assert_eq!(Cap::decode(bad.encode()), None);
}

#[test]
fn what_each_kind_is() {
    let control = Cap::DeviceControl {
        first: 0,
        last: 0xffff,
    };
    let device = Cap::Device {
        ptr: 0x4000_8000,
        bits: 15,
    };
    let table = Cap::SmmuTable {
        ptr: 0x4040_0000,
        bits: 22,
        role: SmmuRole::StreamTable,
    };
    assert_eq!(identify(&control), (Kind::DeviceControl, Rights::NONE));
    assert_eq!(identify(&device), (Kind::Device, Rights::NONE));
    assert_eq!(identify(&table), (Kind::Null, Rights::NONE));
    for c in [control, device, table] {
        assert!(!c.is_binding() && !c.has_queue());
        assert_eq!(c.masked(Rights::NONE), c);
        assert!(c.same_object(&c));
        assert_eq!(c.is_hardware_table(), c == table);
        assert_eq!(c.has_slots(), c == device);
        assert_eq!(c.zombie().is_some(), c == device);
    }
    assert_eq!(control.object(), None);
    assert_eq!(device.object(), Some((0x4000_8000, 1 << 15)));
    assert_eq!(table.object(), Some((0x4040_0000, 1 << 22)));
    let kind = ZombieKind::Device { bits: 15 };
    assert_eq!(
        device.zombie(),
        Some(Cap::Zombie {
            kind,
            ptr: 0x4000_8000,
            n: 64
        })
    );
    assert!(!kind.is_queue() && !kind.drains_first());
    let a = SlotArray::of(kind, 0x4000_8000).unwrap();
    assert_eq!((a.base, a.count), (0x4000_8000, 64));
    assert_eq!(a, SlotArray::of_device(0x4000_8000));
    // Another device, a table at the same place, or an ITS device isn't it.
    assert!(!device.same_object(&Cap::Device {
        ptr: 0x4001_0000,
        bits: 15
    }));
    assert!(!table.same_object(&Cap::ItsTable {
        ptr: 0x4040_0000,
        bits: 21,
        role: kcap::cap::ItsRole::DeviceTable
    }));
    // Control and devices copy, with or without children; a table doesn't.
    for has_children in [false, true] {
        assert_eq!(derive(&control, has_children), Ok(control));
        assert_eq!(derive(&device, has_children), Ok(device));
        assert_eq!(derive(&table, has_children), Err(DeriveError::NotDerivable));
    }
}

/// A world with device control over every requester ID in root slot 6, a root
/// of the tree, as the boot will give the root server's original.
const DEVICE_CONTROL: u64 = 6;

fn with_device_control() -> World {
    let mut w = World::new();
    let c = Cap::DeviceControl {
        first: 0,
        last: u32::MAX,
    };
    mdb::insert_root(&mut w.mem, sl(DEVICE_CONTROL), c);
    w.log.live.insert(key(&c));
    w
}

#[test]
fn device_control_narrows_and_is_revoked_by_range() {
    for mode in MODES {
        let mut w = with_device_control();
        let all = sl(DEVICE_CONTROL);
        let narrow = |w: &mut World, from: u64, to: u64, first, last| {
            let r = narrow_device_control(&mut w.mem, sl(from), sl(to), first, last);
            if let Ok(c) = r {
                assert_eq!(c, Cap::DeviceControl { first, last });
                assert_eq!(w.cap(sl(to)), c);
                w.log.live.insert(key(&c));
            }
            r.map(|_| ())
        };
        // A copy, two bridges' ranges, and one device's within the first.
        copy(&mut w.mem, all, sl(20)).unwrap();
        narrow(&mut w, 20, 21, 0x100, 0x1ff).unwrap();
        narrow(&mut w, 20, 22, 0x1_0000, 0x1_ffff).unwrap();
        narrow(&mut w, 21, 23, 0x108, 0x108).unwrap();
        // The whole of a range narrows to an equal one.
        narrow(&mut w, 23, 24, 0x108, 0x108).unwrap();
        w.check();
        // Never wider than its source, on either side, and never backwards.
        for (from, first, last) in [
            (21, 0xff, 0x1ff),
            (21, 0x100, 0x200),
            (21, 0, u32::MAX),
            (21, 0x200, 0x2ff),
            (21, 0x110, 0x10f),
            (23, 0x107, 0x108),
            (23, 0x108, 0x109),
        ] {
            assert_eq!(
                narrow(&mut w, from, 30, first, last),
                Err(Error::InvalidData),
                "{first:#x} to {last:#x} from slot {from}"
            );
        }
        // The other refusals.
        assert_eq!(narrow(&mut w, 40, 30, 0, 0), Err(Error::Empty));
        assert_eq!(narrow(&mut w, 16, 30, 0, 0), Err(Error::WrongKind));
        assert_eq!(narrow(&mut w, 21, 21, 0x100, 0x100), Err(Error::SameSlot));
        assert_eq!(
            narrow(&mut w, 21, 22, 0x100, 0x100),
            Err(Error::DestNotEmpty)
        );
        assert!(w.empty(sl(30)));
        // A mint takes no badge.
        assert_eq!(
            mint(&mut w.mem, sl(21), sl(30), Rights::ALL, MintData::Badge(1)),
            Err(Error::InvalidData)
        );
        // The tree: each under the one it was made from.
        assert_eq!(w.descendants(all).len(), 5);
        assert_eq!(w.descendants(sl(21)), [sl(23), sl(24)]);
        assert!(w.descendants(sl(22)).is_empty());
        // Revoking the first bridge's leaves the second's.
        w.revoke_mode(sl(21), mode);
        w.check();
        assert!(w.empty(sl(23)) && w.empty(sl(24)));
        assert!(!w.empty(sl(21)) && !w.empty(sl(22)));
        // Deleting a middle one keeps the narrower ones under the first.
        narrow(&mut w, 22, 25, 0x1_0008, 0x1_0008).unwrap();
        w.delete_mode(sl(22), mode);
        w.check();
        assert_eq!(w.descendants(all).len(), 3);
        w.revoke_mode(all, mode);
        w.check();
        assert!((20..26).all(|i| w.empty(sl(i))));
        assert!(w.descendants(all).is_empty());
    }
}

/// Makes a device of `2^bits` bytes from the RAM piece into root slot `i`.
fn device(w: &mut World, bits: u8, i: u64) -> SlotRef {
    let mut b = budget(Mode::Never);
    let c = ops::retype_dma_device(&mut w.mem, ram(), bits, sl(i), &mut b).unwrap();
    assert_eq!(c, w.cap(sl(i)));
    w.log.live.insert(key(&c));
    sl(i)
}

/// Slot `k` of the device whose capability is in `d`.
fn device_slot(w: &World, d: SlotRef, k: u64) -> SlotRef {
    match w.cap(d) {
        Cap::Device { ptr, .. } => SlotArray::of_device(ptr).slot(k),
        c => panic!("{c:x?} isn't a device"),
    }
}

/// Keeps a copy of the memory object in `mo` in slot `k` of the device in
/// `d`, as a DMA mapping's binding.
fn map(w: &mut World, d: SlotRef, k: u64, mo: SlotRef) -> SlotRef {
    let s = device_slot(w, d, k);
    let c = ops::bind_copy(&mut w.mem, mo, s, Binding::Dma).unwrap();
    assert_eq!(c.binding(), Some(Binding::Dma));
    s
}

fn count(log: &Log, c: char) -> usize {
    log.order.iter().filter(|&&x| x == c).count()
}

#[test]
fn devices_and_tables_come_from_ram_and_never_from_a_plain_retype() {
    let mut w = with_device_control();
    let (dev, r) = (w.dev(), ram());
    let mut b = budget(Mode::Never);
    let mem = Err(Error::Retype(RetypeError::DeviceMemory));
    let size = Err(Error::Retype(RetypeError::BadSize));
    let role = SmmuRole::StreamTable;
    let t = its_slot(SMMU_SLOT);
    assert_eq!(
        ops::retype_dma_device(&mut w.mem, dev, 13, sl(40), &mut b),
        mem
    );
    assert_eq!(
        ops::retype_smmu_table(&mut w.mem, dev, role, 12, t, &mut b),
        mem
    );
    for bits in [0, 12, 22] {
        let got = ops::retype_dma_device(&mut w.mem, r, bits, sl(40), &mut b);
        assert_eq!(got, size, "{bits}");
    }
    for bits in [0, 11, 23] {
        let got = ops::retype_smmu_table(&mut w.mem, r, role, bits, t, &mut b);
        assert_eq!(got, size, "{bits}");
    }
    // Not from device control either: the memory pays, control only allows.
    assert_eq!(
        ops::retype_dma_device(&mut w.mem, sl(DEVICE_CONTROL), 13, sl(40), &mut b),
        Err(Error::WrongKind)
    );
    for ty in [ObjectType::SmmuTable(12), ObjectType::DmaDevice(13)] {
        assert_eq!(w.retype(r, ty, 40, 1), Err(Error::BadType), "{ty:?}");
    }
    assert!(w.empty(sl(40)) && w.empty(t));
    let d = device(&mut w, 15, 40);
    assert_eq!(
        ops::retype_dma_device(&mut w.mem, r, 15, d, &mut b),
        Err(Error::DestNotEmpty)
    );
    w.check();
}

#[test]
fn a_device_ends_with_its_last_capability_or_its_memory() {
    for mode in MODES {
        let mut w = World::new();
        let ut = w.make(ObjectType::Untyped(16), 30);
        let d = sl(31);
        let mut b = budget(Mode::Never);
        let c = ops::retype_dma_device(&mut w.mem, ut, 13, d, &mut b).unwrap();
        w.log.live.insert(key(&c));
        copy(&mut w.mem, d, sl(32)).unwrap();
        move_cap(&mut w.mem, sl(32), sl(33)).unwrap();
        let mo = w.make(ObjectType::MemoryObject, 34);
        let (s1, s63) = (map(&mut w, d, 1, mo), map(&mut w, d, 63, mo));
        w.check();
        // One copy gone: nothing ends.
        w.delete_mode(d, mode);
        assert!(w.log.order.is_empty());
        // Its memory revoked: the device's zombie clears both copies, each
        // through its unbind, and the memory object lives on.
        w.revoke_mode(ut, mode);
        w.check();
        let order: String = w.log.order.iter().collect();
        assert_eq!(order, "zuuf", "{mode:?}");
        assert_eq!(w.log.zombified, [c]);
        assert!(w.empty(s1) && w.empty(s63) && w.empty(sl(33)));
        assert!(!w.log.live.contains(&key(&c)));
        assert!(!mdb::has_children(&w.mem, mo) && !mdb::has_children(&w.mem, ut));
    }
}

#[test]
fn revoking_a_memory_object_ends_its_dma_mappings_and_no_others() {
    for mode in MODES {
        let mut w = World::new();
        let (d, e) = (device(&mut w, 13, 20), device(&mut w, 14, 21));
        let (a, b) = (
            w.make(ObjectType::MemoryObject, 22),
            w.make(ObjectType::MemoryObject, 23),
        );
        let gone = [map(&mut w, d, 5, a), map(&mut w, e, 1, a)];
        let kept = map(&mut w, d, 6, b);
        // A binding's own unbind may take several steps, one page's
        // unmapping each.
        w.log.unbind_steps.insert(gone[0].0, 3);
        w.check();
        // A binding never moves.
        assert_eq!(move_cap(&mut w.mem, kept, sl(40)), Err(Error::NotDerivable));
        w.revoke_mode(a, mode);
        w.check();
        assert!(gone.iter().all(|&s| w.empty(s)));
        assert_eq!(w.cap(kept).binding(), Some(Binding::Dma));
        assert_eq!((count(&w.log, 'u'), w.log.unbind_more), (2, 3));
        // Neither the devices nor the objects ended.
        assert_eq!(count(&w.log, 'f') + count(&w.log, 'z'), 0);
    }
}

#[test]
fn a_device_zombie_holding_the_last_capability_to_a_memory_object() {
    // The driver deleted its own capabilities: the device's slots hold the
    // last ones, so ending the device ends the objects, one of them with
    // pages to drain and a pager endpoint of its own.
    let mut ends = Vec::new();
    for mode in MODES {
        let mut w = World::new();
        let d = device(&mut w, 13, 20);
        let (a, b) = (
            w.make(ObjectType::MemoryObject, 21),
            w.make(ObjectType::MemoryObject, 22),
        );
        let ep = w.make(ObjectType::Endpoint, 23);
        let Some((pa, _)) = w.cap(a).object() else {
            panic!()
        };
        w.log.waiters.insert(pa, 3);
        let pager = SlotArray::of_memory_object(pa).slot(1);
        ops::bind_copy(&mut w.mem, ep, pager, Binding::PagerEndpoint).unwrap();
        let (sa, sb) = (map(&mut w, d, 7, a), map(&mut w, d, 63, b));
        w.delete(a);
        w.delete(b);
        assert!(w.log.order.is_empty());
        assert!(mdb::is_final(&w.mem, sa) && mdb::is_final(&w.mem, sb));
        w.delete_mode(d, mode);
        w.check();
        assert!(w.empty(d) && w.empty(sa) && w.empty(sb) && w.empty(pager));
        assert_eq!(w.log.drained, 3, "{mode:?}");
        assert_eq!(count(&w.log, 'f'), 3, "two objects and the device");
        assert_eq!(count(&w.log, 'u'), 3, "two mappings and the endpoint");
        ends.push((w.mem.snapshot(), w.log.finished.clone()));
    }
    assert!(ends.windows(2).all(|e| e[0] == e[1]));
}

#[test]
fn a_device_in_a_cycle_ends_with_the_memory_object_it_holds() {
    // A CNode that holds its own last capability, and the last capability to
    // a device, whose slot holds the last capability to a memory object: a
    // cycle nothing outside names. Revoking the untyped memory ends it all,
    // once each. The device comes last in the CNode in one run and first in
    // the other, so its zombie and the CNode's each wait on the other's.
    let mut ends = Vec::new();
    for (self_slot, device_in) in [(1, 3), (3, 0)] {
        for mode in MODES {
            let mut w = World::new();
            let ut = w.make(ObjectType::Untyped(20), 30);
            let mut b = budget(Mode::Never);
            w.retype(ut, ObjectType::CNode(2), 31, 1).unwrap();
            w.retype(ut, ObjectType::MemoryObject, 32, 1).unwrap();
            let c = ops::retype_dma_device(&mut w.mem, ut, 13, sl(33), &mut b).unwrap();
            w.log.live.insert(key(&c));
            let live = w.log.live.len();
            let Cap::CNode { ptr, .. } = w.cap(sl(31)) else {
                panic!()
            };
            let Some((mo, _)) = w.cap(sl(32)).object() else {
                panic!()
            };
            w.log.waiters.insert(mo, 2);
            let bound = map(&mut w, sl(33), 9, sl(32));
            w.delete(sl(32));
            let inner = |i| SlotRef(ptr).offset(i);
            move_cap(&mut w.mem, sl(33), inner(device_in)).unwrap();
            move_cap(&mut w.mem, sl(31), inner(self_slot)).unwrap();
            w.check();
            w.revoke_mode(ut, mode);
            w.check();
            assert!(w.empty(bound) && (0..4).all(|i| w.empty(inner(i))));
            assert_eq!(count(&w.log, 'f'), 3, "{mode:?}");
            assert_eq!((count(&w.log, 'u'), w.log.drained), (1, 2));
            assert_eq!(w.log.live.len(), live - 3);
            assert!(!mdb::has_children(&w.mem, ut));
            ends.push(w.mem.snapshot());
        }
    }
    assert!(ends.windows(2).all(|e| e[0] == e[1]));
}
