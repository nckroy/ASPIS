// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! C13b's capabilities in the tree: interrupt control and its handlers, and
//! the ITS's shared tables that a revocation keeps (ADR 0049, rule 4; ADR
//! 0055; kernel specification K07 and K40).
//!
//! Every scenario runs never preempted, preempted after every unit, and
//! preempted at random, and must end the same way.

mod common;

use common::{
    CONTROL, Lcg, MODES, Mode, ObjKey, SMMU_SLOT, World, budget, entry, its_slot, key, ram, sl,
};
use kcap::SlotRef;
use kcap::cap::{Cap, ItsRole, SlotArray, SmmuRole, ZombieKind};
use kcap::delete;
use kcap::derive::{DeriveError, derive};
use kcap::mdb;
use kcap::ops::{self, Error, MintData, copy, move_cap};
use kcap::rights::Rights;
use kmem::untyped::ObjectType;

/// What a scenario ends with, for comparing the three ways.
#[derive(Debug, PartialEq)]
struct End {
    slots: std::collections::BTreeMap<u64, [u64; 4]>,
    finished: Vec<ObjKey>,
    drained: u64,
}

fn end(w: &World) -> End {
    let mut finished: Vec<ObjKey> = w.log.finished.iter().map(key).collect();
    finished.sort();
    End {
        slots: w.mem.snapshot(),
        finished,
        drained: w.log.drained,
    }
}

/// Runs a scenario all three ways and checks they agree. Returns the
/// unpreempted world.
fn three_ways(scenario: impl Fn(&mut World, Mode)) -> World {
    let mut first: Option<(World, End)> = None;
    for mode in MODES {
        let mut w = World::new().with_control();
        scenario(&mut w, mode);
        w.check();
        let e = end(&w);
        match &first {
            None => first = Some((w, e)),
            Some((_, e0)) => assert_eq!(&e, e0, "{mode:?} ends differently"),
        }
    }
    first.map(|(w, _)| w).unwrap()
}

/// Slot 1 of entry `i`: the bound eventcount's copy.
fn ec_slot(i: u64) -> SlotRef {
    SlotArray::of_handler(entry(i)).slot(1)
}

/// Binds handler entry `i` to the eventcount in `ec`: a plain copy in its
/// slot 1, a child of `ec`, as the kernel's `set_eventcount` makes it.
fn bind(w: &mut World, i: u64, ec: SlotRef) {
    copy(&mut w.mem, ec, ec_slot(i)).unwrap();
    let c = w.cap(ec_slot(i));
    assert!(matches!(
        c,
        Cap::Eventcount {
            binding: None,
            set_bits: 0,
            ..
        }
    ));
    assert!(!c.is_binding());
}

/// Gives the eventcount in `s` `k` modeled waiters.
fn wait_on(w: &mut World, s: SlotRef, k: u64) {
    let (base, _) = w.cap(s).object().unwrap();
    w.log.waiters.insert(base, k);
}

/// A child piece of `2^bits` bytes in root slot `i`.
fn piece(w: &mut World, bits: u8, i: u64) -> SlotRef {
    w.retype(ram(), ObjectType::Untyped(bits), i, 1).unwrap();
    sl(i)
}

/// Makes one object from `ut` into root slot `i`.
fn make_from(w: &mut World, ut: SlotRef, ty: ObjectType, i: u64) -> SlotRef {
    w.retype(ut, ty, i, 1)
        .unwrap_or_else(|e| panic!("{ty:?}: {e:?}"));
    sl(i)
}

#[test]
fn derive_rules() {
    let mut w = World::new().with_control();
    let c = sl(CONTROL);
    // Interrupt control doesn't copy, as seL4's deriveCap nulls it, but it
    // moves.
    assert_eq!(
        derive(&Cap::IrqControl, false),
        Err(DeriveError::NotDerivable)
    );
    assert_eq!(copy(&mut w.mem, c, sl(40)), Err(Error::NotDerivable));
    assert_eq!(
        ops::mint(&mut w.mem, c, sl(40), Rights::NONE, MintData::None),
        Err(Error::NotDerivable)
    );
    move_cap(&mut w.mem, c, sl(41)).unwrap();
    assert_eq!(w.cap(sl(41)), Cap::IrqControl);
    move_cap(&mut w.mem, sl(41), c).unwrap();
    // An ITS table doesn't copy either.
    let t = Cap::ItsTable {
        ptr: 0x4000_0000,
        bits: 16,
        role: ItsRole::CommandQueue,
    };
    assert_eq!(derive(&t, false), Err(DeriveError::NotDerivable));
    // A handler copies unchanged, as a child of the handler, and so does an
    // ITS device.
    let h = w.handler(0, 42);
    copy(&mut w.mem, h, sl(43)).unwrap();
    assert_eq!(w.cap(sl(43)), w.cap(h));
    assert_eq!(w.depth(sl(43)), w.depth(h) + 1);
    assert!(!mdb::is_final(&w.mem, h));
    let d = Cap::ItsDevice {
        ptr: 0x4000_0000,
        bits: 9,
    };
    assert_eq!(derive(&d, false), Ok(d));
    // An eventcount copied into a handler's slot is a plain copy, a child
    // of the one presented, with no role.
    let ec = w.make(ObjectType::Eventcount, 44);
    bind(&mut w, 0, ec);
    assert_eq!(w.descendants(ec), [ec_slot(0)]);
    // Issuing a handler needs interrupt control, and an empty slot.
    assert_eq!(
        ops::issue_handler(&mut w.mem, ec, entry(1), sl(45)),
        Err(Error::WrongKind)
    );
    assert_eq!(
        ops::issue_handler(&mut w.mem, sl(46), entry(1), sl(45)),
        Err(Error::Empty)
    );
    assert_eq!(
        ops::issue_handler(&mut w.mem, c, entry(1), sl(44)),
        Err(Error::DestNotEmpty)
    );
    assert_eq!(
        ops::issue_handler(&mut w.mem, c, entry(1) + 64, sl(45)),
        Err(Error::InvalidData)
    );
    // A plain retype makes neither an ITS table nor an ITS device.
    for ty in [ObjectType::ItsTable(16), ObjectType::ItsDevice(9)] {
        assert_eq!(w.retype(ram(), ty, 50, 1), Err(Error::BadType));
    }
    w.check();
}

#[test]
fn control_relates_to_handlers() {
    let mut w = World::new().with_control();
    let c = sl(CONTROL);
    let h0 = w.handler(0, 40);
    let h1 = w.handler(1, 41);
    copy(&mut w.mem, h0, sl(42)).unwrap();
    // A copy of a copy.
    copy(&mut w.mem, sl(42), sl(43)).unwrap();
    let ec = w.make(ObjectType::Eventcount, 44);
    bind(&mut w, 1, ec);
    let mut d = w.descendants(c);
    d.sort();
    assert_eq!(d, [h0, h1, sl(42), sl(43)]);
    // The eventcount's copy descends from the eventcount, not from control.
    assert!(!w.descendants(c).contains(&ec_slot(1)));
    // A handler's zombie is related to control too: delete h1's only
    // capability one unit at a time; its zombie stays control's
    // descendant.
    wait_on(&mut w, ec, 0);
    delete::delete_unit(&mut w.mem, &mut w.log, h1);
    assert!(matches!(
        w.cap(h1),
        Cap::Zombie {
            kind: ZombieKind::IrqHandler,
            n: 2,
            ..
        }
    ));
    assert!(w.descendants(c).contains(&h1));
    // Control relates to nothing else: an untyped piece's objects, another
    // root.
    assert!(
        w.descendants(ram())
            .iter()
            .all(|&s| !matches!(w.cap(s), Cap::IrqHandler { .. }))
    );
    // Revoking control deletes and finishes every handler and zombie.
    w.revoke(c);
    assert!(w.descendants(c).is_empty());
    for s in [h0, h1, sl(42), sl(43), ec_slot(1)] {
        assert!(w.empty(s), "{:#x}", s.0);
    }
    assert_eq!(w.cap(c), Cap::IrqControl);
    let handlers = w
        .log
        .finished
        .iter()
        .filter(|f| {
            matches!(
                f,
                Cap::Zombie {
                    kind: ZombieKind::IrqHandler,
                    ..
                }
            )
        })
        .count();
    assert_eq!(handlers, 2);
    w.check();
}

#[test]
fn deleting_control_keeps_its_handlers() {
    // Deleting interrupt control destroys nothing, and its handlers stay
    // (kernel specification, "Boot objects are never destroyed"): they are
    // left at depth 1 with no parent, each still deletable on its own, and
    // each one's deletion still finishes it. One is bound to an eventcount
    // whose last capability is its slot 1, with waiters.
    let w = three_ways(|w, mode| {
        let c = sl(CONTROL);
        let h0 = w.handler(0, 40);
        let h1 = w.handler(1, 41);
        copy(&mut w.mem, h0, sl(42)).unwrap();
        let ec = w.make(ObjectType::Eventcount, 43);
        bind(w, 1, ec);
        wait_on(w, ec, 5);
        w.delete(ec);
        w.delete_mode(c, mode);
        assert!(w.empty(c));
        for s in [h0, h1, sl(42)] {
            assert!(matches!(w.cap(s), Cap::IrqHandler { .. }), "{:#x}", s.0);
        }
        assert!(!w.empty(ec_slot(1)));
        assert!(
            !w.log.finished.iter().any(|f| matches!(
                f,
                Cap::Zombie {
                    kind: ZombieKind::IrqHandler,
                    ..
                }
            )),
            "deleting control finished a handler"
        );
        w.check();
        // Each handler then goes on its own: h0 with its copy, h1 with its
        // eventcount's waiters.
        w.delete_mode(sl(42), mode);
        assert!(matches!(w.cap(h0), Cap::IrqHandler { .. }));
        w.delete_mode(h0, mode);
        w.check();
        w.delete_mode(h1, mode);
        for s in [h0, h1, sl(42)] {
            assert!(w.empty(s), "{:#x}", s.0);
        }
    });
    for k in 0..2 {
        let a = SlotArray::of_handler(entry(k));
        assert!(w.empty(a.slot(0)) && w.empty(a.slot(1)), "entry {k}");
    }
    let handlers = w
        .log
        .finished
        .iter()
        .filter(|f| {
            matches!(
                f,
                Cap::Zombie {
                    kind: ZombieKind::IrqHandler,
                    ..
                }
            )
        })
        .count();
    assert_eq!(handlers, 2);
    assert_eq!(w.log.drained, 5);
    assert!(w.log.finished.contains(&Cap::IrqControl));
}

#[test]
fn revoke_control_drains_a_bound_eventcount_under_preemption() {
    // One handler's slot 1 holds the last capability to an eventcount with
    // waiters; another handler sits in a CNode whose deletion a preemption
    // stopped, which may leave its zombie waiting at the CNode's park slot.
    // Revoking control finishes every one, preempted or not, the same way.
    let w = three_ways(|w, mode| {
        let ut = piece(w, 20, 30);
        let h0 = w.handler(0, 40);
        let ec = make_from(w, ut, ObjectType::Eventcount, 41);
        bind(w, 0, ec);
        wait_on(w, ec, 150);
        w.delete(ec);
        assert!(!w.empty(ec_slot(0)), "the handler's copy is now the last");
        // Handlers in a CNode, one of them bound to another eventcount
        // with waiters.
        let cn = make_from(w, ut, ObjectType::CNode(2), 42);
        let cnc = w.cap(cn);
        let Cap::CNode { ptr, .. } = cnc else {
            panic!()
        };
        for (k, i) in [(2u64, 1u64), (3, 3)] {
            let s = SlotRef(ptr).offset(i);
            ops::issue_handler(&mut w.mem, sl(CONTROL), entry(k), s).unwrap();
            w.log.live.insert(key(&w.cap(s)));
        }
        let ec2 = make_from(w, ut, ObjectType::Eventcount, 43);
        bind(w, 3, ec2);
        wait_on(w, ec2, 20);
        w.delete(ec2);
        // A copy of h0, and the CNode deleted partway.
        copy(&mut w.mem, h0, sl(44)).unwrap();
        let mut b = budget(Mode::Every);
        for _ in 0..3 {
            let _ = delete::delete(&mut w.mem, &mut w.log, cn, &mut b);
        }
        w.check();
        w.revoke_mode(sl(CONTROL), mode);
        assert!(w.descendants(sl(CONTROL)).is_empty());
        // Finish what's left of the CNode, then its piece.
        w.delete_mode(cn, mode);
        w.revoke_mode(ut, mode);
    });
    // Every handler's entry is clear and every handler finished; every
    // waiter was released once.
    for k in 0..4 {
        let a = SlotArray::of_handler(entry(k));
        assert!(w.empty(a.slot(0)) && w.empty(a.slot(1)), "entry {k}");
    }
    let handlers: Vec<u64> = w
        .log
        .finished
        .iter()
        .filter_map(|f| match f {
            Cap::Zombie {
                kind: ZombieKind::IrqHandler,
                ptr,
                ..
            } => Some(*ptr),
            _ => None,
        })
        .collect();
    assert_eq!(handlers.len(), 3);
    assert_eq!(w.log.drained, 170);
    // The boot capabilities, control and the piece.
    assert_eq!(w.log.live.len(), 5, "{:x?}", w.log.live);
}

#[test]
fn handler_zombie_drains_nested_eventcount() {
    // Deleted directly: the zombie clears slot 1, whose eventcount's queue
    // zombie releases a waiter a unit, then slot 0, then finishes.
    let w = three_ways(|w, mode| {
        let h = w.handler(5, 40);
        let ec = w.make(ObjectType::Eventcount, 41);
        bind(w, 5, ec);
        wait_on(w, ec, 7);
        w.delete(ec);
        w.delete_mode(h, mode);
        assert!(w.empty(h));
    });
    assert_eq!(w.log.drained, 7);
    let order: String = w.log.order.iter().collect();
    assert_eq!(
        order, "zzdddddddff",
        "the handler and its eventcount made zombies, the drains, then each finished"
    );
    // Inside a CNode's deletion: the handler's zombie nested at the CNode's
    // end slot.
    let w = three_ways(|w, mode| {
        let cn = w.make(ObjectType::CNode(1), 40);
        let Cap::CNode { ptr, .. } = w.cap(cn) else {
            panic!()
        };
        let s = SlotRef(ptr).offset(1);
        ops::issue_handler(&mut w.mem, sl(CONTROL), entry(6), s).unwrap();
        w.log.live.insert(key(&w.cap(s)));
        let ec = w.make(ObjectType::Eventcount, 41);
        bind(w, 6, ec);
        wait_on(w, ec, 4);
        w.delete(ec);
        w.delete_mode(cn, mode);
        assert!(w.empty(cn));
    });
    assert_eq!(w.log.drained, 4);
    assert_eq!(w.log.live.len(), 4, "{:x?}", w.log.live);
    // A handler in a CNode that sits in the handler's own park slot's
    // stead: the handler zombie's park slot takes a deferred zombie, and
    // the deletion still ends with everything finished.
    let w = three_ways(|w, mode| {
        let outer = w.make(ObjectType::CNode(2), 40);
        let inner = w.make(ObjectType::CNode(1), 41);
        let (Cap::CNode { ptr: op, .. }, Cap::CNode { ptr: ip, .. }) = (w.cap(outer), w.cap(inner))
        else {
            panic!()
        };
        // The handler at the outer CNode's end, the inner CNode before it.
        let hs = SlotRef(op).offset(3);
        ops::issue_handler(&mut w.mem, sl(CONTROL), entry(7), hs).unwrap();
        w.log.live.insert(key(&w.cap(hs)));
        let ec = w.make(ObjectType::Eventcount, 42);
        bind(w, 7, ec);
        wait_on(w, ec, 3);
        w.delete(ec);
        move_cap(&mut w.mem, inner, SlotRef(op).offset(2)).unwrap();
        let e = w.make(ObjectType::Endpoint, 43);
        move_cap(&mut w.mem, e, SlotRef(ip).offset(1)).unwrap();
        w.delete_mode(outer, mode);
        assert!(w.empty(outer));
    });
    assert_eq!(w.log.live.len(), 4, "{:x?}", w.log.live);
}

/// Makes the ITS's three shared tables from `ut` into the kernel's header
/// slots, largest first, as `its_setup` does on QEMU.
fn its_tables(w: &mut World, ut: SlotRef, mode: Mode) {
    let mut b = budget(mode);
    for (i, role, bits) in [
        (1, ItsRole::DeviceTable, 19),
        (0, ItsRole::CommandQueue, 16),
        (2, ItsRole::CollectionTable, 16),
    ] {
        // A preempted reset is restarted with the same piece.
        let cap = loop {
            match ops::retype_its_table(&mut w.mem, ut, role, bits, its_slot(i), &mut b) {
                Ok(c) => break c,
                Err(Error::Preempted) => continue,
                Err(e) => panic!("{role:?}: {e:?}"),
            }
        };
        assert_eq!(cap, w.cap(its_slot(i)));
        assert!(cap.is_hardware_table());
        // A table is never finished: the log doesn't track it as live.
    }
}

#[test]
fn revoke_keeps_its_tables() {
    let w = three_ways(|w, mode| {
        let ut = piece(w, 21, 30);
        // An object before the tables: the piece has a child when the
        // first table is made, so there is no reset.
        make_from(w, ut, ObjectType::Endpoint, 40);
        its_tables(w, ut, mode);
        // A table neither copies nor moves: the kernel finds it in its
        // header slot (K40).
        assert_eq!(
            copy(&mut w.mem, its_slot(0), sl(45)),
            Err(Error::NotDerivable)
        );
        assert_eq!(
            move_cap(&mut w.mem, its_slot(0), sl(45)),
            Err(Error::NotDerivable)
        );
        assert!(w.empty(sl(45)) && w.cap(its_slot(0)).is_hardware_table());
        // And objects after them, nested: a CNode holding an eventcount
        // with waiters, a copy of a frame.
        let cn = make_from(w, ut, ObjectType::CNode(2), 41);
        let Cap::CNode { ptr, .. } = w.cap(cn) else {
            panic!()
        };
        let ec = make_from(w, ut, ObjectType::Eventcount, 42);
        wait_on(w, ec, 5);
        move_cap(&mut w.mem, ec, SlotRef(ptr).offset(1)).unwrap();
        let f = make_from(w, ut, ObjectType::Frame4K, 43);
        copy(&mut w.mem, f, sl(44)).unwrap();
        w.check();
        w.revoke_mode(ut, mode);
        // Everything else is gone; the tables stay, and the revoke reports
        // three kept.
        assert_eq!(mdb::kept_children(&w.mem, ut), 3);
        assert_eq!(mdb::first_deletable_child(&w.mem, ut), None);
        for s in [sl(40), cn, sl(43), sl(44)] {
            assert!(w.empty(s), "{:#x}", s.0);
        }
        let d = w.descendants(ut);
        assert_eq!(d.len(), 3);
        assert!(d.iter().all(|&s| w.cap(s).is_hardware_table()));
        assert!(mdb::has_children(&w.mem, ut));
        // A second revoke changes nothing.
        w.revoke_mode(ut, mode);
        assert_eq!(mdb::kept_children(&w.mem, ut), 3);
        // The piece is never reset: a retype goes on above the tables.
        let Cap::Untyped {
            base, watermark, ..
        } = w.cap(ut)
        else {
            panic!()
        };
        assert!(watermark >= 0x12_0000, "the tables end at 1152 KiB");
        let e = make_from(w, ut, ObjectType::Endpoint, 45);
        assert_eq!(w.cap(e).object().unwrap().0, base + watermark);
        assert!(w.mem.cleared.is_empty(), "nothing was reset");
        assert_eq!(
            ops::reset(&mut w.mem, ut, &mut budget(mode)),
            Err(Error::InUse)
        );
    });
    assert_eq!(w.log.drained, 5);
    // No table was ever finished.
    assert!(w.log.finished.iter().all(|c| !c.is_hardware_table()));
}

#[test]
fn revoke_of_an_ancestor_keeps_its_tables() {
    // The tables' untyped capability is itself revoked away by a revocation
    // of its parent: the tables stay, now among the parent's descendants,
    // and the parent's piece is never reset.
    let w = three_ways(|w, mode| {
        let outer = piece(w, 22, 30);
        w.retype(outer, ObjectType::Untyped(20), 31, 1).unwrap();
        let ut = sl(31);
        its_tables(w, ut, mode);
        make_from(w, ut, ObjectType::Thread, 40);
        make_from(w, outer, ObjectType::WaitSet(9), 41);
        w.revoke_mode(outer, mode);
        assert!(w.empty(ut) && w.empty(sl(40)) && w.empty(sl(41)));
        assert_eq!(mdb::kept_children(&w.mem, outer), 3);
        assert!(mdb::has_children(&w.mem, outer));
        // Deleting the parent itself leaves the tables in place, children
        // of the boot piece now.
        w.delete_mode(outer, mode);
        assert_eq!(mdb::kept_children(&w.mem, ram()), 3);
    });
    assert!(w.mem.cleared.is_empty());
    assert!(w.log.finished.iter().all(|c| !c.is_hardware_table()));
}

/// Makes the SMMUv3's three shared tables from `ut` into the kernel's slots,
/// largest first, as `smmu_setup` does (C20a; K85).
fn smmu_tables(w: &mut World, ut: SlotRef, mode: Mode) {
    let mut b = budget(mode);
    for (i, role, bits) in [
        (0, SmmuRole::StreamTable, 17),
        (1, SmmuRole::CommandQueue, 12),
        (2, SmmuRole::EventQueue, 12),
    ] {
        let dst = its_slot(SMMU_SLOT + i);
        let cap = loop {
            match ops::retype_smmu_table(&mut w.mem, ut, role, bits, dst, &mut b) {
                Ok(c) => break c,
                Err(Error::Preempted) => continue,
                Err(e) => panic!("{role:?}: {e:?}"),
            }
        };
        assert_eq!(cap, w.cap(dst));
        assert!(matches!(cap, Cap::SmmuTable { role: r, bits: b, .. } if r == role && b == bits));
        assert!(cap.is_hardware_table());
    }
}

#[test]
fn a_revoke_steps_past_the_smmus_tables_and_the_itss() {
    // One piece holds all six tables, with objects before, between and after
    // them: the most a revocation steps past (K40; K85).
    assert_eq!(mdb::MAX_KEPT, 6);
    let w = three_ways(|w, mode| {
        let ut = piece(w, 22, 30);
        make_from(w, ut, ObjectType::Endpoint, 40);
        its_tables(w, ut, mode);
        make_from(w, ut, ObjectType::Eventcount, 41);
        smmu_tables(w, ut, mode);
        make_from(w, ut, ObjectType::Thread, 42);
        // An SMMU table neither copies nor moves.
        let t = its_slot(SMMU_SLOT);
        assert_eq!(copy(&mut w.mem, t, sl(45)), Err(Error::NotDerivable));
        assert_eq!(move_cap(&mut w.mem, t, sl(45)), Err(Error::NotDerivable));
        w.check();
        assert_eq!(w.descendants(ut).len(), 9);
        w.revoke_mode(ut, mode);
        assert!((40..43).all(|i| w.empty(sl(i))));
        assert_eq!(mdb::kept_children(&w.mem, ut), 6);
        assert_eq!(mdb::first_deletable_child(&w.mem, ut), None);
        let d = w.descendants(ut);
        assert_eq!(d.len(), 6);
        assert!(d.iter().all(|&s| w.cap(s).is_hardware_table()));
        // The piece is never reset under the hardware: an object made now
        // lies above the tables.
        make_from(w, ut, ObjectType::Endpoint, 43);
        w.revoke_mode(ut, mode);
        assert_eq!(mdb::kept_children(&w.mem, ut), 6);
        assert_eq!(
            ops::reset(&mut w.mem, ut, &mut budget(mode)),
            Err(Error::InUse)
        );
        // Nor does deleting the piece reach them.
        w.delete_mode(ut, mode);
        assert_eq!(mdb::kept_children(&w.mem, ram()), 6);
    });
    assert!(w.mem.cleared.is_empty());
    assert!(w.log.finished.iter().all(|c| !c.is_hardware_table()));
}

#[test]
#[should_panic(expected = "corrupt")]
fn a_run_with_a_seventh_table_is_corrupt() {
    // A revocation steps past at most six tables, the ITS's three and the
    // SMMUv3's three (K40; K85). A seventh, which only a kernel bug could
    // make, is reported, not taken for the end of the run with deletable
    // descendants behind it.
    let mut w = World::new().with_control();
    let ut = piece(&mut w, 22, 30);
    make_from(&mut w, ut, ObjectType::Endpoint, 40);
    its_tables(&mut w, ut, Mode::Never);
    smmu_tables(&mut w, ut, Mode::Never);
    let mut b = budget(Mode::Never);
    ops::retype_its_table(
        &mut w.mem,
        ut,
        ItsRole::CommandQueue,
        16,
        its_slot(6),
        &mut b,
    )
    .unwrap();
    make_from(&mut w, ut, ObjectType::Endpoint, 41);
    w.revoke(ut);
}

#[test]
fn its_tables_and_devices_need_ram() {
    let mut w = World::new();
    let dev = w.dev();
    let mut b = budget(Mode::Never);
    assert_eq!(
        ops::retype_its_table(
            &mut w.mem,
            dev,
            ItsRole::CommandQueue,
            16,
            its_slot(0),
            &mut b
        ),
        Err(Error::Retype(kmem::untyped::RetypeError::DeviceMemory))
    );
    assert_eq!(
        ops::retype_its_device(&mut w.mem, dev, 9, sl(40), &mut b),
        Err(Error::Retype(kmem::untyped::RetypeError::DeviceMemory))
    );
    // Sizes out of range, and a full destination.
    let r = ram();
    assert_eq!(
        ops::retype_its_table(
            &mut w.mem,
            r,
            ItsRole::CommandQueue,
            22,
            its_slot(0),
            &mut b
        ),
        Err(Error::Retype(kmem::untyped::RetypeError::BadSize))
    );
    assert_eq!(
        ops::retype_its_device(&mut w.mem, r, 13, sl(40), &mut b),
        Err(Error::Retype(kmem::untyped::RetypeError::BadSize))
    );
    let d = ops::retype_its_device(&mut w.mem, r, 10, sl(40), &mut b).unwrap();
    assert_eq!(
        d,
        Cap::ItsDevice {
            ptr: common::RAM,
            bits: 10
        }
    );
    w.log.live.insert(key(&d));
    assert_eq!(
        ops::retype_its_device(&mut w.mem, r, 10, sl(40), &mut b),
        Err(Error::DestNotEmpty)
    );
    // An ITS device is an object like any other: revoking its memory
    // finishes it, which is where the kernel unmaps it from the ITS.
    copy(&mut w.mem, sl(40), sl(41)).unwrap();
    w.revoke(r);
    assert!(w.empty(sl(40)) && w.empty(sl(41)));
    assert_eq!(w.log.finished, [d]);
    w.check();
}

/// A random capability space made from one piece with the ITS's tables in
/// it: objects, copies, mints and moves, some nested in CNodes. Revoking the
/// piece keeps exactly the tables, preempted or not.
#[test]
fn random_spaces_with_its_tables() {
    for seed in [1u64, 7, 0xa5a5] {
        let w = three_ways(|w, mode| {
            let mut rng = Lcg(seed);
            let ut = piece(w, 22, 30);
            for step in 0..300 {
                if step == 40 {
                    its_tables(w, ut, mode);
                }
                let free: Vec<u64> = (32..200).filter(|&i| w.empty(sl(i))).collect();
                let full: Vec<u64> = (32..200).filter(|&i| !w.empty(sl(i))).collect();
                let pick = |rng: &mut Lcg, v: &[u64]| v[rng.below(v.len() as u64) as usize];
                match rng.below(6) {
                    0 | 1 if !free.is_empty() => {
                        let ty = match rng.below(4) {
                            0 => ObjectType::Endpoint,
                            1 => ObjectType::CNode(1),
                            2 => ObjectType::Eventcount,
                            _ => ObjectType::Frame4K,
                        };
                        let i = pick(&mut rng, &free);
                        if w.retype(ut, ty, i, 1).is_ok() && w.cap(sl(i)).has_queue() {
                            wait_on(w, sl(i), rng.below(4));
                        }
                    }
                    2 if !free.is_empty() && !full.is_empty() => {
                        let (s, d) = (pick(&mut rng, &full), pick(&mut rng, &free));
                        let _ = copy(&mut w.mem, sl(s), sl(d));
                    }
                    3 if !full.is_empty() => {
                        // Move into a CNode, to nest.
                        let s = pick(&mut rng, &full);
                        let nodes: Vec<Cap> = full
                            .iter()
                            .map(|&i| w.cap(sl(i)))
                            .filter(|c| matches!(c, Cap::CNode { .. }))
                            .collect();
                        if let Some(&Cap::CNode { ptr, .. }) = nodes.first() {
                            let d = SlotRef(ptr).offset(rng.below(2));
                            if w.empty(d) {
                                let _ = move_cap(&mut w.mem, sl(s), d);
                            }
                        }
                    }
                    4 if !full.is_empty() => {
                        let s = pick(&mut rng, &full);
                        w.delete(sl(s));
                    }
                    _ => {}
                }
                w.check();
            }
            w.revoke_mode(ut, mode);
            assert_eq!(mdb::kept_children(&w.mem, ut), 3);
            assert_eq!(w.descendants(ut).len(), 3);
        });
        // Every object made was finished; only the tables and the boot
        // capabilities are left, with control and the piece.
        assert_eq!(w.log.live.len(), 5, "seed {seed}: {:x?}", w.log.live);
    }
}
