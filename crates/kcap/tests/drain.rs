// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! C15's mechanisms in deletion (kernel specification, "Derivation and
//! revocation"; ADR 0049, rule 4; ADR 0052, rule 2): zombies that drain
//! before they clear their slots, bindings that unbind in several steps,
//! a drain item that deletes a capability whose object is already drained,
//! and a pager capability and its memory-object capabilities as one
//! object.
//!
//! The hooks of `common` stand in for the kernel: a memory object's or an
//! address space's drain has as many items as `Log::waiters` gives it, and
//! a binding's unbind as many extra steps as `Log::unbind_steps` gives its
//! slot. Each scenario that can be preempted runs never preempted,
//! preempted after every unit, and preempted at random, and must end the
//! same way.

mod common;

use std::cell::RefCell;
use std::rc::Rc;

use common::{FakeMem, Log, MODES, Mode, World, key, record, sl};
use kcap::SlotRef;
use kcap::cap::{Binding, Cap, SlotArray, ZombieKind};
use kcap::delete::{self, Hooks, NotLeaf, Unbound};
use kcap::mdb;
use kcap::ops::{self, Error};
use kcap::rights::Rights;
use kcap::slot::{self, Mem};
use kmem::untyped::ObjectType;

/// The record a memory-object capability names.
fn ptr_of(c: Cap) -> u64 {
    match c {
        Cap::MemoryObject { ptr, .. } | Cap::Pager { ptr, .. } => ptr,
        Cap::Zombie { ptr, .. } => ptr,
        _ => panic!("{c:x?} isn't a memory object"),
    }
}

/// A memory object in root slot `i`, with `items` to drain.
fn memory_object(w: &mut World, i: u64, items: u64) -> SlotRef {
    let s = w.make(ObjectType::MemoryObject, i);
    w.log.waiters.insert(ptr_of(w.cap(s)), items);
    s
}

/// Gives the memory object in `mo` a pager endpoint in its slot 1: a copy
/// of the endpoint in root slot `ep`, in the pager-endpoint role.
fn set_pager_endpoint(w: &mut World, mo: SlotRef, ep: SlotRef) -> SlotRef {
    let s1 = SlotArray::of_memory_object(ptr_of(w.cap(mo))).slot(1);
    let b = ops::bind_copy(&mut w.mem, ep, s1, Binding::PagerEndpoint).unwrap();
    assert_eq!(b.binding(), Some(Binding::PagerEndpoint));
    s1
}

/// The number of times `c` appears in the log's order.
fn count(log: &Log, c: char) -> usize {
    log.order.iter().filter(|&&x| x == c).count()
}

#[test]
fn slot_zombie_drains_before_its_slots() {
    for mode in MODES {
        let mut w = World::new();
        let ep = w.make(ObjectType::Endpoint, 20);
        let mo = memory_object(&mut w, 21, 3);
        let p = ptr_of(w.cap(mo));
        let s1 = set_pager_endpoint(&mut w, mo, ep);
        w.check();
        let restarts = w.delete_mode(mo, mode);
        w.check();
        // Zombify, three items drained, then the slots: the pager
        // endpoint's unbind, and the finish.
        let order: String = w.log.order.iter().collect();
        assert_eq!(order, "zdddu f".replace(' ', ""), "{mode:?}");
        assert!(w.empty(mo) && w.empty(s1));
        assert_eq!(w.log.drained_first.get(&p), Some(&3));
        assert!(!w.log.live.contains(&key(&Cap::Pager {
            ptr: p,
            rights: Rights::NONE
        })));
        if matches!(mode, Mode::Every) {
            assert!(restarts >= 4, "{restarts} restarts");
        }
    }
}

#[test]
fn a_draining_zombie_holds_its_count_past_its_slots() {
    // While it drains, Zombie(o, c + 1), with nothing cleared yet; then
    // Zombie(o, c), from which the slots are cleared.
    let mut w = World::new();
    let ep = w.make(ObjectType::Endpoint, 20);
    let mo = memory_object(&mut w, 21, 2);
    let s1 = set_pager_endpoint(&mut w, mo, ep);
    let p = ptr_of(w.cap(mo));
    let mut seen = Vec::new();
    loop {
        delete::delete_unit(&mut w.mem, &mut w.log, mo);
        w.check();
        match w.cap(mo) {
            Cap::Zombie {
                kind: ZombieKind::MemoryObject,
                n,
                ..
            } => {
                seen.push(n);
                if n == 3 {
                    assert!(!w.empty(s1), "a slot was cleared during the drain");
                }
            }
            Cap::Null => break,
            c => panic!("{c:x?}"),
        }
    }
    assert_eq!(seen, [3, 3, 2, 1, 0]);
    assert_eq!(w.log.drained_first.get(&p), Some(&2));
}

#[test]
fn an_address_space_drains_first_too() {
    let mut w = World::new();
    let s = w.make(ObjectType::AddressSpace, 20);
    let Cap::AddressSpace { base, .. } = w.cap(s) else {
        panic!()
    };
    w.log.waiters.insert(base, 2);
    w.delete(s);
    w.check();
    assert_eq!(w.log.drained_first.get(&base), Some(&2));
    let order: String = w.log.order.iter().collect();
    assert_eq!(order, "zddf");
}

#[test]
fn multi_step_unbind_keeps_the_binding_until_done() {
    for mode in MODES {
        let mut w = World::new();
        let mo = memory_object(&mut w, 20, 0);
        let r = record(0);
        ops::bind_mapping_copy(&mut w.mem, mo, r).unwrap();
        w.log.unbind_steps.insert(r.0, 3);
        w.check();
        // A delete stopped at a preemption point leaves the copy in its
        // slot, as a capability not yet removed.
        let mut b = common::budget(mode);
        let mut restarts = 0;
        while delete::delete(&mut w.mem, &mut w.log, r, &mut b).is_err() {
            restarts += 1;
            assert_eq!(w.cap(r).binding(), Some(Binding::Mapping));
            assert!(mdb::first_child(&w.mem, mo) == Some(r));
            w.check();
        }
        assert!(w.empty(r));
        assert_eq!(w.log.unbind_more, 3);
        let order: String = w.log.order.iter().collect();
        assert_eq!(order, "mmmu", "{mode:?}");
        if matches!(mode, Mode::Every) {
            assert_eq!(restarts, 3);
        }
        // The object lives on: its own capability remains.
        assert!(matches!(w.cap(mo), Cap::MemoryObject { .. }));
        w.check();
    }
}

#[test]
fn revoke_and_delete_wait_for_a_long_unbind() {
    for mode in MODES {
        let mut w = World::new();
        let mo = memory_object(&mut w, 20, 0);
        let a = record(0);
        let b = record(1);
        ops::bind_mapping_copy(&mut w.mem, mo, a).unwrap();
        ops::bind_mapping_copy(&mut w.mem, mo, b).unwrap();
        // A plain copy of a mapping's copy, as listing yields (K42): a
        // child of the copy, so revoking the object reaches it.
        let listed = sl(30);
        ops::copy(&mut w.mem, a, listed).unwrap();
        assert_eq!(w.cap(listed).binding(), None);
        w.log.unbind_steps.insert(a.0, 2);
        w.log.unbind_steps.insert(b.0, 1);
        w.revoke_mode(mo, mode);
        w.check();
        assert!(w.empty(a) && w.empty(b) && w.empty(listed));
        assert_eq!(count(&w.log, 'u'), 2, "each copy unbound once");
        assert_eq!(w.log.unbind_more, 3);
        assert!(!mdb::has_children(&w.mem, mo));
        // Then the object itself.
        w.delete_mode(mo, mode);
        w.check();
        assert_eq!(count(&w.log, 'f'), 1);
    }
}

#[test]
fn a_long_unbind_in_a_draining_objects_slot_finishes() {
    // A pager endpoint whose unbind drops its requests one a step (C15):
    // the memory object's zombie waits on it at its slot 1.
    for mode in MODES {
        let mut w = World::new();
        let ep = w.make(ObjectType::Endpoint, 20);
        let mo = memory_object(&mut w, 21, 1);
        let s1 = set_pager_endpoint(&mut w, mo, ep);
        w.log.unbind_steps.insert(s1.0, 4);
        w.delete_mode(mo, mode);
        w.check();
        let order: String = w.log.order.iter().collect();
        assert_eq!(order, "zdmmmmuf", "{mode:?}");
    }
}

#[test]
fn nested_memory_object_zombie_in_a_cnode_slot_finishes() {
    // The last capability to a memory object, held in a CNode: deleting
    // the CNode drains the object in place and finishes it, once, whatever
    // the preemption.
    let mut ends = Vec::new();
    for mode in MODES {
        let mut w = World::new();
        let c = w.make(ObjectType::CNode(2), 20);
        let mo = memory_object(&mut w, 21, 3);
        let p = ptr_of(w.cap(mo));
        let Cap::CNode { ptr: cp, .. } = w.cap(c) else {
            panic!()
        };
        let inner = SlotRef(cp).offset(3);
        ops::move_cap(&mut w.mem, mo, inner).unwrap();
        let ep = w.make(ObjectType::Endpoint, 22);
        set_pager_endpoint(&mut w, inner, ep);
        w.delete_mode(c, mode);
        w.check();
        assert_eq!(w.log.drained_first.get(&p), Some(&3), "{mode:?}");
        assert!(!w.log.live.contains(&key(&Cap::MemoryObject {
            ptr: p,
            rights: Rights::NONE,
            binding: None,
            page: 0
        })));
        assert_eq!(count(&w.log, 'f'), 2, "the object and the CNode");
        ends.push((w.mem.snapshot(), w.log.order.clone()));
    }
    // Every mode ends the same way, in the same order.
    assert!(ends.windows(2).all(|e| e[0] == e[1]));
}

#[test]
fn pager_and_memory_object_caps_share_finality() {
    let mut w = World::new();
    let p = w.make(ObjectType::PagerObject, 20);
    assert!(matches!(w.cap(p), Cap::Pager { .. }));
    assert!(mdb::is_final(&w.mem, p));
    let m = sl(21);
    ops::derive_memory_object(&mut w.mem, p, m, Rights::ALL).unwrap();
    // Right after the pager capability, one level deeper: the object's
    // capabilities stay one run.
    assert_eq!(slot::read(&w.mem, p).next, Some(m));
    assert_eq!(w.depth(m), w.depth(p) + 1);
    assert!(!mdb::is_final(&w.mem, p) && !mdb::is_final(&w.mem, m));
    assert_eq!(mdb::first_child(&w.mem, p), Some(m));
    w.check();
}

#[test]
fn deleting_last_mo_cap_keeps_object_while_pager_cap_lives() {
    let mut w = World::new();
    let p = w.make(ObjectType::PagerObject, 20);
    let m = sl(21);
    ops::derive_memory_object(&mut w.mem, p, m, Rights::READ).unwrap();
    ops::bind_mapping_copy(&mut w.mem, m, record(0)).unwrap();
    w.delete(m);
    w.delete(record(0));
    w.check();
    // The copy's unbind ran; nothing was made a zombie or finished.
    assert_eq!(w.log.order, ['u']);
    assert!(mdb::is_final(&w.mem, p));
}

#[test]
fn deleting_pager_cap_with_derived_mo_or_mapping_copy_destroys_nothing() {
    let mut w = World::new();
    let p = w.make(ObjectType::PagerObject, 20);
    let m = sl(21);
    ops::derive_memory_object(&mut w.mem, p, m, Rights::ALL).unwrap();
    ops::bind_mapping_copy(&mut w.mem, m, record(0)).unwrap();
    w.delete(p);
    w.check();
    assert!(w.log.order.is_empty());
    // The children stay where they are, in the run of the untyped memory
    // they came from.
    let ram = w.ram();
    let under: Vec<_> = w.descendants(ram);
    assert!(under.contains(&m) && under.contains(&record(0)));
    // Deleting the mapping's copy and then the last memory-object
    // capability destroys the object, once.
    w.delete(record(0));
    w.delete(m);
    w.check();
    let order: String = w.log.order.iter().collect();
    assert_eq!(order, "uzf");
}

#[test]
fn deleting_the_last_of_either_kind_destroys_the_object() {
    for pager_last in [false, true] {
        let mut w = World::new();
        let p = w.make(ObjectType::PagerObject, 20);
        let m = sl(21);
        ops::derive_memory_object(&mut w.mem, p, m, Rights::ALL).unwrap();
        let (first, last) = if pager_last { (m, p) } else { (p, m) };
        w.delete(first);
        assert!(w.log.order.is_empty());
        w.delete(last);
        w.check();
        let order: String = w.log.order.iter().collect();
        assert_eq!(order, "zf", "pager last: {pager_last}");
    }
}

#[test]
fn revoking_the_pager_cap_destroys_once() {
    for mode in MODES {
        let mut w = World::new();
        let p = w.make(ObjectType::PagerObject, 20);
        let ptr = ptr_of(w.cap(p));
        let m = sl(21);
        ops::derive_memory_object(&mut w.mem, p, m, Rights::ALL).unwrap();
        ops::bind_mapping_copy(&mut w.mem, m, record(0)).unwrap();
        ops::bind_mapping_copy(&mut w.mem, m, record(1)).unwrap();
        w.log.waiters.insert(ptr, 2);
        // Revoking the pager capability deletes what it derived, and
        // destroys nothing: the pager capability is left.
        w.revoke_mode(p, mode);
        w.check();
        assert!(w.empty(m) && w.empty(record(0)) && w.empty(record(1)));
        assert_eq!(count(&w.log, 'z'), 0);
        // Revoking its untyped memory then destroys the object, once.
        let ram = w.ram();
        w.revoke_mode(ram, mode);
        w.check();
        assert_eq!((count(&w.log, 'z'), count(&w.log, 'f')), (1, 1));
        assert_eq!(w.log.drained_first.get(&ptr), Some(&2));
    }
}

#[test]
fn pager_derive_only_drops_rights() {
    let mut w = World::new();
    let p = w.make(ObjectType::PagerObject, 20);
    let rw = Rights::READ.union(Rights::WRITE);
    assert_eq!(w.cap(p).rights(), rw, "read and write: the ceiling");
    let c = ops::derive_memory_object(&mut w.mem, p, sl(21), Rights::ALL).unwrap();
    assert_eq!(c.rights(), rw, "no grant, however asked");
    let c = ops::derive_memory_object(&mut w.mem, p, sl(22), Rights::READ).unwrap();
    assert_eq!(c.rights(), Rights::READ);
    // An immutable object's pager capability has no write right, so
    // nothing derived from it has.
    let ro = sl(23);
    ops::mint(&mut w.mem, p, ro, Rights::READ, ops::MintData::None).unwrap();
    assert!(
        matches!(w.cap(ro), Cap::Pager { .. }),
        "a copy is a pager capability"
    );
    let c = ops::derive_memory_object(&mut w.mem, ro, sl(24), Rights::ALL).unwrap();
    assert_eq!(c.rights(), Rights::READ);
    // Only from a pager capability, into an empty slot.
    assert_eq!(
        ops::derive_memory_object(&mut w.mem, sl(21), sl(25), Rights::ALL),
        Err(Error::WrongKind)
    );
    assert_eq!(
        ops::derive_memory_object(&mut w.mem, p, sl(21), Rights::ALL),
        Err(Error::DestNotEmpty)
    );
    assert_eq!(
        ops::derive_memory_object(&mut w.mem, sl(99), sl(25), Rights::ALL),
        Err(Error::Empty)
    );
    w.check();
}

#[test]
fn delete_leaf_finishes_a_drained_object_at_once() {
    let mut w = World::new();
    // A "killed clone": its own capability is gone, and a mapping copy is
    // its last.
    let k = memory_object(&mut w, 20, 0);
    let r = record(0);
    ops::bind_mapping_copy(&mut w.mem, k, r).unwrap();
    w.delete(k);
    assert!(mdb::is_final(&w.mem, r));
    let units = delete::delete_leaf(&mut w.mem, &mut w.log, r).unwrap();
    assert!(units >= 1);
    assert!(w.empty(r));
    let order: String = w.log.order.iter().collect();
    assert_eq!(order, "uzf");
    w.check();
    // A copy that isn't the last is a leaf too.
    let k = memory_object(&mut w, 21, 0);
    ops::bind_mapping_copy(&mut w.mem, k, record(1)).unwrap();
    delete::delete_leaf(&mut w.mem, &mut w.log, record(1)).unwrap();
    assert!(w.empty(record(1)) && !w.empty(k));
    w.check();
}

#[test]
fn delete_leaf_refuses_what_would_nest() {
    let mut w = World::new();
    // The last capability to a CNode with a full slot.
    let c = w.make(ObjectType::CNode(2), 20);
    let Cap::CNode { ptr: cp, .. } = w.cap(c) else {
        panic!()
    };
    let ep = w.make(ObjectType::Endpoint, 21);
    ops::copy(&mut w.mem, ep, SlotRef(cp).offset(1)).unwrap();
    assert!(mdb::is_final(&w.mem, c));
    // The last capability to an object with a queue: an endpoint.
    let lone = w.make(ObjectType::Endpoint, 25);
    // A memory object whose slot 1 holds its pager endpoint.
    let ep2 = w.make(ObjectType::Endpoint, 22);
    let mo = memory_object(&mut w, 23, 0);
    set_pager_endpoint(&mut w, mo, ep2);
    let before = w.mem.snapshot();
    for s in [c, lone, mo] {
        assert_eq!(
            delete::delete_leaf(&mut w.mem, &mut w.log, s),
            Err(NotLeaf),
            "{:x?}",
            w.cap(s)
        );
    }
    assert_eq!(w.mem.snapshot(), before, "a refusal changed something");
    assert!(w.log.order.is_empty());
    // A zombie.
    let mo2 = memory_object(&mut w, 24, 5);
    delete::delete_unit(&mut w.mem, &mut w.log, mo2);
    assert!(w.cap(mo2).is_zombie());
    assert_eq!(
        delete::delete_leaf(&mut w.mem, &mut w.log, mo2),
        Err(NotLeaf)
    );
    w.check();
}

/// Slot memory shared between a deletion and its hooks, as the kernel's
/// slot memory is reached from anywhere through the direct map.
#[derive(Clone)]
struct Shared(Rc<RefCell<FakeMem>>);

impl Mem for Shared {
    fn read(&self, s: SlotRef) -> [u64; 4] {
        self.0.borrow().read(s)
    }
    fn write(&mut self, s: SlotRef, w: [u64; 4]) {
        self.0.borrow_mut().write(s, w)
    }
    fn clear(&mut self, pa: u64, len: u64) {
        self.0.borrow_mut().clear(pa, len)
    }
    fn corrupt(&self, s: SlotRef) -> ! {
        self.0.borrow().corrupt(s)
    }
    fn read_word(&self, pa: u64) -> u64 {
        self.0.borrow().read_word(pa)
    }
    fn write_word(&mut self, pa: u64, value: u64) {
        self.0.borrow_mut().write_word(pa, value)
    }
}

/// Hooks whose drain of one memory object deletes, one per item, the
/// mapping copies of another, already drained, as an original's drain
/// deletes a killed clone's (C15).
struct Kill {
    log: Log,
    mem: Shared,
    original: u64,
    copies: Vec<SlotRef>,
    leaves: usize,
}

impl Hooks for Kill {
    fn finish(&mut self, cap: &Cap) -> u32 {
        self.log.finish(cap)
    }
    fn zombify(&mut self, cap: &Cap) -> u32 {
        self.log.zombify(cap)
    }
    fn unbind_step(&mut self, slot: SlotRef, cap: &Cap) -> Unbound {
        self.log.unbind_step(slot, cap)
    }
    fn unbind(&mut self, slot: SlotRef, cap: &Cap) -> u32 {
        self.log.unbind(slot, cap)
    }
    fn drain(&mut self, zombie: &Cap) -> bool {
        if let Cap::Zombie { ptr, .. } = *zombie
            && ptr == self.original
            && let Some(s) = self.copies.pop()
        {
            let mut mem = self.mem.clone();
            let mut log = std::mem::take(&mut self.log);
            let r = delete::delete_leaf(&mut mem, &mut log, s);
            self.log = log;
            assert!(r.is_ok(), "a killed clone's copy wasn't a leaf");
            self.leaves += 1;
            return self.copies.is_empty();
        }
        self.log.drain(zombie)
    }
}

#[test]
fn drain_unit_deletes_a_capability_whose_object_is_drained() {
    for mode in MODES {
        let mut w = World::new();
        let original = memory_object(&mut w, 20, 0);
        let clone = memory_object(&mut w, 21, 0);
        let o = ptr_of(w.cap(original));
        let k = ptr_of(w.cap(clone));
        let copies = [record(0), record(1), record(2)];
        for &r in &copies {
            ops::bind_mapping_copy(&mut w.mem, clone, r).unwrap();
        }
        // The clone's own capability goes; its mapping copies hold it.
        w.delete(clone);
        let shared = Shared(Rc::new(RefCell::new(std::mem::take(&mut w.mem))));
        let mut hooks = Kill {
            log: std::mem::take(&mut w.log),
            mem: shared.clone(),
            original: o,
            copies: copies.to_vec(),
            leaves: 0,
        };
        let mut mem = shared.clone();
        let mut b = common::budget(mode);
        while delete::delete(&mut mem, &mut hooks, original, &mut b).is_err() {}
        assert_eq!(hooks.leaves, 3);
        w.mem = shared.0.borrow().clone();
        w.log = hooks.log;
        w.check();
        assert!(copies.iter().all(|&r| w.empty(r)));
        // Both objects are finished, the clone inside the original's
        // drain, the original after.
        for p in [o, k] {
            assert!(!w.log.live.contains(&key(&Cap::Pager {
                ptr: p,
                rights: Rights::NONE
            })));
        }
        let order: String = w.log.order.iter().collect();
        assert_eq!(order, "zuuuzff", "{mode:?}");
    }
}

#[test]
fn preempted_drains_end_as_unpreempted() {
    // A memory object with items to drain, a pager endpoint whose unbind
    // takes steps, and mapping copies, some with long unbinds, all deleted
    // by revoking the untyped memory: every mode ends in the same state.
    let mut ends = Vec::new();
    for mode in MODES {
        let mut w = World::new();
        let ep = w.make(ObjectType::Endpoint, 20);
        let p = w.make(ObjectType::PagerObject, 21);
        let ptr = ptr_of(w.cap(p));
        w.log.waiters.insert(ptr, 5);
        let s1 = set_pager_endpoint(&mut w, p, ep);
        w.log.unbind_steps.insert(s1.0, 3);
        let m = sl(22);
        ops::derive_memory_object(&mut w.mem, p, m, Rights::ALL).unwrap();
        for i in 0..4 {
            ops::bind_mapping_copy(&mut w.mem, m, record(i)).unwrap();
            w.log.unbind_steps.insert(record(i).0, i as u32);
        }
        let s = w.make(ObjectType::AddressSpace, 23);
        let Cap::AddressSpace { base, .. } = w.cap(s) else {
            panic!()
        };
        w.log.waiters.insert(base, 2);
        let ram = w.ram();
        w.revoke_mode(ram, mode);
        w.check();
        assert_eq!(w.log.drained_first.get(&ptr), Some(&5));
        assert_eq!(w.log.drained_first.get(&base), Some(&2));
        // The pager endpoint's three, then the copies' 0, 1, 2 and 3.
        assert_eq!(w.log.unbind_more, 3 + (1 + 2 + 3));
        ends.push((w.mem.snapshot(), w.log.order.clone()));
    }
    assert!(ends.windows(2).all(|e| e[0] == e[1]));
}

// ---------------------------------------------------------------------
// A read-through clone's copy of its root's capability (C15; ADR 0049,
// rule 4; ADR 0057, rule 4; kernel specification K78).
// ---------------------------------------------------------------------

/// A pager-backed root in root slot 20, with a memory-object capability
/// derived from it in slot 21, and a clone's record in slot `clone_at`
/// whose slot 1 takes a read-through copy of slot 21: the pager
/// capability, the presented capability, the clone and its slot 1.
fn reader(w: &mut World, clone_at: u64) -> (SlotRef, SlotRef, SlotRef, SlotRef) {
    let p = w.make(ObjectType::PagerObject, 20);
    w.log.waiters.insert(ptr_of(w.cap(p)), 0);
    let mo = sl(21);
    ops::derive_memory_object(&mut w.mem, p, mo, Rights::ALL).unwrap();
    let c = memory_object(w, clone_at, 0);
    let s1 = SlotArray::of_memory_object(ptr_of(w.cap(c))).slot(1);
    ops::bind_read_through(&mut w.mem, mo, s1).unwrap();
    (p, mo, c, s1)
}

#[test]
fn bind_read_through_makes_a_read_only_child() {
    let mut w = World::new();
    let (p, mo, _c, s1) = reader(&mut w, 22);
    w.check();
    let b = w.cap(s1);
    assert_eq!(b.binding(), Some(Binding::ReadThrough));
    assert_eq!(b.rights(), Rights::READ);
    assert_eq!(ptr_of(b), ptr_of(w.cap(p)));
    assert_eq!(w.depth(s1), w.depth(mo) + 1);
    assert_eq!(mdb::first_child(&w.mem, mo), Some(s1));
    // One object: the pager capability, the presented one and the copy.
    assert!(b.same_object(&w.cap(p)) && !mdb::is_final(&w.mem, s1));
    // Only a memory object with the read right takes the role.
    let c2 = memory_object(&mut w, 23, 0);
    let s1b = SlotArray::of_memory_object(ptr_of(w.cap(c2))).slot(1);
    let ut = w.dev();
    w.retype(ut, ObjectType::DeviceMemory(12), 25, 1).unwrap();
    let wo = sl(26);
    ops::mint(&mut w.mem, mo, wo, Rights::WRITE, ops::MintData::None).unwrap();
    let before = w.mem.snapshot();
    for src in [p, sl(25), wo] {
        assert_eq!(
            ops::bind_read_through(&mut w.mem, src, s1b),
            Err(Error::WrongKind),
            "{:x?}",
            w.cap(src)
        );
    }
    // A full slot, or the deepest level, is refused too.
    assert_eq!(
        ops::bind_read_through(&mut w.mem, mo, s1),
        Err(Error::DestNotEmpty)
    );
    let mut deep = slot::read(&w.mem, sl(26));
    let was = deep;
    deep.cap = w.cap(mo).masked(Rights::READ);
    deep.depth = slot::MAX_DEPTH;
    slot::write(&mut w.mem, sl(26), &deep);
    let mid = w.mem.snapshot();
    assert_eq!(
        ops::bind_read_through(&mut w.mem, sl(26), s1b),
        Err(Error::TooDeep)
    );
    assert_eq!(w.mem.snapshot(), mid, "a refusal changed something");
    slot::write(&mut w.mem, sl(26), &was);
    assert_eq!(w.mem.snapshot(), before);
    // A clone of the clone keeps its copy beside the clone's: at its
    // depth, right after it, with the presented capability its parent.
    ops::bind_read_through_beside(&mut w.mem, s1, s1b).unwrap();
    assert_eq!(w.depth(s1b), w.depth(s1));
    assert_eq!(mdb::first_child(&w.mem, s1), None);
    assert_eq!(slot::read(&w.mem, s1).next, Some(s1b));
    // The write-only mint, then the copy and its sibling.
    assert_eq!(w.descendants(mo), [wo, s1, s1b]);
    assert_eq!(w.cap(s1b), b);
    w.check();
}

#[test]
fn bind_read_through_beside_makes_a_sibling() {
    let mut w = World::new();
    let (p, mo, _c, s1) = reader(&mut w, 22);
    let c2 = memory_object(&mut w, 23, 0);
    let s1b = SlotArray::of_memory_object(ptr_of(w.cap(c2))).slot(1);
    let c3 = memory_object(&mut w, 24, 0);
    let s1c = SlotArray::of_memory_object(ptr_of(w.cap(c3))).slot(1);
    let z = sl(27);
    let zombie = Cap::Zombie {
        kind: ZombieKind::MemoryObject,
        ptr: ptr_of(w.cap(c3)),
        n: 0,
    };
    slot::write(&mut w.mem, z, &slot::Slot::unlinked(zombie, 1));
    let before = w.mem.snapshot();
    // Refusals change nothing: an empty slot; a plain memory object, a
    // pager capability or a zombie; a full destination.
    assert_eq!(
        ops::bind_read_through_beside(&mut w.mem, sl(26), s1b),
        Err(Error::Empty)
    );
    for src in [mo, p, z] {
        assert_eq!(
            ops::bind_read_through_beside(&mut w.mem, src, s1b),
            Err(Error::WrongKind),
            "{:x?}",
            w.cap(src)
        );
    }
    assert_eq!(
        ops::bind_read_through_beside(&mut w.mem, s1, mo),
        Err(Error::DestNotEmpty)
    );
    assert_eq!(w.mem.snapshot(), before, "a refusal changed something");
    // A copy that somehow has a child is refused: the child would become
    // the sibling's.
    let child = w.cap(s1).masked(Rights::READ);
    mdb::insert_child(&mut w.mem, s1, sl(28), child).unwrap();
    let mid = w.mem.snapshot();
    assert_eq!(
        ops::bind_read_through_beside(&mut w.mem, s1, s1b),
        Err(Error::NotDerivable)
    );
    assert_eq!(w.mem.snapshot(), mid, "a refusal changed something");
    mdb::unlink(&mut w.mem, sl(28));
    slot::write(&mut w.mem, z, &slot::Slot::EMPTY);
    // A copy at the deepest level takes a sibling at the deepest level.
    let mut deep = slot::read(&w.mem, s1);
    deep.depth = slot::MAX_DEPTH;
    slot::write(&mut w.mem, s1, &deep);
    let b = ops::bind_read_through_beside(&mut w.mem, s1, s1b).unwrap();
    assert_eq!(b.binding(), Some(Binding::ReadThrough));
    assert_eq!(b.rights(), Rights::READ);
    assert_eq!(w.depth(s1b), slot::MAX_DEPTH);
    // And a sibling of the sibling, at the deepest level still.
    ops::bind_read_through_beside(&mut w.mem, s1b, s1c).unwrap();
    assert_eq!(w.depth(s1c), slot::MAX_DEPTH);
    assert_eq!(w.descendants(mo), [s1, s1b, s1c]);
    assert!(!mdb::is_final(&w.mem, s1b));
    w.check();
}

#[test]
fn a_read_through_copy_unbinds_in_steps() {
    for mode in MODES {
        for revoke in [false, true] {
            let mut w = World::new();
            let (_p, mo, _c, s1) = reader(&mut w, 22);
            w.log.unbind_steps.insert(s1.0, 3);
            let mut b = common::budget(mode);
            let mut restarts = 0;
            loop {
                let r = if revoke {
                    delete::revoke(&mut w.mem, &mut w.log, mo, &mut b)
                } else {
                    delete::delete(&mut w.mem, &mut w.log, s1, &mut b)
                };
                if r.is_ok() {
                    break;
                }
                restarts += 1;
                // Until its last step, the copy stays where it is; a
                // revoke also stops after the unit that removed it.
                assert!(
                    w.cap(s1).binding() == Some(Binding::ReadThrough) || (revoke && w.empty(s1))
                );
                w.check();
            }
            assert!(w.empty(s1));
            let order: String = w.log.order.iter().collect();
            assert_eq!(order, "mmmu", "{mode:?}, revoke {revoke}");
            if matches!(mode, Mode::Every) {
                assert_eq!(restarts, if revoke { 4 } else { 3 });
            }
            assert!(!w.empty(mo));
            w.check();
        }
    }
}

#[test]
fn revoking_the_presented_capability_reaches_every_generation() {
    for mode in MODES {
        let mut w = World::new();
        let (p, mo, _c1, s1) = reader(&mut w, 22);
        let c2 = memory_object(&mut w, 23, 0);
        let s2 = SlotArray::of_memory_object(ptr_of(w.cap(c2))).slot(1);
        ops::bind_read_through_beside(&mut w.mem, s1, s2).unwrap();
        assert_eq!(w.depth(s2), w.depth(s1));
        w.revoke_mode(mo, mode);
        w.check();
        assert!(w.empty(s1) && w.empty(s2), "{mode:?}");
        assert_eq!(count(&w.log, 'u'), 2, "each copy unbound once");
        assert!(!w.empty(mo) && !w.empty(p));
        // Deleting the presented capability instead leaves both copies,
        // under the pager capability, behind a barrier: revoking that
        // reaches them.
        let mut w = World::new();
        let (p, mo, _c1, s1) = reader(&mut w, 22);
        let c2 = memory_object(&mut w, 23, 0);
        let s2 = SlotArray::of_memory_object(ptr_of(w.cap(c2))).slot(1);
        ops::bind_read_through_beside(&mut w.mem, s1, s2).unwrap();
        w.delete_mode(mo, mode);
        w.check();
        assert!(!w.empty(s1) && !w.empty(s2));
        assert_eq!(count(&w.log, 'u'), 0);
        assert_eq!(mdb::first_child(&w.mem, p), Some(s1));
        w.revoke_mode(p, mode);
        w.check();
        assert!(w.empty(s1) && w.empty(s2));
        assert_eq!(count(&w.log, 'u'), 2);
    }
}

#[test]
fn a_chain_of_copies_beside_each_other_never_deepens() {
    // 100,000 generations, past the tree's 65,535 levels: generation k's
    // copy goes into slot 1 of record k mod 3, once generation k - 3's is
    // deleted there, as an earlier clone's teardown deletes it, beside
    // generation k - 1's. Halfway, the presented capability is deleted,
    // not revoked, so the later copies go beside an orphaned one.
    const GENERATIONS: u64 = 100_000;
    for mode in MODES {
        let mut w = World::new();
        let (p, mo, c0, s0) = reader(&mut w, 22);
        let x1 = memory_object(&mut w, 23, 0);
        let x2 = memory_object(&mut w, 24, 0);
        let slots: Vec<SlotRef> = [c0, x1, x2]
            .iter()
            .map(|&c| SlotArray::of_memory_object(ptr_of(w.cap(c))).slot(1))
            .collect();
        assert_eq!(slots[0], s0);
        // An unrelated read-only copy of the presented capability.
        let other = sl(29);
        ops::mint(&mut w.mem, mo, other, Rights::READ, ops::MintData::None).unwrap();
        let depth = w.depth(s0);
        for k in 1..=GENERATIONS {
            let at = slots[(k % 3) as usize];
            let prev = slots[((k - 1) % 3) as usize];
            if k == GENERATIONS / 2 {
                w.delete_mode(mo, mode);
                assert_eq!(count(&w.log, 'u'), (k as usize).saturating_sub(3));
            }
            if !w.empty(at) {
                w.delete_mode(at, mode);
            }
            ops::bind_read_through_beside(&mut w.mem, prev, at).unwrap();
            if k.is_multiple_of(4096) || k == GENERATIONS {
                let live: Vec<SlotRef> = slots.iter().copied().filter(|&s| !w.empty(s)).collect();
                assert_eq!(live.len(), 3, "{mode:?} at {k}");
                for &s in &live {
                    assert_eq!(w.depth(s), depth, "{mode:?} at {k}");
                }
                let mut run: Vec<SlotRef> = w
                    .descendants(p)
                    .into_iter()
                    .filter(|&s| w.cap(s).binding() == Some(Binding::ReadThrough))
                    .collect();
                run.sort();
                let mut want = live.clone();
                want.sort();
                assert_eq!(run, want, "{mode:?} at {k}");
                w.check();
            }
        }
        assert!(w.empty(mo) && !w.empty(other));
        // Revoking the unrelated copy reaches none of them.
        let unbound = count(&w.log, 'u');
        w.revoke_mode(other, mode);
        assert_eq!(count(&w.log, 'u'), unbound);
        // Revoking the pager capability unbinds each live copy once.
        w.revoke_mode(p, mode);
        w.check();
        assert_eq!(count(&w.log, 'u'), unbound + 3, "{mode:?}");
        assert!(slots.iter().all(|&s| w.empty(s)));
        assert!(!w.empty(p));
    }
}

#[test]
fn copies_bound_beside_between_a_revokes_units_are_reached() {
    // Revoke keeps no cursor: each unit takes the first deletable
    // descendant afresh. A copy bound beside one the revoke hasn't reached
    // yet, between its units, is in its run still, and is unbound once.
    const SPARE: u64 = 24;
    for mode in [Mode::Every, Mode::Random(0x5eed)] {
        let mut w = World::new();
        let (p, mo, _c, s1) = reader(&mut w, 22);
        let slot1 = |w: &World, c: SlotRef| SlotArray::of_memory_object(ptr_of(w.cap(c))).slot(1);
        // Eleven more generations before the revoke.
        let mut copies = vec![s1];
        for i in 23..34 {
            let c = memory_object(&mut w, i, 0);
            let at = slot1(&w, c);
            ops::bind_read_through_beside(&mut w.mem, *copies.last().unwrap(), at).unwrap();
            copies.push(at);
        }
        let spare: Vec<SlotRef> = (34..34 + SPARE)
            .map(|i| {
                let c = memory_object(&mut w, i, 0);
                slot1(&w, c)
            })
            .collect();
        // An unrelated session, derived from the pager capability, with its
        // own copy.
        let mo2 = sl(60);
        ops::derive_memory_object(&mut w.mem, p, mo2, Rights::ALL).unwrap();
        let dc = memory_object(&mut w, 61, 0);
        let d1 = slot1(&w, dc);
        ops::bind_read_through(&mut w.mem, mo2, d1).unwrap();
        let depth = w.depth(s1);
        let mut b = common::budget(mode);
        let mut used = 0;
        let mut restarts = 0;
        while delete::revoke(&mut w.mem, &mut w.log, mo, &mut b).is_err() {
            restarts += 1;
            assert!(restarts < 100_000, "the revoke never ended");
            w.check();
            if used == spare.len() {
                continue;
            }
            // Beside the newest copy left, then beside the next the
            // revoke takes, by turns.
            let live: Vec<SlotRef> = copies.iter().copied().filter(|&s| !w.empty(s)).collect();
            let src = if used % 2 == 0 {
                live.last()
            } else {
                live.first()
            };
            let Some(&src) = src else { continue };
            let at = spare[used];
            ops::bind_read_through_beside(&mut w.mem, src, at).unwrap();
            assert_eq!(w.depth(at), depth);
            assert!(w.descendants(mo).contains(&at), "{mode:?}");
            copies.push(at);
            used += 1;
            w.check();
        }
        assert!(used > 0, "{mode:?}: nothing bound mid-revoke");
        if matches!(mode, Mode::Every) {
            assert_eq!(used, spare.len(), "a unit between every bind");
        }
        assert!(copies.iter().all(|&s| w.empty(s)), "{mode:?}");
        assert_eq!(count(&w.log, 'u'), copies.len(), "{mode:?}: each copy once");
        // The unrelated session's copy is untouched.
        assert_eq!(w.cap(d1).binding(), Some(Binding::ReadThrough));
        assert_eq!(w.descendants(mo2), [d1]);
        assert!(!w.empty(mo) && !w.empty(p));
        w.check();
    }
}

#[test]
fn the_copy_keeps_its_object_alive() {
    for mode in MODES {
        let mut w = World::new();
        let (p, mo, _c, s1) = reader(&mut w, 22);
        let root = Cap::Pager {
            ptr: ptr_of(w.cap(p)),
            rights: Rights::NONE,
        };
        w.delete_mode(mo, mode);
        w.delete_mode(p, mode);
        w.check();
        assert!(w.log.live.contains(&key(&root)), "the copy keeps it");
        assert!(mdb::is_final(&w.mem, s1));
        // The copy's deletion unbinds it, then finishes the object, once.
        w.delete_mode(s1, mode);
        w.check();
        assert!(w.empty(s1));
        assert!(!w.log.live.contains(&key(&root)));
        let order: String = w.log.order.iter().collect();
        assert_eq!(order, "uzf", "{mode:?}");
    }
}

#[test]
fn a_memory_objects_slot_holding_the_roots_last_capability_finishes_both() {
    // kcap's rules 4 and 5 alone, with no kvm drain that empties slot 1
    // first: the clone's zombie meets its root's last capability in its
    // slot 1, and the root's pager endpoint in the root's slot 1.
    let mut ends = Vec::new();
    for mode in MODES {
        let mut w = World::new();
        let (p, mo, c, s1) = reader(&mut w, 22);
        let ep = w.make(ObjectType::Endpoint, 24);
        set_pager_endpoint(&mut w, p, ep);
        let rp = ptr_of(w.cap(p));
        let cp = ptr_of(w.cap(c));
        w.delete(mo);
        w.delete(p);
        assert!(mdb::is_final(&w.mem, s1));
        let mut b = common::budget(mode);
        let mut n = 0;
        while delete::delete(&mut w.mem, &mut w.log, c, &mut b).is_err() {
            w.check();
            n += 1;
            assert!(n < 1000, "never ends");
        }
        w.check();
        for ptr in [rp, cp] {
            assert!(!w.log.live.contains(&key(&Cap::MemoryObject {
                ptr,
                rights: Rights::NONE,
                binding: None,
                page: 0
            })));
        }
        assert_eq!(count(&w.log, 'f'), 2, "the root and the clone, once each");
        assert!(!w.empty(ep), "the endpoint's own capability stays");
        ends.push((w.mem.snapshot(), w.log.order.clone()));
    }
    assert!(ends.windows(2).all(|e| e[0] == e[1]));
}

#[test]
fn delete_leaf_refuses_a_memory_object_with_a_reader_copy() {
    let mut w = World::new();
    let (_p, _mo, c, s1) = reader(&mut w, 22);
    assert!(mdb::is_final(&w.mem, c));
    let before = w.mem.snapshot();
    assert_eq!(delete::delete_leaf(&mut w.mem, &mut w.log, c), Err(NotLeaf));
    assert_eq!(w.mem.snapshot(), before);
    // Once the copy is gone, the clone's last capability is a leaf.
    w.delete(s1);
    assert!(delete::delete_leaf(&mut w.mem, &mut w.log, c).is_ok());
    w.check();
}

#[test]
fn a_mapping_copy_under_an_original_outlives_revoking_the_presented_capability() {
    // C17a's library mapping (ADR 0059, rule 3; ADR 0049, rule 4): the
    // copy is the original's child, with the presented capability's
    // rights, so revoking the presented capability leaves it, while an
    // ordinary mapping made through that capability goes.
    let mut w = World::new();
    let original = memory_object(&mut w, 20, 0);
    let presented = sl(21);
    ops::mint(
        &mut w.mem,
        original,
        presented,
        Rights::READ,
        ops::MintData::None,
    )
    .unwrap();
    let rights = w.cap(presented).rights();
    let code = ops::bind_mapping_copy_under(&mut w.mem, original, rights, record(0)).unwrap();
    assert_eq!(code.binding(), Some(Binding::Mapping));
    assert_eq!(code.rights(), Rights::READ);
    assert_eq!(w.cap(record(0)), code);
    assert!(w.descendants(original).contains(&record(0)));
    assert!(!w.descendants(presented).contains(&record(0)));
    // Masking never adds a right.
    let wider =
        ops::bind_mapping_copy_under(&mut w.mem, presented, Rights::ALL, record(2)).unwrap();
    assert_eq!(wider.rights(), Rights::READ);
    w.delete(record(2));
    // An ordinary mapping of another part, through the presented
    // capability.
    ops::bind_mapping_copy(&mut w.mem, presented, record(1)).unwrap();
    w.check();
    w.revoke(presented);
    w.check();
    assert!(w.empty(record(1)) && !w.empty(record(0)));
    assert_eq!(w.cap(record(0)), code);
    // Revoking the original reaches it.
    w.revoke(original);
    w.check();
    assert!(w.empty(record(0)) && w.empty(presented));
}

#[test]
fn a_mapping_copy_under_refuses_as_a_mapping_copy_does() {
    let mut w = World::new();
    let original = memory_object(&mut w, 20, 0);
    let ep = w.make(ObjectType::Endpoint, 22);
    ops::bind_mapping_copy_under(&mut w.mem, original, Rights::READ, record(0)).unwrap();
    let before = w.mem.snapshot();
    // A full destination, an empty parent, and a parent of a kind no
    // mapping holds: nothing changes.
    assert_eq!(
        ops::bind_mapping_copy_under(&mut w.mem, original, Rights::READ, record(0)),
        Err(Error::DestNotEmpty)
    );
    assert_eq!(
        ops::bind_mapping_copy_under(&mut w.mem, sl(30), Rights::READ, record(1)),
        Err(Error::Empty)
    );
    assert_eq!(
        ops::bind_mapping_copy_under(&mut w.mem, ep, Rights::READ, record(1)),
        Err(Error::WrongKind)
    );
    assert_eq!(w.mem.snapshot(), before);
    w.check();
}
