// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Map and Unmap (ADR 0057, rule 3; kernel specification, "Memory objects
//! and mappings", K42): every check before anything changes, a record from
//! the space's job, no entry written; Unmap's refusal to cut, its revoke
//! before its delete, and its unbind in steps whose cost follows the tables
//! present; and the destruction of an address space and of a memory object.

mod common;

use common::*;
use kcap::cap::Cap;
use kcap::mdb;
use kcap::rights::Rights;
use kvm::fault::{Access, Outcome};
use kvm::{MAX_PAGES, MAX_TIMEOUT, PAGE_SIZE, Status, mapping, object, space};

const VA: u64 = 0x40_0000;

#[test]
fn map_writes_no_entry_and_takes_a_record_from_the_spaces_job() {
    let sys = Sys::new(64, 64);
    let (sp, base) = sys.space(J2);
    let (mo, o) = sys.anonymous(4, J1);
    let before = (sys.charged(J1), sys.charged(J2));
    let m = map(&sys, mo, sp, VA, 0, 4, RW).expect("map");
    // One slab page of the space's job, for the record; nothing of the
    // object's job, and no table.
    assert_eq!(sys.charged(J1), before.0);
    assert_eq!(sys.charged(J2).slab_pages, before.1.slab_pages + 1);
    assert_eq!(sys.charged(J2).tables, 0);
    assert!(leaf(&sys, base, VA).is_none());
    // The record holds a copy of the capability, as its child, in the
    // mapping role.
    assert!(matches!(
        mapping::copy_of(&sys, m),
        Cap::MemoryObject {
            binding: Some(kcap::cap::Binding::Mapping),
            ..
        }
    ));
    assert_eq!(mdb::first_child(&sys, mo), Some(kcap::SlotRef(m.0)));
    let r = mapping::read(&sys, m);
    assert_eq!((r.va, r.pages, r.offset, r.timeout), (VA, 4, 0, T));
    assert_eq!(
        space::find(&sys, base, VA + 3 * PAGE_SIZE).map(|x| x.0),
        Some(m)
    );
    assert!(space::find(&sys, base, VA + 4 * PAGE_SIZE).is_none());
    sys.check(&[base], &[o]);
}

#[test]
fn map_checks_its_arguments_first() {
    let sys = Sys::new(64, 64);
    let (sp, base) = sys.space(J1);
    let (mo, _) = sys.anonymous(4, J1);
    for (va, off, pages, rights, e) in [
        (VA + 8, 0, 1, R, Status::InvalidArgument),
        (VA, 0, 0, R, Status::InvalidArgument),
        (VA, 3, 2, R, Status::InvalidArgument),
        (VA, u64::MAX, 2, R, Status::InvalidArgument),
        (VA, 0, 1, 0b111, Status::InvalidArgument),
        (VA, 0, 1, 0b010, Status::InvalidArgument),
        (VA, 0, 1, 0b1001, Status::InvalidArgument),
        (kvm::USER_TOP - PAGE_SIZE, 0, 2, R, Status::InvalidArgument),
    ] {
        assert_eq!(
            map(&sys, mo, sp, va, off, pages, rights),
            Err(e),
            "{va:#x} {off} {pages} {rights:#b}"
        );
    }
    // The fetch timeout: at most 2^62; the default needs a pager-backed
    // object (K52).
    assert_eq!(
        map_t(&sys, mo, sp, VA, 0, 1, R, MAX_TIMEOUT + 1),
        Err(Status::InvalidArgument)
    );
    assert_eq!(
        map_t(&sys, mo, sp, VA, 0, 1, R, u64::MAX),
        Err(Status::InvalidArgument)
    );
    assert!(map_t(&sys, mo, sp, VA, 0, 1, R, MAX_TIMEOUT).is_ok());
    // Nothing else was taken.
    assert_eq!(
        space::first(&sys, base).map(|m| mapping::read(&sys, m).va),
        Some(VA)
    );
    sys.check(&[base], &[]);
}

#[test]
fn map_rights_follow_the_capabilities() {
    let sys = Sys::new(64, 64);
    let (sp, base) = sys.space(J1);
    let (mo, _) = sys.anonymous(8, J1);
    let ro = sys.mint(mo, Rights::READ);
    let none = sys.mint(mo, Rights::GRANT);
    let ro_space = sys.mint(sp, Rights::READ);
    assert_eq!(map(&sys, ro, sp, VA, 0, 1, RW), Err(Status::MissingRight));
    assert_eq!(map(&sys, none, sp, VA, 0, 1, R), Err(Status::MissingRight));
    assert_eq!(
        map(&sys, mo, ro_space, VA, 0, 1, R),
        Err(Status::MissingRight)
    );
    assert!(map(&sys, ro, sp, VA, 0, 1, R).is_ok());
    assert!(map(&sys, mo, sp, VA + PAGE_SIZE, 1, 1, RX).is_ok());
    let empty = sys.slot();
    assert_eq!(
        map(&sys, empty, sp, VA + 0x10_0000, 0, 1, R),
        Err(Status::InvalidCapability)
    );
    assert_eq!(
        map(&sys, sp, sp, VA + 0x10_0000, 0, 1, R),
        Err(Status::WrongKind)
    );
    sys.check(&[base], &[]);
}

#[test]
fn map_refuses_write_on_immutable_and_execute_on_device() {
    let sys = Sys::new(64, 64);
    let (sp, base) = sys.space(J1);
    let flags = object::Flags {
        immutable: true,
        ..object::Flags::of(object::Kind::Contiguous)
    };
    let (img, _) = sys.boot(0x7000_0000, 4, flags);
    assert_eq!(map(&sys, img, sp, VA, 0, 1, RW), Err(Status::MissingRight));
    assert!(map(&sys, img, sp, VA, 0, 4, RX).is_ok());
    let dev = sys.device(0x0900_0000, 16);
    assert_eq!(
        map(&sys, dev, sp, VA + 0x10_0000, 0, 1, RX),
        Err(Status::InvalidArgument)
    );
    assert_eq!(
        map(&sys, dev, sp, VA + 0x10_0000, 0, 17, RW),
        Err(Status::InvalidArgument)
    );
    assert!(map(&sys, dev, sp, VA + 0x10_0000, 0, 16, RW).is_ok());
    // The seed's object, outside the direct map, and the framebuffer's,
    // non-cacheable, never execute.
    for f in [
        object::Flags {
            outside_direct_map: true,
            ..object::Flags::of(object::Kind::Contiguous)
        },
        object::Flags {
            non_cacheable: true,
            ..object::Flags::of(object::Kind::Contiguous)
        },
    ] {
        let (b, _) = sys.boot(0x7100_0000, 1, f);
        assert_eq!(
            map(&sys, b, sp, VA + 0x20_0000, 0, 1, RX),
            Err(Status::InvalidArgument)
        );
    }
    sys.check(&[base], &[]);
}

#[test]
fn map_refuses_an_overlap_busy() {
    let sys = Sys::new(64, 64);
    let (sp, base) = sys.space(J1);
    let (mo, _) = sys.anonymous(16, J1);
    assert!(map(&sys, mo, sp, VA + 4 * PAGE_SIZE, 0, 4, R).is_ok());
    for (va, pages) in [
        (VA, 5),
        (VA + 7 * PAGE_SIZE, 1),
        (VA + 5 * PAGE_SIZE, 1),
        (VA, 16),
    ] {
        assert_eq!(
            map(&sys, mo, sp, va, 0, pages, R),
            Err(Status::Busy),
            "{va:#x}"
        );
    }
    assert!(map(&sys, mo, sp, VA, 0, 4, R).is_ok());
    assert!(map(&sys, mo, sp, VA + 8 * PAGE_SIZE, 0, 4, R).is_ok());
    sys.check(&[base], &[]);
}

#[test]
fn map_fails_no_memory_for_the_record() {
    // J2 has no page for a slab page.
    let sys = Sys::new(64, 0);
    let (sp, base) = sys.space(J2);
    let (mo, o) = sys.anonymous(1, J1);
    assert_eq!(map(&sys, mo, sp, VA, 0, 1, R), Err(Status::NoMemory));
    assert!(!mdb::has_children(&sys, mo));
    assert!(space::first(&sys, base).is_none());
    sys.check(&[base], &[o]);
}

#[test]
fn device_mapping_record_is_charged_to_the_spaces_job() {
    let sys = Sys::new(64, 64);
    let (sp, base) = sys.space(J2);
    let dev = sys.device(0x0900_0000, 12);
    assert!(map(&sys, dev, sp, VA, 0, 1, RW).is_ok());
    assert_eq!(sys.charged(J2).slab_pages, 1);
    assert_eq!(touch(&sys, base, VA, Access::Write), Outcome::Mapped);
    assert_eq!(sys.charged(J2).tables, 3);
    assert_eq!(sys.charged(J1).total(), 0);
    sys.check(&[base], &[]);
}

#[test]
fn unmap_refuses_to_cut_a_mapping() {
    let sys = Sys::new(64, 64);
    let (sp, base) = sys.space(J1);
    let (mo, _) = sys.anonymous(4, J1);
    map(&sys, mo, sp, VA, 0, 4, RW).expect("map");
    assert_eq!(unmap(&sys, sp, VA, 1), Err(Status::InvalidArgument));
    assert_eq!(
        unmap(&sys, sp, VA + PAGE_SIZE, 3),
        Err(Status::InvalidArgument)
    );
    assert_eq!(
        unmap(&sys, sp, VA + 3 * PAGE_SIZE, 2),
        Err(Status::InvalidArgument)
    );
    let ro = sys.mint(sp, Rights::READ);
    assert_eq!(unmap(&sys, ro, VA, 4), Err(Status::MissingRight));
    assert!(space::first(&sys, base).is_some());
    // A range with nothing mapped is fine, and one around the mapping
    // removes it.
    assert_eq!(unmap(&sys, sp, VA + 0x10_0000, 4), Ok(()));
    assert_eq!(unmap(&sys, sp, VA - PAGE_SIZE, 6), Ok(()));
    assert!(space::first(&sys, base).is_none());
    assert!(!mdb::has_children(&sys, mo));
    sys.check(&[base], &[]);
}

#[test]
fn unmap_clears_entries_in_units_and_frees_the_record() {
    let sys = Sys::new(256, 64);
    let (sp, base) = sys.space(J1);
    let (mo, o) = sys.anonymous(64, J1);
    map(&sys, mo, sp, VA, 0, 64, RW).expect("map");
    for i in 0..64 {
        assert_eq!(
            touch(&sys, base, VA + i * PAGE_SIZE, Access::Write),
            Outcome::Mapped
        );
    }
    sys.check(&[base], &[o]);
    let slabs = sys.charged(J1).slab_pages;
    sys.take_effects();
    // Preempted after every unit: the unbind takes many steps, each
    // keeping its cursor, and the call is made again until it ends.
    let (r, calls) = unmap_with(&sys, sp, VA, 64, &mut every());
    assert_eq!(r, Ok(()));
    assert!(calls > 4, "{calls} calls");
    for i in 0..64 {
        assert!(leaf(&sys, base, VA + i * PAGE_SIZE).is_none());
    }
    // Each entry was invalidated once.
    let inv = sys
        .take_effects()
        .into_iter()
        .filter(|e| matches!(e, Effect::Invalidate { .. }))
        .count();
    assert_eq!(inv, 64);
    // The record went back: its slab page with it. The pages stay the
    // object's.
    assert_eq!(sys.charged(J1).slab_pages, slabs - 1);
    assert_eq!(object::read(&sys, o).map(|r| r.resident), Some(64));
    assert!(space::first(&sys, base).is_none());
    sys.check(&[base], &[o]);
}

#[test]
fn unmap_revokes_before_deleting() {
    let sys = Sys::new(64, 64);
    let (sp, base) = sys.space(J1);
    let (mo, _) = sys.anonymous(1, J1);
    let m = map(&sys, mo, sp, VA, 0, 1, RW).expect("map");
    // A capability derived from the mapping's copy, as listing yields.
    let listed = sys.slot();
    mapping::yield_cap(&mut sys.clone(), m, listed).expect("yield");
    assert!(matches!(
        sys.cap(listed),
        Cap::MemoryObject { binding: None, .. }
    ));
    assert_eq!(unmap(&sys, sp, VA, 1), Ok(()));
    assert!(
        sys.cap(listed).is_null(),
        "the listed capability outlived its mapping"
    );
    assert!(!mdb::has_children(&sys, mo));
    sys.check(&[base], &[]);
}

/// The most calls a walk over `tables` tables may take: each table's 512
/// entries visited once, at a few units of descent a step, so the cost
/// follows the tables present, never the range's length.
fn walk_bound(tables: u64) -> u32 {
    ((tables + 1) * 512 / 8) as u32
}

#[test]
fn unmap_of_2_36_pages_with_3_touched_takes_few_units() {
    // 2^36 pages is the whole user half: the walk steps over every absent
    // table at its level, so its cost follows the tables the three touched
    // pages needed.
    let sys = Sys::new(64, 64);
    let (sp, base) = sys.space(J1);
    let (mo, o) = sys.anonymous(MAX_PAGES, J1);
    let pages = kvm::USER_TOP / PAGE_SIZE;
    assert_eq!(pages, MAX_PAGES);
    map(&sys, mo, sp, 0, 0, pages, RW).expect("map");
    for p in [0, pages / 2, pages - 1] {
        assert_eq!(
            touch(&sys, base, p * PAGE_SIZE, Access::Write),
            Outcome::Mapped
        );
    }
    let tables = sys.charged(J1).tables;
    assert_eq!(tables, 9);
    let (r, calls) = unmap_with(&sys, sp, 0, pages, &mut every());
    assert_eq!(r, Ok(()));
    assert!(
        calls <= walk_bound(tables),
        "{calls} calls for {tables} tables"
    );
    sys.check(&[base], &[o]);
}

#[test]
fn revoking_the_object_of_a_large_mapping_takes_few_units() {
    let sys = Sys::new(64, 64);
    let (sp, base) = sys.space(J1);
    let (mo, o) = sys.anonymous(MAX_PAGES, J1);
    let pages = kvm::USER_TOP / PAGE_SIZE;
    map(&sys, mo, sp, 0, 0, pages, RW).expect("map");
    for p in [0, pages / 2, pages - 1] {
        assert_eq!(
            touch(&sys, base, p * PAGE_SIZE, Access::Read),
            Outcome::Mapped
        );
    }
    let tables = sys.charged(J1).tables;
    // Revoking the object's capability deletes the mapping's copy: its
    // unbind steps clear the entries; the record waits on the reap list
    // until its slot is empty, then goes.
    let mut budget = every();
    let mut n = 0;
    while kcap::delete::revoke(&mut sys.clone(), &mut sys.clone(), mo, &mut budget).is_err() {
        n += 1;
    }
    assert!(
        n <= walk_bound(tables),
        "{n} preemptions for {tables} tables"
    );
    kvm::hooks::after_delete(&mut sys.clone());
    assert!(space::first(&sys, base).is_none());
    for p in [0, pages / 2, pages - 1] {
        assert!(leaf(&sys, base, p * PAGE_SIZE).is_none());
    }
    sys.check(&[base], &[o]);
}

#[test]
fn space_destruction_revokes_each_copy_first_and_frees_its_tables() {
    let sys = Sys::new(64, 64);
    let (sp, base) = sys.space(J2);
    let (mo, o) = sys.anonymous(4, J1);
    let m = map(&sys, mo, sp, VA, 0, 4, RW).expect("map");
    let m2 = map(&sys, mo, sp, 0x1_0000_0000, 1, 1, R).expect("map");
    assert_eq!(touch(&sys, base, VA, Access::Write), Outcome::Mapped);
    assert_eq!(
        touch(&sys, base, 0x1_0000_0000, Access::Read),
        Outcome::Mapped
    );
    let listed = sys.slot();
    mapping::yield_cap(&mut sys.clone(), m, listed).expect("yield");
    let _ = m2;
    assert!(sys.charged(J2).tables > 0);
    sys.take_effects();
    // The space's only capability: deleting it destroys it.
    sys.delete(sp);
    assert!(
        sys.cap(listed).is_null(),
        "K42: the listed capability outlived its space"
    );
    assert!(!mdb::has_children(&sys, mo));
    // Every record and table went back to the space's job, after the
    // space was retired.
    assert_eq!(sys.charged(J2).total(), 0);
    let effects = sys.take_effects();
    assert!(effects.contains(&Effect::Retire { space: base }));
    assert_eq!(object::read(&sys, o).map(|r| r.resident), Some(2));
    sys.check(&[], &[o]);
}

#[test]
fn deleting_the_objects_last_capability_while_mapped_destroys_it_in_the_record() {
    let sys = Sys::new(64, 64);
    let (sp, base) = sys.space(J1);
    let (mo, o) = sys.anonymous(4, J2);
    map(&sys, mo, sp, VA, 0, 4, RW).expect("map");
    for i in 0..4 {
        assert_eq!(
            touch(&sys, base, VA + i * PAGE_SIZE, Access::Write),
            Outcome::Mapped
        );
    }
    assert_eq!(sys.charged(J2).frames, 4);
    // The user's capability goes: the mapping's copy is the last.
    sys.delete(mo);
    assert!(object::read(&sys, o).is_some_and(|r| !r.flags.destroyed));
    // Unmapping deletes the last copy: the object's zombie drains in the
    // record's slot, its pages back to its job, then the record goes.
    assert_eq!(unmap(&sys, sp, VA, 4), Ok(()));
    assert_eq!(sys.charged(J2).total(), 0, "the object's pages outlived it");
    assert!(object::read(&sys, o).is_some_and(|r| r.flags.destroyed));
    assert!(space::first(&sys, base).is_none());
    assert_eq!(sys.charged(J1).slab_pages, 0);
    sys.check(&[base], &[]);
}

#[test]
fn destroying_a_mapped_object_through_its_untyped_returns_every_charge() {
    // The object's last capability is the user's: revoking the mapping's
    // copy then deleting the user's destroys it.
    let sys = Sys::new(64, 64);
    let (sp, base) = sys.space(J1);
    let (mo, _) = sys.anonymous(8, J2);
    map(&sys, mo, sp, VA, 0, 8, RW).expect("map");
    for i in [0, 3, 7] {
        assert_eq!(
            touch(&sys, base, VA + i * PAGE_SIZE, Access::Write),
            Outcome::Mapped
        );
    }
    sys.revoke(mo);
    assert!(space::first(&sys, base).is_none());
    assert!(leaf(&sys, base, VA).is_none());
    sys.delete(mo);
    assert_eq!(sys.charged(J2).total(), 0);
    assert!(sys.host(|h| h.free(J2)) == 64);
    sys.check(&[base], &[]);
}

#[test]
fn destroying_an_object_frees_scattered_pages_at_a_cost_that_follows_them() {
    // Pages at the start, the middle and the end of a 2^36-page object: the
    // drain's walk steps over absent subtrees, keeping its cursor, so it
    // takes a few steps, and every frame and index node goes back.
    let sys = Sys::new(64, 64);
    let (sp, base) = sys.space(J1);
    let (mo, o) = sys.anonymous(MAX_PAGES, J2);
    let pages = kvm::USER_TOP / PAGE_SIZE;
    map(&sys, mo, sp, 0, 0, pages, RW).expect("map");
    for p in [0, pages / 2, pages - 1] {
        assert_eq!(
            touch(&sys, base, p * PAGE_SIZE, Access::Write),
            Outcome::Mapped
        );
    }
    assert_eq!(unmap(&sys, sp, 0, pages), Ok(()));
    assert!(sys.charged(J2).total() > 3);
    let mut budget = every();
    let n = sys.delete_with(mo, &mut budget);
    assert!(n < 64, "{n} preemptions");
    assert_eq!(sys.charged(J2).total(), 0);
    assert!(object::read(&sys, o).is_some_and(|r| r.flags.destroyed && r.index.node == 0));
    sys.check(&[base], &[]);
}
