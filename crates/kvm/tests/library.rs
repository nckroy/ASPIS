// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The kernel interface library's Map rules (C17a; ADR 0059, rule 3; kernel
//! specification, "The kernel interface library"): an executable map of
//! its object maps exactly its code segment, at a nonzero address, at most
//! once a space; its copy is a child of the library's original, so revoking
//! the capability presented to Map leaves it; Unmap refuses its range; only
//! the space's drain removes it, clearing the space's word first; a
//! listing yields no capability from it; and a clone of the library is an
//! ordinary object.

mod common;

use common::*;
use kcap::cap::Cap;
use kcap::mdb;
use kcap::rights::Rights;
use kvm::fault::{Access, Outcome};
use kvm::{PAGE_SIZE, Status, mapping, object, space};

const VA: u64 = 0x40_0000;
/// The library's object: six pages, the last four its code.
const BASE: u64 = 0x7000_0000;
const PAGES: u64 = 6;
const CODE: u64 = 4;
const FIRST: u64 = PAGES - CODE;
/// Where the tests map its code: its own place in the image, after the
/// entry table and read-only data mapped at [`VA`].
const CODE_VA: u64 = VA + FIRST * PAGE_SIZE;

#[test]
fn an_exact_executable_map_is_recorded_under_the_original() {
    let sys = Sys::new(64, 64);
    let (sp, base) = sys.space(J1);
    let (lib, original, o) = sys.library(BASE, PAGES, CODE);
    assert_eq!(object::library_code(&sys, o), Some((FIRST, CODE)));
    assert_eq!(space::library(&sys, base), 0);
    let m = map(&sys, lib, sp, CODE_VA, FIRST, CODE, RX).expect("map");
    assert_eq!(space::library(&sys, base), CODE_VA);
    assert_eq!(
        mapping::library_range(&sys, base),
        Some((CODE_VA, CODE_VA + CODE * PAGE_SIZE))
    );
    // The copy is the original's child, with the presented capability's
    // rights, and the presented capability has none.
    assert_eq!(
        mdb::first_child(&sys, original),
        Some(kcap::SlotRef(m.0)),
        "the copy is under the original"
    );
    assert!(mdb::first_child(&sys, lib) != Some(kcap::SlotRef(m.0)));
    assert!(!mdb::has_children(&sys, lib));
    assert!(matches!(
        mapping::copy_of(&sys, m),
        Cap::MemoryObject {
            rights: Rights::READ,
            binding: Some(kcap::cap::Binding::Mapping),
            ..
        }
    ));
    assert_eq!(touch(&sys, base, CODE_VA, Access::Exec), Outcome::Mapped);
    sys.check(&[base], &[o]);
}

#[test]
fn an_executable_map_of_anything_else_is_refused() {
    let sys = Sys::new(64, 64);
    let (sp, base) = sys.space(J1);
    let (lib, _, o) = sys.library(BASE, PAGES, CODE);
    for (va, offset, pages) in [
        // Address 0, which the space's word can't name.
        (0, FIRST, CODE),
        // Another offset, or another length.
        (CODE_VA, FIRST - 1, CODE),
        (CODE_VA, FIRST, CODE - 1),
        (CODE_VA, 0, PAGES),
    ] {
        assert_eq!(
            map(&sys, lib, sp, va, offset, pages, RX),
            Err(Status::InvalidArgument),
            "{va:#x} {offset} {pages}"
        );
    }
    // A writable map: the object is immutable, and the copy has no write
    // right.
    assert_eq!(
        map(&sys, lib, sp, CODE_VA, FIRST, CODE, RW),
        Err(Status::MissingRight)
    );
    assert_eq!(space::library(&sys, base), 0);
    assert!(space::first(&sys, base).is_none());
    // At most one a space.
    assert!(map(&sys, lib, sp, CODE_VA, FIRST, CODE, RX).is_ok());
    assert_eq!(
        map(&sys, lib, sp, CODE_VA + 0x10_0000, FIRST, CODE, RX),
        Err(Status::Busy)
    );
    // A read-only map of the table and read-only data, or of any part, is
    // an ordinary mapping.
    assert!(map(&sys, lib, sp, VA, 0, FIRST, R).is_ok());
    assert!(map(&sys, lib, sp, VA + 0x20_0000, 0, PAGES, R).is_ok());
    assert_eq!(space::library(&sys, base), CODE_VA);
    sys.check(&[base], &[o]);
}

#[test]
fn a_library_map_refused_after_its_rules_leaves_no_trace() {
    // Module docs of `kvm::mapping`, "The kernel interface library": an
    // executable map that passes the library's rules (step 4) but is
    // refused later, "missing right" (step 5), "busy" (an overlap, step 6)
    // or "no memory" (step 7), sets no space word, leaves no child under
    // the original, and gives no library range.
    // A mapping's copy goes right after the original, before the copy in
    // root slot 13 (`an_exact_executable_map_is_recorded_under_the_original`).
    let no_trace = |sys: &Sys, base: u64, original, lib| {
        assert_eq!(space::library(sys, base), 0);
        assert_eq!(mapping::library_range(sys, base), None);
        assert_eq!(
            mdb::first_child(sys, original),
            Some(lib),
            "a mapping's copy under the original"
        );
    };
    let sys = Sys::new(64, 0);
    let (sp, base) = sys.space(J1);
    let (lib, original, o) = sys.library(BASE, PAGES, CODE);
    // Missing right: a copy without the read right.
    let none = sys.mint(lib, Rights::NONE);
    assert_eq!(
        map(&sys, none, sp, CODE_VA, FIRST, CODE, RX),
        Err(Status::MissingRight)
    );
    no_trace(&sys, base, original, lib);
    // Busy: an ordinary read-only mapping already covers the code's place.
    let ro = map(&sys, lib, sp, CODE_VA, FIRST, 1, R).expect("map one page");
    assert_eq!(
        map(&sys, lib, sp, CODE_VA, FIRST, CODE, RX),
        Err(Status::Busy)
    );
    no_trace(&sys, base, original, lib);
    assert_eq!(space::find(&sys, base, CODE_VA).map(|x| x.0), Some(ro));
    // No memory: a space of J2, which has no pages for the record.
    let (sp2, base2) = sys.space(J2);
    assert_eq!(
        map(&sys, lib, sp2, CODE_VA, FIRST, CODE, RX),
        Err(Status::NoMemory)
    );
    no_trace(&sys, base2, original, lib);
    assert!(space::first(&sys, base2).is_none());
    // Each refusal changed nothing: the map goes through afterward.
    assert_eq!(unmap(&sys, sp, CODE_VA, 1), Ok(()));
    let m = map(&sys, lib, sp, CODE_VA, FIRST, CODE, RX).expect("map");
    assert_eq!(space::library(&sys, base), CODE_VA);
    assert_eq!(mdb::first_child(&sys, original), Some(kcap::SlotRef(m.0)));
    sys.check(&[base, base2], &[o]);
}

#[test]
fn unmap_refuses_the_library_code() {
    let sys = Sys::new(64, 64);
    let (sp, base) = sys.space(J1);
    let (lib, original, o) = sys.library(BASE, PAGES, CODE);
    let ro = map(&sys, lib, sp, VA, 0, FIRST, R).expect("map the table");
    let code = map(&sys, lib, sp, CODE_VA, FIRST, CODE, RX).expect("map the code");
    for (va, pages) in [
        (CODE_VA, CODE),
        (VA, PAGES),
        (CODE_VA + PAGE_SIZE, 1),
        (CODE_VA + (CODE - 1) * PAGE_SIZE, 2),
    ] {
        assert_eq!(
            unmap(&sys, sp, va, pages),
            Err(Status::InvalidArgument),
            "{va:#x} {pages}"
        );
    }
    assert_eq!(space::library(&sys, base), CODE_VA);
    assert_eq!(space::find(&sys, base, CODE_VA).map(|x| x.0), Some(code));
    assert_eq!(
        mdb::first_child(&sys, original),
        Some(kcap::SlotRef(code.0))
    );
    // The table's mapping, beside it, unmaps as any other.
    assert_eq!(unmap(&sys, sp, VA, FIRST), Ok(()));
    assert!(space::find(&sys, base, VA).is_none());
    let _ = ro;
    sys.check(&[base], &[o]);
}

#[test]
fn revoking_the_presented_capability_leaves_the_code_mapped() {
    let sys = Sys::new(64, 64);
    let (sp, base) = sys.space(J1);
    let (lib, original, o) = sys.library(BASE, PAGES, CODE);
    let ro = map(&sys, lib, sp, VA, 0, FIRST, R).expect("map the table");
    let code = map(&sys, lib, sp, CODE_VA, FIRST, CODE, RX).expect("map the code");
    assert_eq!(touch(&sys, base, CODE_VA, Access::Exec), Outcome::Mapped);
    assert_eq!(touch(&sys, base, VA, Access::Read), Outcome::Mapped);
    // Revoking it, then deleting it, as the root server's slot 13 might
    // be: the table's mapping was its child, and goes; the code's stays,
    // with the space's word.
    sys.revoke(lib);
    sys.delete(lib);
    assert!(space::find(&sys, base, VA).is_none());
    assert!(leaf(&sys, base, VA).is_none());
    assert_eq!(space::find(&sys, base, CODE_VA).map(|x| x.0), Some(code));
    assert!(leaf(&sys, base, CODE_VA).is_some());
    assert_eq!(space::library(&sys, base), CODE_VA);
    assert_eq!(
        mdb::first_child(&sys, original),
        Some(kcap::SlotRef(code.0))
    );
    let _ = ro;
    sys.check(&[base], &[o]);
}

#[test]
fn a_listing_yields_nothing_from_the_code_mapping() {
    // K42: a capability yielded from the code mapping's copy would hang
    // under the library's original, out of every holder's revocation, so
    // the yield is refused and the slot stays empty. The read-only
    // mapping of the entry table yields, a child of its own copy.
    let sys = Sys::new(64, 64);
    let (sp, base) = sys.space(J1);
    let (lib, _, o) = sys.library(BASE, PAGES, CODE);
    let ro = map(&sys, lib, sp, VA, 0, FIRST, R).expect("map the table");
    let code = map(&sys, lib, sp, CODE_VA, FIRST, CODE, RX).expect("map the code");
    let dst = sys.slot();
    assert_eq!(
        mapping::yield_cap(&mut sys.clone(), code, dst),
        Err(Status::InvalidArgument)
    );
    assert!(matches!(sys.cap(dst), Cap::Null));
    assert!(!mdb::has_children(&sys, kcap::SlotRef(code.0)));
    mapping::yield_cap(&mut sys.clone(), ro, dst).expect("yield from the table's mapping");
    assert!(matches!(
        sys.cap(dst),
        Cap::MemoryObject {
            rights: Rights::READ,
            binding: None,
            ..
        }
    ));
    assert_eq!(mdb::first_child(&sys, kcap::SlotRef(ro.0)), Some(dst));
    sys.check(&[base], &[o]);
}

#[test]
fn the_drain_clears_the_word_before_it_frees_a_record() {
    let sys = Sys::new(64, 64);
    let (sp, base) = sys.space(J1);
    let (lib, original, o) = sys.library(BASE, PAGES, CODE);
    let code = map(&sys, lib, sp, CODE_VA, FIRST, CODE, RX).expect("map the code");
    assert_eq!(touch(&sys, base, CODE_VA, Access::Exec), Outcome::Mapped);
    // The drain's first step clears the word and frees nothing.
    assert!(!space::drain_step(&mut sys.clone(), base));
    assert_eq!(space::library(&sys, base), 0);
    assert_eq!(space::first(&sys, base), Some(code));
    assert_eq!(
        mdb::first_child(&sys, original),
        Some(kcap::SlotRef(code.0))
    );
    // Destroying the space removes the mapping and its copy: once the
    // presented capability is gone too, the original has no child left.
    sys.delete(lib);
    sys.delete(sp);
    assert!(!mdb::has_children(&sys, original));
    assert!(sys.cap(original) != Cap::Null);
    sys.check(&[], &[o]);
}

#[test]
fn a_clone_of_the_library_is_an_ordinary_object() {
    let sys = Sys::new(64, 64);
    let (sp, base) = sys.space(J1);
    let (lib, _, o) = sys.library(BASE, PAGES, CODE);
    let (cs, c) = sys.clone_of(lib, J1, 0, PAGES).expect("clone");
    let r = object::read(&sys, c).expect("the clone");
    assert!(!r.flags.library);
    assert_eq!(object::library_code(&sys, c), None);
    // Mapped executable at the code's offset, it is an ordinary mapping,
    // a child of the presented capability, and sets no word.
    let m = map(&sys, cs, sp, CODE_VA, FIRST, CODE, RX).expect("map the clone");
    assert_eq!(space::library(&sys, base), 0);
    assert_eq!(mdb::first_child(&sys, cs), Some(kcap::SlotRef(m.0)));
    // Unmap takes it as any other.
    assert_eq!(unmap(&sys, sp, CODE_VA, CODE), Ok(()));
    sys.check(&[base], &[o, c]);
}
