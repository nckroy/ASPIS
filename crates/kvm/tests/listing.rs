// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Listing an address space's mappings (ADR 0057, rule 3; kernel
//! specification K41, K42): descriptions from a cursor, what fits in one
//! message with the next cursor, and a capability derived from a listed
//! mapping's own copy, which unmapping or destroying the space takes back.

mod common;

use common::*;
use kcap::cap::Cap;
use kcap::rights::Rights;
use kvm::mapping::{self, Description, MAX_LISTED, listed};
use kvm::{PAGE_SIZE, Status};

const VA: u64 = 0x40_0000;

fn list(sys: &Sys, space: u64, cursor: u64) -> (Vec<Description>, u64) {
    let mut out = [[0u64; 6]; MAX_LISTED];
    let l = mapping::list(sys, space, cursor, &mut out);
    (out[..l.count].to_vec(), l.next)
}

#[test]
fn list_returns_descriptions_and_a_cursor() {
    let sys = Sys::new(64, 64);
    let (sp, base) = sys.space(J1);
    let (mo, _) = sys.anonymous(8, J1);
    let dev = sys.device(0x0900_0000, 13);
    map(&sys, mo, sp, VA, 2, 3, RW).expect("map");
    map(&sys, dev, sp, VA + 0x10_0000, 0, 2, R).expect("map");
    map_t(&sys, mo, sp, VA + 0x20_0000, 0, 1, RX, 7).expect("map");
    let (d, next) = list(&sys, base, 0);
    assert_eq!(next, 0);
    let anon = listed::ANONYMOUS << listed::KIND_SHIFT;
    assert_eq!(
        d,
        [
            [VA, 3, 2, RW | anon, T, 0],
            [
                VA + 0x10_0000,
                2,
                0,
                R | listed::DEVICE << listed::KIND_SHIFT,
                T,
                0
            ],
            [VA + 0x20_0000, 1, 0, RX | anon, 7, 0],
        ]
    );
    // From a cursor past the first.
    let (d, _) = list(&sys, base, VA + PAGE_SIZE);
    assert_eq!(d.len(), 2);
    assert_eq!(d[0][0], VA + 0x10_0000);
}

#[test]
fn list_fits_one_message() {
    let sys = Sys::new(64, 64);
    let (sp, base) = sys.space(J1);
    let (mo, _) = sys.anonymous(1, J1);
    let n = MAX_LISTED as u64 + 5;
    for i in 0..n {
        map(&sys, mo, sp, VA + i * PAGE_SIZE, 0, 1, R).expect("map");
    }
    let (d, next) = list(&sys, base, 0);
    assert_eq!(d.len(), MAX_LISTED);
    assert_eq!(next, VA + MAX_LISTED as u64 * PAGE_SIZE);
    let (d2, next2) = list(&sys, base, next);
    assert_eq!(d2.len(), 5);
    assert_eq!(next2, 0);
}

#[test]
fn listed_capability_rights_follow_the_mapping() {
    let sys = Sys::new(64, 64);
    let (sp, base) = sys.space(J1);
    let (mo, _) = sys.anonymous(2, J1);
    let ro = map(&sys, mo, sp, VA, 0, 1, R).expect("map");
    let rw = map(&sys, mo, sp, VA + PAGE_SIZE, 1, 1, RW).expect("map");
    for (m, want) in [(ro, Rights::READ), (rw, Rights::READ.union(Rights::WRITE))] {
        let d = sys.slot();
        mapping::yield_cap(&mut sys.clone(), m, d).expect("yield");
        match sys.cap(d) {
            Cap::MemoryObject {
                rights,
                binding: None,
                ..
            } => assert_eq!(rights, want),
            c => panic!("{c:x?}"),
        }
    }
    // A full destination is refused.
    let d = sys.slot();
    mapping::yield_cap(&mut sys.clone(), ro, d).expect("yield");
    assert_eq!(
        mapping::yield_cap(&mut sys.clone(), ro, d),
        Err(Status::InvalidArgument)
    );
    let _ = base;
}

#[test]
fn unmap_and_space_destruction_revoke_listed_capabilities() {
    let sys = Sys::new(64, 64);
    let (sp, base) = sys.space(J1);
    let (mo, o) = sys.anonymous(2, J1);
    let a = map(&sys, mo, sp, VA, 0, 1, RW).expect("map");
    let b = map(&sys, mo, sp, VA + PAGE_SIZE, 1, 1, RW).expect("map");
    let (la, lb) = (sys.slot(), sys.slot());
    mapping::yield_cap(&mut sys.clone(), a, la).expect("yield");
    mapping::yield_cap(&mut sys.clone(), b, lb).expect("yield");
    // A copy of a listed capability goes too: it descends from the
    // mapping's copy.
    let lb2 = sys.mint(lb, Rights::READ);
    assert_eq!(unmap(&sys, sp, VA, 1), Ok(()));
    assert!(sys.cap(la).is_null());
    assert!(!sys.cap(lb).is_null());
    sys.delete(sp);
    assert!(sys.cap(lb).is_null() && sys.cap(lb2).is_null());
    assert_eq!(sys.charged(J1).slab_pages, 0);
    assert_eq!(sys.charged(J1).tables, 0);
    sys.check(&[], &[o]);
    let _ = base;
}

#[test]
fn listing_a_pager_backed_mapping_reports_its_badge() {
    // K41: a pager-backed object's mapping lists its pager endpoint copy's
    // badge, as its page requests carry it; a clone's lists none.
    let sys = Sys::new(64, 64);
    let (sp, base) = sys.space(J1);
    let (pc, _o, _ep) = sys.pager(4, J1, 500, false, 0x5eed);
    let mo = sys.slot();
    kcap::ops::derive_memory_object(&mut sys.clone(), pc, mo, Rights::ALL).expect("derive");
    map_t(&sys, mo, sp, VA, 0, 4, R, 9).expect("map");
    let (c, _) = sys.clone_of(mo, J1, 0, 4).expect("clone");
    map_t(&sys, c, sp, VA + 0x10_0000, 0, 4, RW, 9).expect("map the clone");
    let (d, _) = list(&sys, base, 0);
    let pager = listed::PAGER_BACKED << listed::KIND_SHIFT;
    let anon = listed::ANONYMOUS << listed::KIND_SHIFT;
    assert_eq!(
        d,
        [
            [VA, 4, 0, R | pager, 9, 0x5eed],
            [VA + 0x10_0000, 4, 0, RW | anon, 9, 0],
        ]
    );
}

#[test]
fn a_mass_revoke_leaves_listing_bounded_and_map_free_to_reuse_the_ranges() {
    // Revoking an object's capability unbinds every mapping copy at once;
    // the reap after it frees only a bounded few. Listing counts the dead
    // records it skips against its bound, and Map frees those in its own
    // range, so no range is busy with nothing mapped there.
    let n = 3 * mapping::LIST_VISITS as u64;
    let sys = Sys::new(256, 64);
    let (sp, base) = sys.space(J1);
    let (mo, _) = sys.anonymous(n, J1);
    for i in 0..n {
        map(&sys, mo, sp, VA + 2 * i * PAGE_SIZE, i, 1, RW).expect("map");
    }
    sys.revoke(mo);
    let tree = kvm::space::check_tree(&sys, base, 10_000).expect("a tree");
    assert!(tree > mapping::LIST_VISITS, "{tree} dead records wait");
    // Each call visits at most its bound, and lists nothing live.
    let mut cursor = 0;
    let mut calls = 0;
    loop {
        let mut out = [[0u64; 6]; MAX_LISTED];
        let l = mapping::list(&sys, base, cursor, &mut out);
        assert_eq!(l.count, 0);
        calls += 1;
        if l.next == 0 {
            break;
        }
        assert!(l.next > cursor || calls == 1);
        cursor = l.next;
    }
    assert!(calls >= 2, "{calls} calls");
    // Every range maps again.
    let (mo2, _) = sys.anonymous(n, J1);
    for i in 0..n {
        map(&sys, mo2, sp, VA + 2 * i * PAGE_SIZE, i, 1, RW)
            .unwrap_or_else(|e| panic!("range {i}: {e:?}"));
    }
    let (d, next) = list(&sys, base, 0);
    assert_eq!(
        (d.len(), next),
        (MAX_LISTED, d[MAX_LISTED - 1][0] + 2 * PAGE_SIZE)
    );
    sys.check(&[base], &[]);
}
