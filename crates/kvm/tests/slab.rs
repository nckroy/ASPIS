// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Per-job slab pages (kernel specification K02): records of one class to
//! a page, aligned to their size, taken from and given back to the job
//! responsible.

mod common;

use std::collections::BTreeSet;

use common::{Host, J1, J2, Lcg, runs};
use kvm::job::{Class, JobMem};
use kvm::slab::{self, capacity, first, page_of};
use kvm::{PAGE_SIZE, PhysWords};

#[test]
fn slab_records_align_to_their_class() {
    assert_eq!(slab::HEADER, 64);
    for (class, from, count) in [
        (Class::C32, 64, 126),
        (Class::C128, 128, 31),
        (Class::C512, 512, 7),
    ] {
        assert_eq!(first(class), from);
        assert_eq!(capacity(class), count);
        assert!(first(class) + capacity(class) * class.bytes() <= PAGE_SIZE);
        let mut h = Host::two_jobs(2, 0);
        let mut seen = BTreeSet::new();
        for _ in 0..count {
            let r = slab::take(&mut h, J1, class).unwrap();
            assert_eq!(
                r % class.bytes(),
                0,
                "{class:?} record at {r:#x} misaligned"
            );
            assert!(r - page_of(r) >= slab::HEADER, "a record in the header");
            assert!(seen.insert(r));
        }
        assert_eq!(
            h.charged(J1).slab_pages,
            1,
            "{count} {class:?} records to a page"
        );
    }
}

#[test]
fn slab_fills_then_takes_a_new_page() {
    let mut h = Host::two_jobs(3, 0);
    let mut pages = BTreeSet::new();
    for _ in 0..capacity(Class::C128) + 1 {
        pages.insert(page_of(slab::take(&mut h, J1, Class::C128).unwrap()));
    }
    assert_eq!(pages.len(), 2);
    assert_eq!(h.charged(J1).slab_pages, 2);
    // Another class takes its own page.
    let r = slab::take(&mut h, J1, Class::C32).unwrap();
    assert!(!pages.contains(&page_of(r)));
    h.check();
}

#[test]
fn slab_returns_an_empty_page_at_once() {
    let mut h = Host::two_jobs(2, 0);
    let a = slab::take(&mut h, J1, Class::C512).unwrap();
    let b = slab::take(&mut h, J1, Class::C512).unwrap();
    assert_eq!(page_of(a), page_of(b));
    assert_eq!(slab::give(&mut h, a), Some(J1));
    assert_eq!(h.charged(J1).slab_pages, 1);
    assert_eq!(slab::give(&mut h, b), Some(J1));
    assert_eq!(h.charged(J1).slab_pages, 0);
    assert_eq!(h.partial(J1, Class::C512), 0);
    assert!(h.page_is_zero(page_of(a)));
    h.check();
}

#[test]
fn slab_free_finds_its_page_by_rounding() {
    let mut h = Host::two_jobs(2, 2);
    let a = slab::take(&mut h, J1, Class::C128).unwrap();
    let b = slab::take(&mut h, J2, Class::C128).unwrap();
    // Each record knows its job from its page's header.
    assert_eq!(slab::header(&h, page_of(a)).unwrap().job, J1);
    assert_eq!(slab::header(&h, page_of(b)).unwrap().job, J2);
    assert_eq!(slab::give(&mut h, b), Some(J2));
    assert_eq!(slab::give(&mut h, a), Some(J1));
    h.check();
}

#[test]
fn slab_fails_when_the_job_has_no_page() {
    let mut h = Host::two_jobs(1, 0);
    assert_eq!(slab::take(&mut h, J2, Class::C32), None);
    // J1 has one page: one page of records, then none.
    for _ in 0..capacity(Class::C512) {
        assert!(slab::take(&mut h, J1, Class::C512).is_some());
    }
    assert_eq!(slab::take(&mut h, J1, Class::C512), None);
    assert_eq!(slab::take(&mut h, J1, Class::C32), None);
    h.check();
}

#[test]
fn records_come_zeroed_and_freed_ones_are_reused() {
    let mut h = Host::two_jobs(1, 0);
    let a = slab::take(&mut h, J1, Class::C128).unwrap();
    let _b = slab::take(&mut h, J1, Class::C128).unwrap();
    for off in (0..128).step_by(8) {
        h.write(a + off, 0x5555);
    }
    slab::give(&mut h, a);
    let c = slab::take(&mut h, J1, Class::C128).unwrap();
    assert_eq!(c, a, "the freed record first");
    for off in (0..128).step_by(8) {
        assert_eq!(h.read(c + off), 0);
    }
}

#[test]
fn random_takes_and_gives_keep_the_accounting() {
    for run in 0..runs(20) {
        let mut rng = Lcg(0x51ab + run);
        let mut h = Host::two_jobs(6, 4);
        let mut live: Vec<(u64, kvm::Job, Class)> = Vec::new();
        for _ in 0..400 {
            if live.is_empty() || rng.below(3) != 0 {
                let j = if rng.below(2) == 0 { J1 } else { J2 };
                let c = Class::ALL[rng.below(3) as usize];
                if let Some(r) = slab::take(&mut h, j, c) {
                    assert!(
                        live.iter().all(|&(x, _, _)| x != r),
                        "{r:#x} handed out twice"
                    );
                    h.write(r, r);
                    live.push((r, j, c));
                }
            } else {
                let i = rng.below(live.len() as u64) as usize;
                let (r, j, c) = live.swap_remove(i);
                assert_eq!(h.read(r), r, "a record was overwritten");
                assert_eq!(slab::header(&h, page_of(r)).unwrap().class, c);
                assert_eq!(slab::give(&mut h, r), Some(j));
            }
            h.check();
        }
        for (r, j, _) in live.drain(..) {
            assert_eq!(slab::give(&mut h, r), Some(j));
        }
        for j in [J1, J2] {
            assert_eq!(h.charged(j).total(), 0, "run {run}: {j:?} kept pages");
        }
        h.check();
    }
}
