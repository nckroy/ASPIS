// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The model of the kernel's memory objects that the other tests run on
//! (`testing::cache`), beside the kernel's own code (`kvm`), over the host
//! model that `kvm`'s tests use. Seeded accesses of threads and calls of a
//! pager go to both, and both have to show the same.

#[path = "../../kvm/tests/common/mod.rs"]
mod common;

use aspis_pager::clock::Pages;
use aspis_storage::{
    pager::Pager,
    testing::{
        Cache,
        cache::{Asks, Not, slots_from},
    },
};
use aspis_store::{
    Block,
    testing::{Rng, runs},
};
use common::world::{BADGE, World};
use kcap::preempt::{Budget, Never};
use kvm::{
    fault::{Access, Fault},
    index::{self, Entry},
    object,
    pager::{self, WaitEnd},
};

const PAGES: u64 = 12;

/// Pins a page as an IPC buffer's registration does, or lets it go.
fn pin(w: &World, page: u64, up: bool) {
    let root = object::index_root(&w.sys, w.o);
    index::pin(&mut w.sys.clone(), &root, page, up).expect("a pin");
    let mut r = object::read(&w.sys, w.o).expect("the object");
    r.pinned = if up { r.pinned + 1 } else { r.pinned - 1 };
    object::write(&mut w.sys.clone(), w.o, &r);
}

/// Ends every wait that the pager's last call decided.
fn work(w: &World) {
    while let Some(p) = w.sys.log(|l| l.work.front().copied()) {
        pager::work_unit(&mut w.sys.clone(), p);
    }
}

fn seed(seed: u64) {
    let mut rng = Rng::new(seed);
    // One thread for each page, so that a wait keeps nobody from the rest.
    let w = World::new(PAGES as usize, PAGES, None);
    let mut cache = Cache::new(usize::MAX);
    let slots = slots_from(0)[0];
    assert!(cache.make(&slots, PAGES, BADGE));
    let memory = cache.of(&slots).unwrap();
    let page_of_ones = Block([1; 4096]);
    let mut pins = [0; PAGES as usize];

    for step in 0..400 {
        cache.turn();
        let page = rng.below(PAGES);
        let count = 1 + rng.below(PAGES - page);
        let what = rng.below(9);
        match what {
            0..3 => {
                let write = what == 0;
                let is = match write {
                    true => cache.write(memory, page, 0, &[2]),
                    false => cache.read(memory, page).map(|_| ()),
                };
                let i = page as usize;
                if w.waiting(i) {
                    // That thread can't ask twice.
                    assert_eq!(is, Err(Not::Waits), "step {step}");
                } else {
                    let access = if write { Access::Write } else { Access::Read };
                    let should = match w.touch(i, page, access) {
                        Fault::Retry => Ok(()),
                        Fault::Wait => Err(Not::Waits),
                        f => panic!("{f:?}"),
                    };
                    assert_eq!(is, should, "step {step}");
                }
            }
            3 => {
                let asks = w.sys.receive().map(|r| Asks {
                    badge: r.badge,
                    offset: r.offset,
                });
                // The kernel takes back the request of a page that an
                // eviction dropped, and here the pager gets it still.
                let mut is = cache.request();
                while is != asks {
                    assert!(is.is_some(), "the kernel has a request {asks:?}");
                    is = cache.request();
                }
            }
            4 => {
                // The pager says one page, and the kernel takes it only if
                // it is pending.
                cache.supply(&slots, page, &page_of_ones);
                let (_, masks) = w.supply(page, 1).unwrap();
                assert_eq!(cache.turn().supplied, masks.done, "step {step}");
                work(&w);
            }
            5 => {
                cache.fail(&slots, page, &World::key(7));
                let (_, masks) = w.fail(page, 1, 7).unwrap();
                assert_eq!(cache.turn().failed, masks.done, "step {step}");
                work(&w);
                let key = cache.failed(memory, page);
                assert_eq!(key.is_some(), masks.done == 1);
                if let Some(key) = key {
                    assert_eq!(key, World::key(7));
                    let end = w.sys.log(|l| l.ended.last().copied());
                    assert!(matches!(end, Some((_, WaitEnd::Unavailable))), "{end:?}");
                }
            }
            6 => {
                assert!(cache.clean(&slots, page, count));
                let b = &mut Budget::new(Never);
                let r = pager::clean(&mut w.sys.clone(), &w.pcap(), page, count, b);
                r.unwrap().unwrap();
            }
            7 => {
                assert!(cache.evict(&slots, page, count));
                let b = &mut Budget::new(Never);
                let r = pager::evict(&mut w.sys.clone(), &w.pcap(), page, count, b);
                r.unwrap().unwrap();
                work(&w);
            }
            _ => {
                let up = pins[page as usize] == 0;
                let is = cache.pin(memory, page, up);
                let here = matches!(w.entry(page), Entry::Resident { .. });
                assert_eq!(is, here, "step {step}");
                if is {
                    pin(&w, page, up);
                    pins[page as usize] = u8::from(up);
                }
            }
        }
        let clear = rng.one_in(8);
        let is = cache.query(&slots, 0, PAGES as u32, clear).unwrap();
        let should = w.query(0, PAGES, clear);
        let should = Pages {
            dirty: should.dirty,
            accessed: should.accessed,
            resident: should.resident,
        };
        assert_eq!(is, should, "step {step}: {what} of {count} from {page}");
        assert_eq!(cache.used() as u64, w.frames(), "step {step}");
        let resident = u64::from(is.resident.count_ones());
        assert_eq!(cache.resident(&slots), Some(resident));
        w.check();
    }
}

#[test]
fn the_model_of_a_memory_object_is_the_kernels() {
    for s in 0..runs(20) {
        println!("seed {s}");
        seed(s);
    }
}
