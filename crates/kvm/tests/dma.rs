// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Device objects and DMA mappings (C20a; ADR 0075, rule 2; kernel
//! specification K86), over a model device whose TLB only `dma_invalidate`
//! and its stream's stop clear (`common::dma`). The model checks the order
//! as it goes: an entry is clear before it is invalidated, its page is
//! pinned until then, and no page goes back while a device reaches it.

mod common;

use common::dma::{BUS_OFFSET, READ, WRITE, bus};
use common::{J1, J2, Lcg, RW, Sys, every, frame, map, runs};
use kcap::SlotRef;
use kcap::cap::{Cap, DEVICE_SLOTS};
use kcap::preempt::{Always, Budget, Never, Preempted};
use kcap::rights::Rights;
use kvm::dma::{self, Dev, IO_BASE, MapArgs, State};
use kvm::fault::{Access, Fault};
use kvm::{Obj, PAGE_SIZE, PhysWords, Status, object};

const P: u64 = PAGE_SIZE;
const IO: u64 = IO_BASE;
/// A small translated device: its level-0 table and five more.
const SMALL: u8 = 15;

fn read_write() -> Rights {
    Rights::from_bits(Rights::READ.bits() | Rights::WRITE.bits())
}

/// The checks after every step.
fn check(sys: &Sys, spaces: &[u64], objects: &[Obj]) {
    sys.check_all(spaces, objects);
    sys.check_devices(objects);
}

/// The mappings of `d` that aren't free.
fn used(sys: &Sys, d: Dev) -> usize {
    (1..DEVICE_SLOTS)
        .filter(|&k| !dma::is_free(sys, d, k))
        .count()
}

#[test]
fn a_mapping_fills_pins_and_ends() {
    let sys = Sys::new(64, 64);
    let (mo, o) = sys.anonymous(40, J2);
    let (_, d) = sys.dma_device(SMALL, 8, Some(8));
    let r = sys.dma_map(d, mo, IO, 1, 35, WRITE).expect("map");
    assert_eq!((r.address, r.contiguous), (IO, 35 * P));
    // Its pages are the object's, zero, and charged to the object's job.
    assert_eq!(sys.charged(J2).frames, 35);
    assert_eq!(sys.charged(J1).frames, 0);
    for i in 0..35 {
        let f = frame(&sys, o, 1 + i).expect("resident");
        assert_eq!(sys.dma_access(d, IO + i * P, true), Some(f));
        assert_eq!(sys.pins(o, 1 + i), 1);
    }
    assert_eq!(sys.dma_access(d, IO + 35 * P, false), None);
    assert_eq!(sys.dma_access(d, IO - P, false), None);
    check(&sys, &[], &[o]);
    // A second mapping of some of them, which the device only reads.
    let io2 = 1 << 30;
    sys.dma_map(d, mo, io2, 3, 2, READ).expect("map");
    let f3 = frame(&sys, o, 3);
    assert_eq!(sys.dma_access(d, io2, false), f3);
    assert_eq!(sys.dma_access(d, io2, true), None);
    assert_eq!((sys.pins(o, 3), sys.pins(o, 5)), (2, 1));
    check(&sys, &[], &[o]);
    let there = dma::resolve(&sys, d, IO + 5 * P + 24, &bus).expect("resolve");
    assert_eq!(
        (there.address, there.contiguous),
        (IO + 5 * P + 24, 30 * P - 24)
    );
    // The first goes: 35 pages in three steps, none left reachable.
    assert_eq!(sys.dma_unmap(d, IO + P), Err(Status::InvalidArgument));
    sys.dma_touch_all(d);
    assert_eq!(sys.dma_unmap(d, IO), Ok(()));
    for i in 0..35 {
        assert_eq!(sys.dma_access(d, IO + i * P, false), None);
    }
    assert_eq!((sys.pins(o, 3), sys.pins(o, 5)), (1, 0));
    check(&sys, &[], &[o]);
    assert_eq!(sys.dma_unmap(d, IO), Err(Status::InvalidArgument));
    assert_eq!(
        dma::resolve(&sys, d, IO, &bus),
        Err(Status::InvalidArgument)
    );
    assert_eq!(sys.dma_unmap(d, io2), Ok(()));
    // The pages stay the object's until it goes.
    assert_eq!(sys.charged(J2).frames, 35);
    sys.delete(mo);
    assert_eq!(sys.charged(J2).frames, 0);
    check(&sys, &[], &[o]);
}

#[test]
fn refusals_change_nothing() {
    let sys = Sys::new(64, 64);
    let (mo, o) = sys.anonymous(8, J1);
    let (dc, d) = sys.dma_device(SMALL, 8, Some(8));
    let ro = sys.mint(mo, Rights::READ);
    let wo = sys.mint(mo, Rights::WRITE);
    let (pager, _, _) = sys.pager(4, J1, 5, false, 1);
    let paged = sys.slot();
    kcap::ops::derive_memory_object(&mut sys.clone(), pager, paged, Rights::ALL).expect("derive");
    let (contiguous, _) = sys.boot(0x7000_0000, 4, object::Flags::of(object::Kind::Contiguous));
    let ec = sys.root_cap(Cap::Eventcount {
        ptr: sys.alloc(64, 64),
        rights: Rights::ALL,
        binding: None,
        set_bits: 0,
    });
    let empty = sys.slot();
    let bad = Status::InvalidArgument;
    let top = 1 << 48;
    let table = [
        // The access word.
        (mo, IO, 0, 1, 0, bad),
        (mo, IO, 0, 1, 2, bad),
        (mo, IO, 0, 1, 5, bad),
        (mo, IO, 0, 1, 7, bad),
        (mo, IO, 0, 1, u64::MAX, bad),
        // The I/O range: the kernel's part, the end, overflow, alignment.
        (mo, 0, 0, 1, READ, bad),
        (mo, 0x1_0000, 0, 1, READ, bad),
        (mo, IO - P, 0, 2, READ, bad),
        (mo, IO + 1, 0, 1, READ, bad),
        (mo, top, 0, 1, READ, bad),
        (mo, top - P, 0, 2, READ, bad),
        (mo, !(P - 1), 0, 1, READ, bad),
        (mo, IO, 0, u64::MAX, READ, bad),
        (mo, IO, 0, 1 << 52, READ, bad),
        // The object's range.
        (mo, IO, 0, 0, READ, bad),
        (mo, IO, 8, 1, READ, bad),
        (mo, IO, 7, 2, READ, bad),
        (mo, IO, u64::MAX, 2, READ, bad),
        // Rights, then kinds.
        (ro, IO, 0, 1, WRITE, Status::MissingRight),
        (wo, IO, 0, 1, READ, Status::MissingRight),
        (wo, IO, 0, 1, WRITE, Status::MissingRight),
        (ec, IO, 0, 1, READ, Status::WrongKind),
        (dc, IO, 0, 1, READ, Status::WrongKind),
        (empty, IO, 0, 1, READ, Status::InvalidCapability),
        (paged, IO, 0, 1, READ, bad),
        (contiguous, IO, 0, 1, READ, bad),
    ];
    for (i, &(src, io, offset, pages, access, want)) in table.iter().enumerate() {
        let r = sys.dma_map(d, src, io, offset, pages, access);
        assert_eq!(r, Err(want), "row {i}");
        assert_eq!(used(&sys, d), 0, "row {i}");
    }
    assert_eq!(sys.charged(J1).frames, 0);
    assert!(sys.dma_map(d, ro, IO, 0, 1, READ).is_ok());
    let (_, e) = sys.dma_device(SMALL + 1, 9, Some(9));
    assert!(sys.dma_map(e, mo, top - P, 0, 1, WRITE).is_ok());
    check(&sys, &[], &[o]);
}

#[test]
fn an_overlap_is_busy() {
    let sys = Sys::new(64, 64);
    let (mo, o) = sys.anonymous(16, J1);
    let (_, d) = sys.dma_device(SMALL, 8, Some(8));
    let at = |n: u64| IO + n * P;
    sys.dma_map(d, mo, at(4), 0, 4, WRITE).expect("map");
    for (io, pages) in [(4, 4), (3, 2), (7, 1), (0, 16), (5, 2)] {
        assert_eq!(
            sys.dma_map(d, mo, at(io), 0, pages, WRITE),
            Err(Status::Busy),
            "{pages} pages from {io}"
        );
    }
    sys.dma_map(d, mo, at(3), 9, 1, READ).expect("before it");
    sys.dma_map(d, mo, at(8), 9, 2, READ).expect("after it");
    assert_eq!(used(&sys, d), 3);
    check(&sys, &[], &[o]);
}

#[test]
fn limits_are_reported_and_undone() {
    let sys = Sys::new(64, 64);
    let (mo, o) = sys.anonymous(200, J1);
    let (_, d) = sys.dma_device(SMALL, 8, Some(8));
    // 63 mappings, whose addresses need no more than the first's tables.
    for i in 0..DEVICE_SLOTS - 1 {
        sys.dma_map(d, mo, IO + i * P, 0, 1, READ).expect("map");
    }
    let past = IO + 100 * P;
    assert_eq!(
        sys.dma_map(d, mo, past, 0, 1, READ),
        Err(Status::AtLimit),
        "the 64th mapping"
    );
    sys.dma_unmap(d, IO + 7 * P).expect("unmap");
    sys.dma_map(d, mo, past, 0, 1, READ).expect("a free slot");
    check(&sys, &[], &[o]);

    // Table pages: three for the first mapping, and two left of the six.
    // Both go to an address elsewhere, but its next page needs one more.
    let (_, e) = sys.dma_device(SMALL, 9, Some(9));
    sys.dma_map(e, mo, IO, 0, 1, READ).expect("map");
    let edge = (1 << 30) + (2 << 20) - P;
    assert_eq!(
        sys.dma_map(e, mo, edge, 0, 2, READ),
        Err(Status::AtLimit),
        "the table past the pool"
    );
    assert_eq!(used(&sys, e), 1);
    check(&sys, &[], &[o]);
    // The pages in use stay linked, so the first of the two maps now.
    sys.dma_map(e, mo, edge, 0, 1, READ).expect("map");

    // The object's job runs out.
    let (mo2, o2) = sys.anonymous(200, J2);
    let free = sys.free(J2);
    assert_eq!(
        sys.dma_map(e, mo2, IO + P, 0, 200, WRITE),
        Err(Status::NoMemory)
    );
    assert!(free > 0 && sys.free(J2) == 0);
    assert_eq!(object::read(&sys, o2).expect("made").pinned, 0);
    check(&sys, &[], &[o, o2]);
}

#[test]
fn a_page_s_256th_pin_is_busy() {
    let sys = Sys::new(64, 64);
    let (mo, o) = sys.anonymous(2, J1);
    let mut n = 0;
    for i in 0..5u16 {
        let (_, d) = sys.dma_device(SMALL, u32::from(i), Some(i));
        for k in 0..DEVICE_SLOTS - 1 {
            // Page 0 is free to pin, so the refusal undoes a page.
            let r = sys.dma_map(d, mo, IO + 2 * k * P, 0, 2, READ);
            if n < 255 {
                r.expect("map");
                n += 1;
            } else {
                assert_eq!(r, Err(Status::Busy));
                assert_eq!((sys.pins(o, 0), sys.pins(o, 1)), (255, 255));
                check(&sys, &[], &[o]);
                return;
            }
        }
    }
    panic!("no pin was refused");
}

#[test]
fn clones_are_refused_and_a_mapped_object_clones_by_copy() {
    let sys = Sys::new(64, 64);
    let (mo, o) = sys.anonymous(4, J1);
    let (sp, base) = sys.space(J1);
    map(&sys, mo, sp, 0x40_0000, 0, 4, RW).expect("map");
    for i in 0..4 {
        sys.write_word(base, 0x40_0000 + i * P, 10 + i);
    }
    let (_, d) = sys.dma_device(SMALL, 8, Some(8));
    // A clone first: its pages, and the object's, are shared.
    let (c1, x1) = sys.clone_of(mo, J2, 0, 4).expect("clone");
    assert_eq!(
        sys.dma_map(d, c1, IO, 0, 1, READ),
        Err(Status::InvalidArgument)
    );
    let shared = frame(&sys, o, 1);
    // The device writes: the page is the object's own first, so the clone
    // doesn't see it, and a thread that maps the object does.
    sys.dma_map(d, mo, IO, 1, 1, WRITE).expect("map");
    let own = sys.dma_access(d, IO, true).expect("mapped");
    assert_ne!(Some(own), shared);
    PhysWords::write(&mut sys.clone(), own, 77);
    assert_eq!(sys.read_word(base, 0x40_0000 + P), 77);
    let (csp, cbase) = sys.space(J2);
    map(&sys, c1, csp, 0x80_0000, 0, 4, RW).expect("map");
    assert_eq!(sys.read_word(cbase, 0x80_0000 + P), 11);
    check(&sys, &[base, cbase], &[o, x1]);
    // A clone of an object with a pinned page copies it, and the device
    // keeps its frame.
    let (c2, x2) = sys.clone_of(mo, J2, 0, 4).expect("clone");
    assert_eq!(sys.dma_access(d, IO, true), Some(own));
    assert_ne!(frame(&sys, x2, 1), Some(own));
    PhysWords::write(&mut sys.clone(), own, 78);
    map(&sys, c2, csp, 0xc0_0000, 0, 4, RW).expect("map");
    assert_eq!(sys.read_word(cbase, 0xc0_0000 + P), 77);
    check(&sys, &[base, cbase], &[o, x1, x2]);
    // A read-through clone is refused too, and stays refused once its root
    // is gone.
    let (pager, _, _) = sys.pager(4, J1, 5, false, 1);
    let root = sys.slot();
    kcap::ops::derive_memory_object(&mut sys.clone(), pager, root, Rights::ALL).expect("derive");
    let (c3, x3) = sys.clone_of(root, J2, 0, 4).expect("clone");
    let refused = Err(Status::InvalidArgument);
    assert_eq!(sys.dma_map(d, c3, 1 << 30, 0, 1, READ), refused);
    sys.revoke(root);
    assert_eq!(object::read(&sys, x3).expect("made").root, 0);
    assert_eq!(sys.dma_map(d, c3, 1 << 30, 0, 1, READ), refused);
    assert_eq!(used(&sys, d), 1);
}

#[test]
fn a_map_finishes_the_copy_on_write_break_it_meets() {
    // A thread's write breaks a page's share, and stops before every
    // mapping has left the old frame. A map of the page helps the break
    // first, or a thread would go on reading the old frame while the device
    // writes the new one.
    let sys = Sys::new(64, 64);
    let (mo, o) = sys.anonymous(2, J1);
    let spaces: Vec<u64> = (0..3)
        .map(|_| {
            let (sp, base) = sys.space(J1);
            map(&sys, mo, sp, 0x40_0000, 0, 2, RW).expect("map");
            base
        })
        .collect();
    sys.write_word(spaces[0], 0x40_0000, 5);
    let _clone = sys.clone_of(mo, J2, 0, 2).expect("clone");
    for &base in &spaces {
        assert_eq!(sys.read_word(base, 0x40_0000), 5);
    }
    let t = sys.thread(J1);
    let b = &mut every();
    sys.fault_with(t, spaces[0], 0x1000, 0x40_0000, Access::Write, b);
    assert!(kvm::range::busy(&sys, o), "the break didn't stop");
    let (_, d) = sys.dma_device(SMALL, 8, Some(8));
    sys.dma_map(d, mo, IO, 0, 1, WRITE).expect("map");
    let f = sys.dma_access(d, IO, true).expect("mapped");
    PhysWords::write(&mut sys.clone(), f, 6);
    for &base in &spaces {
        assert_eq!(sys.read_word(base, 0x40_0000), 6);
    }
    check(&sys, &spaces, &[o]);
}

#[test]
fn decommit_skips_a_page_a_device_reaches() {
    let sys = Sys::new(64, 64);
    let (mo, o) = sys.anonymous(4, J1);
    let (_, d) = sys.dma_device(SMALL, 8, Some(8));
    sys.dma_map(d, mo, IO, 1, 2, WRITE).expect("map");
    let f = frame(&sys, o, 1);
    assert_eq!(sys.decommit(mo, 0, 4), Ok(()));
    assert_eq!(frame(&sys, o, 1), f);
    assert_eq!(sys.dma_access(d, IO, true), f);
    check(&sys, &[], &[o]);
    sys.dma_unmap(d, IO).expect("unmap");
    assert_eq!(sys.decommit(mo, 0, 4), Ok(()));
    assert_eq!(sys.charged(J1).frames, 0);
    check(&sys, &[], &[o]);
}

/// Runs `call`, made again after each preemption, to its end, with `each`
/// after every call. Bounded, so a call that makes no progress fails.
fn to_the_end<T>(mut call: impl FnMut() -> Result<T, Preempted>, mut each: impl FnMut(u32)) -> T {
    for n in 1..10_000 {
        let r = call();
        each(n);
        if let Ok(t) = r {
            return t;
        }
    }
    panic!("the call never ends");
}

#[test]
fn map_and_unmap_stop_at_every_page_and_go_on() {
    let sys = Sys::new(64, 64);
    let (mo, o) = sys.anonymous(40, J1);
    let (_, d) = sys.dma_device(SMALL, 8, Some(8));
    let a = MapArgs {
        io: IO,
        offset: 2,
        pages: 37,
        access: WRITE,
    };
    let mut calls = 0;
    let r = to_the_end(
        || sys.dma_map_once(d, mo, &a, &mut every()),
        |n| {
            calls = n;
            // What is mapped so far is pinned, and may be used.
            sys.dma_touch_all(d);
            check(&sys, &[], &[o]);
            assert_eq!(object::read(&sys, o).expect("made").pinned, u64::from(n));
            if n < 37 {
                // Until it is live, nothing resolves in it, and nothing
                // else maps there.
                assert!(dma::resolve(&sys, d, IO, &bus).is_err());
                assert_eq!(sys.dma_map(d, mo, IO, 2, 36, WRITE), Err(Status::Busy));
            }
        },
    );
    assert_eq!((calls, r.map(|x| x.address)), (37, Ok(IO)));
    // Made again once it is live, it is in its own way.
    assert_eq!(sys.dma_map(d, mo, IO, 2, 37, WRITE), Err(Status::Busy));
    let mut left = vec![];
    let r = to_the_end(
        || dma::unmap(&mut sys.clone(), d, IO, &mut every()),
        |_| {
            check(&sys, &[], &[o]);
            assert!(dma::resolve(&sys, d, IO, &bus).is_err());
            left.push(object::read(&sys, o).expect("made").pinned);
        },
    );
    assert_eq!((r, left), (Ok(()), vec![21, 5, 0]));
    assert_eq!(used(&sys, d), 0);
}

#[test]
fn a_failure_is_undone_under_preemption_then_reported_once() {
    let sys = Sys::new(64, 25);
    let (mo, o) = sys.anonymous(40, J2);
    let (_, d) = sys.dma_device(SMALL, 8, Some(8));
    let a = MapArgs {
        io: IO,
        offset: 0,
        pages: 40,
        access: WRITE,
    };
    let mut most = 0;
    let r = to_the_end(
        || sys.dma_map_once(d, mo, &a, &mut every()),
        |_| {
            sys.dma_touch_all(d);
            check(&sys, &[], &[o]);
            most = most.max(object::read(&sys, o).expect("made").pinned);
        },
    );
    assert_eq!(r, Err(Status::NoMemory));
    assert!(most > 16, "only {most} pages before the failure");
    assert_eq!(object::read(&sys, o).expect("made").pinned, 0);
    assert_eq!(used(&sys, d), 0);
    // The object's job has memory again, and the same call works.
    sys.decommit(mo, 0, 40).expect("decommit");
    let b = MapArgs { pages: 10, ..a };
    assert!(sys.dma_map(d, mo, b.io, 0, b.pages, b.access).is_ok());
    check(&sys, &[], &[o]);
}

#[test]
fn unmapping_a_filling_mapping_makes_the_map_start_over() {
    let sys = Sys::new(64, 64);
    let (mo, o) = sys.anonymous(8, J1);
    let (_, d) = sys.dma_device(SMALL, 8, Some(8));
    let a = MapArgs {
        io: IO,
        offset: 0,
        pages: 8,
        access: WRITE,
    };
    for _ in 0..3 {
        assert!(sys.dma_map_once(d, mo, &a, &mut every()).is_err());
    }
    assert_eq!(sys.dma_unmap(d, IO), Ok(()));
    assert_eq!(object::read(&sys, o).expect("made").pinned, 0);
    assert!(sys.dma_map_once(d, mo, &a, &mut every()).is_err());
    assert_eq!(object::read(&sys, o).expect("made").pinned, 1);
    // Another capability to the same object goes on with it.
    let other = sys.mint(mo, read_write());
    assert!(
        sys.dma_map_once(d, other, &a, &mut Budget::new(Never))
            .expect("no preemption")
            .is_ok()
    );
    assert_eq!(object::read(&sys, o).expect("made").pinned, 8);
    check(&sys, &[], &[o]);
}

#[test]
fn revoking_the_memory_ends_its_mappings_at_every_step() {
    let sys = Sys::new(64, 64);
    let (mo, o) = sys.anonymous(40, J1);
    let child = sys.mint(mo, read_write());
    let (_, d) = sys.dma_device(SMALL, 8, Some(8));
    let (_, e) = sys.dma_device(13, 0x100, None);
    sys.dma_map(d, child, IO, 0, 40, WRITE).expect("map");
    sys.dma_map(e, mo, IO, 0, 20, WRITE).expect("map");
    sys.dma_touch_all(d);
    to_the_end(
        || kcap::delete::revoke(&mut sys.clone(), &mut sys.clone(), mo, &mut every()),
        |_| check(&sys, &[], &[o]),
    );
    assert_eq!((used(&sys, d), used(&sys, e)), (0, 0));
    assert_eq!(object::read(&sys, o).expect("made").pinned, 0);
    assert!(sys.cap(child).is_null());
    assert_eq!(
        sys.dma_map(d, child, IO, 0, 1, READ),
        Err(Status::InvalidCapability)
    );
}

#[test]
fn a_mapping_may_hold_its_object_s_last_capability() {
    for end_device in [false, true] {
        let sys = Sys::new(64, 64);
        let (mo, o) = sys.anonymous(20, J1);
        let (dc, d) = sys.dma_device(SMALL, 8, Some(8));
        sys.dma_map(d, mo, IO, 0, 20, WRITE).expect("map");
        sys.delete(mo);
        // The device still reaches it.
        assert!(sys.dma_access(d, IO + 19 * P, true).is_some());
        assert_eq!(sys.charged(J1).frames, 20);
        check(&sys, &[], &[o]);
        let mut in_between = false;
        to_the_end(
            || {
                if end_device {
                    kcap::delete::delete(&mut sys.clone(), &mut sys.clone(), dc, &mut every())
                } else {
                    dma::unmap(&mut sys.clone(), d, IO, &mut every()).map(|r| assert_eq!(r, Ok(())))
                }
            },
            |_| {
                check(&sys, &[], &[o]);
                let zombie = sys.cap(d.slot(1)).is_zombie();
                if zombie && !end_device {
                    // Its record has ended, but its slot isn't free, and
                    // its addresses aren't either.
                    in_between = true;
                    assert_eq!(dma::read(&sys, d, 1).state, State::Ended);
                    let (m2, _) = sys.anonymous(1, J1);
                    assert_eq!(sys.dma_map(d, m2, IO, 0, 1, READ), Err(Status::Busy));
                    sys.dma_map(d, m2, IO + 64 * P, 0, 1, READ).expect("map");
                    assert!(sys.cap(d.slot(1)).is_zombie(), "a slot in use was taken");
                    sys.dma_unmap(d, IO + 64 * P).expect("unmap");
                    sys.delete(m2);
                }
            },
        );
        assert!(in_between || end_device, "the unmap never stopped there");
        assert_eq!(sys.charged(J1).total(), 0);
        assert_eq!(sys.log(|l| l.devices.len()), usize::from(!end_device));
    }
}

#[test]
fn a_device_s_end_stops_it_first() {
    let sys = Sys::new(128, 64);
    let (mo, o) = sys.anonymous(40, J1);
    let (dc, d) = sys.dma_device(SMALL, 8, Some(8));
    sys.dma_map(d, mo, IO, 0, 40, WRITE).expect("map");
    sys.dma_touch_all(d);
    // The first step makes the zombie, and the device reaches nothing.
    assert!(kcap::delete::delete(&mut sys.clone(), &mut sys.clone(), dc, &mut every()).is_err());
    assert_eq!(sys.dma_access(d, IO, false), None);
    // The stream is free for a new device, which the old one's end, still
    // to come, doesn't touch: it sends no invalidation.
    let (_, n) = sys.dma_device(SMALL, 8, Some(8));
    sys.dma_map(n, mo, IO, 0, 4, READ).expect("map");
    sys.dma_touch_all(n);
    to_the_end(
        || kcap::delete::delete(&mut sys.clone(), &mut sys.clone(), dc, &mut every()),
        |_| {
            check(&sys, &[], &[o]);
            assert!(sys.log(|l| l.dma_tlb.contains_key(&(8, IO))));
        },
    );
    assert_eq!(object::read(&sys, o).expect("made").pinned, 4);
    assert_eq!(sys.log(|l| l.devices.clone()), vec![n]);
}

#[test]
fn ending_a_device_s_mappings_leaves_the_device() {
    let sys = Sys::new(64, 64);
    let (mo, o) = sys.anonymous(40, J1);
    let (_, d) = sys.dma_device(SMALL, 8, Some(8));
    for k in 0..10 {
        sys.dma_map(d, mo, IO + 40 * k * P, 4 * k, 4, READ)
            .expect("map");
    }
    sys.dma_touch_all(d);
    to_the_end(
        || dma::end_mappings(&mut sys.clone(), d, &mut every()),
        |n| {
            // It stops after each, small as they are.
            assert_eq!(used(&sys, d), 10usize.saturating_sub(n as usize));
            check(&sys, &[], &[o]);
        },
    );
    assert_eq!(used(&sys, d), 0);
    assert!(sys.log(|l| l.dma_tlb.is_empty()));
    sys.dma_map(d, mo, IO, 0, 4, WRITE).expect("map");
    check(&sys, &[], &[o]);
}

#[test]
fn an_untranslated_device_gets_bus_addresses() {
    let sys = Sys::new(64, 512);
    let (mo, o) = sys.anonymous(6, J1);
    let (_, d) = sys.dma_device(13, 0x100, None);
    // The model hands pages out in address order: make page 3 lie apart.
    let first = common::page_of(&sys, o, 3);
    let r = sys.dma_map(d, mo, IO, 1, 5, WRITE).expect("map");
    let f = |i: u64| frame(&sys, o, i).expect("resident");
    assert_eq!(f(3), first);
    assert_eq!(f(2), f(1) + P);
    assert_eq!((r.address, r.contiguous), (f(1) + BUS_OFFSET, 2 * P));
    let at = |io| dma::resolve(&sys, d, io, &bus).map(|r| (r.address, r.contiguous));
    assert_eq!(at(IO + 2 * P), Ok((first + BUS_OFFSET, P)));
    assert_eq!(at(IO + P + 8), Ok((f(2) + BUS_OFFSET + 8, P - 8)));
    assert_eq!(at(IO + 5 * P), Err(Status::InvalidArgument));
    assert_eq!(at(IO - 1), Err(Status::InvalidArgument));
    // The same address rules as behind an SMMU.
    assert_eq!(
        sys.dma_map(d, mo, 0x1_0000, 0, 1, READ),
        Err(Status::InvalidArgument)
    );
    assert_eq!(sys.pins(o, 3), 1);
    check(&sys, &[], &[o]);
    sys.dma_unmap(d, IO).expect("unmap");
    check(&sys, &[], &[o]);
    // A frame the device can't reach fails the map, and undoes it.
    let a = MapArgs {
        io: IO,
        offset: 0,
        pages: 6,
        access: READ,
    };
    let past = f(2);
    let near = |pa: u64, len| if pa == past { None } else { bus(pa, len) };
    let r = dma::map(&mut sys.clone(), d, mo, &a, &near, &mut Budget::new(Never));
    assert_eq!(r, Ok(Err(Status::Unavailable)));
    assert_eq!(object::read(&sys, o).expect("made").pinned, 0);
    // A run is reported up to its bound, and goes on past it. The model's
    // frames don't lie together, so its bus puts them together.
    let n = dma::RUN_PAGES + 10;
    let (big, b) = sys.anonymous(n, J2);
    let frames: Vec<u64> = (0..n).map(|i| common::page_of(&sys, b, i)).collect();
    let run = |pa: u64, _: u64| {
        let i = frames.iter().position(|&f| f == pa)?;
        Some(BUS_OFFSET + i as u64 * P)
    };
    let a = MapArgs { pages: n, ..a };
    let r = dma::map(&mut sys.clone(), d, big, &a, &run, &mut Budget::new(Never))
        .expect("no preemption")
        .expect("map");
    assert_eq!((r.address, r.contiguous), (BUS_OFFSET, dma::RUN_PAGES * P));
    let next = dma::resolve(&sys, d, IO + r.contiguous, &run).expect("resolve");
    assert_eq!(
        (next.address, next.contiguous),
        (BUS_OFFSET + r.contiguous, 10 * P)
    );
    check(&sys, &[], &[o, b]);
}

#[test]
fn faults_are_counted_until_read_and_logged_once() {
    let sys = Sys::new(4, 4);
    let (_, d) = sys.dma_device(SMALL, 8, Some(8));
    let m = &mut sys.clone();
    assert_eq!(dma::take_faults(m, d), dma::Faults::default());
    assert!(dma::fault(m, d, 0x5000, 0x10, true));
    assert!(!dma::fault(m, d, 0x6000, 0x13, false));
    let want = dma::Faults {
        count: 2,
        address: 0x6000,
        reason: 0x13,
        write: false,
    };
    assert_eq!(dma::take_faults(m, d), want);
    assert_eq!(dma::take_faults(m, d).count, 0);
    // A read doesn't make the next one the first to log, so a driver that
    // reads can't have a line for each.
    let h = dma::header(m, d);
    for _ in 0..3 {
        assert!(!dma::fault(m, d, u64::MAX, u8::MAX, true));
        let f = dma::take_faults(m, d);
        assert_eq!((f.address, f.reason, f.write), (u64::MAX, u8::MAX, true));
    }
    assert_eq!(dma::header(m, d), h);
    // Another device's first is its own.
    let (_, other) = sys.dma_device(SMALL, 9, Some(9));
    assert!(dma::fault(m, other, 0, 0x10, false));
    check(&sys, &[], &[]);
}

/// The page of a doorbell, which no object's memory is.
const BELL: u64 = 0x0802_0000;

#[test]
fn the_doorbell_is_one_page_below_the_drivers_addresses() {
    let sys = Sys::new(64, 64);
    let (mo, o) = sys.anonymous(4, J1);
    let (dc, d) = sys.dma_device(SMALL, 8, Some(8));
    let ring = |d, at| dma::map_doorbell(&mut sys.clone(), d, at);
    assert_eq!(ring(d, BELL + 0x40), Ok(dma::DOORBELL_IO + 0x40));
    assert_eq!(sys.dma_access(d, dma::DOORBELL_IO, true), Some(BELL));
    assert_eq!(sys.dma_access(d, dma::DOORBELL_IO + P, false), None);
    check(&sys, &[], &[o]);
    // It takes no mapping, and asking again changes nothing. Its three
    // tables are those a mapping near it uses.
    assert_eq!(used(&sys, d), 0);
    assert_eq!(ring(d, BELL + 0x40), Ok(dma::DOORBELL_IO + 0x40));
    assert_eq!(ring(d, BELL + P), Err(Status::Unavailable));
    sys.dma_map(d, mo, IO, 0, 4, WRITE).expect("map");
    sys.dma_map(d, mo, 1 << 30, 0, 1, WRITE).expect("map");
    // No driver's call ends it: not an unmap, nor the revocation of the
    // device's capability.
    let e = Err(Status::InvalidArgument);
    assert_eq!(sys.dma_unmap(d, dma::DOORBELL_IO), e);
    assert_eq!(
        sys.dma_map(d, mo, dma::DOORBELL_IO, 0, 1, READ).err(),
        e.err()
    );
    dma::end_mappings(&mut sys.clone(), d, &mut Budget::new(Never)).expect("no preemption");
    assert_eq!(used(&sys, d), 0);
    assert_eq!(sys.dma_access(d, dma::DOORBELL_IO, true), Some(BELL));
    check(&sys, &[], &[o]);
    // The device's end does, with a mapping too.
    sys.dma_map(d, mo, IO, 0, 4, WRITE).expect("map");
    sys.delete(dc);
    assert!(sys.log(|l| l.devices.is_empty() && l.dma_tlb.is_empty()));
    // With no table page left there is no doorbell, and nothing changes.
    let (_, d) = sys.dma_device(SMALL, 9, Some(9));
    sys.dma_map(d, mo, 1 << 40, 0, 1, READ).expect("map");
    assert_eq!(ring(d, BELL), Err(Status::AtLimit));
    assert_eq!(sys.dma_entry(d, dma::DOORBELL_IO), None);
    check(&sys, &[], &[o]);
    // An untranslated device writes the physical address, and has no page.
    let (_, d) = sys.dma_device(13, 0x100, None);
    assert_eq!(ring(d, BELL + 0x40), Ok(BELL + 0x40));
    check(&sys, &[], &[o]);
}

/// The checker finds each kind of damage.
#[test]
fn the_checker_finds_what_is_broken() {
    let sys = Sys::new(64, 64);
    let (mo, o) = sys.anonymous(4, J1);
    let (_, d) = sys.dma_device(SMALL, 8, Some(8));
    sys.dma_map(d, mo, IO, 0, 2, READ).expect("map");
    check(&sys, &[], &[o]);
    let record = d.0 + 0x1000 + 64;
    // Each word of the record or the header damaged, then restored.
    for (at, v) in [
        (d.0 + 0x840, 0),           // the magic number
        (d.0 + 0x850, 1 | 13 << 8), // too small for its tables
        (d.0 + 0x858, 0),           // no table page in use
        (record, IO + P),           // the address
        (record + 8, 1),            // fewer pages than are pinned
        (record + 16, 1),           // another offset
        (record + 24, 0),           // free, with its binding
        (record + 24, 2 | 1 << 8),  // writable, mapped read-only
        (record + 32, 1),           // live, but not whole
    ] {
        let was = PhysWords::read(&sys, at);
        PhysWords::write(&mut sys.clone(), at, v);
        assert!(
            kvm::check::device(&sys, d).is_err(),
            "{v:#x} at {:#x} isn't found",
            at - d.0
        );
        PhysWords::write(&mut sys.clone(), at, was);
    }
    // An entry below the drivers' addresses with no doorbell to explain it,
    // and a doorbell that another page's entry is for.
    dma::map_doorbell(&mut sys.clone(), d, BELL).expect("doorbell");
    check(&sys, &[], &[o]);
    for v in [0, BELL + P] {
        PhysWords::write(&mut sys.clone(), d.0 + 0x878, v);
        assert!(kvm::check::device(&sys, d).is_err(), "{v:#x}");
    }
    PhysWords::write(&mut sys.clone(), d.0 + 0x878, BELL);
    check(&sys, &[], &[o]);
    // A page unpinned while the device reaches it.
    kvm::index::pin(&mut sys.clone(), &object::index_root(&sys, o), 1, false).expect("unpin");
    assert!(kvm::check::device(&sys, d).is_err());
}

// ---------------------------------------------------------------------
// Seeded runs.
// ---------------------------------------------------------------------

/// A call some thread is making, made again until it ends.
#[derive(Clone, Copy, Debug)]
enum Call {
    Map(usize, SlotRef, MapArgs),
    Unmap(usize, u64),
    /// Revoking the memory object's own capability: its copies and
    /// mappings go.
    Revoke(SlotRef),
    Delete(SlotRef),
    /// Revoking the device's capability: its mappings end.
    RevokeDevice(usize),
    /// Deleting it, and making a new one for the stream.
    EndDevice(usize),
    /// An MSI request's doorbell.
    Doorbell(usize),
    Decommit(SlotRef, u64, u64),
    /// A clone of an object: its capability and record once they are made.
    Clone(SlotRef, u64, Option<(SlotRef, Obj)>),
}

/// Pages of the objects, and of the I/O space the runs map in.
const PAGES: u64 = 24;
const WINDOW: u64 = 64;

struct World {
    sys: Sys,
    devices: Vec<(SlotRef, Dev, u16)>,
    /// Each object's own capability, its record, and the copies made of it.
    objects: Vec<(SlotRef, Obj, Vec<SlotRef>)>,
    clones: Vec<(SlotRef, Obj)>,
    /// Every object ever made, for the checks.
    all: Vec<Obj>,
    space: (SlotRef, u64),
    thread: u64,
    done: [u32; 9],
}

impl World {
    fn new() -> World {
        let sys = Sys::new(44, 22);
        let space = sys.space(J1);
        let thread = sys.thread(J1);
        let mut w = World {
            devices: vec![],
            objects: vec![],
            clones: vec![],
            all: vec![],
            space,
            thread,
            done: [0; 9],
            sys,
        };
        for i in 0..2u16 {
            let (c, d) = w.sys.dma_device(SMALL, u32::from(i), Some(i));
            w.devices.push((c, d, i));
        }
        for i in 0..3 {
            w.object(i);
        }
        w
    }

    /// Object `i`, mapped for the CPU too, so writes there break copies on
    /// write.
    fn object(&mut self, i: usize) {
        let (c, o) = self.sys.anonymous(PAGES, if i == 2 { J2 } else { J1 });
        let copies = vec![self.sys.mint(c, read_write())];
        let va = 0x40_0000 + ((self.all.len() as u64) << 20);
        map(&self.sys, copies[0], self.space.0, va, 0, PAGES, RW).expect("map");
        self.all.push(o);
        if i < self.objects.len() {
            self.objects[i] = (c, o, copies);
        } else {
            self.objects.push((c, o, copies));
        }
    }

    fn pick(&self, rng: &mut Lcg) -> Call {
        let d = rng.below(self.devices.len() as u64) as usize;
        let (own, _, copies) = &self.objects[rng.below(self.objects.len() as u64) as usize];
        let offset = rng.below(PAGES);
        let pages = 1 + rng.below(PAGES - offset);
        match rng.below(21) {
            0..8 => {
                let src = copies.last().copied().unwrap_or(*own);
                let a = MapArgs {
                    // Mostly one of a few places, so that mappings meet.
                    io: IO + rng.below(WINDOW / 8) * 8 * P,
                    offset,
                    pages,
                    access: if rng.below(2) == 0 { READ } else { WRITE },
                };
                Call::Map(d, src, a)
            }
            8..12 => {
                // One that is there, if any is.
                let dev = self.devices[d].1;
                let there: Vec<u64> = (1..DEVICE_SLOTS)
                    .filter(|&k| !dma::is_free(&self.sys, dev, k))
                    .map(|k| dma::read(&self.sys, dev, k).io)
                    .collect();
                match there.len() as u64 {
                    0 => Call::Unmap(d, IO),
                    n => Call::Unmap(d, there[rng.below(n) as usize]),
                }
            }
            12 => Call::Revoke(*own),
            13 => Call::Delete(*own),
            14 => Call::RevokeDevice(d),
            15 => Call::EndDevice(d),
            16 | 17 => Call::Decommit(*own, offset, pages),
            18 => Call::Doorbell(d),
            _ => match self.clones.len() {
                0..3 => Call::Clone(*own, pages, None),
                _ => Call::Delete(self.clones[rng.below(3) as usize].0),
            },
        }
    }

    /// Makes `call` once under a budget of `threshold` units a check:
    /// `None` when it has ended.
    fn step(&mut self, call: Call, threshold: u32) -> Option<Call> {
        let sys = self.sys.clone();
        let (m, h) = (&mut sys.clone(), &mut sys.clone());
        let b = &mut Budget::with_threshold(Always, threshold);
        let ended = match call {
            Call::Map(d, src, a) => {
                let d = self.devices[d].1;
                match sys.dma_map_once(d, src, &a, b) {
                    Err(Preempted) => false,
                    Ok(Ok(r)) => {
                        assert_eq!((r.address, r.contiguous), (a.io, a.pages * P));
                        assert_eq!(dma::resolve(&sys, d, a.io, &bus), Ok(r));
                        for i in 0..a.pages {
                            let e = sys.dma_entry(d, a.io + i * P).expect("mapped");
                            assert_eq!(e.1, a.access == WRITE);
                        }
                        self.done[0] += 1;
                        true
                    }
                    Ok(Err(e)) => {
                        assert!(
                            matches!(
                                e,
                                Status::Busy
                                    | Status::NoMemory
                                    | Status::AtLimit
                                    | Status::InvalidCapability
                                    | Status::WrongKind
                            ),
                            "{e:?}"
                        );
                        if e == Status::NoMemory {
                            self.done[1] += 1;
                        }
                        true
                    }
                }
            }
            Call::Unmap(d, io) => match dma::unmap(m, self.devices[d].1, io, b) {
                Err(Preempted) => false,
                Ok(Ok(())) => {
                    assert_eq!(sys.dma_entry(self.devices[d].1, io), None);
                    self.done[2] += 1;
                    true
                }
                Ok(Err(e)) => {
                    assert_eq!(e, Status::InvalidArgument);
                    true
                }
            },
            Call::Revoke(s) => {
                let ended = kcap::delete::revoke(m, h, s, b).is_ok();
                self.done[3] += u32::from(ended);
                ended
            }
            Call::Delete(s) => {
                let ended = kcap::delete::delete(m, h, s, b).is_ok();
                self.done[4] += u32::from(ended);
                ended
            }
            Call::RevokeDevice(d) => {
                let (c, dev, _) = self.devices[d];
                kcap::delete::revoke(m, h, c, b).is_ok() && dma::end_mappings(m, dev, b).is_ok()
            }
            Call::EndDevice(d) => {
                let (c, _, stream) = self.devices[d];
                let first = kcap::delete::delete(m, h, c, b);
                if sys.cap(c).is_zombie() || first.is_ok() {
                    // The stream is free at once, whatever is left.
                    let (c2, d2) = sys.dma_device(SMALL, u32::from(stream), Some(stream));
                    self.devices[d] = (c2, d2, stream);
                    self.done[5] += 1;
                    return first.is_err().then_some(Call::Delete(c));
                }
                false
            }
            Call::Doorbell(d) => {
                let d = self.devices[d].1;
                match dma::map_doorbell(m, d, BELL + 8) {
                    Ok(at) => {
                        assert_eq!(at, dma::DOORBELL_IO + 8);
                        self.done[8] += 1;
                    }
                    Err(e) => assert_eq!(e, Status::AtLimit),
                }
                true
            }
            Call::Decommit(s, first, count) => {
                let cap = sys.cap(s);
                match kvm::clone::decommit(m, &cap, first, count, b) {
                    Err(Preempted) => false,
                    Ok(r) => {
                        self.done[6] += u32::from(r.is_ok());
                        true
                    }
                }
            }
            Call::Clone(s, pages, made) => {
                let Ok(plan) = kvm::clone::check(&sys, s, J2, 0, pages) else {
                    return None;
                };
                let r = match made {
                    None => {
                        let x = Obj(sys.alloc(512, 512));
                        let c = sys.root_cap(Cap::MemoryObject {
                            ptr: x.0,
                            rights: Rights::ALL,
                            binding: None,
                            page: 0,
                        });
                        self.all.push(x);
                        self.clones.push((c, x));
                        let r = kvm::clone::start(m, x, &plan, J2, 0, pages, b);
                        if r.is_err() {
                            return Some(Call::Clone(s, pages, Some((c, x))));
                        }
                        r
                    }
                    Some((_, x)) => {
                        // Deleted meanwhile, or its source is another's now.
                        if object::read(&sys, x).is_none_or(|r| r.flags.destroyed)
                            || !kvm::clone::is_clone_of(&sys, x, plan.source, 0, pages)
                        {
                            return None;
                        }
                        kvm::clone::continue_clone(m, plan.source, x, 0, pages, b)
                    }
                };
                if r == Ok(Status::Ok) {
                    self.done[7] += 1;
                }
                r.is_ok()
            }
        };
        kvm::hooks::after_delete(m);
        (!ended).then_some(call)
    }

    /// Replaces what the calls that ended took away.
    fn renew(&mut self, calls: &[Option<Call>]) {
        let busy = |s: SlotRef| {
            calls.iter().flatten().any(|c| match *c {
                Call::Map(_, x, _)
                | Call::Revoke(x)
                | Call::Delete(x)
                | Call::Decommit(x, ..)
                | Call::Clone(x, ..) => x == s,
                _ => false,
            })
        };
        for i in 0..self.objects.len() {
            let (own, _, copies) = self.objects[i].clone();
            if busy(own) || copies.iter().any(|&c| busy(c)) {
                continue;
            }
            if self.sys.cap(own).is_null() {
                // Its copies may still hold it: mapped memory whose owner
                // is gone.
                for c in copies {
                    self.sys.delete(c);
                }
                self.object(i);
            } else if self.sys.cap(own).is_zombie() {
                self.sys.delete(own);
            } else if copies.iter().all(|&c| self.sys.cap(c).is_null()) {
                let c = self.sys.mint(own, read_write());
                self.objects[i].2 = vec![c];
            }
        }
        self.clones
            .retain(|&(c, _)| busy(c) || !self.sys.cap(c).is_null());
    }

    fn check(&self) {
        check(&self.sys, &[self.space.1], &self.all);
    }
}

#[test]
fn seeded_runs_keep_devices_inside_their_pins() {
    let mut done = [0u32; 9];
    for seed in 0..runs(15) {
        let mut rng = Lcg(0xd3a0 + seed);
        let mut w = World::new();
        let mut calls: [Option<Call>; 3] = [None; 3];
        for _ in 0..150 {
            let t = rng.below(3) as usize;
            let call = calls[t].unwrap_or_else(|| w.pick(&mut rng));
            calls[t] = w.step(call, 1 + rng.below(6) as u32);
            w.check();
            w.renew(&calls);
            for i in 0..w.devices.len() {
                // Everything the device may cache, half of the time.
                if rng.below(2) == 0 {
                    w.sys.dma_touch_all(w.devices[i].1);
                }
            }
            // A thread writes, breaking a copy or filling a page.
            let k = rng.below(w.all.len() as u64);
            let va = 0x40_0000 + (k << 20) + rng.below(PAGES) * P;
            if rng.below(3) == 0 {
                let b = &mut Budget::with_threshold(Always, 1 + rng.below(4) as u32);
                let f = w
                    .sys
                    .fault_with(w.thread, w.space.1, 0x1000, va, Access::Write, b);
                assert!(
                    matches!(f, Fault::Retry | Fault::Unmapped | Fault::Memory(..)),
                    "{f:?}"
                );
            }
            w.check();
        }
        // Every call ends, and everything goes.
        for call in &mut calls {
            let mut n = 0;
            while let Some(c) = *call {
                *call = w.step(c, 4);
                n += 1;
                assert!(n < 10_000, "seed {seed}: {c:?} never ends");
            }
        }
        for (c, ..) in w.devices.clone() {
            w.sys.delete(c);
        }
        assert!(w.sys.log(|l| l.devices.is_empty() && l.dma_tlb.is_empty()));
        for (own, _, copies) in w.objects.clone() {
            w.sys.delete(own);
            copies.into_iter().for_each(|c| w.sys.delete(c));
        }
        for (c, _) in w.clones.clone() {
            w.sys.delete(c);
        }
        w.check();
        w.sys.delete(w.space.0);
        for j in [J1, J2] {
            assert_eq!(w.sys.charged(j).frames, 0, "seed {seed}: {j:?}");
        }
        for (a, b) in done.iter_mut().zip(w.done) {
            *a += b;
        }
    }
    // Each kind of call ended as it should, often enough to have met the
    // others.
    assert!(
        done.iter().all(|&n| u64::from(n) >= runs(15) / 4),
        "the runs reached {done:?}"
    );
}
