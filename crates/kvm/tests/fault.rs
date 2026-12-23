// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The fault path (ADR 0057, rule 1; ADR 0056, rule 3; ADR 0048, rule 6;
//! kernel specification, "Fault delivery", K48, K51): each fault maps one
//! page, with frames from the object's job and tables from the space's; a
//! job with no free memory is a memory fault at once that takes nothing
//! from another job; a spurious fault only invalidates; executable pages
//! have their instruction caches synchronized; device and boot pages map
//! as their objects say; and the fault attempt arms a fetch timeout.

mod common;

use common::*;
use kvm::fault::{self, Access, Need, Outcome, Short};
use kvm::index::{self, Entry};
use kvm::{PAGE_SIZE, PhysWords, object, space};

const VA: u64 = 0x40_0000;

#[test]
fn anonymous_first_touch_takes_a_zeroed_frame_from_the_objects_job() {
    let sys = Sys::new(64, 64);
    let (sp, base) = sys.space(J1);
    let (mo, o) = sys.anonymous(4, J2);
    map(&sys, mo, sp, VA, 0, 4, RW).expect("map");
    assert_eq!(
        touch(&sys, base, VA + PAGE_SIZE + 0x123, Access::Read),
        Outcome::Mapped
    );
    // One frame of the object's job, and its index node; three tables of
    // the space's.
    assert_eq!(sys.charged(J2).frames, 1);
    assert_eq!(sys.charged(J2).slab_pages, 1);
    assert_eq!(sys.charged(J1).tables, 3);
    let f = frame(&sys, o, 1).expect("resident");
    assert!(sys.host(|h| h.page_is_zero(f)));
    let l = leaf(&sys, base, VA + PAGE_SIZE).expect("mapped");
    assert_eq!(l.pa, f);
    assert!(l.el0_write && l.uxn && l.pxn && !l.global && l.access_flag);
    // The other pages aren't touched.
    assert!(leaf(&sys, base, VA).is_none());
    assert_eq!(frame(&sys, o, 0), None);
    // A second fault on the same page, from another mapping of the object,
    // maps the same frame.
    let (sp2, base2) = sys.space(J1);
    map(&sys, mo, sp2, VA, 0, 4, R).expect("map");
    assert_eq!(
        touch(&sys, base2, VA + PAGE_SIZE, Access::Read),
        Outcome::Mapped
    );
    let l2 = leaf(&sys, base2, VA + PAGE_SIZE).expect("mapped");
    assert_eq!(l2.pa, f);
    assert!(!l2.el0_write, "the read-only mapping maps read-only");
    assert_eq!(sys.charged(J2).frames, 1);
    sys.check(&[base, base2], &[o]);
}

#[test]
fn no_mapping_or_no_right_is_an_unmapped_fault() {
    let sys = Sys::new(64, 64);
    let (sp, base) = sys.space(J1);
    let (mo, o) = sys.anonymous(2, J1);
    map(&sys, mo, sp, VA, 0, 1, R).expect("map");
    map(&sys, mo, sp, VA + PAGE_SIZE, 1, 1, RW).expect("map");
    assert_eq!(
        touch(&sys, base, VA + 2 * PAGE_SIZE, Access::Read),
        Outcome::Unmapped
    );
    assert_eq!(touch(&sys, base, VA, Access::Write), Outcome::Unmapped);
    assert_eq!(touch(&sys, base, VA, Access::Exec), Outcome::Unmapped);
    assert_eq!(
        touch(&sys, base, VA + PAGE_SIZE, Access::Exec),
        Outcome::Unmapped
    );
    // Nothing was taken for the refusals.
    assert_eq!(sys.charged(J1).frames, 0);
    assert_eq!(sys.charged(J1).tables, 0);
    sys.check(&[base], &[o]);
}

#[test]
fn no_free_frame_is_a_memory_fault_that_takes_nothing_from_another_job() {
    // J2 has no free page, so its frame can't be had, and the frame comes
    // before any index node; J1 has plenty.
    let sys = Sys::new(64, 0);
    let (sp, base) = sys.space(J1);
    let (mo, o) = sys.anonymous(1, J2);
    map(&sys, mo, sp, VA, 0, 1, RW).expect("map");
    let free1 = sys.free(J1);
    // It is the first page of its object, so an index node is missing too.
    let short = |need| Short {
        need,
        job: J2,
        pages: 2,
    };
    assert_eq!(
        touch(&sys, base, VA, Access::Read),
        Outcome::Memory(short(Need::Frame))
    );
    assert_eq!(sys.free(J1), free1, "another job paid");
    assert_eq!(sys.charged(J2).total(), 0);
    assert!(leaf(&sys, base, VA).is_none());
    sys.check(&[base], &[o]);

    // A frame but no page for the index node: kernel memory.
    let sys = Sys::new(64, 1);
    let (sp, base) = sys.space(J1);
    let (mo, o) = sys.anonymous(1, J2);
    map(&sys, mo, sp, VA, 0, 1, RW).expect("map");
    assert_eq!(
        touch(&sys, base, VA, Access::Read),
        Outcome::Memory(short(Need::Record))
    );
    assert_eq!(sys.charged(J2).total(), 0, "the frame was kept");
    sys.check(&[base], &[o]);
}

#[test]
fn a_first_touch_says_how_many_pages_it_needs() {
    // An index grows by a node now and then, and now and then that takes
    // a slab page. The pages are apart, so that both come often, and then
    // far apart, so that several nodes are missing at once.
    let sys = Sys::new(4_096, 4_096);
    let (sp, base) = sys.space(J1);
    let (mo, o) = sys.anonymous(1 << 30, J2);
    let mut seen = [0; 5];
    for i in 0..200 {
        let page = i * 37 + if i % 5 == 0 { i << 22 } else { 0 };
        let va = VA + i * PAGE_SIZE;
        map(&sys, mo, sp, va, page, 1, RW).expect("map");
        // The tables first, which aren't J2's.
        let n = needs(&sys, J2, || match touch(&sys, base, va, Access::Write) {
            Outcome::Memory(s) => Some(s),
            Outcome::Mapped => None,
            other => panic!("page {page}: {other:?}"),
        });
        seen[n as usize] += 1;
    }
    assert!(seen[1] > 0 && seen[2] > 0, "{seen:?}");
    // With no page of the index left, and a path of its own.
    let (mo, o2) = sys.anonymous(1 << 36, J2);
    let va = VA + 200 * PAGE_SIZE;
    map(&sys, mo, sp, va, (1 << 36) - 1, 1, RW).expect("map");
    let n = needs(&sys, J2, || match touch(&sys, base, va, Access::Write) {
        Outcome::Memory(s) => Some(s),
        _ => None,
    });
    assert!(n >= 2, "{n}");
    sys.check(&[base], &[o, o2]);
}

#[test]
fn no_table_memory_is_a_memory_fault_for_kernel_memory() {
    // J2, the space's job, has a page for the record's slab page and two
    // tables: the third table can't be had.
    let sys = Sys::new(64, 3);
    let (sp, base) = sys.space(J2);
    let (mo, o) = sys.anonymous(1, J1);
    map(&sys, mo, sp, VA, 0, 1, RW).expect("map");
    assert_eq!(
        touch(&sys, base, VA, Access::Write),
        Outcome::Memory(Short {
            need: Need::Table,
            job: J2,
            pages: 3,
        })
    );
    // The tables taken went back; the frame is the object's page now.
    assert_eq!(sys.charged(J2).tables, 0);
    assert_eq!(sys.charged(J1).frames, 1);
    assert!(leaf(&sys, base, VA).is_none());
    sys.check(&[base], &[o]);
}

#[test]
fn spurious_fault_only_invalidates() {
    let sys = Sys::new(64, 64);
    let (sp, base) = sys.space(J1);
    let (mo, o) = sys.anonymous(1, J1);
    map(&sys, mo, sp, VA, 0, 1, RW).expect("map");
    assert_eq!(touch(&sys, base, VA, Access::Write), Outcome::Mapped);
    let charges = sys.charged(J1);
    sys.take_effects();
    assert_eq!(touch(&sys, base, VA, Access::Read), Outcome::Spurious);
    assert_eq!(touch(&sys, base, VA + 8, Access::Write), Outcome::Spurious);
    assert_eq!(
        sys.take_effects(),
        [
            Effect::Invalidate {
                space: base,
                va: VA
            },
            Effect::Invalidate {
                space: base,
                va: VA
            }
        ]
    );
    assert_eq!(sys.charged(J1), charges);
    sys.check(&[base], &[o]);
}

#[test]
fn executable_fault_syncs_the_icache_before_the_entry() {
    let sys = Sys::new(64, 64);
    let (sp, base) = sys.space(J1);
    let (mo, o) = sys.anonymous(2, J1);
    map(&sys, mo, sp, VA, 0, 1, RX).expect("map");
    map(&sys, mo, sp, VA + PAGE_SIZE, 1, 1, RW).expect("map");
    sys.take_effects();
    assert_eq!(touch(&sys, base, VA, Access::Exec), Outcome::Mapped);
    let f = frame(&sys, o, 0).expect("resident");
    assert_eq!(
        sys.take_effects(),
        [Effect::SyncIcache { pa: f }, Effect::Fence, Effect::Stored]
    );
    let l = leaf(&sys, base, VA).expect("mapped");
    assert!(!l.uxn && !l.el0_write);
    // A read-write page needs none.
    assert_eq!(
        touch(&sys, base, VA + PAGE_SIZE, Access::Write),
        Outcome::Mapped
    );
    assert_eq!(sys.take_effects(), [Effect::Fence, Effect::Stored]);
    sys.check(&[base], &[o]);
}

#[test]
fn device_page_maps_device_memory_never_executable() {
    let sys = Sys::new(64, 64);
    let (sp, base) = sys.space(J1);
    let dev = sys.device(0x0900_0000, 14);
    map(&sys, dev, sp, VA, 1, 2, RW).expect("map");
    assert_eq!(
        touch(&sys, base, VA + PAGE_SIZE, Access::Write),
        Outcome::Mapped
    );
    let l = leaf(&sys, base, VA + PAGE_SIZE).expect("mapped");
    assert_eq!(l.pa, 0x0900_0000 + 2 * PAGE_SIZE);
    assert!(l.device_bit && l.uxn && l.el0_write);
    assert_eq!(sys.charged(J1).frames, 0);
    sys.check(&[base], &[]);
}

#[test]
fn boot_objects_map_their_own_pages() {
    let sys = Sys::new(64, 64);
    let (sp, base) = sys.space(J1);
    let flags = object::Flags {
        immutable: true,
        ..object::Flags::of(object::Kind::Contiguous)
    };
    let (img, o) = sys.boot(0x7000_0000, 4, flags);
    map(&sys, img, sp, VA, 1, 3, RX).expect("map");
    assert_eq!(
        touch(&sys, base, VA + 2 * PAGE_SIZE, Access::Exec),
        Outcome::Mapped
    );
    let l = leaf(&sys, base, VA + 2 * PAGE_SIZE).expect("mapped");
    assert_eq!(l.pa, 0x7000_0000 + 3 * PAGE_SIZE);
    assert!(!l.el0_write && !l.uxn && !l.device_bit);
    // The framebuffer's object maps normal non-cacheable, never executable.
    let fb = object::Flags {
        non_cacheable: true,
        ..object::Flags::of(object::Kind::Contiguous)
    };
    let (fbc, fbo) = sys.boot(0x7800_0000, 2, fb);
    map(&sys, fbc, sp, VA + 0x10_0000, 0, 2, RW).expect("map");
    assert_eq!(
        touch(&sys, base, VA + 0x10_0000, Access::Write),
        Outcome::Mapped
    );
    let l = leaf(&sys, base, VA + 0x10_0000).expect("mapped");
    assert_eq!(l.attr_index, kmem::desc::MAIR_NC);
    assert!(l.device_bit && l.uxn && l.el0_write);
    assert_eq!(sys.charged(J1).frames, 0);
    sys.check(&[base], &[o, fbo]);
}

#[test]
fn pager_page_maps_read_only_until_written() {
    // A pager-backed object with one resident page, as a Supply would
    // leave it: a read maps it read-only and marks it accessed; the first
    // write raises the entry and marks it dirty (software dirty state,
    // K48).
    let sys = Sys::new(64, 64);
    let (sp, base) = sys.space(J1);
    let (mo, o) = sys.anonymous(2, J1);
    let mut r = object::read(&sys, o).expect("object");
    r.flags.kind = object::Kind::PagerBacked;
    object::write(&mut sys.clone(), o, &r);
    let f = kvm::job::take_frame(&mut sys.clone(), J1).expect("frame");
    let e = Entry::Resident {
        frame: f,
        dirty: false,
        accessed: false,
        pins: 0,
    };
    index::set(&mut sys.clone(), J1, &mut r.index, 0, e).expect("set");
    r.resident = 1;
    object::write(&mut sys.clone(), o, &r);
    map(&sys, mo, sp, VA, 0, 2, RW).expect("map");
    assert_eq!(touch(&sys, base, VA, Access::Read), Outcome::Mapped);
    assert!(!leaf(&sys, base, VA).expect("mapped").el0_write);
    let st = |sys: &Sys| index::lookup(sys, &object::index_root(sys, o), 0);
    assert!(matches!(
        st(&sys),
        Entry::Resident {
            dirty: false,
            accessed: true,
            ..
        }
    ));
    assert_eq!(touch(&sys, base, VA, Access::Write), Outcome::Mapped);
    assert!(leaf(&sys, base, VA).expect("mapped").el0_write);
    assert!(matches!(st(&sys), Entry::Resident { dirty: true, .. }));
    // A page that isn't resident needs the pager's request.
    assert!(matches!(
        touch(&sys, base, VA + PAGE_SIZE, Access::Read),
        Outcome::Request { page: 1, .. }
    ));
    sys.check(&[base], &[o]);
}

#[test]
fn a_dying_mapping_is_unmapped() {
    let sys = Sys::new(256, 64);
    let (sp, base) = sys.space(J1);
    let (mo, o) = sys.anonymous(64, J1);
    let m = map(&sys, mo, sp, VA, 0, 64, RW).expect("map");
    for i in 0..64 {
        assert_eq!(
            touch(&sys, base, VA + i * PAGE_SIZE, Access::Read),
            Outcome::Mapped
        );
    }
    // One step of the copy's unbind: the record is dying, so a fault in
    // the range makes no entry behind the unbind's cursor.
    let step = kvm::mapping::unbind_step(&mut sys.clone(), kcap::SlotRef(m.0));
    assert!(matches!(step, kcap::delete::Unbound::More(_)));
    assert_eq!(touch(&sys, base, VA, Access::Read), Outcome::Unmapped);
    assert!(space::find(&sys, base, VA).is_none());
    while matches!(
        kvm::mapping::unbind_step(&mut sys.clone(), kcap::SlotRef(m.0)),
        kcap::delete::Unbound::More(_)
    ) {}
    for i in 0..64 {
        assert!(leaf(&sys, base, VA + i * PAGE_SIZE).is_none());
    }
    assert_eq!(object::read(&sys, o).map(|r| r.resident), Some(64));
}

#[test]
fn the_fault_attempt_arms_once_and_clears_when_resolved() {
    let sys = Sys::new(64, 64);
    let (sp, base) = sys.space(J1);
    let (mo, o) = sys.anonymous(1, J1);
    map(&sys, mo, sp, VA, 0, 1, RW).expect("map");
    let t = sys.thread(J1);
    let now = sys.log(|l| l.now);
    assert_eq!(
        fault::arm(&mut sys.clone(), t, 0x100, VA, now, 50),
        now + 50
    );
    // The same fault again keeps its deadline, whatever the time.
    assert_eq!(
        fault::arm(&mut sys.clone(), t, 0x100, VA, now + 40, 50),
        now + 50
    );
    // Another fault is a new attempt.
    assert_eq!(
        fault::arm(&mut sys.clone(), t, 0x104, VA, now + 40, 50),
        now + 90
    );
    // A fault that maps its page clears it.
    assert_eq!(
        sys.fault(t, base, 0x104, VA, Access::Write),
        fault::Fault::Retry
    );
    assert_eq!(fault::attempt(&sys, t), fault::Attempt::default());
    assert_eq!(PhysWords::read(&sys, t + fault::ATTEMPT), 0);
    // The largest timeout never overflows.
    let d = fault::arm(
        &mut sys.clone(),
        t,
        0x108,
        VA,
        u64::MAX / 2,
        kvm::MAX_TIMEOUT,
    );
    assert!(d > u64::MAX / 2);
    sys.check(&[base], &[o]);
}
