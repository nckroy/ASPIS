// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! IPC buffers on memory objects (kernel specification K29): every check
//! before anything changes, the page found through the mapping records
//! and resident in the object, the job check, the pin, the object's list
//! of registrations, and what deleting the thread's copy undoes.

mod common;

use common::*;
use kcap::SlotRef;
use kcap::cap::{Binding, Cap};
use kcap::rights::Rights;
use kvm::buffer::{self, Registration};
use kvm::fault::{Access, Outcome};
use kvm::index::{self, Entry};
use kvm::{Obj, PAGE_SIZE, PhysWords, Status, object};

const VA: u64 = 0x40_0000;

/// The thread at `t`'s slot 7.
fn slot7(t: u64) -> SlotRef {
    SlotRef(t + Binding::IpcBuffer.thread_slot() * kcap::SLOT_SIZE)
}

/// Registers as the kernel does: the check, the copy in slot 7, then the
/// pin and the link.
fn register(sys: &Sys, base: u64, t: u64, va: u64, src: SlotRef) -> Result<Registration, Status> {
    let reg = buffer::check(&sys.clone(), base, t, va, &sys.cap(src))?;
    kcap::ops::bind_ipc_buffer(&mut sys.clone(), src, slot7(t), reg.page).expect("bind");
    buffer::attach(&mut sys.clone(), t, &reg)?;
    Ok(reg)
}

fn pins(sys: &Sys, o: Obj, page: u64) -> u8 {
    match index::lookup(sys, &object::index_root(sys, o), page) {
        Entry::Resident { pins, .. } => pins,
        _ => 0,
    }
}

#[test]
fn registration_checks_everything_first() {
    let sys = Sys::new(64, 64);
    let (sp, base) = sys.space(J1);
    let (mo, o) = sys.anonymous(4, J1);
    let (other, _) = sys.anonymous(1, J1);
    map(&sys, mo, sp, VA, 0, 2, RW).expect("map");
    map(&sys, mo, sp, VA + 2 * PAGE_SIZE, 2, 1, R).expect("map");
    let dev = sys.device(0x0900_0000, 12);
    let weak = sys.mint(mo, Rights::READ);
    let t = sys.thread(J1);
    let chk = |va, src| buffer::check(&sys.clone(), base, t, va, &sys.cap(src)).map(|_| ());
    assert_eq!(chk(VA + 8, mo), Err(Status::InvalidArgument));
    assert_eq!(chk(VA + 0x10_0000, mo), Err(Status::NotMapped));
    assert_eq!(chk(VA + 2 * PAGE_SIZE, mo), Err(Status::MissingRight));
    assert_eq!(chk(VA, other), Err(Status::InvalidArgument));
    assert_eq!(chk(VA, dev), Err(Status::NotRam));
    // The seed's object, outside the direct map, and the framebuffer's,
    // non-cacheable only: the kernel would write through the direct map.
    for (i, f) in [
        object::Flags {
            outside_direct_map: true,
            ..object::Flags::of(object::Kind::Contiguous)
        },
        object::Flags {
            non_cacheable: true,
            ..object::Flags::of(object::Kind::Contiguous)
        },
    ]
    .into_iter()
    .enumerate()
    {
        let (b, _) = sys.boot(sys.alloc(PAGE_SIZE, PAGE_SIZE), 1, f);
        let va = VA + 0x20_0000 + i as u64 * PAGE_SIZE;
        map(&sys, b, sp, va, 0, 1, RW).expect("map");
        assert_eq!(chk(va, b), Err(Status::NotRam));
    }
    assert_eq!(chk(VA, weak), Err(Status::MissingRight));
    assert_eq!(chk(VA, sys.slot()), Err(Status::InvalidCapability));
    // Mapped but never touched: not resident in the object.
    assert_eq!(chk(VA, mo), Err(Status::NotResident));
    assert_eq!(
        touch(&sys, base, VA + PAGE_SIZE, Access::Write),
        Outcome::Mapped
    );
    let reg = register(&sys, base, t, VA + PAGE_SIZE, mo).expect("register");
    assert_eq!(reg.page, 1);
    assert_eq!(Some(reg.frame), frame(&sys, o, 1));
    assert_eq!(pins(&sys, o, 1), 1);
    sys.check(&[base], &[o]);
}

#[test]
fn registration_needs_the_threads_job_or_an_ancestor() {
    let sys = Sys::new(64, 64);
    let (sp, base) = sys.space(J1);
    // An object of J2, the child: a thread of J1 can't register in it.
    let (mo, _) = sys.anonymous(1, J2);
    map(&sys, mo, sp, VA, 0, 1, RW).expect("map");
    assert_eq!(touch(&sys, base, VA, Access::Write), Outcome::Mapped);
    let t1 = sys.thread(J1);
    let t2 = sys.thread(J2);
    let chk = |t| buffer::check(&sys.clone(), base, t, VA, &sys.cap(mo)).map(|_| ());
    assert_eq!(chk(t1), Err(Status::InvalidArgument));
    assert_eq!(chk(t2), Ok(()));
}

#[test]
fn registration_links_and_unregistration_unlinks() {
    let sys = Sys::new(64, 64);
    let (sp, base) = sys.space(J1);
    let (mo, o) = sys.anonymous(1, J1);
    map(&sys, mo, sp, VA, 0, 1, RW).expect("map");
    assert_eq!(touch(&sys, base, VA, Access::Write), Outcome::Mapped);
    let (t1, t2) = (sys.thread(J1), sys.thread(J1));
    register(&sys, base, t1, VA, mo).expect("register");
    register(&sys, base, t2, VA, mo).expect("register");
    assert_eq!(pins(&sys, o, 0), 2);
    let regs = |sys: &Sys| object::read(sys, o).map(|r| (r.buffers.count, r.pinned));
    assert_eq!(regs(&sys), Some((2, 2)));
    assert!(matches!(
        sys.cap(slot7(t1)),
        Cap::MemoryObject {
            binding: Some(Binding::IpcBuffer),
            page: 0,
            ..
        }
    ));
    // The kernel's writes mark the page dirty.
    buffer::written(&mut sys.clone(), &sys.cap(slot7(t1)));
    assert!(matches!(
        index::lookup(&sys, &object::index_root(&sys, o), 0),
        Entry::Resident { dirty: true, .. }
    ));
    // Deleting a thread's copy unpins and unlinks it.
    sys.delete(slot7(t1));
    assert_eq!(regs(&sys), Some((1, 1)));
    assert_eq!(pins(&sys, o, 0), 1);
    assert_eq!(PhysWords::read(&sys, t1 + buffer::LINKS + 8), 0);
    // Revoking the object's capability takes the last one, and the
    // mapping, with it.
    sys.revoke(mo);
    assert!(sys.cap(slot7(t2)).is_null());
    assert_eq!(regs(&sys), Some((0, 0)));
    assert_eq!(pins(&sys, o, 0), 0);
    sys.check(&[base], &[o]);
}

#[test]
fn pins_stop_at_255_with_busy() {
    let sys = Sys::new(64, 64);
    let (sp, base) = sys.space(J1);
    let (mo, o) = sys.anonymous(1, J1);
    map(&sys, mo, sp, VA, 0, 1, RW).expect("map");
    assert_eq!(touch(&sys, base, VA, Access::Write), Outcome::Mapped);
    let root = object::index_root(&sys, o);
    for _ in 0..255 {
        index::pin(&mut sys.clone(), &root, 0, true).expect("pin");
    }
    let t = sys.thread(J1);
    assert_eq!(
        buffer::check(&sys.clone(), base, t, VA, &sys.cap(mo)).map(|_| ()),
        Err(Status::Busy)
    );
}

#[test]
fn registration_during_a_clones_first_phase_copies_the_now_shared_page() {
    // The registration runs the Clone in progress to its end, which shares
    // the page with the clone: the page is looked at again, and copied, so
    // a resident page is never refused "not resident".
    let sys = Sys::new(64, 64);
    let (sp, b) = sys.space(J1);
    let (mo, o) = sys.anonymous(4, J1);
    map(&sys, mo, sp, VA, 0, 4, RW).expect("map");
    for p in 0..4 {
        sys.write_word(b, VA + p * PAGE_SIZE, p + 1);
    }
    let t = sys.thread(J1);
    let plan = kvm::clone::check(&sys, mo, J1, 0, 4).expect("check");
    let x = Obj(sys.alloc(512, 512));
    let xs = sys.root_cap(Cap::MemoryObject {
        ptr: x.0,
        rights: Rights::ALL,
        binding: None,
        page: 0,
    });
    assert!(kvm::clone::start(&mut sys.clone(), x, &plan, J1, 0, 4, &mut every()).is_err());
    assert!(kvm::range::busy(&sys, o), "the Clone is stopped part-way");
    assert!(matches!(
        index::lookup(&sys, &object::index_root(&sys, o), 2),
        Entry::Resident { .. }
    ));
    let reg = register_buffer(&sys, b, t, VA + 2 * PAGE_SIZE, mo).expect("registered");
    assert_eq!(reg.page, 2);
    assert_eq!(pins(&sys, o, 2), 1);
    assert!(!kvm::range::busy(&sys, o), "the Clone ended");
    assert_eq!(sys.read_word(b, VA + 2 * PAGE_SIZE), 3);
    sys.check_all(&[b], &[o, x]);
    sys.delete(slot7(t));
    sys.delete(xs);
    sys.check_all(&[b], &[o]);
}

#[test]
fn a_mutable_contiguous_object_backs_a_buffer_without_its_index() {
    // The root server's start area (C17b): a mutable boot object, every
    // page resident at its base plus its offset, with no index.
    let sys = Sys::new(64, 64);
    let (sp, base) = sys.space(J1);
    let at = sys.alloc(4 * PAGE_SIZE, PAGE_SIZE);
    let (mo, o) = sys.boot(at, 4, object::Flags::of(object::Kind::Contiguous));
    map(&sys, mo, sp, VA, 0, 4, RW).expect("map");
    let index_before = object::index_root(&sys, o);
    let (t1, t2) = (sys.thread(J1), sys.thread(J2));
    // No fault is needed first: the page is resident in the object.
    let reg = register(&sys, base, t1, VA + 2 * PAGE_SIZE, mo).expect("register");
    assert_eq!(reg.page, 2);
    assert_eq!(reg.frame, at + 2 * PAGE_SIZE);
    // A boot object counts as every job's.
    register(&sys, base, t2, VA + PAGE_SIZE, mo).expect("register");
    let regs = |sys: &Sys| object::read(sys, o).map(|r| (r.buffers.count, r.pinned));
    assert_eq!(regs(&sys), Some((2, 2)));
    // The kernel's writes mark nothing, and the index is never touched.
    buffer::written(&mut sys.clone(), &sys.cap(slot7(t1)));
    assert_eq!(object::index_root(&sys, o), index_before);
    // Deleting a copy unlinks it and lowers the count.
    sys.delete(slot7(t1));
    assert_eq!(regs(&sys), Some((1, 1)));
    assert_eq!(object::index_root(&sys, o), index_before);
    sys.revoke(mo);
    assert!(sys.cap(slot7(t2)).is_null());
    assert_eq!(regs(&sys), Some((0, 0)));
    assert_eq!(object::index_root(&sys, o), index_before);
}

#[test]
fn an_immutable_contiguous_object_backs_no_buffer() {
    // It can't be mapped writable, and a read-only mapping lacks the
    // write right the buffer needs.
    let sys = Sys::new(64, 64);
    let (sp, base) = sys.space(J1);
    let f = object::Flags {
        immutable: true,
        ..object::Flags::of(object::Kind::Contiguous)
    };
    let (mo, _) = sys.boot(sys.alloc(PAGE_SIZE, PAGE_SIZE), 1, f);
    assert_eq!(map(&sys, mo, sp, VA, 0, 1, RW), Err(Status::MissingRight));
    map(&sys, mo, sp, VA, 0, 1, R).expect("map");
    let t = sys.thread(J1);
    assert_eq!(
        buffer::check(&sys.clone(), base, t, VA, &sys.cap(mo)).map(|_| ()),
        Err(Status::MissingRight)
    );

    // The object's own check, behind the rights': a writable mapping of
    // an object marked immutable afterwards, which no call makes, is
    // still refused.
    let (mo, o) = sys.boot(
        sys.alloc(PAGE_SIZE, PAGE_SIZE),
        1,
        object::Flags::of(object::Kind::Contiguous),
    );
    map(&sys, mo, sp, VA + PAGE_SIZE, 0, 1, RW).expect("map");
    let mut r = object::read(&sys, o).unwrap();
    r.flags.immutable = true;
    object::write(&mut sys.clone(), o, &r);
    assert_eq!(
        buffer::check(&sys.clone(), base, t, VA + PAGE_SIZE, &sys.cap(mo)).map(|_| ()),
        Err(Status::InvalidArgument)
    );
}
