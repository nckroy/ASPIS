// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Copy-on-write clones (ADR 0057, rule 4; kernel specification,
//! "Copy-on-write clones", K47): snapshots that share frames through share
//! records charged to the frame's job, read-through clones of pager-backed
//! and boot objects, clones of clones, the copy-on-write break, the
//! being-made state, a Clone made again, and every refusal.

mod common;

use common::*;
use kcap::preempt::{Budget, Never};
use kcap::rights::Rights;
use kvm::fault::{Access, Need, Outcome, Short};
use kvm::index::{self, Entry};
use kvm::range;
use kvm::{Obj, PAGE_SIZE, PhysWords, Status, object, share};

use common::Effect;

const VA: u64 = 0x40_0000;
const VB: u64 = 0x80_0000;

fn entry(sys: &Sys, o: Obj, page: u64) -> Entry {
    index::lookup(sys, &object::index_root(sys, o), page)
}

/// An anonymous object of `pages` pages of `job`, mapped read-write in a
/// space of `job`, with page i holding i + 1 + `base` in its first word.
fn filled(sys: &Sys, pages: u64, job: kvm::Job, base: u64) -> (kcap::SlotRef, Obj, u64) {
    let (sp, b) = sys.space(job);
    let (mo, o) = sys.anonymous(pages, job);
    map(sys, mo, sp, VA, 0, pages, RW).expect("map");
    for i in 0..pages {
        sys.write_word(b, VA + i * PAGE_SIZE, i + 1 + base);
    }
    (mo, o, b)
}

/// Maps the object whose capability is in `mo` read-write at [`VB`] of a
/// new space of `job`.
fn mapped(sys: &Sys, mo: kcap::SlotRef, pages: u64, job: kvm::Job) -> u64 {
    let (sp, b) = sys.space(job);
    map(sys, mo, sp, VB, 0, pages, RW).expect("map");
    b
}

#[test]
fn snapshot_shares_frames_and_write_protects_the_original() {
    let sys = Sys::new(64, 64);
    let (mo, a, ab) = filled(&sys, 3, J1, 0);
    let f0 = frame(&sys, a, 0).expect("resident");
    let (cs, c) = sys.clone_of(mo, J2, 0, 3).expect("clone");
    // Both sides' entries point at one share record, of the frame's job.
    let (Entry::Shared(sa), Entry::Shared(sc)) = (entry(&sys, a, 0), entry(&sys, c, 0)) else {
        panic!("not shared");
    };
    assert_eq!(sa, sc);
    let r = share::read(&sys, kvm::Share(sa));
    assert_eq!((r.frame, r.count, r.job), (f0, 2, J1));
    // The original's entries are read-only now.
    assert!(!leaf(&sys, ab, VA).expect("mapped").el0_write);
    // The clone reads the snapshot.
    let cb = mapped(&sys, cs, 3, J2);
    assert_eq!(sys.read_word(cb, VB + PAGE_SIZE), 2);
    assert!(!object::flags(&sys, c).expect("c").being_made);
    sys.check_all(&[ab, cb], &[a, c]);
}

#[test]
fn write_on_either_side_copies_into_the_writers_job() {
    let sys = Sys::new(64, 64);
    let (mo, a, ab) = filled(&sys, 2, J1, 0);
    let (cs, c) = sys.clone_of(mo, J2, 0, 2).expect("clone");
    let cb = mapped(&sys, cs, 2, J2);
    let (f1, f2) = (sys.charged(J1).frames, sys.charged(J2).frames);
    sys.write_word(cb, VB, 100);
    assert_eq!(
        sys.charged(J2).frames,
        f2 + 1,
        "the clone's write is its job's"
    );
    assert_eq!(sys.charged(J1).frames, f1);
    sys.write_word(ab, VA, 200);
    // The original was the share's last holder, in its frame's job: the
    // frame is its own again, with no copy.
    assert_eq!(sys.charged(J1).frames, f1);
    assert!(matches!(entry(&sys, a, 0), Entry::Resident { .. }));
    assert_eq!(sys.read_word(ab, VA), 200);
    assert_eq!(sys.read_word(cb, VB), 100);
    // Page 1 untouched: still one frame, shared.
    assert_eq!(sys.read_word(cb, VB + PAGE_SIZE), 2);
    sys.check_all(&[ab, cb], &[a, c]);
}

/// The fork pattern: the parent writes after the clone, so it copies and the
/// child becomes the share's last holder, in the frame's own job. The
/// child's first access is then a write through a mapping with no entry yet:
/// it takes the frame back and maps it writable, not an unmapped fault.
#[test]
fn a_forked_childs_first_write_takes_the_frame_back() {
    let sys = Sys::new(64, 64);
    let (mo, a, ab) = filled(&sys, 1, J1, 6);
    let (cs, c) = sys.clone_of(mo, J1, 0, 1).expect("clone");
    let cb = mapped(&sys, cs, 1, J1);
    assert_eq!(sys.write_word(ab, VA, 8), Outcome::Mapped);
    assert!(matches!(entry(&sys, c, 0), Entry::Shared(_)));
    let frames = sys.charged(J1).frames;
    let out = sys.write_word(cb, VB, 9);
    assert!(
        matches!(out, Outcome::Mapped | Outcome::Spurious),
        "the child's first write came to {out:?}"
    );
    assert!(matches!(
        entry(&sys, c, 0),
        Entry::Resident { dirty: true, .. }
    ));
    assert_eq!(sys.charged(J1).frames, frames, "taken back, not copied");
    assert_eq!(sys.read_word(cb, VB), 9);
    assert_eq!(sys.read_word(ab, VA), 8);
    sys.check_all(&[ab, cb], &[a, c]);
}

#[test]
fn shared_frame_and_its_record_stay_charged_to_the_maker() {
    let sys = Sys::new(64, 64);
    let (mo, a, _) = filled(&sys, 1, J1, 0);
    let slabs1 = sys.charged(J1).slab_pages;
    let (cs, c) = sys.clone_of(mo, J2, 0, 1).expect("clone");
    let Entry::Shared(sh) = entry(&sys, c, 0) else {
        panic!("not shared")
    };
    assert_eq!(share::read(&sys, kvm::Share(sh)).job, J1);
    // The record is in a slab page of J1, the frame's job.
    assert!(sys.charged(J1).slab_pages > slabs1);
    assert_eq!(sys.charged(J2).frames, 0);
    sys.delete(cs);
    sys.check_all(&[], &[a, c]);
}

#[test]
fn the_shares_check_finds_a_wrong_count_and_a_short_table() {
    use kvm::check::{Broken, shares};
    let sys = Sys::new(64, 64);
    let (mo, a, _) = filled(&sys, 3, J1, 0);
    let (_, c) = sys.clone_of(mo, J2, 0, 3).expect("clone");
    let objects = [a, c];
    // Three records: a table of three holds them, and one of two can't, so
    // it says so rather than pass what it didn't check.
    let mut seen = [(1, 1); 3];
    assert_eq!(shares(&sys, &objects, &mut seen), Ok(()));
    let mut want: Vec<(u64, u64)> = (0..3)
        .map(|p| match entry(&sys, a, p) {
            Entry::Shared(sh) => (sh, 2),
            e => panic!("page {p} isn't shared: {e:?}"),
        })
        .collect();
    want.sort_unstable();
    seen.sort_unstable();
    assert_eq!(seen[..], want[..]);
    assert_eq!(shares(&sys, &objects, &mut [(0, 0); 2]), Err(Broken::Room));
    // The clone left out, as if its entries had gone without a release.
    assert!(matches!(
        shares(&sys, &[a], &mut seen),
        Err(Broken::Share { .. })
    ));
}

#[test]
fn last_share_frees_the_frame_and_record_to_the_maker() {
    let sys = Sys::new(64, 64);
    let (mo, a, ab) = filled(&sys, 1, J1, 0);
    let (cs, c) = sys.clone_of(mo, J2, 0, 1).expect("clone");
    let cb = mapped(&sys, cs, 1, J2);
    sys.write_word(cb, VB, 9);
    let before = sys.charged(J1);
    // The original decommits its share: count 0, frame and record back to
    // J1.
    sys.decommit(mo, 0, 1).expect("decommit");
    assert_eq!(sys.charged(J1).frames, before.frames - 1);
    assert_eq!(sys.read_word(ab, VA), 0, "reads zeros");
    assert_eq!(sys.read_word(cb, VB), 9);
    sys.check_all(&[ab, cb], &[a, c]);
}

#[test]
fn count_one_write_in_another_job_copies() {
    let sys = Sys::new(64, 64);
    let (mo, a, ab) = filled(&sys, 1, J1, 0);
    let (cs, c) = sys.clone_of(mo, J2, 0, 1).expect("clone");
    let cb = mapped(&sys, cs, 1, J2);
    // The original writes first: of the frame's job, but with the clone
    // still sharing it, so it copies.
    let f1 = sys.charged(J1).frames;
    sys.write_word(ab, VA, 5);
    assert_eq!(sys.charged(J1).frames, f1 + 1);
    // Now the clone is the last sharer, but of J2, not the frame's J1: it
    // copies into J2, and the old frame goes back to J1.
    let f2 = sys.charged(J2).frames;
    sys.write_word(cb, VB, 6);
    assert_eq!(sys.charged(J2).frames, f2 + 1);
    assert_eq!(sys.charged(J1).frames, f1, "the shared frame went back");
    assert_eq!((sys.read_word(ab, VA), sys.read_word(cb, VB)), (5, 6));
    sys.check_all(&[ab, cb], &[a, c]);
}

#[test]
fn ending_the_clones_job_leaves_the_original_whole() {
    let sys = Sys::new(64, 64);
    let (mo, a, ab) = filled(&sys, 2, J1, 0);
    let (cs, c) = sys.clone_of(mo, J2, 0, 2).expect("clone");
    let (sp, cb) = sys.space(J2);
    map(&sys, cs, sp, VB, 0, 2, RW).expect("map");
    sys.write_word(cb, VB, 1000);
    assert_eq!(sys.read_word(cb, VB + PAGE_SIZE), 2);
    // Every object and space of J2 goes, as ending J2 would destroy them.
    sys.delete(sp);
    sys.revoke(cs);
    sys.delete(cs);
    assert_eq!(sys.charged(J2).total(), 0, "J2's memory is all back");
    assert_eq!(sys.read_word(ab, VA), 1);
    assert_eq!(sys.read_word(ab, VA + PAGE_SIZE), 2);
    sys.check_all(&[ab], &[a, c]);
}

#[test]
fn clone_no_memory_names_the_job_that_cant_pay() {
    // J1 can pay for nothing more: the share records can't be made.
    let sys = Sys::new(64, 64);
    let (mo, a, ab) = filled(&sys, 1, J1, 0);
    let free = sys.free(J1);
    sys.host(|h| {
        let st = h.jobs.get_mut(&J1).expect("J1");
        let keep = st.free.split_off(0);
        st.size -= keep.len() as u64;
        drop(keep);
    });
    assert_eq!(sys.free(J1), 0, "{free} pages taken away");
    let (st, made, _) = sys.clone_with(mo, J2, 0, 1, &mut Budget::new(Never));
    assert_eq!(st, Status::NoMemory);
    let (cs, c) = made.expect("the clone was retyped");
    // Destroyed, for its caller to delete.
    assert!(object::flags(&sys, c).expect("c").destroyed);
    assert!(!range::busy(&sys, a));
    sys.delete(cs);
    assert!(matches!(entry(&sys, a, 0), Entry::Resident { .. }));
    sys.check_all(&[ab], &[a]);
}

/// A pager-backed object of J1, `pages` pages, with page i resident and
/// holding i + 1: its pager capability and record.
fn backed(sys: &Sys, pages: u64) -> (kcap::SlotRef, Obj) {
    let (pc, r, _ep) = sys.pager(pages, J1, 500, false, 7);
    for i in 0..pages {
        sys.put_page(r, i, i + 1);
    }
    let mo = sys.slot();
    kcap::ops::derive_memory_object(&mut sys.clone(), pc, mo, Rights::ALL).expect("derive");
    (mo, r)
}

#[test]
fn read_through_sees_newer_supply() {
    let sys = Sys::new(64, 64);
    let (rmo, r) = backed(&sys, 2);
    let (cs, c) = sys.clone_of(rmo, J2, 0, 2).expect("clone");
    assert!(!object::flags(&sys, c).expect("c").snapshot);
    let cb = mapped(&sys, cs, 2, J2);
    assert_eq!(sys.read_word(cb, VB), 1);
    // The pager changes the original's page: the clone sees it.
    let f = frame(&sys, r, 0).expect("resident");
    PhysWords::write(&mut sys.clone(), f, 42);
    assert_eq!(sys.read_word(cb, VB), 42);
    // Read-only, so a write copies.
    assert!(!leaf(&sys, cb, VB).expect("mapped").el0_write);
    sys.check_all(&[cb], &[r, c]);
}

#[test]
fn read_through_write_charges_the_clones_job() {
    let sys = Sys::new(64, 64);
    let (rmo, r) = backed(&sys, 1);
    let (cs, c) = sys.clone_of(rmo, J2, 0, 1).expect("clone");
    let cb = mapped(&sys, cs, 1, J2);
    assert_eq!(sys.read_word(cb, VB), 1);
    let (f1, f2) = (sys.charged(J1).frames, sys.charged(J2).frames);
    sys.write_word(cb, VB, 77);
    assert_eq!(sys.charged(J2).frames, f2 + 1);
    assert_eq!(sys.charged(J1).frames, f1);
    let rf = frame(&sys, r, 0).expect("resident");
    assert_eq!(PhysWords::read(&sys, rf), 1, "the original is untouched");
    assert_eq!(sys.read_word(cb, VB), 77);
    sys.check_all(&[cb], &[r, c]);
}

#[test]
fn clone_of_a_clone_shares_written_pages_and_reads_the_root() {
    let sys = Sys::new(64, 64);
    let (rmo, r) = backed(&sys, 2);
    let (c1s, c1) = sys.clone_of(rmo, J1, 0, 2).expect("clone");
    let b1 = mapped(&sys, c1s, 2, J1);
    sys.write_word(b1, VB, 10);
    // A clone of the clone: a snapshot of c1's written page, and page 1
    // read through to the root, one level.
    let (c2s, c2) = sys.clone_of(c1s, J2, 0, 2).expect("clone");
    let r2 = object::read(&sys, c2).expect("c2");
    assert_eq!((r2.root, r2.root_offset), (r.0, 0));
    assert!(matches!(entry(&sys, c2, 0), Entry::Shared(_)));
    assert!(entry(&sys, c2, 1).is_absent());
    let b2 = mapped(&sys, c2s, 2, J2);
    assert_eq!(sys.read_word(b2, VB), 10);
    assert_eq!(sys.read_word(b2, VB + PAGE_SIZE), 2);
    sys.check_all(&[b1, b2], &[r, c1, c2]);
}

#[test]
fn snapshot_needs_write_and_a_descendant_job() {
    let sys = Sys::new(64, 64);
    sys.host(|h| h.add_job(J3, None, 64));
    let (mo, _a, _) = filled(&sys, 1, J1, 0);
    let ro = sys.mint(mo, Rights::READ);
    assert_eq!(sys.clone_of(ro, J1, 0, 1).err(), Some(Status::MissingRight));
    assert_eq!(
        sys.clone_of(mo, J3, 0, 1).err(),
        Some(Status::InvalidArgument)
    );
    // A child of J2 can't snapshot J2's object's parent's... but J1, the
    // parent, can't snapshot an object of J2.
    let (m2, _o2, _) = filled(&sys, 1, J2, 0);
    assert_eq!(
        sys.clone_of(m2, J1, 0, 1).err(),
        Some(Status::InvalidArgument)
    );
    assert!(sys.clone_of(m2, J2, 0, 1).is_ok());
    assert!(sys.clone_of(mo, J2, 0, 1).is_ok());
}

#[test]
fn read_through_needs_read_only_any_job() {
    let sys = Sys::new(64, 64);
    sys.host(|h| h.add_job(J3, None, 64));
    let (rmo, _r) = backed(&sys, 1);
    let ro = sys.mint(rmo, Rights::READ);
    assert!(sys.clone_of(ro, J3, 0, 1).is_ok());
    let none = sys.mint(rmo, Rights::from_bits(0));
    assert_eq!(
        sys.clone_of(none, J2, 0, 1).err(),
        Some(Status::MissingRight)
    );
}

#[test]
fn clone_arguments_and_kinds_are_checked() {
    let sys = Sys::new(64, 64);
    let (mo, _a, _) = filled(&sys, 2, J1, 0);
    assert_eq!(
        sys.clone_of(mo, J1, 0, 0).err(),
        Some(Status::InvalidArgument)
    );
    assert_eq!(
        sys.clone_of(mo, J1, 1, 2).err(),
        Some(Status::InvalidArgument)
    );
    let dev = sys.device(0x0900_0000, 12);
    assert_eq!(sys.clone_of(dev, J1, 0, 1).err(), Some(Status::WrongKind));
    let mut seed = object::Flags::of(object::Kind::Contiguous);
    seed.immutable = true;
    seed.outside_direct_map = true;
    let (ss, _) = sys.boot(0x4000_0000, 1, seed);
    assert_eq!(sys.clone_of(ss, J1, 0, 1).err(), Some(Status::NotRam));
    // The framebuffer's object, non-cacheable only, the same.
    let mut fb = object::Flags::of(object::Kind::Contiguous);
    fb.non_cacheable = true;
    let (fs, _) = sys.boot(0x4100_0000, 1, fb);
    assert_eq!(sys.clone_of(fs, J1, 0, 1).err(), Some(Status::NotRam));
    assert_eq!(
        sys.clone_of(sys.slot(), J1, 0, 1).err(),
        Some(Status::InvalidCapability)
    );
}

/// A mutable boot object, as the root server's image and start area are
/// (C17b), is neither pager-backed nor immutable, so no rule of ADR 0057,
/// rule 4 gives a clone of it: refused, with any rights, leaving nothing.
#[test]
fn a_mutable_boot_object_isnt_cloned() {
    let sys = Sys::new(64, 64);
    let base = sys.alloc(2 * PAGE_SIZE, PAGE_SIZE);
    let (bs, b) = sys.boot(base, 2, object::Flags::of(object::Kind::Contiguous));
    assert_eq!(
        sys.clone_of(bs, J2, 0, 1).err(),
        Some(Status::InvalidArgument)
    );
    assert_eq!(
        sys.clone_of(bs, J1, 0, 2).err(),
        Some(Status::InvalidArgument)
    );
    sys.check_all(&[], &[b]);
}

#[test]
fn boot_object_clone_reads_its_pages_and_needs_a_timeout() {
    let sys = Sys::new(64, 64);
    let base = sys.alloc(2 * PAGE_SIZE, PAGE_SIZE);
    PhysWords::write(&mut sys.clone(), base + PAGE_SIZE, 31);
    let mut f = object::Flags::of(object::Kind::Contiguous);
    f.immutable = true;
    let (bs, b) = sys.boot(base, 2, f);
    let (cs, c) = sys.clone_of(bs, J2, 1, 1).expect("clone");
    let (sp, cb) = sys.space(J2);
    // No pager-backed root: no default timeout.
    assert_eq!(
        map_t(&sys, cs, sp, VB, 0, 1, RW, u64::MAX).err(),
        Some(Status::InvalidArgument)
    );
    map(&sys, cs, sp, VB, 0, 1, RW).expect("map");
    assert_eq!(sys.read_word(cb, VB), 31);
    sys.write_word(cb, VB, 32);
    assert_eq!(
        PhysWords::read(&sys, base + PAGE_SIZE),
        31,
        "boot page untouched"
    );
    assert_eq!(sys.read_word(cb, VB), 32);
    sys.check_all(&[cb], &[b, c]);
}

#[test]
fn read_through_clone_takes_the_roots_default_timeout() {
    let sys = Sys::new(64, 64);
    let (rmo, _r) = backed(&sys, 1);
    let (cs, _c) = sys.clone_of(rmo, J2, 0, 1).expect("clone");
    let (sp, cb) = sys.space(J2);
    let m = map_t(&sys, cs, sp, VB, 0, 1, R, u64::MAX).expect("map");
    assert_eq!(kvm::mapping::read(&sys, m).timeout, 500);
    let _ = cb;
}

#[test]
fn pinned_page_is_copied_at_clone() {
    let sys = Sys::new(64, 64);
    let (mo, a, ab) = filled(&sys, 2, J1, 0);
    let t = sys.thread(J1);
    register_buffer(&sys, ab, t, VA, mo).expect("register");
    let f2 = sys.charged(J2).frames;
    let (cs, c) = sys.clone_of(mo, J2, 0, 2).expect("clone");
    // Page 0 is pinned: copied into J2 at once; page 1 shared.
    assert!(matches!(entry(&sys, a, 0), Entry::Resident { pins: 1, .. }));
    assert!(matches!(entry(&sys, c, 0), Entry::Resident { pins: 0, .. }));
    assert!(matches!(entry(&sys, c, 1), Entry::Shared(_)));
    assert_eq!(sys.charged(J2).frames, f2 + 1);
    let cb = mapped(&sys, cs, 2, J2);
    assert_eq!(sys.read_word(cb, VB), 1);
    sys.check_all(&[ab, cb], &[a, c]);
}

#[test]
fn pinned_copy_without_memory_fails() {
    let sys = Sys::new(64, 4);
    let (mo, a, ab) = filled(&sys, 1, J1, 0);
    let t = sys.thread(J1);
    register_buffer(&sys, ab, t, VA, mo).expect("register");
    sys.host(|h| h.jobs.get_mut(&J2).expect("J2").frame_limit = Some(0));
    let (st, made, _) = sys.clone_with(mo, J2, 0, 1, &mut Budget::new(Never));
    assert_eq!(st, Status::NoMemory);
    let (cs, c) = made.expect("retyped");
    assert!(object::flags(&sys, c).expect("c").destroyed);
    sys.delete(cs);
    sys.check_all(&[ab], &[a]);
}

#[test]
fn ipc_buffer_copies_a_shared_page() {
    let sys = Sys::new(64, 64);
    let (mo, a, ab) = filled(&sys, 1, J1, 0);
    let (cs, c) = sys.clone_of(mo, J2, 0, 1).expect("clone");
    let cb = mapped(&sys, cs, 1, J2);
    assert_eq!(sys.read_word(cb, VB), 1);
    let t = sys.thread(J2);
    let reg = register_buffer(&sys, cb, t, VB, cs).expect("register");
    // The clone's page is its own now, of J2, pinned; the original keeps
    // the shared frame, now its alone.
    assert!(matches!(entry(&sys, c, 0), Entry::Resident { pins: 1, .. }));
    assert_eq!(PhysWords::read(&sys, reg.frame), 1);
    assert_eq!(sys.read_word(cb, VB), 1);
    let Entry::Shared(sh) = entry(&sys, a, 0) else {
        panic!("the original's page left shared")
    };
    assert_eq!(share::read(&sys, kvm::Share(sh)).count, 1);
    sys.check_all(&[ab, cb], &[a, c]);
}

#[test]
fn cow_break_unmaps_the_objects_other_mappings() {
    let sys = Sys::new(64, 64);
    let (mo, a, ab) = filled(&sys, 1, J1, 0);
    let (cs, c) = sys.clone_of(mo, J2, 0, 1).expect("clone");
    // The clone mapped in three spaces, each reading the shared frame.
    let spaces: Vec<u64> = (0..3).map(|_| mapped(&sys, cs, 1, J2)).collect();
    for &b in &spaces {
        assert_eq!(sys.read_word(b, VB), 1);
    }
    // A write in one, under preemption after every unit: the break's walk
    // clears the other two's entries before the new frame is writable.
    let mut calls = 0;
    loop {
        calls += 1;
        let t = sys.thread(J2);
        let f = sys.fault_with(t, spaces[0], 0x1000, VB, Access::Write, &mut every());
        assert_eq!(f, kvm::fault::Fault::Retry);
        sys.check_all(&spaces, &[a, c]);
        if !range::busy(&sys, c) && leaf(&sys, spaces[0], VB).is_some_and(|l| l.el0_write) {
            break;
        }
        assert!(calls < 64, "the break never ended");
    }
    assert!(calls > 1, "the break took no preemption point");
    for &b in &spaces[1..] {
        assert!(leaf(&sys, b, VB).is_none(), "a stale entry stayed");
    }
    sys.write_word(spaces[0], VB, 8);
    assert_eq!(sys.read_word(spaces[1], VB), 8);
    assert_eq!(sys.read_word(ab, VA), 1);
    sys.check_all(&[ab, spaces[0], spaces[1], spaces[2]], &[a, c]);
}

#[test]
fn clone_continued_by_another_caller_returns_the_same() {
    let sys = Sys::new(256, 64);
    let (mo, a, ab) = filled(&sys, 8, J1, 0);
    // Preempted after every unit: made again until it is done.
    let (st, made, calls) = sys.clone_with(mo, J2, 0, 8, &mut every());
    assert_eq!(st, Status::Ok);
    assert!(calls > 2, "{calls} calls");
    let (cs, c) = made.expect("made");
    // A write to the original during a second clone helps it to its end.
    let x = Obj(sys.alloc(512, 512));
    let plan = kvm::clone::check(&sys, mo, J2, 0, 8).expect("checked");
    let r = kvm::clone::start(&mut sys.clone(), x, &plan, J2, 0, 8, &mut every());
    assert!(r.is_err(), "preempted");
    assert!(range::busy(&sys, a));
    let t = sys.thread(J1);
    let mut n = 0;
    while range::busy(&sys, a) {
        let _ = sys.fault_with(t, ab, 0x1000, VA, Access::Write, &mut every());
        n += 1;
        assert!(n < 1000);
    }
    // The call made again finds its clone made, and returns "ok".
    let again = kvm::clone::continue_clone(&mut sys.clone(), a, x, 0, 8, &mut every());
    assert_eq!(again, Ok(Status::Ok));
    let cb = mapped(&sys, cs, 8, J2);
    for i in 0..8 {
        assert_eq!(sys.read_word(cb, VB + i * PAGE_SIZE), i + 1);
    }
    sys.check_all(&[ab, cb], &[a, c, x]);
}

#[test]
fn being_made_clone_is_busy_to_other_operations() {
    let sys = Sys::new(256, 64);
    let (mo, a, _ab) = filled(&sys, 4, J1, 0);
    let x = Obj(sys.alloc(512, 512));
    let xs = sys.root_cap(kcap::cap::Cap::MemoryObject {
        ptr: x.0,
        rights: Rights::ALL,
        binding: None,
        page: 0,
    });
    let plan = kvm::clone::check(&sys, mo, J2, 0, 4).expect("checked");
    assert!(kvm::clone::start(&mut sys.clone(), x, &plan, J2, 0, 4, &mut every()).is_err());
    assert!(object::flags(&sys, x).expect("x").being_made);
    let (sp, _) = sys.space(J2);
    assert_eq!(map(&sys, xs, sp, VB, 0, 1, R).err(), Some(Status::Busy));
    assert_eq!(sys.clone_of(xs, J2, 0, 1).err(), Some(Status::Busy));
    assert_eq!(sys.decommit(xs, 0, 1).err(), Some(Status::Busy));
    let _ = a;
}

#[test]
fn deleting_a_clone_being_made_drops_the_sources_op() {
    let sys = Sys::new(256, 64);
    let (mo, a, ab) = filled(&sys, 6, J1, 0);
    let x = Obj(sys.alloc(512, 512));
    let xs = sys.root_cap(kcap::cap::Cap::MemoryObject {
        ptr: x.0,
        rights: Rights::ALL,
        binding: None,
        page: 0,
    });
    let plan = kvm::clone::check(&sys, mo, J2, 0, 6).expect("checked");
    // A few units in, then the clone's capability is deleted.
    let mut b = Budget::with_threshold(kcap::preempt::Always, 6);
    assert!(kvm::clone::start(&mut sys.clone(), x, &plan, J2, 0, 6, &mut b).is_err());
    assert!(range::busy(&sys, a));
    sys.delete_with(xs, &mut every());
    assert!(!range::busy(&sys, a), "the source's op went with the clone");
    // Every share the clone took is back: the original's pages are its
    // own, shared with no one, or shared with a count of one.
    sys.check_all(&[ab], &[a]);
    for i in 0..6 {
        sys.write_word(ab, VA + i * PAGE_SIZE, 50 + i);
        assert!(matches!(entry(&sys, a, i), Entry::Resident { .. }));
    }
    assert_eq!(sys.charged(J2).frames, 0);
    sys.check_all(&[ab], &[a]);
}

#[test]
fn revoking_the_clones_untyped_mid_clone_drops_the_op() {
    // The clone's capability is a child of its untyped memory's: revoking
    // that deletes it, as deleting it does.
    let sys = Sys::new(256, 64);
    let (mo, a, ab) = filled(&sys, 4, J1, 0);
    let ut = sys.root_cap(kcap::cap::Cap::Untyped {
        base: sys.alloc(4096, 4096),
        bits: 12,
        device: false,
        watermark: 512,
        job: 0,
        piece: None,
    });
    let x = Obj(kcap::slot::cap(&sys, ut).object().expect("ut").0);
    let xs = sys.slot();
    kcap::mdb::insert_child(
        &mut sys.clone(),
        ut,
        xs,
        kcap::cap::Cap::MemoryObject {
            ptr: x.0,
            rights: Rights::ALL,
            binding: None,
            page: 0,
        },
    )
    .expect("a child");
    let plan = kvm::clone::check(&sys, mo, J2, 0, 4).expect("checked");
    let mut b = Budget::with_threshold(kcap::preempt::Always, 4);
    assert!(kvm::clone::start(&mut sys.clone(), x, &plan, J2, 0, 4, &mut b).is_err());
    sys.revoke_with(ut, &mut every());
    assert!(!range::busy(&sys, a));
    sys.check_all(&[ab], &[a]);
}

#[test]
fn clone_out_of_memory_for_index_nodes_fails_cleanly() {
    let sys = Sys::new(256, 0);
    let (mo, a, ab) = filled(&sys, 2, J1, 0);
    let (st, made, _) = sys.clone_with(mo, J2, 0, 2, &mut Budget::new(Never));
    assert_eq!(st, Status::NoMemory, "J2 can't pay for the clone's index");
    let (cs, c) = made.expect("retyped");
    assert!(object::flags(&sys, c).expect("c").destroyed);
    sys.delete(cs);
    assert_eq!(sys.write_word(ab, VA, 3), Outcome::Mapped);
    sys.check_all(&[ab], &[a]);
}

#[test]
fn cow_without_memory_is_a_memory_fault_and_changes_nothing() {
    let sys = Sys::new(64, 64);
    let (mo, a, ab) = filled(&sys, 1, J1, 0);
    let (cs, c) = sys.clone_of(mo, J2, 0, 1).expect("clone");
    let cb = mapped(&sys, cs, 1, J2);
    assert_eq!(sys.read_word(cb, VB), 1);
    let held = sys.charged(J2).frames;
    sys.host(|h| h.jobs.get_mut(&J2).expect("J2").frame_limit = Some(held));
    assert_eq!(
        touch(&sys, cb, VB, Access::Write),
        Outcome::Memory(Short::one(Need::Frame, J2))
    );
    assert!(matches!(entry(&sys, c, 0), Entry::Shared(_)));
    assert_eq!(sys.read_word(cb, VB), 1);
    sys.check_all(&[ab, cb], &[a, c]);
}

#[test]
fn a_copy_says_how_many_pages_it_needs() {
    let sys = Sys::new(512, 512);
    let (mo, a, ab) = filled(&sys, 100, J1, 0);
    let (cs, c) = sys.clone_of(mo, J2, 0, 100).expect("clone");
    let cb = mapped(&sys, cs, 100, J2);
    for page in 0..100 {
        assert_eq!(sys.read_word(cb, VB + page * PAGE_SIZE), page + 1);
        let n = needs(&sys, J2, || {
            match touch(&sys, cb, VB + page * PAGE_SIZE, Access::Write) {
                Outcome::Memory(s) => Some(s),
                Outcome::Mapped => None,
                other => panic!("page {page}: {other:?}"),
            }
        });
        assert_eq!(n, 1, "a clone has its index");
    }
    sys.check_all(&[ab, cb], &[a, c]);
}

#[test]
fn a_clone_that_reads_through_says_how_many_pages_a_copy_needs() {
    let sys = Sys::new(512, 512);
    let (mo, o) = backed(&sys, 100);
    let (cs, c) = sys.clone_of(mo, J2, 0, 100).expect("clone");
    let cb = mapped(&sys, cs, 100, J2);
    let mut seen = [0; 4];
    for page in 0..100 {
        // Its tables first.
        assert_eq!(sys.read_word(cb, VB + page * PAGE_SIZE), page + 1);
        let n = needs(&sys, J2, || {
            match touch(&sys, cb, VB + page * PAGE_SIZE, Access::Write) {
                Outcome::Memory(s) => Some(s),
                Outcome::Mapped => None,
                other => panic!("page {page}: {other:?}"),
            }
        });
        seen[n as usize] += 1;
    }
    assert_eq!(seen, [0, 99, 1, 0], "the first node takes a page");
    sys.check_all(&[cb], &[o, c]);
}

#[test]
fn clones_under_random_preemption_end_as_without() {
    for seed in 0..runs(8) {
        let mut rng = Lcg(0xc10e + seed);
        let run = |preempt: bool, rng: &mut Lcg| {
            let sys = Sys::new(512, 512);
            let pages = 1 + rng.below(12);
            let (mo, a, ab) = filled(&sys, pages, J1, 100);
            // A few pages decommitted, one pinned.
            if pages > 2 {
                sys.decommit(mo, 1, 1).expect("decommit");
            }
            let t = sys.thread(J1);
            register_buffer(&sys, ab, t, VA, mo).expect("register");
            let (st, made, _) = if preempt {
                let th = 1 + rng.below(5) as u32;
                sys.clone_with(
                    mo,
                    J2,
                    0,
                    pages,
                    &mut Budget::with_threshold(kcap::preempt::Always, th),
                )
            } else {
                sys.clone_with(mo, J2, 0, pages, &mut Budget::new(Never))
            };
            assert_eq!(st, Status::Ok);
            let (cs, c) = made.expect("made");
            let cb = mapped(&sys, cs, pages, J2);
            let seen: Vec<u64> = (0..pages)
                .map(|i| sys.read_word(cb, VB + i * PAGE_SIZE))
                .collect();
            sys.check_all(&[ab, cb], &[a, c]);
            seen
        };
        let mut r1 = rng;
        let mut r2 = rng;
        assert_eq!(run(false, &mut r1), run(true, &mut r2), "seed {seed}");
        rng.next();
    }
}

/// Faults `t` at `va` of `base` with `access` under `every()` until the
/// access is retried with a leaf that allows it, at the same PC: the faults
/// it took, none of them a page-deadline fault.
fn fault_until_mapped(sys: &Sys, t: u64, base: u64, va: u64, access: Access) -> u32 {
    let mut n = 0;
    loop {
        n += 1;
        assert!(n < 10_000, "the access never mapped");
        let f = sys.fault_with(t, base, 0x2000, va, access, &mut every());
        assert_eq!(f, kvm::fault::Fault::Retry, "fault {n}");
        if leaf(sys, base, va).is_some_and(|l| access != Access::Write || l.el0_write) {
            return n;
        }
    }
}

#[test]
fn zero_timeout_on_anonymous_memory_helps_its_ops() {
    // K52: an anonymous object has no pager, so a timeout of 0 never fails
    // its faults. A write meeting another thread's Decommit of its range
    // helps it, then maps a zero page; one whose own copy-on-write break, in
    // several mappings, is preempted again and again helps it to its end.
    let sys = Sys::new(128, 128);
    let (sp, b) = sys.space(J1);
    let (mo, o) = sys.anonymous(4, J1);
    map_t(&sys, mo, sp, VA, 0, 4, RW, 0).expect("map");
    let t = sys.thread(J1);
    for p in 0..4 {
        sys.write_word(b, VA + p * PAGE_SIZE, p + 1);
    }
    let cap = sys.cap(mo);
    assert!(kvm::clone::decommit(&mut sys.clone(), &cap, 2, 1, &mut every()).is_err());
    assert!(range::busy(&sys, o));
    fault_until_mapped(&sys, t, b, VA + 2 * PAGE_SIZE, Access::Write);
    assert!(!range::busy(&sys, o));
    assert_eq!(sys.read_word(b, VA + 2 * PAGE_SIZE), 0);
    sys.check_all(&[b], &[o]);
    // A snapshot shares the pages, and a second mapping makes the break a
    // long op.
    let (sp2, b2) = sys.space(J1);
    map_t(&sys, mo, sp2, VB, 0, 4, RW, 0).expect("map");
    let (cs, c) = sys.clone_of(mo, J1, 0, 4).expect("clone");
    assert_eq!(sys.read_word(b2, VB), 1);
    assert!(matches!(entry(&sys, o, 0), Entry::Shared(_)));
    fault_until_mapped(&sys, t, b, VA, Access::Write);
    assert!(matches!(entry(&sys, o, 0), Entry::Resident { .. }));
    sys.check_all(&[b, b2], &[o, c]);
    sys.delete(cs);
}

#[test]
fn a_write_through_a_read_only_mapping_is_unmapped_under_an_op() {
    // ADR 0056, rule 3: no right, an unmapped fault, even with a timeout of
    // 0 and an op covering the page.
    let sys = Sys::new(64, 64);
    let (sp, b) = sys.space(J1);
    let (mo, o) = sys.anonymous(2, J1);
    map_t(&sys, mo, sp, VA, 0, 2, R, 0).expect("map");
    let t = sys.thread(J1);
    assert_eq!(touch(&sys, b, VA, Access::Read), Outcome::Mapped);
    let cap = sys.cap(mo);
    assert!(kvm::clone::decommit(&mut sys.clone(), &cap, 0, 2, &mut every()).is_err());
    assert!(range::covers(&sys, o, 0));
    for _ in 0..2 {
        assert_eq!(
            sys.fault_with(t, b, 0x2000, VA, Access::Write, &mut every()),
            kvm::fault::Fault::Unmapped
        );
        assert_eq!(kvm::fault::attempt(&sys, t).deadline, 0);
    }
    sys.decommit(mo, 0, 2).expect("decommit");
    sys.check_all(&[b], &[o]);
}

#[test]
fn every_new_entry_comes_after_a_fence() {
    // The frame's stores, a zero fill's link word or a copy, reach every
    // observer before the entry that maps it (kernel specification,
    // "Cross-core signals and TLB maintenance"). The model fails any entry
    // stored over a page written since the last fence; this checks the
    // order of the effects too.
    let sys = Sys::new(64, 64);
    let (mo, a, ab) = filled(&sys, 2, J1, 0);
    let fenced_before_stored = |e: &[Effect]| {
        let f = e.iter().position(|x| *x == Effect::Fence);
        let s = e.iter().position(|x| *x == Effect::Stored);
        matches!((f, s), (Some(f), Some(s)) if f < s)
    };
    // A zero fill.
    let (sp, b) = sys.space(J1);
    let (zo, z) = sys.anonymous(1, J1);
    map(&sys, zo, sp, VA, 0, 1, RW).expect("map");
    sys.take_effects();
    assert_eq!(touch(&sys, b, VA, Access::Write), Outcome::Mapped);
    assert!(fenced_before_stored(&sys.take_effects()));
    // A copy-on-write break in an object with two mappings, through its
    // long op: the copy, then the fence, then the entry.
    let b2 = mapped(&sys, mo, 2, J1);
    let (cs, c) = sys.clone_of(mo, J2, 0, 2).expect("clone");
    sys.take_effects();
    assert_eq!(
        touch(&sys, b2, VB + PAGE_SIZE, Access::Write),
        Outcome::Mapped
    );
    let e = sys.take_effects();
    let copy = e.iter().position(|x| matches!(x, Effect::Copy { .. }));
    let fence = e.iter().rposition(|x| *x == Effect::Fence);
    assert!(
        matches!((copy, fence), (Some(c), Some(f)) if c < f),
        "{e:?}"
    );
    assert!(fenced_before_stored(&e[copy.unwrap_or(0)..]));
    sys.check_all(&[ab, b, b2], &[a, z, c]);
    sys.delete(cs);
}
