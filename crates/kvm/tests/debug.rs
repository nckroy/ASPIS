// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A debugger's reads and writes of an address space's memory (C70; ADR
//! 0061, rule 3; kernel specification, "Debugger access to threads and
//! memory", K69, K71): the three phases, so a refusal changes nothing; the
//! copy-on-write and share breaks from the written object's job; the help
//! first, which under the tests' budget that preempts at every unit is one
//! unit a call; the narrow write right; and the instruction cache made
//! coherent after every write.

mod common;

use common::*;
use kcap::cap::Cap;
use kcap::preempt::{Budget, Never, Pending};
use kcap::rights::Rights;
use kvm::debug::{self, Step};
use kvm::index::{self, Entry};
use kvm::{Obj, PAGE_SIZE, PhysWords, Status, object};

const VA: u64 = 0x40_0000;
const VB: u64 = 0x80_0000;

fn read(sys: &Sys, space: u64, va: u64, len: usize) -> Result<Vec<u8>, Status> {
    read_with(sys, space, va, len, &mut Budget::new(Never)).map(|(v, _)| v)
}

/// Reads, made again after each help; the octets and the calls made.
fn read_with<P: Pending>(
    sys: &Sys,
    space: u64,
    va: u64,
    len: usize,
    budget: &mut Budget<P>,
) -> Result<(Vec<u8>, u32), Status> {
    let mut out = vec![0xee; len];
    let mut calls = 1;
    loop {
        match debug::read(&mut sys.clone(), space, va, &mut out, budget)? {
            Step::Done => return Ok((out, calls)),
            Step::Helped => calls += 1,
        }
    }
}

fn write(
    sys: &Sys,
    space: u64,
    va: u64,
    data: &[u8],
    presented: Option<&Cap>,
) -> Result<(), Status> {
    write_with(sys, space, va, data, presented, &mut Budget::new(Never)).map(|_| ())
}

/// Writes, made again after each help; the calls made.
fn write_with<P: Pending>(
    sys: &Sys,
    space: u64,
    va: u64,
    data: &[u8],
    presented: Option<&Cap>,
    budget: &mut Budget<P>,
) -> Result<u32, Status> {
    let mut calls = 1;
    loop {
        match debug::write(&mut sys.clone(), space, va, data, presented, budget)? {
            Step::Done => return Ok(calls),
            Step::Helped => calls += 1,
        }
    }
}

fn entry(sys: &Sys, o: Obj, page: u64) -> Entry {
    index::lookup(sys, &object::index_root(sys, o), page)
}

/// The octets of RAM at `pa`, `len` of them.
fn octets(sys: &Sys, pa: u64, len: usize) -> Vec<u8> {
    (0..len as u64)
        .map(|i| (PhysWords::read(sys, (pa + i) & !7) >> (8 * ((pa + i) & 7))) as u8)
        .collect()
}

/// An anonymous object of `pages` pages of `job`, mapped read-write at
/// [`VA`] of a space of `job`, each page's first word written by a thread:
/// page i holds i + 1.
fn filled(sys: &Sys, pages: u64, job: kvm::Job) -> (kcap::SlotRef, Obj, u64) {
    let (sp, b) = sys.space(job);
    let (mo, o) = sys.anonymous(pages, job);
    map(sys, mo, sp, VA, 0, pages, RW).expect("map");
    for i in 0..pages {
        sys.write_word(b, VA + i * PAGE_SIZE, i + 1);
    }
    (mo, o, b)
}

/// A pager-backed object of `pages` resident pages, page i filled with
/// i + 1, immutable or not, and a memory-object capability to it with
/// the rights the pager capability allows.
fn backed(sys: &Sys, pages: u64, immutable: bool) -> (kcap::SlotRef, Obj) {
    let (pc, r, _ep) = sys.pager(pages, J1, 500, immutable, 7);
    for i in 0..pages {
        sys.put_page(r, i, i + 1);
    }
    let mo = sys.slot();
    let rights = if immutable { Rights::READ } else { Rights::ALL };
    kcap::ops::derive_memory_object(&mut sys.clone(), pc, mo, rights).expect("derive");
    (mo, r)
}

#[test]
fn arguments_are_checked_first() {
    let sys = Sys::new(64, 64);
    let (_mo, _o, b) = filled(&sys, 1, J1);
    assert_eq!(read(&sys, b, VA, 0), Err(Status::InvalidArgument));
    assert_eq!(read(&sys, b, VA, 513), Err(Status::InvalidArgument));
    assert_eq!(
        read(&sys, b, kvm::USER_TOP - 4, 8),
        Err(Status::InvalidArgument)
    );
    assert_eq!(read(&sys, b, u64::MAX - 2, 8), Err(Status::InvalidArgument));
    assert_eq!(write(&sys, b, VA, &[], None), Err(Status::InvalidArgument));
    assert_eq!(
        write(&sys, b, VA, &[0; 513], None),
        Err(Status::InvalidArgument)
    );
    // The largest, ending at the top of the user half, is only unmapped.
    assert_eq!(
        read(&sys, b, kvm::USER_TOP - 512, 512),
        Err(Status::NotMapped)
    );
}

#[test]
fn a_read_spans_two_pages_and_maps_nothing() {
    let sys = Sys::new(64, 64);
    let (_mo, o, b) = filled(&sys, 2, J1);
    // The octets around the page boundary: page 0's last word, written
    // here, and page 1's first, which holds 2.
    sys.write_word(b, VA + PAGE_SIZE - 8, 0x1122_3344_5566_7788);
    let (f0, f1) = (frame(&sys, o, 0).expect("0"), frame(&sys, o, 1).expect("1"));
    sys.take_effects();
    let got = read(&sys, b, VA + PAGE_SIZE - 4, 8).expect("read");
    assert_eq!(got, [0x44, 0x33, 0x22, 0x11, 2, 0, 0, 0]);
    // Nothing changed: no effect, the same frames, no charge.
    assert!(sys.take_effects().is_empty());
    assert_eq!(frame(&sys, o, 0), Some(f0));
    assert_eq!(frame(&sys, o, 1), Some(f1));
    sys.check_all(&[b], &[o]);
}

#[test]
fn a_page_not_resident_is_not_read_and_asks_no_pager() {
    let sys = Sys::new(64, 64);
    let (sp, b) = sys.space(J1);
    let (mo, o) = sys.anonymous(2, J1);
    map(&sys, mo, sp, VA, 0, 2, RW).expect("map");
    sys.write_word(b, VA, 9);
    // An anonymous page never touched is not resident: the debugger reads
    // no zero page into being.
    assert_eq!(read(&sys, b, VA + PAGE_SIZE, 8), Err(Status::NotResident));
    // Nor does an access that starts on a resident page.
    assert_eq!(
        read(&sys, b, VA + PAGE_SIZE - 4, 8),
        Err(Status::NotResident)
    );
    assert!(entry(&sys, o, 1).is_absent());
    // A pager-backed page not supplied sends no request.
    let (pc, _r, _ep) = sys.pager(1, J1, 500, false, 7);
    let pmo = sys.slot();
    kcap::ops::derive_memory_object(&mut sys.clone(), pc, pmo, Rights::ALL).expect("derive");
    map(&sys, pmo, sp, VB, 0, 1, RW).expect("map");
    assert_eq!(read(&sys, b, VB, 8), Err(Status::NotResident));
    assert_eq!(write(&sys, b, VB, &[1], None), Err(Status::NotResident));
    assert!(sys.queued().is_empty());
    // Unmapped.
    assert_eq!(read(&sys, b, VA + 2 * PAGE_SIZE, 1), Err(Status::NotMapped));
}

#[test]
fn device_memory_the_seed_and_the_framebuffer_are_not_ram() {
    let sys = Sys::new(64, 64);
    let (sp, b) = sys.space(J1);
    let dev = sys.device(0x900_0000, 12);
    map(&sys, dev, sp, VA, 0, 1, RW).expect("map");
    assert_eq!(read(&sys, b, VA, 4), Err(Status::NotRam));
    assert_eq!(write(&sys, b, VA, &[1], None), Err(Status::NotRam));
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
        let (bo, _) = sys.boot(sys.alloc(PAGE_SIZE, PAGE_SIZE), 1, f);
        let at = VB + i as u64 * PAGE_SIZE;
        map(&sys, bo, sp, at, 0, 1, RW).expect("map");
        assert_eq!(read(&sys, b, at, 4), Err(Status::NotRam));
        assert_eq!(write(&sys, b, at, &[1], None), Err(Status::NotRam));
    }
}

#[test]
fn a_write_in_place_marks_dirty_and_syncs_after_the_octets() {
    let sys = Sys::new(64, 64);
    let (_mo, o, b) = filled(&sys, 1, J1);
    let f = frame(&sys, o, 0).expect("resident");
    let before = sys.charged(J1);
    sys.take_effects();
    write(&sys, b, VA + 3, &[0xaa, 0xbb], None).expect("write");
    // Octet stores: the octets beside them are as they were.
    assert_eq!(octets(&sys, f, 6), [1, 0, 0, 0xaa, 0xbb, 0]);
    assert_eq!(
        sys.take_effects(),
        [
            Effect::WriteOctets { pa: f + 3, len: 2 },
            Effect::SyncRange { pa: f + 3, len: 2 }
        ]
    );
    assert!(matches!(
        entry(&sys, o, 0),
        Entry::Resident { dirty: true, .. }
    ));
    assert_eq!(sys.charged(J1), before);
    assert_eq!(sys.read_word(b, VA), 0xbb_aa00_0001);
    sys.check_all(&[b], &[o]);
}

#[test]
fn a_write_to_a_pager_backed_page_marks_it_dirty() {
    let sys = Sys::new(64, 64);
    let (mo, r) = backed(&sys, 1, false);
    let (sp, b) = sys.space(J1);
    map(&sys, mo, sp, VA, 0, 1, RW).expect("map");
    assert!(matches!(
        entry(&sys, r, 0),
        Entry::Resident { dirty: false, .. }
    ));
    write(&sys, b, VA, &[5], None).expect("write");
    assert!(matches!(
        entry(&sys, r, 0),
        Entry::Resident { dirty: true, .. }
    ));
    assert_eq!(read(&sys, b, VA, 2).expect("read"), [5, 0]);
}

#[test]
fn a_write_breaks_copy_on_write_from_the_written_objects_job() {
    let sys = Sys::new(64, 64);
    let (rmo, r) = backed(&sys, 2, false);
    let (cs, c) = sys.clone_of(rmo, J2, 0, 2).expect("clone");
    let (sp, b) = sys.space(J1);
    map(&sys, cs, sp, VB, 0, 2, RW).expect("map");
    // A thread has the root's page mapped through the clone, read-only.
    assert_eq!(sys.read_word(b, VB), 1);
    let rf = frame(&sys, r, 0).expect("resident");
    let (f1, f2) = (sys.charged(J1).frames, sys.charged(J2).frames);
    sys.take_effects();
    write(&sys, b, VB + 8, &[7; 4], None).expect("write");
    // The clone's job pays for the copy; the root is untouched.
    assert_eq!(sys.charged(J2).frames, f2 + 1);
    assert_eq!(sys.charged(J1).frames, f1);
    assert_eq!(PhysWords::read(&sys, rf + 8), 1);
    let own = match entry(&sys, c, 0) {
        Entry::Resident {
            frame, dirty: true, ..
        } => frame,
        e => panic!("not the clone's own: {e:?}"),
    };
    // The copy, then the octets, then their sync; the old entry went.
    let fx = sys.take_effects();
    let copy = fx
        .iter()
        .position(|e| *e == Effect::Copy { dst: own, src: rf })
        .expect("copied");
    let wrote = fx
        .iter()
        .position(|e| {
            *e == Effect::WriteOctets {
                pa: own + 8,
                len: 4,
            }
        })
        .expect("written");
    let synced = fx
        .iter()
        .position(|e| {
            *e == Effect::SyncRange {
                pa: own + 8,
                len: 4,
            }
        })
        .expect("synced");
    assert!(copy < wrote && wrote < synced, "{fx:?}");
    assert!(leaf(&sys, b, VB).is_none(), "the root's frame is unmapped");
    assert_eq!(sys.read_word(b, VB), 1);
    assert_eq!(sys.read_word(b, VB + 8), 0x0707_0707);
    sys.check_all(&[b], &[r, c]);
}

#[test]
fn a_write_breaks_a_share_or_takes_the_last_one_back() {
    let sys = Sys::new(64, 64);
    let (mo, a, ab) = filled(&sys, 2, J1);
    let (cs, c) = sys.clone_of(mo, J1, 0, 2).expect("snapshot");
    let (sp, cb) = sys.space(J1);
    map(&sys, cs, sp, VB, 0, 2, RW).expect("map");
    assert!(matches!(entry(&sys, c, 0), Entry::Shared(_)));
    // Page 0 still shared by both: the debugger's write copies it.
    let frames = sys.charged(J1).frames;
    write(&sys, cb, VB, &[0x30], None).expect("write");
    assert_eq!(sys.charged(J1).frames, frames + 1);
    assert_eq!(sys.read_word(ab, VA), 1, "the original keeps its page");
    assert_eq!(sys.read_word(cb, VB), 0x30);
    // Page 1: the original writes first, so the clone is the last sharer,
    // of its own job, and takes the frame back with no copy.
    sys.write_word(ab, VA + PAGE_SIZE, 40);
    let frames = sys.charged(J1).frames;
    write(&sys, cb, VB + PAGE_SIZE + 1, &[0x31], None).expect("write");
    assert_eq!(sys.charged(J1).frames, frames);
    assert!(matches!(entry(&sys, c, 1), Entry::Resident { .. }));
    assert_eq!(sys.read_word(cb, VB + PAGE_SIZE), 0x3102);
    assert_eq!(sys.read_word(ab, VA + PAGE_SIZE), 40);
    sys.check_all(&[ab, cb], &[a, c]);
}

/// A break of a page mapped in many spaces walks every mapping under the
/// call's budget (ADR 0052, rule 2): preempted, the call is made again,
/// with no octet written until the last.
#[test]
fn a_write_breaking_a_page_mapped_many_times_is_preempted_and_made_again() {
    let sys = Sys::new(64, 64);
    let (mo, a, ab) = filled(&sys, 1, J1);
    let (cs, c) = sys.clone_of(mo, J1, 0, 1).expect("snapshot");
    // The snapshot mapped in three spaces, each with the shared page
    // touched, so each maps the shared frame.
    let spaces: Vec<u64> = (0..3)
        .map(|_| {
            let (sp, b) = sys.space(J1);
            map(&sys, cs, sp, VB, 0, 1, RW).expect("map");
            assert_eq!(sys.read_word(b, VB), 1);
            assert!(leaf(&sys, b, VB).is_some());
            b
        })
        .collect();
    let shared = match entry(&sys, c, 0) {
        Entry::Shared(_) => frame(&sys, a, 0).expect("resident"),
        e => panic!("not shared: {e:?}"),
    };
    sys.take_effects();
    let mut calls = 0;
    loop {
        calls += 1;
        let r = debug::write(
            &mut sys.clone(),
            spaces[0],
            VB + 2,
            &[0x44],
            None,
            &mut every(),
        );
        let fx = sys.take_effects();
        let wrote = fx.iter().any(|e| matches!(e, Effect::WriteOctets { .. }));
        match r {
            Ok(Step::Helped) => assert!(!wrote, "call {calls} wrote before the break ended"),
            Ok(Step::Done) => {
                assert!(wrote, "the last call writes");
                break;
            }
            Err(e) => panic!("call {calls}: {e:?}"),
        }
    }
    assert!(calls > 2, "the break was preempted: {calls} calls");
    assert!(!kvm::range::busy(&sys, c));
    // The old frame left every mapping of the clone; the original keeps it.
    for &b in &spaces {
        assert!(leaf(&sys, b, VB).is_none(), "the shared frame is unmapped");
    }
    let own = frame(&sys, c, 0).expect("the clone's own page");
    assert_ne!(own, shared);
    assert_eq!(sys.read_word(ab, VA), 1);
    for &b in &spaces {
        assert_eq!(sys.read_word(b, VB), 0x44_0000 | 1);
    }
    let mut all = spaces.clone();
    all.push(ab);
    sys.check_all(&all, &[a, c]);
}

/// The copies, octets and syncs of `fx`, in order: the effects a write's
/// own work makes.
fn work(fx: &[Effect]) -> Vec<Effect> {
    fx.iter()
        .filter(|e| {
            matches!(
                e,
                Effect::Copy { .. } | Effect::WriteOctets { .. } | Effect::SyncRange { .. }
            )
        })
        .cloned()
        .collect()
}

/// A write across a page boundary: the first page the clone owns, the
/// second read through its root. The second is copied from the clone's
/// job; each page gets its part of the octets, its dirty mark and its own
/// sync, after every break.
#[test]
fn a_write_across_two_pages_splits_its_octets() {
    let sys = Sys::new(64, 64);
    let (rmo, r) = backed(&sys, 2, false);
    let (cs, c) = sys.clone_of(rmo, J2, 0, 2).expect("clone");
    let (sp, b) = sys.space(J1);
    map(&sys, cs, sp, VB, 0, 2, RW).expect("map");
    // A thread's write makes page 0 the clone's own; page 1 is mapped
    // read-only from the root.
    sys.write_word(b, VB, 9);
    assert_eq!(sys.read_word(b, VB + PAGE_SIZE), 2);
    let f0 = frame(&sys, c, 0).expect("the clone's own page");
    let rf1 = frame(&sys, r, 1).expect("resident");
    let frames = sys.charged(J2).frames;
    sys.take_effects();
    let data = [1, 2, 3, 4, 5, 6, 7, 8];
    write(&sys, b, VB + PAGE_SIZE - 3, &data, None).expect("write");
    assert_eq!(sys.charged(J2).frames, frames + 1, "one copy, the clone's");
    let f1 = frame(&sys, c, 1).expect("the clone's own page");
    assert_ne!(f1, rf1);
    assert_eq!(
        work(&sys.take_effects()),
        [
            Effect::Copy { dst: f1, src: rf1 },
            Effect::WriteOctets {
                pa: f0 + PAGE_SIZE - 3,
                len: 3
            },
            Effect::SyncRange {
                pa: f0 + PAGE_SIZE - 3,
                len: 3
            },
            Effect::WriteOctets { pa: f1, len: 5 },
            Effect::SyncRange { pa: f1, len: 5 },
        ]
    );
    assert_eq!(octets(&sys, f0 + PAGE_SIZE - 3, 3), [1, 2, 3]);
    assert_eq!(octets(&sys, f1, 6), [4, 5, 6, 7, 8, 0]);
    for page in 0..2 {
        assert!(
            matches!(entry(&sys, c, page), Entry::Resident { dirty: true, .. }),
            "page {page} dirty"
        );
    }
    assert_eq!(PhysWords::read(&sys, rf1), 2, "the root is untouched");
    assert_eq!(read(&sys, b, VB + PAGE_SIZE - 3, 8).expect("read"), data);
    sys.check_all(&[b], &[r, c]);
}

/// A write across two pages that are both shared, by a snapshot mapped in
/// three spaces: each page's break is a long operation, preempted at every
/// unit. No octet is written until the last call, and each page is copied
/// once: the first page's break isn't made again after the second's
/// preemption.
#[test]
fn a_two_page_write_breaking_shares_writes_only_at_the_end() {
    let sys = Sys::new(64, 64);
    let (mo, a, ab) = filled(&sys, 2, J1);
    let (cs, c) = sys.clone_of(mo, J1, 0, 2).expect("snapshot");
    let spaces: Vec<u64> = (0..3)
        .map(|_| {
            let (sp, b) = sys.space(J1);
            map(&sys, cs, sp, VB, 0, 2, RW).expect("map");
            assert_eq!(sys.read_word(b, VB), 1);
            assert_eq!(sys.read_word(b, VB + PAGE_SIZE), 2);
            b
        })
        .collect();
    for page in 0..2 {
        assert!(matches!(entry(&sys, c, page), Entry::Shared(_)));
    }
    sys.take_effects();
    let data = [0x51, 0x52, 0x53, 0x54];
    let mut calls = 0;
    let mut copies = Vec::new();
    loop {
        calls += 1;
        let r = debug::write(
            &mut sys.clone(),
            spaces[0],
            VB + PAGE_SIZE - 2,
            &data,
            None,
            &mut every(),
        );
        let fx = sys.take_effects();
        let wrote = fx.iter().any(|e| matches!(e, Effect::WriteOctets { .. }));
        copies.extend(
            fx.iter()
                .filter(|e| matches!(e, Effect::Copy { .. }))
                .cloned(),
        );
        match r {
            Ok(Step::Helped) => assert!(!wrote, "call {calls} wrote before the breaks ended"),
            Ok(Step::Done) => {
                assert!(wrote, "the last call writes");
                break;
            }
            Err(e) => panic!("call {calls}: {e:?}"),
        }
    }
    assert!(calls > 2, "the breaks were preempted: {calls} calls");
    let (f0, f1) = (
        frame(&sys, c, 0).expect("own"),
        frame(&sys, c, 1).expect("own"),
    );
    let dsts: Vec<u64> = copies
        .iter()
        .map(|e| match e {
            Effect::Copy { dst, .. } => *dst,
            _ => unreachable!(),
        })
        .collect();
    assert_eq!(dsts, [f0, f1], "each page copied once");
    for &b in &spaces {
        assert_eq!(read(&sys, b, VB + PAGE_SIZE - 2, 4).expect("read"), data);
    }
    // The original keeps its pages: page 0's last word is 0, page 1's
    // first is 2.
    assert_eq!(
        read(&sys, ab, VA + PAGE_SIZE - 2, 4).expect("read"),
        [0, 0, 2, 0]
    );
    let mut all = spaces.clone();
    all.push(ab);
    sys.check_all(&all, &[a, c]);
}

#[test]
fn a_job_short_of_memory_fails_no_memory_with_nothing_changed() {
    // The clone's job holds 2 pages: the two pages' copies need two
    // frames and an index node's slab page.
    let sys = Sys::new(64, 2);
    let (rmo, r) = backed(&sys, 2, false);
    let (cs, c) = sys.clone_of(rmo, J2, 0, 2).expect("clone");
    let (sp, b) = sys.space(J1);
    map(&sys, cs, sp, VB, 0, 2, RW).expect("map");
    let free = sys.free(J2);
    assert_eq!(free, 2);
    let (rf0, rf1) = (frame(&sys, r, 0).expect("0"), frame(&sys, r, 1).expect("1"));
    sys.take_effects();
    let at = VB + PAGE_SIZE - 2;
    assert_eq!(write(&sys, b, at, &[9; 4], None), Err(Status::NoMemory));
    // Nothing changed: the job's pages, the clone's index, the octets, and
    // no copy or write was made.
    assert_eq!(sys.free(J2), free);
    assert_eq!(sys.charged(J2), Default::default());
    assert!(entry(&sys, c, 0).is_absent() && entry(&sys, c, 1).is_absent());
    assert_eq!(octets(&sys, rf0 + PAGE_SIZE - 2, 2), [0, 0]);
    assert_eq!(octets(&sys, rf1, 2), [2, 0]);
    assert!(
        !sys.take_effects()
            .iter()
            .any(|e| matches!(e, Effect::WriteOctets { .. } | Effect::Copy { .. })),
    );
    // One page fits: a frame and the node's slab page.
    write(&sys, b, VB, &[9], None).expect("write");
    assert_eq!(sys.free(J2), 0);
    sys.check_all(&[b], &[r, c]);
}

#[test]
fn a_refusal_on_the_second_page_leaves_the_first_unwritten() {
    let sys = Sys::new(64, 64);
    let (sp, b) = sys.space(J1);
    let (mo, o) = sys.anonymous(2, J1);
    map(&sys, mo, sp, VA, 0, 1, RW).expect("map");
    map(&sys, mo, sp, VA + PAGE_SIZE, 1, 1, R).expect("map");
    sys.write_word(b, VA + PAGE_SIZE - 8, 0);
    // Page 1 is mapped read-only: the write fails before page 0's octets.
    assert_eq!(sys.read_word(b, VA + PAGE_SIZE), 0);
    let f0 = frame(&sys, o, 0).expect("0");
    sys.take_effects();
    assert_eq!(
        write(&sys, b, VA + PAGE_SIZE - 2, &[1, 2, 3, 4], None),
        Err(Status::MissingRight)
    );
    assert_eq!(octets(&sys, f0 + PAGE_SIZE - 2, 2), [0, 0]);
    assert!(sys.take_effects().is_empty());
    sys.check_all(&[b], &[o]);
}

#[test]
fn the_narrow_write_right_allows_only_a_private_clone_of_code() {
    let sys = Sys::new(64, 64);
    // An immutable pager-backed object, the program's image, and its
    // read-through clone, mapped executable without write.
    let (rmo, r) = backed(&sys, 1, true);
    let (cs, c) = sys.clone_of(rmo, J2, 0, 1).expect("clone");
    let (sp, b) = sys.space(J1);
    map(&sys, cs, sp, VA, 0, 1, RX).expect("map");
    assert_eq!(sys.read_word(b, VA), 1);
    let rf = frame(&sys, r, 0).expect("resident");
    let cap = sys.cap(cs);
    // Without the clone's capability, or with a read-only one, or with
    // another object's, it's refused.
    assert_eq!(write(&sys, b, VA, &[0xd4], None), Err(Status::MissingRight));
    let ro = sys.cap(sys.mint(cs, Rights::READ));
    assert_eq!(
        write(&sys, b, VA, &[0xd4], Some(&ro)),
        Err(Status::MissingRight)
    );
    let (other, _) = sys.anonymous(1, J2);
    assert_eq!(
        write(&sys, b, VA, &[0xd4], Some(&sys.cap(other))),
        Err(Status::MissingRight)
    );
    // The root itself, mapped executable, is immutable: never written.
    map(&sys, rmo, sp, VB, 0, 1, RX).expect("map");
    assert_eq!(
        write(&sys, b, VB, &[0xd4], Some(&sys.cap(rmo))),
        Err(Status::MissingRight)
    );
    assert_eq!(PhysWords::read(&sys, rf), 1);
    // With the clone's own capability and its write right: the clone's
    // job pays for the copy, and the octets are made coherent.
    sys.take_effects();
    write(&sys, b, VA, &[0xd4], Some(&cap)).expect("write");
    let own = match entry(&sys, c, 0) {
        Entry::Resident { frame, .. } => frame,
        e => panic!("not the clone's own: {e:?}"),
    };
    assert!(sys.take_effects().ends_with(&[
        Effect::WriteOctets { pa: own, len: 1 },
        Effect::SyncRange { pa: own, len: 1 }
    ]));
    assert_eq!(PhysWords::read(&sys, rf), 1, "the image is untouched");
    assert_eq!(read(&sys, b, VA, 1).expect("read"), [0xd4]);
    sys.check_all(&[b], &[r, c]);
}

#[test]
fn a_mutable_root_or_a_data_mapping_has_no_exception() {
    let sys = Sys::new(64, 64);
    // A read-through clone of a mutable pager-backed object, executable.
    let (rmo, _r) = backed(&sys, 1, false);
    let (cs, _c) = sys.clone_of(rmo, J2, 0, 1).expect("clone");
    let (sp, b) = sys.space(J1);
    map(&sys, cs, sp, VA, 0, 1, RX).expect("map");
    assert_eq!(
        write(&sys, b, VA, &[1], Some(&sys.cap(cs))),
        Err(Status::MissingRight)
    );
    // A read-only data mapping, even with its object's write capability.
    let (mo, _o) = sys.anonymous(1, J1);
    map(&sys, mo, sp, VB, 0, 1, R).expect("map");
    sys.read_word(b, VB);
    assert_eq!(
        write(&sys, b, VB, &[1], Some(&sys.cap(mo))),
        Err(Status::MissingRight)
    );
    // Reads need no right of the mapping's beyond its being there.
    assert_eq!(read(&sys, b, VA, 1).expect("read"), [1]);
}

#[test]
fn a_read_helps_an_op_over_its_page_one_unit_a_call() {
    let sys = Sys::new(64, 64);
    let (mo, o, b) = filled(&sys, 4, J1);
    // A decommit of pages 2 and 3, stopped after its first unit.
    let cap = sys.cap(mo);
    assert!(kvm::clone::decommit(&mut sys.clone(), &cap, 2, 2, &mut every()).is_err());
    assert!(kvm::range::busy(&sys, o));
    // Page 0 is outside its range: a read doesn't help.
    assert_eq!(
        read_with(&sys, b, VA, 1, &mut every()).expect("read"),
        (vec![1], 1)
    );
    assert!(kvm::range::busy(&sys, o));
    // Page 2 is inside: each call helps one unit, and copies nothing, until
    // the decommit ends, and the page is gone.
    assert!(matches!(
        debug::read(
            &mut sys.clone(),
            b,
            VA + 2 * PAGE_SIZE,
            &mut [0; 1],
            &mut every()
        ),
        Ok(Step::Helped)
    ));
    let mut calls = 1;
    let r = loop {
        let mut out = [0xee; 1];
        match debug::read(
            &mut sys.clone(),
            b,
            VA + 2 * PAGE_SIZE,
            &mut out,
            &mut every(),
        ) {
            Ok(Step::Helped) => {
                assert_eq!(out, [0xee], "a help copies nothing");
                calls += 1;
            }
            r => break r,
        }
    };
    assert!(calls > 1);
    assert_eq!(r, Err(Status::NotResident));
    assert!(!kvm::range::busy(&sys, o));
    sys.check_all(&[b], &[o]);
}

#[test]
fn a_write_helps_any_op_on_its_object_first() {
    let sys = Sys::new(64, 64);
    let (mo, o, b) = filled(&sys, 4, J1);
    let cap = sys.cap(mo);
    assert!(kvm::clone::decommit(&mut sys.clone(), &cap, 2, 2, &mut every()).is_err());
    // Page 0 is outside the decommit's range, but a write helps it first,
    // as a copy-on-write break would.
    let calls = write_with(&sys, b, VA + 1, &[0x55], None, &mut every()).expect("write");
    assert!(calls > 1, "{calls} calls");
    assert!(!kvm::range::busy(&sys, o));
    assert_eq!(sys.read_word(b, VA), 0x5501);
    sys.check_all(&[b], &[o]);
}

#[test]
fn a_destroyed_or_busy_object_is_refused() {
    let sys = Sys::new(64, 64);
    let (_mo, o, b) = filled(&sys, 1, J1);
    let mut r = object::read(&sys, o).expect("o");
    r.flags.being_made = true;
    object::write(&mut sys.clone(), o, &r);
    assert_eq!(read(&sys, b, VA, 1), Err(Status::Busy));
    r.flags.being_made = false;
    r.flags.destroyed = true;
    object::write(&mut sys.clone(), o, &r);
    assert_eq!(write(&sys, b, VA, &[1], None), Err(Status::ObjectDestroyed));
}

#[test]
fn a_two_page_write_short_on_its_second_page_changes_neither() {
    // Two read-through clones of one root: c1 of J1, which has memory, and
    // c2 of J2, which has none. The write's first page is c1's, a
    // copy-on-write break J1 could pay for; its second is c2's.
    let sys = Sys::new(64, 0);
    let (rmo, r) = backed(&sys, 2, false);
    let (c1s, c1) = sys.clone_of(rmo, J1, 0, 1).expect("clone");
    let (c2s, c2) = sys.clone_of(rmo, J2, 1, 1).expect("clone");
    let (sp, b) = sys.space(J1);
    map(&sys, c1s, sp, VB, 0, 1, RW).expect("map");
    map(&sys, c2s, sp, VB + PAGE_SIZE, 0, 1, RW).expect("map");
    let (rf0, rf1) = (frame(&sys, r, 0).expect("0"), frame(&sys, r, 1).expect("1"));
    let (free1, free2) = (sys.free(J1), sys.free(J2));
    let (ch1, ch2) = (sys.charged(J1), sys.charged(J2));
    sys.take_effects();
    let at = VB + PAGE_SIZE - 2;
    assert_eq!(write(&sys, b, at, &[9; 4], None), Err(Status::NoMemory));
    // The second page not resident: the same, nothing changed.
    let (pc, _p, _ep) = sys.pager(1, J1, 500, false, 7);
    let pmo = sys.slot();
    kcap::ops::derive_memory_object(&mut sys.clone(), pc, pmo, Rights::ALL).expect("derive");
    let (c3s, c3) = sys.clone_of(pmo, J1, 0, 1).expect("clone");
    map(&sys, c3s, sp, VA + PAGE_SIZE, 0, 1, RW).expect("map");
    map(&sys, c1s, sp, VA, 0, 1, RW).expect("map");
    assert_eq!(
        write(&sys, b, VA + PAGE_SIZE - 2, &[9; 4], None),
        Err(Status::NotResident)
    );
    assert_eq!((sys.free(J1), sys.free(J2)), (free1, free2));
    assert_eq!((sys.charged(J1), sys.charged(J2)), (ch1, ch2));
    for c in [c1, c2, c3] {
        assert!(entry(&sys, c, 0).is_absent());
    }
    assert_eq!(octets(&sys, rf0 + PAGE_SIZE - 2, 2), [0, 0]);
    assert_eq!(octets(&sys, rf1, 2), [2, 0]);
    assert!(
        !sys.take_effects()
            .iter()
            .any(|e| matches!(e, Effect::WriteOctets { .. } | Effect::Copy { .. })),
    );
    sys.check_all(&[b], &[r, c1, c2, c3]);
}
