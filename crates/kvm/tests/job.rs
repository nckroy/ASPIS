// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The job seam (kernel specification, "The root job until C16"): pages
//! come zeroed and charged to the job that takes them, go back zeroed and
//! uncharged, and each job's relation to another follows the tree, as
//! C16's jobs will.

mod common;

use common::{Host, J1, J2, J3};
use kvm::job::{self, Class, JobMem, Use};
use kvm::{Job, PAGE_SIZE, PhysWords};

#[test]
fn frames_come_zeroed_and_charged() {
    let mut h = Host::two_jobs(4, 2);
    let f = job::take_frame(&mut h, J1).unwrap();
    assert!(h.page_is_zero(f));
    assert_eq!(h.charged(J1).frames, 1);
    assert_eq!(h.charged(J2).frames, 0);
    h.check();
}

#[test]
fn given_frames_are_zeroed_and_uncharged() {
    let mut h = Host::two_jobs(4, 2);
    let f = job::take_frame(&mut h, J1).unwrap();
    h.write(f + 8, 0xdead);
    job::give_frame(&mut h, J1, f);
    assert_eq!(h.charged(J1).frames, 0);
    assert!(h.page_is_zero(f));
    // It is free again, and comes back zero.
    let g = job::take_frame(&mut h, J1).unwrap();
    assert_eq!(g, f);
    assert_eq!(h.read(g + 8), 0);
    h.check();
}

#[test]
fn charges_are_per_job() {
    let mut h = Host::two_jobs(3, 2);
    let a = h.take_page(J1, Use::Frame).unwrap();
    let b = h.take_page(J2, Use::Table).unwrap();
    let c = h.take_page(J2, Use::Slab).unwrap();
    assert_eq!(h.charged(J1).total(), 1);
    assert_eq!(
        (
            h.charged(J2).tables,
            h.charged(J2).slab_pages,
            h.charged(J2).frames
        ),
        (1, 1, 0)
    );
    // J2 has nothing left, and taking from it never touches J1's pool.
    assert_eq!(h.take_page(J2, Use::Frame), None);
    assert_eq!(h.free(J1), 2);
    h.check();
    h.give_page(J1, Use::Frame, a);
    h.give_page(J2, Use::Table, b);
    h.give_page(J2, Use::Slab, c);
    h.check();
}

#[test]
fn accounting_returns_to_zero() {
    let mut h = Host::two_jobs(8, 8);
    let mut held = Vec::new();
    for i in 0..12u64 {
        let j = if i % 2 == 0 { J1 } else { J2 };
        let u = [Use::Frame, Use::Slab, Use::Table][(i % 3) as usize];
        held.push((j, u, h.take_page(j, u).unwrap()));
    }
    h.check();
    for (j, u, pa) in held.into_iter().rev() {
        h.give_page(j, u, pa);
    }
    for j in [J1, J2] {
        assert_eq!(h.charged(j).total(), 0);
        assert_eq!(h.free(j), 8);
    }
    h.check();
}

#[test]
fn relations_follow_the_job_tree() {
    let mut h = Host::two_jobs(1, 1);
    h.add_job(J3, None, 1);
    assert!(h.same_or_descendant(J1, J1));
    assert!(h.same_or_descendant(J2, J1));
    assert!(!h.same_or_descendant(J1, J2));
    assert!(!h.same_or_descendant(J3, J1) && !h.same_or_descendant(J1, J3));
    // A boot object, of no job, is every job's ancestor.
    for j in [J1, J2, J3] {
        assert!(h.same_or_descendant(j, Job::NONE));
    }
    // A snapshot needs a job that descends from the source's; a buffer an
    // object of the thread's job or an ancestor's.
    assert!(job::may_snapshot(&h, J2, J1));
    assert!(!job::may_snapshot(&h, J1, J2));
    assert!(job::may_register(&h, J2, J1));
    assert!(!job::may_register(&h, J1, J2));
    assert!(job::may_register(&h, J3, Job::NONE));
}

#[test]
fn classes_have_their_sizes() {
    assert_eq!(
        Class::ALL.map(Class::bytes),
        [32, 128, 512],
        "share records, mapping and pending-page records, index nodes"
    );
    for (i, c) in Class::ALL.iter().enumerate() {
        assert_eq!(c.index(), i);
        assert_eq!(Class::from_index(i as u64), Some(*c));
    }
    assert_eq!(Class::from_index(3), None);
    assert_eq!(PAGE_SIZE, 4096);
}
