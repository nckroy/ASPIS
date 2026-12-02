// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! CPU shares carved from the parent's (ADR 0058, rule 8; K13).

mod common;

use common::{ROOT, World};
use kcap::SlotRef;
use kjob::op::Want;
use kjob::{Error, share};
use ksched::share::{Share, Used};

#[test]
fn a_childs_share_counts_in_its_parents_as_a_context_does() {
    let w = World::new();
    let mut m = w.clone();
    let a = w.root_child(100);
    let b = w.root_child(100);
    share::set(&mut m, a, 0, 1, 2).expect("half a core");
    share::set(&mut m, b, 0, 1, 3).expect("a third");
    assert_eq!(
        share::set(&mut m, b, 0, 2, 3),
        Err(Error::AtLimit),
        "past the whole core"
    );
    share::set(&mut m, b, 0, 1, 2).expect("exactly the rest");
    // A context of A within its share, and one past it.
    share::admit(&mut m, a, 0, 1000, 4000).expect("a quarter");
    assert_eq!(share::admit(&mut m, a, 0, 1000, 3000), Err(Error::AtLimit));
    // A share can't shrink below what its contexts use.
    assert_eq!(share::set(&mut m, a, 0, 1, 5), Err(Error::AtLimit));
    share::set(&mut m, a, 0, 1, 4).expect("exactly its use");
    assert_eq!(share::set(&mut m, ROOT, 0, 1, 2), Err(Error::Invalid));
    assert_eq!(share::set(&mut m, a, 8, 1, 2), Err(Error::Invalid));
    // Other cores are untouched.
    assert_eq!(share::used(&w, ROOT, 1), Ok(Used::EMPTY));
}

#[test]
fn ending_a_job_releases_its_shares() {
    let w = World::new();
    let mut m = w.clone();
    let a = w.root_child(100);
    for c in 0..kjob::CORES {
        share::set(&mut m, a, c, 1, 1).expect("a whole core");
    }
    let b = w.root_child(100);
    assert_eq!(share::set(&mut m, b, 3, 1, 1000), Err(Error::AtLimit));
    w.run(a, Want::End, 100).expect("end");
    share::set(&mut m, b, 3, 1, 1).expect("the core is free again");
    for c in 0..kjob::CORES {
        assert_eq!(
            share::share(&w, a, c),
            Share::new(0, 0),
            "A's share of core {c}"
        );
        let want = if c == 3 {
            Used::EMPTY.admit(Share::new(1, 1), 1, 1).expect("B's core")
        } else {
            Used::EMPTY
        };
        assert_eq!(
            share::used(&w, ROOT, c),
            Ok(want),
            "the root's sum of core {c}"
        );
    }
}

#[test]
fn an_ancestors_end_releases_each_share_from_its_own_parent() {
    // A, a child of the root, and B, A's child, each hold a share of core
    // 2: B's counts in A's sum, A's in the root's. A's end releases both,
    // B's from A and A's from the root, and the root's sum is empty again.
    let w = World::new();
    let mut m = w.clone();
    let a = w.root_child(1000);
    let server = SlotRef(w.0.borrow().server);
    let b = w.child_from(a, server, 100).expect("B");
    share::set(&mut m, a, 2, 1, 2).expect("half a core");
    share::set(&mut m, b, 2, 1, 4).expect("a quarter, from A's half");
    let one = |b, p| Used::EMPTY.admit(Share::new(1, 1), b, p).expect("a sum");
    assert_eq!(share::used(&w, a, 2), Ok(one(1, 4)));
    assert_eq!(share::used(&w, ROOT, 2), Ok(one(1, 2)));
    w.run(a, Want::End, 1_000).expect("end");
    for j in [a, b] {
        assert_eq!(share::share(&w, j, 2), Share::new(0, 0));
    }
    for c in 0..kjob::CORES {
        assert_eq!(
            share::used(&w, ROOT, c),
            Ok(Used::EMPTY),
            "the root's sum of core {c}"
        );
    }
    w.check();
}
