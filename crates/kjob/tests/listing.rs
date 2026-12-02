// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Listing a job's threads and children by path and cursor (ADR 0058, rule
//! 9; K41).

mod common;

use common::World;
use kjob::piece::Source;
use kjob::{Error, list, tree};

#[test]
fn cursors_survive_removals() {
    let w = World::new();
    let a = w.root_child(1000);
    let ut = w.piece(a, Source::Lend, 16).expect("a piece");
    let ts: Vec<u64> = (0..5).map(|_| w.thread(a, ut).expect("a thread")).collect();
    let mut seen = vec![];
    let next = list::threads(&w, a, 0, 2, |t, j| seen.push((t, j)));
    assert_eq!(seen, vec![(ts[0], 1), (ts[1], 2)]);
    assert_eq!(next, 3);
    // Threads 3 and 4 go; the cursor still names the next one.
    let slots: Vec<_> = {
        let b = w.0.borrow();
        [ts[2], ts[3]].iter().map(|t| b.threads[t]).collect()
    };
    for s in slots {
        w.delete(s);
    }
    seen.clear();
    let next = list::threads(&w, a, next, 2, |t, j| seen.push((t, j)));
    assert_eq!(seen, vec![(ts[4], 5)]);
    assert_eq!(next, 0);
    w.check();
}

/// kjob lists each child's description; the kernel's JOB_LIST_CHILDREN
/// also places a capability to each child job (kernel specification, K41).
#[test]
fn a_path_names_a_grandchild_and_lists_its_children() {
    let w = World::new();
    let a = w.root_child(1000);
    let ut = w.piece(a, Source::Lend, 16).expect("a piece");
    let b1 = w.child_from(a, ut, 10).expect("B1");
    let b2 = w.child_from(a, ut, 20).expect("B2");
    let ub = w.piece(b2, Source::Lend, 14).expect("a piece of B2");
    let c = w.child_from(b2, ub, 5).expect("C");
    assert_eq!(tree::resolve(&w, a, [2, 1]), Ok(c));
    assert_eq!(tree::resolve(&w, a, []), Ok(a));
    assert_eq!(tree::resolve(&w, a, [3]), Err(Error::Invalid));
    let mut kids = vec![];
    assert_eq!(
        list::children(&w, a, 0, 10, |k| kids.push((
            k.job,
            k.join,
            k.accounts.limit
        ))),
        0
    );
    assert_eq!(kids, vec![(b1, 1, 10), (b2, 2, 20)]);
    w.check();
}
