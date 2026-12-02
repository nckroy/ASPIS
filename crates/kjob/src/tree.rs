// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The trees a job keeps, and the relations between jobs (kernel
//! specification, "Job capabilities", K41, K62).
//!
//! Each job keeps three red-black trees of `ksched::tree` (ADR 0052, rule
//! 2: logarithmic insert and remove, never amortized):
//!
//! - **Its children**, keyed by join number, a count that only grows, so a
//!   listing's cursor survives removals. The tree is augmented: each node
//!   keeps the largest limit in its subtree, so the largest limit among a
//!   job's children is O(1) at the root ([`max_child_limit`]), and a set
//!   limit keeps every child's limit at most its parent's (ADR 0058, rule
//!   4).
//! - **Its threads**, keyed by join number, as children are.
//! - **Its pieces**, keyed by base address, so the piece holding an address
//!   is found in O(log n) ([`floor`]). A node is the piece binding's slot:
//!   one of the record's inline slots 2 to 9, whose links live in the
//!   record's inline area, or the first 32 bytes of a 128-byte piece
//!   record, whose links follow the slot.
//!
//! Every relation walks up at most [`crate::MAX_DEPTH`] parents, so each is
//! constant work.

use kcap::SlotRef;
use kcap::cap::{Cap, JOB_PIECE_SLOT};
use kcap::slot::{self, Mem};
use ksched::tree::{self as rb, Links, TreeStore};

use crate::object::{self, *};
use crate::{Error, Job, MAX_DEPTH, NIL};

/// Which tree.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Which {
    /// A job's children: nodes are job records.
    Children,
    /// A job's threads: nodes are threads.
    Threads,
    /// The pieces of the job named: nodes are binding slots.
    Pieces(Job),
}

/// The first inline piece slot's offset, and their end.
const INLINE_FIRST: u64 = JOB_PIECE_SLOT * 32;
const INLINE_END: u64 = kcap::cap::JOB_SLOTS * 32;

/// Where a piece node's links are; its flags word follows them.
pub fn piece_links(job: Job, node: u64) -> u64 {
    if node >= job.0 + INLINE_FIRST && node < job.0 + INLINE_END {
        job.0 + INLINE_META + (node - job.0 - INLINE_FIRST) / 32 * 40
    } else {
        node + 32
    }
}

/// Where a node's links are.
fn links_at(w: Which, n: u64) -> u64 {
    match w {
        Which::Children => n + CHILD_LINKS,
        Which::Threads => n + THREAD_LINKS,
        Which::Pieces(j) => piece_links(j, n),
    }
}

/// A node's links.
pub fn links<M: Mem>(m: &M, w: Which, n: u64) -> Links {
    let a = links_at(w, n);
    Links {
        left: m.read_word(a),
        right: m.read_word(a + 8),
        parent: m.read_word(a + 16),
        red: m.read_word(a + 24) != 0,
    }
}

fn set_links<M: Mem>(m: &mut M, w: Which, n: u64, l: Links) {
    let a = links_at(w, n);
    m.write_word(a, l.left);
    m.write_word(a + 8, l.right);
    m.write_word(a + 16, l.parent);
    m.write_word(a + 24, l.red as u64);
}

/// A node's key.
pub fn key<M: Mem>(m: &M, w: Which, n: u64) -> u64 {
    match w {
        Which::Children => m.read_word(n + JOIN),
        Which::Threads => m.read_word(n + THREAD_JOIN),
        Which::Pieces(_) => match slot::cap(m, SlotRef(n)) {
            Cap::Untyped { base, .. } => base,
            _ => 0,
        },
    }
}

/// The word that holds the root of `job`'s tree `w`.
fn root_off(w: Which) -> u64 {
    match w {
        Which::Children => CHILDREN,
        Which::Threads => THREADS,
        Which::Pieces(_) => PIECES,
    }
}

/// The root of `job`'s tree `w`.
pub fn root<M: Mem>(m: &M, job: Job, w: Which) -> u64 {
    object::get(m, job, root_off(w))
}

/// `ksched::tree`'s view of one of the trees.
struct Nodes<'a, M> {
    m: &'a mut M,
    w: Which,
}

impl<M: Mem> TreeStore for Nodes<'_, M> {
    type Key = u64;
    const AUGMENTED: bool = true;

    fn key(&self, n: u64) -> u64 {
        key(self.m, self.w, n)
    }

    fn links(&self, n: u64) -> Links {
        links(self.m, self.w, n)
    }

    fn set_links(&mut self, n: u64, l: Links) {
        set_links(self.m, self.w, n, l)
    }

    fn update(&mut self, n: u64) {
        if self.w == Which::Children {
            update_max(self.m, n);
        }
    }
}

/// The largest limit in the subtree of the child tree rooted at node `n`.
fn max_at<M: Mem>(m: &M, n: u64) -> u64 {
    if n == NIL {
        0
    } else {
        m.read_word(n + MAX_LIMIT)
    }
}

/// Recomputes node `n`'s largest limit from its own and its children's.
fn update_max<M: Mem>(m: &mut M, n: u64) {
    let l = links(m, Which::Children, n);
    let v = m
        .read_word(n + LIMIT)
        .max(max_at(m, l.left))
        .max(max_at(m, l.right));
    m.write_word(n + MAX_LIMIT, v);
}

/// Inserts node `n` into `job`'s tree `w`. O(log n).
pub fn insert<M: Mem>(m: &mut M, job: Job, w: Which, n: u64) {
    let mut r = root(m, job, w);
    rb::insert(&mut Nodes { m, w }, &mut r, n);
    object::set(m, job, root_off(w), r);
}

/// Removes node `n` from `job`'s tree `w`. O(log n).
pub fn remove<M: Mem>(m: &mut M, job: Job, w: Which, n: u64) {
    let mut r = root(m, job, w);
    rb::remove(&mut Nodes { m, w }, &mut r, n);
    object::set(m, job, root_off(w), r);
}

/// Recomputes the largest limits from child node `n` up to its tree's
/// root, after `n`'s limit changed. O(log n).
pub fn limit_changed<M: Mem>(m: &mut M, mut n: u64) {
    while n != NIL {
        update_max(m, n);
        n = links(m, Which::Children, n).parent;
    }
}

/// The largest limit among `job`'s children, 0 if it has none. O(1).
pub fn max_child_limit<M: Mem>(m: &M, job: Job) -> u64 {
    max_at(m, root(m, job, Which::Children))
}

fn leftmost<M: Mem>(m: &M, w: Which, mut n: u64) -> u64 {
    loop {
        let l = links(m, w, n).left;
        if l == NIL {
            return n;
        }
        n = l;
    }
}

/// The node of `job`'s tree `w` with the smallest key, or [`NIL`].
pub fn first<M: Mem>(m: &M, job: Job, w: Which) -> u64 {
    let r = root(m, job, w);
    if r == NIL { NIL } else { leftmost(m, w, r) }
}

/// The node after `n` in key order, or [`NIL`].
pub fn next<M: Mem>(m: &M, w: Which, n: u64) -> u64 {
    let l = links(m, w, n);
    if l.right != NIL {
        return leftmost(m, w, l.right);
    }
    let mut c = n;
    let mut p = l.parent;
    while p != NIL && links(m, w, p).right == c {
        c = p;
        p = links(m, w, p).parent;
    }
    p
}

/// The node of `job`'s tree `w` with the smallest key at least `k`, or
/// [`NIL`]. O(log n).
pub fn lower_bound<M: Mem>(m: &M, job: Job, w: Which, k: u64) -> u64 {
    let mut n = root(m, job, w);
    let mut best = NIL;
    while n != NIL {
        let l = links(m, w, n);
        if key(m, w, n) >= k {
            best = n;
            n = l.left;
        } else {
            n = l.right;
        }
    }
    best
}

/// The node of `job`'s tree `w` with the largest key at most `k`, or
/// [`NIL`]. O(log n).
pub fn floor<M: Mem>(m: &M, job: Job, w: Which, k: u64) -> u64 {
    let mut n = root(m, job, w);
    let mut best = NIL;
    while n != NIL {
        let l = links(m, w, n);
        if key(m, w, n) <= k {
            best = n;
            n = l.right;
        } else {
            n = l.left;
        }
    }
    best
}

/// The node of `job`'s tree `w` with key `k`, or [`NIL`].
pub fn find<M: Mem>(m: &M, job: Job, w: Which, k: u64) -> u64 {
    let n = lower_bound(m, job, w, k);
    if n != NIL && key(m, w, n) == k {
        n
    } else {
        NIL
    }
}

/// Checks `job`'s tree `w`, and returns its node count: the red-black
/// invariants, and for the child tree each node's largest limit. For tests
/// and the kernel's debug checks: O(n).
pub fn check<M: Mem>(m: &mut M, job: Job, w: Which, limit: usize) -> Result<usize, Error> {
    let r = root(m, job, w);
    let n = rb::check(&Nodes { m, w }, r, limit).map_err(|_| Error::Corrupt)?;
    if w == Which::Children {
        let mut c = first(m, job, w);
        while c != NIL {
            let l = links(m, w, c);
            let want = m
                .read_word(c + LIMIT)
                .max(max_at(m, l.left))
                .max(max_at(m, l.right));
            if m.read_word(c + MAX_LIMIT) != want {
                return Err(Error::Corrupt);
            }
            c = next(m, w, c);
        }
    }
    Ok(n)
}

// Relations.

/// Whether `job` is `ancestor` or descends from it. Every job descends from
/// [`Job::NONE`]. At most [`MAX_DEPTH`] + 1 steps.
pub fn same_or_descendant<M: Mem>(m: &M, job: Job, ancestor: Job) -> bool {
    if ancestor == Job::NONE {
        return true;
    }
    let mut at = job;
    for _ in 0..=MAX_DEPTH {
        if at == ancestor {
            return true;
        }
        if at == Job::NONE {
            return false;
        }
        at = object::parent(m, at);
    }
    false
}

/// Whether `job` or any ancestor is dying or ended: its end, or an
/// ancestor's, has begun.
pub fn dying<M: Mem>(m: &M, job: Job) -> bool {
    any_up(m, job, DYING | ENDED)
}

/// Whether `job` or any ancestor is stopped: whether its threads may run.
pub fn stopped<M: Mem>(m: &M, job: Job) -> bool {
    any_up(m, job, STOPPED)
}

fn any_up<M: Mem>(m: &M, job: Job, bits: u64) -> bool {
    let mut at = job;
    for _ in 0..=MAX_DEPTH {
        if at == Job::NONE {
            return false;
        }
        if object::flags(m, at) & bits != 0 {
            return true;
        }
        at = object::parent(m, at);
    }
    false
}

/// `job`'s child with join number `join`, if it has one. O(log n).
pub fn child<M: Mem>(m: &M, job: Job, join: u64) -> Option<Job> {
    let n = find(m, job, Which::Children, join);
    (n != NIL).then_some(Job(n))
}

/// The descendant of `job` that `path` names: a join number per level, from
/// `job`'s children down; an empty path names `job`. A path through a job
/// that has left the tree, or longer than [`MAX_DEPTH`], is
/// [`Error::Invalid`]. O(depth × log n).
pub fn resolve<M: Mem>(m: &M, job: Job, path: impl IntoIterator<Item = u64>) -> Result<Job, Error> {
    let mut at = job;
    for (i, join) in path.into_iter().enumerate() {
        if i as u64 >= MAX_DEPTH {
            return Err(Error::Invalid);
        }
        at = child(m, at, join).ok_or(Error::Invalid)?;
    }
    Ok(at)
}

/// `job`'s first child by join number, if any.
pub fn first_child<M: Mem>(m: &M, job: Job) -> Option<Job> {
    let n = first(m, job, Which::Children);
    (n != NIL).then_some(Job(n))
}

/// The child after `job` in its parent's child tree, if any.
pub fn next_sibling<M: Mem>(m: &M, job: Job) -> Option<Job> {
    let n = next(m, Which::Children, job.0);
    (n != NIL).then_some(Job(n))
}

/// The job after `at` in a pre-order walk of `top`'s subtree, if any: its
/// first child, or else the next sibling of it or of its nearest ancestor
/// below `top` that has one. O(depth × log n).
pub fn preorder_next<M: Mem>(m: &M, top: Job, at: Job) -> Option<Job> {
    if let Some(c) = first_child(m, at) {
        return Some(c);
    }
    preorder_skip(m, top, at)
}

/// The job after `at`'s subtree in a pre-order walk of `top`'s, if any.
pub fn preorder_skip<M: Mem>(m: &M, top: Job, at: Job) -> Option<Job> {
    let mut x = at;
    for _ in 0..=MAX_DEPTH {
        if x == top || x == Job::NONE {
            return None;
        }
        if let Some(s) = next_sibling(m, x) {
            return Some(s);
        }
        x = object::parent(m, x);
    }
    None
}
