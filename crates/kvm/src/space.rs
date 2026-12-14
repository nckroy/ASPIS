// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! An address space's C15 state: its job, and its tree of mapping records
//! (ADR 0057, rule 3; ADR 0048, rules 1 and 5; kernel specification,
//! "Address-space layout", "Memory objects and mappings").
//!
//! An address space is 8 KiB: its level-0 table, then a 4 KiB kernel
//! record ([`kcap::cap::RECORD_OFFSET`]), whose header holds the ASID word
//! (C10), then:
//!
//! | Header word | Field |
//! |---|---|
//! | 1 | Its job, which pays for its page tables and mapping records |
//! | 2 | The root of its tree of mapping records; [`RETIRED`] once its drain has dropped it from every core and is freeing its tables |
//! | 3 | The address of its executable mapping of the kernel interface library's code, 0 for none ([`library`]; C17a). No C16 operation walks a job's address spaces, so this word, spare until C17a, was free (kernel specification K07) |
//!
//! **The tree.** Each address space keeps its mapping records in an
//! intrusive red-black tree ([`ksched::tree`]) keyed by address, so a
//! lookup, an insert and a removal are logarithmic (ADR 0052, rule 2;
//! kernel specification K25). Mappings never overlap, so the keys are
//! distinct. The kernel finds user memory through this tree, never through
//! the page tables: Map is lazy, so whether a page is mapped is the
//! record's to say, and whether it is resident is its memory object's
//! (kernel specification, "Access to user memory").
//!
//! **The library's word.** The kernel's call check reads header word 3 to
//! learn where the space maps the kernel interface library's code (ADR
//! 0059, rule 3; kernel specification, "The kernel interface library"). An
//! executable map of the library's exact code range sets it, at most once
//! ([`crate::mapping::map`]); Unmap refuses that range, and nothing moves
//! it. Only the drain clears it.
//!
//! **Destruction.** The last capability to an address space becomes a
//! zombie that drains before it clears its slots ([`drain_step`]): first
//! the library's word is cleared, before any record is freed, so no other
//! executable object can be mapped at its range while the word still names
//! it; then its mapping records, each copy's descendants revoked before the copy is
//! deleted, as Unmap does (kernel specification K42), one `kcap` unit a
//! step; then, with every entry cleared, the space is dropped from every
//! core and its ASID released; then its tables, leaf-first, one a step,
//! back to its job.

use kcap::SlotRef;
use kmem::desc::Half;
use kmem::table::Tables;
use ksched::NIL;
use ksched::tree::{self, Links, TreeStore};

use crate::job::Use;
use crate::mapping::{self, MapRec};
use crate::store::VmStore;
use crate::{Job, Map, PAGE_SIZE, PhysWords};

/// Where the address space's record starts: past its level-0 table.
pub const RECORD: u64 = kcap::cap::RECORD_OFFSET;
const W_JOB: u64 = RECORD + 8;
const W_TREE: u64 = RECORD + 16;
const W_LIBRARY: u64 = RECORD + 24;

/// The tree word of an address space whose drain has retired it: no
/// mapping record is left, it is active on no core, and its tables are
/// being freed. A record's address is 128-aligned, so it is never 1.
pub const RETIRED: u64 = 1;

/// Records the job of the address space at `space`, when it is made: its
/// untyped memory's job (C16).
pub fn init<M: PhysWords>(mem: &mut M, space: u64, job: Job) {
    mem.write(space + W_JOB, job.0);
    mem.write(space + W_TREE, 0);
    mem.write(space + W_LIBRARY, 0);
}

/// The address at which `space` maps the kernel interface library's code
/// executable, 0 for none (module docs). A library map at address 0 is
/// refused, so 0 is never a mapping.
pub fn library<M: PhysWords>(mem: &M, space: u64) -> u64 {
    mem.read(space + W_LIBRARY)
}

/// Records `va` as `space`'s library code mapping, or 0 for none.
pub fn set_library<M: PhysWords>(mem: &mut M, space: u64, va: u64) {
    mem.write(space + W_LIBRARY, va);
}

/// The job that pays for `space`'s tables and mapping records.
pub fn job<M: PhysWords>(mem: &M, space: u64) -> Job {
    Job(mem.read(space + W_JOB))
}

/// The tree's root word: 0 for an empty tree, [`RETIRED`], or a record.
pub fn root_word<M: PhysWords>(mem: &M, space: u64) -> u64 {
    mem.read(space + W_TREE)
}

/// The space's tables, through `kmem`.
pub fn tables<S: VmStore>(t: &S::Tables, space: u64) -> Tables<'_, S::Tables> {
    Tables::new(t, space, Half::User)
}

fn links_at<M: PhysWords>(mem: &M, n: u64) -> Links {
    let p = mem.read(n + mapping::TREE + 16);
    Links {
        left: mem.read(n + mapping::TREE),
        right: mem.read(n + mapping::TREE + 8),
        parent: p & !1,
        red: p & 1 != 0,
    }
}

/// The tree of one space's records, as [`ksched::tree`] changes it. The
/// parent link keeps the color in its bit 0: records are 128-aligned.
struct Tree<'a, M: PhysWords>(&'a mut M);

impl<M: PhysWords> TreeStore for Tree<'_, M> {
    type Key = u64;

    fn key(&self, n: u64) -> u64 {
        self.0.read(n + mapping::VA)
    }

    fn links(&self, n: u64) -> Links {
        links_at(self.0, n)
    }

    fn set_links(&mut self, n: u64, l: Links) {
        self.0.write(n + mapping::TREE, l.left);
        self.0.write(n + mapping::TREE + 8, l.right);
        self.0
            .write(n + mapping::TREE + 16, l.parent | l.red as u64);
    }
}

/// The same tree, for the walks that only read it.
struct View<'a, M: PhysWords>(&'a M);

impl<M: PhysWords> TreeStore for View<'_, M> {
    type Key = u64;

    fn key(&self, n: u64) -> u64 {
        self.0.read(n + mapping::VA)
    }

    fn links(&self, n: u64) -> Links {
        links_at(self.0, n)
    }

    fn set_links(&mut self, _n: u64, _l: Links) {
        // Only `tree::first`, `tree::next` and `tree::check` use this view,
        // and they never change a link.
    }
}

/// The root of `space`'s tree, or [`NIL`] when it has none or is retired.
fn root<M: PhysWords>(mem: &M, space: u64) -> u64 {
    match root_word(mem, space) {
        RETIRED => NIL,
        r => r,
    }
}

/// Puts the record `m`, whose address is set, into `space`'s tree.
pub fn insert<M: PhysWords>(mem: &mut M, space: u64, m: Map) {
    let mut r = root(mem, space);
    tree::insert(&mut Tree(mem), &mut r, m.0);
    mem.write(space + W_TREE, r);
}

/// Takes the record `m` out of `space`'s tree.
pub fn remove<M: PhysWords>(mem: &mut M, space: u64, m: Map) {
    let mut r = root(mem, space);
    tree::remove(&mut Tree(mem), &mut r, m.0);
    mem.write(space + W_TREE, r);
}

/// The record with the greatest address at or below `va`, live or not.
pub fn floor<M: PhysWords>(mem: &M, space: u64, va: u64) -> Option<Map> {
    let mut n = root(mem, space);
    let mut best = None;
    while n != NIL {
        if mem.read(n + mapping::VA) <= va {
            best = Some(Map(n));
            n = mem.read(n + mapping::TREE + 8);
        } else {
            n = mem.read(n + mapping::TREE);
        }
    }
    best
}

/// The record with the least address at or above `va`, live or not.
pub fn ceiling<M: PhysWords>(mem: &M, space: u64, va: u64) -> Option<Map> {
    let mut n = root(mem, space);
    let mut best = None;
    while n != NIL {
        if mem.read(n + mapping::VA) >= va {
            best = Some(Map(n));
            n = mem.read(n + mapping::TREE);
        } else {
            n = mem.read(n + mapping::TREE + 8);
        }
    }
    best
}

/// The record whose range holds `va`, live or not.
pub fn containing<M: PhysWords>(mem: &M, space: u64, va: u64) -> Option<(Map, MapRec)> {
    let m = floor(mem, space, va)?;
    let r = mapping::read(mem, m);
    (va < r.end()).then_some((m, r))
}

/// The live record whose range holds `va`: the one the kernel's every
/// access to user memory starts from (kernel specification, "Access to
/// user memory").
pub fn find<M: PhysWords>(mem: &M, space: u64, va: u64) -> Option<(Map, MapRec)> {
    containing(mem, space, va).filter(|(_, r)| !r.flags.dying)
}

/// The space's first record, in address order.
pub fn first<M: PhysWords>(mem: &M, space: u64) -> Option<Map> {
    let n = tree::first(&View(mem), root(mem, space));
    (n != NIL).then_some(Map(n))
}

/// The record after `m` in address order.
pub fn next<M: PhysWords>(mem: &M, m: Map) -> Option<Map> {
    let n = tree::next(&View(mem), m.0);
    (n != NIL).then_some(Map(n))
}

/// Checks the tree's shape and order, for [`crate::check`]: the records it
/// holds, or why it is broken.
pub fn check_tree<M: PhysWords>(mem: &M, space: u64, limit: usize) -> Result<usize, tree::Broken> {
    tree::check(&View(mem), root(mem, space), limit)
}

/// One step of an address space's drain (module docs): the library's word
/// cleared, one `kcap` unit on its first mapping record, the retirement, or
/// one table freed. Returns true when nothing is left to drain.
pub fn drain_step<S: VmStore>(s: &mut S, space: u64) -> bool {
    // First, before any record is freed (C17a; ADR 0059, rule 3).
    if library(s, space) != 0 {
        set_library(s, space, 0);
        return false;
    }
    match root_word(s, space) {
        RETIRED => {
            let t = s.tables();
            let freed = tables::<S>(&t, space).teardown_step();
            match freed {
                Some(f) => {
                    // Every entry was cleared, with its frame still held,
                    // before the space was retired (kernel specification,
                    // "Cross-core signals and TLB maintenance").
                    debug_assert_eq!(f.leaves, 0, "a table freed with leaves");
                    let job = job(s, space);
                    s.give_page(job, Use::Table, f.table);
                    false
                }
                None => true,
            }
        }
        0 => {
            s.retire_space(space);
            s.write(space + W_TREE, RETIRED);
            false
        }
        _ => {
            if let Some(m) = first(s, space) {
                mapping::step_record(s, space, m);
            }
            false
        }
    }
}

/// The page of an address: its first byte.
pub const fn page_of(va: u64) -> u64 {
    va & !(PAGE_SIZE - 1)
}

/// The slot of the record `m`: its first 32 bytes.
pub const fn slot_of(m: Map) -> SlotRef {
    SlotRef(m.0)
}
