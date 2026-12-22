// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The invariants of C15's records, checked by the host tests after every
//! step and by the in-QEMU tests after each operation, as `kipc`'s checker
//! is (kernel specification, "Invariants the prototype checks").
//!
//! For an address space ([`space`]):
//!
//! - its tree of mapping records is a red-black tree in address order,
//!   whose records don't overlap and belong to it;
//! - every entry in its tables lies in a record that isn't dead, and maps
//!   the frame that record's object holds for that page, with no more
//!   rights than the record's: never writable and executable, never
//!   executable for device memory (ADR 0048, rule 6), never writable for an
//!   immutable object. So no entry maps a frame that is free or not held by
//!   the entry's object (kernel specification, "Copy-on-write clones");
//! - its library word, if set, names the start of a live, executable
//!   mapping of exactly the kernel interface library's code segment (C17a;
//!   [`crate::mapping`], "The kernel interface library").
//!
//! A clone's entries (ADR 0057, rule 4; K47): an entry of a page the
//! object shares, or reads through from its root, is never writable, and
//! maps the share's frame or the root's resident frame; while a
//! copy-on-write break is in progress, an entry may still map the old
//! frame, read-only, until the break's walk clears it. [`shares`] checks
//! that each share record counts the entries that point at it.
//!
//! For a memory object ([`object`]): its count of resident pages matches
//! its index, and its count of pins its pinned entries; its read-through
//! link is a binding (K78): an anonymous object reads through to a root
//! exactly when its slot 1 holds a read-through copy that names that root,
//! and then it is on the root's list of readers, each of whose members
//! reads through to it; a cut in progress has its root marked destroyed;
//! a clone of a clone that reads through to its source's root keeps its
//! copy at the depth of its source's, beside it, so no chain of clones
//! deepens the derivation tree; and a root whose teardown has begun has no
//! reader. A boot object is a
//! root too, so its readers are checked; it has no index, so nothing else
//! of it is. A clone that has
//! left its root reads none of the root's frames, so [`space`] finds any
//! entry of its that still maps one. And its
//! pending-page records ([`crate::pager`]) are as the protocol keeps them
//! (`specs/Pager.tla`'s `OneRequest` and `NoDangling`): each pending entry
//! names an undecided record of that page, in the queued list exactly when
//! its request is queued, with a carrier among its waiters exactly then;
//! each record's waiters wait on it, as many as it counts; and every
//! record on either list is pending in the index, or decided with waiters
//! left.
//!
//! For a device object ([`device`]; C20a): a mapping's slot holds a DMA
//! binding exactly while its record is filling, live or ending; the records
//! lie in the drivers' I/O addresses and don't overlap; each page a record
//! counts is its object's own and pinned; and behind an SMMU, each is mapped
//! in the device's tables, to the page's frame, never executable and
//! writable only as the record says, with no other entry in the tables. So
//! no device reaches a frame that isn't pinned, or that no mapping gives it.
//!
//! For the word-wait table ([`words`]): each bucket is a red-black tree in
//! key order, whose waiters name it and wait on objects that hash to it
//! (K34).

use kmem::desc;

use crate::index::{self, Entry};
use crate::mapping::{self, Target};
use crate::object::{self, Kind};
use crate::pager::{self, PState};
use crate::store::VmStore;
use crate::{Obj, PAGE_SIZE, Pend, Share, list, range, share, space};

/// The most records or index entries a check visits.
const LIMIT: usize = 1 << 20;

/// What a check found broken.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Broken {
    /// The tree isn't a red-black tree in address order.
    Tree,
    /// Two records overlap, or one belongs to another space.
    Records { at: u64 },
    /// An entry lies in no record that isn't dead.
    Stray { va: u64 },
    /// An entry maps another frame than its object's.
    Frame { va: u64, pa: u64 },
    /// An entry has rights its record or object doesn't allow.
    Rights { va: u64 },
    /// An object's counts don't match its index.
    Counts { obj: u64 },
    /// A pending-page record, or one of its waiters, isn't as the pager
    /// protocol keeps it.
    Pending { rec: u64 },
    /// A share record's count isn't the number of entries that point at it.
    Share { rec: u64 },
    /// [`shares`]' table has no place left: nothing is known broken, and
    /// nothing was checked past there.
    Room,
    /// A bucket of the word-wait table isn't as [`crate::wordwait`] keeps
    /// it.
    Words { bucket: u64 },
    /// A read-through clone's link to its root isn't the binding its slot
    /// 1 holds, or a root's readers aren't its clones (K78).
    Reader { obj: u64 },
    /// An address space's library word names no executable mapping of the
    /// library's code segment (C17a).
    Library { space: u64 },
    /// A device object, and what of it isn't as [`crate::dma`] keeps it
    /// (C20a).
    Device { dev: u64, what: &'static str },
}

/// Checks the device object `d` (module docs).
pub fn device<S: VmStore>(s: &S, d: crate::dma::Dev) -> Result<(), Broken> {
    match crate::dma::broken(s, d) {
        Some(what) => Err(Broken::Device { dev: d.0, what }),
        None => Ok(()),
    }
}

/// Checks every bucket of the word-wait table (module docs). Returns how
/// many threads wait.
pub fn words<S: VmStore>(s: &S) -> Result<usize, Broken> {
    let mut n = 0;
    for i in 0..crate::wordwait::BUCKETS {
        n += crate::wordwait::check_bucket(s, s.word_bucket(i), i, LIMIT)
            .ok_or(Broken::Words { bucket: i })?;
    }
    Ok(n)
}

/// Checks the address space `space` (module docs).
pub fn space<S: VmStore>(s: &S, space: u64) -> Result<(), Broken> {
    space::check_tree(s, space, LIMIT).map_err(|_| Broken::Tree)?;
    let mut prev_end = 0;
    let mut at = space::first(s, space);
    while let Some(m) = at {
        let r = mapping::read(s, m);
        if r.space != space || r.va < prev_end {
            return Err(Broken::Records { at: r.va });
        }
        prev_end = r.end();
        at = space::next(s, m);
    }
    library(s, space)?;
    let t = s.tables();
    let mut broken = None;
    space::tables::<S>(&t, space).for_each_leaf(&mut |va, leaf| {
        if broken.is_none()
            && let Err(e) = entry(s, space, va, leaf)
        {
            broken = Some(e);
        }
    });
    broken.map_or(Ok(()), Err)
}

/// Checks `space`'s library word (module docs).
fn library<S: VmStore>(s: &S, space: u64) -> Result<(), Broken> {
    let va = space::library(s, space);
    if va == 0 {
        return Ok(());
    }
    let broken = Broken::Library { space };
    let (m, r) = space::find(s, space, va).ok_or(broken)?;
    let Some(Target::Object(o)) = mapping::target(s, m) else {
        return Err(broken);
    };
    let code = object::library_code(s, o).ok_or(broken)?;
    if r.va != va || !r.flags.exec || (r.offset, r.pages) != code {
        return Err(broken);
    }
    Ok(())
}

/// Checks one entry of `space`.
fn entry<S: VmStore>(s: &S, space: u64, va: u64, leaf: &desc::Leaf) -> Result<(), Broken> {
    let Some((m, r)) = space::containing(s, space, va).filter(|(_, r)| !r.flags.dead) else {
        return Err(Broken::Stray { va });
    };
    if desc::violates_wx(leaf)
        || (leaf.el0_write && !r.flags.write)
        || (!leaf.uxn && !r.flags.exec)
        || !leaf.pxn
        || leaf.global
    {
        return Err(Broken::Rights { va });
    }
    let page = r.page_at(va);
    let want = match mapping::target(s, m) {
        Some(Target::Device { base, pages }) => {
            if page >= pages || !leaf.uxn || !leaf.device_bit {
                return Err(Broken::Rights { va });
            }
            base + page * PAGE_SIZE
        }
        Some(Target::Object(o)) => {
            let Some(rec) = object::read(s, o) else {
                return Err(Broken::Stray { va });
            };
            if rec.flags.immutable && leaf.el0_write {
                return Err(Broken::Rights { va });
            }
            match rec.flags.kind {
                Kind::Contiguous => rec.param + page * PAGE_SIZE,
                Kind::PagerBacked => match index::lookup(s, &rec.index, page) {
                    Entry::Resident { frame, .. } => frame,
                    _ => return Err(Broken::Frame { va, pa: 0 }),
                },
                Kind::Anonymous => {
                    let (frame, owned) = reads(s, &rec, page).ok_or(Broken::Frame { va, pa: 0 })?;
                    // A copy-on-write break in progress: the old frame,
                    // read-only, until its walk clears the entry.
                    let op = object::op(s, o);
                    let breaking = matches!(range::decode(&op), Some((range::Kind::CowBreak, _)))
                        && op.first == page
                        && op.result[0] == leaf.pa;
                    if breaking && !leaf.el0_write {
                        leaf.pa
                    } else {
                        if leaf.el0_write && !owned {
                            return Err(Broken::Rights { va });
                        }
                        frame
                    }
                }
            }
        }
        None => return Err(Broken::Stray { va }),
    };
    if want == leaf.pa {
        Ok(())
    } else {
        Err(Broken::Frame { va, pa: want })
    }
}

/// The frame an anonymous object `r` reads for page `page`, and whether it
/// owns it: its own page, a shared one, or its root's resident page, while
/// it is still among its root's readers, a cut in progress included, whose
/// walk clears the entries before the clone leaves (K78).
fn reads<S: VmStore>(s: &S, r: &object::ObjRec, page: u64) -> Option<(u64, bool)> {
    match index::lookup(s, &r.index, page) {
        Entry::Resident { frame, .. } => return Some((frame, true)),
        Entry::Shared(sh) => return Some((share::read(s, Share(sh)).frame, false)),
        Entry::Pending(_) => return None,
        Entry::Absent => {}
    }
    if r.root == 0 {
        return None;
    }
    let root = object::read(s, Obj(r.root))?;
    let rp = r.root_offset + page;
    match root.flags.kind {
        Kind::Contiguous => Some((root.param + rp * PAGE_SIZE, false)),
        _ => match index::lookup(s, &root.index, rp) {
            Entry::Resident { frame, .. } => Some((frame, false)),
            _ => None,
        },
    }
}

/// Checks that each share record the entries of `objects` point at counts
/// exactly those entries (K47): the objects must be every one that may
/// share them.
///
/// `seen` is the caller's, a hash table the check clears and fills: each
/// share record found, with how many entries point at it, `(0, 0)` for an
/// unused place. It needs a place for every share record, and
/// [`Broken::Room`] says it has too few. After an "ok" it holds each share
/// record of the objects once, so a caller can check their frames too.
pub fn shares<S: VmStore>(s: &S, objects: &[Obj], seen: &mut [(u64, u64)]) -> Result<(), Broken> {
    seen.fill((0, 0));
    let mut count = |sh: u64| -> Result<(), Broken> {
        let len = seen.len();
        // Share records are 32 bytes, so their low five bits are 0; the
        // multiplier spreads neighbors over the table (Knuth's
        // multiplicative hash, with 2^64 over the golden ratio).
        let h = (sh >> 5).wrapping_mul(0x9e37_79b9_7f4a_7c15) >> 32;
        for k in 0..len {
            let place = &mut seen[(h as usize + k) % len];
            if place.1 == 0 {
                *place = (sh, 1);
                return Ok(());
            }
            if place.0 == sh {
                place.1 += 1;
                return Ok(());
            }
        }
        Err(Broken::Room)
    };
    for &o in objects {
        let Some(r) = object::read(s, o) else {
            continue;
        };
        // A copy-on-write break, or a teardown that dropped one, holds the
        // object's share of the old frame until every entry is cleared.
        let held = match range::decode(&r.op) {
            Some((range::Kind::CowBreak, _)) => r.op.arg,
            _ if crate::destroy::phase(&r.op).is_some() => r.op.result[1],
            _ => 0,
        };
        if held != 0 {
            count(held)?;
        }
        let mut from = 0;
        for _ in 0..LIMIT {
            let x = index::next(s, &r.index, from, crate::MAX_PAGES, u32::MAX);
            let Some((page, e)) = x.found else {
                break;
            };
            if let Entry::Shared(sh) = e {
                count(sh)?;
            }
            from = page + 1;
        }
    }
    for &(sh, c) in seen.iter().filter(|p| p.1 != 0) {
        if share::read(s, Share(sh)).count != c {
            return Err(Broken::Share { rec: sh });
        }
    }
    Ok(())
}

/// Checks the memory object `o` (module docs).
pub fn object<S: VmStore>(s: &S, o: Obj) -> Result<(), Broken> {
    let Some(r) = object::read(s, o) else {
        return Ok(());
    };
    // A boot object is a root too: its readers are checked as any root's.
    // It has no index, so its counts and pending records aren't.
    readers(s, o, &r)?;
    if r.flags.kind == Kind::Contiguous {
        return Ok(());
    }
    let (mut resident, mut pins, mut from) = (0u64, 0u64, 0u64);
    for _ in 0..LIMIT {
        let n = index::next(s, &r.index, from, crate::MAX_PAGES, u32::MAX);
        let Some((page, e)) = n.found else {
            break;
        };
        if let Entry::Resident { pins: p, .. } = e {
            resident += 1;
            pins += p as u64;
        }
        from = page + 1;
    }
    if resident != r.resident || pins != r.pinned {
        return Err(Broken::Counts { obj: o.0 });
    }
    pending(s, o)
}

/// The read-through link of `o`, and its readers (module docs; K78).
fn readers<S: VmStore>(s: &S, o: Obj, r: &object::ObjRec) -> Result<(), Broken> {
    let bad = Err(Broken::Reader { obj: o.0 });
    if r.flags.cutting && !r.flags.root_destroyed {
        return bad;
    }
    if r.flags.kind == Kind::Anonymous {
        let copy = match kcap::slot::cap(&s.slots(), crate::reader::slot_of(o)) {
            kcap::cap::Cap::MemoryObject {
                ptr,
                binding: Some(kcap::cap::Binding::ReadThrough),
                ..
            } => ptr,
            _ => 0,
        };
        if copy != r.root {
            return bad;
        }
        if r.root != 0 && r.source != 0 && !beside_its_sources(s, o, r) {
            return bad;
        }
        if r.root != 0 {
            let mut at = s.read(object::readers_head(Obj(r.root)));
            let mut n = 0;
            while at != o.0 {
                n += 1;
                if at == 0 || n > LIMIT {
                    return bad;
                }
                at = list::next(s, at, object::READER_LINKS_AT);
            }
        }
    } else if r.root != 0 || r.flags.root_destroyed || r.flags.cutting {
        return bad;
    }
    // Every reader on its list reads through to it, and none is left once
    // its teardown has begun.
    if r.flags.destroyed && r.readers.count != 0 {
        return bad;
    }
    let (mut at, mut n) = (r.readers.head, 0u64);
    while at != 0 {
        n += 1;
        if n > r.readers.count || n as usize > LIMIT {
            return bad;
        }
        if object::read(s, Obj(at)).is_none_or(|c| c.root != o.0) {
            return bad;
        }
        at = list::next(s, at, object::READER_LINKS_AT);
    }
    if n != r.readers.count {
        return bad;
    }
    Ok(())
}

/// Whether the clone `o`, whose record `r` reads through to a root, keeps
/// its copy at its source's copy's depth when its source reads through to
/// the same root, as a copy beside it does (K78).
fn beside_its_sources<S: VmStore>(s: &S, o: Obj, r: &object::ObjRec) -> bool {
    let Some(src) = object::read(s, Obj(r.source)) else {
        return true;
    };
    let slots = s.slots();
    let names_root = |at: kcap::SlotRef| {
        matches!(
            kcap::slot::cap(&slots, at),
            kcap::cap::Cap::MemoryObject {
                ptr,
                binding: Some(kcap::cap::Binding::ReadThrough),
                ..
            } if ptr == r.root
        )
    };
    let (mine, theirs) = (
        crate::reader::slot_of(o),
        crate::reader::slot_of(Obj(r.source)),
    );
    if src.flags.kind != Kind::Anonymous || src.root != r.root || !names_root(theirs) {
        return true;
    }
    !names_root(mine)
        || kcap::slot::read(&slots, mine).depth == kcap::slot::read(&slots, theirs).depth
}

/// The pager protocol's records of `o` (module docs).
fn pending<S: VmStore>(s: &S, o: Obj) -> Result<(), Broken> {
    let Some(r) = object::read(s, o) else {
        return Ok(());
    };
    // Every pending entry names an undecided record of its page, on the
    // list its state says.
    let mut from = 0;
    let mut pending_entries = 0u64;
    for _ in 0..LIMIT {
        let n = index::next(s, &r.index, from, crate::MAX_PAGES, u32::MAX);
        let Some((page, e)) = n.found else {
            break;
        };
        if let Entry::Pending(pa) = e {
            pending_entries += 1;
            let p = pager::read(s, Pend(pa));
            if p.obj != o || p.page != page || !p.state.undecided() {
                return Err(Broken::Pending { rec: pa });
            }
        }
        from = page + 1;
    }
    let mut listed_undecided = 0u64;
    for (head, queued) in [
        (object::queued_head(o), true),
        (object::held_head(o), false),
    ] {
        let mut at = s.read(head);
        let mut n = 0u64;
        while at != 0 {
            n += 1;
            if n as usize > LIMIT {
                return Err(Broken::Pending { rec: at });
            }
            let p = pager::read(s, Pend(at));
            let bad = p.obj != o
                || (p.state == PState::Queued) != queued
                || (p.state == PState::Queued) != (p.carrier != 0)
                || (!p.state.undecided() && p.waiters == 0);
            if bad {
                return Err(Broken::Pending { rec: at });
            }
            if p.state.undecided() {
                listed_undecided += 1;
                let root = object::index_root(s, o);
                if index::lookup(s, &root, p.page) != Entry::Pending(at) {
                    return Err(Broken::Pending { rec: at });
                }
            }
            // Its waiters wait on it, the carrier among them.
            let (mut w, mut t, mut carrier) = (0u64, p.first, false);
            while t != 0 {
                w += 1;
                if w > p.waiters || pager::waiting_on(s, t) != Some(Pend(at)) {
                    return Err(Broken::Pending { rec: at });
                }
                carrier |= t == p.carrier;
                t = pager::next_waiter(s, t);
            }
            if w != p.waiters || (p.carrier != 0 && !carrier) {
                return Err(Broken::Pending { rec: at });
            }
            at = list::next(s, at, pager::R_LINKS);
        }
        if s.read(head + 8) != n {
            return Err(Broken::Pending { rec: head });
        }
    }
    if listed_undecided != pending_entries {
        return Err(Broken::Pending { rec: o.0 });
    }
    Ok(())
}
