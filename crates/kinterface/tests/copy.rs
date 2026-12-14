// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The capability-table copy (K09), over kcap's model of capability
//! spaces: a [`Kernel`] that makes each call as the kernel's decoders
//! will, on kcap's operations, with kcap's own test world and its
//! consistency check (`crates/kcap/tests/common`).
//!
//! - A two-level tree copies slot for slot; a frame is copied, and a
//!   zombie and untyped memory with children are refused or skipped.
//! - Every refusal of the layout comes before any change; an occupied
//!   scratch slot is `busy`; exhausted memory stops the copy; scratch is
//!   empty after every exit. An error after a CNode was made or a slot
//!   copied, from a retype, a mutate, a move or a copy, carries the
//!   delivered bit, and one before carries none.
//! - The seeded interleaving test: between every call the copy makes, a
//!   seeded adversary revokes, deletes or moves capabilities of the source
//!   with budgets that stop at preemption points, leaving zombies and
//!   partly revoked subtrees that it finishes later. The tree stays
//!   consistent after every step, every copy made is a child of its
//!   source as it was at that call, the delivered bit is set exactly when
//!   an error follows a change, and the copy never panics.

#[path = "../../kcap/tests/common/mod.rs"]
mod common;

use aspis_kil_format::word::{Error, Space, decode};
use common::{Lcg, Mode as Preempt, World, budget};
use kcap::SlotRef;
use kcap::cap::Cap;
use kcap::delete;
use kcap::lookup;
use kcap::ops::{self, Guard};
use kcap::preempt::Preempted;
use kcap::slot;
use kinterface::copy::{
    CNodeLayout, Kernel, LAYOUT_WORDS, MAX_LAYOUT, Mode, Outcome, Request, SlotName, code,
    copy_table, decode_layout, guard_data,
};
use kinterface::kind;

/// `cnode/copy_table`'s declared errors: bit c for code c.
const ERRORS: u64 = aspis_rt::abi::cnode_v1::copy_table::ERRORS;
use kmem::untyped::{ObjectType, RetypeError};

/// The source root's slot in the caller's root CNode.
const SOURCE: u64 = 20;
/// The destination root's.
const DEST: u64 = 21;
/// The scratch slot's index in the caller's root CNode, through slot 1.
const SCRATCH: u64 = 30;
/// Slots the setup uses before moving objects into place.
const SPARE: u64 = 40;

fn own(code: u16) -> u64 {
    Error::own(code).word()
}

/// Whether a return word carries the delivered bit: the copy changed
/// something before it ended (`kinterface::copy`, "Results").
fn delivered(w: u64) -> bool {
    matches!(
        decode(w),
        Ok(Some(Error {
            delivered: true,
            ..
        }))
    )
}

/// The code of an own-space return word.
fn code_of(w: u64) -> Option<u16> {
    match decode(w) {
        Ok(Some(Error {
            space: Space::Own,
            code,
            ..
        })) => Some(code),
        _ => None,
    }
}

/// The status the kernel's decoders give a kcap error (C17a's table).
fn status(e: ops::Error) -> u16 {
    match e {
        ops::Error::Empty => 4,
        ops::Error::WrongKind => 5,
        ops::Error::MissingRight => 6,
        ops::Error::DestNotEmpty => 8,
        ops::Error::NotDerivable => 22,
        // As `crate::vm::syscall::retype_status` maps them.
        ops::Error::Retype(RetypeError::DeviceMemory | RetypeError::NotDevice) => 13,
        ops::Error::Retype(RetypeError::NoRoom | RetypeError::TooBig) => 17,
        _ => 7,
    }
}

/// The adversary of the interleaving test.
struct Adversary {
    rng: Lcg,
    /// A revoke (true) or delete stopped at a preemption point, to finish.
    pending: Option<(bool, SlotRef)>,
    /// The slots it acts on: the source root's.
    slots: Vec<SlotRef>,
    steps: u64,
}

impl Adversary {
    fn new(seed: u64, w: &World) -> Adversary {
        let Cap::CNode { ptr, radix, .. } = w.cap(w.slot(SOURCE)) else {
            panic!("no source root");
        };
        Adversary {
            rng: Lcg(seed),
            pending: None,
            slots: (0..1u64 << radix).map(|i| SlotRef(ptr).offset(i)).collect(),
            steps: 0,
        }
    }

    fn pick(&mut self) -> SlotRef {
        let i = self.rng.below(self.slots.len() as u64) as usize;
        self.slots[i]
    }

    /// Runs `op` on `s` with a seeded budget: once, recording it if it
    /// stops at a preemption point.
    fn run(&mut self, w: &mut World, revoke: bool, s: SlotRef) {
        let mut b = budget(Preempt::Random(self.rng.next()));
        let r = if revoke {
            delete::revoke(&mut w.mem, &mut w.log, s, &mut b)
        } else {
            delete::delete(&mut w.mem, &mut w.log, s, &mut b)
        };
        self.pending = (r == Err(Preempted)).then_some((revoke, s));
    }

    /// One step between the copy's calls.
    fn step(&mut self, w: &mut World) {
        self.steps += 1;
        match self.rng.below(5) {
            0 | 1 => match self.pending {
                Some((revoke, s)) => self.run(w, revoke, s),
                None => {
                    let s = self.pick();
                    let revoke = self.rng.below(2) == 0;
                    self.run(w, revoke, s);
                }
            },
            2 => {
                let (a, b) = (self.pick(), self.pick());
                let _ = ops::move_cap(&mut w.mem, a, b);
            }
            _ => {}
        }
        w.check();
    }

    /// Finishes what it left stopped.
    fn finish(&mut self, w: &mut World) {
        if let Some((revoke, s)) = self.pending.take() {
            if revoke {
                w.revoke(s);
            } else {
                w.delete(s);
            }
        }
        w.check();
    }
}

/// The kernel, as the library's calls see it, over kcap's model.
struct Model<'w> {
    w: &'w mut World,
    adversary: Option<Adversary>,
    /// Every copy made: its source and destination slots.
    copies: Vec<(SlotRef, SlotRef)>,
    /// Calls made.
    calls: u64,
    /// Fail the next move with this word, once.
    fail_move: Option<u64>,
    /// Fail the next mutate with this word, once.
    fail_mutate: Option<u64>,
    /// Fail the retype call of this number, counted from 0, with this
    /// word.
    fail_retype: Option<(u64, u64)>,
    /// Retype calls made.
    retypes: u64,
    /// Calls that changed the destination: retypes and copies that
    /// succeeded.
    changes: u64,
    /// Every slot deleted through the trait.
    deleted: Vec<SlotRef>,
}

impl<'w> Model<'w> {
    fn new(w: &'w mut World) -> Model<'w> {
        Model {
            w,
            adversary: None,
            copies: Vec::new(),
            calls: 0,
            fail_move: None,
            fail_mutate: None,
            fail_retype: None,
            retypes: 0,
            changes: 0,
            deleted: Vec::new(),
        }
    }

    fn interleave(&mut self) {
        self.calls += 1;
        if let Some(a) = self.adversary.as_mut() {
            a.step(self.w);
        }
    }

    fn cnode_at(&self, address: u64) -> Result<Cap, u64> {
        let (_, cap) = lookup::lookup_cap(&self.w.mem, self.w.root, address).map_err(|_| own(4))?;
        match cap {
            Cap::CNode { .. } => Ok(cap),
            _ => Err(own(5)),
        }
    }

    fn slot_of(&self, at: SlotName) -> Result<SlotRef, u64> {
        let c = self.cnode_at(at.cnode)?;
        lookup::lookup_slot(&self.w.mem, c, at.index, u32::from(at.depth)).map_err(|_| own(4))
    }
}

impl Kernel for Model<'_> {
    fn identify(&mut self, at: SlotName) -> Result<(u16, u8), u64> {
        self.interleave();
        let s = self.slot_of(at)?;
        let (k, rights) = ops::identify(&self.w.cap(s));
        Ok((kind::public(u64::from(k.code())), rights.bits()))
    }

    fn copy(&mut self, to: SlotName, from: SlotName) -> Result<(), u64> {
        self.interleave();
        let (src, dst) = (self.slot_of(from)?, self.slot_of(to)?);
        ops::copy(&mut self.w.mem, src, dst).map_err(|e| own(status(e)))?;
        // A child of its source as it is now: right after it, one deeper.
        let (s, d) = (slot::read(&self.w.mem, src), slot::read(&self.w.mem, dst));
        assert_eq!(d.prev, Some(src), "the copy isn't right after its source");
        assert_eq!(d.depth, s.depth + 1, "the copy isn't its source's child");
        assert!(d.cap.same_object(&s.cap));
        self.copies.push((src, dst));
        self.changes += 1;
        Ok(())
    }

    fn retype_cnode(
        &mut self,
        memory: u64,
        radix: u8,
        root: u64,
        node_index: u64,
        node_depth: u8,
        offset: u64,
    ) -> Result<(), u64> {
        self.interleave();
        let n = self.retypes;
        self.retypes += 1;
        if let Some((_, w)) = self.fail_retype.filter(|&(at, _)| at == n) {
            return Err(w);
        }
        let (ut, cap) = lookup::lookup_cap(&self.w.mem, self.w.root, memory).map_err(|_| own(4))?;
        if !matches!(cap, Cap::Untyped { .. }) {
            return Err(own(5));
        }
        let root = self.cnode_at(root)?;
        let node = if node_depth == 0 {
            root
        } else {
            let s = lookup::lookup_slot(&self.w.mem, root, node_index, u32::from(node_depth))
                .map_err(|_| own(4))?;
            match self.w.cap(s) {
                c @ Cap::CNode { .. } => c,
                _ => return Err(own(5)),
            }
        };
        self.w
            .retype_into(ut, ObjectType::CNode(radix), node, offset, 1)
            .map_err(|e| own(status(e)))?;
        self.changes += 1;
        Ok(())
    }

    fn mutate(&mut self, to: SlotName, from: SlotName, data: u64) -> Result<(), u64> {
        self.interleave();
        if let Some(w) = self.fail_mutate.take() {
            return Err(w);
        }
        let (src, dst) = (self.slot_of(from)?, self.slot_of(to)?);
        let guard = Guard {
            size: (data & 63) as u8,
            value: data >> 6,
        };
        ops::mutate(&mut self.w.mem, src, dst, guard).map_err(|e| own(status(e)))
    }

    fn move_cap(&mut self, to: SlotName, from: SlotName) -> Result<(), u64> {
        self.interleave();
        if let Some(w) = self.fail_move.take() {
            return Err(w);
        }
        let (src, dst) = (self.slot_of(from)?, self.slot_of(to)?);
        ops::move_cap(&mut self.w.mem, src, dst).map_err(|e| own(status(e)))
    }

    fn delete(&mut self, at: SlotName) -> Result<(), u64> {
        self.interleave();
        let s = self.slot_of(at)?;
        self.deleted.push(s);
        self.w.delete(s);
        Ok(())
    }
}

/// The source's layout: its root, radix 4, no guard; CNode A in its slot
/// 3, radix 3, a 2-bit guard of 1; CNode B in A's slot 5, radix 2.
fn layout() -> Vec<CNodeLayout> {
    let root = CNodeLayout {
        address: 0,
        depth: 0,
        radix: 4,
        guard_size: 0,
        guard: 0,
    };
    let a = CNodeLayout {
        address: 3,
        depth: 4,
        radix: 3,
        guard_size: 2,
        guard: 1,
    };
    let (b_address, b_depth) = a.slot(5);
    let b = CNodeLayout {
        address: b_address,
        depth: b_depth,
        radix: 2,
        guard_size: 0,
        guard: 0,
    };
    vec![root, a, b]
}

/// Slots of the source, by name, in the source root's space.
struct Source {
    root: Cap,
    a: Cap,
    b: Cap,
}

impl Source {
    fn slot(c: &Cap, i: u64) -> SlotRef {
        let Cap::CNode { ptr, .. } = *c else {
            panic!("not a CNode")
        };
        SlotRef(ptr).offset(i)
    }
}

/// The world: the source tree in root slot [`SOURCE`], filled; an empty
/// destination root in [`DEST`]. In the source root: an endpoint in slot
/// 1, a frame in 2, A in 3, untyped memory with a child in 7 and the
/// child, a frame, in 8, an eventcount in 9, a CNode left a zombie by a
/// stopped delete in 10, and another copy of the endpoint in 12. In A: an
/// eventcount in 0 and B in 5; in B: an endpoint in 1.
fn world() -> (World, Source) {
    let mut w = World::new();
    let ram = w.ram();
    let src = w.make(ObjectType::CNode(4), SOURCE);
    w.make(ObjectType::CNode(4), DEST);
    let root = w.cap(src);
    // A, with its guard, into source slot 3.
    let a_tmp = w.make(ObjectType::CNode(3), SPARE);
    ops::mutate(
        &mut w.mem,
        a_tmp,
        Source::slot(&root, 3),
        Guard { size: 2, value: 1 },
    )
    .expect("A");
    let a = w.cap(Source::slot(&root, 3));
    // B into A's slot 5.
    let b_tmp = w.make(ObjectType::CNode(2), SPARE + 1);
    ops::move_cap(&mut w.mem, b_tmp, Source::slot(&a, 5)).expect("B");
    let b = w.cap(Source::slot(&a, 5));
    w.retype_into(ram, ObjectType::Endpoint, root, 1, 1)
        .expect("endpoint");
    w.retype_into(ram, ObjectType::Frame4K, root, 2, 1)
        .expect("frame");
    w.retype_into(ram, ObjectType::Untyped(14), root, 7, 1)
        .expect("untyped");
    w.retype_into(Source::slot(&root, 7), ObjectType::Frame4K, root, 8, 1)
        .expect("its child");
    w.retype_into(ram, ObjectType::Eventcount, root, 9, 1)
        .expect("eventcount");
    // A CNode full of endpoints, whose delete stops: a zombie.
    w.retype_into(ram, ObjectType::CNode(4), root, 10, 1)
        .expect("CNode");
    let c = w.cap(Source::slot(&root, 10));
    w.retype_into(ram, ObjectType::Endpoint, c, 0, 16)
        .expect("endpoints");
    let mut stop = budget(Preempt::Every);
    let r = delete::delete(&mut w.mem, &mut w.log, Source::slot(&root, 10), &mut stop);
    assert_eq!(r, Err(Preempted));
    assert!(w.cap(Source::slot(&root, 10)).is_zombie());
    ops::copy(&mut w.mem, Source::slot(&root, 1), Source::slot(&root, 12)).expect("copy");
    w.retype_into(ram, ObjectType::Eventcount, a, 0, 1)
        .expect("eventcount in A");
    w.retype_into(ram, ObjectType::Endpoint, b, 1, 1)
        .expect("endpoint in B");
    w.check();
    (w, Source { root, a, b })
}

fn scratch() -> SlotName {
    SlotName {
        cnode: 1,
        index: SCRATCH,
        depth: 64,
    }
}

fn request(layout: &[CNodeLayout], mode: Mode) -> Request<'_> {
    Request {
        source: SOURCE,
        dest: DEST,
        memory: 16,
        scratch: scratch(),
        layout,
        mode,
        limit: 1 << 10,
    }
}

/// The slot of the destination that `c`'s slot `i` is copied to: the
/// same address, resolved in the destination.
fn dest_slot(w: &World, at: (u64, u8)) -> SlotRef {
    let dest = w.cap(w.slot(DEST));
    lookup::lookup_slot(&w.mem, dest, at.0, u32::from(at.1)).expect("the destination resolves")
}

#[test]
fn a_two_level_tree_copies_slot_for_slot() {
    let (mut w, s) = world();
    let l = layout();
    let mut m = Model::new(&mut w);
    let out = copy_table(&mut m, &request(&l, Mode::Skip));
    let copies = m.copies.len();
    assert_eq!(out.word, 0, "{out:?}");
    // Root: the endpoint, the frame, the untyped memory's child frame,
    // the eventcount and the endpoint's copy; A: the eventcount; B: the
    // endpoint.
    assert_eq!(out.copied.copied, 7);
    assert_eq!(copies, 7);
    // The untyped memory with a child (7) and the zombie (10).
    assert_eq!(out.copied.skipped, 2);
    assert_eq!(out.copied.first_skipped, 7);
    w.check();
    // Slot for slot.
    for (e, src) in l.iter().zip([s.root, s.a, s.b]) {
        for i in 0..1u64 << e.radix {
            let from = w.cap(Source::slot(&src, i));
            let to = w.cap(dest_slot(&w, e.slot(i)));
            match from {
                Cap::CNode {
                    radix,
                    guard_size,
                    guard,
                    ..
                } => {
                    let Cap::CNode {
                        ptr,
                        radix: r,
                        guard_size: gs,
                        guard: g,
                    } = to
                    else {
                        panic!("no CNode at {:?}", e.slot(i));
                    };
                    assert_eq!((r, gs, g), (radix, guard_size, guard));
                    assert!(!from.same_object(&to), "made anew, not shared");
                    let _ = ptr;
                }
                Cap::Null => assert!(to.is_null()),
                c if c.is_zombie() || matches!(c, Cap::Untyped { .. }) => {
                    assert!(to.is_null(), "{c:?} was skipped")
                }
                c => {
                    assert!(c.same_object(&to), "{c:?} vs {to:?}");
                    assert_eq!(ops::identify(&c), ops::identify(&to));
                }
            }
        }
    }
    assert!(w.empty(w.slot(SCRATCH)));
}

#[test]
fn refuse_stops_at_the_first_slot_it_cant_copy() {
    let (mut w, _) = world();
    let l = layout();
    let mut m = Model::new(&mut w);
    let out = copy_table(&mut m, &request(&l, Mode::Refuse));
    assert_eq!(code_of(out.word), Some(22), "not_derivable: {out:?}");
    assert_eq!(out.copied.first_skipped, 7);
    // The endpoint and the frame before it.
    assert_eq!(out.copied.copied, 2);
    // It changed something first, so it isn't refused (ADR 0065, rule 5).
    assert!(delivered(out.word), "{out:?}");
    w.check();
    assert!(w.empty(w.slot(SCRATCH)));
}

/// Runs the copy on a fresh world and checks it changed nothing.
fn refused_before_any_change(l: &[CNodeLayout], limit: u32, want: u16) {
    let (mut w, _) = world();
    let before = w.mem.snapshot();
    let mut m = Model::new(&mut w);
    let out = copy_table(
        &mut m,
        &Request {
            limit,
            ..request(l, Mode::Skip)
        },
    );
    assert_eq!(code_of(out.word), Some(want), "{l:?}: {out:?}");
    assert!(!delivered(out.word), "{l:?}: {out:?}");
    assert!(m.copies.is_empty());
    assert_eq!(w.mem.snapshot(), before, "{l:?} changed something");
}

#[test]
fn a_wrong_layout_is_refused_before_any_change() {
    let l = layout();
    let invalid = code::INVALID_ARGUMENT;
    // An entry that isn't a CNode: slot 1 holds the endpoint.
    let mut bad = l.clone();
    bad[1].address = 1;
    bad[2] = CNodeLayout {
        address: (1 << 5) | (1 << 3) | 5,
        ..bad[2]
    };
    refused_before_any_change(&bad, 1 << 10, invalid);
    // A wrong guard, and a wrong radix.
    let mut bad = l.clone();
    bad[1].guard = 2;
    let (address, depth) = bad[1].slot(5);
    bad[2].address = address;
    bad[2].depth = depth;
    refused_before_any_change(&bad, 1 << 10, invalid);
    let mut bad = l.clone();
    bad[2].radix = 3;
    refused_before_any_change(&bad, 1 << 10, invalid);
    // A child before its parent, or of no entry.
    refused_before_any_change(&[l[0], l[2], l[1]], 1 << 10, invalid);
    refused_before_any_change(&[l[0], l[2]], 1 << 10, invalid);
    // An entry twice.
    refused_before_any_change(&[l[0], l[1], l[1]], 1 << 10, invalid);
    // A root that isn't at address 0, depth 0; a radix of 0; a guard
    // longer than its size; past 64 bits.
    let mut bad = l.clone();
    bad[0].depth = 1;
    refused_before_any_change(&bad, 1 << 10, invalid);
    let mut bad = l.clone();
    bad[0].radix = 0;
    refused_before_any_change(&bad, 1 << 10, invalid);
    let mut bad = l.clone();
    bad[1].guard = 4;
    refused_before_any_change(&bad, 1 << 10, invalid);
    let mut bad = l.clone();
    bad[1].radix = 63;
    refused_before_any_change(&bad, u32::MAX, invalid);
    // Too many slots for the limit: 16 + 8 + 4 = 28.
    refused_before_any_change(&l, 27, invalid);
    // No layout, or a root whose guard the destination doesn't share.
    refused_before_any_change(&[], 1 << 10, invalid);
    let mut bad = l.clone();
    bad[0].guard_size = 1;
    refused_before_any_change(&bad[..1], 1 << 10, invalid);
    // Exactly the limit is allowed.
    let (mut w, _) = world();
    let mut m = Model::new(&mut w);
    let out = copy_table(
        &mut m,
        &Request {
            limit: 28,
            ..request(&l, Mode::Skip)
        },
    );
    assert_eq!(out.word, 0);
}

/// A CNode of another radix and guard, of the same total level, resolves
/// slot 0 at the layout's address: its shape is caught in step 2, before
/// any change, rather than its other slots' copies failing as if they
/// were empty (K09; the reviewer's probe, which copied 4 of 7 and
/// reported success).
#[test]
fn a_cnode_of_another_shape_is_refused_before_any_change() {
    let l = layout();
    // The destination root: radix 3 and a 1-bit guard of 0, where the
    // source's is radix 4 and no guard.
    let (mut w, _) = world();
    let d = w.slot(DEST);
    w.delete(d);
    let tmp = w.make(ObjectType::CNode(3), SPARE + 2);
    let ds = w.slot(DEST);
    ops::mutate(&mut w.mem, tmp, ds, Guard { size: 1, value: 0 }).expect("dest");
    let before = w.mem.snapshot();
    let mut m = Model::new(&mut w);
    let out = copy_table(&mut m, &request(&l, Mode::Skip));
    assert_eq!(code_of(out.word), Some(code::INVALID_ARGUMENT), "{out:?}");
    assert!(m.copies.is_empty());
    assert_eq!(w.mem.snapshot(), before);
    // The other way: the source root has a 1-bit guard of 0 and radix 4,
    // as the layout says, and the destination root no guard and radix 5,
    // whose slots 0 and 15 resolve at the layout's addresses too.
    let (mut w, _) = world();
    let src = w.slot(SOURCE);
    let held = w.slot(SPARE + 3);
    ops::mutate(&mut w.mem, src, held, Guard { size: 1, value: 0 }).expect("guard");
    let src = w.slot(SOURCE);
    ops::move_cap(&mut w.mem, held, src).expect("back");
    let d = w.slot(DEST);
    w.delete(d);
    w.make(ObjectType::CNode(5), DEST);
    let before = w.mem.snapshot();
    let mut m = Model::new(&mut w);
    let mut root = l[0];
    root.guard_size = 1;
    let out = copy_table(&mut m, &request(&[root], Mode::Skip));
    assert_eq!(code_of(out.word), Some(code::INVALID_ARGUMENT), "{out:?}");
    assert!(m.copies.is_empty());
    assert_eq!(w.mem.snapshot(), before);
    // With a destination of the layout's shape, the same copy goes ahead.
    let (mut w, _) = world();
    let src = w.slot(SOURCE);
    let held = w.slot(SPARE + 3);
    ops::mutate(&mut w.mem, src, held, Guard { size: 1, value: 0 }).expect("guard");
    let src = w.slot(SOURCE);
    ops::move_cap(&mut w.mem, held, src).expect("back");
    let d = w.slot(DEST);
    w.delete(d);
    let tmp = w.make(ObjectType::CNode(4), SPARE + 2);
    let ds = w.slot(DEST);
    ops::mutate(&mut w.mem, tmp, ds, Guard { size: 1, value: 0 }).expect("dest");
    let mut m = Model::new(&mut w);
    let out = copy_table(&mut m, &request(&[root], Mode::Skip));
    assert_eq!(out.word, 0, "{out:?}");
    // In the source: A has a 2-bit guard and radix 3; a layout that says
    // a 1-bit guard and radix 4 reaches its slot 0 and its last slot.
    let mut bad = l.clone();
    bad[1].guard_size = 1;
    bad[1].radix = 4;
    bad[1].guard = 0;
    refused_before_any_change(&bad[..2], 1 << 10, code::INVALID_ARGUMENT);
    // And one that says a 3-bit guard of 2 and radix 2, which reaches
    // A's slots 0 to 3 only.
    let mut bad = l.clone();
    bad[1].guard_size = 3;
    bad[1].radix = 2;
    bad[1].guard = 2;
    refused_before_any_change(&bad[..2], 1 << 10, code::INVALID_ARGUMENT);
}

#[test]
fn an_occupied_scratch_slot_is_busy() {
    let (mut w, _) = world();
    w.make(ObjectType::Eventcount, SCRATCH);
    let before = w.mem.snapshot();
    let l = layout();
    let mut m = Model::new(&mut w);
    let out = copy_table(&mut m, &request(&l, Mode::Skip));
    assert_eq!(code_of(out.word), Some(code::BUSY));
    assert!(!delivered(out.word));
    assert_eq!(out.copied.first_skipped, SCRATCH);
    assert_eq!(w.mem.snapshot(), before);
}

#[test]
fn exhausted_memory_stops_the_copy_and_leaves_scratch_empty() {
    // A 4 KiB piece, filled by a CNode of 128 slots: nothing is left for
    // A's 256 octets.
    let (mut w, _) = world();
    let ram = w.ram();
    let root = w.root;
    w.retype_into(ram, ObjectType::Untyped(12), root, 50, 1)
        .expect("piece");
    w.retype_into(w.slot(50), ObjectType::CNode(7), root, 51, 1)
        .expect("filler");
    let l = layout();
    let mut m = Model::new(&mut w);
    let out = copy_table(
        &mut m,
        &Request {
            memory: 50,
            ..request(&l, Mode::Skip)
        },
    );
    assert_eq!(code_of(out.word), Some(17), "no_memory: {out:?}");
    // The first CNode's retype failed: nothing changed, so it is refused.
    assert!(!delivered(out.word), "{out:?}");
    assert_eq!(out.copied.first_skipped, l[1].address);
    assert_eq!(out.copied.copied, 0);
    w.check();
    assert!(w.empty(w.slot(SCRATCH)));
}

#[test]
fn device_memory_is_refused_with_a_declared_error() {
    // A CNode can't be made from device untyped memory: retype's not_ram,
    // which copy_table passes on, so cnode declares it (K30).
    let (mut w, _) = world();
    let l = layout();
    let mut m = Model::new(&mut w);
    let out = copy_table(
        &mut m,
        &Request {
            memory: 17,
            ..request(&l, Mode::Skip)
        },
    );
    let code = code_of(out.word).expect("an own error");
    assert_eq!(code, 13, "not_ram: {out:?}");
    assert_eq!(out.copied.first_skipped, l[1].address);
    assert_ne!(ERRORS & (1 << code), 0, "copy_table doesn't declare {code}");
    w.check();
    assert!(w.empty(w.slot(SCRATCH)));
}

#[test]
fn copy_table_declares_every_error_its_steps_pass_on() {
    // Steps 3 and 4 return the word of the call that refused, so each
    // error those calls declare is one copy_table declares too (K30).
    use aspis_rt::abi::{cnode_v1 as cn, untyped_v1 as ut};
    for (name, mask) in [
        ("untyped/retype", ut::retype::ERRORS),
        ("cnode/mutate", cn::mutate::ERRORS),
        ("cnode/move", cn::r#move::ERRORS),
        ("cnode/copy", cn::copy::ERRORS),
        ("cnode/identify", cn::identify::ERRORS),
    ] {
        assert_eq!(
            mask & !ERRORS,
            0,
            "{name} declares {:#x} beyond copy_table",
            mask & !ERRORS
        );
    }
}

#[test]
fn a_scratch_slot_holding_a_frame_is_busy() {
    // A frame reports no kind until C20, but its rights show it isn't
    // empty.
    let (mut w, _) = world();
    let ram = w.ram();
    let root = w.root;
    w.retype_into(ram, ObjectType::Frame4K, root, SCRATCH, 1)
        .expect("frame");
    let before = w.mem.snapshot();
    let l = layout();
    let mut m = Model::new(&mut w);
    let out = copy_table(&mut m, &request(&l, Mode::Skip));
    assert_eq!(code_of(out.word), Some(code::BUSY), "{out:?}");
    assert_eq!(w.mem.snapshot(), before);
}

#[test]
fn a_failed_move_back_empties_scratch() {
    let (mut w, _) = world();
    let l = layout();
    let mut m = Model::new(&mut w);
    m.fail_move = Some(own(code::BUSY));
    let out = copy_table(&mut m, &request(&l, Mode::Skip));
    assert_eq!(code_of(out.word), Some(code::BUSY));
    // A CNode was made in `dest` first: the error says so, and aspis-rt
    // reports it failed, not refused with retry(later).
    assert!(delivered(out.word), "{out:?}");
    assert_eq!(out.copied.first_skipped, l[1].address);
    assert_eq!(m.deleted.len(), 1, "scratch's CNode was deleted");
    w.check();
    assert!(w.empty(w.slot(SCRATCH)));
}

#[test]
fn a_failed_second_retype_is_delivered() {
    // B's retype fails after A was made: the error carries the delivered
    // bit, and A stays (module docs, "Results").
    let (mut w, _) = world();
    let l = layout();
    let mut m = Model::new(&mut w);
    m.fail_retype = Some((1, own(17)));
    let out = copy_table(&mut m, &request(&l, Mode::Skip));
    assert_eq!(code_of(out.word), Some(17), "{out:?}");
    assert!(delivered(out.word), "{out:?}");
    assert_eq!(out.copied.first_skipped, l[2].address);
    assert_eq!(m.retypes, 2);
    let a = w.cap(dest_slot(&w, (l[1].address, l[1].depth)));
    assert!(matches!(a, Cap::CNode { .. }), "A went: {a:?}");
    w.check();
    assert!(w.empty(w.slot(SCRATCH)));
}

#[test]
fn a_failed_mutate_into_scratch_is_delivered() {
    // A was made, and its guard's mutate into scratch fails: the error
    // carries the delivered bit, and scratch stays empty.
    let (mut w, _) = world();
    let l = layout();
    let mut m = Model::new(&mut w);
    m.fail_mutate = Some(own(code::BUSY));
    let out = copy_table(&mut m, &request(&l, Mode::Refuse));
    assert_eq!(code_of(out.word), Some(code::BUSY), "{out:?}");
    assert!(delivered(out.word), "{out:?}");
    assert_eq!(out.copied.first_skipped, l[1].address);
    assert_eq!(out.copied.copied, 0);
    w.check();
    assert!(w.empty(w.slot(SCRATCH)));
}

#[test]
fn the_layout_decodes_as_the_generated_codec_writes_it() {
    use aspis_interfaces::aspis::kernel::cnode::v1::{buffer, plain::CnodeLayout};
    let l: Vec<CnodeLayout> = (0..MAX_LAYOUT as u64)
        .map(|i| CnodeLayout {
            address: i * 77 + 3,
            depth: i as u8,
            radix: (i + 1) as u8,
            guard_size: (i * 2) as u8,
            guard: i * 5,
        })
        .collect();
    for n in [0, 1, 3, MAX_LAYOUT] {
        let mut octets = [0u8; LAYOUT_WORDS * 8];
        let len = buffer::encode_copy_table(&l[..n], &mut octets).expect("encode");
        assert_eq!(len, (1 + 5 * n) * 8);
        let mut words = [0u64; LAYOUT_WORDS];
        for (w, o) in words.iter_mut().zip(octets.as_chunks::<8>().0) {
            *w = u64::from_le_bytes(*o);
        }
        let (got, count) = decode_layout(&words).expect("decode");
        assert_eq!(count, n);
        for (g, e) in got.iter().zip(&l[..n]) {
            assert_eq!(
                (g.address, g.depth, g.radix, g.guard_size, g.guard),
                (e.address, e.depth, e.radix, e.guard_size, e.guard)
            );
        }
    }
    let mut words = [0u64; LAYOUT_WORDS];
    words[0] = MAX_LAYOUT as u64 + 1;
    assert!(decode_layout(&words).is_none(), "count past 16");
    words[0] = 1;
    words[2] = 256;
    assert!(decode_layout(&words).is_none(), "depth past a byte");
}

#[test]
fn guard_words() {
    assert_eq!(guard_data(0, 0), Some(0));
    assert_eq!(guard_data(2, 1), Some(2 | 1 << 6));
    assert_eq!(guard_data(2, 4), None, "past its size");
    assert_eq!(guard_data(64, 0), None);
    assert_eq!(guard_data(63, 1 << 57), Some(63 | 1 << 63));
    assert_eq!(guard_data(63, 1 << 58), None, "past 58 bits");
}

/// The number of seeded runs: 200 per change, times `KSCHED_RUNS_SCALE`
/// if it is set, as the nightly workflow sets it for every seeded host
/// test.
fn runs() -> u64 {
    let scale = std::env::var("KSCHED_RUNS_SCALE")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(1)
        .max(1);
    200u64.saturating_mul(scale)
}

#[test]
fn copying_under_seeded_interleavings_is_safe() {
    let mut outcomes = [0u64; 3];
    let mut interleaved = 0;
    for seed in 0..runs() {
        let (mut w, _) = world();
        let l = layout();
        let adversary = Adversary::new(0xc17a_0000 + seed, &w);
        let mode = if seed % 2 == 0 {
            Mode::Skip
        } else {
            Mode::Refuse
        };
        let mut m = Model::new(&mut w);
        m.adversary = Some(adversary);
        let out: Outcome = copy_table(&mut m, &request(&l, mode));
        let changes = m.changes;
        let mut adversary = m.adversary.take().expect("adversary");
        interleaved += adversary.steps;
        adversary.finish(&mut w);
        match decode(out.word) {
            Ok(None) => outcomes[0] += 1,
            Ok(Some(Error {
                space: Space::Own,
                delivered,
                ..
            })) => {
                // An error after any change carries the delivered bit,
                // and only then (module docs, "Results").
                assert_eq!(
                    delivered,
                    changes > 0,
                    "seed {seed}: {changes} changes ({out:?})"
                );
                outcomes[1] += 1;
            }
            other => panic!("seed {seed}: {other:?} ({out:?})"),
        }
        assert!(
            out.copied.copied as u64 <= 28,
            "seed {seed}: copied more slots than there are"
        );
        assert!(w.empty(w.slot(SCRATCH)), "seed {seed}: scratch left full");
        outcomes[2] += u64::from(out.copied.skipped);
    }
    // The runs reached both ends, and interleaved.
    assert!(outcomes[0] > 0 && outcomes[1] > 0, "{outcomes:?}");
    assert!(interleaved > runs() * 10);
}
