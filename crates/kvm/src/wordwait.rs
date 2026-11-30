// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Word waits (ADR 0053, rule 6; ADR 0048, rule 5; kernel specification,
//! "Word waits", K25, K30, K34).
//!
//! A thread waits until a 4- or 8-octet word of its own address space
//! changes from a value it names, or until its deadline or a cancel; a
//! Wake on the same word wakes up to a count of its waiters. Futexes are
//! built on it.
//!
//! **The key** is the memory object and the word's offset in it, in
//! octets, never an address or a frame: two address spaces that map one
//! object meet on its words, and the key survives eviction, a Supply,
//! a copy-on-write break and decommit, which change frames, not objects.
//! The kernel finds it through the space's mapping records
//! ([`crate::space::find`]), never through its page tables, since Map is
//! lazy: the mapping names the object and the page, and the object's page
//! index says whether the page is resident (kernel specification, "Access
//! to user memory"). So a page resident in its object but never touched
//! in this space waits, and Wake, which reads no word, needs only the
//! mapping, of a live object in RAM: it fails "not mapped", "not RAM",
//! "object destroyed" or "busy" as a wait's lookup does (`locate`), but
//! never "not resident". A word of a snapshot or read-through clone is the clone's
//! own, keyed by the clone, as a Linux private futex is keyed by its
//! `MAP_PRIVATE` mapping (ADR 0053, rule 6): writes through the clone go
//! into the clone (ADR 0057, rule 4). A read-through clone's page it
//! hasn't written still reads its original's page as it is now, so a word
//! there changes when the original's writable mappings write it, but only
//! a Wake through the clone wakes its waiters: a Wake through the
//! original's mappings wakes none of them.
//!
//! **A wait** fails at once, and waits for nothing (ADR 0047, rule 6): "not
//! mapped" with no live mapping there; "not RAM" for device memory, and
//! for the seed's and the framebuffer's boot objects, which the kernel
//! never reads; "not resident" if the page isn't resident in its object;
//! "value changed" if the word doesn't hold the value named. Every user
//! mapping is readable, so the wait's read right is the mapping's. An
//! operation on a destroyed object fails "object destroyed", and on one a
//! Clone still makes "busy" ([`crate::object::live`]).
//!
//! **The table** (K34). The waiters are in a fixed table of
//! [`BUCKETS`] buckets the kernel takes at boot, each the root of an
//! intrusive red-black tree (`ksched::tree`, K25), linked through the
//! waiting threads' kept bytes: a wait needs no memory, so it never fails
//! for memory, and every insert, removal and wake is logarithmic (ADR
//! 0052, rule 2). A bucket is chosen by the memory object alone, so all of
//! one object's waiters are in one tree, in one run of keys ordered by
//! offset, then by arrival: a Wake finds its word's first waiter by one
//! descent, and destroying the object finds each of its waiters the same
//! way, one per unit. Arrival numbers come from one kernel-wide counter,
//! which never wraps.
//!
//! **The thread's kept bytes** (kernel specification K07):
//!
//! | Offset | Bytes | Field |
//! |---|---|---|
//! | 0x640 | 24 | Its links in the bucket's tree: left, right, and the parent with the color in bit 0 |
//! | 0x658 | 8 | The bucket's root word, 0 while it doesn't wait |
//! | 0x660 | 24 | Its key: the object, the offset in octets, the arrival |
//!
//! **A Wake** wakes up to its count of the word's waiters, in arrival
//! order, each with "ok". It ticks its budget once per waiter, and at a
//! preemption point returns how many it woke so far, rather than being
//! made again: a restart would wake too many. The caller calls again for
//! more. Word waits and wakes change no mapping and no page, so they
//! don't help long operations on the object (K23).
//!
//! **Ends.** A deadline or a cancel ends a wait through donation, whose
//! `cancel_other` takes the thread out of its tree ([`cancel`]).
//! Destroying the object wakes each waiter "object destroyed", one per
//! unit of its teardown ([`drain_unit`]; K30), as every other wait on a
//! destroyed object ends.

use kcap::preempt::{Budget, Pending};
use ksched::NIL;
use ksched::tree::{self, Links, TreeStore};

use crate::mapping::{self, Target};
use crate::object::{self, ObjRec};
use crate::store::VmStore;
use crate::{Obj, PAGE_SIZE, PhysWords, Status, args, space};

/// The buckets of the word-wait table (K34): 1024 root words, 8 KiB.
pub const BUCKETS: u64 = 1024;

/// Where a waiting thread's links are, in its kept bytes.
pub const T_LINKS: u64 = 0x640;
/// The address of the bucket root it is linked under, or 0.
pub const T_BUCKET: u64 = 0x658;
/// Its key: the object, then the offset in octets, then the arrival.
pub const T_KEY: u64 = 0x660;

/// The bucket of the object `o`: a multiplicative hash of its record's
/// address, whose low nine bits are always zero.
pub const fn bucket_of(o: Obj) -> u64 {
    (o.0 >> 9).wrapping_mul(0x9e37_79b9_7f4a_7c15) >> 54
}

/// A waiter's key: object, offset, arrival.
type Key = (u64, u64, u64);

fn key_of<M: PhysWords>(mem: &M, t: u64) -> Key {
    (
        mem.read(t + T_KEY),
        mem.read(t + T_KEY + 8),
        mem.read(t + T_KEY + 16),
    )
}

fn links_of<M: PhysWords>(mem: &M, t: u64) -> Links {
    let p = mem.read(t + T_LINKS + 16);
    Links {
        left: mem.read(t + T_LINKS),
        right: mem.read(t + T_LINKS + 8),
        parent: p & !1,
        red: p & 1 != 0,
    }
}

/// One bucket's tree, as `ksched::tree` changes it. A node is the
/// thread's address, which is aligned far past bit 0, so the parent link
/// keeps the color there.
struct Tree<'a, M: PhysWords>(&'a mut M);

impl<M: PhysWords> TreeStore for Tree<'_, M> {
    type Key = Key;

    fn key(&self, n: u64) -> Key {
        key_of(self.0, n)
    }

    fn links(&self, n: u64) -> Links {
        links_of(self.0, n)
    }

    fn set_links(&mut self, n: u64, l: Links) {
        self.0.write(n + T_LINKS, l.left);
        self.0.write(n + T_LINKS + 8, l.right);
        self.0.write(n + T_LINKS + 16, l.parent | l.red as u64);
    }
}

/// The same tree, for the walks that only read it.
struct View<'a, M: PhysWords>(&'a M);

impl<M: PhysWords> TreeStore for View<'_, M> {
    type Key = Key;

    fn key(&self, n: u64) -> Key {
        key_of(self.0, n)
    }

    fn links(&self, n: u64) -> Links {
        links_of(self.0, n)
    }

    fn set_links(&mut self, _n: u64, _l: Links) {
        // Only `tree::check` and `tree::next` use this view, and they never
        // change a link.
    }
}

/// The first waiter of the bucket rooted at `root` whose key is at least
/// `(obj, offset, 0)`, if it waits on that object and offset: one descent.
fn first_at<M: PhysWords>(mem: &M, root: u64, obj: u64, offset: u64) -> Option<u64> {
    let want = (obj, offset, 0);
    let mut n = mem.read(root);
    let mut best = NIL;
    while n != NIL {
        if key_of(mem, n) >= want {
            best = n;
            n = links_of(mem, n).left;
        } else {
            n = links_of(mem, n).right;
        }
    }
    (best != NIL && key_of(mem, best).0 == obj && key_of(mem, best).1 == offset).then_some(best)
}

/// The first waiter of the object `obj` in the bucket rooted at `root`,
/// any offset: one descent.
fn first_of<M: PhysWords>(mem: &M, root: u64, obj: u64) -> Option<u64> {
    let want = (obj, 0, 0);
    let mut n = mem.read(root);
    let mut best = NIL;
    while n != NIL {
        if key_of(mem, n) >= want {
            best = n;
            n = links_of(mem, n).left;
        } else {
            n = links_of(mem, n).right;
        }
    }
    (best != NIL && key_of(mem, best).0 == obj).then_some(best)
}

/// Whether the thread at `t` is in a word-wait tree.
pub fn is_waiting<M: PhysWords>(mem: &M, t: u64) -> bool {
    mem.read(t + T_BUCKET) != 0
}

/// The key the thread at `t` waits on, while it waits: the object and the
/// offset in octets.
pub fn waits_on<M: PhysWords>(mem: &M, t: u64) -> Option<(Obj, u64)> {
    is_waiting(mem, t).then(|| {
        let (o, off, _) = key_of(mem, t);
        (Obj(o), off)
    })
}

/// Links the thread at `t` under the bucket root `root` with `key`.
fn link<M: PhysWords>(mem: &mut M, root: u64, t: u64, key: Key) {
    mem.write(t + T_KEY, key.0);
    mem.write(t + T_KEY + 8, key.1);
    mem.write(t + T_KEY + 16, key.2);
    for i in 0..3 {
        mem.write(t + T_LINKS + 8 * i, 0);
    }
    let mut r = mem.read(root);
    tree::insert(&mut Tree(mem), &mut r, t);
    mem.write(root, r);
    mem.write(t + T_BUCKET, root);
}

/// Takes the thread at `t` out of its tree, if it is in one, and clears its
/// key.
fn unlink<M: PhysWords>(mem: &mut M, t: u64) {
    let root = mem.read(t + T_BUCKET);
    if root == 0 {
        return;
    }
    let mut r = mem.read(root);
    tree::remove(&mut Tree(mem), &mut r, t);
    mem.write(root, r);
    for off in [T_BUCKET, T_KEY, T_KEY + 8, T_KEY + 16] {
        mem.write(t + off, 0);
    }
    for i in 0..3 {
        mem.write(t + T_LINKS + 8 * i, 0);
    }
}

/// The word at `va` of the address space `space` as a key, with the
/// object's record and the page it is on: every refusal a wait or a wake
/// shares (module docs).
fn locate<S: VmStore>(s: &S, space: u64, va: u64) -> Result<(Obj, ObjRec, u64, u64), Status> {
    let (m, r) = space::find(s, space, va).ok_or(Status::NotMapped)?;
    let o = match mapping::target(s, m) {
        Some(Target::Object(o)) => o,
        Some(Target::Device { .. }) => return Err(Status::NotRam),
        None => return Err(Status::NotMapped),
    };
    let rec = object::read(s, o).ok_or(Status::ObjectDestroyed)?;
    object::live(&rec)?;
    // The seed's page and the framebuffer are outside the direct map: the
    // kernel never reads them.
    if rec.flags.outside_direct_map || rec.flags.non_cacheable {
        return Err(Status::NotRam);
    }
    let page = r.page_at(va);
    let offset = page * PAGE_SIZE + (va & (PAGE_SIZE - 1));
    Ok((o, rec, page, offset))
}

/// Reads the `size`-octet word at offset `off` of the frame at `frame`,
/// little-endian as AArch64's user data is.
fn read_word<M: PhysWords>(mem: &M, frame: u64, off: u64, size: u64) -> u64 {
    let w = mem.read(frame + (off & !7));
    if size == 8 {
        w
    } else {
        (w >> ((off & 4) * 8)) & 0xffff_ffff
    }
}

/// `Wait`: the thread at `t`, running in the address space `space`, waits
/// while the `size`-octet word at `va` holds `expected` (module docs). On
/// [`kipc::Outcome::Blocked`] it is linked and its wait has begun
/// ([`VmStore::begin_word_wait`]); the kernel inserts its deadline, as for
/// every wait. Every argument is checked first: a 4-octet wait's expected
/// value must fit in 32 bits.
pub fn wait<S: VmStore>(
    s: &mut S,
    t: u64,
    space: u64,
    va: u64,
    size: u64,
    expected: u64,
) -> Result<kipc::Outcome, Status> {
    let size = args::word(va, size)?;
    if size == 4 && expected > u64::from(u32::MAX) {
        return Err(Status::InvalidArgument);
    }
    let (o, rec, page, offset) = locate(s, space, va)?;
    let frame = object::page_frame(s, &rec, page).ok_or(Status::NotResident)?;
    if read_word(s, frame, va & (PAGE_SIZE - 1), size) != expected {
        return Err(Status::ValueChanged);
    }
    let arrival = s.next_arrival();
    let root = s.word_bucket(bucket_of(o));
    link(s, root, t, (o.0, offset, arrival));
    s.begin_word_wait(t);
    Ok(kipc::Outcome::Blocked)
}

/// `Wake`: wakes up to `count` waiters of the word at `va` of the address
/// space `space`, in arrival order, each with "ok", ticking `budget` once
/// for each (module docs). Returns how many it woke: at a preemption point
/// it stops there, and isn't made again. The address must be aligned to 4,
/// and a mapping must cover it; its page needn't be resident.
pub fn wake<S: VmStore, P: Pending>(
    s: &mut S,
    space: u64,
    va: u64,
    count: u64,
    budget: &mut Budget<P>,
) -> Result<u64, Status> {
    args::word(va, 4)?;
    let (o, _, _, offset) = locate(s, space, va)?;
    let root = s.word_bucket(bucket_of(o));
    let mut woken = 0;
    while woken < count {
        let Some(t) = first_at(s, root, o.0, offset) else {
            break;
        };
        unlink(s, t);
        s.end_word_wait(t, WordEnd::Woken);
        woken += 1;
        // The wake comes before the check, so every call makes progress.
        if budget.tick(1).is_err() {
            break;
        }
    }
    Ok(woken)
}

/// How a word wait ends, besides a deadline or a cancel, which are
/// donation's.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WordEnd {
    /// A Wake: "ok".
    Woken,
    /// Its object was destroyed: "object destroyed" (K30).
    Destroyed,
}

/// Donation's `cancel_other` for a word wait, at its deadline, a cancel,
/// or the thread's destruction: it leaves its tree. Donation ends the wait.
pub fn cancel<M: PhysWords>(mem: &mut M, t: u64) {
    unlink(mem, t);
}

/// One unit of a destroyed object's teardown: wakes the first waiter of a
/// word of `o`, "object destroyed". Returns false when none is left.
pub fn drain_unit<S: VmStore>(s: &mut S, o: Obj) -> bool {
    let root = s.word_bucket(bucket_of(o));
    let Some(t) = first_of(s, root, o.0) else {
        return false;
    };
    unlink(s, t);
    s.end_word_wait(t, WordEnd::Destroyed);
    true
}

/// The waiters of `o`'s words, in key order, up to `out.len()`: for the
/// tests and the checker. Returns how many it wrote.
pub fn waiters_of<M: PhysWords>(mem: &M, root: u64, o: Obj, out: &mut [u64]) -> usize {
    let mut n = first_of(mem, root, o.0).unwrap_or(NIL);
    let mut k = 0;
    while n != NIL && k < out.len() && key_of(mem, n).0 == o.0 {
        out[k] = n;
        k += 1;
        n = tree::next(&View(mem), n);
    }
    k
}

/// Checks the bucket rooted at `root`, bucket number `i`, for
/// [`crate::check::words`]: a red-black tree in key order, each of whose
/// waiters names this root, and whose object hashes here. Returns the
/// waiters it holds.
pub fn check_bucket<M: PhysWords>(mem: &M, root: u64, i: u64, limit: usize) -> Option<usize> {
    let n = tree::check(&View(mem), mem.read(root), limit).ok()?;
    let mut at = tree::first(&View(mem), mem.read(root));
    while at != NIL {
        if mem.read(at + T_BUCKET) != root || bucket_of(Obj(key_of(mem, at).0)) != i {
            return None;
        }
        at = tree::next(&View(mem), at);
    }
    Some(n)
}
