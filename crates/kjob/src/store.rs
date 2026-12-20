// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The node's store of free pages, which the root job holds (ADR 0058,
//! rules 1, 3 and 4; ADR 0047, rule 3; kernel specification, "Job memory",
//! K02, K03, K05, K56).
//!
//! **One store, and counts per job.** Every free page of the node is in
//! one store, and a job's free pages are a count over it
//! ([`crate::object::FREE`]): the store's size is the sum of every job's
//! free count. Pages are fungible, so lending, carving and taking back
//! pages move counts, in O(1), and never pages; a fault takes any page of
//! the store for its job, so which pages a fault uses first (K05) doesn't
//! arise, and a reservation, a count, is never taken.
//!
//! **Fault pages only.** The store serves what faults, translation tables,
//! slab pages and the kernel's records take for a job with no caller
//! naming any page. It never cuts or holds a job's untyped pieces: each is
//! made from its giver's untyped capability, as in seL4
//! ([`crate::piece`]). seL4 has user code retype every frame and table;
//! ADR 0047, rule 3 lists the store as one of the ways ASPIS's pieces
//! differ from seL4's.
//!
//! **What it holds.**
//!
//! - The boot pieces given to the root job ([`give`]), in the 128 slots of
//!   a kernel page, each an original that no lookup reaches, so no process
//!   can revoke or retype it. A boot piece's watermark is how far the store
//!   has cut it into pages: above it is untaken space, which is zero.
//! - One list of free pages, threaded through their first words. A page on
//!   the list is zero but for that word, which is cleared as it leaves.
//!
//! **Taking** a page pops the list, else cuts one page from untaken space:
//! O(1), plus a scan of at most 128 boot pieces. **Returning** a page
//! clears it and pushes it ([`crate::accounts::give_page`]).
//!
//! The store takes only whole, untouched boot originals and never gives
//! pages back, so the root server divides the node's RAM between fault
//! pages and untyped memory at boot, and later can move RAM into the store
//! only as originals it has never used, and never back out (kernel
//! specification, K03 and K04: an open item for C19 and C83).
//!
//! The store's header is in the root job's record ([`crate::object::STORE`]):
//!
//! | Offset | Bytes | Field |
//! |---|---|---|
//! | 0x600 | 8 | The head of the list of free pages |
//! | 0x608 | 8 | Root-job untyped memory bound as reserved pieces ([`crate::object::BOUND_RESERVED`]) |
//! | 0x610 | 8 | Root-job untyped memory bound as borrowed pieces ([`crate::object::BOUND_BORROWED`]) |
//! | 0x618 | 96 | Spare |
//! | 0x678 | 8 | Pages on the list |
//! | 0x680 | 8 | The boot pieces' slot page |
//! | 0x688 | 8 | Boot pieces held |
//! | 0x690 | 8 | The first boot piece that may have untaken space |
//! | 0x698 | 8 | Pages given to the root job: G (ADR 0058, rule 1) |
//! | 0x6a0 | 8 | Untaken pages |
//! | 0x6a8 | 8 | The head of the list of deferred ends ([`crate::object::DEFERRED`]) |
//! | 0x6b0 | 8 | Job units running a deletion ([`crate::object::IN_UNIT`]) |

use kcap::SlotRef;
use kcap::cap::Cap;
use kcap::mdb;
use kcap::slot::{self, Mem};

use crate::object::{self, STORE};
use crate::{Error, Job, NIL, PAGE_SIZE};

/// The most boot pieces the store holds: one page of slots.
pub const MAX_BOOT_PIECES: u64 = 128;

const HEAD: u64 = STORE;
const LISTED: u64 = STORE + 0x78;
const SLOTS: u64 = STORE + 0x80;
const COUNT: u64 = STORE + 0x88;
const CURSOR: u64 = STORE + 0x90;
const GIVEN: u64 = STORE + 0x98;
const UNTAKEN: u64 = STORE + 0xa0;
const _: () = assert!(UNTAKEN + 8 == object::DEFERRED);
const _: () = assert!(HEAD + 8 == object::BOUND_RESERVED);
const _: () = assert!(object::BOUND_BORROWED + 8 <= LISTED);

/// Sets the store up in the root job's record, with its boot pieces' slots
/// in the zeroed page at `slot_page`.
pub fn init<M: Mem>(m: &mut M, root: Job, slot_page: u64) {
    object::set(m, root, SLOTS, slot_page);
}

/// The slot that holds boot piece `i`.
pub fn boot_slot<M: Mem>(m: &M, root: Job, i: u64) -> SlotRef {
    SlotRef(object::get(m, root, SLOTS)).offset(i)
}

/// How many boot pieces the store holds.
pub fn boot_count<M: Mem>(m: &M, root: Job) -> u64 {
    object::get(m, root, COUNT)
}

/// The pages given to the root job, G.
pub fn given<M: Mem>(m: &M, root: Job) -> u64 {
    object::get(m, root, GIVEN)
}

/// The store's untaken pages: what no page has been cut from yet.
pub fn untaken<M: Mem>(m: &M, root: Job) -> u64 {
    object::get(m, root, UNTAKEN)
}

/// The store's size in pages: listed and untaken. It equals the sum of
/// every job's free count (invariant 1, [`crate::check`]).
pub fn size<M: Mem>(m: &M, root: Job) -> u64 {
    object::get(m, root, LISTED) + object::get(m, root, UNTAKEN)
}

/// Moves the RAM untyped capability in `from` into the store, with its
/// place in the derivation tree, and returns its pages: the production
/// give (JOB_GIVE_ROOT). It must be a boot original (depth 0), so no
/// revoke can reach the store's slot while jobs hold its pages; the root
/// job's (job field 0); with no children and a watermark of 0, so all of
/// it is zero and untaken; and the store must have a free slot. Else
/// [`Error::Invalid`], with nothing changed. The caller credits the root
/// job ([`crate::accounts::give_root`]).
pub fn give<M: Mem>(m: &mut M, root: Job, from: SlotRef) -> Result<u64, Error> {
    let n = boot_count(m, root);
    if n >= MAX_BOOT_PIECES {
        return Err(Error::Invalid);
    }
    let Cap::Untyped {
        bits,
        device: false,
        watermark: 0,
        job: 0,
        piece: None,
        ..
    } = slot::cap(m, from)
    else {
        return Err(Error::Invalid);
    };
    if bits < 12 || slot::read(m, from).depth != 0 || mdb::has_children(m, from) {
        return Err(Error::Invalid);
    }
    let dst = boot_slot(m, root, n);
    mdb::move_slot(m, from, dst);
    object::set(m, root, COUNT, n + 1);
    let p = 1u64 << (bits - 12);
    object::add(m, root, GIVEN, p);
    object::add(m, root, UNTAKEN, p);
    Ok(p)
}

/// Pushes the zeroed page at `pa` onto the list.
pub fn push<M: Mem>(m: &mut M, root: Job, pa: u64) {
    let h = object::get(m, root, HEAD);
    m.write_word(pa, h);
    object::set(m, root, HEAD, pa);
    object::add(m, root, LISTED, 1);
}

fn pop<M: Mem>(m: &mut M, root: Job) -> Option<u64> {
    let h = object::get(m, root, HEAD);
    if h == NIL {
        return None;
    }
    let next = m.read_word(h);
    m.write_word(h, 0);
    object::set(m, root, HEAD, next);
    object::sub(m, root, LISTED, 1);
    Some(h)
}

/// Cuts one page from a boot piece's untaken space.
fn cut<M: Mem>(m: &mut M, root: Job) -> Option<u64> {
    let n = boot_count(m, root);
    let mut i = object::get(m, root, CURSOR);
    while i < n {
        let s = boot_slot(m, root, i);
        let cap = slot::cap(m, s);
        if let Cap::Untyped {
            base,
            bits,
            watermark,
            ..
        } = cap
            && watermark < 1 << bits
        {
            slot::set_cap(m, s, cap.with_watermark(watermark + PAGE_SIZE));
            object::sub(m, root, UNTAKEN, 1);
            return Some(base + watermark);
        }
        // Every piece up to i is cut to its end.
        i += 1;
        object::set(m, root, CURSOR, i);
    }
    None
}

/// Takes one zeroed page from the store, or `None` if it is empty.
pub fn take_page<M: Mem>(m: &mut M, root: Job) -> Option<u64> {
    pop(m, root).or_else(|| cut(m, root))
}

/// Whether the page at `pa` was cut from one of the store's boot pieces:
/// inside one, below its watermark.
fn cut_from<M: Mem>(m: &M, root: Job, pa: u64) -> bool {
    (0..boot_count(m, root)).any(|i| {
        matches!(
            slot::cap(m, boot_slot(m, root, i)),
            Cap::Untyped { base, watermark, .. } if pa >= base && pa - base < watermark
        )
    })
}

/// Walks the list, and returns the pages on it, checking each is page
/// aligned and was cut from one of the store's boot pieces, and that there
/// are at most `limit`, so a page pushed twice, which links the list into
/// a cycle, ends the walk. For tests and the kernel's debug checks:
/// O(n · boot pieces).
pub fn walk<M: Mem>(m: &M, root: Job, limit: u64) -> Result<u64, Error> {
    walk_with(m, root, limit, |_| {})
}

/// [`walk`], calling `f` with each page on the list.
pub fn walk_with<M: Mem>(
    m: &M,
    root: Job,
    limit: u64,
    mut f: impl FnMut(u64),
) -> Result<u64, Error> {
    let mut total = 0;
    let mut b = object::get(m, root, HEAD);
    while b != NIL {
        if total >= limit || !b.is_multiple_of(PAGE_SIZE) || !cut_from(m, root, b) {
            return Err(Error::Corrupt);
        }
        total += 1;
        f(b);
        b = m.read_word(b);
    }
    if total != object::get(m, root, LISTED) {
        return Err(Error::Corrupt);
    }
    Ok(total)
}
