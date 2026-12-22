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
//! - The boot pieces given to the root job ([`give`]), in a growing list of
//!   slot pages, each piece an original that no lookup reaches, so no
//!   process can revoke or retype it. A boot piece's watermark is how far
//!   the store has cut it into pages: above it is untaken space, which is
//!   zero.
//! - One list of free pages, threaded through their first words. A page on
//!   the list is zero but for that word, which is cleared as it leaves.
//!
//! **The slot pages** (C19a; ADR 0074, rule 1; K03). The first is a boot
//! page: 128 slots, all for boot pieces. Every later one is the first page
//! of a boot piece: the original that finds no free slot supplies it, and
//! goes into slot 1 of the page itself, its watermark past the page, so the
//! page is never cut. So a give never fails for want of a slot, and needs
//! no other memory. Slot 0 of a later page is no slot but its link: the
//! address of the next slot page, 0 in the last, then three zero words. The
//! first page has no room for a link, so its next is in the header. A later
//! slot page belongs to no job and isn't fault memory, so [`GIVEN`] and
//! [`UNTAKEN`] leave it out: the pieces' sizes sum to `GIVEN` plus the
//! later slot pages ([`check`]). A 4 KiB original that supplies a page
//! gives no fault page, only 126 more slots.
//!
//! **Taking** a page pops the list, else cuts one page from untaken space.
//! The cut keeps a cursor, which only moves forward: past it, the only
//! pieces with nothing to cut are 4 KiB ones that supplied a slot page, at
//! most one in 127, so a take steps over few of them, and over each piece
//! once ever. **Returning** a page clears it and pushes it
//! ([`crate::accounts::give_page`]).
//!
//! The store takes only whole boot originals with nothing derived from
//! them, reset first ([`give`]), and never gives pages back, so RAM moves
//! into the store in steps of an original, at most 64 MiB, and never back
//! out (ADR 0074, rules 1 and 3; kernel specification, K03 and K04).
//!
//! The store's header is in the root job's record ([`crate::object::STORE`]):
//!
//! | Offset | Bytes | Field |
//! |---|---|---|
//! | 0x600 | 8 | The head of the list of free pages |
//! | 0x608 | 8 | Root-job untyped memory bound as reserved pieces ([`crate::object::BOUND_RESERVED`]) |
//! | 0x610 | 8 | Root-job untyped memory bound as borrowed pieces ([`crate::object::BOUND_BORROWED`]) |
//! | 0x618 | 8 | The second slot page, the first later one; 0 if none |
//! | 0x620 | 8 | The last slot page, which holds the next free slot |
//! | 0x628 | 8 | The next free slot in it; 128 when it is full |
//! | 0x630 | 8 | The slot page of the first boot piece that may have untaken space |
//! | 0x638 | 8 | Later slot pages |
//! | 0x640 | 56 | Spare |
//! | 0x678 | 8 | Pages on the list |
//! | 0x680 | 8 | The boot pieces' first slot page |
//! | 0x688 | 8 | Boot pieces held |
//! | 0x690 | 8 | That piece's slot in its slot page (0x630) |
//! | 0x698 | 8 | Pages given to the root job: G (ADR 0058, rule 1) |
//! | 0x6a0 | 8 | Untaken pages |
//! | 0x6a8 | 8 | The head of the list of deferred ends ([`crate::object::DEFERRED`]) |
//! | 0x6b0 | 8 | Job units running a deletion ([`crate::object::IN_UNIT`]) |

use kcap::cap::Cap;
use kcap::mdb;
use kcap::slot::{self, Mem};
use kcap::{SLOT_SIZE, SlotRef};

use crate::object::{self, STORE};
use crate::{Error, Job, NIL, PAGE_SIZE};

/// Slots in a page.
const PAGE_SLOTS: u64 = PAGE_SIZE / SLOT_SIZE;
/// The boot pieces the first slot page holds.
pub const FIRST_PAGE_SLOTS: u64 = PAGE_SLOTS;
/// The boot pieces each later slot page holds, in slots 1 to 127: slot 0
/// is its link (module docs).
pub const LATER_PAGE_SLOTS: u64 = PAGE_SLOTS - 1;

const HEAD: u64 = STORE;
const SECOND: u64 = STORE + 0x18;
const TAIL: u64 = STORE + 0x20;
const TAIL_INDEX: u64 = STORE + 0x28;
const CURSOR_PAGE: u64 = STORE + 0x30;
const SLOT_PAGES: u64 = STORE + 0x38;
const LISTED: u64 = STORE + 0x78;
const SLOTS: u64 = STORE + 0x80;
const COUNT: u64 = STORE + 0x88;
const CURSOR: u64 = STORE + 0x90;
const GIVEN: u64 = STORE + 0x98;
const UNTAKEN: u64 = STORE + 0xa0;
const _: () = assert!(UNTAKEN + 8 == object::DEFERRED);
const _: () = assert!(HEAD + 8 == object::BOUND_RESERVED);
const _: () = assert!(object::BOUND_BORROWED + 8 == SECOND);
const _: () = assert!(SLOT_PAGES + 8 <= LISTED);

/// Sets the store up in the root job's record, with its first boot pieces'
/// slots in the zeroed page at `slot_page`.
pub fn init<M: Mem>(m: &mut M, root: Job, slot_page: u64) {
    object::set(m, root, SLOTS, slot_page);
    object::set(m, root, TAIL, slot_page);
    object::set(m, root, CURSOR_PAGE, slot_page);
}

/// The slot page after the slot page `page`, 0 for none.
fn next_page<M: Mem>(m: &M, root: Job, page: u64) -> u64 {
    if page == object::get(m, root, SLOTS) {
        object::get(m, root, SECOND)
    } else {
        m.read_word(page)
    }
}

/// Calls `f` with each slot page the store has, in order: its address, the
/// index of its first slot for a boot piece, and how many such slots it
/// has, used or not. It stops after as many pages as the header counts, so
/// a corrupt link never makes it loop ([`check`] finds one).
pub fn for_each_slot_page<M: Mem>(m: &M, root: Job, mut f: impl FnMut(u64, u64, u64)) {
    f(object::get(m, root, SLOTS), 0, FIRST_PAGE_SLOTS);
    let mut page = object::get(m, root, SECOND);
    for _ in 0..slot_pages(m, root) {
        if page == NIL {
            return;
        }
        f(page, 1, LATER_PAGE_SLOTS);
        page = m.read_word(page);
    }
}

/// Calls `f` with the slot of each boot piece the store holds, in the order
/// they were given.
pub fn for_each_slot<M: Mem>(m: &M, root: Job, mut f: impl FnMut(SlotRef)) {
    let mut left = boot_count(m, root);
    for_each_slot_page(m, root, |page, first, slots| {
        let n = slots.min(left);
        for i in first..first + n {
            f(SlotRef(page).offset(i));
        }
        left -= n;
    });
}

/// The slot of boot piece `i`, in the order they were given, or `None` past
/// the last. For tests: it walks the slot pages.
pub fn boot_slot<M: Mem>(m: &M, root: Job, i: u64) -> Option<SlotRef> {
    let (mut at, mut found) = (0, None);
    for_each_slot(m, root, |s| {
        if at == i {
            found = Some(s);
        }
        at += 1;
    });
    found
}

/// How many later slot pages the store has: the first pages of boot pieces,
/// which hold slots and are no job's (module docs).
pub fn slot_pages<M: Mem>(m: &M, root: Job) -> u64 {
    object::get(m, root, SLOT_PAGES)
}

/// How many boot pieces the store holds.
pub fn boot_count<M: Mem>(m: &M, root: Job) -> u64 {
    object::get(m, root, COUNT)
}

/// The pages given to the root job, G: the boot pieces' pages but for the
/// later slot pages.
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
/// place in the derivation tree, and returns the pages it gives the root
/// job: the production give (JOB_GIVE_ROOT). It must be a boot original
/// (depth 0), so no revoke can reach the store's slot while jobs hold its
/// pages; the root job's (job field 0); with no children and a watermark of
/// 0, so all of it is zero and untaken: the caller resets it first
/// (`kcap::ops::reset`). Else [`Error::Invalid`], with nothing changed. The
/// caller credits the root job ([`crate::accounts::give_root`]).
///
/// When every slot is taken, the original's own first page becomes the next
/// slot page (module docs), and it gives one page less. A piece at physical
/// address 0 can't supply one, since 0 ends the list: it is refused then.
///
/// The caller holds the kernel lock, and there is no preemption point here:
/// the slot in the new page lies in memory the capability names, which is
/// sound only because nothing else can use the piece meanwhile.
pub fn give<M: Mem>(m: &mut M, root: Job, from: SlotRef) -> Result<u64, Error> {
    let cap = slot::cap(m, from);
    let Cap::Untyped {
        base,
        bits,
        device: false,
        watermark: 0,
        job: 0,
        piece: None,
    } = cap
    else {
        return Err(Error::Invalid);
    };
    if bits < 12 || slot::read(m, from).depth != 0 || mdb::has_children(m, from) {
        return Err(Error::Invalid);
    }
    let (tail, index) = (object::get(m, root, TAIL), object::get(m, root, TAIL_INDEX));
    let mut p = 1u64 << (bits - 12);
    if index < PAGE_SLOTS {
        mdb::move_slot(m, from, SlotRef(tail).offset(index));
        object::set(m, root, TAIL_INDEX, index + 1);
    } else {
        if base == NIL {
            return Err(Error::Invalid);
        }
        // The new page is zero, so its link says it is the last.
        let dst = SlotRef(base).offset(1);
        mdb::move_slot(m, from, dst);
        slot::set_cap(m, dst, cap.with_watermark(PAGE_SIZE));
        if tail == object::get(m, root, SLOTS) {
            object::set(m, root, SECOND, base);
        } else {
            m.write_word(tail, base);
        }
        object::set(m, root, TAIL, base);
        object::set(m, root, TAIL_INDEX, 2);
        object::add(m, root, SLOT_PAGES, 1);
        p -= 1;
    }
    object::add(m, root, COUNT, 1);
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

/// Cuts one page from a boot piece's untaken space, from the cursor on
/// (module docs).
fn cut<M: Mem>(m: &mut M, root: Job) -> Option<u64> {
    let mut page = object::get(m, root, CURSOR_PAGE);
    let mut i = object::get(m, root, CURSOR);
    let end = (object::get(m, root, TAIL), object::get(m, root, TAIL_INDEX));
    let mut got = None;
    while (page, i) != end {
        if i == PAGE_SLOTS {
            // The end of a slot page that isn't the last, so it has a next.
            page = next_page(m, root, page);
            i = 1;
            continue;
        }
        let s = SlotRef(page).offset(i);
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
            got = Some(base + watermark);
            break;
        }
        // Every piece up to this one is cut to its end.
        i += 1;
    }
    object::set(m, root, CURSOR_PAGE, page);
    object::set(m, root, CURSOR, i);
    got
}

/// Takes one zeroed page from the store, or `None` if it is empty.
pub fn take_page<M: Mem>(m: &mut M, root: Job) -> Option<u64> {
    pop(m, root).or_else(|| cut(m, root))
}

/// Whether the boot piece at `base` in slot `s` supplied the slot page `s`
/// lies in: it is slot 1 of its own first page.
fn supplied(s: SlotRef, base: u64) -> bool {
    base != NIL && s == SlotRef(base).offset(1)
}

/// Whether the page at `pa` was cut from one of the store's boot pieces:
/// inside one, below its watermark, and no slot page.
fn cut_from<M: Mem>(m: &M, root: Job, pa: u64) -> bool {
    let mut found = false;
    for_each_slot(m, root, |s| {
        if let Cap::Untyped {
            base, watermark, ..
        } = slot::cap(m, s)
        {
            found |= pa >= base && pa - base < watermark && !(pa == base && supplied(s, base));
        }
    });
    found
}

/// Checks the slot pages and the header's counts against each other, but
/// not the list ([`walk`]):
///
/// - the slot pages are as many as the header counts, and the last is the
///   one with the next free slot; each later one is the first page of the
///   boot piece in its slot 1, and the last three words of its link are 0;
/// - every slot before the next free one holds a whole RAM original of the
///   root job, a root of the tree with nothing derived from it, and every
///   slot from there on is empty;
/// - the pieces' sizes sum to the pages given and the later slot pages, and
///   what is above their watermarks to the untaken pages;
/// - no piece before the cursor has untaken space.
///
/// O(boot pieces), for tests and the kernel's debug checks.
pub fn check<M: Mem>(m: &M, root: Job) -> Result<(), Error> {
    let (tail, index) = (object::get(m, root, TAIL), object::get(m, root, TAIL_INDEX));
    let cursor = (
        object::get(m, root, CURSOR_PAGE),
        object::get(m, root, CURSOR),
    );
    let (mut ok, mut later, mut last) = (true, 0, 0);
    let (mut pieces, mut pages, mut untaken, mut passed) = (0, 0, 0, false);
    for_each_slot_page(m, root, |page, first, slots| {
        later += first;
        last = page;
        if first == 1 {
            ok &= page.is_multiple_of(PAGE_SIZE)
                && (1..4).all(|w| m.read_word(page + 8 * w) == 0)
                && matches!(
                    slot::cap(m, SlotRef(page).offset(1)),
                    Cap::Untyped { base, watermark, .. } if base == page && watermark >= PAGE_SIZE
                );
        }
        for i in first..first + slots {
            passed |= cursor == (page, i);
            let s = SlotRef(page).offset(i);
            if page == tail && i >= index {
                ok &= slot::is_empty(m, s);
                continue;
            }
            let sl = slot::read(m, s);
            let Cap::Untyped {
                bits,
                device: false,
                watermark,
                job: 0,
                piece: None,
                ..
            } = sl.cap
            else {
                ok = false;
                continue;
            };
            if bits < 12 {
                ok = false;
                continue;
            }
            ok &= sl.depth == 0
                && !mdb::has_children(m, s)
                && watermark.is_multiple_of(PAGE_SIZE)
                && watermark <= 1 << bits
                && (passed || watermark == 1 << bits);
            pieces += 1;
            pages += 1u64 << (bits - 12);
            untaken += ((1u64 << bits) - watermark.min(1 << bits)) / PAGE_SIZE;
        }
        passed |= cursor == (page, PAGE_SLOTS);
    });
    ok &= passed && last == tail && next_page(m, root, tail) == NIL;
    ok &= later == slot_pages(m, root) && pieces == boot_count(m, root);
    ok &= pages == given(m, root) + later && untaken == self::untaken(m, root);
    if ok { Ok(()) } else { Err(Error::Corrupt) }
}

/// Walks the list, and returns the pages on it, checking each is page
/// aligned, was cut from one of the store's boot pieces and is no slot page,
/// and that there are at most `limit`, so a page pushed twice, which links the list into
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
