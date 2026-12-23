// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The node's memory, until the memory server has it (ADR 0074; C19, C83).
//!
//! `aspis_boot::originals` picks what becomes what:
//!
//! 1. **The bank**, one original, in two halves. The root server's half
//!    gives, in this order, 8 MiB for the SMMUv3's tables (C20a), 1 MiB for
//!    the interrupt controller's, and then the root server's own objects.
//!    The largest comes first, since each lies at a multiple of its size.
//!    The other half gives the entries' service jobs ([`crate::jobs`]).
//! 2. **The store's originals**, which back the pages of every job.
//! 3. **The rest**, untouched, which [`Memory::take_pool`] hands out once.
//!    Until then nothing is made from one, so every one stays a root of the
//!    derivation tree (ADR 0074, rule 2). The memory server gets them all as
//!    it starts ([`hand_over`]).
//!
//! **Two lend from the root job's pages besides the memory server:** B, what
//! a spawn is short of, and K, to a job that isn't registered there. Once the
//! memory server serves, both leave what it promises to the jobs that it
//! knows ([`floor`]).

use core::cell::Cell;
use core::sync::atomic::{AtomicBool, Ordering::Acquire, Ordering::Release};

use aspis_boot::ENTRIES;
use aspis_boot::check::{BATCH_PAGES, MIN_LOW_WATERMARK_PAGES};
use aspis_boot::manifest::types::{Entry, Manifest};
use aspis_boot::originals::{Originals, pages};
use aspis_memory::handover::{self, Kept};
use aspis_memory::pieces::ORIGINALS;
use aspis_memory::settings::Wanted;
use aspis_rt::interfaces::cnode::v1::{self as cnode, types::Rights};
use aspis_rt::interfaces::job::v1::{self as job, plain::JobDetails, types::Unit};
use aspis_rt::kernel::{CNode, Job, Memory as Object};
use aspis_rt::slots::{CSlot, Slots};
use aspis_rt::start::Start;
use aspis_rt::untyped::{Piece, Pool, placed};
use aspis_rt::window::Rw;
use aspis_startup_block::{MAX_PIECES, Untyped};
use idl_rt::error::CallError;
use idl_rt::kernel::Slot;

use crate::entry::Starts;
use crate::routes::Answer;
use crate::slots::{Place, move_into};

pub use aspis_boot::check::FLOOR_PAGES;

/// The same, while the entry that asks is starting. Then only B can be
/// asking, as it writes the new process's pages, and a refusal would be a
/// fault of B's, which stops the node.
pub const STARTING_FLOOR_PAGES: u64 = 64;

/// The piece for the SMMUv3's tables: QEMU's need 8 MiB.
const SMMU_BITS: u8 = 23;
/// The first piece tried for the interrupt controller's tables: QEMU's need
/// 1 MiB. The kernel says if a machine's need more.
const ITS_BITS: u8 = 20;

/// What B knows of the node's memory.
pub struct Memory<'b> {
    /// The pieces the boot gave, whose order `originals` goes by.
    pieces: Untyped<'b>,
    originals: Originals<MAX_PIECES>,
    /// Whether [`Memory::take_pool`] gave the rest.
    given: bool,
    /// What is left of the root server's half of the bank.
    pub own: Pool<1>,
    /// The entries' half.
    pub entries: Piece,
    /// For [`crate::devices::setup_smmu`].
    pub smmu: Piece,
    /// For [`crate::devices::setup_its`].
    pub its: Piece,
}

/// The pool's originals: RAM, untouched, each a root of the derivation tree.
pub struct Rest<'b> {
    start: &'b Start<'b>,
    originals: Originals<MAX_PIECES>,
    /// Whether the memory server has them.
    given: Cell<bool>,
}

impl Rest<'_> {
    /// Each one's capability address, its physical address and its size as a
    /// power of two, from the lowest address up. One whose physical address
    /// the startup block doesn't say is left out: nobody could lend it.
    fn iter(&self) -> impl Iterator<Item = (u64, u64, u8)> + '_ {
        let pieces = self.start.block.untyped.iter().flat_map(|u| u.iter());
        // Both walks go in the same order, and the second leaves some out.
        let mut places = pieces.enumerate();
        placed(self.start).filter_map(move |(at, _, base)| {
            let (place, _) = places.find(|&(_, (a, _))| a == at)?;
            Some((at, base, self.originals.at(place)?))
        })
    }

    /// Whether some of the originals that the memory server has taken out of
    /// its keep node, `node`, have `pages` pages in all: what the store may
    /// have grown by. The server may have others of them out, to lend from.
    pub fn may_have_given(&self, pages: u64, node: &CSlot, radix: u8) -> bool {
        let node = CNode::from(Slot(node.address));
        let mut out = Originals::<ORIGINALS>::of(core::iter::empty());
        if self.given.get() {
            let sizes = self.iter().take(ORIGINALS).enumerate();
            // An empty slot has the kind `none`.
            let is_out = |n: usize| {
                cnode::Calls::identify(&node, n as u64, radix)
                    .is_ok_and(|r| r.kind == cnode::types::Kind::NONE)
            };
            let sizes = sizes.map(|(n, (_, _, bits))| (bits, !is_out(n)));
            out = Originals::of(sizes);
        }
        out.adds_up(pages)
    }
}

/// Carves a piece into a slot of its own.
fn carve(from: &mut Pool<1>, slots: &mut Slots, bits: u8, what: &str) -> Piece {
    let Some(slot) = slots.alloc() else {
        panic!("no slot for {what}");
    };
    match from.carve(bits, &slot) {
        Ok(p) => p,
        Err(e) => panic!("no memory for {what}: {e:?}"),
    }
}

/// A pool of one piece.
fn pool(piece: (u64, u8)) -> Pool<1> {
    let mut p = Pool::new();
    p.add(piece.0, piece.1, false);
    p
}

impl<'b> Memory<'b> {
    /// Takes the bank and divides it (module docs), with slots of the root
    /// CNode's for the pieces.
    pub fn take(start: &mut Start<'b>) -> Memory<'b> {
        let Some(pieces) = start.block.untyped else {
            panic!("the boot gave no memory");
        };
        let mut originals = Originals::of(pieces.iter().map(|(_, p)| (p.bits, p.device)));
        let bank = originals.take_bank();
        let bank = bank.and_then(|(place, bits)| Some((pieces.iter().nth(place)?.0, bits)));
        let Some((bank, bits)) = bank else {
            panic!("no piece of memory is large enough for the root server");
        };
        let slots = &mut start.slots;
        let mut whole = pool((bank, bits));
        let mut half = |what| carve(&mut whole, slots, bits - 1, what);
        let (own, entries) = (half("the root server"), half("the entries' jobs"));
        let mut own = pool((own.slot, own.bits));
        let smmu = carve(&mut own, slots, SMMU_BITS, "the SMMUv3's tables");
        let its = carve(
            &mut own,
            slots,
            ITS_BITS,
            "the interrupt controller's tables",
        );
        Memory {
            pieces,
            originals,
            given: false,
            own,
            entries,
            smmu,
            its,
        }
    }

    /// Gives the root job's store originals until the job has `need` free
    /// pages: what the manifest reserves, and the headroom that is lent.
    /// Returns the free pages.
    pub fn fill_store(&mut self, root: &Job, need: u64) -> u64 {
        loop {
            let free = free_pages(root);
            let Some(short) = need.checked_sub(free).filter(|&n| n > 0) else {
                return free;
            };
            let next = self.originals.take_for(short);
            let next = next.and_then(|(place, _)| self.pieces.iter().nth(place));
            let Some((original, piece)) = next else {
                panic!("the manifest needs {need} pages, and {short} are missing");
            };
            if let Err(e) = job::Calls::give_root(root, Slot(original)) {
                panic!("the store took no piece of 2^{} octets: {e:?}", piece.bits);
            }
        }
    }

    /// How many originals the rest has, and their pages in all.
    pub fn rest(&self) -> (usize, u64) {
        let all = self.originals.iter();
        all.fold((0, 0), |(n, sum), (_, bits)| (n + 1, sum + pages(bits)))
    }

    /// One original of the pool's, for the boot test's keep node
    /// ([`crate::jobs`]). The pool doesn't have it any more.
    #[cfg(aspis_test_build)]
    pub fn take_one(&mut self) -> Option<u64> {
        let (place, _) = self.originals.take_for(1)?;
        Some(self.pieces.iter().nth(place)?.0)
    }

    /// Leaves the pool only its `n` largest originals, for the boot test
    /// ([`crate::jobs::pool_originals`]). The others stay unused.
    #[cfg(aspis_test_build)]
    pub fn keep_largest(&mut self, n: usize) {
        self.originals.keep_largest(n);
    }

    /// The pool: every original that is still untouched, once. The store
    /// must be full by then, since [`Memory::fill_store`] can take no more
    /// after.
    pub fn take_pool(&mut self, start: &'b Start<'b>) -> Option<Rest<'b>> {
        if core::mem::replace(&mut self.given, true) {
            return None;
        }
        let none = Originals::of(core::iter::empty());
        Some(Rest {
            start,
            originals: core::mem::replace(&mut self.originals, none),
            given: Cell::new(false),
        })
    }
}

/// The pages a job may still use without borrowing.
pub fn free_pages(of: &Job) -> u64 {
    match job::Calls::info(of) {
        Ok(i) => i.details.free,
        Err(e) => panic!("can't read a job's accounts: {e:?}"),
    }
}

/// Sets where the kernel sends a job's memory requests. `endpoint` is a copy
/// with the badge that names the job to whoever receives them: K, with
/// `aspis_boot::badge::Message::Memory`, until the job is registered with the
/// memory server ([`crate::lending`]), which answers from then on.
pub fn set_job_endpoint(of: &Job, endpoint: u64) -> Result<(), u32> {
    job::Calls::set_memory_endpoint(of, Some(Slot(endpoint))).map_err(|e| code(&e))
}

/// The pages of a job that something is in: its objects' pages, and the
/// kernel's records and translation tables. 0 if it can't be asked.
pub fn used_pages(of: &Job) -> u64 {
    match job::Calls::info(of) {
        Ok(i) => i.details.frames + i.details.slab + i.details.tables,
        Err(_) => 0,
    }
}

/// The root job's own reservation, if what it has and what it lent to `jobs`
/// add up to that, as they must while these are all the jobs that borrow
/// (`kjob`'s fourth invariant). It stays the same for as long as the root
/// server runs, but for the originals that the memory server gives the store,
/// since each job that ends gives back what it borrowed. A piece isn't
/// counted: its pages are the memory server's, and were never the store's.
///
/// Otherwise the sum, and what it should have been. The memory server lends
/// and takes back meanwhile, so it is made again up to [`COUNTS`] times.
pub fn root_and_lent(root: &Job, jobs: impl Fn(usize) -> Job) -> Result<u64, (u64, u64)> {
    let lent = |n| {
        job::Calls::info(&jobs(n))
            .map_or(0, |i| i.borrowed.saturating_sub(i.details.piece_borrowed))
    };
    let mut last = (0, 0);
    for _ in 0..COUNTS {
        let Ok(is) = job::Calls::info(root) else {
            continue;
        };
        let sum = held(&is.details) + (0..ENTRIES).map(lent).sum::<u64>();
        if sum == is.reserved {
            return Ok(sum);
        }
        last = (sum, is.reserved);
    }
    Err(last)
}

/// How often [`root_and_lent`] counts at the most.
const COUNTS: usize = 50;

/// The pages that a job itself holds.
fn held(is: &JobDetails) -> u64 {
    is.free + is.frames + is.slab + is.tables + is.piece_reserved + is.piece_borrowed
}

/// The pages that jobs below this one hold, whether the root server knows
/// them or not.
pub fn held_below(of: &Job) -> Option<u64> {
    let is = job::Calls::info(of).ok()?.details;
    Some(is.subtree.saturating_sub(held(&is)))
}

/// The number of a job call's error, or 0.
pub fn code(e: &CallError<'_, job::errors::Error<'_>>) -> u32 {
    e.app().map_or(0, |a| a.code().into())
}

/// Why nothing was lent.
#[derive(Clone, Copy, Debug)]
pub enum NotLent {
    /// The root job would keep too few pages.
    Short,
    /// A limit of the job's, or of one above it, binds.
    AtLimit,
    /// The kernel refused, with this error's number: a limit binds, or the
    /// job is ending.
    Refused(u32),
}

/// Whether the memory server serves, so that B and K must leave it what it
/// promises.
static SERVED: AtomicBool = AtomicBool::new(false);

/// B: says whether the memory server serves.
pub fn served(is: bool) {
    SERVED.store(is, Release);
}

/// The pages that B and K leave the root job. While the memory server serves,
/// each job that it knows can still borrow [`BATCH_PAGES`] of those.
pub fn floor() -> u64 {
    if SERVED.load(Acquire) {
        MIN_LOW_WATERMARK_PAGES.into()
    } else {
        FLOOR_PAGES
    }
}

/// The same for a job that is about to start and asks for `asked` pages. The
/// memory server's promise is for it too, so its first pages may come from
/// there.
pub fn floor_of_new(asked: u64) -> u64 {
    if SERVED.load(Acquire) {
        floor() - asked.min(BATCH_PAGES)
    } else {
        floor()
    }
}

/// Lends the job at `to` `asked` pages from the root job's, or a batch if
/// that is more and fits, and leaves the root job at least `floor`.
pub fn lend(root: &Job, to: u64, asked: u64, floor: u64) -> Result<u64, NotLent> {
    let can = free_pages(root).saturating_sub(floor);
    if can < asked {
        return Err(NotLent::Short);
    }
    let lend = |pages| job::Calls::lend(root, Slot(to), Unit::PAGES, pages, 0);
    let batch = asked.max(BATCH_PAGES).min(can);
    match lend(batch) {
        // A limit that leaves room for less than a batch.
        Err(_) if batch > asked => lend(asked),
        r => r,
    }
    .map_err(|e| NotLent::Refused(code(&e)))
}

/// The job memory of the root job: what the pool's route gives. It lends to
/// a job and gives the store an original, and does nothing else to a job (ADR
/// 0058, rule 9). `to` is empty.
pub fn derive(of: &Job, to: &CSlot) -> Result<(), u32> {
    job::Calls::derive_memory(of, to.address).map_err(|e| code(&e))
}

/// The pool's route, which one entry gets. The originals go into its keep
/// node ([`hand_over`]).
pub fn route(on: &Starts<'_>) -> Answer {
    let rights = Rights(Rights::READ.0 | Rights::WRITE.0);
    Answer::of(on.pool_memory, rights)
}

/// The memory server's settings in the manifest.
fn wanted(m: &Manifest<'_>) -> Wanted {
    Wanted {
        low_watermark_pages: m.memory.low_watermark_pages,
        reclaim_within_ms: m.memory.reclaim_within_ms,
        pressure_wait_ms: m.memory.pressure_wait_ms,
        pager_within_ms: m.memory.pager_within_ms,
        lending_batch_pages: m.memory.lending_batch_pages,
    }
}

/// Gives the memory server the pool: writes the page that says where each
/// original lies (`aspis_memory::handover`) into its keep memory, and moves
/// the originals into its keep node, each into the slot of its place on the
/// page. Those that the node has no slot for go to the store.
///
/// It is done once, before the server's first run, and what fails here isn't
/// undone: without a memory server the boot ends.
pub fn hand_over(on: &Starts<'_>, e: &Entry<'_>, place: usize) -> Result<(), &'static str> {
    let rest = &on.rest;
    if rest.given.replace(true) {
        return Err("the originals were given to an earlier run");
    }
    let at = |p| on.slots.rows.slot(place, p);
    let node = at(Place::KeepNode);
    let bits = e.jobs.keep_slots_bits;
    let room = ORIGINALS.min(1usize.checked_shl(bits.into()).unwrap_or(0));

    let object = Object::from(Slot(at(Place::KeepObject).address));
    let area = on.page.take().ok_or("no addresses for the page")?;
    let page = Rw::map_in(area, object, 0).map_err(|_| "the page can't be mapped")?;
    let core = usize::from(e.thread.core) % on.cores.len();
    let kept = rest.iter().take(room).map(|(_, base, bits)| Kept {
        base,
        bits,
        used: false,
    });
    let written = handover::write(&wanted(on.m), core as u16, kept, |at, word| {
        page.write_word(at, word)
    });
    let unmapped = page.unmap();
    let count = match written {
        Ok(n) => n,
        Err(why) => {
            log!(ERROR, "the originals can't be written down: {why:?}");
            return Err("the page can't be written");
        }
    };
    unmapped.map_err(|_| "the page can't be unmapped")?;

    for (n, (from, _, _)) in rest.iter().enumerate() {
        if n < count {
            move_into(from, &node, n as u64, bits).map_err(|_| "an original can't be moved")?;
        } else if job::Calls::give_root(&on.root, Slot(from)).is_err() {
            log!(ERROR, "the store took no original past the {count} kept");
        }
    }
    Ok(())
}
