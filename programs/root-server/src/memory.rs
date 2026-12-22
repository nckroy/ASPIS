// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The node's memory, until C83's memory server has it (ADR 0074; C19).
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
//!    derivation tree (ADR 0074, rule 2).
//!
//! C83 owns this file.

use aspis_boot::ENTRIES;
use aspis_boot::badge::Run;
use aspis_boot::originals::{Originals, pages};
use aspis_rt::interfaces::job::v1::{self as job, types::Unit};
use aspis_rt::kernel::{Endpoint, Job};
use aspis_rt::slots::Slots;
use aspis_rt::start::Start;
use aspis_rt::untyped::{Piece, Pool};
use aspis_startup_block::{MAX_PIECES, Untyped};
use idl_rt::error::CallError;
use idl_rt::kernel::Slot;

use crate::routes::Answer;

/// The free pages below which the root job lends no more: 4 MiB. Its own
/// threads' page tables come from them.
pub const FLOOR_PAGES: u64 = 1024;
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
#[allow(dead_code)] // C83 moves them.
pub struct Rest<'b> {
    pieces: Untyped<'b>,
    originals: Originals<MAX_PIECES>,
}

impl Rest<'_> {
    /// Each one's capability address and its size as a power of two.
    #[allow(dead_code)] // C83 moves them.
    pub fn iter(&self) -> impl Iterator<Item = (u64, u8)> + '_ {
        let all = self.pieces.iter().enumerate();
        // The places are in order in both.
        let mut mine = self.originals.iter().peekable();
        all.filter_map(move |(place, (address, _))| {
            mine.next_if(|&(at, _)| at == place)
                .map(|(_, bits)| (address, bits))
        })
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

    /// The pool: every original that is still untouched, once. The store
    /// must be full by then, since [`Memory::fill_store`] can take no more
    /// after.
    #[allow(dead_code)] // C83's route gives it to the memory server.
    pub fn take_pool(&mut self) -> Option<Rest<'b>> {
        if core::mem::replace(&mut self.given, true) {
            return None;
        }
        let none = Originals::of(core::iter::empty());
        Some(Rest {
            pieces: self.pieces,
            originals: core::mem::replace(&mut self.originals, none),
        })
    }
}

/// The pool's route, which one entry gets. C83 gives it what
/// [`Memory::take_pool`] returns, as the originals that they are, and says
/// here that it has.
pub fn route() -> Answer {
    Answer::NotYet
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
/// `aspis_boot::badge::Message::Memory`, until C83 registers the job with
/// the memory server, which answers from then on.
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

/// The pages that are the root job's, or lent to one of `jobs`: the same
/// count for as long as the root server runs, since each job that ends gives
/// back what it borrowed. None if it changes while it is counted.
pub fn root_and_lent(root: &Job, jobs: impl Fn(usize) -> Job) -> Option<u64> {
    let own = || free_pages(root) + used_pages(root);
    let lent = |n| job::Calls::info(&jobs(n)).map_or(0, |i| i.borrowed);
    (0..10).find_map(|_| {
        let before = own();
        let lent: u64 = (0..ENTRIES).map(lent).sum();
        (own() == before).then_some(before + lent)
    })
}

/// The number of a job call's error, or 0.
pub fn code(e: &CallError<'_, job::errors::Error<'_>>) -> u32 {
    e.app().map_or(0, |a| a.code().into())
}

/// The pages a request gets at least, if they fit (ADR 0074, rule 10).
const BATCH_PAGES: u64 = 64;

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

/// The memory endpoint that a process's own runtime gets, to ask for memory
/// itself. None for every run: nothing serves `aspis.memory` yet, and K's
/// endpoint must not be it, since the badge would let the process pose as
/// the kernel (ADR 0074, rule 5).
pub fn runtime_endpoint(_: Run) -> Option<Endpoint> {
    None
}
