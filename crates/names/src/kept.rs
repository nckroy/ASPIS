// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A node's stored directories: [`Kept`], a [`Backing`] whose pages are the
//! storage server's (ADR 0078, rule 11; ADR 0077, rule 1).
//!
//! It stands on three small traits, and [`clients`] has them over sessions:
//!
//! - [`Storage`]: `aspis.store/1`. Pages are read and written by calls, and
//!   nothing is mapped. An access to a mapped page has no answer but the page,
//!   so one that came late would end the name service.
//! - [`Numbers`]: `aspis.sequence/1`, for the IDs of new directories. It takes
//!   a block of [`BLOCK`] when the first is needed. What a crash loses is the
//!   rest of one block.
//! - [`Randoms`]: `aspis.entropy/1`, for the 40 random bits of each ID. They
//!   are drawn when they are needed and never ahead, so that two copies of a
//!   machine that go on from one saved state don't have the same.
//!
//! The fourth, who knows the node's authority, is the start's
//! ([`Authority`](crate::start::Authority)).
//!
//! # Time
//!
//! **A change has [`CHANGE_MS`] in all,** from its first call to the answer of
//! its commit, with what is owed from before, and each call gets what is left.
//! A commit begins only with [`COMMIT_MS`] left. No client's deadline counts:
//! every call goes out apart from the request that is served, as the storage
//! server's own do. Otherwise a client in a hurry could leave a commit of
//! which nobody knows whether it was made.
//!
//! # What an error means
//!
//! | What storage says ([`Why`]) | To a change | To a commit |
//! |---|---|---|
//! | There is no room | No space | No space |
//! | It is busy, or has no row for an open object | Busy | Busy, not made |
//! | The time was over, and it never got the call | Busy | Busy, not made |
//! | It got the call, and no answer came | Busy | **Unknown** |
//! | It takes no change until it starts again | Stopped | Stopped, not made |
//! | The device failed | Failed | **Unknown** |
//! | It refuses, for any other reason | Failed | Failed, not made |
//!
//! Of these, only an unknown commit ends the process
//! ([`Directories::must_end`](crate::server::Directories::must_end)).
//!
//! **A revert may wait.** One for which there is no time is owed, of [`OWED`]
//! objects at the most. It is made before anything else begins, so no commit
//! takes along what was left. A change that comes while it can't be made isn't
//! ready either, and nothing else suffers.
//!
//! **Waiting doesn't cure every failure.** A revert that storage refuses, or
//! at which the device fails, is owed no more. Its directory alone is lost
//! for this run ([`Backing::lost`]), and all others go on.

pub mod clients;
pub mod serve;

use aspis_call::limits::Timing;
use aspis_interfaces::aspis::{
    sequence::v1::consts::MAX_BLOCK,
    store::v1::consts::{MAX_LISTED, PAGE_SIZE},
};
use aspis_object_id::{Block, Class, ObjectId, Random, Uuid};
use aspis_session::Kernel;

use crate::stored::{
    Backing, LISTED, Listed, MARK, MARKED, NotDone, Outcome, PAGE, Search, Unread,
};

/// The name service's manager number in the store: the role of its grant on
/// storage. It never changes, since every object has it.
pub const MANAGER: u32 = 0x0210;

/// How long a change may take in all, in milliseconds, as are all of these. A
/// piece of the start has as long.
pub const CHANGE_MS: u64 = 50_000;
/// How much of that has to be left for a commit to begin.
pub const COMMIT_MS: u64 = 20_000;
/// What the answer to the client may take besides, at 1% of a core.
pub const ANSWER_MS: u64 = 2_000;
/// The longest that the service may be away from its endpoint in one turn.
pub const LONGEST_TURN_MS: u64 = CHANGE_MS + ANSWER_MS;
/// How long one question for the node's authority may take.
pub const QUESTION_MS: u64 = 5_000;
/// How long the random bits of one ID may take, and how often they are asked
/// for.
pub const RANDOM_MS: u64 = 5_000;
pub const RANDOM_TRIES: u32 = 2;

/// The limits of the name service's row in the boot manifest, once its
/// directories are stored: the root server ends it if it isn't ready, doesn't
/// answer one of the calls that give a client its grant, or doesn't say that
/// it is alive.
pub const READY_WITHIN_MS: u64 = 60_000;
pub const LIVENESS_MS: u64 = 110_000;
pub const STOP_WITHIN_MS: u64 = 2_000;
/// The node's reset by its watchdog, which has to come after every liveness
/// limit (ADR 0082, rule 7).
pub const WATCHDOG_MS: u64 = 120_000;

/// The objects whose revert can be owed: those of the largest change.
pub const OWED: usize = 3;
/// How many sequence numbers a block has.
pub const BLOCK: u32 = 64;

const _: () = {
    assert!(2 * LONGEST_TURN_MS < LIVENESS_MS && LIVENESS_MS < WATCHDOG_MS);
    assert!(LONGEST_TURN_MS < READY_WITHIN_MS);
    assert!(COMMIT_MS + RANDOM_TRIES as u64 * RANDOM_MS < CHANGE_MS);
    assert!(QUESTION_MS < CHANGE_MS);
    assert!(BLOCK <= MAX_BLOCK);
    assert!(PAGE == PAGE_SIZE as usize && LISTED == MAX_LISTED as usize);
};

type Id = [u8; 32];

/// Why the storage server didn't do what it was asked (module docs).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Why {
    NoSpace,
    /// It has no time or no place for it now. Nothing happened.
    Busy,
    /// It never got the call.
    Undelivered,
    /// It got the call, or may have, and no answer came.
    Unsure,
    /// The volume takes no change until storage starts again.
    Offline,
    /// The device failed. The call may have done something.
    Failed,
    /// The page isn't what was written, or there is no such page.
    Damaged,
    NoSuchObject,
    /// Any other refusal. Nothing happened.
    Refused,
}

/// The storage server, for one manager. No call lasts longer than until the
/// count `by`.
pub trait Storage {
    /// Reads a page of an object that isn't open, whole, and says how many
    /// octets the object has.
    fn read_page(
        &mut self,
        object: &Id,
        page: u32,
        into: &mut [u8; PAGE],
        by: u64,
    ) -> Result<u64, Why>;

    /// Writes a page. What `data` leaves out is zero.
    fn write_page(&mut self, object: &Id, page: u32, data: &[u8], by: u64) -> Result<(), Why>;

    /// Makes an object of so many octets, all zero, which isn't open.
    fn create(&mut self, object: &Id, size: u64, by: u64) -> Result<(), Why>;

    fn resize(&mut self, object: &Id, size: u64, by: u64) -> Result<(), Why>;

    fn delete(&mut self, object: &Id, by: u64) -> Result<(), Why>;

    fn revert(&mut self, object: &Id, by: u64) -> Result<(), Why>;

    fn commit(&mut self, objects: &[Id], by: u64) -> Result<(), Why>;

    fn set_attribute(
        &mut self,
        object: &Id,
        attribute: u32,
        value: &[u8],
        by: u64,
    ) -> Result<(), Why>;

    /// Whether an object has this attribute with this value.
    fn has_attribute(
        &mut self,
        object: &Id,
        attribute: u32,
        value: &[u8],
        by: u64,
    ) -> Result<bool, Why>;

    /// The manager's own next objects ([`Search::objects`]).
    fn objects(
        &mut self,
        from_start: bool,
        found: &mut [Id; LISTED],
        by: u64,
    ) -> Result<Listed, Why>;
}

/// Why there are no sequence numbers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NoNumbers {
    /// Storage has no counter for the node's authority. The key service adds
    /// it together with the authority, so that is a fault of ours.
    NoSuchAuthority,
    /// No answer came, or any other error.
    Other,
}

/// Who gives out sequence numbers.
pub trait Numbers {
    /// So many numbers of an authority, which nobody else ever gets.
    fn reserve(&mut self, authority: &Uuid, count: u32, by: u64) -> Result<Block, NoNumbers>;
}

/// Who gives out random bits.
pub trait Randoms {
    /// Those of one ID, fresh. None if they don't come.
    fn draw(&mut self, by: u64) -> Option<[u8; 5]>;
}

/// What the program writes into the log, once for each cause.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Trouble {
    /// There is no number for a new directory.
    Numbers(NoNumbers),
    /// Nor random bits.
    Randoms,
    /// A revert is owed.
    Owed,
    /// One failed for good, and so did its directory.
    Lost,
    /// A change had no time left for its commit.
    Late,
}

impl Trouble {
    const ALL: [Trouble; 6] = [
        Trouble::Numbers(NoNumbers::NoSuchAuthority),
        Trouble::Numbers(NoNumbers::Other),
        Trouble::Randoms,
        Trouble::Late,
        Trouble::Owed,
        Trouble::Lost,
    ];

    fn bit(self) -> u8 {
        match self {
            Trouble::Numbers(NoNumbers::NoSuchAuthority) => 1,
            Trouble::Numbers(NoNumbers::Other) => 2,
            Trouble::Randoms => 4,
            Trouble::Owed => 8,
            Trouble::Late => 16,
            Trouble::Lost => 32,
        }
    }
}

/// The store of a node's directories (module docs).
#[derive(Debug)]
pub struct Kept<S, N, R, K> {
    storage: S,
    numbers: N,
    randoms: R,
    kernel: K,
    timing: Timing,
    node: Option<Uuid>,
    block: Option<Block>,
    page: [u8; PAGE],
    /// The page that the buffer has, as long as nobody was given the buffer.
    has: Option<(Id, u32)>,
    /// The count at which the time of the change that is under way is over.
    limit: u64,
    owed: [Option<Id>; OWED],
    /// Of those that were owed, the ones that failed for good in the last
    /// [`Backing::begin`].
    lost: [Option<Id>; OWED],
    /// What happened and wasn't asked for yet, and all that happened, a bit
    /// for each cause.
    untold: u8,
    happened: u8,
}

/// What an error of a change that isn't committed means.
const fn not_done(why: Why) -> NotDone {
    match why {
        Why::NoSpace => NotDone::NoSpace,
        // What was delivered is reverted, and storage does both in turn.
        Why::Busy | Why::Undelivered | Why::Unsure => NotDone::Busy,
        Why::Offline => NotDone::Stopped,
        Why::Failed | Why::Damaged | Why::NoSuchObject | Why::Refused => NotDone::Failed,
    }
}

/// The same of a commit.
const fn not_committed(why: Why) -> Outcome {
    match why {
        Why::Unsure | Why::Failed => Outcome::Unknown,
        why => Outcome::Not(not_done(why)),
    }
}

const fn unread(why: Why) -> Unread {
    match why {
        Why::Damaged => Unread::Damaged,
        Why::Busy | Why::Undelivered | Why::Unsure => Unread::Busy,
        Why::NoSpace | Why::Offline | Why::Failed | Why::NoSuchObject | Why::Refused => {
            Unread::Failed
        }
    }
}

const fn octets(pages: u32) -> u64 {
    pages as u64 * PAGE as u64
}

impl<S: Storage, N: Numbers, R: Randoms, K: Kernel> Kept<S, N, R, K> {
    /// It calls nobody yet.
    pub fn new(storage: S, numbers: N, randoms: R, kernel: K, timing: Timing) -> Self {
        Kept {
            storage,
            numbers,
            randoms,
            kernel,
            timing,
            node: None,
            block: None,
            page: [0; PAGE],
            has: None,
            limit: 0,
            owed: [None; OWED],
            lost: [None; OWED],
            untold: 0,
            happened: 0,
        }
    }

    /// What went wrong and wasn't told, for a line in the log. Each cause comes
    /// once in a run. One change may have more than one, so this is asked until
    /// there is none.
    pub fn trouble(&mut self) -> Option<Trouble> {
        let mut all = Trouble::ALL.into_iter();
        let next = all.find(|t| self.untold & t.bit() != 0)?;
        self.untold &= !next.bit();
        Some(next)
    }

    /// The objects whose revert is owed.
    pub fn owed(&self) -> impl Iterator<Item = &Id> {
        self.owed.iter().flatten()
    }

    fn says(&mut self, t: Trouble) {
        let new = t.bit() & !self.happened;
        self.untold |= new;
        self.happened |= new;
    }

    fn counts(&self, ms: u64) -> u64 {
        self.timing.counts(ms.saturating_mul(1_000_000))
    }

    /// The limit of the change, as long as so much of its time is left.
    fn left(&self, ms: u64) -> Option<u64> {
        let least = self.kernel.now().saturating_add(self.counts(ms));
        (least < self.limit).then_some(self.limit)
    }

    /// Reverts an object. [`NotDone::Busy`]: it may work later. Any other
    /// error stays, however often it is asked.
    fn take_back(&mut self, id: &Id) -> Result<(), NotDone> {
        let r = match self.left(0) {
            Some(by) => self.storage.revert(id, by),
            None => Err(Why::Undelivered),
        };
        match r {
            // One that isn't there has nothing to drop.
            Ok(()) | Err(Why::NoSuchObject) => Ok(()),
            // Storage has dropped it by the time it starts again.
            Err(Why::Offline) => Err(NotDone::Stopped),
            Err(Why::Busy | Why::Undelivered | Why::Unsure) => Err(NotDone::Busy),
            Err(Why::NoSpace | Why::Failed | Why::Damaged | Why::Refused) => Err(NotDone::Failed),
        }
    }

    /// Makes the reverts that are owed, or finds out that they fail for good.
    fn settle(&mut self) -> Result<(), NotDone> {
        for i in 0..OWED {
            let Some(id) = self.owed.get(i).copied().flatten() else {
                continue;
            };
            let r = self.take_back(&id);
            if matches!(r, Err(NotDone::Busy | NotDone::Stopped)) {
                return r;
            }
            if let (Some(owed), Some(lost)) = (self.owed.get_mut(i), self.lost.get_mut(i)) {
                *owed = None;
                *lost = r.is_err().then_some(id);
            }
            if r.is_err() {
                self.says(Trouble::Lost);
            }
        }
        Ok(())
    }

    /// Makes one call of a change, if there is time for it.
    fn change(
        &mut self,
        call: impl FnOnce(&mut S, &[u8; PAGE], u64) -> Result<(), Why>,
    ) -> Result<(), NotDone> {
        let by = self.left(0).ok_or(NotDone::Busy)?;
        call(&mut self.storage, &self.page, by).map_err(not_done)
    }

    /// The random bits of an ID.
    fn draw(&mut self) -> Option<Random> {
        for _ in 0..RANDOM_TRIES {
            let by = self.left(0)?;
            let own = self.kernel.now().saturating_add(self.counts(RANDOM_MS));
            if let Some(bits) = self.randoms.draw(by.min(own)) {
                return Some(Random::from_octets(bits));
            }
        }
        None
    }
}

impl<S: Storage, N: Numbers, R: Randoms, K: Kernel> Backing for Kept<S, N, R, K> {
    fn begin(&mut self) -> Result<(), NotDone> {
        let now = self.kernel.now();
        self.limit = now.saturating_add(self.counts(CHANGE_MS));
        self.has = None;
        self.lost = [None; OWED];
        self.settle()
    }

    fn lost(&mut self) -> Option<Id> {
        self.lost.iter_mut().find_map(Option::take)
    }

    /// The number is taken last, so that none is spent on an ID without
    /// random bits. Whatever fails, the client is told that it may try again.
    fn fresh(&mut self) -> Result<Id, NotDone> {
        let node = self.node.ok_or(NotDone::Busy)?;
        let Some(random) = self.draw() else {
            self.says(Trouble::Randoms);
            return Err(NotDone::Busy);
        };
        if self.block.as_ref().is_none_or(|b| b.remaining() == 0) {
            let by = self.left(0).ok_or(NotDone::Busy)?;
            match self.numbers.reserve(&node, BLOCK, by) {
                Ok(b) => self.block = Some(b),
                Err(e) => {
                    self.says(Trouble::Numbers(e));
                    return Err(NotDone::Busy);
                }
            }
        }
        let block = self.block.as_mut().ok_or(NotDone::Busy)?;
        let id = ObjectId::mint(node, block, Class::DIRECTORY, random);
        id.map(|id| id.octets()).ok_or(NotDone::Busy)
    }

    /// It reads the first page, which is the one that a reader wants next.
    fn pages(&mut self, id: &Id) -> Result<u32, Unread> {
        self.has = None;
        let by = self.left(0).ok_or(Unread::Busy)?;
        match self.storage.read_page(id, 0, &mut self.page, by) {
            Ok(size) if size.is_multiple_of(PAGE as u64) => {
                self.has = Some((*id, 0));
                u32::try_from(size / PAGE as u64).map_err(|_| Unread::Damaged)
            }
            Ok(_) => Err(Unread::Damaged),
            Err(Why::NoSuchObject) => Ok(0),
            Err(e) => Err(unread(e)),
        }
    }

    fn buffer(&mut self) -> &mut [u8] {
        self.has = None;
        &mut self.page
    }

    fn read(&mut self, id: &Id, page: u32) -> Result<(), Unread> {
        if self.has == Some((*id, page)) {
            return Ok(());
        }
        self.has = None;
        let by = self.left(0).ok_or(Unread::Busy)?;
        let r = self.storage.read_page(id, page, &mut self.page, by);
        r.map(drop).map_err(unread)
    }

    fn write(&mut self, id: &Id, page: u32) -> Result<(), NotDone> {
        self.change(|s, data, by| {
            // A header's page is short, and then so is the message.
            let end = data.iter().rposition(|o| *o != 0).map_or(0, |i| i + 1);
            s.write_page(id, page, data.get(..end).unwrap_or(data), by)
        })
    }

    fn create(&mut self, id: &Id, pages: u32) -> Result<(), NotDone> {
        self.change(|s, _, by| s.create(id, octets(pages), by))
    }

    fn resize(&mut self, id: &Id, pages: u32) -> Result<(), NotDone> {
        self.change(|s, _, by| s.resize(id, octets(pages), by))
    }

    fn delete(&mut self, id: &Id) -> Result<(), NotDone> {
        self.change(|s, _, by| s.delete(id, by))
    }

    fn mark(&mut self, id: &Id) -> Result<(), NotDone> {
        self.change(|s, _, by| s.set_attribute(id, MARK, &MARKED, by))
    }

    fn revert(&mut self, id: &Id) -> Result<(), NotDone> {
        let r = self.take_back(id);
        if r == Err(NotDone::Failed) {
            self.says(Trouble::Lost);
        }
        if r == Err(NotDone::Busy) && !self.owed().any(|o| o == id) {
            // A change has no more objects than there is room for, and none
            // begins before this is empty.
            let free = self.owed.iter_mut().find(|o| o.is_none());
            *free.ok_or(NotDone::Failed)? = Some(*id);
            self.says(Trouble::Owed);
        }
        r
    }

    fn commit(&mut self, ids: &[Id]) -> Outcome {
        let Some(by) = self.left(COMMIT_MS) else {
            self.says(Trouble::Late);
            return Outcome::Not(NotDone::Busy);
        };
        match self.storage.commit(ids, by) {
            Ok(()) => Outcome::Done,
            Err(e) => not_committed(e),
        }
    }
}

impl<S: Storage, N: Numbers, R: Randoms, K: Kernel> Search for Kept<S, N, R, K> {
    /// The rest of a block of another authority's numbers is of no use.
    fn has_authority(&mut self, node: &Uuid) {
        if self.node.replace(*node) != Some(*node) {
            self.block = None;
        }
    }

    fn objects(&mut self, from_start: bool, found: &mut [Id; LISTED]) -> Result<Listed, Unread> {
        let by = self.left(0).ok_or(Unread::Busy)?;
        let r = self.storage.objects(from_start, found, by);
        r.map_err(unread)
    }

    fn is_marked(&mut self, id: &Id) -> Result<Option<bool>, Unread> {
        let by = self.left(0).ok_or(Unread::Busy)?;
        match self.storage.has_attribute(id, MARK, &MARKED, by) {
            Ok(is) => Ok(Some(is)),
            Err(Why::NoSuchObject) => Ok(None),
            Err(e) => Err(unread(e)),
        }
    }
}
