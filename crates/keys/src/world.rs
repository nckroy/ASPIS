// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What the service needs from outside, as traits that its program
//! implements and its tests model (ADR 0086, rule 13).
//!
//! **Every call that can wait gets the time by which it must return.** The
//! service computes it, [`ENTROPY_LIMIT`] or [`STORAGE_LIMIT`] from when it
//! makes the call, and no later than [`TURN_LIMIT`] after the turn began, if
//! the program says when turns begin. It never comes from a client, whose
//! hurry could otherwise leave a change half known. So the program makes each
//! of these calls apart from the request that it is serving.

use aspis_object_id::{ObjectId, Uuid};

use crate::{emergency::EmergencyDigest, job::Job, row::PAGE};

/// A time of the monotonic clock, in nanoseconds.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub struct Time(pub u64);

impl Time {
    /// The time `nanos` later.
    pub const fn after(self, nanos: u64) -> Self {
        Self(self.0.saturating_add(nanos))
    }

    /// How long after `earlier` it is.
    pub const fn since(self, earlier: Self) -> u64 {
        self.0.saturating_sub(earlier.0)
    }
}

/// A second, in nanoseconds.
pub const SECOND: u64 = 1_000_000_000;
/// How long a call to the entropy service may take.
pub const ENTROPY_LIMIT: u64 = 5 * SECOND;
/// How long a call to the storage server may take.
pub const STORAGE_LIMIT: u64 = 60 * SECOND;

/// How long all calls of one turn of the service's thread may take together
/// ([`Keys::begin_turn`](crate::Keys::begin_turn)). A turn is a message with
/// the service's own work after it. The root server asks whether the thread
/// still answers, and the answer waits for the turn under way. So the time
/// that the thread may leave the question open has to be more than twice this
/// and the thread's own work (ADR 0082, rule 7).
pub const TURN_LIMIT: u64 = 45 * SECOND;

/// The longest piece of the slot's record that one call carries.
pub const PIECE: usize = 688;

/// The monotonic clock.
pub trait Clock {
    /// The time now.
    fn now(&mut self) -> Time;
}

/// What the entropy service refuses a request for (`aspis.entropy`,
/// `not_yet`).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Shortage {
    /// It has no physical entropy, or not enough yet. Its first seed, which
    /// `aspis.entropy` calls `gate`, counts as this too.
    Physical,
    /// It takes a new seed, after the machine was resumed or restored.
    Reseed,
}

/// Why the entropy service gave no octets.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum EntropyError {
    /// It has none to give yet.
    NotYet(Shortage),
    /// It didn't answer in time.
    NoAnswer,
}

/// What the entropy service says of the machine.
#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
pub struct Machine {
    /// How often it noticed in this boot that the machine is another one: a
    /// copy, or one that was put back to an earlier state.
    pub new_machines: u64,
    /// Which generation of a virtual machine this is, if the hypervisor
    /// says. `status` of `aspis.entropy` says only whether this platform can
    /// tell a new machine, so a program has nothing to put here yet.
    pub vm_generation: Option<[u8; 16]>,
}

/// The entropy service (`aspis.entropy`), and its eventcounts.
///
/// **It looks for a new machine when it handles a request.** So the service
/// makes a request first and reads the restore eventcount after it.
///
/// **An answer may be older than a restore** that came while it was on its
/// way (ADR 0076, rule 8). The service compares the eventcount with what it
/// was before the request, and drops the octets if it moved.
pub trait Entropy {
    /// The restore eventcount. It is read from the kernel, so it never waits.
    /// None says that it isn't there, and then it may have moved. A request
    /// is what brings it.
    fn restores(&mut self) -> Option<u64>;

    /// `status`.
    fn machine(&mut self, until: Time) -> Result<Machine, EntropyError>;

    /// `generate`: fills `out`, at most 512 octets.
    fn generate(&mut self, out: &mut [u8], until: Time) -> Result<(), EntropyError>;

    /// `generate_pr`: the same, from a generator that has just taken physical
    /// entropy. The implementation never waits for that entropy: it passes
    /// the refusal on.
    fn generate_pr(&mut self, out: &mut [u8], until: Time) -> Result<(), EntropyError>;
}

/// Why the storage server didn't do what it was asked.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum StoreError {
    /// It didn't answer in time, its session ended, or the disk failed in the
    /// middle. A change may be made or not.
    Unknown,
    /// It takes no changes, or can't say. Nothing changed.
    Offline,
    /// The staging area doesn't hold what was put there, since the storage
    /// server started again. Nothing changed.
    Staging,
    /// The authority has a counter already. Nothing changed.
    HasRow,
    /// There is no room for another authority, object or number. Nothing
    /// changed.
    Full,
    /// There is no such object.
    Gone,
    /// The disk can't read this part.
    Unreadable,
}

/// What the storage server knows of the volume.
#[derive(Clone, Default, PartialEq, Eq, Debug)]
pub struct Facts {
    /// Whether any authority has a counter.
    pub counters: bool,
    /// The disk's serial, if it has one.
    pub serial: Option<alloc::vec::Vec<u8>>,
}

/// A piece of the slot's record.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Piece {
    /// How many octets came.
    pub len: usize,
    /// How long the whole record is: 0 for an empty slot.
    pub record: usize,
}

/// The storage server: the genesis slot (`aspis.store.genesis`), the
/// counters (`aspis.sequence`), and the key table, which is one stored object
/// of [`ROWS`](crate::ROWS) pages (`aspis.store`).
///
/// The slot's pieces hold secrets. The implementation clears each message
/// buffer that one went through.
pub trait Storage {
    /// `facts`. A serial that can't be asked for is an error, and never
    /// `None`.
    fn facts(&mut self, until: Time) -> Result<Facts, StoreError>;

    /// `read`: the slot's record from `at`, as much as fits.
    fn read(&mut self, at: usize, part: &mut [u8; PIECE], until: Time)
    -> Result<Piece, StoreError>;

    /// `put`: a piece for the staging area. An error changes nothing on the
    /// disk, whichever it is.
    fn put(&mut self, at: usize, part: &[u8], until: Time) -> Result<(), StoreError>;

    /// `replace`: the staging area's record becomes the slot's. When it has
    /// returned, no copy on the disk has the old one.
    fn replace(&mut self, len: usize, until: Time) -> Result<(), StoreError>;

    /// `renew`: the same, and `authority` gets a counter in the same change.
    fn renew(&mut self, len: usize, authority: Uuid, until: Time) -> Result<(), StoreError>;

    /// `aspis.sequence`'s `reserve`: the first and the last of at most `count`
    /// numbers, which nobody gets again.
    fn reserve(
        &mut self,
        authority: Uuid,
        count: u32,
        until: Time,
    ) -> Result<(u64, u64), StoreError>;

    /// Makes the key table, with zeros in it, and commits it. It succeeds
    /// too if the object is there already: nobody else knows its ID, so an
    /// earlier try made it.
    fn make_table(&mut self, table: &ObjectId, until: Time) -> Result<(), StoreError>;

    /// A page of the key table, **as it was last committed.** An
    /// implementation that maps the object drops first what it wrote there
    /// and couldn't commit.
    fn read_row(
        &mut self,
        table: &ObjectId,
        row: usize,
        page: &mut [u8; PAGE],
        until: Time,
    ) -> Result<(), StoreError>;

    /// Writes a page of the key table and commits it. If it changes nothing,
    /// a later commit doesn't either.
    fn write_row(
        &mut self,
        table: &ObjectId,
        row: usize,
        page: &[u8; PAGE],
        until: Time,
    ) -> Result<(), StoreError>;
}

/// The thread that searches for keys.
pub trait Searcher {
    /// The record that the two threads share.
    fn job(&self) -> &Job;

    /// Wakes the thread: the job has something for it.
    fn go(&mut self);
}

/// Something to write into the log.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Note {
    /// The node has neither sign, so it can't notice that its disk was
    /// copied.
    NoSigns,
    /// A new identity is to be made, and why.
    Renewing(crate::decide::Why),
    /// A sign is there for the first time. A copy made before isn't noticed.
    Adopted,
    /// This start isn't in the slot's count, or a sign that is new isn't in
    /// the slot, since it couldn't be written.
    StartNotStored,
    /// The slot names a key table that isn't there. Its keys are lost.
    TableGone,
    /// The key table's object, before the slot names it. If the slot never
    /// does, the object is left over.
    Table(ObjectId),
    /// This search found no key.
    NothingFound,
    /// The service has stopped, and why.
    Stopped(crate::service::Problem),
    /// The slot couldn't be marked, so the next start may not know that this
    /// machine is a copy.
    MarkNotStored,
    /// The slot has another emergency key than before, or none any more. So
    /// from the next start on, the file of the root key that gave the former
    /// one opens no new copy of a crashed server's memory.
    OtherEmergency {
        /// The digest of the key that it had.
        was: EmergencyDigest,
        /// The digest of the one that it has.
        is: Option<EmergencyDigest>,
    },
}

/// Whoever wants to know what the service is doing.
pub trait Watcher {
    /// `status` or `list` would say something else now. The program advances
    /// the eventcount of `wait_points`.
    fn changed(&mut self);

    /// Something for the log. No note holds a secret.
    fn note(&mut self, note: Note);
}

/// All of it.
pub trait World: Clock + Entropy + Storage + Searcher + Watcher {}

impl<T: Clock + Entropy + Storage + Searcher + Watcher> World for T {}
