// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What the service needs from outside, as traits that its program
//! implements and its tests model.
//!
//! **Every call that can wait gets the time by which it must return.** The
//! service computes it from the turn that it is in
//! ([`limits`](crate::limits)). It never comes from a client, whose hurry
//! could otherwise leave a change half known. So the program makes each of
//! these calls apart from the request that it is serving.

use alloc::boxed::Box;

use aspis_crypto::composite::{PREHASH_LEN, PUBLIC_KEY_LEN, SIGNATURE_LEN};
use aspis_object_id::{ObjectId, Uuid};
use aspis_tree::root::Date;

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

/// The monotonic clock.
pub trait Clock {
    /// The time now. It never waits.
    fn now(&mut self) -> Time;
}

/// The entropy service gave no octets: it has none yet, or it didn't answer
/// in time.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct NoEntropy;

/// The entropy service (`aspis.entropy`).
pub trait Entropy {
    /// Fills `out`, at most 512 octets.
    fn generate(&mut self, out: &mut [u8], until: Time) -> Result<(), NoEntropy>;
}

/// The time service (`aspis.time`).
pub trait Calendar {
    /// The date, or `None` if the node has none that it may rely on or if
    /// nobody answered. A change never waits for a date.
    fn date(&mut self, until: Time) -> Option<Date>;
}

/// A stored object of the service's.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub enum File {
    /// The state, whose ID is the node's well-known
    /// `aspis_object_id::well_known::authz_state`.
    State,
    /// The tree's nodes.
    Nodes,
    /// The records.
    Records,
    /// The audit log's links.
    Links,
    /// The public files: certificates and the CRL.
    Public,
    /// The segment of the audit log in this row of the state's table.
    Segment(u8),
}

/// Why the storage server didn't do what it was asked.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum StoreError {
    /// It refused, and nothing changed.
    Refused,
    /// The volume has no room. Nothing changed.
    Full,
    /// It didn't answer in time, or its disk failed in the middle. What was
    /// asked for may have happened or not.
    Unknown,
}

/// The storage server (`aspis.store`), with the files mapped.
///
/// **What is written is in the files at once, and on the disk for good only
/// once [`commit`](Self::commit) returns.** After a crash the files are as
/// they were last committed.
///
/// **`read` and `write` don't return if a page never comes.** The
/// implementation maps with a timeout of
/// [`PAGE_LIMIT`](crate::limits::PAGE_LIMIT), after which the program ends.
/// The service calls them for one page at a time, within the file's size, and
/// looks at the clock before each.
pub trait Files {
    /// Puts every file back to what was last committed: its octets and its
    /// size. A file that was made and never committed is gone. The files that
    /// were open stay open.
    fn revert(&mut self, until: Time) -> Result<(), StoreError>;

    /// Opens a file, and gives its size in octets. `None` if there is no
    /// object with this ID. Opening one that is open is allowed.
    fn open(&mut self, file: File, id: &ObjectId, until: Time) -> Result<Option<u64>, StoreError>;

    /// Closes a segment, so that not too many are open.
    fn close(&mut self, file: File, until: Time) -> Result<(), StoreError>;

    /// Makes a file of zeros and opens it. The implementation takes the ID's
    /// number from `aspis.sequence`, and `random` is its random field.
    /// [`File::State`]'s ID is well known, so nothing of `random` is in it.
    fn create(
        &mut self,
        file: File,
        random: [u8; 5],
        size: u64,
        until: Time,
    ) -> Result<ObjectId, StoreError>;

    /// Makes an open file longer. The octets that it gains are zeros.
    fn resize(&mut self, file: File, size: u64, until: Time) -> Result<(), StoreError>;

    /// Reads a part of one page.
    fn read(&mut self, file: File, at: u64, out: &mut [u8]);

    /// Writes a part of one page.
    fn write(&mut self, file: File, at: u64, octets: &[u8]);

    /// Makes every change of these files durable, or none of them.
    fn commit(&mut self, files: &[File], until: Time) -> Result<(), StoreError>;
}

/// The key service doesn't sign: the key is locked, is being made, is gone or
/// isn't this service's; or nobody answered in time. Another try may go
/// better.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct NoKey;

/// The key service (`aspis.keys`, for the tree's key).
pub trait KeyService {
    /// The node's authority, which the state's ID is under.
    fn node(&mut self, until: Time) -> Result<Uuid, NoKey>;

    /// The public key of the key that signs roots.
    fn public_key(&mut self, until: Time) -> Result<Box<[u8; PUBLIC_KEY_LEN]>, NoKey>;

    /// Signs the SHA-512 digest of a root's body, under the root's context
    /// ([`aspis_tree::root::CONTEXT`]), which the key service adds.
    fn sign(
        &mut self,
        digest: &[u8; PREHASH_LEN],
        until: Time,
    ) -> Result<Box<[u8; SIGNATURE_LEN]>, NoKey>;
}

/// Something to write into the node's log.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Note {
    /// The state or the tree isn't what it must be, and where that showed.
    /// Nothing is written over it.
    Damaged(&'static str),
    /// The state is of a format that this version doesn't know.
    UnknownFormat(u16),
    /// There is no state under the node's authority.
    NoState,
    /// Nobody said whether a commit was stored. It will be read back.
    CommitUnknown,
    /// The key service's signature of this epoch isn't right.
    WrongSignature(u64),
    /// The key service holds another key than the one that signs this epoch.
    OtherKey(u64),
}

/// Whoever wants to know what the service is doing.
pub trait Watcher {
    /// `status` or `newest` would say something else now. The program advances
    /// the eventcount of `wait_points`.
    fn changed(&mut self);

    /// Something for the log.
    fn note(&mut self, note: Note);
}

/// All of it.
pub trait World: Clock + Entropy + Calendar + Files + KeyService + Watcher {}

impl<T: Clock + Entropy + Calendar + Files + KeyService + Watcher> World for T {}
