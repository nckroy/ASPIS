// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What is outside of the library: the realm's tree, the authorization
//! service, the key service, the policy decision point (PDP), the store, the
//! time service, the clocks, the entropy service and the log. The program
//! implements it, and the tests model it.
//!
//! **Every call ends by the time that it is given,** or in the time that the
//! implementation gives it. One that wasn't answered may have been carried
//! out. The provider then looks before it goes on.

use alloc::vec::Vec;
use core::fmt;

use aspis_crypto::{
    Error, Zeroizing,
    argon2::{KEY_LEN, Memory},
    composite::PREHASH_LEN,
};
use aspis_interfaces::aspis::authz::v1::{methods::submit, types};
use aspis_object_id::{Class, ObjectId};
use aspis_policy::{self as policy, Records};
use aspis_seal::SealCost;
use aspis_tree::{Hash, Path, Prefix};
use aspis_tree_replica::Time;
use idl_rt::view::{Array, Bytes, Seq, Unknown};

use crate::passphrase::{self, Salt};

/// All that is outside.
pub trait Outside {
    // ---- The realm's tree ---------------------------------------------------

    /// The newest signed tree, if anything may be decided on it now
    /// (`Replica::decide_on`). It needs no date.
    fn tree(&self) -> Option<Epoch<'_>>;

    /// Reads until the tree has this epoch or a later one. False if it hasn't
    /// by then.
    fn reach(&mut self, epoch: u64, until: Time) -> bool;

    /// Hands a set to the authorization service, once, in the role
    /// `provider`. It gives the epoch that the set made, which is signed.
    fn submit(&mut self, set: &Set, until: Time) -> Result<u64, NotMade>;

    // ---- The decision point ---------------------------------------------------

    /// Whether policy allows it. **An error or a stale tree is no yes.**
    fn may(&mut self, question: &Question, until: Time) -> Result<bool, NoAnswer>;

    // ---- The key service --------------------------------------------------------

    /// Whether this node was restored from a copy, so that the realm's keys
    /// are locked (ADR 0087, rule 6). Then nobody's passphrase is taken.
    fn is_restored(&mut self) -> Result<bool, NoAnswer>;

    /// The public half of the realm's key for tokens that [`Self::sign`]
    /// signs with, as the key service has it.
    fn token_key(&mut self, until: Time) -> Result<Vec<u8>, NoAnswer>;

    /// That key's signature under this digest, with an empty context.
    fn sign(&mut self, digest: &[u8; PREHASH_LEN], until: Time) -> Result<Vec<u8>, NotSigned>;

    // ---- The store ------------------------------------------------------------

    /// The octets of `count` slots of the provider's object from `first` on,
    /// [`crate::rows::SLOT`] of them each.
    fn read(&mut self, first: usize, count: usize) -> Result<Zeroizing<Vec<u8>>, NoAnswer>;

    /// Stores these slots **in one change: after a crash all of them are old,
    /// or all are new,** and once it says so they are on the disk.
    fn commit(&mut self, slots: &[Write]) -> Result<(), NoAnswer>;

    // ---- The time ---------------------------------------------------------------

    /// The monotonic clock.
    fn now(&mut self) -> Time;

    /// The date in seconds since 1970, or None if there is none that the node
    /// may rely on.
    fn date(&mut self) -> Option<i64>;

    /// What the hardware clock says, for a person to compare.
    fn clock(&mut self) -> Result<Clock, NoAnswer>;

    /// Tells the time service that a person vouches for a time. **`go_back`
    /// lowers its floor,** and is only true if the person was asked that too.
    fn confirm(
        &mut self,
        time: Date,
        at: u64,
        go_back: bool,
        until: Time,
    ) -> Result<(), NotConfirmed>;

    // ---- This node ------------------------------------------------------------

    /// Fills `out` with random octets of the entropy service.
    fn random(&mut self, out: &mut [u8]) -> Result<(), NoAnswer>;

    /// A new object ID of this class, under the node's authority, that nobody
    /// ever got before (ADR 0070, rule 7).
    fn new_id(&mut self, class: Class) -> Result<ObjectId, NoAnswer>;

    /// Reserves what this cost takes. **Only the tests replace it.**
    fn reserve(&mut self, cost: SealCost) -> Result<Memory, NoMemory> {
        cost.reserve().map_err(|_| NoMemory)
    }

    /// Hashes what was typed ([`passphrase::derive`]). **Only the tests
    /// replace it,** to see that everybody's is hashed.
    fn derive(
        &mut self,
        typed: &[u8],
        salt: &Salt,
        cost: SealCost,
        memory: &mut Memory,
    ) -> Result<Zeroizing<[u8; KEY_LEN]>, Error> {
        passphrase::derive(typed, salt, cost, memory)
    }

    /// A line for the log. None has a secret, or anything that was typed.
    fn note(&mut self, note: Note);
}

/// It didn't do it, or nobody knows whether it did.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct NoAnswer;

/// The memory can't be had.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct NoMemory;

/// Why there is no signature.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum NotSigned {
    /// The realm's keys are locked, since the node was restored.
    Locked,
    /// Anything else.
    NoAnswer,
}

/// The realm's tree at one epoch.
#[derive(Clone, Copy)]
pub struct Epoch<'a> {
    /// What is in it.
    pub records: &'a dyn Records,
    /// Its number.
    pub epoch: u64,
    /// When the request went out whose answer last confirmed that no epoch is
    /// newer than **this** one. A tree may be decided on for some time after
    /// that (600 seconds by default), so a newer one may be stored. It is
    /// `Tree::stands_until` less `Tree::staleness_s`, and not
    /// `Roots::confirmed`, which may speak of a newer tree that this node
    /// hasn't read.
    pub confirmed: Time,
}

/// A question for the PDP, on the realm's object `aspis.people`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Question {
    /// Who asks.
    pub who: ObjectId,
    /// The method, as [`crate::actions`] has them.
    pub action: &'static str,
    /// The epoch of the tree in which the provider looks. The PDP doesn't
    /// answer from an earlier one.
    pub min_epoch: u64,
}

/// A slot of the provider's object, whole.
#[derive(Clone, PartialEq, Eq)]
pub struct Write {
    /// Which one.
    pub slot: usize,
    /// Its octets, [`crate::rows::SLOT`] of them.
    pub octets: Zeroizing<Vec<u8>>,
}

impl fmt::Debug for Write {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Write({}, ..)", self.slot)
    }
}

/// A date.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub struct Date {
    /// Seconds since 1970.
    pub seconds: i64,
    /// Nanoseconds, below 10^9.
    pub nanos: u32,
}

/// What the hardware clock says.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Clock {
    /// None if there is no such clock, or it wasn't read.
    pub time: Option<Date>,
    /// The node's virtual count at that moment, or now if there is no `time`.
    pub at: u64,
}

/// Why the time service didn't take a time.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum NotConfirmed {
    /// It is before the time service was built, at this date.
    BeforeBuild(Date),
    /// It is before one that the node has had already, this one.
    BeforeFloor(Date),
    /// `at` is too long ago, or the clock has moved since (`bad_moment` and
    /// `clock_moved`).
    Moved,
    /// Not at the moment. Nothing was changed.
    NotNow,
    /// Nobody knows whether it took it, a lost answer too.
    Unknown,
}

/// Why a set wasn't made, or isn't known to be (the errors of
/// `aspis.authz/1`).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum NotMade {
    /// Another set came first. The next epoch is this one.
    Moved(u64),
    /// It is stored as this epoch, and will be signed.
    Unsigned(u64),
    /// Nobody knows whether it was stored, a lost answer too.
    Unknown,
    /// Not at the moment. Nothing was changed.
    NotNow,
    /// The tree, the disk or the audit log is full.
    NoSpace,
    /// It refused what was checked here. One of the two has a fault.
    Fault,
}

/// One change of a set. The provider's sets have no other.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Change {
    /// Writes a record.
    Put {
        /// Where.
        path: Path,
        /// Its octets.
        record: Vec<u8>,
        /// The hash of the one that is there now, or None if none is.
        was: Option<Hash>,
    },
    /// Revokes the record at a path, for good. There is one.
    Revoke {
        /// Where.
        path: Path,
    },
}

impl Change {
    /// The same for `aspis-policy`, which says what it makes of a tree.
    pub fn over(&self) -> policy::Change<'_> {
        match self {
            Self::Put { path, record, .. } => policy::Change::Put {
                path: *path,
                record,
            },
            Self::Revoke { path } => policy::Change::Revoke {
                prefix: Prefix::whole(path),
            },
        }
    }
}

/// A set of one change, which is all that the provider ever needs at once.
///
/// **It names the epoch that it makes.** So what was checked against the tree
/// is what is written, and a set that is sent again after a lost answer can't
/// be made twice.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Set {
    /// The change.
    pub change: Change,
    /// The epoch: one more than that of the tree it was checked against.
    pub next: u64,
    /// On whose behalf, for the audit log.
    pub actor: ObjectId,
}

impl Set {
    /// The request of `aspis.authz/1` that hands it in.
    pub fn request<T>(&self, call: impl FnOnce(&submit::Request<'_>) -> T) -> T {
        let hash = |hash: &Hash| Array(Seq::Owned(hash.octets().to_vec()));
        let (change, record) = match &self.change {
            Change::Put { path, record, was } => (
                types::Change::Put(types::Put {
                    path: Array(Seq::Slice(path.as_octets())),
                    // At most a record's length, which is far less.
                    length: u32::try_from(record.len()).unwrap_or(u32::MAX),
                    was: was.as_ref().map(hash),
                }),
                &record[..],
            ),
            Change::Revoke { path } => (
                types::Change::Revoke(types::Revoke {
                    prefix: Bytes::Borrowed(path.as_octets()),
                }),
                &[][..],
            ),
        };
        call(&submit::Request {
            changes: Seq::Slice(&[change]),
            records: Bytes::Borrowed(record),
            next: Some(self.next),
            actor: Some(self.actor.octets()),
            unknown_: Unknown::default(),
        })
    }
}

/// A line for the log.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Note {
    /// The provider serves, and knows so many people.
    Serves(usize),
    /// The provider's object has no first contents, or they can't be read. So
    /// nobody can log in.
    NotFounded,
    /// A slot of the store can't be read. Whoever it was for needs a new code.
    DamagedSlot(usize),
    /// A slot has what somebody logged in with before their newest code. It is
    /// erased.
    OldSlot(usize),
    /// Somebody logged in with their passphrase, after so many wrong tries.
    LoggedIn(ObjectId, u32),
    /// Somebody chose their first passphrase with a code, and is logged in.
    CodeUsed(ObjectId, u32),
    /// A wrong try, the `n`-th in a row, with the name of this person. None if
    /// nobody has the name. **What was typed is never said.**
    Wrong(Option<ObjectId>, u32),
    /// Somebody came with this person's code, which was used already.
    CodeCameAgain(ObjectId),
    /// Somebody replaced their passphrase.
    PassphraseChanged(ObjectId),
    /// The second made a new code for the first.
    CodeMade(ObjectId, ObjectId),
    /// An account was made.
    Made(ObjectId),
    /// An account was suspended.
    Suspended(ObjectId),
    /// It was resumed.
    Resumed(ObjectId),
    /// It was removed, for good.
    Removed(ObjectId),
    /// A group was made.
    GroupMade(ObjectId),
    /// It was removed.
    GroupRemoved(ObjectId),
    /// The first is in the group now.
    Joined(ObjectId, ObjectId),
    /// It isn't any more.
    Left(ObjectId, ObjectId),
    /// This administrator vouched for the time. True if it went back.
    TimeConfirmed(ObjectId, bool),
    /// Something doesn't answer, or refuses.
    Trouble(Trouble),
}

/// What doesn't work.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Trouble {
    /// The provider's own store.
    Storage,
    /// The authorization service.
    Authorization,
    /// It has no room, or its log hasn't.
    NoSpace,
    /// It refused a set that was checked here.
    Fault,
    /// The key service doesn't sign, or not with the key that it shows.
    Keys,
    /// The key service's key isn't one of those in the tree.
    OtherKey,
    /// The PDP.
    Policy,
    /// The entropy service.
    Entropy,
    /// The time service.
    TimeService,
    /// There is no memory to check a passphrase with.
    Memory,
    /// The tree is damaged.
    Tree,
}

impl fmt::Display for Note {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let after = |f: &mut fmt::Formatter<'_>, wrong: u32| match wrong {
            0 => Ok(()),
            1 => f.write_str(", after a wrong try"),
            more => write!(f, ", after {more} wrong tries"),
        };
        match self {
            Self::Serves(people) => write!(f, "serves, and knows {people} people"),
            Self::NotFounded => f.write_str("the provider's object can't be used"),
            Self::DamagedSlot(n) => write!(f, "slot {n} can't be read"),
            Self::OldSlot(n) => write!(f, "slot {n} is from before a new code, and is erased"),
            Self::LoggedIn(who, wrong) => {
                write!(f, "{who} logged in")?;
                after(f, *wrong)
            }
            Self::CodeUsed(who, wrong) => {
                write!(f, "{who} used their code, and logged in")?;
                after(f, *wrong)
            }
            Self::Wrong(Some(who), n) => write!(f, "wrong try {n} for {who}"),
            Self::Wrong(None, n) => write!(f, "wrong try {n} with a name that nobody has"),
            Self::CodeCameAgain(who) => write!(f, "the code of {who} came again after its use"),
            Self::PassphraseChanged(who) => write!(f, "{who} changed their passphrase"),
            Self::CodeMade(who, by) => write!(f, "{by} made a new code for {who}"),
            Self::Made(who) => write!(f, "the account {who} was made"),
            Self::Suspended(who) => write!(f, "the account {who} was suspended"),
            Self::Resumed(who) => write!(f, "the account {who} was resumed"),
            Self::Removed(who) => write!(f, "the account {who} was removed"),
            Self::GroupMade(group) => write!(f, "the group {group} was made"),
            Self::GroupRemoved(group) => write!(f, "the group {group} was removed"),
            Self::Joined(who, group) => write!(f, "{who} is in the group {group}"),
            Self::Left(who, group) => write!(f, "{who} isn't in the group {group} any more"),
            Self::TimeConfirmed(who, false) => write!(f, "{who} confirmed the time"),
            Self::TimeConfirmed(who, true) => write!(f, "{who} put the time back"),
            Self::Trouble(what) => f.write_str(match what {
                Trouble::Storage => "the store doesn't answer",
                Trouble::Authorization => "the authorization service doesn't answer",
                Trouble::NoSpace => "the tree or its log is full",
                Trouble::Fault => "the authorization service refused a checked set",
                Trouble::Keys => "the key service doesn't sign tokens",
                Trouble::OtherKey => "the key for tokens isn't in the tree",
                Trouble::Policy => "the policy decision point doesn't answer",
                Trouble::Entropy => "there are no random octets",
                Trouble::TimeService => "the time service doesn't answer",
                Trouble::Memory => "there is no memory to check a passphrase with",
                Trouble::Tree => "the tree can't be used",
            }),
        }
    }
}
