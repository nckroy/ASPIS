// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What is outside of the library, as small traits. The program binds them to
//! its replica of the tree, to a session with the authorization service, to
//! the time service and to the kernel log. The tests have others.

use std::time::Duration;

use aspis_interfaces::aspis::{
    authz::v1::{
        errors::Error,
        methods::submit,
        types::{self, WaitsFor},
    },
    policy::v1::types::WaitsFor as Waits,
};
use aspis_object_id::ObjectId;
use aspis_policy::{self as policy, Records, grants::Moment};
use aspis_tree::{Hash, Path, Prefix};
use idl_rt::view::{Array, Bytes, Seq, Unknown};

/// All of it.
pub trait Outside: Realm + Authorization + Clocks + Log {}

impl<T: Realm + Authorization + Clocks + Log> Outside for T {}

/// The realm's tree, as this node has it.
pub trait Realm {
    /// The newest signed tree, if anything may be decided on it now.
    fn tree(&self) -> Result<Epoch<'_>, NoTree>;

    /// Reads until the tree has this epoch or a later one, for as long as the
    /// program lets a call wait. Says whether it has.
    fn reach(&mut self, epoch: u64) -> bool;
}

/// A realm's tree at one epoch.
#[derive(Clone, Copy)]
pub struct Epoch<'a> {
    /// What is in it.
    pub records: &'a dyn Records,
    /// Its number.
    pub epoch: u64,
}

/// Why there is no tree to check a change against.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum NoTree {
    /// It wasn't read yet.
    NotYet,
    /// The one that is there is too old, or isn't to be trusted.
    TooOld {
        /// When it is worth asking again.
        retry_after: Duration,
    },
}

/// The authorization service, which alone writes the tree.
pub trait Authorization {
    /// Hands a set in, once.
    fn submit(&mut self, set: &Set) -> Result<Made, NotMade>;
}

/// A set that was made.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Made {
    /// The epoch that it made, or the newest one.
    pub epoch: u64,
    /// Whether it changed anything.
    pub changed: bool,
}

/// Why a set wasn't made, or isn't known to be.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum NotMade {
    /// Another set came first. The next epoch is this one.
    Moved(u64),
    /// It is stored as this epoch, and will be signed. It must never be sent
    /// again.
    Unsigned(u64),
    /// Nobody knows whether it was stored, a lost answer too.
    Unfinished,
    /// Not at the moment. Nothing was changed.
    NotNow {
        /// What to wait for, in the words of `aspis.policy/1`.
        waits_for: Waits,
        /// When to try again, if the service said so.
        retry_after: Option<Duration>,
    },
    /// The tree, the disk or the audit log is full.
    NoSpace,
    /// It refused what was checked here. One of the two has a fault: this is
    /// for the log.
    Fault(String),
}

impl NotMade {
    /// What an answer of `aspis.authz/1` says, with the time in its envelope.
    pub fn of(error: &Error<'_>, retry_after: Option<Duration>) -> Self {
        match error {
            Error::Moved(moved) => Self::Moved(moved.epoch),
            Error::Unsigned(unsigned) => Self::Unsigned(unsigned.epoch),
            Error::Unfinished(_) => Self::Unfinished,
            Error::NotNow(why) => Self::NotNow {
                waits_for: match why.waits_for {
                    WaitsFor::RATE => Waits::RATE,
                    _ => Waits::AUTHORIZATION,
                },
                retry_after,
            },
            // A set that touches too many places at once is the same to
            // whoever asked: fewer grants in one call may pass.
            Error::NoSpace(_) | Error::LogFull(_) | Error::Spread(_) => Self::NoSpace,
            other => Self::Fault(format!("{other:?}")),
        }
    }
}

/// The clocks.
pub trait Clocks {
    /// The date, or `None` if nobody can say it.
    fn date(&self) -> Option<Date>;

    /// A clock that never goes back, from any start.
    fn now(&self) -> Duration;
}

/// The date, and how far it may be off.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Date {
    /// The most likely one.
    pub at: Moment,
    /// How much earlier or later it may be.
    pub within: Duration,
}

impl Date {
    /// The latest that it can be. **An end before that counts as past.**
    pub fn latest(&self) -> Moment {
        const SECOND: u32 = 1_000_000_000;
        let nanos = self.at.nanos.saturating_add(self.within.subsec_nanos());
        let more = i64::from(nanos / SECOND);
        let seconds = i64::try_from(self.within.as_secs()).unwrap_or(i64::MAX);
        let seconds = self.at.seconds.saturating_add(seconds);
        Moment {
            seconds: seconds.saturating_add(more),
            nanos: nanos % SECOND,
        }
    }
}

/// The kernel log.
pub trait Log {
    /// Writes a line of at most [`LINE`] octets, without its end.
    fn line(&mut self, text: &str);
}

/// Octets of one line: what the kernel takes of a program (`klog`).
pub const LINE: usize = 512;

/// One change of a set.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Change {
    /// Writes a record.
    Put {
        /// Where.
        path: Path,
        /// Its octets.
        record: Vec<u8>,
        /// The hash of the one that is there now, or `None` if none is.
        was: Option<Hash>,
    },
    /// Takes a record away.
    Delete {
        /// Where.
        path: Path,
        /// Its hash.
        was: Hash,
    },
    /// Ends all that is in a branch, for good.
    Revoke {
        /// The branch.
        prefix: Prefix,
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
            Self::Delete { path, .. } => policy::Change::Delete { path: *path },
            Self::Revoke { prefix } => policy::Change::Revoke { prefix: *prefix },
        }
    }
}

/// A set of changes, which holds as a whole or not at all.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Set {
    /// In the order of their places.
    changes: Vec<Change>,
    /// The epoch that it makes: one more than the tree that it was checked
    /// against. **There is no set without it.**
    pub next: u64,
    /// On whose behalf, for the audit log.
    pub actor: ObjectId,
}

impl Set {
    /// These changes, sorted.
    pub fn new(mut changes: Vec<Change>, next: u64, actor: ObjectId) -> Self {
        changes.sort_by_key(|change| change.over().place());
        Self {
            changes,
            next,
            actor,
        }
    }

    /// The changes, in order.
    pub fn changes(&self) -> &[Change] {
        &self.changes
    }

    /// The request of `aspis.authz/1` that hands it in.
    pub fn request<T>(&self, call: impl FnOnce(&submit::Request<'_>) -> T) -> T {
        let hash = |hash: &Hash| Array(Seq::Owned(hash.octets().to_vec()));
        let changes: Vec<_> = self
            .changes
            .iter()
            .map(|change| match change {
                Change::Put { path, record, was } => types::Change::Put(types::Put {
                    path: Array(Seq::Slice(path.as_octets())),
                    // At most a record's length, which is far less.
                    length: u32::try_from(record.len()).unwrap_or(u32::MAX),
                    was: was.as_ref().map(hash),
                }),
                Change::Delete { path, was } => types::Change::Delete(types::Delete {
                    path: Array(Seq::Slice(path.as_octets())),
                    was: hash(was),
                }),
                Change::Revoke { prefix } => {
                    let octets = prefix.as_octets().get(..usize::from(prefix.bits() / 8));
                    types::Change::Revoke(types::Revoke {
                        prefix: Bytes::Borrowed(octets.unwrap_or_default()),
                    })
                }
            })
            .collect();
        let records: Vec<u8> = self
            .changes
            .iter()
            .filter_map(|change| match change {
                Change::Put { record, .. } => Some(record.as_slice()),
                _ => None,
            })
            .collect::<Vec<_>>()
            .concat();
        call(&submit::Request {
            changes: Seq::Slice(&changes),
            records: Bytes::Borrowed(&records),
            next: Some(self.next),
            actor: Some(self.actor.octets()),
            unknown_: Unknown::default(),
        })
    }
}
