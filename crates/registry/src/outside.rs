// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What is outside of the library: the realm's tree, the authorization
//! service, the key service, the policy decision point (PDP), the store, the
//! clocks and the log. The program implements it, and the tests model it.
//!
//! **Every call ends by the time that it is given,** or in the time that the
//! implementation gives it. One that wasn't answered may have been carried
//! out. The registry then looks before it goes on.

use alloc::{vec, vec::Vec};
use core::fmt;

use aspis_crypto::composite::PREHASH_LEN;
use aspis_interfaces::aspis::authz::v1::{methods::submit, types};
use aspis_object_id::{ObjectId, Uuid};
use aspis_policy::{self as policy, Records};
use aspis_tree::{Hash, Path, Prefix};
use aspis_tree_replica::source::{Source, Time};
use idl_rt::view::{Array, Bytes, Seq, Unknown};

use crate::history::{Suspension, Warning};

/// All that is outside. [`Source`] is `aspis.tree/1`, from which come the
/// public files and the proofs of an answer.
pub trait Outside: Source {
    // ---- The realm's tree ---------------------------------------------------

    /// The newest signed tree, if anything may be decided on it now.
    fn tree(&self) -> Option<Epoch<'_>>;

    /// Reads until the tree has this epoch or a later one. False if it hasn't
    /// by then.
    fn reach(&mut self, epoch: u64, until: Time) -> bool;

    /// Hands a set to the authorization service, once. It gives the epoch
    /// that the set made, which is signed.
    fn submit(&mut self, set: &Set, until: Time) -> Result<u64, NotMade>;

    // ---- The key service and the decision point ----------------------------

    /// The signature of the realm's CA for calls between nodes under this
    /// digest, with an empty context.
    fn sign(&mut self, digest: &[u8; PREHASH_LEN], until: Time) -> Result<Vec<u8>, NoAnswer>;

    /// Whether policy allows it. **An error or a stale tree is no yes.**
    fn may(&mut self, question: &Question, until: Time) -> Result<bool, NoAnswer>;

    // ---- The store ------------------------------------------------------------

    /// The octets of the slot `n`, [`crate::rows::SLOT`] of them. A new store
    /// has zeros.
    fn read_row(&mut self, n: usize) -> Result<Vec<u8>, NoAnswer>;

    /// Stores the slot `n` in one change: after a crash there is the old one
    /// or the new one.
    fn write_row(&mut self, n: usize, slot: &[u8]) -> Result<(), NoAnswer>;

    // ---- This node ------------------------------------------------------------

    /// The monotonic clock.
    fn now(&mut self) -> Time;

    /// The date in seconds since 1970, or None if there is none that the node
    /// may rely on.
    fn date(&mut self) -> Option<i64>;

    /// Fills `out` with random octets of the entropy service.
    fn random(&mut self, out: &mut [u8]) -> Result<(), NoAnswer>;

    /// A line for the log. None has a secret.
    fn note(&mut self, note: Note);
}

/// It didn't do it, or nobody knows whether it did.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct NoAnswer;

/// The realm's tree at one epoch.
#[derive(Clone, Copy)]
pub struct Epoch<'a> {
    /// What is in it.
    pub records: &'a dyn Records,
    /// Its number.
    pub epoch: u64,
}

/// A question for the PDP, on the object `aspis.ca`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Question {
    /// Who wants a certificate.
    pub node: ObjectId,
    /// `aspis.ca/1/enroll` or `aspis.ca/1/renew`.
    pub action: &'static str,
    /// The epoch of the tree in which the registry looked at the node. The
    /// PDP doesn't answer from an earlier one.
    pub min_epoch: u64,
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

/// One change of a set.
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
    /// Takes a record away.
    Delete {
        /// Where.
        path: Path,
        /// Its hash.
        was: Hash,
    },
    /// Revokes the record at a path, for good. There may be none.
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
            Self::Delete { path, .. } => policy::Change::Delete { path: *path },
            Self::Revoke { path } => policy::Change::Revoke {
                prefix: Prefix::whole(path),
            },
        }
    }
}

/// A set of changes, which holds as a whole or not at all.
///
/// **It names the epoch that it makes.** So what was checked against the tree
/// is what is written, and a set that is sent again after a lost answer can't
/// be made twice.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Set {
    /// In the order of their paths.
    changes: Vec<Change>,
    /// The epoch: one more than that of the tree it was checked against.
    pub next: u64,
    /// On whose behalf, for the audit log. None for the registry's own.
    pub actor: Option<ObjectId>,
}

impl Set {
    /// These changes, sorted.
    pub fn new(mut changes: Vec<Change>, next: u64, actor: Option<ObjectId>) -> Self {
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
        let mut records = Vec::new();
        let mut changes = Vec::with_capacity(self.changes.len());
        for change in &self.changes {
            changes.push(match change {
                Change::Put { path, record, was } => {
                    records.extend_from_slice(record);
                    types::Change::Put(types::Put {
                        path: Array(Seq::Slice(path.as_octets())),
                        // At most a record's length, which is far less.
                        length: u32::try_from(record.len()).unwrap_or(u32::MAX),
                        was: was.as_ref().map(hash),
                    })
                }
                Change::Delete { path, was } => types::Change::Delete(types::Delete {
                    path: Array(Seq::Slice(path.as_octets())),
                    was: hash(was),
                }),
                Change::Revoke { path } => types::Change::Revoke(types::Revoke {
                    prefix: Bytes::Borrowed(path.as_octets()),
                }),
            });
        }
        call(&submit::Request {
            changes: Seq::Slice(&changes),
            records: Bytes::Borrowed(&records),
            next: Some(self.next),
            actor: self.actor.map(|actor| actor.octets()),
            unknown_: Unknown::default(),
        })
    }
}

/// A line for the log.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Note {
    /// The registry serves, with so many rows.
    Serves(usize),
    /// A slot of the store can't be read. It counts as empty.
    DamagedRow(usize),
    /// A node was approved.
    Approved(Uuid),
    /// An unused approval was taken back.
    Withdrawn(Uuid),
    /// So many approvals had ended a week ago, and were deleted.
    Ended(usize),
    /// A node or an account was removed, for good.
    Removed(ObjectId),
    /// A node got a certificate.
    Certified(Uuid),
    /// A node came back that had no certificate in force.
    Returned(Uuid),
    /// Something was odd about a node's request.
    Odd(Uuid, Warning),
    /// Two machines have the node's identity, or it looks like that. Nothing
    /// by it is accepted until a person decides.
    Suspended(Uuid, Suspension),
    /// An administrator chose a key, and the node may go on.
    Resumed(Uuid),
    /// Policy doesn't let the node have a certificate.
    Denied(Uuid),
    /// A certificate that was signed never got into the tree, and counts for
    /// nothing: the node was removed or stopped, or it ended before.
    Dropped(Uuid),
    /// Something doesn't answer, or refuses.
    Trouble(Trouble),
}

/// What doesn't work.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Trouble {
    /// The registry's own store.
    Storage,
    /// The authorization service.
    Authorization,
    /// It has no room, or its log hasn't.
    NoSpace,
    /// There is no date, so nobody can say whether an approval has ended.
    NoDate,
    /// It refused a set that was checked here.
    Fault,
    /// The key service doesn't sign, or not with the CA's key.
    Keys,
    /// The PDP.
    Policy,
    /// The entropy service.
    Entropy,
    /// The realm's own certificates can't be read, or don't fit the tree.
    Papers,
    /// The tree is damaged.
    Tree,
}

impl fmt::Display for Note {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Serves(rows) => write!(f, "serves, and knows {rows} nodes"),
            Self::DamagedRow(n) => write!(f, "row {n} can't be read, and counts as empty"),
            Self::Approved(node) => write!(f, "node {node} is approved"),
            Self::Withdrawn(node) => write!(f, "the approval of node {node} was taken back"),
            Self::Ended(count) => write!(f, "deleted {count} approvals that nobody used"),
            Self::Removed(id) => write!(f, "{id} was removed"),
            Self::Certified(node) => write!(f, "node {node} has a new certificate"),
            Self::Returned(node) => write!(f, "node {node} came back without a certificate"),
            Self::Odd(node, what) => write!(f, "node {node} asked oddly: {}", Odd(*what)),
            Self::Suspended(node, why) => {
                let why = match *why {
                    Suspension::TWO_MACHINES => "two machines have its identity",
                    _ => "its keys were pushed aside too often",
                };
                write!(f, "node {node} is stopped until a person decides: {why}")
            }
            Self::Resumed(node) => write!(f, "node {node} goes on, with the key that was chosen"),
            Self::Denied(node) => write!(f, "policy gives node {node} no certificate"),
            Self::Dropped(node) => write!(f, "a certificate of node {node} was never recorded"),
            Self::Trouble(what) => write!(
                f,
                "{}",
                match what {
                    Trouble::Storage => "the store doesn't answer",
                    Trouble::Authorization => "the authorization service doesn't answer",
                    Trouble::NoSpace => "the tree or its log is full",
                    Trouble::NoDate => "there is no date",
                    Trouble::Fault => "the authorization service refused a checked set",
                    Trouble::Keys => "the key service doesn't sign for the CA",
                    Trouble::Policy => "the policy decision point doesn't answer",
                    Trouble::Entropy => "there are no random octets",
                    Trouble::Papers => "the realm's own certificates can't be used",
                    Trouble::Tree => "the tree is damaged",
                }
            ),
        }
    }
}

struct Odd(Warning);

impl fmt::Display for Odd {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let all = [
            (Warning::OTHER_KEY, "not with its newest key"),
            (Warning::NO_KEY, "with no earlier key"),
            (Warning::FEWER_STARTS, "with fewer starts than before"),
            (
                Warning::REFUSED,
                "refused, since a person chose another key",
            ),
        ];
        let said = all.iter().filter(|(flag, _)| self.0.0 & flag.0 != 0);
        for (n, (_, what)) in said.enumerate() {
            f.write_str(if n == 0 { "" } else { ", " })?;
            f.write_str(what)?;
        }
        Ok(())
    }
}

/// Reads a whole public file of the realm.
pub(crate) fn file(
    from: &mut dyn Source,
    which: aspis_interfaces::aspis::tree::v1::types::FileKind,
    most: usize,
) -> Result<Vec<u8>, NoAnswer> {
    let mut octets = vec![];
    // Each part has an octet at least, so this ends.
    while octets.len() <= most {
        let at = u32::try_from(octets.len()).map_err(|_| NoAnswer)?;
        let part = from.file(which, at).map_err(|_| NoAnswer)?;
        octets.extend_from_slice(&part.octets);
        if octets.len() >= part.length as usize {
            return Ok(octets);
        }
        if part.octets.is_empty() {
            break;
        }
    }
    Err(NoAnswer)
}
