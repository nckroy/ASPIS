// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What the engine asks, and the three things that can answer.
//!
//! A signature, the date and what the authorization tree says come from
//! other servers, which may take seconds. So [`super::Peers`] never asks
//! them itself. It hands out a [`Question`] with a number, and takes the
//! [`Answer`] whenever it comes: late, twice, in any order or never. One
//! function, [`answer`], turns a question into its answer through the three
//! traits, for the thread that may wait.

use alloc::{boxed::Box, vec::Vec};

use aspis_crypto::composite::PREHASH_LEN;
use aspis_time::Now;
use aspis_x509::path::{Listings, Lookup, TreeStatuses};
use aspis_x509::{RealmDomain, TrustAnchor};

/// Something that the engine wants to know.
#[derive(Clone, Debug)]
pub struct Question {
    /// Another one for each question, also when the same thing is asked
    /// again.
    pub number: u64,
    pub ask: Ask,
}

/// What it wants to know.
#[derive(Clone, Debug)]
pub enum Ask {
    /// This node's composite signature over the message with this digest,
    /// under the empty context (ADR 0021, rule 2).
    Signature([u8; PREHASH_LEN]),
    /// The date.
    Date,
    /// Whether these two certificates are in force, and the node that they
    /// are for.
    Tree(Box<Listings>),
}

/// The answer to an [`Ask`], of the same kind. None says "not now", and the
/// engine asks again in a second, under another number.
#[derive(Clone, Debug)]
pub enum Answer {
    Signature(Option<Vec<u8>>),
    Date(Option<Now>),
    Tree(Option<Standing>),
}

/// What the tree says of a peer, and for how long that may be believed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Standing {
    pub statuses: TreeStatuses,
    /// The value of the node's count until which this stands. After it, a
    /// node with no newer answer knows nothing.
    pub until: u64,
}

/// Who this node is to its peers. The private key stays where it is.
#[derive(Clone, Debug)]
pub struct Credentials {
    pub realm: RealmDomain,
    /// The realm's root, which this node trusts because it was enrolled
    /// with it.
    pub root: TrustAnchor,
    /// This node's certificate and then those of the CAs, in DER.
    pub chain: Vec<Vec<u8>>,
    /// The root's own certificate in DER, if this node answers the first
    /// calls of others (ADR 0095). The realm's founding node does.
    pub first_calls: Option<Vec<u8>>,
}

/// This node's own certificates and its operational key. Production has
/// neither until C36 enrolls nodes, and then nothing that comes is answered.
pub trait Identity {
    /// None until the node has been enrolled.
    fn credentials(&mut self) -> Option<Credentials>;
    /// None if the key can't be used now.
    fn sign(&mut self, digest: &[u8; PREHASH_LEN]) -> Option<Vec<u8>>;
}

/// The authorization tree. Production's lists nothing until C30a's replica
/// is joined to it, so it refuses every peer.
pub trait Tree {
    /// What the trees say of the two certificates **and of the node that
    /// they are for** ([`Lookup::principal`]), as one answer about each
    /// certificate: a node that is revoked makes its certificate `Revoked`,
    /// and one that is absent or not active makes it `NotListed`. With it
    /// comes the value of the node's count until which that stands.
    ///
    /// None if the tree can't say now, which is no word against the peer and
    /// none for it.
    ///
    /// Whoever answers for the tree says so with
    /// [`Peers::tree_changed`](super::Peers::tree_changed) when an answer may
    /// have changed, or when it doesn't know whether one has.
    fn statuses(&mut self, lookup: &Lookup<'_>) -> Option<(TreeStatuses, u64)>;
}

/// The date. A change of it that isn't time passing, such as a correction, is
/// said with [`Peers::date_changed`](super::Peers::date_changed).
pub trait Clock {
    /// None if there is no date that may be relied on.
    fn now(&mut self) -> Option<Now>;
}

/// Answers a question. It takes as long as the servers behind the traits do.
pub fn answer(
    ask: &Ask,
    identity: &mut impl Identity,
    tree: &mut impl Tree,
    clock: &mut impl Clock,
) -> Answer {
    match ask {
        Ask::Signature(digest) => Answer::Signature(identity.sign(digest)),
        Ask::Date => Answer::Date(clock.now()),
        Ask::Tree(listings) => {
            let found = tree.statuses(&listings.lookup());
            Answer::Tree(found.map(|(statuses, until)| Standing { statuses, until }))
        }
    }
}

/// What production has until C36 and C30a: no identity, no key, no date and
/// a tree that lists nothing.
#[derive(Clone, Copy, Debug, Default)]
pub struct Nobody;

impl Identity for Nobody {
    fn credentials(&mut self) -> Option<Credentials> {
        None
    }
    fn sign(&mut self, _: &[u8; PREHASH_LEN]) -> Option<Vec<u8>> {
        None
    }
}

impl Tree for Nobody {
    fn statuses(&mut self, _: &Lookup<'_>) -> Option<(TreeStatuses, u64)> {
        use aspis_x509::path::TreeStatus::NotListed;
        let statuses = TreeStatuses {
            ca: NotListed,
            leaf: NotListed,
        };
        Some((statuses, u64::MAX))
    }
}

impl Clock for Nobody {
    fn now(&mut self) -> Option<Now> {
        None
    }
}
