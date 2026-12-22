// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Signed roots (ADR 0084, rule 11), and the order in which a node takes
//! them (rule 12).
//!
//! The service that writes the tree makes a [`RootBody`] for each epoch
//! and signs it. **It stores the body's octets durably, the date included,
//! before it signs them.** After a crash it signs the stored body again,
//! so it never signs two bodies for one epoch.
//!
//! A node decodes a [`SignedRoot`], which shows only that its form is
//! right, and verifies it with the [`TreeKey`] of a certificate that it
//! has checked. That gives a [`VerifiedRoot`], the only kind that a
//! [`Follower`] takes. The follower says whether the root is newer than
//! the last, and sees a fork.

use alloc::vec::Vec;
use core::num::{NonZeroU32, NonZeroU64};

use aspis_crypto::composite::{
    CompositeSignature, CompositeSigningKey, CompositeVerifyingKey, RANDOMNESS_LEN, SIGNATURE_LEN,
};
use aspis_object_id::{ObjectId, authority::COMPOSITE_OID_DER};

use crate::{
    hash::{self, Hash},
    octets::take,
};

/// The context string of a root's signature.
pub const CONTEXT: &[u8] = b"aspis.tree.root/1";
/// What every body starts with.
const MAGIC: [u8; 8] = *b"ASPISTRT";
/// The number of this layout. A new algorithm or field has a new one.
const FORMAT: u16 = 1;
/// The previous hash of the first epoch.
const NONE: Hash = Hash::from_octets([0; Hash::LEN]);
/// The length of a body without a date, the shorter of the two.
pub const BODY_MIN: usize = 193;
/// The length of a body with a date.
pub const BODY_MAX: usize = 205;
/// The length of the longest signed root.
pub const MAX_LEN: usize = BODY_MAX + SIGNATURE_LEN;

/// Why a root is refused, or can't be made.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum RootError {
    /// It ends too early.
    Truncated,
    /// Octets are left over.
    Trailing,
    /// It doesn't start as a root does.
    Magic,
    /// An unknown format.
    Format,
    /// A signature algorithm that this format doesn't have.
    Algorithm,
    /// A key generation of 0. For [`RootBody::next`], one lower than the
    /// last root's, and for [`RootBody::next_generation`], one that isn't
    /// higher.
    Generation,
    /// Epoch 0. For a next root, no epoch is left.
    Epoch,
    /// A first epoch with a previous root.
    Previous,
    /// An unknown presence octet, or 10^9 nanoseconds or more.
    Date,
    /// The signature isn't a composite signature's octets, or it isn't the
    /// key's signature of this body.
    Signature,
    /// It is another realm's.
    Realm,
    /// It names another key, or another generation of the key.
    Key,
    /// The signature couldn't be made, as when its randomness is zeros.
    Signing,
}

/// A date in UTC: when a root was issued.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub struct Date {
    seconds: i64,
    nanos: u32,
}

impl Date {
    /// The date this long after 1970 began. `None` from 10^9 nanoseconds.
    pub const fn new(seconds: i64, nanos: u32) -> Option<Self> {
        if nanos >= 1_000_000_000 {
            return None;
        }
        Some(Self { seconds, nanos })
    }

    /// Whole seconds since 1970.
    pub const fn seconds(&self) -> i64 {
        self.seconds
    }

    /// The nanoseconds after them, below 10^9.
    pub const fn nanos(&self) -> u32 {
        self.nanos
    }
}

/// The public half of a key that signs roots, with its generation. Both
/// come from a tree certificate, which the caller has checked (C28, C30).
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct TreeKey {
    generation: NonZeroU32,
    key: CompositeVerifyingKey,
    id: Hash,
}

impl TreeKey {
    /// The key of this generation.
    pub fn new(generation: NonZeroU32, key: CompositeVerifyingKey) -> Self {
        let id = hash::key_id(&key.to_bytes());
        Self {
            generation,
            key,
            id,
        }
    }

    /// Its generation.
    pub const fn generation(&self) -> NonZeroU32 {
        self.generation
    }

    /// Its ID, which a root's body holds.
    pub const fn id(&self) -> &Hash {
        &self.id
    }
}

/// What a root commits to, beside its place in the history.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Contents {
    /// The tree's root.
    pub tree: Hash,
    /// The audit log's newest link ([`hash::audit_link`]).
    pub audit: Hash,
    /// When the root was issued. It is left out while the service has no
    /// authenticated time, so a revocation never waits for a clock.
    pub issued: Option<Date>,
}

/// A root without its signature. Its rules hold, whichever way it was
/// made: only the first epoch lacks a previous root.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct RootBody {
    realm: ObjectId,
    generation: NonZeroU32,
    key_id: Hash,
    epoch: NonZeroU64,
    previous: Hash,
    contents: Contents,
}

impl RootBody {
    /// The first root of a realm, epoch 1.
    pub fn first(realm: ObjectId, key: &TreeKey, contents: Contents) -> Self {
        Self {
            realm,
            generation: key.generation,
            key_id: key.id,
            epoch: NonZeroU64::MIN,
            previous: NONE,
            contents,
        }
    }

    /// The root after `last`, by the same key or one of a newer
    /// generation.
    pub fn next(last: &VerifiedRoot, key: &TreeKey, contents: Contents) -> Result<Self, RootError> {
        let was = last.body;
        if key.generation < was.generation {
            return Err(RootError::Generation);
        }
        // One generation is one key.
        if key.generation == was.generation && key.id != was.key_id {
            return Err(RootError::Key);
        }
        Ok(Self {
            realm: was.realm,
            generation: key.generation,
            key_id: key.id,
            epoch: was.epoch.checked_add(1).ok_or(RootError::Epoch)?,
            previous: last.hash,
            contents,
        })
    }

    /// The root after `last` by a key of a higher generation, when `last`
    /// may never have been signed: its key is gone, or the disk was
    /// restored. **Only the service that stored `last` may call this,** for
    /// the newest body of its own. For any other, use [`Self::next`], which
    /// asks for a root whose signature is right.
    ///
    /// The epoch goes on from `last`, so no epoch ever gets two bodies here.
    /// A follower takes the root whatever it saw last, since a higher
    /// generation comes before any epoch (rule 12).
    pub fn next_generation(
        last: &Self,
        key: &TreeKey,
        contents: Contents,
    ) -> Result<Self, RootError> {
        if key.generation <= last.generation {
            return Err(RootError::Generation);
        }
        Ok(Self {
            realm: last.realm,
            generation: key.generation,
            key_id: key.id,
            epoch: last.epoch.checked_add(1).ok_or(RootError::Epoch)?,
            previous: last.hash(),
            contents,
        })
    }

    /// Reads a body, and nothing after it.
    pub fn decode(octets: &[u8]) -> Result<Self, RootError> {
        let mut rest = octets;
        let body = Self::take(&mut rest)?;
        if !rest.is_empty() {
            return Err(RootError::Trailing);
        }
        Ok(body)
    }

    fn take(rest: &mut &[u8]) -> Result<Self, RootError> {
        if field(rest)? != MAGIC {
            return Err(RootError::Magic);
        }
        if u16::from_be_bytes(field(rest)?) != FORMAT {
            return Err(RootError::Format);
        }
        if field(rest)? != COMPOSITE_OID_DER {
            return Err(RootError::Algorithm);
        }
        let realm = ObjectId::from_octets(field(rest)?);
        let generation = u32::from_be_bytes(field(rest)?);
        let generation = NonZeroU32::new(generation).ok_or(RootError::Generation)?;
        let key_id = Hash::from_octets(field(rest)?);
        let epoch = u64::from_be_bytes(field(rest)?);
        let epoch = NonZeroU64::new(epoch).ok_or(RootError::Epoch)?;
        let previous = Hash::from_octets(field(rest)?);
        if epoch == NonZeroU64::MIN && previous != NONE {
            return Err(RootError::Previous);
        }
        let tree = Hash::from_octets(field(rest)?);
        let audit = Hash::from_octets(field(rest)?);
        let issued = match field(rest)? {
            [0] => None,
            [1] => {
                let seconds = i64::from_be_bytes(field(rest)?);
                let nanos = u32::from_be_bytes(field(rest)?);
                Some(Date::new(seconds, nanos).ok_or(RootError::Date)?)
            }
            _ => return Err(RootError::Date),
        };
        Ok(Self {
            realm,
            generation,
            key_id,
            epoch,
            previous,
            contents: Contents {
                tree,
                audit,
                issued,
            },
        })
    }

    /// The octets that are hashed and signed, 193 or 205. The service
    /// stores them before it signs them.
    pub fn octets(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(BODY_MAX);
        out.extend_from_slice(&MAGIC);
        out.extend_from_slice(&FORMAT.to_be_bytes());
        out.extend_from_slice(&COMPOSITE_OID_DER);
        out.extend_from_slice(self.realm.as_octets());
        out.extend_from_slice(&self.generation.get().to_be_bytes());
        out.extend_from_slice(self.key_id.as_octets());
        out.extend_from_slice(&self.epoch.get().to_be_bytes());
        out.extend_from_slice(self.previous.as_octets());
        out.extend_from_slice(self.contents.tree.as_octets());
        out.extend_from_slice(self.contents.audit.as_octets());
        match self.contents.issued {
            None => out.push(0),
            Some(date) => {
                out.push(1);
                out.extend_from_slice(&date.seconds.to_be_bytes());
                out.extend_from_slice(&date.nanos.to_be_bytes());
            }
        }
        out
    }

    /// The hash that names this root, and that the next one holds.
    pub fn hash(&self) -> Hash {
        hash::root_body(&self.octets())
    }

    /// Signs the body with the key that it names. `randomness` is fresh
    /// from the entropy service for each signature (ADR 0069, rule 3).
    pub fn sign(
        self,
        key: &CompositeSigningKey,
        randomness: &[u8; RANDOMNESS_LEN],
    ) -> Result<SignedRoot, RootError> {
        if hash::key_id(&key.verifying_key().to_bytes()) != self.key_id {
            return Err(RootError::Key);
        }
        let signature = key
            .sign(&self.octets(), CONTEXT, randomness)
            .map_err(|_| RootError::Signing)?;
        Ok(SignedRoot::join(self, signature))
    }

    /// The realm.
    pub const fn realm(&self) -> &ObjectId {
        &self.realm
    }

    /// The generation of the key that signs it.
    pub const fn generation(&self) -> NonZeroU32 {
        self.generation
    }

    /// The ID of that key.
    pub const fn key_id(&self) -> &Hash {
        &self.key_id
    }

    /// The epoch, from 1.
    pub const fn epoch(&self) -> NonZeroU64 {
        self.epoch
    }

    /// The hash of the previous root's body, or `None` in the first epoch.
    pub fn previous(&self) -> Option<&Hash> {
        (self.epoch != NonZeroU64::MIN).then_some(&self.previous)
    }

    /// What the root commits to.
    pub const fn contents(&self) -> &Contents {
        &self.contents
    }
}

/// The next field, of a fixed length.
fn field<const N: usize>(rest: &mut &[u8]) -> Result<[u8; N], RootError> {
    take(rest).ok_or(RootError::Truncated)
}

/// A body and a signature. Its form is right, and nothing says yet that it
/// can be trusted.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct SignedRoot {
    body: RootBody,
    signature: CompositeSignature,
}

impl SignedRoot {
    /// Reads a signed root. Its signature isn't verified.
    pub fn decode(octets: &[u8]) -> Result<Self, RootError> {
        let mut rest = octets;
        let body = RootBody::take(&mut rest)?;
        if rest.len() < SIGNATURE_LEN {
            return Err(RootError::Truncated);
        }
        if rest.len() > SIGNATURE_LEN {
            return Err(RootError::Trailing);
        }
        let signature = CompositeSignature::from_bytes(rest).map_err(|_| RootError::Signature)?;
        Ok(Self { body, signature })
    }

    /// Its octets, the ones that [`Self::decode`] read.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = self.body.octets();
        out.extend_from_slice(&self.signature.to_bytes());
        out
    }

    /// Joins a body and the signature that a key service made of
    /// [`RootBody::octets`] under [`CONTEXT`] (C25). It isn't verified
    /// here, so the service verifies the result before it sends it.
    pub const fn join(body: RootBody, signature: CompositeSignature) -> Self {
        Self { body, signature }
    }

    /// The body, which may be anyone's until [`Self::verify`] takes it. A
    /// node reads the generation and the key's ID in it to find the key.
    pub const fn body(&self) -> &RootBody {
        &self.body
    }

    /// Verifies that `key` signed this root for `realm`. The realm and the
    /// key's name come first, so a root of another's is cheap to refuse.
    pub fn verify(&self, realm: &ObjectId, key: &TreeKey) -> Result<VerifiedRoot, RootError> {
        if self.body.realm != *realm {
            return Err(RootError::Realm);
        }
        if self.body.generation != key.generation || self.body.key_id != key.id {
            return Err(RootError::Key);
        }
        let octets = self.body.octets();
        key.key
            .verify(&octets, CONTEXT, &self.signature)
            .map_err(|_| RootError::Signature)?;
        Ok(VerifiedRoot {
            body: self.body,
            hash: hash::root_body(&octets),
        })
    }
}

/// A root whose signature is right. Only [`SignedRoot::verify`] makes one.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct VerifiedRoot {
    body: RootBody,
    hash: Hash,
}

impl VerifiedRoot {
    /// Its body.
    pub const fn body(&self) -> &RootBody {
        &self.body
    }

    /// Its body's hash, which names the root.
    pub const fn hash(&self) -> &Hash {
        &self.hash
    }
}

/// How a root that a follower takes stands to the last one.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Step {
    /// It is the first that this follower sees.
    First,
    /// It is newer. The node moves to it.
    Newer,
    /// It is the same root, perhaps with another signature.
    Same,
}

/// Why a follower refuses a root.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Refusal {
    /// It is another realm's.
    Realm,
    /// An older key generation signed it.
    OldKey,
    /// Its epoch is lower than the last root's, and it shows no fork.
    Older,
    /// It and the last root can't both be in one history, or two keys
    /// signed them under one generation. So the key was stolen or a service
    /// is broken, and the follower takes no more roots of this generation.
    Fork,
    /// An earlier root of this generation showed a fork.
    Forked,
}

/// The order of roots, as one node sees it (rule 12).
///
/// The key's generation comes first, then the epoch. So the roots of a
/// thief who holds an old key lose to a newer generation, however high
/// their epochs are.
///
/// The node stores the last root that the follower took and whether it is
/// forked, durably, before it uses either, and gives both to
/// [`Self::resume`] after a restart. A node that forgot them could be shown
/// an old root again.
#[derive(Clone, Debug)]
pub struct Follower {
    realm: ObjectId,
    last: Option<VerifiedRoot>,
    forked: bool,
}

impl Follower {
    /// A follower of this realm's roots that has seen none.
    pub const fn new(realm: ObjectId) -> Self {
        Self {
            realm,
            last: None,
            forked: false,
        }
    }

    /// A follower that goes on from the last root it took.
    pub const fn resume(last: VerifiedRoot, forked: bool) -> Self {
        Self {
            realm: last.body.realm,
            last: Some(last),
            forked,
        }
    }

    /// The last root that it took.
    pub const fn last(&self) -> Option<&VerifiedRoot> {
        self.last.as_ref()
    }

    /// Whether the last root's generation showed a fork. The node then
    /// treats its tree as stale, until a newer generation signs a root.
    pub const fn is_forked(&self) -> bool {
        self.forked
    }

    /// Takes a root, or refuses it.
    pub fn accept(&mut self, root: &VerifiedRoot) -> Result<Step, Refusal> {
        if root.body.realm != self.realm {
            return Err(Refusal::Realm);
        }
        let step = match &self.last {
            None => Step::First,
            Some(last) if root.body.generation < last.body.generation => {
                return Err(Refusal::OldKey);
            }
            // The last generation's epochs and forks no longer matter.
            Some(last) if root.body.generation > last.body.generation => Step::Newer,
            Some(_) if self.forked => return Err(Refusal::Forked),
            Some(last) if root.hash == last.hash => return Ok(Step::Same),
            // An older root can show a fork too, so this comes first.
            Some(last) if !agree(last, root) => {
                self.forked = true;
                return Err(Refusal::Fork);
            }
            Some(last) if root.body.epoch < last.body.epoch => return Err(Refusal::Older),
            Some(_) => Step::Newer,
        };
        self.last = Some(*root);
        self.forked = false;
        Ok(step)
    }
}

/// Whether two different roots of one generation can be in one history. One
/// key signs a generation. Two roots of one epoch can't be, and of two
/// epochs in a row, the second must name the first. Of two that are further
/// apart, neither names the other, so nothing can be told.
fn agree(a: &VerifiedRoot, b: &VerifiedRoot) -> bool {
    let (first, second) = if a.body.epoch < b.body.epoch {
        (a, b)
    } else {
        (b, a)
    };
    first.body.key_id == second.body.key_id
        && match second.body.epoch.get() - first.body.epoch.get() {
            0 => false,
            1 => second.body.previous == first.hash,
            _ => true,
        }
}
