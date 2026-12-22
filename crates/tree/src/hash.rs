// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The tree's hashes (ADR 0084, rule 3).
//!
//! Each is SHA3-256 over [`DOMAIN`], then an octet for the kind of thing
//! hashed, then that kind's fixed layout. So no two kinds share an input.
//! A node's hash is [`Node::hash`](crate::Node::hash).

use core::{
    fmt,
    num::{NonZeroU8, NonZeroU64},
};

use aspis_crypto::hash::Sha3_256;
use aspis_object_id::authority::{COMPOSITE_OID_DER, COMPOSITE_PUBLIC_KEY_LEN};

use crate::path::{Path, Prefix};

/// What every input starts with. A new format has a new one.
pub const DOMAIN: &[u8; 12] = b"aspis.tree/1";

/// The octet after [`DOMAIN`], which says what is hashed.
#[derive(Clone, Copy)]
#[repr(u8)]
enum Kind {
    Leaf = 0x00,
    Branch = 0x01,
    Marker = 0x02,
    Empty = 0x03,
    Record = 0x04,
    RootBody = 0x05,
    KeyId = 0x06,
    Derived = 0x07,
    AuditLink = 0x08,
    AuditPart = 0x09,
}

/// A SHA3-256 hash of [`DOMAIN`] and a kind's layout.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Hash([u8; Hash::LEN]);

impl Hash {
    /// A hash's length in octets.
    pub const LEN: usize = 32;

    /// The hash with these octets, read from a store or a message.
    pub const fn from_octets(octets: [u8; Self::LEN]) -> Self {
        Self(octets)
    }

    /// Its octets.
    pub const fn octets(&self) -> [u8; Self::LEN] {
        self.0
    }

    /// Its octets, borrowed.
    pub const fn as_octets(&self) -> &[u8; Self::LEN] {
        &self.0
    }
}

impl fmt::Display for Hash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.iter().try_for_each(|o| write!(f, "{o:02x}"))
    }
}

impl fmt::Debug for Hash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Hash({self})")
    }
}

fn h(kind: Kind, parts: &[&[u8]]) -> Hash {
    let mut state = Sha3_256::new();
    state.update(DOMAIN);
    state.update(&[kind as u8]);
    for part in parts {
        state.update(part);
    }
    Hash(state.finalize())
}

/// The root of a tree with no contents.
pub fn empty() -> Hash {
    h(Kind::Empty, &[])
}

/// The hash of a record's stored octets, which its leaf commits to.
pub fn record(octets: &[u8]) -> Hash {
    h(Kind::Record, &[octets])
}

/// The hash of a root's body, which names the root. The next root holds
/// it as "previous" (rule 11).
pub fn root_body(octets: &[u8]) -> Hash {
    h(Kind::RootBody, &[octets])
}

/// The ID of a signing key, from its composite public key as
/// `aspis-crypto` encodes it (rule 11).
pub fn key_id(public_key: &[u8; COMPOSITE_PUBLIC_KEY_LEN]) -> Hash {
    h(Kind::KeyId, &[&COMPOSITE_OID_DER, public_key])
}

/// A part of an entry of the audit log (rule 3). Each has a hash of its
/// own in the entry's link, so that a reader can be given one of them.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum AuditPart {
    /// What was done: one `what` of `aspis.audit/1`.
    What = 1,
    /// Who asked for it, and when: one `who` of `aspis.audit/1`.
    Who = 2,
}

/// The length of a part's salt in octets.
pub const AUDIT_SALT_LEN: usize = 16;

/// What stands before the audit log's first link: zeros.
pub const NO_LINK: Hash = Hash([0; Hash::LEN]);

/// The hash of a part of an entry of the audit log, from its stored octets.
/// `salt` is random for each part, and is erased with it. So a hash that
/// stays doesn't let anybody try out what the part said.
pub fn audit_part(part: AuditPart, salt: &[u8; AUDIT_SALT_LEN], octets: &[u8]) -> Hash {
    h(Kind::AuditPart, &[&[part as u8], salt, octets])
}

/// A link of the audit log: entry `number`, counted from 1, of this `kind`
/// (`kind` of `aspis.audit/1`), after the link `previous`, which is
/// [`NO_LINK`] for the first. `what` and `who` are the hashes of its parts
/// ([`audit_part`]). The next root holds the newest link (rule 11).
pub fn audit_link(
    kind: NonZeroU8,
    number: NonZeroU64,
    previous: &Hash,
    what: &Hash,
    who: &Hash,
) -> Hash {
    h(
        Kind::AuditLink,
        &[
            &[kind.get()],
            &number.get().to_be_bytes(),
            &previous.0,
            &what.0,
            &who.0,
        ],
    )
}

/// A derived key: what a tree's kind of key hashes (rule 4). `input` is
/// the parts, one after another.
pub(crate) fn derived(tree: u8, kind: u8, input: &[&[u8]]) -> Hash {
    let mut state = Sha3_256::new();
    state.update(DOMAIN);
    state.update(&[Kind::Derived as u8, tree, kind]);
    for part in input {
        state.update(part);
    }
    Hash(state.finalize())
}

pub(crate) fn leaf(path: &Path, record: &Hash) -> Hash {
    h(Kind::Leaf, &[path.as_octets(), &record.0])
}

/// The caller has checked that the prefix may be a branch's.
pub(crate) fn branch(prefix: &Prefix, left: &Hash, right: &Hash) -> Hash {
    h(
        Kind::Branch,
        &[
            &prefix.bits().to_be_bytes(),
            prefix.as_octets(),
            &left.0,
            &right.0,
        ],
    )
}

/// The caller has checked that the prefix may be a marker's, so `length`,
/// its whole octets, is all of it.
pub(crate) fn marker(prefix: &Prefix, length: u8, epoch: u64) -> Hash {
    h(
        Kind::Marker,
        &[&[length], prefix.as_octets(), &epoch.to_be_bytes()],
    )
}
