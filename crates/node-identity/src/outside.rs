// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What is outside the state machine: the key service, the way to the realm's
//! CA, the disk, the date and the log. The program implements it, and the
//! tests model it.
//!
//! **A call ends in the time that the implementation gives it,** and one that
//! wasn't answered may have been carried out or not. The machine then looks
//! again before it goes on. The three calls to another node don't wait: they
//! begin something, and are [`FarError::Pending`] until it is done.

use alloc::vec::Vec;

use aspis_interfaces::aspis::identity::v1::types;
use aspis_object_id::{ObjectId, Uuid};
use aspis_x509::RealmDomain;

use crate::stored::Address;

/// Which of the node's two operational keys is meant.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Which {
    /// The one that signs.
    Operational,
    /// The one that is to take its place.
    Next,
}

/// The two ways to ask for a certificate.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Way {
    /// On a connection where the node shows no certificate.
    Enroll,
    /// On an ordinary connection, with the certificate that is in force.
    Renew,
}

/// How the key service stands.
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct Keys {
    /// It does nothing more before a reboot.
    pub stopped: bool,
    /// The node's authority, once it is known.
    pub node: Option<Uuid>,
    /// The realm that this identity is tied to.
    pub realm: Option<RealmDomain>,
    /// How often the machine has started with this identity.
    pub boots: u64,
    /// Whether that includes this start.
    pub counted: bool,
    /// The SHA3-256 of the emergency public key that it has.
    pub emergency: Option<[u8; 32]>,
    /// The operational key.
    pub operational: Option<ObjectId>,
    /// The key that is to take its place.
    pub next: Option<ObjectId>,
    /// Operational keys of former identities.
    pub former: Vec<ObjectId>,
}

/// What a key signs to get its certificate (`request` of
/// `aspis.keys.manage/1`).
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Signed {
    /// The signing request, in DER.
    pub request: Vec<u8>,
    /// The key's signature under an `asking` of `aspis.ca/1`.
    pub asking: Vec<u8>,
}

/// What the earlier key says of the new one, and what checks it.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct EarlierKey {
    /// A `statement` of `aspis.ca/1`.
    pub statement: Vec<u8>,
    /// The earlier key.
    pub public_key: Vec<u8>,
    /// Its signature.
    pub signature: Vec<u8>,
}

/// Why the key service didn't do something.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum KeyError {
    /// It can't at the moment, or it didn't answer, or it doesn't know
    /// whether it was done.
    NotNow,
    /// There is no such key.
    NoSuchKey,
    /// The key can't be read or opened.
    Damaged,
    /// The identity is tied to another realm.
    OtherRealm,
    /// The node has another authority.
    OtherNode,
    /// It holds a key of the realm.
    HasRealmKey,
    /// It has a row that can't be read, which may hold a key of the realm.
    UnreadableKey,
    /// It can't take what it was given.
    Bad,
}

/// What a CA answers instead of a certificate (the errors of `aspis.ca/1`).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Refusal {
    /// The proofs don't hold.
    Refused,
    /// No administrator has approved the node.
    NotApproved,
    /// The approval has ended.
    ApprovalEnded,
    /// The node was removed.
    Removed,
    /// An administrator has to decide.
    Suspended,
    /// Not at the moment.
    NotNow,
    /// The new key was used before.
    UsedKey,
}

/// Why there is no answer from another node.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum FarError {
    /// Not yet. The machine calls again when it is woken.
    Pending,
    /// Nobody answered, or the connection was lost.
    NoAnswer,
    /// A connection was refused over a certificate, by either end.
    Certificate,
    /// The CA refused.
    Ca(Refusal),
}

/// The disk didn't do something, or nobody knows whether it did.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct StoreError;

/// The three certificates that a server shows to a node that joins, in DER.
/// Nothing about them was checked, but that the server has the first one's
/// key.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Chain {
    /// The server's own.
    pub leaf: Vec<u8>,
    /// The CA's.
    pub ca: Vec<u8>,
    /// The root's.
    pub root: Vec<u8>,
}

/// What a founding node begins with: the files that the ceremony left with its
/// own authorization service, which is a part of what it trusts.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Founding {
    /// The realm's object ID.
    pub realm: ObjectId,
    /// Its domain name.
    pub domain: RealmDomain,
    /// The root's certificate, in DER.
    pub root_certificate: Vec<u8>,
    /// The node's first certificate, which its genesis key signed, in DER.
    pub certificate: Vec<u8>,
    /// The number of the key that signs the tree.
    pub key_number: u32,
}

/// Where the realm's CA is.
#[derive(Clone, Copy, Debug)]
pub struct Ca<'a> {
    /// The node, if it is known. The network server may know better where it
    /// is.
    pub node: Option<&'a ObjectId>,
    /// Where a person said that it is.
    pub addresses: &'a [Address],
    /// It is on this node, so there is nobody to connect to.
    pub is_here: bool,
}

/// What can be wrong. For whoever looks at the node.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Problem {
    /// Nobody answered at any address.
    NoAnswer,
    /// There is no date.
    NoDate,
    /// Whoever answered isn't of the realm that a person named.
    OtherRealm,
    /// The tree's key is older than its number says.
    OldKeyNumber,
    /// Something in the answer didn't hold.
    BadAnswer,
    /// Certificates aren't in force at this node's date.
    WrongDate,
    /// What the CA said.
    Ca(Refusal),
    /// The identity is tied to another realm.
    TiedElsewhere,
    /// The key service can't do it, or has stopped.
    Keys,
    /// The disk can't be read or written.
    Storage,
    /// What is stored can't be read. It is never written over.
    Damaged,
}

impl Problem {
    /// Its number on the wire.
    pub const fn number(self) -> types::Problem {
        match self {
            Self::NoAnswer => types::Problem::NO_ANSWER,
            Self::NoDate => types::Problem::NO_DATE,
            Self::OtherRealm => types::Problem::OTHER_REALM,
            Self::OldKeyNumber => types::Problem::OLD_KEY_NUMBER,
            // A key that was used before is replaced, so the next try has
            // another.
            Self::BadAnswer | Self::Ca(Refusal::UsedKey) => types::Problem::BAD_ANSWER,
            Self::Ca(Refusal::Refused) => types::Problem::REFUSED,
            Self::Ca(Refusal::NotApproved) => types::Problem::NOT_APPROVED,
            Self::Ca(Refusal::ApprovalEnded) => types::Problem::APPROVAL_ENDED,
            Self::Ca(Refusal::Removed) => types::Problem::REMOVED,
            Self::Ca(Refusal::Suspended) => types::Problem::SUSPENDED,
            Self::Ca(Refusal::NotNow) => types::Problem::NOT_NOW,
            Self::TiedElsewhere => types::Problem::TIED_ELSEWHERE,
            Self::Keys => types::Problem::KEYS,
            Self::Storage => types::Problem::STORAGE,
            Self::Damaged => types::Problem::DAMAGED,
            Self::WrongDate => types::Problem::WRONG_DATE,
        }
    }
}

/// A line for the log. None has a secret.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Note {
    /// The node, with this UUID, asks for its first certificate or for one to
    /// come back with. It says so at its first try, and once an hour.
    Asks(Uuid),
    /// It has a new certificate.
    Certified(Way),
    /// The next key took the operational one's place.
    Switched,
    /// The CA says that the new key was used before, so it was destroyed.
    KeyEnded,
    /// The realm's tree has a key with a higher number now.
    KeyNumber(u32),
    /// The node has another identity than what is stored was for.
    NewIdentity(Uuid),
    /// Something new is wrong.
    Trouble(Problem),
}

/// All that is outside.
pub trait Outside {
    // ---- The key service (`aspis.keys.manage/1`) --------------------------

    /// `status` and `list`.
    fn keys(&mut self) -> Result<Keys, KeyError>;

    /// `public_key`: of this key, or of the genesis key.
    fn public_key(&mut self, key: Option<&ObjectId>) -> Result<Vec<u8>, KeyError>;

    /// `make_next`.
    fn make_next(&mut self) -> Result<ObjectId, KeyError>;

    /// `certify_node`. **The first one ties the identity to the realm for
    /// good.**
    fn certify(&mut self, realm: &RealmDomain, at: i64, which: Which) -> Result<Vec<u8>, KeyError>;

    /// `request`, for the CA on the node `ca`.
    fn request(&mut self, which: Which, ca: &Uuid) -> Result<Signed, KeyError>;

    /// `succession`.
    fn succession(&mut self) -> Result<EarlierKey, KeyError>;

    /// `switch_key`.
    fn switch_key(&mut self, key: &ObjectId) -> Result<(), KeyError>;

    /// `destroy`.
    fn destroy(&mut self, key: &ObjectId) -> Result<(), KeyError>;

    /// `take_emergency`.
    fn take_emergency(&mut self, realm: &RealmDomain, key: &[u8]) -> Result<(), KeyError>;

    /// `renounce`.
    fn renounce(&mut self, node: &Uuid) -> Result<(), KeyError>;

    // ---- The CA (`aspis.ca/1`) ---------------------------------------------

    /// Connects to a node without showing a certificate, and gives what that
    /// one showed. The connection stays for one [`Self::enroll`].
    fn chain(&mut self, ca: &Ca<'_>) -> Result<Chain, FarError>;

    /// `enroll`, on that connection or on this node. It gives the answer's
    /// octets.
    fn enroll(&mut self, ca: &Ca<'_>, request: &[u8]) -> Result<Vec<u8>, FarError>;

    /// `renew`.
    fn renew(&mut self, ca: &Ca<'_>, request: &[u8]) -> Result<Vec<u8>, FarError>;

    /// Gives up whatever is [`FarError::Pending`], and the connection of
    /// [`Self::chain`].
    fn hang_up(&mut self);

    // ---- This node ---------------------------------------------------------

    /// The record that was stored last, or None if there is none.
    fn load(&mut self) -> Result<Option<Vec<u8>>, StoreError>;

    /// Stores the record in one change: after a crash there is the old one or
    /// the new one.
    fn save(&mut self, record: &[u8]) -> Result<(), StoreError>;

    /// What the ceremony left, if this is a realm's founding node.
    fn founding(&mut self) -> Result<Option<Founding>, StoreError>;

    /// Where this node may be reached, for the CA to pass on. The first
    /// [`crate::stored::MAX_ADDRESSES`] are used.
    fn addresses(&mut self) -> Vec<Address>;

    /// The date in seconds since 1970, or None if the node has none that it
    /// may rely on.
    fn date(&mut self) -> Option<i64>;

    /// [`crate::Node::status`] or [`crate::Node::credentials`] says something
    /// else now.
    fn changed(&mut self);

    /// A line for the log.
    fn note(&mut self, note: Note);
}
