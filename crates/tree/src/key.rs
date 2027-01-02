// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The layout of every key (ADR 0084, rule 4), and what may be marked as
//! revoked (rule 5).
//!
//! | Tree | What | Key |
//! |---|---|---|
//! | 0 | [`Key::Realm`] | `01`, zeros |
//! | 0 | [`Key::TokenKey`] | `02`, slot 1, zeros |
//! | 0 | [`Key::RealmSettings`] | `03`, zeros |
//! | 0 | [`Key::NodeSettings`] | `04`, authority 16, zeros |
//! | 1 | [`Key::Head`] | authority 16, sequence 8, zeros |
//! | 1 | [`Key::Grant`] | authority 16, sequence 8, generation 1, levels 3, 2 and 2 |
//! | 2 | [`Key::Principal`] | the object ID |
//! | 3 | [`Key::Template`] | `01`, 31 octets of the record's hash |
//! | 3 | [`Key::Policy`] | `02`, 31 octets of a derived key |
//! | 3 | [`Key::Schema`] | `03`, 31 octets of a derived key |
//! | 4 | [`Key::IssuerHead`] | issuer part 12, zeros |
//! | 4 | [`Key::Certificate`] | issuer part 12, expiry week 4, serial number 16 |
//!
//! [`Key::parse`] refuses every other path, the catalog's too until C51
//! defines its keys. [`Unit::parse`] refuses every prefix that rule 5
//! doesn't list. Each layout has one form, so parsing and writing are
//! exact inverses.

use core::num::{NonZeroU8, NonZeroU32};

use aspis_object_id::{ObjectId, Uuid, well_known::RESERVED_AUTHORITY};

use crate::{
    hash::{Hash, derived},
    octets::{take, zeros},
    path::{Path, Prefix, Tree},
};

/// The seconds in a week, by which certificates' expiry is grouped.
const WEEK: i64 = 604_800;

// The first octet of tree 0's and tree 3's keys.
const REALM: u8 = 1;
const TOKEN_KEY: u8 = 2;
const REALM_SETTINGS: u8 = 3;
const NODE_SETTINGS: u8 = 4;
const TEMPLATE: u8 = 1;
const POLICY: u8 = 2;
const SCHEMA: u8 = 3;

// The kinds of derived key (rule 4), beside their tree's number.
const POLICY_NAME: u8 = 2;
const SCHEMA_MAJOR: u8 = 3;
const ISSUER: u8 = 0;

/// The part of an object's ID that a key holds: its first 24 octets. Two
/// IDs can share them, so a reader compares the whole ID with the one in
/// the object's head record and in the grant (rule 6), with
/// `record::are_about`.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub struct ObjectKey {
    /// The authority that minted the ID.
    pub authority: Uuid,
    /// Its sequence number.
    pub sequence: u64,
}

impl ObjectKey {
    /// The part of `id` that a key holds.
    pub const fn of(id: &ObjectId) -> Self {
        Self {
            authority: id.authority(),
            sequence: id.sequence(),
        }
    }

    fn take(rest: &mut &[u8]) -> Option<Self> {
        Some(Self {
            authority: Uuid::from_octets(take(rest)?),
            sequence: u64::from_be_bytes(take(rest)?),
        })
    }
}

/// Where a grant is under its object's generation: one to three levels.
/// The second is a grant passed on from the first, and the third from the
/// second (rule 7).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub struct Levels {
    first: u32,
    second: u16,
    third: u16,
}

impl Levels {
    /// The highest first level, 2^24 - 1.
    pub const MAX_FIRST: u32 = 0xff_ffff;

    /// The levels, where 0 is an unused one. `None` if the first is 0 or
    /// above [`Self::MAX_FIRST`], or if the third is used and the second
    /// isn't.
    pub const fn new(first: u32, second: u16, third: u16) -> Option<Self> {
        if first == 0 || first > Self::MAX_FIRST || (second == 0 && third != 0) {
            return None;
        }
        Some(Self {
            first,
            second,
            third,
        })
    }

    /// The first level, 1 to 2^24 - 1.
    pub const fn first(&self) -> u32 {
        self.first
    }

    /// The second level, or 0.
    pub const fn second(&self) -> u16 {
        self.second
    }

    /// The third level, or 0.
    pub const fn third(&self) -> u16 {
        self.third
    }

    /// How many levels are used, 1 to 3.
    pub const fn depth(&self) -> u8 {
        match (self.second, self.third) {
            (0, _) => 1,
            (_, 0) => 2,
            _ => 3,
        }
    }

    fn take(rest: &mut &[u8]) -> Option<Self> {
        let [a, b, c] = take(rest)?;
        Self::new(
            u32::from_be_bytes([0, a, b, c]),
            u16::from_be_bytes(take(rest)?),
            u16::from_be_bytes(take(rest)?),
        )
    }

    fn octets(&self) -> [u8; 7] {
        let [_, a, b, c] = self.first.to_be_bytes();
        let [d, e] = self.second.to_be_bytes();
        let [f, g] = self.third.to_be_bytes();
        [a, b, c, d, e, f, g]
    }
}

/// What a certificate's key holds of its issuer: 12 octets of a derived
/// key. The issuer's head record has the whole ID.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub struct IssuerPart(pub [u8; 12]);

impl IssuerPart {
    /// The part for the issuer with this ID.
    pub fn of(issuer: &ObjectId) -> Self {
        let hash = derived(Tree::Certificates as u8, ISSUER, &[issuer.as_octets()]);
        Self(first_octets(&hash))
    }
}

/// Where one of the realm's keys for tokens is: 1 to 4 (ADR 0099, rule 22).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub struct TokenSlot(NonZeroU8);

impl TokenSlot {
    /// How many slots there are, and so how many such keys at a time.
    pub const COUNT: u8 = 4;
    /// The first one, which a new realm's first key has.
    pub const FIRST: Self = Self(NonZeroU8::MIN);

    /// The slot with this number, or `None` if there is none.
    pub const fn new(number: u8) -> Option<Self> {
        match NonZeroU8::new(number) {
            Some(slot) if number <= Self::COUNT => Some(Self(slot)),
            _ => None,
        }
    }

    /// Its number.
    pub const fn get(self) -> u8 {
        self.0.get()
    }

    /// Every slot, in ascending order.
    pub fn all() -> impl Iterator<Item = Self> {
        (1..=Self::COUNT).filter_map(Self::new)
    }
}

/// The week a certificate expires in, from its notAfter in seconds since
/// 1970: what its key holds. `None` before week 1, or past what the key
/// has room for.
pub fn expiry_week(not_after: i64) -> Option<NonZeroU32> {
    NonZeroU32::new(u32::try_from(not_after.div_euclid(WEEK)).ok()?)
}

/// What a path means.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub enum Key {
    /// The realm's own record.
    Realm,
    /// A public key that signs the realm's tokens.
    TokenKey(TokenSlot),
    /// What administrators have set for the whole realm.
    RealmSettings,
    /// What they have set for the node with this authority.
    NodeSettings(Uuid),
    /// An object's head record.
    Head(ObjectKey),
    /// A grant on an object.
    Grant {
        /// The object.
        object: ObjectKey,
        /// The object's generation when the grant was made.
        generation: NonZeroU8,
        /// Where the grant is under it.
        levels: Levels,
    },
    /// A principal or a group, by its ID.
    Principal(ObjectId),
    /// A template, by the start of its record's hash.
    Template([u8; 31]),
    /// A static policy, by a hash of its name.
    Policy([u8; 31]),
    /// A schema fragment, by a hash of its interface and major.
    Schema([u8; 31]),
    /// An issuer's head record.
    IssuerHead(IssuerPart),
    /// A certificate.
    Certificate {
        /// Its issuer.
        issuer: IssuerPart,
        /// The week it expires in ([`expiry_week`]).
        week: NonZeroU32,
        /// Its serial number, as an unsigned big-endian integer with
        /// leading zeros. One that is negative, or needs more than 16
        /// octets, has no key.
        serial: [u8; 16],
    },
}

impl Key {
    /// The key of the template whose record has this hash.
    pub fn template(record: &Hash) -> Self {
        Self::Template(first_octets(record))
    }

    /// The key of the static policy with this name.
    pub fn policy(name: &str) -> Self {
        let hash = derived(Tree::Policies as u8, POLICY_NAME, &[name.as_bytes()]);
        Self::Policy(first_octets(&hash))
    }

    /// The key of the schema fragment of this interface's major version.
    pub fn schema(interface: &ObjectId, major: u16) -> Self {
        let input: [&[u8]; 2] = [interface.as_octets(), &major.to_be_bytes()];
        let hash = derived(Tree::Policies as u8, SCHEMA_MAJOR, &input);
        Self::Schema(first_octets(&hash))
    }

    /// The path the key is at.
    pub fn path(&self) -> Path {
        match self {
            Self::Realm => Path::of(Tree::Realm, &[&[REALM]]),
            Self::TokenKey(slot) => Path::of(Tree::Realm, &[&[TOKEN_KEY, slot.get()]]),
            Self::RealmSettings => Path::of(Tree::Realm, &[&[REALM_SETTINGS]]),
            Self::NodeSettings(node) => Path::of(Tree::Realm, &[&[NODE_SETTINGS], &node.octets()]),
            Self::Head(object) => object_path(object, 0, &[]),
            Self::Grant {
                object,
                generation,
                levels,
            } => object_path(object, generation.get(), &levels.octets()),
            Self::Principal(id) => Path::of(Tree::Principals, &[id.as_octets()]),
            Self::Template(part) => Path::of(Tree::Policies, &[&[TEMPLATE], part]),
            Self::Policy(part) => Path::of(Tree::Policies, &[&[POLICY], part]),
            Self::Schema(part) => Path::of(Tree::Policies, &[&[SCHEMA], part]),
            Self::IssuerHead(issuer) => Path::of(Tree::Certificates, &[&issuer.0]),
            Self::Certificate {
                issuer,
                week,
                serial,
            } => Path::of(
                Tree::Certificates,
                &[&issuer.0, &week.get().to_be_bytes(), serial],
            ),
        }
    }

    /// What `path` means, or `None` if no key has that layout.
    pub fn parse(path: &Path) -> Option<Self> {
        let rest = &mut path.as_octets().as_slice();
        let [tree] = take(rest)?;
        let key = match tree {
            0 => {
                let [kind] = take(rest)?;
                let key = match kind {
                    REALM => Self::Realm,
                    TOKEN_KEY => {
                        let [slot] = take(rest)?;
                        Self::TokenKey(TokenSlot::new(slot)?)
                    }
                    REALM_SETTINGS => Self::RealmSettings,
                    NODE_SETTINGS => Self::NodeSettings(Uuid::from_octets(take(rest)?)),
                    _ => return None,
                };
                zeros(rest).then_some(key)?
            }
            1 => {
                let object = ObjectKey::take(rest)?;
                let [generation] = take(rest)?;
                match NonZeroU8::new(generation) {
                    None => zeros(rest).then_some(Self::Head(object))?,
                    Some(generation) => Self::Grant {
                        object,
                        generation,
                        levels: Levels::take(rest)?,
                    },
                }
            }
            2 => Self::Principal(ObjectId::from_octets(take(rest)?)),
            3 => {
                let [kind] = take(rest)?;
                let part = take(rest)?;
                match kind {
                    TEMPLATE => Self::Template(part),
                    POLICY => Self::Policy(part),
                    SCHEMA => Self::Schema(part),
                    _ => return None,
                }
            }
            4 => {
                let issuer = IssuerPart(take(rest)?);
                let week = u32::from_be_bytes(take(rest)?);
                let serial = take(rest)?;
                match NonZeroU32::new(week) {
                    None => zeros(&serial).then_some(Self::IssuerHead(issuer))?,
                    Some(week) => Self::Certificate {
                        issuer,
                        week,
                        serial,
                    },
                }
            }
            _ => return None,
        };
        Some(key)
    }
}

/// What a marker may revoke (rule 5). The hashing allows a marker on any
/// 2 to 33 whole octets; a writer marks only these.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub enum Unit {
    /// Every grant on every object of one authority, never the reserved
    /// one.
    Objects(Uuid),
    /// An object, for good: its head and all its grants. Never one of the
    /// reserved authority's, whose IDs name lasting roles.
    Object(ObjectKey),
    /// One generation of an object's grants. Never generation 255 of an
    /// object of the reserved authority: no generation comes after it, and
    /// such an object can't get a new ID. Its grants are marked one by one.
    Generation(ObjectKey, NonZeroU8),
    /// A grant, with everything passed on from it.
    Grant(ObjectKey, NonZeroU8, Levels),
    /// Every principal and group of one authority, never the reserved one.
    Principals(Uuid),
    /// An issuer, with its head and all its certificates.
    Issuer(IssuerPart),
    /// The certificates of an issuer that expire in one week.
    Week(IssuerPart, NonZeroU32),
    /// One record: the realm's, a principal or group, a template, a
    /// static policy, a schema fragment or a certificate.
    Record(Key),
}

impl Unit {
    /// What marking `prefix` revokes, or `None` if it may not be marked.
    pub fn parse(prefix: &Prefix) -> Option<Self> {
        let path = prefix.first();
        let mut key = path.as_octets().get(1..)?;
        let rest = &mut key;
        // The lengths that the record's table gives, in octets.
        let length = prefix.bits() / 8;
        if !prefix.bits().is_multiple_of(8) {
            return None;
        }
        match (path.tree(), length) {
            (1, 17) => Some(Self::Objects(authority(rest)?)),
            (1, 25) => {
                let object = ObjectKey::take(rest)?;
                (object.authority != RESERVED_AUTHORITY).then_some(Self::Object(object))
            }
            (1, 26) => {
                let object = ObjectKey::take(rest)?;
                let [generation] = take(rest)?;
                let last = object.authority == RESERVED_AUTHORITY && generation == u8::MAX;
                let generation = NonZeroU8::new(generation).filter(|_| !last)?;
                Some(Self::Generation(object, generation))
            }
            (1, 29 | 31 | 33) => match Key::parse(path)? {
                // The levels end where the prefix does.
                Key::Grant {
                    object,
                    generation,
                    levels,
                } if u16::from(levels.depth()) * 2 + 27 == length => {
                    Some(Self::Grant(object, generation, levels))
                }
                _ => None,
            },
            (2, 17) => Some(Self::Principals(authority(rest)?)),
            (4, 13) => Some(Self::Issuer(IssuerPart(take(rest)?))),
            (4, 17) => {
                let issuer = IssuerPart(take(rest)?);
                let week = NonZeroU32::new(u32::from_be_bytes(take(rest)?))?;
                Some(Self::Week(issuer, week))
            }
            (0 | 2 | 3 | 4, 33) => match Key::parse(path)? {
                // A slot for a key is used again, which a marker would end. And
                // a marker on settings would leave their start values in force
                // for good.
                Key::IssuerHead(_)
                | Key::TokenKey(_)
                | Key::RealmSettings
                | Key::NodeSettings(_) => None,
                key => Some(Self::Record(key)),
            },
            _ => None,
        }
    }
}

/// The next octets as an authority that may be marked.
fn authority(rest: &mut &[u8]) -> Option<Uuid> {
    let authority = Uuid::from_octets(take(rest)?);
    (authority != RESERVED_AUTHORITY).then_some(authority)
}

/// A path in the grant tree.
fn object_path(object: &ObjectKey, generation: u8, levels: &[u8]) -> Path {
    Path::of(
        Tree::Grants,
        &[
            &object.authority.octets(),
            &object.sequence.to_be_bytes(),
            &[generation],
            levels,
        ],
    )
}

/// The start of a hash, as long as a key has room for.
fn first_octets<const N: usize>(hash: &Hash) -> [u8; N] {
    crate::octets::join(&[hash.as_octets().get(..N).unwrap_or_default()])
}
