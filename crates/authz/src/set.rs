// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A set of changes as a client sent it: its form, which can be checked
//! without the tree, and whose it is to change.

use alloc::vec::Vec;

use aspis_interfaces::aspis::{
    audit::v1::types::u1 as logged,
    authz::v1::types::{Change, Role},
};
use aspis_object_id::ObjectId;
use aspis_tree::{
    Hash, Key, Path, Prefix, RECORD_MAX, hash,
    key::{IssuerPart, Unit},
    record::{self, Entry, PrincipalKind},
};
use idl_rt::view::{Bytes, Seq};

use crate::{
    error::{SetError, Why},
    limits::{CHANGES, GENESIS_CHANGES},
    octets::{array, from_array},
};

/// A client, as its session's grant has it.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Caller<'a> {
    /// The grant's number, which the rate goes by.
    pub client: u32,
    /// What it may do.
    pub role: Role,
    /// Its label, which goes into the audit log.
    pub label: &'a str,
}

impl Caller<'_> {
    /// Whether its role has one of these bits.
    pub(crate) const fn has(&self, bits: Role) -> bool {
        self.role.0 & bits.0 != 0
    }

    /// Whether it may read this tree with `list`, or with `prove` and
    /// `record`, which name `single` paths.
    pub(crate) const fn may_read(&self, tree: u8, single: bool) -> bool {
        let network = if single { Role::NETWORK.0 } else { 0 };
        let bits = match tree {
            // The realm's own record says for how long an answer stands.
            0 => Role::PROVIDER.0 | Role::SETTINGS.0 | network,
            1 | 3 => Role::POLICY.0,
            2 => Role::POLICY.0 | Role::REGISTRY.0 | Role::PROVIDER.0 | network,
            4 => Role::CA.0 | network,
            5 => Role::CATALOG.0,
            _ => 0,
        };
        self.has(Role(bits)) || self.reads_all()
    }

    pub(crate) const fn reads_all(&self) -> bool {
        self.has(Role(Role::CEREMONY.0 | Role::REPLICA.0))
    }
}

/// The bits of the roles that write by `submit`.
const WRITERS: Role = Role(
    Role::POLICY.0
        | Role::REGISTRY.0
        | Role::CA.0
        | Role::CATALOG.0
        | Role::PROVIDER.0
        | Role::SETTINGS.0,
);

/// A change whose form is right.
#[derive(Clone, Debug)]
pub(crate) enum Asked<'a> {
    Put {
        path: Path,
        key: Key,
        octets: &'a [u8],
        hash: Hash,
        was: Option<Hash>,
    },
    Delete {
        path: Path,
        key: Key,
        was: Hash,
    },
    Revoke {
        prefix: Prefix,
        unit: Unit,
    },
}

impl Asked<'_> {
    pub fn place(&self) -> Prefix {
        match self {
            Self::Put { path, .. } | Self::Delete { path, .. } => Prefix::whole(path),
            Self::Revoke { prefix, .. } => *prefix,
        }
    }
}

/// Who may send a set, which says what else is allowed in it.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Writer {
    /// A client, by `submit`.
    Client(Role),
    /// The realm ceremony, by `found`. There is nothing in the tree yet.
    Founder,
    /// The realm ceremony, by `replace_key`.
    Ceremony,
    /// The service itself, which deletes what has expired.
    Service,
}

impl Writer {
    /// Whether it may write anything at all.
    pub const fn may_submit(self) -> Result<(), SetError> {
        match self {
            Self::Client(role) if role.0 & WRITERS.0 == 0 => Err(SetError::NotYours),
            _ => Ok(()),
        }
    }

    /// Most changes in its sets.
    const fn most(self) -> usize {
        match self {
            Self::Founder => GENESIS_CHANGES,
            _ => CHANGES,
        }
    }

    /// Whether it may write people and groups in tree 2, and no other
    /// principal: the provider, unless it is the registry too.
    pub const fn has_people_only(self) -> bool {
        match self {
            Self::Client(role) => role.0 & Role::PROVIDER.0 != 0 && role.0 & Role::REGISTRY.0 == 0,
            _ => false,
        }
    }
}

/// Whether a record of tree 2 is a person's or a group's. One of a kind that
/// this version doesn't know is neither.
pub(crate) fn is_people(record: &Entry<'_>) -> bool {
    match record {
        Entry::Principal(p) => p.kind == PrincipalKind::PERSON,
        Entry::Group(_) => true,
        _ => false,
    }
}

/// A set whose form is right.
#[derive(Debug)]
pub(crate) struct Set<'a> {
    /// In ascending order of their places, of which no two overlap.
    pub changes: Vec<Asked<'a>>,
    /// The records, as they came.
    pub records: &'a [u8],
    pub next: Option<u64>,
    pub actor: Option<ObjectId>,
}

pub(crate) const fn invalid(why: Why, index: usize) -> SetError {
    // A set has at most `GENESIS_CHANGES`.
    let index = Some(index as u16);
    SetError::Invalid { why, index }
}

impl<'a> Set<'a> {
    /// Checks a set's form, and that every record means something and belongs
    /// at its path (ADR 0084, rule 10). It reads nothing.
    ///
    /// Whose trees they are comes first, so that a client learns nothing
    /// about a set that it may not send. Of a principal the path doesn't show
    /// the kind, so the provider's records are looked at one by one, and the
    /// ones that they replace by [`crate::rules::Check`].
    pub fn parse(
        changes: &Seq<'_, Change<'_>>,
        records: &'a [u8],
        next: Option<u64>,
        actor: Option<[u8; 32]>,
        writer: Writer,
        realm: &ObjectId,
    ) -> Result<Self, SetError> {
        if changes.len() > writer.most() {
            return Err(SetError::Invalid {
                why: Why::LENGTH,
                index: None,
            });
        }
        writer.may_submit()?;
        if let Writer::Client(role) = writer {
            for (i, change) in changes.iter().enumerate() {
                may_write(role, &change, i, realm)?;
            }
        }
        let mut out: Vec<Asked<'a>> = Vec::with_capacity(changes.len());
        let mut rest = records;
        for (i, change) in changes.iter().enumerate() {
            let wrong = |why| invalid(why, i);
            let asked = match &change {
                Change::Put(put) => {
                    let (path, key) = place(from_array(&put.path)).map_err(wrong)?;
                    let len = put.length as usize;
                    let (octets, later) = rest
                        .split_at_checked(len)
                        .filter(|_| len <= RECORD_MAX)
                        .ok_or(wrong(Why::LENGTH))?;
                    rest = later;
                    let record = record::check(&path, octets).map_err(|_| wrong(Why::RECORD))?;
                    if path.tree() == PRINCIPALS && writer.has_people_only() && !is_people(&record)
                    {
                        return Err(SetError::NotYours);
                    }
                    Asked::Put {
                        path,
                        key,
                        octets,
                        hash: hash::record(octets),
                        was: put.was.as_ref().map(|h| Hash::from_octets(from_array(h))),
                    }
                }
                Change::Delete(delete) => {
                    let (path, key) = place(from_array(&delete.path)).map_err(wrong)?;
                    Asked::Delete {
                        path,
                        key,
                        was: Hash::from_octets(from_array(&delete.was)),
                    }
                }
                Change::Revoke(revoke) => {
                    let prefix = prefix(&revoke.prefix).ok_or(wrong(Why::PLACE))?;
                    let unit = Unit::parse(&prefix).ok_or(wrong(Why::PLACE))?;
                    Asked::Revoke { prefix, unit }
                }
                // An arm of a later minor.
                _ => return Err(wrong(Why::PLACE)),
            };
            let place = asked.place();
            let last = out.last().map(Asked::place);
            if last.is_some_and(|last| last.overlaps(&place) || last > place) {
                return Err(wrong(Why::ORDER));
            }
            out.push(asked);
        }
        if !rest.is_empty() {
            return Err(SetError::Invalid {
                why: Why::LENGTH,
                index: None,
            });
        }
        Ok(Self {
            changes: out,
            records,
            next,
            actor: actor.map(ObjectId::from_octets),
        })
    }

    /// What the set does at a path itself, or to a branch that the path is
    /// in, and the change's place in the set.
    pub fn at(&self, path: &Path) -> Option<(usize, &Asked<'a>)> {
        let whole = Prefix::whole(path);
        // Only the last change that doesn't lie after the path can cover it.
        let after = self.changes.partition_point(|c| c.place() <= whole);
        let last = after.checked_sub(1)?;
        let change = self.changes.get(last)?;
        change.place().covers(path).then_some((last, change))
    }

    /// The changes as the audit log has them.
    pub fn logged(&self) -> Vec<logged::Change<'_>> {
        let changes = self.changes.iter().map(|c| match c {
            Asked::Put {
                path, octets, was, ..
            } => logged::Change::Put(logged::Put {
                path: array(path.as_octets()),
                // At most `RECORD_MAX`.
                length: octets.len() as u32,
                was: was.as_ref().map(|h| array(h.as_octets())),
            }),
            Asked::Delete { path, was, .. } => logged::Change::Delete(logged::Delete {
                path: array(path.as_octets()),
                was: array(was.as_octets()),
            }),
            Asked::Revoke { prefix, .. } => logged::Change::Revoke(logged::Revoke {
                prefix: prefix_octets(prefix),
            }),
        });
        changes.collect()
    }
}

/// A prefix's octets, without those after its end.
pub(crate) fn prefix_octets(prefix: &Prefix) -> Bytes<'_> {
    let len = usize::from(prefix.bits() / 8);
    Bytes::from(prefix.as_octets().get(..len).unwrap_or_default())
}

/// The prefix of these whole octets. `None` if there are more than 33, or for
/// a tree above 15.
pub(crate) fn prefix(octets: &[u8]) -> Option<Prefix> {
    if octets.len() > Path::LEN {
        return None;
    }
    Prefix::from_octets(octets.len() as u16 * 8, crate::octets::padded(octets))
}

fn place(octets: [u8; Path::LEN]) -> Result<(Path, Key), Why> {
    let path = Path::from_octets(octets).ok_or(Why::PLACE)?;
    let key = Key::parse(&path).ok_or(Why::PLACE)?;
    Ok((path, key))
}

/// The tree of principals and groups.
pub(crate) const PRINCIPALS: u8 = 2;
/// The first octet of the keys of tree 0 that are for tokens
/// ([`Key::TokenKey`]).
const TOKEN_KEYS: u8 = 2;
/// Those of what administrators set for the realm ([`Key::RealmSettings`]) and
/// for a node ([`Key::NodeSettings`]).
const SETTINGS: [u8; 2] = [3, 4];

/// Whether a client with these bits may ask for this change. The realm's own
/// record is nobody's to change by `submit`.
fn may_write(role: Role, change: &Change<'_>, i: usize, realm: &ObjectId) -> Result<(), SetError> {
    let first: [u8; Path::LEN] = match change {
        Change::Put(put) => from_array(&put.path),
        Change::Delete(delete) => from_array(&delete.path),
        Change::Revoke(revoke) => crate::octets::padded(&revoke.prefix),
        _ => return Err(invalid(Why::PLACE, i)),
    };
    let [tree, key @ ..] = first;
    let bit = match tree {
        0 if key[0] == TOKEN_KEYS => Role::PROVIDER,
        0 if SETTINGS.contains(&key[0]) => Role::SETTINGS,
        0 => return Err(invalid(Why::REALM_RECORD, i)),
        1 | 3 => Role::POLICY,
        PRINCIPALS => Role(Role::REGISTRY.0 | Role::PROVIDER.0),
        4 => Role::CA,
        5 => Role::CATALOG,
        _ => return Err(SetError::NotYours),
    };
    // A certificate authority has certificates alone, and none of the root's,
    // whose object ID is the realm's.
    let its_own = || {
        let whole = match change {
            Change::Revoke(revoke) => revoke.prefix.len() > 13,
            _ => key.iter().skip(12).any(|o| *o != 0),
        };
        whole && !key.starts_with(&IssuerPart::of(realm).0)
    };
    // The provider has principals one at a time, and never all of a node's.
    let is_branch = matches!(change, Change::Revoke(r) if r.prefix.len() != Path::LEN);
    let too_many = tree == PRINCIPALS && is_branch && Writer::Client(role).has_people_only();
    if role.0 & bit.0 == 0 || (tree == 4 && !its_own()) || too_many {
        return Err(SetError::NotYours);
    }
    Ok(())
}
