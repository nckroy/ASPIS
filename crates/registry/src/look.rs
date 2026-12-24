// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Reading the realm's tree: how a node stands, and which certificates it
//! has. **The tree says what counts,** and the registry's rows only what the
//! tree has no field for.

use alloc::vec::Vec;
use core::ops::ControlFlow;

use aspis_object_id::{ObjectId, Uuid, well_known::node_object};
use aspis_policy::{Records, records::Place};
use aspis_tree::{
    Hash, Path, Prefix, hash,
    key::{IssuerPart, Key, expiry_week},
    record::{self, Entry, PrincipalKind, PrincipalRecord, PrincipalState, check, profile},
};
use aspis_tree_replica::{Damaged, tree::Held};
use aspis_x509::{Certificate, UnixTime};
use idl_rt::view::{Array, Seq, Unknown};

use crate::history::KeyHash;

/// Records and markers that one walk looks at, at most. So no call takes
/// long, whatever the tree holds.
pub const LOOKED_AT: usize = 32_768;

/// The tree of principals and groups (ADR 0084, rule 1).
const PRINCIPALS: u8 = 2;

/// The tree can't be read here: it is damaged, or larger than any walk.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) struct Unreadable;

impl From<Damaged> for Unreadable {
    fn from(_: Damaged) -> Self {
        Self
    }
}

/// What the tree has at a principal's path.
#[derive(Debug)]
#[expect(clippy::large_enum_variant, reason = "one lives for one look")]
pub(crate) enum At<'a> {
    /// Nothing.
    Absent,
    /// It was removed, for good.
    Removed,
    /// Its record, and that one's hash.
    Principal(PrincipalRecord<'a>, Hash),
    /// Something else, such as a group.
    Other,
}

pub(crate) fn principal<'a>(tree: &'a dyn Records, id: &ObjectId) -> Result<At<'a>, Unreadable> {
    let path = Key::Principal(*id).path();
    Ok(match tree.get(&path)? {
        Held::Absent => At::Absent,
        Held::Revoked { .. } => At::Removed,
        Held::Record(octets) => match check(&path, octets) {
            Ok(Entry::Principal(found)) => At::Principal(found, hash::record(octets)),
            Ok(_) => At::Other,
            Err(_) => return Err(Unreadable),
        },
    })
}

/// How a node stands, by its record.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Standing {
    /// Approved, until then.
    Admitted(Option<UnixTime>),
    Active,
    Suspended,
}

/// None for a state that this version doesn't know, which counts as nothing.
pub(crate) fn standing(of: &PrincipalRecord<'_>) -> Option<Standing> {
    match of.state {
        PrincipalState::ADMITTED => Some(Standing::Admitted(ends(of))),
        PrincipalState::ACTIVE => Some(Standing::Active),
        PrincipalState::SUSPENDED => Some(Standing::Suspended),
        _ => None,
    }
}

/// When an approval ends.
pub(crate) fn ends(of: &PrincipalRecord<'_>) -> Option<UnixTime> {
    UnixTime::new(of.expires.as_ref()?.seconds).ok()
}

/// Hands out what is beneath `under`, from after a path on.
pub(crate) fn walk<'a>(
    tree: &'a dyn Records,
    under: Prefix,
    after: Option<Path>,
    each: &mut dyn FnMut(Place<'a>) -> ControlFlow<()>,
) -> Result<(), Unreadable> {
    let mut left = LOOKED_AT;
    let mut is_too_much = false;
    tree.walk(under, after, &mut |place| {
        if left == 0 {
            is_too_much = true;
            return ControlFlow::Break(());
        }
        left -= 1;
        each(place)
    })?;
    if is_too_much { Err(Unreadable) } else { Ok(()) }
}

/// Hands out each principal and group that wasn't removed.
fn each_principal<'a>(
    tree: &'a dyn Records,
    under: Prefix,
    after: Option<Path>,
    each: &mut dyn FnMut(ObjectId, Entry<'a>, Path) -> ControlFlow<()>,
) -> Result<(), Unreadable> {
    walk(tree, under, after, &mut |place| {
        if let Place::Record { path, octets } = place
            && let Ok(entry) = check(&path, octets)
            && let Some(Key::Principal(id)) = Key::parse(&path)
        {
            return each(id, entry, path);
        }
        ControlFlow::Continue(())
    })
}

/// The realm's nodes in the order of their UUIDs, from after one on. Those
/// that were removed aren't among them.
pub(crate) fn nodes<'a>(
    tree: &'a dyn Records,
    after: Option<Uuid>,
) -> Result<Vec<(Uuid, PrincipalRecord<'a>, Path)>, Unreadable> {
    let all = Path::new(PRINCIPALS, [0; 32]).and_then(|path| Prefix::new(&path, 8));
    let mut found = Vec::new();
    // Nothing of an authority comes after the largest ID that it can have.
    let after = after.and_then(|node| under_authority(&node).map(|under| under.last()));
    let all = all.ok_or(Unreadable)?;
    each_principal(tree, all, after, &mut |id, entry, path| {
        if let Entry::Principal(record) = entry
            && record.kind == PrincipalKind::NODE
        {
            found.push((id.authority(), record, path));
        }
        ControlFlow::Continue(())
    })?;
    Ok(found)
}

/// The branch of an authority's principals and groups. **It is walked, and
/// never revoked:** the founding node's authority made the first
/// administrator too.
fn under_authority(node: &Uuid) -> Option<Prefix> {
    let path = Key::Principal(node_object(*node)?).path();
    Prefix::new(&path, 8 + 128)
}

/// What a node's authority made, but for the node itself.
#[derive(Default, Debug)]
pub(crate) struct Made {
    /// The services, which end with it.
    pub services: Vec<ObjectId>,
    /// The people, groups and others, which don't.
    pub staying: Vec<ObjectId>,
}

pub(crate) fn made_by(tree: &dyn Records, node: &Uuid) -> Result<Made, Unreadable> {
    let mut made = Made::default();
    let Some(under) = under_authority(node) else {
        return Ok(made);
    };
    each_principal(tree, under, None, &mut |id, entry, _| {
        match entry {
            Entry::Principal(p) if p.kind == PrincipalKind::NODE => {}
            Entry::Principal(p) if p.kind == PrincipalKind::SERVICE => made.services.push(id),
            _ => made.staying.push(id),
        }
        ControlFlow::Continue(())
    })?;
    Ok(made)
}

/// A certificate that the tree lists.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) struct Listed {
    pub path: Path,
    /// The record's hash.
    pub hash: Hash,
    /// The principal's ID.
    pub principal: [u8; 32],
    /// The hash of its key.
    pub key: KeyHash,
    pub not_before: i64,
    pub not_after: i64,
}

/// All certificates of an issuer.
pub(crate) fn certificates(
    tree: &dyn Records,
    issuer: &ObjectId,
) -> Result<Vec<Listed>, Unreadable> {
    let head = Key::IssuerHead(IssuerPart::of(issuer)).path();
    let under = Prefix::new(&head, 8 + 96).ok_or(Unreadable)?;
    let mut found = Vec::new();
    walk(tree, under, None, &mut |place| {
        if let Place::Record { path, octets } = place
            && let Ok(Entry::Certificate(record)) = check(&path, octets)
        {
            found.push(Listed {
                path,
                hash: hash::record(octets),
                principal: record.principal,
                key: octets_of(record.key.iter()),
                not_before: record.not_before.seconds,
                not_after: record.not_after.seconds,
            });
        }
        ControlFlow::Continue(())
    })?;
    Ok(found)
}

pub(crate) fn octets_of(from: impl Iterator<Item = u8>) -> [u8; 32] {
    let mut octets = [0; 32];
    octets.iter_mut().zip(from).for_each(|(to, o)| *to = o);
    octets
}

/// Where the tree has a certificate of this issuer. None if its serial number
/// or its end is one that no certificate of this realm has.
pub(crate) fn path_of(certificate: &Certificate, issuer: &ObjectId) -> Option<Path> {
    let serial = certificate.serial().as_octets().try_into().ok()?;
    let week = expiry_week(certificate.validity().not_after().seconds())?;
    let issuer = IssuerPart::of(issuer);
    let key = Key::Certificate {
        issuer,
        week,
        serial,
    };
    Some(key.path())
}

/// The record of a node's certificate, for its path.
pub(crate) fn certificate_record(
    certificate: &Certificate,
    issuer: &ObjectId,
    node: &ObjectId,
) -> Option<Vec<u8>> {
    let serial = certificate.serial().as_octets();
    let key = aspis_crypto::hash::sha3_256(certificate.public_key_octets());
    let signed = certificate.tbs_hash();
    let dates = certificate.validity();
    record::encode(&Entry::Certificate(record::Certificate {
        issuer: issuer.octets(),
        serial: Array(Seq::Slice(serial)),
        principal: node.octets(),
        key: Array(Seq::Slice(&key)),
        signed_part: Array(Seq::Slice(&signed)),
        not_before: date(dates.not_before()),
        not_after: date(dates.not_after()),
        profile: profile::NODE,
        unknown_: Unknown::default(),
    }))
    .ok()
}

pub(crate) fn date(time: UnixTime) -> record::Date {
    record::Date {
        seconds: time.seconds(),
        nanos: 0,
    }
}
