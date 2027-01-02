// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The records behind the leaves (ADR 0084, rules 9 and 10).
//!
//! A record is one [`Entry`] of `aspis.tree.record/1`, and a leaf holds
//! the hash of its stored octets ([`hash::record`](crate::hash::record)).
//! So a reader hashes what it was given, and never what it encoded again.
//! What it doesn't know stays in the entry: an arm in `Entry::Unknown_`,
//! and a field in `unknown_`.
//!
//! [`decode`] reads the octets alone. [`check`] also asks whether the
//! record means something and belongs at its path, which every writer and
//! every reader of the tree needs. A record that passes can still name a
//! kind or state of principal, or a certificate's profile, that the reader
//! doesn't know. The reader treats such a principal or certificate as not
//! active.
//!
//! **A record that passes [`check`] may be another object's.** A key holds
//! 24 of an object ID's 32 octets, and two IDs can share them. So a reader
//! that looks for grants on an object also asks [`are_about`], which
//! compares the whole ID (rule 6). Without it, one object's grants would
//! open the other.
//!
//! One record can't show that the grant above it is live, that an index is
//! fresh, or that a grantee exists. The writer checks those (C30).

use alloc::{vec, vec::Vec};
use core::ops::RangeInclusive;

use aspis_interfaces::aspis::tree::record::v1::MINOR;
pub use aspis_interfaces::aspis::tree::record::v1::types::{
    Certificate, Entry, Grant, GroupRecord, IssuerHead, NodeSettings, ObjectHead, PrincipalKind,
    PrincipalRecord, PrincipalState, RealmRecord, RealmSettings, SchemaFragment, StaticPolicy,
    Template, TokenKey, u1::Date,
};
use aspis_names::name::is_node_name;
use aspis_object_id::{
    Class, ObjectId, authority,
    well_known::{self, RESERVED_AUTHORITY},
};
use idl_rt::{
    view::Seq,
    wire::{DecodeCx, EncodeCx, Id, Mode, Writer, decode_all},
};

use crate::{
    RECORD_MAX, hash,
    key::{IssuerPart, Key, Levels, ObjectKey, expiry_week},
    path::Path,
    settings::{LOCK_S, OfNode, OfRealm},
};

/// The seconds that a realm may let a node go on deciding from its copy of
/// the tree without a confirmation.
pub const STALENESS_S: RangeInclusive<u32> = 120..=86_400;
/// The fewest days that a realm may keep its audit log.
pub const KEEP_LOG_DAYS_MIN: u32 = 7;
/// The octets of a realm's emergency public key (ADR 0098, rule 3).
pub const EMERGENCY_KEY_LEN: usize = 1_216;
/// The octets of a public key that signs the realm's tokens (ADR 0099, rule
/// 3).
pub const TOKEN_KEY_LEN: usize = 2_350;

/// What a certificate is for, by the number in its record (ADR 0083). A
/// reader treats a number that isn't here as not active, and [`check`] takes
/// it, so that a later version can add one.
pub mod profile {
    /// A realm's root.
    pub const ROOT: u8 = 1;
    /// The certificate authority (CA) for calls between nodes.
    pub const RPC_CA: u8 = 2;
    /// The CA for HTTPS.
    pub const HTTPS_CA: u8 = 3;
    /// The key that signs the tree.
    pub const TREE: u8 = 4;
    /// A founding node, by its own genesis key.
    pub const FOUNDING_NODE: u8 = 5;
    /// A node, by the CA for calls between nodes.
    pub const NODE: u8 = 6;
    /// A workload, by the same CA.
    pub const WORKLOAD: u8 = 7;
    /// An HTTPS server.
    pub const HTTPS_SERVER: u8 = 8;
    /// The CA for calls between nodes of another realm, which this realm's
    /// root has certified.
    pub const OTHER_REALM_CA: u8 = 9;
}

/// Why a record is refused.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum RecordError {
    /// It is longer than [`RECORD_MAX`].
    Length,
    /// It isn't one entry, or a part of it is out of its bounds.
    Malformed,
    /// A kind of record that this version doesn't know.
    Unknown,
    /// It doesn't belong at this path: its kind, its ID or its derived key
    /// is another's.
    Place,
    /// A date with 10^9 nanoseconds or more.
    Date,
    /// A certificate that starts to be valid after it ends.
    Order,
    /// An empty name or domain.
    Name,
    /// A realm whose `staleness_s` isn't one of [`STALENESS_S`].
    Staleness,
    /// A realm whose `keep_log_days` is less than [`KEEP_LOG_DAYS_MIN`].
    KeepLog,
    /// An object head with generation 0.
    Generation,
    /// An object head whose highest first level is above 2^24 - 1.
    Level,
    /// A grant issued in epoch 0.
    Epoch,
    /// An emergency key of another length.
    EmergencyKey,
    /// A realm's founding node that isn't a node's object, or is a reserved
    /// one.
    FoundingNode,
    /// A grant for an ID of all zeros.
    Grantee,
    /// A grant whose depth and remaining passes are together more than 3.
    Passes,
    /// A principal or group with an ID of the reserved authority.
    Reserved,
    /// A principal whose ID is a group's, or a group whose ID isn't; or a
    /// node whose ID isn't of class `node`, or another known kind of
    /// principal whose ID is.
    Class,
    /// A list of groups that isn't strictly ascending, names an ID that
    /// isn't a group's, or names the group it is in.
    Groups,
    /// An external principal without an issuer, or an issuer on another
    /// kind.
    Issuer,
    /// A node without its genesis key that is more than approved, or that
    /// isn't a node's own object; one with a key that doesn't derive its ID;
    /// or a genesis key or proof on another kind.
    GenesisKey,
    /// A node's or a person's friendly name that isn't in the form of
    /// `node-name`, or a name on another kind.
    NodeName,
    /// An end on a principal that is active or suspended: only an approval
    /// that nobody used ends.
    Expires,
    /// A key for tokens of another length.
    TokenKey,
    /// A setting of the realm's or of a node's outside its bounds
    /// ([`settings`](crate::settings)).
    Settings,
    /// A person's own time until the lock outside its bounds, or one on
    /// another kind.
    Lock,
}

fn need(right: bool, or: RecordError) -> Result<(), RecordError> {
    if right { Ok(()) } else { Err(or) }
}

/// Reads a record's octets, and nothing about what they mean.
pub fn decode(octets: &[u8]) -> Result<Entry<'_>, RecordError> {
    need(octets.len() <= RECORD_MAX, RecordError::Length)?;
    let mut cx = DecodeCx::new(MINOR, Mode::Tolerant, 0);
    decode_all(octets, &mut cx, Entry::decode).map_err(|_| RecordError::Malformed)
}

/// Writes a record, for one that is new or changed. It is refused if a
/// part is out of its bounds, or if it is longer than [`RECORD_MAX`]. A
/// writer then calls [`check`] on the octets.
pub fn encode(entry: &Entry<'_>) -> Result<Vec<u8>, RecordError> {
    let mut measured = Writer::measure();
    entry
        .encode(&mut measured, &EncodeCx::ANY)
        .map_err(|_| RecordError::Malformed)?;
    need(measured.len() <= RECORD_MAX, RecordError::Length)?;
    let mut out = vec![0; measured.len()];
    entry
        .encode(&mut Writer::new(&mut out), &EncodeCx::ANY)
        .map_err(|_| RecordError::Malformed)?;
    Ok(out)
}

/// Reads a record's octets, and refuses them unless they mean something
/// and belong at `path` (rule 10). An object's head or grant can still be
/// another object's, whose ID has the same first 24 octets: see
/// [`are_about`].
pub fn check<'a>(path: &Path, octets: &'a [u8]) -> Result<Entry<'a>, RecordError> {
    let entry = decode(octets)?;
    let key = Key::parse(path).ok_or(RecordError::Place)?;
    match (&key, &entry) {
        (_, Entry::Unknown_ { .. }) => return Err(RecordError::Unknown),
        (Key::Realm, Entry::Realm(realm)) => {
            name(&realm.domain)?;
            need(
                STALENESS_S.contains(&realm.staleness_s),
                RecordError::Staleness,
            )?;
            need(
                realm.keep_log_days >= KEEP_LOG_DAYS_MIN,
                RecordError::KeepLog,
            )?;
            let key = realm.emergency_key.as_ref();
            need(
                key.is_none_or(|key| key.len() == EMERGENCY_KEY_LEN),
                RecordError::EmergencyKey,
            )?;
            if let Some(node) = realm.founding_node.map(ObjectId::from_octets) {
                need(
                    node.class() == Class::NODE && node.authority() != RESERVED_AUTHORITY,
                    RecordError::FoundingNode,
                )?;
            }
        }
        (Key::TokenKey(slot), Entry::TokenKey(record)) => {
            need(record.slot == slot.get(), RecordError::Place)?;
            need(record.key.len() == TOKEN_KEY_LEN, RecordError::TokenKey)?;
        }
        (Key::RealmSettings, Entry::RealmSettings(settings)) => {
            need(OfRealm::of(settings).is_some(), RecordError::Settings)?;
        }
        (Key::NodeSettings(node), Entry::NodeSettings(settings)) => {
            // Only a node has a node's object, so no other authority has any.
            let object = well_known::node_object(*node).map(|id| id.octets());
            need(object == Some(settings.node), RecordError::Place)?;
            need(OfNode::of(settings).is_some(), RecordError::Settings)?;
        }
        (Key::Head(object), Entry::Object(head)) => {
            need(object_key(&head.object) == *object, RecordError::Place)?;
            need(head.generation != 0, RecordError::Generation)?;
            need(head.highest_grant <= Levels::MAX_FIRST, RecordError::Level)?;
        }
        (Key::Grant { object, levels, .. }, Entry::Grant(grant)) => {
            need(object_key(&grant.object) == *object, RecordError::Place)?;
            need(grant.epoch != 0, RecordError::Epoch)?;
            need(grant.grantee != [0; 32], RecordError::Grantee)?;
            let depth = u16::from(levels.depth());
            need(
                depth + u16::from(grant.may_pass_on) <= 3,
                RecordError::Passes,
            )?;
            if let Some(expires) = &grant.expires {
                date(expires)?;
            }
        }
        (Key::Principal(id), Entry::Principal(record)) => principal(id, record)?,
        (Key::Principal(id), Entry::Group(group)) => {
            need(group.group == id.octets(), RecordError::Place)?;
            need(id.class() == Class::GROUP, RecordError::Class)?;
            not_reserved(id)?;
            name(&group.name)?;
            groups(&group.groups, id)?;
        }
        (Key::Template(_), Entry::Template(template)) => {
            need(
                Key::template(&hash::record(octets)) == key,
                RecordError::Place,
            )?;
            name(&template.name)?;
        }
        (Key::Policy(_), Entry::Policy(policy)) => {
            need(Key::policy(&policy.name) == key, RecordError::Place)?;
            name(&policy.name)?;
        }
        (Key::Schema(_), Entry::Schema(schema)) => {
            let interface = ObjectId::from_octets(schema.interface);
            need(
                Key::schema(&interface, schema.major) == key,
                RecordError::Place,
            )?;
        }
        (Key::IssuerHead(issuer), Entry::Issuer(head)) => {
            need(issuer_part(&head.issuer) == *issuer, RecordError::Place)?;
        }
        (
            Key::Certificate {
                issuer,
                week,
                serial,
            },
            Entry::Certificate(certificate),
        ) => {
            let (from, to) = (&certificate.not_before, &certificate.not_after);
            need(
                issuer_part(&certificate.issuer) == *issuer
                    && expiry_week(to.seconds) == Some(*week)
                    && certificate.serial.iter().eq(serial.iter().copied()),
                RecordError::Place,
            )?;
            date(from)?;
            date(to)?;
            need(
                (from.seconds, from.nanos) <= (to.seconds, to.nanos),
                RecordError::Order,
            )?;
        }
        _ => return Err(RecordError::Place),
    }
    Ok(entry)
}

/// Whether an object's head and a grant are both about `object`, by its
/// whole ID (rule 6). If not, the grant gives nothing on it. [`check`] can't
/// ask this, since a path holds only 24 octets of the ID.
#[must_use]
pub fn are_about(object: &ObjectId, head: &ObjectHead<'_>, grant: &Grant<'_>) -> bool {
    let id = object.octets();
    head.object == id && grant.object == id
}

/// A principal's own rules. The class `node`'s, the issuer's, the genesis
/// key's, the name's and the lock's bind the kinds that this version knows.
/// What a later kind may have is that version's to say, and until then nobody
/// of it is active.
fn principal(id: &ObjectId, record: &PrincipalRecord<'_>) -> Result<(), RecordError> {
    need(record.principal == id.octets(), RecordError::Place)?;
    need(id.class() != Class::GROUP, RecordError::Class)?;
    not_reserved(id)?;
    groups(&record.groups, id)?;
    if let Some(expires) = &record.expires {
        // What a state of a later version may have is that version's to say.
        let used = matches!(
            record.state,
            PrincipalState::ACTIVE | PrincipalState::SUSPENDED
        );
        need(!used, RecordError::Expires)?;
        date(expires)?;
    }
    let kind = record.kind;
    let known = matches!(
        kind,
        PrincipalKind::PERSON
            | PrincipalKind::SERVICE
            | PrincipalKind::NODE
            | PrincipalKind::EXTERNAL
    );
    if !known {
        return Ok(());
    }
    // Or a node's ID could be a person's, and its key left out.
    need(
        (id.class() == Class::NODE) == (kind == PrincipalKind::NODE),
        RecordError::Class,
    )?;
    need(
        record.issuer.is_some() == (kind == PrincipalKind::EXTERNAL),
        RecordError::Issuer,
    )?;
    if kind == PrincipalKind::NODE {
        // An administrator approves a node by its UUID alone, and its key comes
        // with its first request. Until then the ID is still a node object's.
        let approved = record.state == PrincipalState::ADMITTED && record.genesis_proof.is_none();
        let node = match record.genesis_key.as_deref() {
            None if approved => id.authority(),
            key => {
                let key = key.unwrap_or_default().try_into();
                authority::node(key.map_err(|_| RecordError::GenesisKey)?)
            }
        };
        need(
            well_known::node_object(node) == Some(*id),
            RecordError::GenesisKey,
        )?;
    } else {
        need(
            record.genesis_key.is_none() && record.genesis_proof.is_none(),
            RecordError::GenesisKey,
        )?;
    }
    let named = matches!(kind, PrincipalKind::NODE | PrincipalKind::PERSON);
    let name = record.name.as_deref();
    need(
        name.is_none_or(|name| named && is_node_name(name.as_bytes())),
        RecordError::NodeName,
    )?;
    let may_choose = |lock| kind == PrincipalKind::PERSON && LOCK_S.allows(lock);
    need(record.lock_s.is_none_or(may_choose), RecordError::Lock)
}

/// The groups that the holder of `own` is directly in.
fn groups(list: &Seq<'_, Id>, own: &ObjectId) -> Result<(), RecordError> {
    let mut last = None;
    for id in list.iter() {
        let group = ObjectId::from_octets(id);
        need(
            group.class() == Class::GROUP && group != *own && last < Some(id),
            RecordError::Groups,
        )?;
        last = Some(id);
    }
    Ok(())
}

/// A reserved ID is never a principal's (ADR 0001, rule 7).
fn not_reserved(id: &ObjectId) -> Result<(), RecordError> {
    need(id.authority() != RESERVED_AUTHORITY, RecordError::Reserved)
}

fn name(name: &str) -> Result<(), RecordError> {
    need(!name.is_empty(), RecordError::Name)
}

fn date(date: &Date) -> Result<(), RecordError> {
    need(date.nanos < 1_000_000_000, RecordError::Date)
}

fn object_key(id: &Id) -> ObjectKey {
    ObjectKey::of(&ObjectId::from_octets(*id))
}

fn issuer_part(id: &Id) -> IssuerPart {
    IssuerPart::of(&ObjectId::from_octets(*id))
}
