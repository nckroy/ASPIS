// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Records, and sets of changes.

use std::num::{NonZeroU8, NonZeroU32};

use aspis_authz::{Authz, Caller, Scheme, SetError, world::World};
use aspis_interfaces::aspis::authz::v1::{
    methods::submit,
    types::{self, Role},
};
use aspis_object_id::{Class, ObjectId, Random, Uuid, authority};
use aspis_tree::{
    Key, Path, Prefix, hash,
    key::{IssuerPart, Levels, ObjectKey, TokenSlot},
    record::{
        Certificate, Date, Entry, Grant, GroupRecord, IssuerHead, NodeSettings, ObjectHead,
        PrincipalKind, PrincipalRecord, PrincipalState, RealmRecord, RealmSettings, StaticPolicy,
        TOKEN_KEY_LEN, Template, TokenKey, encode,
    },
};
use idl_rt::view::{Array, Bytes, Seq, Unknown};

use super::papers::{self, DOMAIN};

/// An ID that these numbers name.
pub fn id(sequence: u64, class: Class) -> ObjectId {
    let authority = Uuid::v8_from_hash(&[1; 16]);
    let random = Random::from_octets([1, 2, 3, 4, 5]);
    ObjectId::from_parts(authority, 0x1_0000 + sequence, 1, class, random)
}

pub fn realm() -> ObjectId {
    id(0, Class::REALM)
}

pub fn object(n: u64) -> ObjectId {
    id(0x10_0000 + n, Class::GENERAL)
}

pub fn person(n: u64) -> ObjectId {
    id(0x20_0000 + n, Class::PRINCIPAL)
}

/// A certificate authority's.
pub fn issuer(n: u64) -> ObjectId {
    id(0x30_0000 + n, Class::GENERAL)
}

fn octets(entry: &Entry<'_>) -> Vec<u8> {
    encode(entry).unwrap()
}

fn array(octets: &[u8]) -> Array<'_, u8, 32> {
    Array(Seq::Slice(octets))
}

pub fn realm_record(realm: ObjectId, keep_log_days: u32) -> Vec<u8> {
    octets(&Entry::Realm(RealmRecord {
        realm: realm.octets(),
        domain: DOMAIN.into(),
        staleness_s: 600,
        keep_log_days,
        emergency_key: None,
        founding_node: None,
        unknown_: Unknown::default(),
    }))
}

/// A head's fields, for tests to change.
#[derive(Clone, Copy, Debug)]
pub struct Head {
    pub object: ObjectId,
    pub object_type: ObjectId,
    pub generation: u8,
    pub highest: u32,
}

impl Head {
    pub fn new(object: ObjectId, generation: u8, highest: u32) -> Self {
        Self {
            object,
            object_type: id(0x40_0000, Class::TYPE),
            generation,
            highest,
        }
    }

    pub fn octets(&self) -> Vec<u8> {
        octets(&Entry::Object(ObjectHead {
            object: self.object.octets(),
            object_type: self.object_type.octets(),
            generation: self.generation,
            highest_grant: self.highest,
            unknown_: Unknown::default(),
        }))
    }

    pub fn path(&self) -> Path {
        Key::Head(ObjectKey::of(&self.object)).path()
    }

    pub fn put(&self, was: Option<&Head>) -> Ask {
        Ask::put(self.path(), self.octets(), was.map(|h| h.octets()))
    }
}

/// Where a grant is.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub struct Place(pub u8, pub u32, pub u16, pub u16);

impl Place {
    pub fn path(&self, object: &ObjectId) -> Path {
        let key = Key::Grant {
            object: ObjectKey::of(object),
            generation: NonZeroU8::new(self.0).unwrap(),
            levels: Levels::new(self.1, self.2, self.3).unwrap(),
        };
        key.path()
    }

    pub fn depth(&self) -> u8 {
        1 + u8::from(self.2 != 0) + u8::from(self.3 != 0)
    }

    /// The branch with this grant and all beneath it.
    pub fn branch(&self, object: &ObjectId) -> Vec<u8> {
        let len = 26 + 1 + 2 * usize::from(self.depth());
        self.path(object).octets()[..len].to_vec()
    }
}

/// The branch of all grants of a generation.
pub fn generation(object: &ObjectId, generation: u8) -> Vec<u8> {
    Place(generation, 1, 0, 0).path(object).octets()[..26].to_vec()
}

/// A grant's fields.
#[derive(Clone, Copy, Debug)]
pub struct GrantAt {
    pub object: ObjectId,
    pub place: Place,
    pub grantee: ObjectId,
    pub template: [u8; 32],
    pub issuer: ObjectId,
    pub epoch: u64,
    pub passes: u8,
    pub children: u16,
    pub expires: Option<i64>,
}

impl GrantAt {
    pub fn new(object: ObjectId, place: Place, epoch: u64, passes: u8) -> Self {
        Self {
            object,
            place,
            grantee: person(0),
            template: hash::record(&template(0)).octets(),
            issuer: person(0),
            epoch,
            passes,
            children: 0,
            expires: None,
        }
    }

    pub fn octets(&self) -> Vec<u8> {
        octets(&Entry::Grant(Grant {
            object: self.object.octets(),
            grantee: self.grantee.octets(),
            template: array(&self.template),
            issuer: self.issuer.octets(),
            epoch: self.epoch,
            may_pass_on: self.passes,
            highest_child: self.children,
            expires: self.expires.map(|seconds| Date { seconds, nanos: 0 }),
            unknown_: Unknown::default(),
        }))
    }

    pub fn path(&self) -> Path {
        self.place.path(&self.object)
    }

    pub fn put(&self, was: Option<&GrantAt>) -> Ask {
        Ask::put(self.path(), self.octets(), was.map(|g| g.octets()))
    }
}

pub fn person_record(n: u64, active: bool) -> Vec<u8> {
    octets(&Entry::Principal(PrincipalRecord {
        principal: person(n).octets(),
        kind: PrincipalKind::PERSON,
        state: if active {
            PrincipalState::ACTIVE
        } else {
            PrincipalState::SUSPENDED
        },
        groups: Seq::default(),
        issuer: None,
        genesis_key: None,
        genesis_proof: None,
        name: None,
        expires: None,
        lock_s: None,
        unknown_: Unknown::default(),
    }))
}

pub fn person_path(n: u64) -> Path {
    Key::Principal(person(n)).path()
}

static GENESIS: [u8; TOKEN_KEY_LEN] = [7; TOKEN_KEY_LEN];

/// A node's own ID.
pub fn node() -> ObjectId {
    let random = Random::from_octets([0; 5]);
    ObjectId::from_parts(authority::node(&GENESIS), 0xf000, 1, Class::NODE, random)
}

/// A principal of any kind, with what that kind needs.
pub fn principal(id: ObjectId, kind: PrincipalKind) -> (Path, Vec<u8>) {
    let is = |k| kind == k;
    let record = octets(&Entry::Principal(PrincipalRecord {
        principal: id.octets(),
        kind,
        state: PrincipalState::ACTIVE,
        groups: Seq::default(),
        issuer: is(PrincipalKind::EXTERNAL).then(|| issuer(1).octets()),
        genesis_key: is(PrincipalKind::NODE).then_some(Bytes::Borrowed(&GENESIS)),
        genesis_proof: None,
        name: None,
        expires: None,
        lock_s: None,
        unknown_: Unknown::default(),
    }));
    (Key::Principal(id).path(), record)
}

/// A group with this name.
pub fn group(n: u64, name: &str) -> (Path, Vec<u8>) {
    let id = id(0x50_0000 + n, Class::GROUP);
    let record = octets(&Entry::Group(GroupRecord {
        group: id.octets(),
        name: name.into(),
        groups: Seq::default(),
        unknown_: Unknown::default(),
    }));
    (Key::Principal(id).path(), record)
}

/// A key for tokens in a slot: that many times this octet.
pub fn token_key(slot: u8, octet: u8) -> (Path, Vec<u8>) {
    let record = octets(&Entry::TokenKey(TokenKey {
        slot,
        key: Bytes::from(&[octet; TOKEN_KEY_LEN][..]),
        unknown_: Unknown::default(),
    }));
    (Key::TokenKey(TokenSlot::new(slot).unwrap()).path(), record)
}

/// What is set for the realm: for how many days its logs are kept.
pub fn realm_settings(keep_days: u32) -> (Path, Vec<u8>) {
    let record = octets(&Entry::RealmSettings(RealmSettings {
        login_s: None,
        lock_s: None,
        keep_days: Some(keep_days),
        keep_copies_days: None,
        unknown_: Unknown::default(),
    }));
    (Key::RealmSettings.path(), record)
}

/// What is set for the node with this object: how many windows it allows.
pub fn node_settings(node: ObjectId, windows: u32) -> (Path, Vec<u8>) {
    let record = octets(&Entry::NodeSettings(NodeSettings {
        node: node.octets(),
        windows: Some(windows),
        shells: None,
        unknown_: Unknown::default(),
    }));
    (Key::NodeSettings(node.authority()).path(), record)
}

pub fn template(n: u64) -> Vec<u8> {
    let actions = ["org.example.photos/1.view".into()];
    octets(&Entry::Template(Template {
        name: format!("reader-{n}").as_str().into(),
        actions: Seq::Slice(&actions),
        text: "permit(principal == ?principal, action, resource == ?resource);".into(),
        narrows: None,
        unknown_: Unknown::default(),
    }))
}

pub fn template_path(n: u64) -> Path {
    Key::template(&hash::record(&template(n))).path()
}

/// A policy with a text of this length.
pub fn policy(name: &str, len: usize) -> Vec<u8> {
    octets(&Entry::Policy(StaticPolicy {
        name: name.into(),
        text: "x".repeat(len).as_str().into(),
        unknown_: Unknown::default(),
    }))
}

pub fn policy_path(name: &str) -> Path {
    Key::policy(name).path()
}

pub fn issuer_head(issuer: ObjectId) -> Vec<u8> {
    octets(&Entry::Issuer(IssuerHead {
        issuer: issuer.octets(),
        unknown_: Unknown::default(),
    }))
}

pub fn issuer_path(issuer: ObjectId) -> Path {
    Key::IssuerHead(IssuerPart::of(&issuer)).path()
}

const WEEK: i64 = 604_800;

fn serial(n: u64) -> [u8; 16] {
    let mut out = [3; 16];
    out[8..].copy_from_slice(&n.to_be_bytes());
    out
}

pub fn certificate(issuer: ObjectId, week: u32, n: u64) -> Vec<u8> {
    octets(&Entry::Certificate(Certificate {
        issuer: issuer.octets(),
        serial: Array(Seq::Slice(&serial(n))),
        principal: person(0).octets(),
        key: array(&[5; 32]),
        signed_part: array(&[6; 32]),
        not_before: Date {
            seconds: 0,
            nanos: 0,
        },
        not_after: Date {
            seconds: i64::from(week) * WEEK,
            nanos: 0,
        },
        profile: 1,
        unknown_: Unknown::default(),
    }))
}

pub fn certificate_path(issuer: ObjectId, week: u32, n: u64) -> Path {
    let key = Key::Certificate {
        issuer: IssuerPart::of(&issuer),
        week: NonZeroU32::new(week).unwrap(),
        serial: serial(n),
    };
    key.path()
}

/// The branch of an issuer's certificates of one week.
pub fn week(issuer: ObjectId, week: u32) -> Vec<u8> {
    certificate_path(issuer, week, 0).octets()[..17].to_vec()
}

/// One change.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Ask {
    Put {
        path: [u8; 33],
        record: Vec<u8>,
        /// The record that was there.
        was: Option<[u8; 32]>,
    },
    Delete {
        path: [u8; 33],
        was: [u8; 32],
    },
    Revoke(Vec<u8>),
}

impl Ask {
    pub fn put(path: Path, record: Vec<u8>, was: Option<Vec<u8>>) -> Self {
        Self::Put {
            path: path.octets(),
            record,
            was: was.map(|r| hash::record(&r).octets()),
        }
    }

    pub fn delete(path: Path, was: &[u8]) -> Self {
        Self::Delete {
            path: path.octets(),
            was: hash::record(was).octets(),
        }
    }

    /// The first octets of its place, by which a set is sorted.
    fn place(&self) -> Prefix {
        match self {
            Self::Put { path, .. } | Self::Delete { path, .. } => {
                Prefix::from_octets(264, *path).unwrap()
            }
            Self::Revoke(prefix) => {
                let mut octets = [0; 33];
                octets[..prefix.len()].copy_from_slice(prefix);
                Prefix::from_octets(prefix.len() as u16 * 8, octets).unwrap()
            }
        }
    }
}

/// A set of changes, in the order in which they are sent.
#[derive(Clone, Default, Debug)]
pub struct Asks {
    pub changes: Vec<Ask>,
    pub next: Option<u64>,
    pub actor: Option<ObjectId>,
}

impl Asks {
    /// How long a writer waits until it may send such a set again.
    pub fn takes(&self) -> u64 {
        let records = self.changes.iter().map(|change| match change {
            Ask::Put { record, .. } => record.len() + 80,
            _ => 80,
        });
        records.sum::<usize>().div_ceil(1_024).max(1) as u64 * 30 * aspis_authz::world::SECOND
    }

    /// These changes, sorted.
    pub fn new(changes: impl IntoIterator<Item = Ask>) -> Self {
        let mut changes: Vec<_> = changes.into_iter().collect();
        changes.sort_by_key(Ask::place);
        Self {
            changes,
            next: None,
            actor: None,
        }
    }

    pub fn next(mut self, epoch: u64) -> Self {
        self.next = Some(epoch);
        self
    }

    pub fn records(&self) -> Vec<u8> {
        let record = |c: &Ask| match c {
            Ask::Put { record, .. } => record.clone(),
            _ => Vec::new(),
        };
        self.changes.iter().flat_map(record).collect()
    }

    pub fn types(&self) -> Vec<types::Change<'_>> {
        let change = change_of;
        self.changes.iter().map(change).collect()
    }

    pub fn submit<W: World, S: Scheme>(
        &self,
        service: &mut Authz<W, S>,
        caller: &Caller<'_>,
    ) -> Result<(u64, bool), SetError> {
        let (changes, records) = (self.types(), self.records());
        let request = submit::Request {
            changes: Seq::from(&changes[..]),
            records: Bytes::from(&records[..]),
            next: self.next,
            actor: self.actor.map(|a| a.octets()),
            unknown_: Unknown::default(),
        };
        service.submit(caller, &request)
    }

    /// Founds a realm with this set and the committed certificates.
    pub fn found<W: World, S: Scheme>(&self, service: &mut Authz<W, S>) -> Result<u64, SetError> {
        papers::found(service, &CEREMONY, self, &papers::PublicFiles::least())
    }
}

/// The change as the interface has it.
fn change_of(c: &Ask) -> types::Change<'_> {
    match c {
        Ask::Put { path, record, was } => types::Change::Put(types::Put {
            path: Array(Seq::Slice(path)),
            length: record.len() as u32,
            was: was.as_ref().map(|w| Array(Seq::Slice(w))),
        }),
        Ask::Delete { path, was } => types::Change::Delete(types::Delete {
            path: Array(Seq::Slice(path)),
            was: Array(Seq::Slice(was)),
        }),
        Ask::Revoke(prefix) => types::Change::Revoke(types::Revoke {
            prefix: Bytes::from(&prefix[..]),
        }),
    }
}

const fn caller(client: u32, role: Role, label: &'static str) -> Caller<'static> {
    Caller {
        client,
        role,
        label,
    }
}

pub const CEREMONY: Caller<'static> = caller(1, Role::CEREMONY, "ceremony");
pub const POLICY: Caller<'static> = caller(2, Role::POLICY, "policy");
pub const REGISTRY: Caller<'static> = caller(3, Role::REGISTRY, "registry");
pub const CA: Caller<'static> = caller(4, Role::CA, "ca");
pub const REPLICA: Caller<'static> = caller(5, Role::REPLICA, "replica");
pub const NETWORK: Caller<'static> = caller(6, Role::NETWORK, "network");
pub const PROVIDER: Caller<'static> = caller(8, Role::PROVIDER, "provider");
pub const SETTINGS: Caller<'static> = caller(9, Role::SETTINGS, "settings");
/// A test's client that may write all that `submit` lets anybody write.
pub const ALL: Caller<'static> = caller(
    7,
    Role(Role::POLICY.0 | Role::REGISTRY.0 | Role::CA.0),
    "all",
);

/// The set that founds the test's realm: its record, a person, a template and
/// two issuers' heads, of which the first is the root's.
pub fn genesis() -> Asks {
    Asks::new([
        Ask::put(Key::Realm.path(), realm_record(realm(), 365), None),
        Ask::put(person_path(0), person_record(0, true), None),
        Ask::put(template_path(0), template(0), None),
        Ask::put(issuer_path(realm()), issuer_head(realm()), None),
        Ask::put(issuer_path(issuer(1)), issuer_head(issuer(1)), None),
    ])
}
