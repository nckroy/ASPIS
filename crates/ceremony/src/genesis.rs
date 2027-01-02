// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The first change of a realm's authorization tree (ADR 0029, rule 3; ADR
//! 0084), with the realm's public files beside it.
//!
//! [`build`] writes every record, checks it at its path with
//! `aspis_tree::record::check`, and puts them in the order that the
//! authorization service takes them in. Nothing is given to that service
//! which the tree's own rules refuse.
//!
//! **The policies are files,** in `policies/`, and [`POLICIES`] is their list.
//! Where a text names an object it has a placeholder, and `PLACEHOLDERS` has
//! each. Nothing but an object's ID is ever put into a policy.

use alloc::{
    string::{String, ToString},
    vec::Vec,
};

use aspis_crypto::{composite::CompositeVerifyingKey, hash::sha3_256};
use aspis_interfaces::aspis;
use aspis_object_id::{ObjectId, well_known};
use aspis_tree::{
    Key, Path,
    key::{IssuerPart, TokenSlot, expiry_week},
    record::{
        self, Date, Entry, GroupRecord, IssuerHead, PrincipalKind, PrincipalRecord, PrincipalState,
        RealmRecord, RecordError, SchemaFragment, StaticPolicy, TokenKey,
    },
};
use aspis_x509::{Certificate, Crl, RealmDomain, Request, UnixTime};
use idl_rt::view::{Array, Bytes, Seq, Str, Unknown};

pub use crate::types::FileKind;
use crate::{ids::Ids, world::PublicKey};
/// The profiles that the tree's certificate records name, by number.
pub use aspis_tree::record::profile;

/// The most changes in one founding (`aspis.authz`'s `max_genesis_changes`).
/// Every other set has at most 64.
pub const MAX_CHANGES: usize = aspis::authz::v1::consts::MAX_GENESIS_CHANGES as usize;
/// The most octets of records.
pub const MAX_RECORDS: usize = 65_536;
/// The most files.
pub const MAX_FILES: usize = crate::consts::MAX_FILES as usize;
/// The most octets of files.
pub const MAX_FILE_OCTETS: usize = crate::consts::MAX_FILE_OCTETS as usize;
/// The longest certificate, and the longest request.
pub const MAX_CERTIFICATE: usize = 10_240;
/// The longest revocation list.
pub const MAX_CRL: usize = 65_536;

/// The administrators' group's name.
pub const ADMINISTRATORS: &str = "administrators";

/// A policy of a new realm's tree.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Policy {
    /// Its name in the tree.
    pub name: &'static str,
    /// The committed file, with a placeholder where it names an object.
    pub file: &'static str,
}

macro_rules! policies {
    ($($name:literal),* $(,)?) => {
        &[$(Policy {
            name: $name,
            file: include_str!(concat!("../policies/", $name, ".cedar")),
        }),*]
    };
}

/// **Every policy that ships,** in the order of `aspis_policy::shipped`, which
/// also says which of them may be taken away. A new one is a row here, a row
/// there, and a file.
pub const POLICIES: &[Policy] = policies![
    // Holds a token to its scopes (ADR 0085, rule 9).
    "token-ceiling",
    // Stops principals of other realms.
    "external-principals",
    // Lets administrators ask for decisions.
    "administrators-ask",
    // Lets administrators change policies and grants. The realm's programs
    // read who the administrators are from it.
    "administrators-change",
    // Lets nodes ask for their certificates.
    "nodes-certify",
    // Lets administrators operate the nodes.
    "administrators-operate",
    // Lets everybody see how a node does.
    "people-look",
    // Lets administrators use the founding node's directories.
    "administrators-directories",
    // Lets administrators see the realm's people.
    "administrators-people",
    // Lets each person ask about themselves.
    "people-me",
    // Lets administrators change what is set for the realm and its nodes.
    "administrators-settings",
    // Lets each person read that, and choose their own time until the lock.
    "people-settings",
];

/// What a policy's text may name: a placeholder, and the object whose ID
/// takes its place. **There is only ever an object ID,** whose text can hold
/// no quotation mark, and never a name or a domain.
struct Placeholder {
    text: &'static str,
    of: fn(&Ids) -> Option<ObjectId>,
}

const PLACEHOLDERS: [Placeholder; 2] = [
    Placeholder {
        text: "{{administrators}}",
        of: |ids| Some(ids.administrators),
    },
    Placeholder {
        text: "{{root_directory}}",
        of: |ids| well_known::root_directory(ids.node.authority()),
    },
];

impl Policy {
    /// The policy with this name.
    pub fn named(name: &str) -> Option<&'static Self> {
        POLICIES.iter().find(|policy| policy.name == name)
    }

    /// Its text in the realm with these objects. A placeholder that isn't in
    /// `PLACEHOLDERS` is an error.
    pub fn text(&self, ids: &Ids) -> Result<String, Error> {
        let mut text = String::from(self.file);
        for placeholder in PLACEHOLDERS {
            if text.contains(placeholder.text) {
                let id = (placeholder.of)(ids).ok_or(Error::Placeholder)?;
                text = text.replace(placeholder.text, &id.to_string());
            }
        }
        if text.contains("{{") {
            return Err(Error::Placeholder);
        }
        Ok(text)
    }
}

/// A Cedar schema fragment, of one major version of an interface.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Fragment {
    /// The interface.
    pub interface: &'static str,
    /// Its major version.
    pub major: u16,
    /// The minor that the fragment was written from, its newest.
    pub minor: u16,
    /// The text.
    pub text: &'static str,
}

macro_rules! fragments {
    ($($name:literal, $($module:ident)::+, $path:literal;)*) => {
        &[$(Fragment {
            interface: $name,
            major: 1,
            minor: aspis::$($module)::+::v1::MINOR,
            text: include_str!(concat!("../../../interfaces/aspis/", $path, "/v1.cedarschema")),
        }),*]
    };
}

/// Every fragment that is committed under `interfaces/`: a realm's policies
/// are validated against all of them together.
pub const FRAGMENTS: &[Fragment] = fragments! {
    "aspis.audit", audit, "audit";
    "aspis.authz", authz, "authz";
    "aspis.base", base, "base";
    "aspis.bind", bind, "bind";
    "aspis.bind.grants", bind::grants, "bind/grants";
    "aspis.block", block, "block";
    "aspis.ca", ca, "ca";
    "aspis.catalog", catalog, "catalog";
    "aspis.collection", collection, "collection";
    "aspis.device_authority", device_authority, "device_authority";
    "aspis.devices", devices, "devices";
    "aspis.directory", directory, "directory";
    "aspis.display", display, "display";
    "aspis.entropy", entropy, "entropy";
    "aspis.entropy.source", entropy::source, "entropy/source";
    "aspis.font", font, "font";
    "aspis.identity", identity, "identity";
    "aspis.input.source", input::source, "input/source";
    "aspis.keys", keys, "keys";
    "aspis.keys.manage", keys::manage, "keys/manage";
    "aspis.keys.root", keys::root, "keys/root";
    "aspis.lifecycle", lifecycle, "lifecycle";
    "aspis.log", log, "log";
    "aspis.login", login, "login";
    "aspis.manager", manager, "manager";
    "aspis.memory", memory, "memory";
    "aspis.memory.manage", memory::manage, "memory/manage";
    "aspis.memory.pager", memory::pager, "memory/pager";
    "aspis.memory.reclaim", memory::reclaim, "memory/reclaim";
    "aspis.net.link", net::link, "net/link";
    "aspis.net.udp", net::udp, "net/udp";
    "aspis.node", node, "node";
    "aspis.pad", pad, "pad";
    "aspis.pad.programs", pad::programs, "pad/programs";
    "aspis.page_error", page_error, "page_error";
    "aspis.pci", pci, "pci";
    "aspis.pdp", pdp, "pdp";
    "aspis.people", people, "people";
    "aspis.policy", policy, "policy";
    "aspis.registry", registry, "registry";
    "aspis.root", root, "root";
    "aspis.rpc.node", rpc::node, "rpc/node";
    "aspis.rpc.peers", rpc::peers, "rpc/peers";
    "aspis.screen", screen, "screen";
    "aspis.sequence", sequence, "sequence";
    "aspis.settings", settings, "settings";
    "aspis.status", status, "status";
    "aspis.store", store, "store";
    "aspis.store.genesis", store::genesis, "store/genesis";
    "aspis.surface", surface, "surface";
    "aspis.time", time, "time";
    "aspis.time.control", time::control, "time/control";
    "aspis.tree", tree, "tree";
    "aspis.watchdog", watchdog, "watchdog";
};

/// What a founding is made of.
#[derive(Clone, Copy, Debug)]
pub struct Material<'a> {
    /// The realm's name.
    pub domain: &'a RealmDomain,
    /// The new objects.
    pub ids: &'a Ids,
    /// The first administrator's name, in the form of `node-name` (ADR 0078,
    /// rule 2). Their record has it, and they type it to log in.
    pub administrator_name: &'a str,
    /// The founding node's genesis key.
    pub genesis_key: &'a CompositeVerifyingKey,
    /// The root's certificate.
    pub root: &'a Certificate,
    /// The certificate of the CA for calls between nodes.
    pub rpc_ca: &'a Certificate,
    /// The certificate of the CA for HTTPS.
    pub https_ca: &'a Certificate,
    /// The certificate of the key that signs the tree.
    pub tree: &'a Certificate,
    /// The founding node's certificate.
    pub node: &'a Certificate,
    /// The root's revocation list.
    pub crl: &'a Crl,
    /// The request of the CA for calls between nodes.
    pub rpc_request: &'a Request,
    /// The request of the CA for HTTPS.
    pub https_request: &'a Request,
    /// The first public key that signs the realm's tokens (ADR 0099, rule 22).
    pub token_key: &'a PublicKey,
    /// The emergency public key whose secret goes with the root key (ADR 0098,
    /// rule 3).
    pub emergency_key: &'a [u8],
}

/// A record to put at a path where there is none.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Put {
    /// Where.
    pub path: Path,
    /// The record's length in octets.
    pub length: u32,
}

/// One of the realm's public files.
#[derive(Clone, Copy, PartialEq, Debug)]
pub struct File {
    /// Which.
    pub kind: FileKind,
    /// Its length in octets.
    pub length: u32,
}

/// The first change of a realm's tree, and the files beside it.
#[derive(Clone, PartialEq, Debug)]
pub struct Genesis {
    /// The changes, which ascend by path.
    pub changes: Vec<Put>,
    /// The records, one after another in the changes' order.
    pub records: Vec<u8>,
    /// The files, which ascend by kind.
    pub files: Vec<File>,
    /// The files' octets, one after another.
    pub octets: Vec<u8>,
}

/// Why there is no founding.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Error {
    /// The tree's rules refuse a record.
    Record(RecordError),
    /// Two records have one path.
    Twice,
    /// A certificate's serial number isn't 16 octets, or its last day has no
    /// week in the tree.
    Certificate,
    /// An interface has no number (ADR 0070).
    Interface,
    /// A policy names something that nobody fills in.
    Placeholder,
    /// Something is longer than the authorization service takes.
    TooLong,
}

/// Writes the first change of the tree of the realm that `of` is about.
pub fn build(of: &Material<'_>) -> Result<Genesis, Error> {
    let mut records = records(of)?;
    records.sort_by_key(|(path, _)| *path);
    let twice = records
        .iter()
        .zip(records.iter().skip(1))
        .any(|((a, _), (b, _))| a == b);
    if twice {
        return Err(Error::Twice);
    }
    let mut out = Genesis {
        changes: Vec::new(),
        records: Vec::new(),
        files: Vec::new(),
        octets: Vec::new(),
    };
    for (path, octets) in &records {
        out.changes.push(Put {
            path: *path,
            length: length(octets, MAX_RECORDS)?,
        });
        out.records.extend_from_slice(octets);
    }
    let certificate = MAX_CERTIFICATE;
    for (kind, octets, most) in [
        (FileKind::ROOT_CERTIFICATE, of.root.as_der(), certificate),
        (FileKind::TREE_CERTIFICATE, of.tree.as_der(), certificate),
        (
            FileKind::RPC_CA_CERTIFICATE,
            of.rpc_ca.as_der(),
            certificate,
        ),
        (
            FileKind::HTTPS_CA_CERTIFICATE,
            of.https_ca.as_der(),
            certificate,
        ),
        (FileKind::NODE_CERTIFICATE, of.node.as_der(), certificate),
        (FileKind::CRL, of.crl.as_der(), MAX_CRL),
        (
            FileKind::RPC_CA_REQUEST,
            of.rpc_request.as_der(),
            certificate,
        ),
        (
            FileKind::HTTPS_CA_REQUEST,
            of.https_request.as_der(),
            certificate,
        ),
    ] {
        out.files.push(File {
            kind,
            length: length(octets, most)?,
        });
        out.octets.extend_from_slice(octets);
    }
    let fits = out.changes.len() <= MAX_CHANGES
        && out.records.len() <= MAX_RECORDS
        && out.files.len() <= MAX_FILES
        && out.octets.len() <= MAX_FILE_OCTETS;
    fits.then_some(out).ok_or(Error::TooLong)
}

fn length(octets: &[u8], most: usize) -> Result<u32, Error> {
    if octets.len() > most {
        return Err(Error::TooLong);
    }
    u32::try_from(octets.len()).map_err(|_| Error::TooLong)
}

/// Every record with its path, in no order.
fn records(of: &Material<'_>) -> Result<Vec<(Path, Vec<u8>)>, Error> {
    let ids = of.ids;
    let mut out = Vec::new();
    let mut put = |key: Key, entry: Entry<'_>| {
        let path = key.path();
        let octets = record::encode(&entry).map_err(Error::Record)?;
        record::check(&path, &octets).map_err(Error::Record)?;
        out.push((path, octets));
        Ok(())
    };

    put(Key::Realm, realm(of))?;
    let slot = TokenSlot::FIRST;
    let token_key = TokenKey {
        slot: slot.get(),
        key: Bytes::Borrowed(of.token_key),
        unknown_: Unknown::default(),
    };
    put(Key::TokenKey(slot), Entry::TokenKey(token_key))?;

    let genesis_key = of.genesis_key.to_bytes();
    let proof = sha3_256(of.node.as_der());
    let groups = [ids.administrators.octets()];
    let node = PrincipalRecord {
        genesis_key: Some(Bytes::Borrowed(&genesis_key)),
        genesis_proof: Some(Array(Seq::Slice(&proof))),
        ..principal(&ids.node, PrincipalKind::NODE)
    };
    let administrator = PrincipalRecord {
        groups: Seq::Slice(&groups),
        name: Some(Str::Borrowed(of.administrator_name)),
        ..principal(&ids.administrator, PrincipalKind::PERSON)
    };
    let service = |id| (id, principal(&id, PrincipalKind::SERVICE));
    for (id, record) in [
        (ids.node, node),
        (ids.administrator, administrator),
        service(ids.service),
        service(ids.registry),
        service(ids.dm),
    ] {
        put(Key::Principal(id), Entry::Principal(record))?;
    }
    let group = GroupRecord {
        group: ids.administrators.octets(),
        name: Str::Borrowed(ADMINISTRATORS),
        groups: Seq::Slice(&[]),
        unknown_: Unknown::default(),
    };
    put(Key::Principal(ids.administrators), Entry::Group(group))?;

    for policy in POLICIES {
        let text = policy.text(ids)?;
        let record = StaticPolicy {
            name: Str::Borrowed(policy.name),
            text: Str::Borrowed(&text),
            unknown_: Unknown::default(),
        };
        put(Key::policy(policy.name), Entry::Policy(record))?;
    }
    for fragment in FRAGMENTS {
        let interface = well_known::number_of(fragment.interface)
            .and_then(well_known::reserved)
            .ok_or(Error::Interface)?;
        let schema = SchemaFragment {
            interface: interface.octets(),
            major: fragment.major,
            minor: fragment.minor,
            text: Str::Borrowed(fragment.text),
            unknown_: Unknown::default(),
        };
        put(
            Key::schema(&interface, fragment.major),
            Entry::Schema(schema),
        )?;
    }

    // The root, which has the realm's ID, the node, which issued its own
    // certificate, and the CA that will issue every other node's.
    let root = ids.root();
    for issuer in [root, ids.node, ids.rpc_ca] {
        let head = IssuerHead {
            issuer: issuer.octets(),
            unknown_: Unknown::default(),
        };
        put(
            Key::IssuerHead(IssuerPart::of(&issuer)),
            Entry::Issuer(head),
        )?;
    }
    for (issuer, principal, certificate, profile) in [
        (root, ids.rpc_ca, of.rpc_ca, profile::RPC_CA),
        (root, ids.https_ca, of.https_ca, profile::HTTPS_CA),
        // The key that signs the tree speaks for the realm.
        (root, ids.realm, of.tree, profile::TREE),
        (ids.node, ids.node, of.node, profile::FOUNDING_NODE),
    ] {
        let serial: [u8; 16] = certificate
            .serial()
            .as_octets()
            .try_into()
            .map_err(|_| Error::Certificate)?;
        let (from, to) = (
            certificate.validity().not_before(),
            certificate.validity().not_after(),
        );
        let key = Key::Certificate {
            issuer: IssuerPart::of(&issuer),
            week: expiry_week(to.seconds()).ok_or(Error::Certificate)?,
            serial,
        };
        let public = sha3_256(certificate.public_key_octets());
        let signed = certificate.tbs_hash();
        let record = record::Certificate {
            issuer: issuer.octets(),
            serial: Array(Seq::Slice(&serial)),
            principal: principal.octets(),
            key: Array(Seq::Slice(&public)),
            signed_part: Array(Seq::Slice(&signed)),
            not_before: date(from),
            not_after: date(to),
            profile,
            unknown_: Unknown::default(),
        };
        put(key, Entry::Certificate(record))?;
    }
    Ok(out)
}

/// For how long a node of a new realm may go on deciding from its copy of the
/// tree: 10 minutes, as the project owner decided on 2026-12-22 (Q12).
const STALENESS_S: u32 = 600;

/// How many days a new realm's audit log keeps what its entries say: a year,
/// as the project owner decided on 2026-12-22 (Q14).
const KEEP_LOG_DAYS: u32 = 365;

/// The realm's own record. It is written here alone, since it will get more
/// settings.
fn realm<'a>(of: &Material<'a>) -> Entry<'a> {
    Entry::Realm(RealmRecord {
        realm: of.ids.realm.octets(),
        domain: Str::Borrowed(of.domain.as_str()),
        staleness_s: STALENESS_S,
        keep_log_days: KEEP_LOG_DAYS,
        emergency_key: Some(Bytes::Borrowed(of.emergency_key)),
        founding_node: Some(of.ids.node.octets()),
        unknown_: Unknown::default(),
    })
}

/// An active principal of this kind that is in no group.
fn principal<'a>(id: &ObjectId, kind: PrincipalKind) -> PrincipalRecord<'a> {
    PrincipalRecord {
        principal: id.octets(),
        kind,
        state: PrincipalState::ACTIVE,
        groups: Seq::Slice(&[]),
        issuer: None,
        genesis_key: None,
        genesis_proof: None,
        name: None,
        expires: None,
        lock_s: None,
        unknown_: Unknown::default(),
    }
}

fn date(time: UnixTime) -> Date {
    Date {
        seconds: time.seconds(),
        nanos: 0,
    }
}
