// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What the root signed: the committed certificates of aspis-x509's tests
//! (`crates/x509/tests/data`), and more that are made here with the same
//! root's key.

use std::{
    collections::BTreeMap,
    sync::{LazyLock, Mutex},
};

use aspis_authz::{Authz, Caller, Scheme, SetError, world::World};
use aspis_crypto::{composite::RANDOMNESS_LEN, hash::sha3_256};
use aspis_interfaces::aspis::{
    authz::v1::{
        methods::{found, replace_key, set_crl},
        types::{File, u1},
    },
    tree::v1::types::FileKind,
};
use aspis_x509::{
    CaName, Certificate, EnterpriseNumber, RealmDomain, Role, Serial, TrustAnchor, UnixTime,
    Validity,
    crl::{CrlSpec, Revocation},
    issue::{RootSpec, Signable, TreeSpec, Unsigned},
    time::life::{CA, DAY, ROOT},
};
use idl_rt::view::{Bytes, Seq, Unknown};

use super::{
    model::KEYS,
    records::{Asks, realm},
};

/// The keys' places in `keys.json`.
pub const ROOT_KEY: usize = 0;
/// The key that `tree.cer` certifies, of generation 1.
pub const TREE: usize = 3;
/// Keys of later generations, and one that no certificate names.
pub const NEXT: usize = 5;
pub const LATER: usize = 6;
pub const NOBODYS: usize = 11;

/// The realm's name in the committed certificates.
pub const DOMAIN: &str = "realm.test";
/// When the committed ones were made, 2027-01-01. They begin a minute
/// before.
pub const MADE: i64 = 1_798_761_600;

macro_rules! committed {
    ($name:literal) => {
        include_bytes!(concat!("../../../x509/tests/data/", $name))
    };
}

pub const ROOT_CER: &[u8] = committed!("root.cer");
pub const OTHER_ROOT_CER: &[u8] = committed!("partner-root.cer");
pub const TREE_CER: &[u8] = committed!("tree.cer");
/// Number 1, which revokes nothing.
pub const EMPTY_CRL: &[u8] = committed!("root-empty.crl");
/// Number 300, with three revocations, none of them the tree key's.
pub const FULL_CRL: &[u8] = committed!("root.crl");

fn random<const N: usize>(label: &str) -> [u8; N] {
    let block = |i: usize| sha3_256(format!("aspis-authz test {i} {label}").as_bytes());
    let mut octets = (0..).flat_map(block);
    core::array::from_fn(|_| octets.next().unwrap())
}

fn sign<T: Signable>(unsigned: &Unsigned<T>, by: usize) -> T {
    let random: [u8; RANDOMNESS_LEN] = random("a signature");
    let signature = KEYS[by].sign_prehashed(&unsigned.prehash(), b"", &random);
    unsigned.finish(&signature.unwrap()).unwrap()
}

fn time(seconds: i64) -> UnixTime {
    UnixTime::new(seconds).unwrap()
}

/// Papers are made once: each takes a signature of 10 ms.
fn once(name: String, make: impl FnOnce() -> Vec<u8>) -> &'static [u8] {
    static MADE: LazyLock<Mutex<BTreeMap<String, &'static [u8]>>> = LazyLock::new(Mutex::default);
    let mut made = MADE.lock().unwrap_or_else(|e| e.into_inner());
    made.entry(name).or_insert_with(|| make().leak())
}

pub fn domain() -> RealmDomain {
    RealmDomain::parse(DOMAIN).unwrap()
}

fn anchor(root: &[u8]) -> TrustAnchor {
    TrustAnchor::from_root(&Certificate::decode(root).unwrap(), &domain()).unwrap()
}

/// The realm's root, certified anew from `from` on for so many days.
pub fn root(from: i64, days: i64) -> &'static [u8] {
    once(format!("root {from} {days}"), || {
        let name = CaName::new(domain(), Role::Root, 1).unwrap();
        let spec = RootSpec {
            name: &name,
            key: KEYS[ROOT_KEY].verifying_key(),
            validity: Validity::issued(time(from), days * DAY).unwrap(),
        };
        assert!(days * DAY <= ROOT);
        let serial = Serial::from_random(&random("root")).unwrap();
        sign(&spec.unsigned(serial).unwrap(), ROOT_KEY)
            .as_der()
            .to_vec()
    })
}

fn serial(generation: u32, key: usize) -> Serial {
    Serial::from_random(&random(&format!("tree {generation} {key}"))).unwrap()
}

/// A certificate of a key of the tree: its generation, the key's place, and
/// for how many days from when it holds.
pub fn tree_from(root: &[u8], generation: u32, key: usize, from: i64, days: i64) -> &'static [u8] {
    let id = sha3_256(root);
    once(
        format!("tree {id:?} {generation} {key} {from} {days}"),
        || {
            assert!(days * DAY <= CA);
            let name = CaName::new(domain(), Role::Tree, generation).unwrap();
            let spec = TreeSpec {
                anchor: &anchor(root),
                name: &name,
                key: KEYS[key].verifying_key(),
                number: EnterpriseNumber::example(),
                validity: Validity::issued(time(from), days * DAY).unwrap(),
            };
            sign(&spec.unsigned(serial(generation, key)).unwrap(), ROOT_KEY)
                .as_der()
                .to_vec()
        },
    )
}

/// One under the committed root, for a year from the day the committed ones
/// were made.
pub fn tree(generation: u32, key: usize) -> &'static [u8] {
    tree_from(ROOT_CER, generation, key, MADE, 365)
}

/// A CRL of the root's that holds for so many days, and revokes these keys'
/// certificates.
pub fn crl_from(number: u64, from: i64, days: i64, revoked: &[(u32, usize)]) -> &'static [u8] {
    once(format!("crl {number} {from} {days} {revoked:?}"), || {
        let of = |(generation, key): &(u32, usize)| Revocation {
            serial: match (generation, key) {
                (1, &TREE) => *Certificate::decode(TREE_CER).unwrap().serial(),
                _ => serial(*generation, *key).into(),
            },
            at: time(from),
            reason: None,
        };
        let revocations: Vec<_> = revoked.iter().map(of).collect();
        let spec = CrlSpec {
            anchor: &anchor(ROOT_CER),
            number,
            updates: Validity::new(time(from), time(from + days * DAY)).unwrap(),
            revocations: &revocations,
        };
        sign(&spec.unsigned().unwrap(), ROOT_KEY).as_der().to_vec()
    })
}

pub fn crl(number: u64) -> &'static [u8] {
    crl_from(number, MADE, 365, &[])
}

/// The genesis' files.
#[derive(Clone, Debug)]
pub struct PublicFiles(pub Vec<(FileKind, Vec<u8>)>);

impl PublicFiles {
    pub fn of(root: &[u8], tree: &[u8], crl: &[u8]) -> Self {
        Self(vec![
            (FileKind::ROOT_CERTIFICATE, root.to_vec()),
            (FileKind::TREE_CERTIFICATE, tree.to_vec()),
            (FileKind::CRL, crl.to_vec()),
        ])
    }

    /// The least that a genesis has.
    pub fn least() -> Self {
        Self::of(ROOT_CER, TREE_CER, EMPTY_CRL)
    }

    /// Every kind of file, in an order of the caller's.
    pub fn all() -> Self {
        let mut all = Self::least();
        all.0.splice(
            1..1,
            [
                (FileKind::NODE_CERTIFICATE, committed!("node.cer").to_vec()),
                (FileKind(7), committed!("rpc-ca.csr").to_vec()),
                (FileKind(8), committed!("https-ca.csr").to_vec()),
                (
                    FileKind::RPC_CA_CERTIFICATE,
                    committed!("rpc-ca.cer").to_vec(),
                ),
                (
                    FileKind::HTTPS_CA_CERTIFICATE,
                    committed!("https-ca.cer").to_vec(),
                ),
            ],
        );
        all
    }
}

/// `found`, with these files.
pub fn found<W: World, S: Scheme>(
    service: &mut Authz<W, S>,
    caller: &Caller<'_>,
    set: &Asks,
    files: &PublicFiles,
) -> Result<u64, SetError> {
    let (changes, records) = (set.types(), set.records());
    let octets: Vec<u8> = files.0.iter().flat_map(|(_, f)| f.clone()).collect();
    let files: Vec<_> = files
        .0
        .iter()
        .map(|(kind, octets)| File {
            kind: u1::FileKind(kind.0),
            length: octets.len() as u32,
        })
        .collect();
    let request = found::Request {
        realm: realm().octets(),
        changes: Seq::from(&changes[..]),
        records: Bytes::from(&records[..]),
        files: Seq::from(&files[..]),
        octets: Bytes::from(&octets[..]),
        actor: set.actor.map(|a| a.octets()),
        unknown_: Unknown::default(),
    };
    service.found(caller, &request)
}

/// `replace_key`.
pub fn replace_key<W: World, S: Scheme>(
    service: &mut Authz<W, S>,
    caller: &Caller<'_>,
    set: &Asks,
    certificate: &[u8],
    crl: &[u8],
) -> Result<u64, SetError> {
    let (changes, records) = (set.types(), set.records());
    let request = replace_key::Request {
        certificate: Bytes::from(certificate),
        crl: Bytes::from(crl),
        changes: Seq::from(&changes[..]),
        records: Bytes::from(&records[..]),
        next: set.next,
        actor: set.actor.map(|a| a.octets()),
        unknown_: Unknown::default(),
    };
    service.replace_key(caller, &request)
}

/// `set_crl`.
pub fn set_crl<W: World, S: Scheme>(
    service: &mut Authz<W, S>,
    caller: &Caller<'_>,
    crl: &[u8],
) -> Result<u64, SetError> {
    let request = set_crl::Request {
        crl: Bytes::from(crl),
        unknown_: Unknown::default(),
    };
    service.set_crl(caller, &request)
}
