// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A realm's fingerprint (C35). **The two values were computed apart from
//! this library,** by a Python script that reads the key out of the
//! committed root certificate with a DER reader of its own and hashes with
//! `hashlib`. In short:
//!
//! ```text
//! hashlib.sha3_256(b"aspis.realm.fingerprint/1" + b"\0"
//!     + len(domain).to_bytes(2, "big") + domain
//!     + subject_public_key_info).hexdigest()
//! ```

mod common;

use aspis_x509::fingerprint::Fingerprint;
use aspis_x509::{Certificate, RealmDomain, TrustAnchor};
use common::pki::data;

fn anchor(name: &str, realm: &str) -> TrustAnchor {
    let certificate = Certificate::decode(&std::fs::read(data(name)).unwrap()).unwrap();
    TrustAnchor::from_root(&certificate, &RealmDomain::parse(realm).unwrap()).unwrap()
}

#[test]
fn it_is_what_another_program_computes() {
    for (name, realm, want) in [
        (
            "root.cer",
            "realm.test",
            "74cfc2c222163b2401eea2346d02a62ad1f8fd4661914030506b2431cc9cdd8c",
        ),
        (
            "partner-root.cer",
            "partner.test",
            "ff94d4871fb4c257273e879f1adbba44f5fb7127b64ec45d24d234c3fe758344",
        ),
    ] {
        let found = Fingerprint::of(&anchor(name, realm));
        assert_eq!(found.to_string(), want, "{name}");
        assert_eq!(found.as_octets().len(), Fingerprint::LEN);
    }
}

#[test]
fn it_tells_realms_and_keys_apart() {
    let root = anchor("root.cer", "realm.test");
    let other = anchor("partner-root.cer", "partner.test");
    let domain = |text| RealmDomain::parse(text).unwrap();
    let all = [
        Fingerprint::of(&root),
        Fingerprint::of(&other),
        Fingerprint::new(&domain("partner.test"), root.key()),
        Fingerprint::new(&domain("realm.test"), other.key()),
        Fingerprint::new(&domain("realm.tes"), root.key()),
    ];
    for (i, a) in all.iter().enumerate() {
        assert!(all.iter().skip(i + 1).all(|b| a != b));
    }
}
