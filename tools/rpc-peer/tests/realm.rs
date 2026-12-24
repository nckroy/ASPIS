// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The certificates that the tool issues.

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::process::Command;

use aspis_crypto::composite::PRIVATE_KEY_LEN;
use aspis_x509::ext::GeneralName;
use aspis_x509::{
    CaCertificate, Certificate, Identity, RealmDomain, TrustAnchor, UnixTime, Validity,
};
use rpc_peer::realm::{BAD, GUEST, NODES, PEER, REALM, issue};

/// A date after the week of the golden certificates.
const BUILT: i64 = 1_800_000_000;

fn files(built: i64) -> BTreeMap<String, Vec<u8>> {
    issue(built).into_iter().collect()
}

#[test]
fn the_same_date_gives_the_same_octets() {
    let first = files(BUILT);
    assert_eq!(first, files(BUILT));
    let later = files(BUILT + 1);
    for (name, octets) in &first {
        assert_eq!(*octets == later[name], name == "node.key", "{name}");
    }
}

#[test]
fn each_certificate_holds_from_the_build_on() {
    let files = files(BUILT);
    let read = |name: &str| Certificate::decode(&files[name]).unwrap();
    let realm = RealmDomain::parse(REALM).unwrap();
    let anchor = TrustAnchor::from_root(&read("root.cer"), &realm).unwrap();
    let ca = CaCertificate::from_certificate(&read("rpc-ca.cer"), &anchor).unwrap();
    let holds = |v: &Validity, after: i64| v.contains(UnixTime::new(BUILT + after).unwrap());
    const DAY: i64 = 86_400;
    for node in NODES {
        let leaf = read(&format!("{}.cer", node.name));
        leaf.verify(ca.key()).unwrap();
        for v in [leaf.validity(), ca.validity(), anchor.validity()] {
            // An hour later is when the test's node starts.
            assert!(holds(v, 0) && holds(v, 3_600), "{}", node.name);
            assert!(!holds(v, -DAY), "{}", node.name);
        }
        assert!(!holds(leaf.validity(), 7 * DAY));
        let names = leaf.extensions().subject_alt_name.as_ref().unwrap();
        let [GeneralName::Uri(uri)] = names.value().as_slice() else {
            panic!("no principal");
        };
        assert_eq!(*Identity::parse(uri).unwrap().id(), node.id());
    }
    let ids = [GUEST, PEER, BAD].map(|n| n.id());
    assert!(ids[0] != ids[1] && ids[1] != ids[2] && ids[0] != ids[2]);
}

#[test]
fn the_guests_key_alone_is_in_a_file() {
    let files = files(BUILT);
    let names: Vec<&str> = files.keys().map(String::as_str).collect();
    let all = [
        "bad-node.cer",
        "node.cer",
        "node.key",
        "peer.cer",
        "root.cer",
        "rpc-ca.cer",
    ];
    assert_eq!(names, all);
    let public = &files["node.key"][PRIVATE_KEY_LEN..];
    assert_eq!(public, GUEST.key().verifying_key().to_bytes());
    let holds = |file: &str, octets: &[u8]| files[file].windows(octets.len()).any(|w| w == octets);
    assert!(holds("node.cer", public), "a certificate for another key");
}

#[test]
fn the_command() {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("rpc-peer-realm");
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let run = |built: &str, dir: &PathBuf| {
        let mut c = Command::new(env!("CARGO_BIN_EXE_rpc-peer"));
        c.args(["issue", "--built", built, "--to"]).arg(dir);
        c.output().unwrap()
    };
    let out = run(&BUILT.to_string(), &dir);
    assert!(out.status.success(), "{out:?}");
    for (name, octets) in files(BUILT) {
        assert_eq!(fs::read(dir.join(name)).unwrap(), octets);
    }
    assert!(!run("yesterday", &dir).status.success());
    assert!(!run("1", &dir.join("nowhere")).status.success());
}
