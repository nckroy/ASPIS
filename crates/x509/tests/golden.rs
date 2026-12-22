// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The library's own objects, one committed file each, written again bit
//! for bit from the committed keys and fixed randomness (ADR 0083, rule
//! 12). `tests/data/README.md` says how to make the files again.

mod common;

use std::fmt::Write;
use std::fs;

use aspis_crypto::composite::{CompositeSigningKey, SEED_LEN};
use aspis_x509::{Bundle, Certificate, Crl, Request};
use common::pki::{KEYS, PKI, data, key, octets};
use common::vectors::to_hex;

/// Every golden file and its octets.
fn objects() -> Vec<(&'static str, &'static [u8])> {
    let p = &*PKI;
    vec![
        ("root.cer", p.root.as_der()),
        ("rpc-ca.cer", p.rpc_ca.as_der()),
        ("https-ca.cer", p.https_ca.as_der()),
        ("partner-root.cer", p.partner_root.as_der()),
        ("cross.cer", p.cross.as_der()),
        ("node.cer", p.node.as_der()),
        ("workload.cer", p.workload.as_der()),
        ("server.cer", p.server.as_der()),
        ("tree.cer", p.tree.as_der()),
        ("genesis.cer", p.genesis.as_der()),
        ("rpc-ca.csr", p.rpc_request.as_der()),
        ("https-ca.csr", p.https_request.as_der()),
        ("node.csr", p.node_request.as_der()),
        ("root.crl", p.crl.as_der()),
        ("root-empty.crl", p.empty_crl.as_der()),
        ("rpc.p7c", p.bundle.as_der()),
        ("peer.cer", p.peer.as_der()),
        ("bad-node.cer", p.bad_node.as_der()),
    ]
}

#[test]
fn every_object_is_written_bit_for_bit() {
    for (name, der) in objects() {
        let golden = fs::read(data(name)).unwrap();
        assert!(golden == der, "{name} differs from the committed file");
    }
}

#[test]
fn every_golden_file_decodes_to_the_same_octets() {
    for (name, _) in objects() {
        let der = fs::read(data(name)).unwrap();
        let again = match name.rsplit_once('.').unwrap().1 {
            "cer" => Certificate::decode(&der).unwrap().as_der().to_vec(),
            "csr" => Request::decode(&der).unwrap().as_der().to_vec(),
            "crl" => Crl::decode(&der).unwrap().as_der().to_vec(),
            "p7c" => Bundle::decode(&der).unwrap().as_der().to_vec(),
            other => panic!("{other}"),
        };
        assert_eq!(again, der, "{name}");
    }
}

/// No file is left over from an earlier list.
#[test]
fn every_golden_file_is_checked() {
    let mut expected: Vec<_> = objects().into_iter().map(|(name, _)| name).collect();
    expected.extend(["README.md", "keys.json"]);
    for entry in fs::read_dir(data("")).unwrap() {
        let name = entry.unwrap().file_name().into_string().unwrap();
        // iCloud's conflict copies have a space, and Finder's files a dot.
        if !name.contains(' ') && !name.starts_with('.') {
            assert!(expected.contains(&name.as_str()), "{name}");
        }
    }
}

#[test]
#[ignore = "rewrites the golden files"]
fn rewrite_the_golden_files() {
    for (name, der) in objects() {
        fs::write(data(name), der).unwrap();
    }
}

/// The seed of the key `name` at the `attempt`-th try.
fn seed(name: &str, attempt: usize) -> [u8; SEED_LEN] {
    octets(&format!("key {name}, attempt {attempt}"))
}

/// The most seeds tried for one key. Each search has a bound of its own.
const ATTEMPTS: usize = 8;

/// Each key is made from its seed by a slow search for primes, so the keys
/// are committed.
#[test]
#[ignore = "slow: rewrites the test keys"]
fn rewrite_the_test_keys() {
    let mut json = String::from("{\"keys\": [\n");
    for (i, name) in KEYS.into_iter().enumerate() {
        let (seed, key) = (0..ATTEMPTS)
            .map(|attempt| seed(name, attempt))
            .find_map(|seed| Some((seed, CompositeSigningKey::generate(&seed).ok()?)))
            .expect("every seed failed");
        let comma = if i + 1 == KEYS.len() { "" } else { "," };
        writeln!(
            json,
            "{{\"name\": \"{name}\",\n \"seed\": \"{}\",\n \"private\": \"{}\",\n \"public\": \"{}\"}}{comma}",
            to_hex(&seed),
            to_hex(&key.to_bytes()[..]),
            to_hex(&key.verifying_key().to_bytes()),
        )
        .unwrap();
    }
    json.push_str("]}\n");
    fs::write(data("keys.json"), json).unwrap();
}

/// Loading a key compares it with its public key, and no key is there
/// twice.
#[test]
fn the_test_keys_load() {
    for (i, name) in KEYS.into_iter().enumerate() {
        for other in &KEYS[..i] {
            assert_ne!(key(name), key(other), "{name}, {other}");
        }
    }
}
