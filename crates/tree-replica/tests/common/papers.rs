// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What readers need to trust a root: the committed papers of the test's
//! realm, and those of somebody who calls himself its root.

use aspis_crypto::{
    composite::{CompositeSigningKey, RANDOMNESS_LEN},
    hash::sha3_256,
};
use aspis_x509::{
    CaName, Certificate, EnterpriseNumber, Role, Serial, TrustAnchor, UnixTime, Validity,
    crl::CrlSpec,
    issue::{RootSpec, Signable, TreeSpec, Unsigned},
    time::life::DAY,
};

use super::authz::{
    model::KEYS,
    papers::{EMPTY_CRL, LATER, MADE, NOBODYS, ROOT_CER, TREE, TREE_CER, crl, domain, tree},
};

/// A tree's key with its papers.
#[derive(Clone)]
pub struct Papers {
    pub root: Vec<u8>,
    pub tree: Vec<u8>,
    pub crl: Vec<u8>,
    pub crl_number: u64,
    pub generation: u32,
    /// The place of the key.
    pub key: usize,
}

impl Papers {
    /// The committed ones: generation 1, and a CRL with number 1.
    pub fn first() -> Self {
        Self {
            root: ROOT_CER.to_vec(),
            tree: TREE_CER.to_vec(),
            crl: EMPTY_CRL.to_vec(),
            crl_number: 1,
            generation: 1,
            key: TREE,
        }
    }

    /// The real root's, for a year from the day the committed ones were made.
    pub fn of(generation: u32, key: usize, crl_number: u64) -> Self {
        Self {
            tree: tree(generation, key).to_vec(),
            crl: crl(crl_number).to_vec(),
            crl_number,
            generation,
            key,
            ..Self::first()
        }
    }

    /// **A forger's.** He has made a root of his own for the realm's name, and
    /// certified a key of the tree with it. All of it fits together.
    pub fn forged() -> Self {
        let root_key = &KEYS[NOBODYS];
        let time = |seconds| UnixTime::new(seconds).unwrap();
        let year = Validity::issued(time(MADE), 365 * DAY).unwrap();
        let root = RootSpec {
            name: &CaName::new(domain(), Role::Root, 1).unwrap(),
            key: root_key.verifying_key(),
            validity: year,
        };
        let root = sign(&root.unsigned(serial("root")).unwrap(), root_key);
        let anchor = TrustAnchor::from_root(&root, &domain()).unwrap();
        let tree = TreeSpec {
            anchor: &anchor,
            name: &CaName::new(domain(), Role::Tree, 1).unwrap(),
            key: KEYS[LATER].verifying_key(),
            number: EnterpriseNumber::example(),
            validity: year,
        };
        let tree: Certificate = sign(&tree.unsigned(serial("tree")).unwrap(), root_key);
        let list = CrlSpec {
            anchor: &anchor,
            number: 1,
            updates: Validity::new(time(MADE), time(MADE + 90 * DAY)).unwrap(),
            revocations: &[],
        };
        Self {
            root: root.as_der().to_vec(),
            tree: tree.as_der().to_vec(),
            crl: sign(&list.unsigned().unwrap(), root_key).as_der().to_vec(),
            crl_number: 1,
            generation: 1,
            key: LATER,
        }
    }
}

fn serial(label: &str) -> Serial {
    let hash = sha3_256(format!("a forger's {label}").as_bytes());
    Serial::from_random(hash.first_chunk().unwrap()).unwrap()
}

fn sign<T: Signable>(unsigned: &Unsigned<T>, by: &CompositeSigningKey) -> T {
    let random = [7; RANDOMNESS_LEN];
    let signature = by.sign_prehashed(&unsigned.prehash(), b"", &random);
    unsigned.finish(&signature.unwrap()).unwrap()
}
