// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The test keys, and roots made of any fields.

use std::num::NonZeroU32;

use aspis_crypto::composite::{CompositeSigningKey, CompositeVerifyingKey, RANDOMNESS_LEN};
use aspis_object_id::{Class, ObjectId};
use aspis_tree::{
    Hash,
    root::{RootBody, SignedRoot, TreeKey, VerifiedRoot},
};

use super::{id, octets, read};

/// The randomness of the golden file's signature.
pub const RANDOMNESS: [u8; RANDOMNESS_LEN] = [0x27; RANDOMNESS_LEN];

/// The keys of `data/test-keys.txt`.
pub fn keys() -> Vec<CompositeSigningKey> {
    let text = String::from_utf8(read("crates/tree/tests/data/test-keys.txt")).unwrap();
    let lines = text.lines().filter(|l| !l.starts_with('#'));
    let key = |line: &str| {
        let (private, public) = line.split_once(' ').unwrap();
        let public = CompositeVerifyingKey::from_bytes(&octets(public)).unwrap();
        CompositeSigningKey::from_bytes(&octets(private), &public).unwrap()
    };
    lines.map(key).collect()
}

pub fn tree_key(generation: u32, key: &CompositeSigningKey) -> TreeKey {
    let generation = NonZeroU32::new(generation).unwrap();
    TreeKey::new(generation, key.verifying_key().clone())
}

pub fn realm() -> ObjectId {
    id(1, 0x1_0000, Class::REALM)
}

/// The fields of a body, written without the library.
#[derive(Clone)]
pub struct Fields {
    pub realm: ObjectId,
    pub generation: u32,
    pub key_id: [u8; 32],
    pub epoch: u64,
    pub previous: [u8; 32],
    pub tree: [u8; 32],
    pub audit: [u8; 32],
    pub date: Option<(i64, u32)>,
}

impl Fields {
    /// Epoch 1 of the test realm, by generation 1 of `key`.
    pub fn first(key: &CompositeSigningKey) -> Self {
        Self {
            realm: realm(),
            generation: 1,
            key_id: tree_key(1, key).id().octets(),
            epoch: 1,
            previous: [0; 32],
            tree: [7; 32],
            audit: [8; 32],
            date: None,
        }
    }

    pub fn octets(&self) -> Vec<u8> {
        let mut out = b"ASPISTRT\x00\x01\x06\x08\x2b\x06\x01\x05\x05\x07\x06\x29".to_vec();
        out.extend(self.realm.octets());
        out.extend(self.generation.to_be_bytes());
        out.extend(self.key_id);
        out.extend(self.epoch.to_be_bytes());
        out.extend(self.previous);
        out.extend(self.tree);
        out.extend(self.audit);
        out.push(self.date.is_some().into());
        if let Some((seconds, nanos)) = self.date {
            out.extend(seconds.to_be_bytes());
            out.extend(nanos.to_be_bytes());
        }
        out
    }

    pub fn body(&self) -> RootBody {
        RootBody::decode(&self.octets()).unwrap()
    }

    pub fn signed(&self, key: &CompositeSigningKey) -> SignedRoot {
        self.body().sign(key, &RANDOMNESS).unwrap()
    }

    pub fn verified(&self, key: &CompositeSigningKey) -> VerifiedRoot {
        let by = tree_key(self.generation, key);
        self.signed(key).verify(&self.realm, &by).unwrap()
    }

    pub fn hash(&self) -> [u8; 32] {
        Hash::octets(&self.body().hash())
    }
}
