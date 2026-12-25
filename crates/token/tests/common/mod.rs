// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What the tests share: a realm with its token key, a person who uses a
//! program, a second one of each, and tokens for them.
//!
//! The keys are aspis-x509's committed test keys, which protect nothing.
//! `spare` is the realm's token key, `next-root` its second one, `workload`
//! the program's, `server` another program's, and `partner-root` another
//! realm's.

#![allow(dead_code)]

use std::collections::BTreeMap;
use std::sync::LazyLock;

use aspis_crypto::composite::{CompositeSigningKey, CompositeVerifyingKey, RANDOMNESS_LEN};
use aspis_object_id::{Class, ObjectId, Random, Uuid};
use aspis_token::{
    AccessSpec, AccessToken, Bind, Checker, Login, Now, ProofSpec, Refused, Scopes, Thumbprint,
    Token, TokenId, Unsigned, WorkloadSpec, WorkloadToken,
    testing::{self, nothing_forgotten},
};
use aspis_x509::{Identity, RealmDomain};

/// aspis-crypto's test reader: hex, base64 and the JSON vector files.
#[path = "../../../crypto/tests/common/mod.rs"]
pub mod vectors;

pub const TOKEN_KEY: &str = "spare";
pub const NEXT_TOKEN_KEY: &str = "next-root";
pub const PROGRAM_KEY: &str = "workload";
pub const OTHER_PROGRAM_KEY: &str = "server";
pub const OTHER_REALM_KEY: &str = "partner-root";

/// 2026-12-22T12:00:00Z.
pub const NOW: u64 = 1_797_940_800;

/// Every committed key: its private and its public octets.
static KEYS: LazyLock<BTreeMap<String, (Vec<u8>, CompositeVerifyingKey)>> = LazyLock::new(|| {
    vectors::vectors(include_str!("../../../x509/tests/data/keys.json"))
        .get("keys")
        .as_array()
        .iter()
        .map(|k| {
            let octets = |field| vectors::hex(k.get(field).as_str());
            let public = CompositeVerifyingKey::from_bytes(&octets("public")).unwrap();
            (k.get("name").as_str().into(), (octets("private"), public))
        })
        .collect()
});

pub fn public(name: &str) -> &'static CompositeVerifyingKey {
    &KEYS[name].1
}

pub fn private(name: &str) -> CompositeSigningKey {
    let (octets, public) = &KEYS[name];
    CompositeSigningKey::from_bytes(octets, public).unwrap()
}

/// Signs with the real algorithm. `random` picks one of many signatures.
pub fn sign_with(unsigned: Unsigned, key: &CompositeSigningKey, random: u8) -> Token {
    let random = [random; RANDOMNESS_LEN];
    let signature = key.sign_prehashed(&unsigned.prehash(), b"", &random);
    unsigned.finish(&signature.unwrap()).unwrap()
}

pub fn domain(text: &str) -> RealmDomain {
    RealmDomain::parse(text).unwrap()
}

/// An ID that a node minted, of this class.
pub fn id(class: Class, number: u64) -> ObjectId {
    ObjectId::from_parts(
        Uuid::v8_from_hash(&[0x5a; Uuid::LEN]),
        ObjectId::FIRST_MINTED + number,
        ObjectId::VERSION_1,
        class,
        Random::from_octets([1, 2, 3, 4, 5]),
    )
}

pub fn interface(number: u64) -> ObjectId {
    id(Class::INTERFACE, 0x1000 + number)
}

/// A date, from a clock that is sure.
pub fn at(seconds: u64) -> Option<Now> {
    Now::new(seconds, 0)
}

/// What the tokens of one bind are about. Each field can be changed.
#[derive(Clone)]
pub struct Story {
    pub realm: RealmDomain,
    pub token_key: &'static str,
    pub person: ObjectId,
    pub program: ObjectId,
    pub program_key: &'static str,
    /// What the access token says the program's key and ID are.
    pub access_key: &'static str,
    pub access_program: ObjectId,
    pub bind: Bind,
    pub issued: u64,
    pub lives: [u64; 3],
    pub number: u8,
}

impl Default for Story {
    fn default() -> Self {
        Self {
            realm: domain("realm.test"),
            token_key: TOKEN_KEY,
            person: id(Class::PRINCIPAL, 1),
            program: id(Class::PRINCIPAL, 2),
            program_key: PROGRAM_KEY,
            access_key: PROGRAM_KEY,
            access_program: id(Class::PRINCIPAL, 2),
            bind: Bind::new(id(Class::DIRECTORY, 3), interface(1), 1, 0).unwrap(),
            issued: NOW,
            lives: [600, 3_600, 60],
            number: 1,
        }
    }
}

pub fn scopes() -> Scopes {
    Scopes::new(["aspis.directory/1/*", "aspis.pdp/1/@ask"]).unwrap()
}

impl Story {
    pub fn access(&self) -> Unsigned {
        AccessSpec {
            realm: &self.realm,
            person: self.person,
            program: self.access_program,
            key: Thumbprint::of(public(self.access_key)),
            scopes: &scopes(),
            login: Login::Passphrase,
            authenticated: self.issued - 100,
            issued: self.issued,
            life: self.lives[0],
            id: TokenId::from_random([self.number; 16]),
        }
        .unsigned(public(self.token_key))
        .unwrap()
    }

    pub fn workload(&self) -> Unsigned {
        WorkloadSpec {
            program: &Identity::new(self.realm.clone(), self.program),
            key: public(self.program_key),
            issued: self.issued,
            life: self.lives[1],
            id: TokenId::from_random([self.number ^ 0x40; 16]),
        }
        .unsigned(public(self.token_key))
        .unwrap()
    }

    pub fn proof(&self, workload: &Token, access: Option<&Token>) -> Unsigned {
        ProofSpec {
            bind: &self.bind,
            workload_token: workload.hash(),
            access_token: access.map(Token::hash),
            issued: self.issued,
            life: self.lives[2],
            id: TokenId::from_random([self.number ^ 0x80; 16]),
        }
        .unsigned(public(self.program_key))
        .unwrap()
    }

    /// The three tokens, signed with the stand-in.
    pub fn tokens(&self) -> Tokens {
        let access = testing::sign(self.access()).unwrap();
        let workload = testing::sign(self.workload()).unwrap();
        let proof = testing::sign(self.proof(&workload, Some(&access))).unwrap();
        Tokens {
            access,
            workload,
            proof,
        }
    }

    /// The three tokens, really signed.
    pub fn signed_tokens(&self) -> Tokens {
        let access = sign_with(self.access(), &private(self.token_key), 1);
        let workload = sign_with(self.workload(), &private(self.token_key), 2);
        let proof = self.proof(&workload, Some(&access));
        Tokens {
            proof: sign_with(proof, &private(self.program_key), 3),
            access,
            workload,
        }
    }

    /// The checker of the story's realm, for the stand-in.
    pub fn checker(&self) -> Checker {
        testing::checker(self.realm.clone(), &[public(self.token_key).clone()]).unwrap()
    }

    /// The checker of the story's realm, for real signatures.
    pub fn real_checker(&self) -> Checker {
        Checker::new(self.realm.clone(), &[public(self.token_key).clone()]).unwrap()
    }
}

/// The tokens of one bind.
#[derive(Clone)]
pub struct Tokens {
    pub access: Token,
    pub workload: Token,
    pub proof: Token,
}

impl Tokens {
    /// Checks all three, as a manager does that saw none of them before.
    pub fn check(&self, checker: &Checker, bind: &Bind, now: Option<Now>) -> Result<(), Refused> {
        let access = checker.access_token(self.access.as_str().as_bytes(), now)?;
        let workload = checker.workload_token(self.workload.as_str().as_bytes(), now)?;
        self.check_proof(checker, &workload, Some(&access), bind, now)
    }

    pub fn check_proof(
        &self,
        checker: &Checker,
        workload: &WorkloadToken,
        access: Option<&AccessToken>,
        bind: &Bind,
        now: Option<Now>,
    ) -> Result<(), Refused> {
        let proof = self.proof.as_str().as_bytes();
        checker
            .proof(proof, workload, access, bind, &nothing_forgotten(), now)
            .map(|_| ())
    }
}

/// Base64url without padding, written here a second time.
pub fn base64url(octets: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::new();
    for chunk in octets.chunks(3) {
        let bits = chunk
            .iter()
            .chain([0, 0].iter())
            .take(3)
            .fold(0u32, |bits, &octet| bits << 8 | u32::from(octet));
        for i in 0..=chunk.len() {
            out.push(char::from(ALPHABET[(bits >> (18 - 6 * i) & 63) as usize]));
        }
    }
    out
}

/// The text that a part of a token spells.
pub fn spelled(part: &str) -> String {
    let plain: String = part
        .chars()
        .map(|c| match c {
            '-' => '+',
            '_' => '/',
            c => c,
        })
        .collect();
    String::from_utf8(vectors::base64(&plain)).unwrap()
}

/// A token's header and claims.
pub fn opened(token: &str) -> (String, String) {
    let mut parts = token.split('.');
    let header = spelled(parts.next().unwrap());
    (header, spelled(parts.next().unwrap()))
}

/// A token with this header and these claims, whatever they are, signed by
/// `key` with the stand-in.
pub fn forged(header: &str, claims: &str, key: &str) -> Vec<u8> {
    let signed = format!(
        "{}.{}",
        base64url(header.as_bytes()),
        base64url(claims.as_bytes())
    );
    let signature = testing::stand_in(public(key), signed.as_bytes());
    format!("{signed}.{}", base64url(&signature)).into_bytes()
}

/// `token`, signed anew after `from` became `to` in its header and claims.
/// It must be there exactly once.
pub fn changed(token: &Token, key: &str, from: &str, to: &str) -> Vec<u8> {
    let (header, claims) = opened(token.as_str());
    let count = header.matches(from).count() + claims.matches(from).count();
    assert_eq!(count, 1, "{from} is there {count} times");
    forged(&header.replace(from, to), &claims.replace(from, to), key)
}
