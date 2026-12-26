// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The key service's keys for tokens and for sessions make the token
//! library's tokens and proofs, and neither does the other's work.

#[path = "../../keys/tests/common/mod.rs"]
mod common;

use aspis_crypto::composite::{CompositeSignature, CompositeVerifyingKey};
use aspis_keys::job::Found;
use aspis_keys::scheme::Composite;
use aspis_keys::service::{Keys, Phase};
use aspis_keys::{PrivateKey, Purpose};
use aspis_object_id::{Class, ObjectId, Random, Uuid};
use aspis_token::testing::nothing_forgotten;
use aspis_token::{
    AccessSpec, Bind, Checker, Login, Now, ProofSpec, Scopes, Thumbprint, TokenId, Unsigned,
    WorkloadSpec,
};
use aspis_x509::{Identity, RealmDomain};
use common::{key, model::*};

const NOW: u64 = 1_797_940_800;

fn found(name: &str) -> Found {
    let key = key(name);
    Found {
        private: PrivateKey::copied(&key.private).unwrap(),
        public: Box::new(key.public.as_slice().try_into().unwrap()),
    }
}

fn id(class: Class, number: u64) -> ObjectId {
    ObjectId::from_parts(
        Uuid::v8_from_hash(&[0x5a; Uuid::LEN]),
        ObjectId::FIRST_MINTED + number,
        ObjectId::VERSION_1,
        class,
        Random::from_octets([1, 2, 3, 4, 5]),
    )
}

type Service = Keys<World, Composite>;

fn public(keys: &Service, purpose: Purpose) -> CompositeVerifyingKey {
    let key = keys.bind(purpose).unwrap();
    CompositeVerifyingKey::from_bytes(keys.public_key(&key).unwrap()).unwrap()
}

/// What the holder of a grant for `purpose` gets for this message.
fn signed(keys: &mut Service, purpose: Purpose, what: &Unsigned) -> CompositeSignature {
    let key = keys.bind(purpose).unwrap();
    let signature = keys.sign(&key, &what.prehash()).unwrap();
    CompositeSignature::from_bytes(&signature[..]).unwrap()
}

fn a_login(keys: &mut Service) {
    let realm = RealmDomain::parse("realm.test").unwrap();
    let (token, session) = (public(keys, Purpose::Token), public(keys, Purpose::Session));
    let scopes = Scopes::new(["aspis.directory/1/*"]).unwrap();
    let program = id(Class::PRINCIPAL, 2);
    let access = |by: &CompositeVerifyingKey| {
        let spec = AccessSpec {
            realm: &realm,
            person: id(Class::PRINCIPAL, 1),
            program,
            key: Thumbprint::of(&session),
            scopes: &scopes,
            login: Login::Passphrase,
            authenticated: NOW - 100,
            issued: NOW,
            life: 600,
            id: TokenId::from_random([1; 16]),
        };
        spec.unsigned(by).unwrap()
    };
    let identity = Identity::new(realm.clone(), program);
    let workload = WorkloadSpec {
        program: &identity,
        key: &session,
        issued: NOW,
        life: 3_600,
        id: TokenId::from_random([2; 16]),
    };
    let checker = Checker::new(realm.clone(), std::slice::from_ref(&token)).unwrap();
    let now = Now::new(NOW, 0);

    // The provider has the token key sign, and a manager takes both tokens.
    let what = access(&token);
    let signature = signed(keys, Purpose::Token, &what);
    let access_text = what.finish(&signature).unwrap();
    let what = workload.unsigned(&token).unwrap();
    let signature = signed(keys, Purpose::Token, &what);
    let workload_text = what.finish(&signature).unwrap();
    let a = checker
        .access_token(access_text.as_str().as_bytes(), now)
        .unwrap();
    let w = checker
        .workload_token(workload_text.as_str().as_bytes(), now)
        .unwrap();

    // dm has the session key sign the proof.
    let bind = Bind::new(id(Class::DIRECTORY, 3), id(Class::INTERFACE, 0x1001), 1, 0).unwrap();
    let proof = |by: &CompositeVerifyingKey| {
        let spec = ProofSpec {
            bind: &bind,
            workload_token: workload_text.hash(),
            access_token: Some(access_text.hash()),
            issued: NOW,
            life: 60,
            id: TokenId::from_random([3; 16]),
        };
        spec.unsigned(by).unwrap()
    };
    let what = proof(&session);
    let signature = signed(keys, Purpose::Session, &what);
    let text = what.finish(&signature).unwrap();
    let check = |text: &str| {
        let text = text.as_bytes();
        checker.proof(text, &w, Some(&a), &bind, &nothing_forgotten(), now)
    };
    let _proof = check(text.as_str()).unwrap();

    // No other purpose's key makes a token or a proof, under its own name or
    // under the right one's.
    for other in Purpose::ALL {
        let own = public(keys, other);
        if other != Purpose::Token {
            let what = access(&token);
            let signature = signed(keys, other, &what);
            assert!(what.finish(&signature).is_err(), "{other:?}");
            if other != Purpose::Tree {
                let what = access(&own);
                let signature = signed(keys, other, &what);
                let text = what.finish(&signature).unwrap();
                let e = checker.access_token(text.as_str().as_bytes(), now);
                println!("{other:?} as a token: {:?}", e.as_ref().err());
                assert!(e.is_err());
            }
        }
        if other != Purpose::Session {
            let what = proof(&session);
            let signature = signed(keys, other, &what);
            assert!(what.finish(&signature).is_err(), "{other:?}");
            if other != Purpose::Tree {
                let what = proof(&own);
                let signature = signed(keys, other, &what);
                let text = what.finish(&signature).unwrap();
                let e = check(text.as_str());
                println!("{other:?} as a proof: {:?}", e.as_ref().err());
                assert!(e.is_err());
            }
        }
    }
}

#[test]
fn tokens_and_proofs_from_the_key_service() {
    let world = World::new(1);
    let names = [
        "genesis", "node", "rpc-ca", "https-ca", "tree", "peer", "server", "spare",
    ];
    world.sim().stock = names.map(found).into();
    let mut keys = world.start_with::<Composite>(true);
    settle(&mut keys);
    for purpose in &Purpose::ALL[1..] {
        keys.create(*purpose).unwrap();
        settle(&mut keys);
    }
    a_login(&mut keys);
    drop(keys);
    world.reboot();
    world.sim().stock = vec![found("root")];
    let mut keys = world.start_with::<Composite>(true);
    until(&mut keys, "serving", |k| k.phase() == Phase::Serving);
    a_login(&mut keys);
}
