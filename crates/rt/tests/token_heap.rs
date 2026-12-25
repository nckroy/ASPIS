// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! How much heap `aspis-token` needs to check a token, with the real
//! algorithm (ADR 0099, rule 9). It is here because an allocator takes
//! `unsafe` code, which that crate forbids.
//!
//! The tokens are the longest that there are, but for the realm's name. A
//! longer text is refused before anything is allocated.

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;

use aspis_crypto::composite::{CompositeSigningKey, CompositeVerifyingKey, RANDOMNESS_LEN};
use aspis_object_id::{Class, ObjectId, Random, Uuid};
use aspis_token::{
    AccessSpec, Bind, Checker, Forgotten, Kind, Login, Now, ProofSpec, Scopes, Thumbprint, Token,
    TokenId, Unsigned, WorkloadSpec,
};
use aspis_x509::{Identity, RealmDomain};

/// aspis-crypto's test reader: hex, base64 and the JSON vector files.
#[path = "../../crypto/tests/common/mod.rs"]
mod vectors;

/// The most octets at once for one check, what a checked token keeps
/// included. RSA's numbers and ML-DSA's matrix are most of it.
const MOST: usize = 64 << 10;
/// The most octets for a text that no token has.
const MOST_FOR_REFUSED: usize = 16 << 10;
/// The most octets that a checked access token keeps, and a checked WIT,
/// which has a decoded key.
const KEPT: [usize; 2] = [5 << 10, 48 << 10];

thread_local! {
    static LIVE: Cell<isize> = const { Cell::new(0) };
    static MOST_LIVE: Cell<isize> = const { Cell::new(0) };
}

/// The system's allocator, which counts what each thread has.
struct Counted;

fn change(by: isize) {
    let live = LIVE.get() + by;
    LIVE.set(live);
    MOST_LIVE.set(MOST_LIVE.get().max(live));
}

// SAFETY: every call goes to the system's allocator.
unsafe impl GlobalAlloc for Counted {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        change(layout.size() as isize);
        // SAFETY: the caller's promise, passed on, here and below.
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, block: *mut u8, layout: Layout) {
        change(-(layout.size() as isize));
        // SAFETY: as above.
        unsafe { System.dealloc(block, layout) }
    }
}

#[global_allocator]
static HEAP: Counted = Counted;

/// What `work` gives, the most octets that it had at once, and those that
/// its result keeps.
fn heap<T>(work: impl FnOnce() -> T) -> (T, usize, usize) {
    let before = LIVE.get();
    MOST_LIVE.set(before);
    let result = work();
    let octets = |live: isize| usize::try_from(live - before).unwrap();
    (result, octets(MOST_LIVE.get()), octets(LIVE.get()))
}

fn key(name: &str) -> CompositeSigningKey {
    let file = vectors::vectors(include_str!("../../x509/tests/data/keys.json"));
    let keys = file.get("keys").as_array();
    let key = keys.iter().find(|k| k.get("name").as_str() == name);
    let octets = |field| vectors::hex(key.unwrap().get(field).as_str());
    let public = CompositeVerifyingKey::from_bytes(&octets("public")).unwrap();
    CompositeSigningKey::from_bytes(&octets("private"), &public).unwrap()
}

fn sign(unsigned: Unsigned, key: &CompositeSigningKey) -> Token {
    let random = [7; RANDOMNESS_LEN];
    let signature = key.sign_prehashed(&unsigned.prehash(), b"", &random);
    unsigned.finish(&signature.unwrap()).unwrap()
}

#[test]
fn a_check_has_a_bounded_heap() {
    let id = |class, number| {
        ObjectId::from_parts(
            Uuid::v8_from_hash(&[0x5a; Uuid::LEN]),
            ObjectId::FIRST_MINTED + number,
            ObjectId::VERSION_1,
            class,
            Random::from_octets([1; 5]),
        )
    };
    let (token_key, program_key) = (key("spare"), key("workload"));
    let realm = RealmDomain::parse("realm.test").unwrap();
    let (person, program) = (id(Class::PRINCIPAL, 1), id(Class::PRINCIPAL, 2));
    // 64 scopes in 4,095 octets.
    let list: Vec<_> = (100..164)
        .map(|i| format!("{}.x{i}/1/*", "a".repeat(54)))
        .collect();
    let scopes = Scopes::new(list.iter().map(String::as_str)).unwrap();
    assert_eq!(scopes.as_str().len(), 4_095);
    let issued = 1_797_940_800;
    let now = Now::new(issued, 0);
    let access = AccessSpec {
        realm: &realm,
        person,
        program,
        key: Thumbprint::of(program_key.verifying_key()),
        scopes: &scopes,
        login: Login::Passphrase,
        authenticated: issued,
        issued,
        life: 600,
        id: TokenId::from_random([1; 16]),
    };
    let access = sign(
        access.unsigned(token_key.verifying_key()).unwrap(),
        &token_key,
    );
    let workload = WorkloadSpec {
        program: &Identity::new(realm.clone(), program),
        key: program_key.verifying_key(),
        issued,
        life: 3_600,
        id: TokenId::from_random([2; 16]),
    };
    let workload = workload.unsigned(token_key.verifying_key()).unwrap();
    let workload = sign(workload, &token_key);
    let bind = Bind::new(id(Class::FILE, 3), id(Class::INTERFACE, 4), 1, 0).unwrap();
    let proof = ProofSpec {
        bind: &bind,
        workload_token: workload.hash(),
        access_token: Some(access.hash()),
        issued,
        life: 60,
        id: TokenId::from_random([3; 16]),
    };
    let proof = proof.unsigned(program_key.verifying_key()).unwrap();
    let proof = sign(proof, &program_key);

    // A manager that started long before.
    let forgotten = Forgotten::at_start(Now::new(issued - 1_000, 0).unwrap());
    let checker = Checker::new(realm, &[token_key.verifying_key().clone()]).unwrap();
    let text = access.as_str().as_bytes();
    let (person, first, kept_access) = heap(|| checker.access_token(text, now));
    let text = workload.as_str().as_bytes();
    let (program, second, kept_workload) = heap(|| checker.workload_token(text, now));
    let (person, program) = (person.unwrap(), program.unwrap());
    let text = proof.as_str().as_bytes();
    let (checked, third, kept) =
        heap(|| checker.proof(text, &program, Some(&person), &bind, &forgotten, now));
    assert!(checked.is_ok());
    eprintln!("heap: {first}, {second}, {third}; kept: {kept_access}, {kept_workload}, {kept}");
    assert!(first.max(second).max(third) <= MOST);
    assert!(kept_access <= KEPT[0] && kept_workload <= KEPT[1]);
    assert_eq!(kept, 0);

    // Texts that are no tokens: as long as allowed, and longer.
    for kind in [Kind::Access, Kind::Workload, Kind::Proof] {
        for (piece, len) in [("A", 1), ("e30.", 4), (".", 1)] {
            let text = piece.repeat(kind.max_len() / len);
            let long = piece.repeat(1 << 20);
            for (text, bound) in [(text, MOST_FOR_REFUSED), (long, 0)] {
                let text = text.as_bytes();
                let (refused, most, kept) = heap(|| match kind {
                    Kind::Access => checker.access_token(text, now).is_err(),
                    Kind::Workload => checker.workload_token(text, now).is_err(),
                    Kind::Proof => checker
                        .proof(text, &program, Some(&person), &bind, &forgotten, now)
                        .is_err(),
                });
                assert!(refused);
                assert!(most <= bound, "{kind:?}: {most} over {bound}");
                assert_eq!(kept, 0);
            }
        }
    }
}
