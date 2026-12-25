// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What the library writes: tokens that say what was asked for, and none
//! that a checker would refuse (ADR 0099, rule 1).

mod common;

use aspis_object_id::{Class, ObjectId, Random, Uuid};
use aspis_token::{
    AccessSpec, Bind, Checker, Kind, Login, MAX_DATE, MAX_SCOPE_TEXT, Now, ProofSpec, Reason,
    Scopes, Thumbprint, Token, TokenId, Unsigned, WorkloadSpec, WriteError,
    testing::{self, nothing_forgotten},
};
use aspis_x509::Identity;
use common::*;

/// A small generator, so that each run makes the same tokens (SplitMix64).
struct Seeded(u64);

impl Seeded {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }

    fn octets<const N: usize>(&mut self) -> [u8; N] {
        std::array::from_fn(|_| self.next() as u8)
    }

    fn pick<T: Copy>(&mut self, all: &[T]) -> T {
        all[self.below(all.len() as u64) as usize]
    }

    fn id(&mut self, class: Class) -> ObjectId {
        ObjectId::from_parts(
            Uuid::v8_from_hash(&self.octets()),
            ObjectId::FIRST_MINTED + (self.next() >> 1),
            ObjectId::VERSION_1,
            class,
            Random::from_octets(self.octets()),
        )
    }

    fn domain(&mut self) -> String {
        let labels = 1 + self.below(7);
        let mut text = String::new();
        for _ in 0..labels {
            for _ in 0..1 + self.below(30) {
                text.push(self.pick(&['a', 'k', 'z', '0', '9']));
            }
            text.push('.');
        }
        text + "test"
    }

    fn scope(&mut self) -> String {
        let name = self.pick(&["aspis.directory", "org.example.shelf_2", "a._0b.c"]);
        let target = self.pick(&["*", "@discover", "lookup", "a_1"]);
        format!("{name}/{}/{target}", self.next() as u16)
    }
}

/// Seeded tokens of all three kinds: each check gives back what the writer
/// was given, and the text is the same when it is written again.
#[test]
fn what_is_written_is_read() {
    for seed in 0..300 {
        let mut s = Seeded(seed);
        let realm = domain(&s.domain());
        let keys = [TOKEN_KEY, PROGRAM_KEY, OTHER_PROGRAM_KEY, "root"];
        let token_key = s.below(4) as usize;
        let program_key = (token_key + 1 + s.below(3) as usize) % 4;
        let (token_key, program_key) = (public(keys[token_key]), public(keys[program_key]));
        let list: Vec<_> = (0..1 + s.below(64)).map(|_| s.scope()).collect();
        let scopes = Scopes::new(list.iter().map(String::as_str)).unwrap();
        // Short and long dates.
        let issued = s.next() >> (1 + s.below(62));
        let issued = issued.min(MAX_DATE - 3_600);
        let now = Now::new(issued, s.below(61));
        let access = AccessSpec {
            realm: &realm,
            person: s.id(Class::PRINCIPAL),
            program: s.id(Class::PRINCIPAL),
            key: Thumbprint::of(program_key),
            scopes: &scopes,
            login: Login::Passphrase,
            authenticated: s.below(issued + 1),
            issued,
            life: 1 + s.below(600),
            id: TokenId::from_random(s.octets()),
        };
        let write = || testing::sign(access.unsigned(token_key).unwrap()).unwrap();
        let access_text = write();
        assert_eq!(access_text, write(), "{seed}");
        assert_eq!(access_text.kind(), Kind::Access);

        let checker = testing::checker(realm.clone(), std::slice::from_ref(token_key)).unwrap();
        let token = checker.access_token(access_text.as_str().as_bytes(), now);
        let token = token.unwrap_or_else(|refused| panic!("{seed}: {refused}"));
        assert_eq!(*token.person(), access.person);
        assert_eq!(*token.program(), access.program);
        assert_eq!(*token.key(), access.key);
        assert_eq!(*token.id(), access.id);
        assert_eq!(token.authenticated(), access.authenticated);
        assert_eq!(token.end(), issued + access.life);
        let read: Vec<_> = token.scopes().iter().map(|s| s.to_string()).collect();
        assert_eq!(read, list);

        let identity = Identity::new(realm.clone(), access.program);
        let workload = WorkloadSpec {
            program: &identity,
            key: program_key,
            issued,
            life: 1 + s.below(3_600),
            id: TokenId::from_random(s.octets()),
        };
        let workload_text = testing::sign(workload.unsigned(token_key).unwrap()).unwrap();
        let program = checker.workload_token(workload_text.as_str().as_bytes(), now);
        let program = program.unwrap_or_else(|refused| panic!("{seed}: {refused}"));
        assert_eq!(*program.program(), identity);
        assert_eq!(*program.id(), workload.id);
        assert_eq!(program.end(), issued + workload.life);

        let interface = s.id(Class::INTERFACE);
        let object = s.id(Class::FILE);
        let bind = Bind::new(object, interface, s.next() as u16, s.next() as u16).unwrap();
        let with_person = s.below(2) == 0;
        let proof = ProofSpec {
            bind: &bind,
            workload_token: workload_text.hash(),
            access_token: with_person.then(|| access_text.hash()),
            issued,
            life: 1 + s.below(60),
            id: TokenId::from_random(s.octets()),
        };
        let text = testing::sign(proof.unsigned(program_key).unwrap()).unwrap();
        let text = text.into_string();
        let checked = checker.proof(
            text.as_bytes(),
            &program,
            with_person.then_some(&token),
            &bind,
            &nothing_forgotten(),
            now,
        );
        let checked = checked.unwrap_or_else(|refused| panic!("{seed}: {refused}"));
        assert_eq!(*checked.id(), proof.id);
    }
}

/// The longest token of each kind has just the length that is allowed, and
/// with one octet more it isn't read.
#[test]
fn the_longest_tokens_are_as_long_as_allowed() {
    let a63 = "a".repeat(63);
    let realm = domain(&format!("{a63}.{a63}.{a63}.{}.test", "b".repeat(52)));
    assert_eq!(realm.as_str().len(), 249);
    // 16 of 240 octets and one of 240, with 16 spaces.
    let list: Vec<_> = (10..27)
        .map(|i| format!("{}.{a63}.{a63}.{}.x{i}/1/*", "a".repeat(60), "d".repeat(43)))
        .collect();
    let scopes = Scopes::new(list.iter().map(String::as_str)).unwrap();
    assert_eq!(scopes.as_str().len(), MAX_SCOPE_TEXT);
    let issued = MAX_DATE - 3_600;
    let program = id(Class::PRINCIPAL, 2);
    let access = AccessSpec {
        realm: &realm,
        person: id(Class::PRINCIPAL, 1),
        program,
        key: Thumbprint::of(public(PROGRAM_KEY)),
        scopes: &scopes,
        login: Login::Passphrase,
        authenticated: issued,
        issued,
        life: 600,
        id: TokenId::from_random([1; 16]),
    };
    let access = testing::sign(access.unsigned(public(TOKEN_KEY)).unwrap()).unwrap();
    let workload = WorkloadSpec {
        program: &Identity::new(realm.clone(), program),
        key: public(PROGRAM_KEY),
        issued,
        life: 3_600,
        id: TokenId::from_random([2; 16]),
    };
    let workload = testing::sign(workload.unsigned(public(TOKEN_KEY)).unwrap()).unwrap();
    let bind = Bind::new(id(Class::FILE, 3), interface(1), u16::MAX, u16::MAX).unwrap();
    let proof = ProofSpec {
        bind: &bind,
        workload_token: workload.hash(),
        access_token: Some(access.hash()),
        issued,
        life: 60,
        id: TokenId::from_random([3; 16]),
    };
    let proof = testing::sign(proof.unsigned(public(PROGRAM_KEY)).unwrap()).unwrap();
    let checker = testing::checker(realm, &[public(TOKEN_KEY).clone()]).unwrap();
    for token in [&access, &workload, &proof] {
        assert_eq!(token.as_str().len(), token.kind().max_len());
    }
    let person = checker.access_token(access.as_str().as_bytes(), at(issued));
    let person = person.unwrap();
    let program = checker.workload_token(workload.as_str().as_bytes(), at(issued));
    let program = program.unwrap();
    let shown = proof.as_str().as_bytes();
    let checked = checker.proof(
        shown,
        &program,
        Some(&person),
        &bind,
        &nothing_forgotten(),
        at(issued),
    );
    assert_eq!(checked.unwrap().id().octets(), &[3; 16]);
    let longer = |token: &Token| format!("{}A", token.as_str()).into_bytes();
    let refusals = [
        checker.access_token(&longer(&access), at(issued)).err(),
        checker.workload_token(&longer(&workload), at(issued)).err(),
        checker
            .proof(
                &longer(&proof),
                &program,
                Some(&person),
                &bind,
                &nothing_forgotten(),
                at(issued),
            )
            .err(),
    ];
    for refusal in refusals {
        assert_eq!(refusal.unwrap().reason, Reason::TooLong);
    }
}

fn reason<T>(written: Result<T, WriteError>) -> Reason {
    match written.map(|_| ()) {
        Err(WriteError::Refused(reason)) => reason,
        other => panic!("{other:?}"),
    }
}

/// The writer refuses what a checker would, before anybody signs.
#[test]
fn nothing_is_written_that_would_be_refused() {
    let story = Story::default();
    let scopes = scopes();
    let signer = public(TOKEN_KEY);
    let good = AccessSpec {
        realm: &story.realm,
        person: story.person,
        program: story.program,
        key: Thumbprint::of(public(PROGRAM_KEY)),
        scopes: &scopes,
        login: Login::Passphrase,
        authenticated: NOW,
        issued: NOW,
        life: 600,
        id: TokenId::from_random([1; 16]),
    };
    let access = |change: fn(&mut AccessSpec<'_>)| {
        let mut spec = good;
        change(&mut spec);
        spec.unsigned(signer)
    };
    assert!(access(|_| {}).is_ok());
    assert_eq!(reason(access(|s| s.life = 601)), Reason::Dates);
    assert_eq!(reason(access(|s| s.life = 0)), Reason::Dates);
    assert_eq!(reason(access(|s| s.life = u64::MAX)), Reason::Dates);
    assert_eq!(reason(access(|s| s.authenticated = NOW + 1)), Reason::Dates);
    assert_eq!(reason(access(|s| s.person = s.program)), Reason::Subject);
    assert_eq!(
        reason(access(|s| s.person = id(Class::GROUP, 1))),
        Reason::Subject
    );
    assert_eq!(
        reason(access(|s| s.program = id(Class::NODE, 1))),
        Reason::Subject
    );
    // Past the last date.
    assert!(access(|s| (s.issued, s.life) = (MAX_DATE - 1, 1)).is_ok());
    assert_eq!(
        reason(access(|s| (s.issued, s.life) = (MAX_DATE, 1))),
        Reason::Form
    );
    assert_eq!(
        reason(access(|s| (s.issued, s.life) = (u64::MAX, 1))),
        Reason::Dates
    );

    let identity = Identity::new(story.realm.clone(), story.program);
    let group = Identity::new(story.realm.clone(), id(Class::GROUP, 1));
    let good = WorkloadSpec {
        program: &identity,
        key: public(PROGRAM_KEY),
        issued: NOW,
        life: 3_600,
        id: TokenId::from_random([1; 16]),
    };
    assert!(good.unsigned(signer).is_ok());
    let long = WorkloadSpec {
        life: 3_601,
        ..good
    };
    assert_eq!(reason(long.unsigned(signer)), Reason::Dates);
    let group = WorkloadSpec {
        program: &group,
        ..good
    };
    assert_eq!(reason(group.unsigned(signer)), Reason::Subject);
    // The realm's own key.
    assert_eq!(reason(good.unsigned(public(PROGRAM_KEY))), Reason::KeyReuse);

    let token = testing::sign(good.unsigned(signer).unwrap()).unwrap();
    let good = ProofSpec {
        bind: &story.bind,
        workload_token: token.hash(),
        access_token: None,
        issued: NOW,
        life: 60,
        id: TokenId::from_random([1; 16]),
    };
    assert!(good.unsigned(public(PROGRAM_KEY)).is_ok());
    for life in [0, 61, u64::MAX] {
        let spec = ProofSpec { life, ..good };
        assert_eq!(reason(spec.unsigned(public(PROGRAM_KEY))), Reason::Dates);
    }
}

#[test]
fn scopes_are_action_strings() {
    let new = |list: &[&str]| Scopes::new(list.iter().copied());
    assert!(new(&["a.b/1/c"]).is_ok());
    // Their order stays, and a repeated one does no harm.
    let kept = new(&["b.b/1/c", "a.b/1/*", "b.b/1/c"]).unwrap();
    assert_eq!(kept.as_str(), "b.b/1/c a.b/1/* b.b/1/c");
    assert_eq!(kept.iter().count(), 3);
    let many = |n| Scopes::new(std::iter::repeat_n("a.b/1/c", n));
    assert!(many(64).is_ok());
    for refused in [
        many(65),
        many(usize::MAX),
        new(&[]),
        new(&[""]),
        new(&["a.b/1/c", ""]),
        new(&["", "a.b/1/c"]),
        new(&["*"]),
        new(&["openid"]),
        new(&["a.b/1/c a.b/2/c "]),
        // One that would be two: nobody asked for the second.
        new(&["a.b/1/c a.b/2/c"]),
        new(&["a.b/1/c", "a.b/1/c x.y/1/*"]),
        new(&["a.b/1/c\"}"]),
        new(&["a.b/1/\u{e9}"]),
        new(&[&"a".repeat(5_000)]),
    ] {
        assert_eq!(refused, Err(WriteError::Scopes));
    }
}

/// `finish` takes the signature of the key that was named, over this token,
/// and no other.
#[test]
fn finish_verifies() {
    let story = Story::default();
    let (key, wrong) = (private(TOKEN_KEY), private(PROGRAM_KEY));
    let random = [5; aspis_crypto::composite::RANDOMNESS_LEN];
    let sign = |key: &aspis_crypto::composite::CompositeSigningKey, unsigned: &Unsigned| {
        key.sign_prehashed(&unsigned.prehash(), b"", &random)
            .unwrap()
    };
    let good = sign(&key, &story.access());
    let token = story.access().finish(&good).unwrap();
    let checker = Checker::new(story.realm.clone(), &[key.verifying_key().clone()]).unwrap();
    assert!(
        checker
            .access_token(token.as_str().as_bytes(), at(NOW))
            .is_ok()
    );
    assert_eq!(story.access().signer(), key.verifying_key());
    let other = sign(&wrong, &story.access());
    assert_eq!(reason(story.access().finish(&other)), Reason::Signature);
    let other = sign(&key, &story.workload());
    assert_eq!(reason(story.access().finish(&other)), Reason::Signature);
}
