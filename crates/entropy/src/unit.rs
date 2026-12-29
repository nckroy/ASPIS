// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Tests of what only the crate can reach: NIST's known answers for the
//! generator that the service uses, and a generator that has answered 2^48
//! requests.

use crate::{
    generator::{ENTROPY, Generator, Spent},
    limits::REQUESTS,
    model::World,
    service::{Entropy, Refusal, Signal, Waits},
    source::Kind,
};

#[path = "../../crypto/tests/common/mod.rs"]
mod common;

/// NIST's ACVP vectors for HMAC_DRBG with SHA-512, through the generator
/// that all of the service's output comes from.
#[test]
fn the_generator_gives_nists_known_answers() {
    let v = common::vectors(include_str!(
        "../../crypto/tests/data/acvp/hmac-drbg-sha2-512.json"
    ));
    let g = &v.get("testGroups").as_array()[0];
    let length = usize::try_from(g.get("returnedBitsLen").as_u64()).unwrap() / 8;
    let tests = g.get("tests").as_array();
    assert_eq!(tests.len(), 15);
    for t in tests {
        let field = |name| common::field(t, name);
        let mut g = Generator::from_parts(
            &field("entropyInput"),
            &field("nonce"),
            &field("persoString"),
        );
        let mut out = vec![0; length];
        for step in t.get("otherInput").as_array() {
            let additional = common::field(step, "additionalInput");
            match step.get("intendedUse").as_str() {
                "reSeed" => g.reseed(&common::field(step, "entropyInput"), &additional),
                _ => g.generate(&mut out, &additional).unwrap(),
            }
        }
        assert_eq!(out, field("returnedBits"));
    }
}

/// A digest's first 48 octets are the entropy, and the rest the nonce.
#[test]
fn a_generator_from_a_digest() {
    let digest: [u8; 64] = core::array::from_fn(|i| i as u8);
    let (mut a, mut b) = ([0; 32], [0; 32]);
    let mut g = Generator::new(&digest, b"x");
    g.generate(&mut a, &[]).unwrap();
    let mut g = Generator::from_parts(&digest[..ENTROPY], &digest[ENTROPY..], b"x");
    g.generate(&mut b, &[]).unwrap();
    assert_eq!(a, b);
    g.requests = REQUESTS;
    assert_eq!(g.generate(&mut a, &[]), Err(Spent));
    g.reseed(&digest, &[]);
    assert_eq!(g.generate(&mut a, &[]), Ok(()));
}

fn fresh(from: &mut u64, octets: usize) -> Vec<u8> {
    (0..octets / 8)
        .flat_map(|_| {
            *from += 1;
            aspis_crypto::hash::sha512(&from.to_be_bytes())[..8].to_vec()
        })
        .collect()
}

/// Each source's tests keep its last words and its first ones, which are raw
/// samples. A shutdown's `stop` leaves none of them, whatever the source had
/// given: whole words, a part of one, or enough to pass its start-up test.
#[test]
fn a_stop_leaves_nothing_of_any_sample() {
    let tested = [Kind::VirtioRng, Kind::Pi4Rng, Kind::Rndrrs, Kind::Jitter];
    for octets in [3, 8, 61, 512] {
        let mut world = World::default();
        let mut s = Entropy::new(Some(&[7; 32]), &mut world);
        let mut from = 0;
        assert!(s.holds_nothing().iter().flatten().all(|nothing| *nothing));
        for kind in tested {
            let mut samples = fresh(&mut from, 512);
            samples.truncate(octets);
            s.submit(kind, 1, &samples, 1_000, &mut world).unwrap();
        }
        let held = |s: &Entropy| s.holds_nothing().into_iter().flatten().collect::<Vec<_>>();
        assert_eq!(held(&s), [false; 4], "{octets} octets");
        s.stop();
        assert_eq!(held(&s), [true; 4], "{octets} octets");
    }
}

/// One seed answers 2^48 requests. Then there is no output until a reseed,
/// and `reseeded` says when.
#[test]
fn a_spent_generator_waits_for_a_reseed() {
    let mut world = World::default();
    let mut s = Entropy::new(None, &mut world);
    let mut from = 0;
    for _ in 0..3 {
        s.submit(Kind::Rndrrs, 1, &fresh(&mut from, 512), 1_000, &mut world)
            .unwrap();
    }
    let mut out = [0; 8];
    s.has_answered(REQUESTS - 1);
    assert_eq!(s.generate(0, &mut out, 1_000, &mut world), Ok(()));
    world.signals.clear();
    let refused = Err(Refusal::NotYet(Waits::Reseed));
    assert_eq!(s.generate(0, &mut out, 1_000, &mut world), refused);
    assert_eq!(s.generate_pr(0, &mut out, 1_000, &mut world), refused);
    assert_eq!(s.status(1_000, &mut world).waits_for, Some(Waits::Reseed));
    // It isn't a restore: the source needs no new start-up test, and the
    // generation is the same until the reseed.
    let samples = fresh(&mut from, 256);
    assert_eq!(world.signals, [Signal::Demand(Kind::Rndrrs)]);
    s.submit(Kind::Rndrrs, 1, &samples, 1_000, &mut world)
        .unwrap();
    assert_eq!(
        world.signals[1..],
        [Signal::Generation(2), Signal::Reseeded]
    );
    assert_eq!(s.generate(0, &mut out, 1_000, &mut world), Ok(()));
}
