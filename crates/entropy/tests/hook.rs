// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The seed hook of test builds: a client's octets replay, however the
//! clients' calls interleave (ADR 0076, rule 13).

mod common;

use aspis_entropy::{Entropy, Kind, Refusal, Refused, Signal, Waits, model::World};
use common::{Bench, Rng, each};

fn hooked(seed: &[u8]) -> Bench {
    let mut b = Bench::new();
    b.service = Entropy::with_hook(seed, &mut b.world).unwrap();
    b
}

/// A client's requests: `generate` of several lengths, two with physical
/// entropy, and a child's seed.
const REQUESTS: usize = 12;

fn request(b: &mut Bench, client: u32, i: usize) -> Vec<u8> {
    let mut octets = vec![0; [1, 16, 64, 100, 512][i % 5]];
    let (service, world, now) = (&mut b.service, &mut b.world, b.now);
    match i {
        4 | 9 => service
            .generate_pr(client, &mut octets, now, world)
            .unwrap(),
        7 => return service.child(client, now, world).unwrap().0.to_vec(),
        _ => service.generate(client, &mut octets, now, world).unwrap(),
    }
    octets
}

/// 100 ways to interleave two clients, with ticks and sources between: each
/// client draws the same octets every time.
#[test]
fn a_clients_octets_dont_depend_on_the_others() {
    let seed = [0x42; 32];
    let alone = |client: u32| -> Vec<Vec<u8>> {
        let mut b = hooked(&seed);
        (0..REQUESTS).map(|i| request(&mut b, client, i)).collect()
    };
    let want = [alone(3), alone(8)];
    assert_ne!(want[0], want[1]);
    each(100, |rng: &mut Rng| {
        let mut b = hooked(&seed);
        let mut made = [0; 2];
        while made != [REQUESTS; 2] {
            let who = rng.below(4) as usize;
            if who > 1 {
                b.now += rng.below(200_000);
                let kind = [Kind::Jitter, Kind::VirtioRng, Kind::PersistedSeed];
                let _ = b.fresh(kind[rng.below(3) as usize], 64);
                continue;
            }
            if made[who] < REQUESTS {
                let got = request(&mut b, [3, 8][who], made[who]);
                assert_eq!(got, want[who][made[who]]);
                made[who] += 1;
            }
        }
    });
    // Another seed gives others.
    let mut b = hooked(&[0x43; 32]);
    assert_ne!(request(&mut b, 3, 4), want[0][4]);
}

/// A client whose budget ends in a request sends it again, and the service
/// may have answered it already. It gets the same octets, and so do the
/// requests after it, however often that happens.
#[test]
fn a_request_that_comes_again_gets_the_same_octets() {
    let id = |i: usize| [i as u8; 16];
    let once = |b: &mut Bench, i: usize| {
        b.service.begin(3, id(i));
        request(b, 3, i)
    };
    let mut b = hooked(&[0x42; 32]);
    let want: Vec<_> = (0..REQUESTS).map(|i| once(&mut b, i)).collect();
    each(100, |rng: &mut Rng| {
        let mut b = hooked(&[0x42; 32]);
        for (i, want) in want.iter().enumerate() {
            for _ in 0..=rng.below(4) {
                assert_eq!(once(&mut b, i), *want, "request {i}");
                // Another client's have the same ID, and are its own.
                b.service.begin(8, id(i));
                assert_ne!(request(&mut b, 8, i), *want);
            }
        }
    });
    // Nor does saying which it is change what a client gets.
    let mut b = hooked(&[0x42; 32]);
    assert_eq!(request(&mut b, 3, 0), want[0]);
}

/// A manifest may have 16 grants on the service. The two sources inside the
/// service have none, and their requests take none of the 16 places.
#[test]
fn sixteen_clients_and_the_services_own_sources() {
    let mut b = hooked(&[0x42; 32]);
    let own = [Kind::Rndrrs, Kind::Jitter];
    for round in 0..3 {
        for kind in own {
            b.service.begin(kind as u32, [round; 16]);
            let _ = b.fresh(kind, 512);
        }
        // Grants' numbers are above 256.
        for client in 257..257 + 16 {
            b.service.begin(client, [round; 16]);
            request(&mut b, client, 0);
        }
    }
}

/// The gate is open at once. Sources that earn credit aren't wanted, and the
/// others get their usual answers. What they give is dropped.
#[test]
fn the_gate_is_open_and_nothing_is_mixed_in() {
    let mut b = hooked(&[1; 64]);
    assert_eq!(b.signals(), [Signal::Generation(1), Signal::Gate]);
    let s = b.status();
    assert!(s.open && s.waits_for.is_none());
    b.now += 1_000_000;
    let not_wanted = Err(Refused::NotWanted);
    assert_eq!(b.fresh(Kind::VirtioRng, 512), not_wanted);
    assert_eq!(b.fresh(Kind::Rndrrs, 512), not_wanted);
    assert_eq!(b.fresh(Kind::Jitter, 512), Ok(false));
    assert_eq!(b.fresh(Kind::Operator, 512), Ok(false));
    assert_eq!(b.fresh(Kind::PersistedSeed, 64), Ok(false));
    assert_eq!(b.fresh(Kind::PersistedSeed, 64), not_wanted);
    assert_eq!(b.fresh(Kind::Pi4Rng, 64), Err(Refused::Stopped));
    assert_eq!(b.signals(), []);
    assert_eq!(b.draw(), hooked(&[1; 64]).draw());
}

/// A restore reseeds without a pause, and replays.
#[test]
fn a_restore_doesnt_pause() {
    let run = |restores: u64| {
        let mut b = hooked(&[1; 64]);
        b.draw().unwrap();
        b.signals();
        b.world.restores += restores;
        let octets = b.draw().unwrap();
        (octets, b.signals(), b.status().resumes)
    };
    assert_eq!(run(1), run(1));
    assert_ne!(run(1).0, run(0).0);
    assert_eq!(run(1).1, [Signal::Generation(2), Signal::Reseeded]);
    assert_eq!(run(1).2, 1);
}

/// A stop ends the hook too: its gate was open from the start, and closes.
#[test]
fn a_stop_ends_the_hook() {
    let mut b = hooked(&[1; 64]);
    b.draw().unwrap();
    b.signals();
    b.service.stop();
    assert!(!b.status().open);
    b.service.begin(3, [1; 16]);
    let gate = Err(Refusal::NotYet(Waits::Gate));
    assert_eq!((b.draw(), b.draw_pr()), (gate, gate));
    assert_eq!(b.fresh(Kind::Jitter, 512), Err(Refused::Stopped));
    b.world.restores += 1;
    assert_eq!(b.draw(), gate);
    assert_eq!(b.signals(), [Signal::Generation(2)]);
}

/// 32 to 64 octets are a seed.
#[test]
fn a_seed_has_32_to_64_octets() {
    for (length, good) in [(0, false), (31, false), (32, true), (64, true), (65, false)] {
        let service = Entropy::with_hook(&vec![1; length], &mut World::default());
        assert_eq!(service.is_some(), good, "{length}");
    }
}
