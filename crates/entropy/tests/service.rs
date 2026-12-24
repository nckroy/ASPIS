// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The gate, credit, alarms, demand, reseeds and physical entropy (ADR 0076,
//! rules 2 to 7 and 11).

mod common;

use aspis_crypto::{drbg::HmacDrbg, hash::sha512};
use aspis_entropy::{
    Kind, Refusal, Refused, Signal, State, Waits,
    pool::{CARRY, FIRST, Input, NEXT, Pool},
    model::World,
    service::{PERSONALIZATION, RESEED, interval},
    source::USED,
};
use common::{Bench, Rng};

const GATE: Refusal = Refusal::NotYet(Waits::Gate);
const PHYSICAL: Refusal = Refusal::NotYet(Waits::Physical);

/// The gate opens with the 384th credited bit, and not before; and the start-
/// up test's 1,024 octets earn none.
#[test]
fn the_gate_opens_at_384_credited_bits() {
    for kind in [Kind::VirtioRng, Kind::Rndrrs] {
        let mut b = Bench::new();
        assert_eq!(b.fresh(kind, 1023), Ok(true));
        assert_eq!(b.source(kind).state, State::Starting);
        assert_eq!(b.fresh(kind, 1), Ok(true));
        assert_eq!(b.source(kind).state, State::Healthy);
        assert_eq!(b.status().credit, 0);
        assert_eq!(b.fresh(kind, 383), Ok(true));
        assert_eq!((b.status().credit, b.status().physical), (383, 383));
        assert_eq!(b.draw(), Err(GATE));
        assert_eq!(b.draw_pr(), Err(GATE));
        assert_eq!(b.status().waits_for, Some(Waits::Gate));
        assert_eq!(b.signals(), []);
        assert_eq!(b.fresh(kind, 1), Ok(false));
        assert_eq!(b.signals(), [Signal::Generation(1), Signal::Gate]);
        let s = b.status();
        assert_eq!((s.open, s.waits_for, s.credit), (true, None, 0));
        assert!(b.draw().is_ok());
    }
}

/// Two sources' bits add up.
#[test]
fn credit_adds_up() {
    let mut b = Bench::new();
    for kind in [Kind::VirtioRng, Kind::Rndrrs] {
        b.fresh(kind, 1024).unwrap();
        b.fresh(kind, 191).unwrap();
    }
    assert_eq!(b.status().credit, 382);
    assert_eq!(b.draw(), Err(GATE));
    b.fresh(Kind::Rndrrs, 2).unwrap();
    assert!(b.draw().is_ok());
}

/// What isn't credited never opens the gate, however much of it there is:
/// jitter, a persisted seed, an operator's octets and the firmware's seed.
/// The Pi 4's generator is refused until C63.
#[test]
fn only_hardware_sources_earn() {
    let mut b = Bench::new();
    for _ in 0..100 {
        assert_eq!(b.fresh(Kind::Jitter, 512), Ok(false));
        assert_eq!(b.fresh(Kind::Operator, 512), Ok(false));
    }
    assert_eq!(b.fresh(Kind::PersistedSeed, 64), Ok(false));
    assert_eq!(b.fresh(Kind::Pi4Rng, 512), Err(Refused::Stopped));
    let s = b.status();
    assert_eq!((s.credit, s.physical, s.open), (0, 0, false));
    assert_eq!(b.source(Kind::Jitter).state, State::Healthy);
    assert_eq!(b.source(Kind::Operator).state, State::Untested);
    assert_eq!(b.source(Kind::PersistedSeed).state, State::Untested);
    assert_eq!(b.draw(), Err(GATE));
}

/// A length of 0, or over 512, is refused before the gate is looked at.
#[test]
fn a_bad_length_is_refused_first() {
    for mut b in [Bench::new(), Bench::open()] {
        let open = b.status().open;
        let Bench {
            service,
            world,
            now,
            ..
        } = &mut b;
        for (length, bad) in [(0, true), (1, false), (512, false), (513, true)] {
            let mut octets = vec![0; length];
            let want = match (bad, open) {
                (true, _) => Err(Refusal::BadLength),
                (false, false) => Err(GATE),
                (false, true) => Ok(()),
            };
            assert_eq!(service.generate(0, &mut octets, *now, world), want);
            if want.is_err() {
                assert_eq!(octets, vec![0; length]);
                assert_eq!(service.generate_pr(0, &mut octets, *now, world), want);
            }
        }
    }
}

/// The octets of the pool's hash for one input.
fn input(tag: u8, octets: &[u8]) -> Vec<u8> {
    [&[tag], &(octets.len() as u64).to_be_bytes()[..], octets].concat()
}

/// What a pool with this digest leaves to the next.
fn carried(digest: &[u8; 64]) -> [u8; 64] {
    sha512(&[CARRY, digest].concat())
}

/// Every octet of output follows from what went in, by SP 800-90A's
/// HMAC_DRBG over SHA-512 digests of framed inputs. This works it out by
/// hand, with none of the service's code: a first seed, a persisted seed as
/// additional input, a timed reseed, and one with physical entropy.
#[test]
fn the_output_is_what_the_inputs_make() {
    let mut device = Rng::new(21);
    let mut b = Bench::new();
    b.service = aspis_entropy::Entropy::new(Some(b"firmware"), &mut b.world);
    let mut hashed = [FIRST, &input(0x80, b"firmware")].concat();
    for n in [512, 512, 100, 284] {
        let samples = device.octets(n);
        b.give(Kind::Rndrrs, 1, &samples).unwrap();
        hashed.extend(input(5, &samples));
    }
    let digest = sha512(&hashed);
    let mut drbg = HmacDrbg::new(&digest[..48], &digest[48..], PERSONALIZATION).unwrap();
    let mut want = [0; 32];
    drbg.generate(&mut want, &[]).unwrap();
    assert_eq!(b.draw(), Ok(want));

    let seed = device.octets(64);
    b.give(Kind::PersistedSeed, 2, &seed).unwrap();
    drbg.generate(&mut [], &seed).unwrap();
    drbg.generate(&mut want, &[]).unwrap();
    assert_eq!(b.draw(), Ok(want));

    b.now += interval(b.now);
    let samples = device.octets(256);
    b.give(Kind::Rndrrs, 1, &samples).unwrap();
    let hashed = [NEXT, &carried(&digest), &input(5, &samples)].concat();
    let digest = sha512(&hashed);
    drbg.reseed(&digest, RESEED).unwrap();
    let (seed, generation) = b.service.child(0, b.now, &mut b.world).unwrap();
    let mut want = [0; 48];
    drbg.generate(&mut want, &[]).unwrap();
    assert_eq!((*seed, generation), (want, 2));

    assert_eq!(b.draw_pr(), Err(PHYSICAL));
    let samples = device.octets(300);
    b.give(Kind::Rndrrs, 1, &samples).unwrap();
    let hashed = [NEXT, &carried(&digest), &input(5, &samples)].concat();
    drbg.reseed(&sha512(&hashed), RESEED).unwrap();
    let mut want = [0; 32];
    drbg.generate(&mut want, &[]).unwrap();
    assert_eq!(b.draw_pr(), Ok(want));
}

/// The digest makes the generator, so the pool after it must not hold it: its
/// hash would keep it as it is until more input came. It holds a one-way
/// value of it, and so nothing that went in is lost.
#[test]
fn a_pool_never_holds_the_digest_that_it_gave() {
    let mut pool = Pool::new();
    pool.absorb(Input::Firmware, b"firmware");
    let first = pool.take();
    assert_eq!(*first, sha512(&[FIRST, &input(0x80, b"firmware")].concat()));
    let second = pool.take();
    assert_ne!(*second, sha512(&[NEXT, &first[..]].concat()));
    assert_eq!(*second, sha512(&[NEXT, &carried(&first)].concat()));
}

/// Only physical sources' bits count as physical. No source earns any
/// without being one, until C63 credits jitter, so the pool is asked itself.
#[test]
fn credit_that_isnt_physical_counts_only_in_the_total() {
    let mut pool = Pool::new();
    let row = |kind: Kind| kind.row().unwrap();
    pool.earn(row(Kind::Jitter), 300);
    assert_eq!((pool.total(), pool.physical()), (300, 0));
    pool.earn(row(Kind::VirtioRng), 100);
    assert_eq!((pool.total(), pool.physical()), (400, 100));
    pool.earn(row(Kind::Rndrrs), 60);
    assert_eq!((pool.total(), pool.physical()), (460, 160));
    pool.forfeit(row(Kind::Jitter));
    assert_eq!((pool.total(), pool.physical()), (160, 160));
}

/// An alarm takes back what the source earned, puts it back to its start-up
/// test, and leaves what others earned.
#[test]
fn an_alarm_takes_the_sources_credit() {
    let mut b = Bench::new();
    for kind in [Kind::VirtioRng, Kind::Rndrrs] {
        b.fresh(kind, 1024).unwrap();
        b.fresh(kind, 150).unwrap();
    }
    assert_eq!(b.status().credit, 300);
    // 200 good octets, and then the source sticks: none of them count.
    let mut samples = b.device.octets(200);
    samples.extend([0x11; 41]);
    assert_eq!(b.give(Kind::VirtioRng, 1, &samples), Ok(true));
    let s = b.source(Kind::VirtioRng);
    assert_eq!((s.state, s.alarms, s.credit), (State::Starting, 1, 0));
    assert_eq!(b.source(Kind::Rndrrs).credit, 150);
    assert_eq!(b.status().credit, 150);
    // It earns nothing until 1,024 octets more were fine.
    b.fresh(Kind::VirtioRng, 1000).unwrap();
    b.fresh(Kind::VirtioRng, 24).unwrap();
    assert_eq!(b.status().credit, 150);
    assert_eq!(b.draw(), Err(GATE));
    b.fresh(Kind::VirtioRng, 234).unwrap();
    assert!(b.draw().is_ok());
}

/// The third alarm of a boot stops a source for good, on any session. Then
/// nobody waits for it.
#[test]
fn the_third_alarm_stops_a_source() {
    let mut b = Bench::new();
    b.fresh(Kind::VirtioRng, 512).unwrap();
    for (alarms, more) in [(1, true), (2, true), (3, false)] {
        assert_eq!(b.give(Kind::VirtioRng, 1, &[alarms; 41]), Ok(more));
        assert_eq!(b.source(Kind::VirtioRng).alarms, alarms.into());
        if more {
            assert_eq!(b.fresh(Kind::VirtioRng, 512), Ok(true));
        }
    }
    assert_eq!(b.source(Kind::VirtioRng).state, State::Stopped);
    for session in [1, 2] {
        let samples = b.device.octets(512);
        assert_eq!(
            b.give(Kind::VirtioRng, session, &samples),
            Err(Refused::Stopped)
        );
    }
    assert_eq!(b.signals(), []);
    // Another source still opens the gate.
    for _ in 0..3 {
        b.fresh(Kind::Rndrrs, 512).unwrap();
    }
    assert!(b.draw().is_ok());
    // Jitter can stop too.
    for _ in 0..3 {
        b.give(Kind::Jitter, 1, &[0; 161]).unwrap();
    }
    assert_eq!(b.fresh(Kind::Jitter, 8), Err(Refused::Stopped));
}

/// A new session is a new start-up test, and the alarms still count. Two
/// sessions that take turns never earn anything.
#[test]
fn a_new_session_starts_a_source_again() {
    let mut b = Bench::new();
    b.give(Kind::VirtioRng, 1, &[7; 41]).unwrap();
    b.fresh(Kind::VirtioRng, 1024).unwrap();
    b.fresh(Kind::VirtioRng, 100).unwrap();
    let samples = b.device.octets(100);
    b.give(Kind::VirtioRng, 2, &samples).unwrap();
    let s = b.source(Kind::VirtioRng);
    // What it earned on the last one stays.
    assert_eq!((s.state, s.alarms, s.credit), (State::Starting, 1, 100));
    for turn in 0..40 {
        let samples = b.device.octets(512);
        b.give(Kind::VirtioRng, turn % 2, &samples).unwrap();
    }
    assert_eq!(b.source(Kind::VirtioRng).credit, 100);
    assert_eq!(b.draw(), Err(GATE));
}

/// A source whose stream starts over on a new session is stopped at once.
#[test]
fn a_stream_that_starts_over_stops_its_source() {
    let mut b = Bench::new();
    let stream = Rng::new(77).octets(4096);
    for part in stream.chunks(512).take(3) {
        b.give(Kind::VirtioRng, 1, part).unwrap();
    }
    assert!(b.status().open);
    assert_eq!(b.give(Kind::VirtioRng, 2, &stream[..512]), Ok(false));
    let s = b.source(Kind::VirtioRng);
    assert_eq!((s.state, s.alarms), (State::Stopped, 1));
    assert_eq!(
        b.give(Kind::VirtioRng, 2, &stream[512..1024]),
        Err(Refused::Stopped)
    );
}

/// The order of a submission: what is due is noticed even by one that isn't
/// taken; a stopped source is told so before it is told that nothing is
/// wanted; and what earns nothing is always taken, but for a second
/// persisted seed on a session.
#[test]
fn the_order_of_a_submission() {
    let mut b = Bench::open();
    assert_eq!(b.fresh(Kind::VirtioRng, 512), Err(Refused::NotWanted));
    // It isn't even tested.
    assert_eq!(
        b.give(Kind::VirtioRng, 1, &[0; 512]),
        Err(Refused::NotWanted)
    );
    assert_eq!(b.source(Kind::VirtioRng).alarms, 0);
    assert_eq!(b.fresh(Kind::Jitter, 512), Ok(false));
    assert_eq!(b.fresh(Kind::Operator, 5), Ok(false));
    assert_eq!(b.fresh(Kind::PersistedSeed, 64), Ok(false));
    assert_eq!(b.fresh(Kind::PersistedSeed, 64), Err(Refused::NotWanted));
    let seed = b.device.octets(64);
    assert_eq!(b.give(Kind::PersistedSeed, 2, &seed), Ok(false));

    // Jitter's submission notices the reseed that is due, and says so to the
    // sources that can give for it.
    b.now += interval(b.now);
    b.signals();
    b.fresh(Kind::Jitter, 8).unwrap();
    assert_eq!(b.signals(), [Signal::Demand(Kind::VirtioRng)]);
    // And even a stopped source's does.
    let mut b = Bench::open();
    for _ in 0..3 {
        b.give(Kind::Jitter, 1, &[0; 161]).unwrap();
    }
    b.now += interval(b.now);
    assert_eq!(b.fresh(Kind::Jitter, 8), Err(Refused::Stopped));
    assert_eq!(b.signals(), [Signal::Demand(Kind::VirtioRng)]);
}

/// Nothing at all is no submission.
#[test]
fn an_empty_submission_does_nothing() {
    let mut b = Bench::new();
    assert_eq!(b.fresh(Kind::VirtioRng, 0), Ok(true));
    assert_eq!(b.fresh(Kind::PersistedSeed, 0), Ok(false));
    assert_eq!(b.fresh(Kind::PersistedSeed, 64), Ok(false));
}

#[test]
fn the_interval_follows_the_uptime() {
    for (now, want) in [
        (0, 1_000),
        (2_000, 1_000),
        (2_002, 1_001),
        (30_000, 15_000),
        (119_998, 59_999),
        (120_000, 60_000),
        (86_400_000, 60_000),
    ] {
        assert_eq!(interval(now), want, "{now}");
    }
}

/// A due reseed waits for 256 bits, and never holds up output. A client that
/// draws reseeds with the bits that are there, before its output.
#[test]
fn a_due_reseed_never_holds_up_output() {
    let mut b = Bench::open();
    assert_eq!(b.status().generation, 1);
    b.now = 1_999;
    b.draw().unwrap();
    assert_eq!(b.signals(), []);
    // Due since a second after the first seed.
    b.now = 2_000;
    b.draw().unwrap();
    assert_eq!(b.signals(), [Signal::Demand(Kind::VirtioRng)]);
    assert_eq!(b.fresh(Kind::VirtioRng, 255), Ok(true));
    for _ in 0..100 {
        b.draw().unwrap();
        b.now += 1_000;
    }
    assert_eq!(b.status().generation, 1);
    assert_eq!(b.fresh(Kind::VirtioRng, 1), Ok(false));
    assert_eq!(b.signals(), [Signal::Generation(2)]);
    assert_eq!(b.fresh(Kind::VirtioRng, 1), Err(Refused::NotWanted));

    // The schedule over ten minutes, with a source that answers at once.
    let mut b = Bench::open();
    let mut at = vec![b.now];
    while b.now < 600_000 {
        b.now += 100;
        b.draw().unwrap();
        if b.signals().contains(&Signal::Demand(Kind::VirtioRng)) {
            assert_eq!(b.fresh(Kind::VirtioRng, 256), Ok(false));
            at.push(b.now);
        }
    }
    for w in at.windows(2) {
        let gap = w[1] - w[0];
        // It is due once the time since the last is half the uptime.
        assert!(
            gap >= interval(w[0]) && gap <= interval(w[1]) + 100,
            "{w:?}"
        );
        assert!((1_000..=60_100).contains(&gap));
    }
    assert!(at.len() > 14 && at.len() < 20, "{at:?}");
}

/// A request for physical entropy is refused until 256 bits from physical
/// sources are there, is told then, and uses them.
#[test]
fn physical_entropy() {
    let mut b = Bench::open();
    assert_eq!(b.draw_pr(), Err(PHYSICAL));
    assert_eq!(b.status().waits_for, Some(Waits::Physical));
    assert_eq!(b.signals(), [Signal::Demand(Kind::VirtioRng)]);
    // Jitter doesn't count.
    b.fresh(Kind::Jitter, 512).unwrap();
    b.fresh(Kind::Jitter, 512).unwrap();
    b.fresh(Kind::Jitter, 512).unwrap();
    assert_eq!(b.fresh(Kind::VirtioRng, 255), Ok(true));
    assert_eq!(b.draw_pr(), Err(PHYSICAL));
    // Ordinary output goes on meanwhile.
    assert!(b.draw().is_ok());
    assert_eq!(b.signals(), []);
    assert_eq!(b.fresh(Kind::VirtioRng, 1), Ok(false));
    assert_eq!(b.signals(), [Signal::Physical]);
    assert_eq!(b.status().waits_for, None);
    assert!(b.draw_pr().is_ok());
    assert_eq!(b.signals(), [Signal::Generation(2)]);
    // A second waiting client wakes too, and waits again.
    assert_eq!(b.draw_pr(), Err(PHYSICAL));
    assert_eq!(b.signals(), [Signal::Demand(Kind::VirtioRng)]);
}

/// A timed reseed that is due doesn't take the bits that a client waits
/// for: not while they come in, and not for 5 s once they are there. Then it
/// does, so a client that is gone can't hold it back.
#[test]
fn a_timed_reseed_waits_for_a_physical_request() {
    let mut b = Bench::open();
    b.now = 100_000;
    assert_eq!(b.draw_pr(), Err(PHYSICAL));
    assert_eq!(b.fresh(Kind::VirtioRng, 256), Ok(false));
    b.now += 4_999;
    b.draw().unwrap();
    b.fresh(Kind::Jitter, 64).unwrap();
    assert_eq!(b.status().generation, 1);
    assert_eq!(b.status().physical, 256);
    // The client comes in time.
    assert!(b.draw_pr().is_ok());

    let mut b = Bench::open();
    b.now = 100_000;
    assert_eq!(b.draw_pr(), Err(PHYSICAL));
    b.fresh(Kind::VirtioRng, 256).unwrap();
    b.now += 5_000;
    b.draw().unwrap();
    assert_eq!((b.status().generation, b.status().physical), (2, 0));
    // It comes too late, and is told once more.
    b.signals();
    assert_eq!(b.draw_pr(), Err(PHYSICAL));
    b.fresh(Kind::VirtioRng, 256).unwrap();
    assert!(b.signals().contains(&Signal::Physical));
    assert!(b.draw_pr().is_ok());
}

/// An alarm takes back bits that a client was told of. It is told again once
/// they are there again.
#[test]
fn an_alarm_after_physical_entropy_was_there() {
    let mut b = Bench::open();
    b.fresh(Kind::Rndrrs, 1024).unwrap();
    assert_eq!(b.draw_pr(), Err(PHYSICAL));
    b.fresh(Kind::VirtioRng, 200).unwrap();
    b.fresh(Kind::Rndrrs, 56).unwrap();
    assert!(b.signals().contains(&Signal::Physical));
    // A new session's start-up test is wanted at any time.
    b.give(Kind::VirtioRng, 2, &[9; 41]).unwrap();
    assert_eq!(b.status().physical, 56);
    assert_eq!(b.draw_pr(), Err(PHYSICAL));
    b.fresh(Kind::Rndrrs, 200).unwrap();
    assert!(b.signals().contains(&Signal::Physical));
    assert!(b.draw_pr().is_ok());
}

/// The persisted seed is in the generator before its submission is
/// answered, whatever the pool holds, and before the gate it is in the pool.
#[test]
fn the_persisted_seed_counts_at_once() {
    let draw = |seed: Option<&[u8]>, before: bool| {
        let mut b = Bench::new();
        let give = |b: &mut Bench| {
            if let Some(seed) = seed {
                assert_eq!(b.give(Kind::PersistedSeed, 5, seed), Ok(false));
            }
        };
        if before {
            give(&mut b);
        }
        b.opens();
        if !before {
            give(&mut b);
        }
        assert_eq!(b.status().credit, 0);
        b.draw().unwrap()
    };
    for before in [false, true] {
        let none = draw(None, before);
        let one = draw(Some(&[1; 64]), before);
        assert_ne!(none, one);
        assert_ne!(one, draw(Some(&[2; 64]), before));
        assert_eq!(one, draw(Some(&[1; 64]), before));
    }
}

/// After the node's shutdown stopped it, the service gives nothing more,
/// whatever its sources give and the platform does, and it tells nobody that
/// it could. That holds before the gate, behind it, in a pause, and while a
/// client waits for physical entropy.
#[test]
fn a_stop_is_for_good() {
    type Before = fn(&mut Bench);
    let befores: [(&str, Before); 4] = [
        ("before the gate", |b| {
            b.fresh(Kind::VirtioRng, 512).unwrap();
            assert_eq!(b.draw(), Err(GATE));
        }),
        ("behind it", |b| b.opens()),
        ("in a pause", |b| {
            b.opens();
            b.world.restores += 1;
            assert_eq!(b.draw(), Err(Refusal::NotYet(Waits::Reseed)));
        }),
        ("waiting", |b| {
            b.opens();
            assert_eq!(b.draw_pr(), Err(PHYSICAL));
        }),
    ];
    for (what, before) in befores {
        let mut b = Bench::new();
        before(&mut b);
        let was = b.status();
        b.signals();
        for _ in 0..2 {
            b.service.stop();
            let s = b.status();
            // No client waits for anything, and nothing is left.
            assert_eq!((s.open, s.waits_for), (false, None), "{what}");
            assert_eq!((s.credit, s.physical), (0, 0), "{what}");
            // A client's own generator runs on.
            assert_eq!(s.generation, was.generation, "{what}");
            for _ in 0..10 {
                b.now += 100_000;
                for kind in USED {
                    assert_eq!(b.fresh(kind, 512), Err(Refused::Stopped), "{what}");
                }
                assert_eq!((b.draw(), b.draw_pr()), (Err(GATE), Err(GATE)), "{what}");
                let mut world = World::default();
                world.restores = b.world.restores;
                let child = b.service.child(0, b.now, &mut world);
                assert_eq!(child.map(|_| ()), Err(GATE), "{what}");
            }
            assert_eq!(b.signals(), [], "{what}");
            assert_eq!(b.status().waits_for, Some(Waits::Gate), "{what}");
        }
        // A bad length is still that.
        let r = b.service.generate(0, &mut [], b.now, &mut b.world);
        assert_eq!(r, Err(Refusal::BadLength));
        // A restore is still told, since the clients' own generators have to
        // stop at one, and it opens nothing.
        b.world.restores += 1;
        assert_eq!(b.fresh(Kind::Rndrrs, 512), Err(Refused::Stopped));
        assert_eq!(b.signals(), [Signal::Generation(was.generation + 1)]);
        assert_eq!(b.draw(), Err(GATE), "{what}");
    }
}
