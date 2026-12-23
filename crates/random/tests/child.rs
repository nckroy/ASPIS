// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! [`Random`], on a false service that refuses, restores between two
//! blocks, never opens, and advances its counts without end. The requests
//! are counted.

mod common;

use aspis_crypto::drbg::HmacDrbg;
use aspis_random::{BLOCK, Error, ROUNDS, SLICE_S, Waits};
use common::{Asked, Drawn, Kept, World};

const SLICE: u64 = SLICE_S * 1_000;

/// The first `fill` gets what it needs, in three requests. The ones after it
/// ask for nothing, as long as nothing changed.
#[test]
fn a_seed_lasts() {
    let w = World::new();
    w.c.open();
    let kept = Kept::new(&w);
    let mut r = w.random(&kept);
    assert!(w.c.asked.borrow().is_empty(), "`new` does nothing");
    let mut all = vec![0; 3 * BLOCK + 100];
    assert_eq!(r.fill(&mut all, Some(5_000)), Ok(()));
    let mut rest = Vec::new();
    for _ in 0..50 {
        let mut more = [0; 100];
        assert_eq!(r.fill(&mut more, Some(5_000)), Ok(()));
        rest.push(more);
    }
    let mut rest = rest.into_iter();
    let asked = [Asked::WaitPoints, Asked::WatchPoints, Asked::Child];
    assert_eq!(*w.c.asked.borrow(), asked);
    assert_eq!(r.fill(&mut [], None), Ok(()));
    // The octets are HMAC_DRBG's, whose state left its memory and came back
    // between the blocks.
    let mut seed = Vec::new();
    for word in [1u64, 0, 1, 0] {
        seed.extend(word.to_le_bytes());
    }
    seed.resize(48, 0xA5);
    let mut drbg = HmacDrbg::new(&seed[..32], &seed[32..], b"ASPIS process generator 1").unwrap();
    for block in all.chunks(BLOCK) {
        let mut want = vec![0; block.len()];
        drbg.generate(&mut want, &[]).unwrap();
        assert_eq!(block, want);
    }
    for _ in 0..50 {
        let mut want = [0; 100];
        drbg.generate(&mut want, &[]).unwrap();
        assert!(rest.next().unwrap() == want);
    }
    drop(r);
    assert!(kept.is_empty(), "the state is left");
    w.check();
}

/// A reseed of the service takes a new seed before the next block.
#[test]
fn a_reseed_takes_a_new_seed() {
    let w = World::new();
    w.c.open();
    let kept = Kept::new(&w);
    let mut r = w.random(&kept);
    let c = w.c.clone();
    kept.after(2, move || c.reseed());
    let mut all = vec![0; 4 * BLOCK];
    assert_eq!(r.fill(&mut all, Some(5_000)), Ok(()));
    assert_eq!(w.c.count(Asked::Child), 2);
    assert_eq!(w.c.child.get().unwrap().generation, 2);
}

/// A restore between two blocks: the fill fails at its limit, gives nothing,
/// and leaves no state. One after the reseed goes on, from a new seed.
#[test]
fn a_restore_between_blocks_ends_the_fill() {
    let w = World::new();
    w.c.open();
    let kept = Kept::new(&w);
    let mut r = w.random(&kept);
    let c = w.c.clone();
    kept.after(2, move || c.restore());
    let mut all = vec![7; 4 * BLOCK];
    let refused = Err(Error::NotYet(Waits::Reseed));
    assert_eq!(r.fill(&mut all, Some(1_200)), refused);
    assert_eq!(w.node.now(), 1_200);
    assert!(all.iter().all(|&o| o == 0), "there is some output");
    assert!(kept.is_empty(), "the old state is there");
    assert_eq!(w.c.count(Asked::Child), 2);
    // Again, with what the first left.
    assert_eq!(r.fill(&mut all, Some(1_400)), refused);
    assert!(all.iter().all(|&o| o == 0) && kept.is_empty());
    let c = w.c.clone();
    w.node.at(9_000, move || c.reseed());
    assert_eq!(r.fill(&mut all, None), Ok(()));
    assert_eq!((w.node.now(), r.slices()), (9_000, 0));
    let seed = w.c.child.get().unwrap();
    assert_eq!((seed.restores, seed.generation), (1, 3));
    assert_eq!(w.c.count(Asked::Child), 5);
}

/// The service hasn't noticed the restore, so its generation is what it was.
/// The count of restores says it all the same.
#[test]
fn a_restore_nobody_noticed_counts() {
    let w = World::new();
    w.c.open();
    let mut r = w.random(&Kept::new(&w));
    let mut out = [0; 32];
    assert_eq!(r.fill(&mut out, Some(2_000)), Ok(()));
    w.c.restore();
    assert_eq!(w.c.generation.get(), 1);
    let refused = Err(Error::NotYet(Waits::Reseed));
    assert_eq!(r.fill(&mut out, Some(2_000)), refused);
}

/// Before the gate a fill waits: it asks once, waits until its limit, and
/// fails.
#[test]
fn a_gate_that_never_opens() {
    let w = World::new();
    let mut r = w.random(&Kept::new(&w));
    let mut out = [7; 32];
    let refused = Err(Error::NotYet(Waits::Gate));
    assert_eq!(r.fill(&mut out, Some(6_000)), refused);
    assert_eq!((w.node.now(), out), (6_000, [0; 32]));
    assert_eq!(w.c.count(Asked::Child), 1);
    // With a limit of more than a slice, it asks once in each.
    assert_eq!(r.fill(&mut out, Some(6_000 + 2 * SLICE + 5)), refused);
    assert_eq!((w.c.count(Asked::Child), r.slices()), (1 + 3, 2));
}

/// Without a limit it waits for as long as it takes, and counts the slices.
#[test]
fn a_fill_without_a_limit_waits() {
    let w = World::new();
    let mut r = w.random(&Kept::new(&w));
    let c = w.c.clone();
    w.node.at(1_000 + 3 * SLICE + 10_000, move || c.open());
    let mut out = [0; 32];
    assert_eq!(r.fill(&mut out, None), Ok(()));
    assert_eq!((w.node.now(), r.slices()), (101_000, 3));
    assert_eq!(w.c.count(Asked::Child), 4 + 1);
}

/// A service whose counts advance at each refusal wakes its client each
/// time. The client asks no more than 64 times in a slice.
#[test]
fn counts_that_never_rest() {
    let w = World::new();
    w.c.restless.set(true);
    let mut r = w.random(&Kept::new(&w));
    let mut out = [0; 32];
    let refused = Err(Error::NotYet(Waits::Gate));
    assert_eq!(r.fill(&mut out, Some(11_000)), refused);
    assert_eq!(w.node.now(), 11_000);
    let rounds = ROUNDS as usize;
    assert_eq!(w.c.count(Asked::Child), rounds);
    let c = w.c.clone();
    w.node.at(11_000 + 2 * SLICE + 1, move || c.open());
    assert_eq!(r.fill(&mut out, None), Ok(()));
    assert_eq!(r.slices(), 3);
    assert_eq!(w.c.count(Asked::Child), 4 * rounds + 1);
}

/// A service that is gone is no reason to wait. One that is only late is.
#[test]
fn gone_ends_a_fill_and_late_doesnt() {
    let w = World::new();
    let kept = Kept::new(&w);
    w.c.open();
    w.stops();
    let mut r = w.random(&kept);
    let mut out = [7; 32];
    assert_eq!(r.fill(&mut out, Some(3_000)), Err(Error::Late));
    assert_eq!((w.node.now(), out), (3_000, [0; 32]));
    let late = 3_000 + SLICE + 5_000;
    assert_eq!(r.fill(&mut out, Some(late)), Err(Error::Late));
    assert_eq!((w.node.now(), r.slices()), (late, 1));
    w.answers();
    assert_eq!(r.fill(&mut out, None), Ok(()));
    drop(r);
    assert!(aspis_session::Kernel::delete(&w.client.k, w.grant));
    let mut r = w.random(&kept);
    let now = w.node.now();
    assert_eq!(r.fill(&mut out, None), Err(Error::Gone));
    assert_eq!(out, [0; 32]);
    let took = w.node.now() - now;
    assert!(took <= 1_500, "it took {took} ms to say so");
}

/// A process that `fork` made has zeros where its parent has the state, and
/// zeros are no state. So it takes a seed of its own.
#[test]
fn zeros_are_no_state() {
    let w = World::new();
    w.c.open();
    let kept = Kept::new(&w);
    let mut r = w.random(&kept);
    let (mut a, mut b) = ([0; 32], [0; 32]);
    assert_eq!(r.fill(&mut a, Some(5_000)), Ok(()));
    let state = kept.record.get();
    assert_eq!(r.fill(&mut a, Some(5_000)), Ok(()));
    kept.record.set([0; aspis_random::RECORD]);
    assert_eq!(r.fill(&mut b, Some(5_000)), Ok(()));
    assert_eq!(w.c.count(Asked::Child), 2);
    assert_ne!(a, b);
    // The memory really holds the state: one put back goes on from there.
    kept.record.set(state);
    assert_eq!(r.fill(&mut b, Some(5_000)), Ok(()));
    assert_eq!(a, b);
}

/// A long-lived key comes from the service itself, after physical bits, and
/// each 512 octets of it wait for some of their own.
#[test]
fn a_long_lived_key_waits_for_physical_bits() {
    let w = World::new();
    w.c.open();
    let mut r = w.random(&Kept::new(&w));
    let mut key = [7; 600];
    let refused = Err(Error::NotYet(Waits::Physical));
    assert_eq!(r.long_lived(&mut key, Some(2_000)), refused);
    assert_eq!((w.node.now(), key), (2_000, [0; 600]));
    for at in [3_000, 4_500] {
        let c = w.c.clone();
        w.node.at(at, move || c.bits());
    }
    assert_eq!(r.long_lived(&mut key, Some(9_000)), Ok(()));
    assert_eq!(w.node.now(), 4_500);
    // Each part is refused once, and once more at the first limit.
    assert_eq!(w.c.count(Asked::GeneratePr), 1 + 2 + 2);
    assert_eq!(w.c.count(Asked::Child), 0);
    // The first part alone isn't a key.
    let c = w.c.clone();
    w.node.at(5_000, move || c.bits());
    assert_eq!(r.long_lived(&mut key, Some(9_000)), refused);
    assert_eq!(key, [0; 600]);
}

/// What a generator gives with the seed that the service gave last.
fn of_the_last_seed(w: &World, length: usize) -> Vec<u8> {
    let d = w.c.child.get().unwrap();
    let words = [d.generation, d.restores, d.number, d.seeds];
    let mut seed: Vec<u8> = words.iter().flat_map(|w| w.to_le_bytes()).collect();
    seed.resize(48, 0xA5);
    let mut drbg = HmacDrbg::new(&seed[..32], &seed[32..], b"ASPIS process generator 1").unwrap();
    let mut out = vec![0; length];
    for block in out.chunks_mut(BLOCK) {
        drbg.generate(block, &[]).unwrap();
    }
    out
}

/// A restore after the service drew the seed and before the process has it.
/// The first block after a new seed isn't given either: a copy of the machine
/// would give the same.
#[test]
fn a_restore_while_the_seed_is_on_its_way() {
    let w = World::new();
    w.c.open();
    let kept = Kept::new(&w);
    let mut r = w.random(&kept);
    w.c.late.set(300);
    let c = w.c.clone();
    w.node.at(1_100, move || c.restore());
    let mut out = vec![7; BLOCK];
    let refused = Err(Error::NotYet(Waits::Reseed));
    assert_eq!(r.fill(&mut out, Some(2_000)), refused);
    assert!(out.iter().all(|&o| o == 0) && kept.is_empty());
    assert_eq!(w.c.count(Asked::Child), 2);
    // Again, and this time the reseed comes within the limit.
    w.c.reseed();
    w.c.late.set(300);
    let c = w.c.clone();
    w.node.at(2_100, move || c.restore());
    let c = w.c.clone();
    w.node.at(3_000, move || c.reseed());
    assert_eq!(r.fill(&mut out, Some(5_000)), Ok(()));
    assert_eq!(w.node.now(), 3_000);
    assert_eq!(w.c.child.get().unwrap().restores, 2);
    assert!(out == of_the_last_seed(&w, BLOCK));
}

/// A reseed in the same place takes a new seed at once.
#[test]
fn a_reseed_while_the_seed_is_on_its_way() {
    let w = World::new();
    w.c.open();
    let mut r = w.random(&Kept::new(&w));
    w.c.late.set(300);
    let c = w.c.clone();
    w.node.at(1_100, move || c.reseed());
    let mut out = vec![7; BLOCK];
    assert_eq!(r.fill(&mut out, Some(5_000)), Ok(()));
    assert_eq!((w.node.now(), w.c.count(Asked::Child)), (1_300, 2));
    assert!(out == of_the_last_seed(&w, BLOCK));
}

/// A restore between two blocks, and the reseed within the limit: the blocks
/// before the restore are made anew too.
#[test]
fn a_fill_has_no_part_from_before_a_restore() {
    let w = World::new();
    w.c.open();
    let kept = Kept::new(&w);
    let mut r = w.random(&kept);
    let c = w.c.clone();
    kept.after(2, move || c.restore());
    let c = w.c.clone();
    w.node.at(3_000, move || c.reseed());
    let mut all = vec![7; 4 * BLOCK];
    assert_eq!(r.fill(&mut all, Some(5_000)), Ok(()));
    // The new seed's first block was given up with the old one's two.
    let made = of_the_last_seed(&w, 5 * BLOCK);
    assert!(all == made[BLOCK..], "a part is from before the restore");
}

/// Every seed is old by the time it comes. The process asks no more than 64
/// times in a slice, and gives nothing.
#[test]
fn seeds_that_are_always_old() {
    let w = World::new();
    w.c.open();
    w.c.unsteady.set(true);
    let kept = Kept::new(&w);
    let mut r = w.random(&kept);
    let mut out = [7; 32];
    assert_eq!(r.fill(&mut out, Some(11_000)), Err(Error::Late));
    assert_eq!((w.node.now(), out), (11_000, [0; 32]));
    assert_eq!(w.c.count(Asked::Child), ROUNDS as usize);
    assert!(kept.is_empty());
    let c = w.c.clone();
    w.node.at(12_000, move || c.unsteady.set(false));
    assert_eq!(r.fill(&mut out, None), Ok(()));
    assert_eq!(r.slices(), 1);
}

/// A long-lived key that was drawn before a restore isn't given, when the
/// restore came while the answer was on its way.
#[test]
fn a_restore_while_a_long_lived_key_is_on_its_way() {
    let w = World::new();
    w.c.open();
    let mut r = w.random(&Kept::new(&w));
    w.c.bits();
    w.c.late.set(300);
    let c = w.c.clone();
    w.node.at(1_100, move || c.restore());
    let mut key = [7; 32];
    let refused = Err(Error::NotYet(Waits::Reseed));
    assert_eq!(r.long_lived(&mut key, Some(2_000)), refused);
    assert_eq!(key, [0; 32]);
    let c = w.c.clone();
    w.node.at(3_000, move || c.reseed());
    let c = w.c.clone();
    w.node.at(3_500, move || c.bits());
    assert_eq!(r.long_lived(&mut key, Some(9_000)), Ok(()));
    assert_eq!(w.node.now(), 3_500);
    assert_eq!(Drawn::of(&key).restores, 1);
}

/// A key of two parts has none from before a restore that came between them.
#[test]
fn a_long_lived_key_has_no_part_from_before_a_restore() {
    let w = World::new();
    w.c.open();
    let mut r = w.random(&Kept::new(&w));
    w.c.bits();
    let c = w.c.clone();
    w.node.at(2_000, move || c.restore());
    // The service notices once it is asked again, for the first of these.
    let c = w.c.clone();
    w.node.at(3_100, move || c.reseed());
    // One part each.
    for at in [3_000, 4_000, 5_000] {
        let c = w.c.clone();
        w.node.at(at, move || c.bits());
    }
    let mut key = [7; 600];
    assert_eq!(r.long_lived(&mut key, Some(9_000)), Ok(()));
    let parts = [Drawn::of(&key), Drawn::of(&key[512..])];
    assert_eq!(parts.map(|p| p.restores), [1, 1]);
}

/// A generation's page that can't be mapped is no way to go on, and costs no
/// slot.
#[test]
fn a_page_that_cant_be_mapped() {
    let w = World::new();
    w.c.open();
    let view = w.view();
    view.refuses.set(true);
    let caller = w.client.caller();
    let service = aspis_random::Service::new(&caller, w.grant, aspis_random::DRAW, "client", view);
    let mut r = aspis_random::Random::new(service, Kept::new(&w));
    for _ in 0..5 {
        assert_eq!(r.fill(&mut [0; 8], None), Err(Error::Gone));
    }
    drop(r);
    w.check();
}
