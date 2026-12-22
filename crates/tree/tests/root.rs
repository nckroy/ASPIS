// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Signed roots and their order (ADR 0084, rules 11 and 12): what is
//! refused by form and by signature, a history through key rotation, and
//! the follower against a plain model.

mod common;

use std::{collections::BTreeSet, num::NonZeroU32};

use aspis_crypto::composite::{CompositeSignature, RANDOMNESS_LEN};
use aspis_object_id::Class;
use aspis_tree::{
    Hash,
    root::{
        BODY_MAX, BODY_MIN, CONTEXT, Contents, Date, Follower, MAX_LEN, Refusal, RootBody,
        RootError, SignedRoot, Step, VerifiedRoot,
    },
};
use common::{
    Rng, id,
    roots::{Fields, RANDOMNESS, keys, realm, tree_key},
    runs,
};

fn contents(tree: u8, issued: Option<Date>) -> Contents {
    Contents {
        tree: Hash::from_octets([tree; 32]),
        audit: Hash::from_octets([tree ^ 0xff; 32]),
        issued,
    }
}

#[test]
fn a_history_with_a_new_key() {
    let keys = keys();
    let (old, new) = (tree_key(1, &keys[0]), tree_key(2, &keys[1]));
    let mut follower = Follower::new(realm());
    assert!(follower.last().is_none());

    let first = RootBody::first(realm(), &old, contents(1, None));
    assert_eq!((first.epoch().get(), first.previous()), (1, None));
    assert_eq!(first.octets().len(), BODY_MIN);
    let first = first.sign(&keys[0], &RANDOMNESS).unwrap();
    let first = first.verify(&realm(), &old).unwrap();
    assert_eq!(follower.accept(&first), Ok(Step::First));

    // Before 1970, and the last nanosecond of a second.
    let date = Date::new(-1, 999_999_999);
    let second = RootBody::next(&first, &old, contents(2, date)).unwrap();
    assert_eq!(second.octets().len(), BODY_MAX);
    assert_eq!(second.previous(), Some(first.hash()));
    let second = second.sign(&keys[0], &RANDOMNESS).unwrap();
    assert_eq!(second.encode().len(), MAX_LEN);
    assert_eq!(second.body().contents().issued, date);
    let second = second.verify(&realm(), &old).unwrap();
    assert_eq!(follower.accept(&second), Ok(Step::Newer));

    // The new key goes on with the epochs, and the chain holds.
    let third = RootBody::next(&second, &new, contents(3, None)).unwrap();
    assert_eq!((third.epoch().get(), third.generation().get()), (3, 2));
    assert_eq!(third.previous(), Some(second.hash()));
    // The old key can't sign for the new one.
    assert_eq!(third.sign(&keys[0], &RANDOMNESS), Err(RootError::Key));
    let third = third.sign(&keys[1], &RANDOMNESS).unwrap();
    assert_eq!(third.verify(&realm(), &old), Err(RootError::Key));
    let third = third.verify(&realm(), &new).unwrap();
    assert_eq!(follower.accept(&third), Ok(Step::Newer));
    assert_eq!(follower.last(), Some(&third));

    // No way back to the old key, nor to another key of one generation.
    let next = |key| RootBody::next(&third, &key, contents(4, None));
    assert_eq!(next(old), Err(RootError::Generation));
    assert_eq!(next(tree_key(2, &keys[0])), Err(RootError::Key));
    assert!(next(tree_key(3, &keys[0])).is_ok());

    // No epoch comes after the last.
    let mut last = Fields::first(&keys[0]);
    last.epoch = u64::MAX;
    let next = RootBody::next(
        &last.verified(&keys[0]),
        &tree_key(1, &keys[0]),
        contents(1, None),
    );
    assert_eq!(next, Err(RootError::Epoch));
}

/// A new key goes on from a body that nobody signed (C30a): the old key is
/// gone, or the disk was restored.
#[test]
fn a_new_generation_after_an_unsigned_body() {
    let keys = keys();
    let old = tree_key(3, &keys[0]);
    let first = Fields {
        generation: 3,
        ..Fields::first(&keys[0])
    };
    let first = first.verified(&keys[0]);
    let unsigned = RootBody::next(&first, &old, contents(2, Date::new(5, 6))).unwrap();
    let after = |last: &RootBody, generation, key: usize| {
        RootBody::next_generation(last, &tree_key(generation, &keys[key]), contents(3, None))
    };
    // The same generation, by either key, and lower ones.
    for generation in [1, 2, 3] {
        for key in [0, 1] {
            let got = after(&unsigned, generation, key);
            assert_eq!(got, Err(RootError::Generation), "{generation}, {key}");
        }
    }
    // The next, and one that skips some.
    let new = after(&unsigned, 4, 1).unwrap();
    assert!(after(&unsigned, u32::MAX, 1).is_ok());
    assert_eq!((new.epoch().get(), new.generation().get()), (3, 4));
    assert_eq!(new.previous(), Some(&unsigned.hash()));
    assert_eq!(new.realm(), unsigned.realm());
    assert_eq!(new.key_id(), tree_key(4, &keys[1]).id());
    assert_eq!(*new.contents(), contents(3, None));
    assert_eq!(RootBody::decode(&new.octets()), Ok(new));

    let new = new.sign(&keys[1], &RANDOMNESS).unwrap();
    let new = new.verify(&realm(), &tree_key(4, &keys[1])).unwrap();
    // A follower that saw the last signed root takes it, and so does one
    // that saw a fork, one that saw the lost root, and one that a restore
    // left far ahead.
    let ahead = Fields {
        generation: 3,
        epoch: 900,
        previous: [9; 32],
        ..Fields::first(&keys[0])
    };
    let lost = unsigned.sign(&keys[0], &RANDOMNESS).unwrap();
    let lost = lost.verify(&realm(), &old).unwrap();
    let other = Fields {
        generation: 3,
        tree: [77; 32],
        ..Fields::first(&keys[0])
    };
    for (seen, forked) in [
        (vec![first], false),
        (vec![first, lost], false),
        (vec![first, other.verified(&keys[0])], true),
        (vec![ahead.verified(&keys[0])], false),
    ] {
        let mut follower = Follower::new(realm());
        for root in &seen {
            let _ = follower.accept(root);
        }
        assert_eq!(follower.is_forked(), forked);
        assert_eq!(follower.accept(&new), Ok(Step::Newer));
        assert_eq!(follower.last(), Some(&new));
        // And nothing of the old generation after it.
        assert_eq!(follower.accept(&first), Err(Refusal::OldKey));
    }

    // No epoch comes after the last, and the one before it is fine.
    let mut last = Fields::first(&keys[0]);
    last.epoch = u64::MAX;
    assert_eq!(after(&last.body(), 2, 1), Err(RootError::Epoch));
    last.epoch -= 1;
    let end = after(&last.body(), 2, 1).unwrap();
    assert_eq!(end.epoch().get(), u64::MAX);
}

#[test]
fn a_key_service_signs() {
    // C25's service gets the body's octets, and gives back a signature's.
    let key = &keys()[0];
    let body = Fields::first(key).body();
    let made = key.sign(&body.octets(), CONTEXT, &RANDOMNESS).unwrap();
    let signature = CompositeSignature::from_bytes(&made.to_bytes()).unwrap();
    let root = SignedRoot::join(body, signature);
    assert!(root.verify(&realm(), &tree_key(1, key)).is_ok());
    assert_eq!(root, body.sign(key, &RANDOMNESS).unwrap());
    // Randomness that was never filled in is refused.
    let zeros = body.sign(key, &[0; RANDOMNESS_LEN]);
    assert_eq!(zeros, Err(RootError::Signing));
}

#[test]
fn malformed_bodies() {
    let key = &keys()[0];
    let good = Fields {
        date: Some((1, 2)),
        ..Fields::first(key)
    };
    let octets = good.octets();
    assert!(RootBody::decode(&octets).is_ok());
    let patched = |at: usize, with: &[u8]| {
        let mut b = octets.clone();
        b[at..at + with.len()].copy_from_slice(with);
        RootBody::decode(&b).map(|_| ())
    };
    use RootError::*;
    let billion = 1_000_000_000_u32;
    for (at, with, want) in [
        (0, &b"aspistrt"[..], Err(Magic)),
        (8, &[0, 0], Err(Format)),
        (8, &[0, 2], Err(Format)),
        (19, &[0x28], Err(Algorithm)),
        (52, &[0; 4], Err(Generation)),
        (88, &[0; 8], Err(Epoch)),
        (127, &[1], Err(Previous)),
        (88, &2_u64.to_be_bytes(), Ok(())),
        (192, &[0], Err(Trailing)),
        (192, &[2], Err(Date)),
        (201, &billion.to_be_bytes(), Err(Date)),
        (201, &(billion - 1).to_be_bytes(), Ok(())),
    ] {
        assert_eq!(patched(at, with), want, "{with:?} at {at}");
    }
    assert!(aspis_tree::root::Date::new(0, billion).is_none());
}

#[test]
fn cut_short_and_too_long() {
    let key = &keys()[0];
    for date in [None, Some((1, 2))] {
        let fields = Fields {
            date,
            ..Fields::first(key)
        };
        let root = fields.signed(key).encode();
        assert_eq!(SignedRoot::decode(&root).unwrap().encode(), root);
        for n in 0..root.len() {
            let cut = SignedRoot::decode(&root[..n]);
            assert_eq!(cut, Err(RootError::Truncated), "{n}");
        }
        let long = [&root[..], &[0]].concat();
        assert_eq!(SignedRoot::decode(&long), Err(RootError::Trailing));
    }
}

/// Every octet of the body and many of the signature, changed.
#[test]
fn every_change_is_refused() {
    let key = &keys()[0];
    let by = tree_key(1, key);
    let fields = Fields {
        epoch: 5,
        date: Some((1_800_000_000, 5)),
        ..Fields::first(key)
    };
    let root = fields.signed(key).encode();
    let mut seen = Vec::new();
    let signature = (BODY_MAX..root.len()).step_by(11);
    for at in (0..BODY_MAX).chain(signature) {
        for bit in [0x01, 0x80] {
            let mut b = root.clone();
            b[at] ^= bit;
            let got = SignedRoot::decode(&b).and_then(|r| r.verify(&realm(), &by));
            let error = got.expect_err("a changed root");
            // What the octet belongs to is what is refused.
            let want = match at {
                0..8 => RootError::Magic,
                8..10 => RootError::Format,
                10..20 => RootError::Algorithm,
                20..52 => RootError::Realm,
                // Generation 1 becomes 0.
                55 if bit == 1 => RootError::Generation,
                52..88 => RootError::Key,
                192 if bit == 1 => RootError::Trailing,
                192 => RootError::Date,
                201 if bit == 0x80 => RootError::Date,
                _ => RootError::Signature,
            };
            assert_eq!(error, want, "octet {at}");
            if !seen.contains(&error) {
                seen.push(error);
            }
        }
    }
    assert_eq!(seen.len(), 9, "{seen:?}");
}

#[test]
fn the_wrong_signer() {
    let keys = keys();
    let mine = tree_key(1, &keys[0]);
    let fields = Fields::first(&keys[0]);
    let good = fields.signed(&keys[0]);
    let other_realm = id(2, 0x1_0000, Class::REALM);
    assert_eq!(good.verify(&other_realm, &mine), Err(RootError::Realm));
    // The right key, under another generation; and another key.
    let later = tree_key(2, &keys[0]);
    assert_eq!(good.verify(&realm(), &later), Err(RootError::Key));
    let other = tree_key(1, &keys[1]);
    assert_eq!(good.verify(&realm(), &other), Err(RootError::Key));

    let body = fields.body();
    let refused = |signature: CompositeSignature| {
        let root = SignedRoot::join(body, signature);
        assert_eq!(root.verify(&realm(), &mine), Err(RootError::Signature));
    };
    // A body that names my key, signed by another.
    let sign = |key: usize, message: &[u8], context: &[u8]| {
        keys[key].sign(message, context, &RANDOMNESS).unwrap()
    };
    refused(sign(1, &body.octets(), CONTEXT));
    // Under other contexts.
    refused(sign(0, &body.octets(), b"aspis.tree.root/2"));
    refused(sign(0, &body.octets(), b""));
    // Another body's signature, and halves of two bodies' signatures.
    let mut second = fields.clone();
    second.tree = [9; 32];
    let (a, b) = (
        sign(0, &body.octets(), CONTEXT).to_bytes(),
        sign(0, &second.octets(), CONTEXT).to_bytes(),
    );
    let splice = |a: &[u8], b: &[u8]| {
        CompositeSignature::from_bytes(&[&a[..3_309], &b[3_309..]].concat()).unwrap()
    };
    refused(splice(&b, &b));
    refused(splice(&a, &b));
    refused(splice(&b, &a));
}

/// One body with three signatures, one of them the halves of the others:
/// it is one root (ADR 0069, rule 4).
#[test]
fn a_signature_names_nothing() {
    let key = &keys()[0];
    let by = tree_key(1, key);
    let body = Fields::first(key).body();
    let one = body.sign(key, &RANDOMNESS).unwrap();
    let two = body.sign(key, &[0x72; RANDOMNESS_LEN]).unwrap();
    assert_ne!(one, two);
    let (a, b) = (one.encode(), two.encode());
    let cut = BODY_MIN + 3_309;
    let three = SignedRoot::decode(&[&a[..cut], &b[cut..]].concat()).unwrap();
    assert!(three != one && three != two);
    let mut follower = Follower::new(realm());
    let mut accept = |root: SignedRoot| follower.accept(&root.verify(&realm(), &by).unwrap());
    assert_eq!(accept(one), Ok(Step::First));
    assert_eq!(accept(two), Ok(Step::Same));
    assert_eq!(accept(three), Ok(Step::Same));
}

#[test]
fn replays_forks_and_recovery() {
    let key = &keys()[0];
    let at = |generation: u32, epoch: u64, previous: [u8; 32], tree: u8| Fields {
        generation,
        epoch,
        previous,
        tree: [tree; 32],
        ..Fields::first(key)
    };
    let root = |f: &Fields| f.verified(key);
    let one = at(5, 1, [0; 32], 1);
    let two = at(5, 2, one.hash(), 2);
    let three = at(5, 3, two.hash(), 3);
    let mut follower = Follower::new(realm());
    assert_eq!(follower.accept(&root(&one)), Ok(Step::First));
    assert_eq!(follower.accept(&root(&two)), Ok(Step::Newer));
    // A replay.
    assert_eq!(follower.accept(&root(&one)), Err(Refusal::Older));
    assert_eq!(follower.accept(&root(&two)), Ok(Step::Same));
    // An older key's root, with a very high epoch.
    let thief = at(4, u64::MAX, [9; 32], 9);
    assert_eq!(follower.accept(&root(&thief)), Err(Refusal::OldKey));
    // Another realm's.
    let mut other = two.clone();
    other.realm = id(2, 0x1_0000, Class::REALM);
    assert_eq!(follower.accept(&root(&other)), Err(Refusal::Realm));
    let mut new = Follower::new(realm());
    assert_eq!(new.accept(&root(&other)), Err(Refusal::Realm));
    assert!(new.last().is_none() && !follower.is_forked());

    // Two bodies for one epoch; and a next epoch after another root.
    for fork in [at(5, 2, one.hash(), 7), at(5, 3, [7; 32], 3)] {
        let mut follower = follower.clone();
        assert_eq!(follower.accept(&root(&fork)), Err(Refusal::Fork));
        assert!(follower.is_forked());
        // It stays at the last good root, through a restart too.
        let mut follower = Follower::resume(*follower.last().unwrap(), follower.is_forked());
        assert_eq!(follower.last(), Some(&root(&two)));
        for r in [&one, &two, &three, &fork, &at(5, 9, [1; 32], 9)] {
            assert_eq!(follower.accept(&root(r)), Err(Refusal::Forked));
        }
        assert_eq!(follower.accept(&root(&thief)), Err(Refusal::OldKey));
        // A new generation ends it, and its epoch may be lower.
        let new = at(6, 1, [0; 32], 4);
        assert_eq!(follower.accept(&root(&new)), Ok(Step::Newer));
        assert!(!follower.is_forked());
        assert_eq!(follower.accept(&root(&three)), Err(Refusal::OldKey));
        let next = at(6, 2, new.hash(), 5);
        assert_eq!(follower.accept(&root(&next)), Ok(Step::Newer));
    }

    // Epochs that the node missed can't be checked against its last root.
    let later = at(5, 4, three.hash(), 4);
    assert_eq!(follower.accept(&root(&later)), Ok(Step::Newer));
}

/// The epoch just before the last root's is one that the last root names.
/// So a thief who signs ahead of the service is seen when the service's own
/// roots come that far.
#[test]
fn a_fork_is_seen_from_behind() {
    let key = &keys()[0];
    let at = |epoch: u64, previous: [u8; 32], tree: u8| Fields {
        epoch,
        previous,
        tree: [tree; 32],
        ..Fields::first(key)
    };
    let root = |f: &Fields| f.verified(key);
    let eight = at(8, [8; 32], 8);
    let nine = at(9, eight.hash(), 9);
    let ten = at(10, nine.hash(), 10);
    // In an honest history, late roots are only older.
    let mut follower = Follower::new(realm());
    assert_eq!(follower.accept(&root(&eight)), Ok(Step::First));
    assert_eq!(follower.accept(&root(&ten)), Ok(Step::Newer));
    for late in [&nine, &eight, &nine] {
        assert_eq!(follower.accept(&root(late)), Err(Refusal::Older));
    }
    assert!(!follower.is_forked());

    // A thief's epoch 10 comes after another epoch 9.
    let thief = at(10, [0xee; 32], 0xee);
    let mut follower = Follower::new(realm());
    assert_eq!(follower.accept(&root(&eight)), Ok(Step::First));
    assert_eq!(follower.accept(&root(&thief)), Ok(Step::Newer));
    // Epoch 8 is two before it, so it shows nothing.
    assert_eq!(follower.accept(&root(&eight)), Err(Refusal::Older));
    assert!(!follower.is_forked());
    assert_eq!(follower.accept(&root(&nine)), Err(Refusal::Fork));
    assert!(follower.is_forked());
    assert_eq!(follower.last(), Some(&root(&thief)));
    let more = at(11, thief.hash(), 0xef);
    assert_eq!(follower.accept(&root(&more)), Err(Refusal::Forked));

    // Further ahead, it takes until the service is one epoch behind.
    let far = at(12, [0xee; 32], 0xee);
    let eleven = at(11, ten.hash(), 11);
    let mut follower = Follower::new(realm());
    assert_eq!(follower.accept(&root(&far)), Ok(Step::First));
    assert_eq!(follower.accept(&root(&ten)), Err(Refusal::Older));
    assert_eq!(follower.accept(&root(&eleven)), Err(Refusal::Fork));
}

/// `RootBody::next` never signs with a second key of one generation, and a
/// follower ends a generation that has two.
#[test]
fn one_generation_is_one_key() {
    let keys = keys();
    let first = Fields::first(&keys[0]);
    let other = |generation: u32, epoch: u64, previous: [u8; 32]| Fields {
        generation,
        epoch,
        previous,
        ..Fields::first(&keys[1])
    };
    let second = Fields {
        epoch: 2,
        previous: first.hash(),
        ..first.clone()
    };
    // The next epoch in its place, the same one, an older one and a later.
    for root in [
        other(1, 3, second.hash()),
        other(1, 2, first.hash()),
        other(1, 1, [0; 32]),
        other(1, 9, [9; 32]),
    ] {
        let mut follower = Follower::new(realm());
        assert_eq!(follower.accept(&first.verified(&keys[0])), Ok(Step::First));
        assert_eq!(follower.accept(&second.verified(&keys[0])), Ok(Step::Newer));
        let got = follower.accept(&root.verified(&keys[1]));
        assert_eq!(got, Err(Refusal::Fork), "epoch {}", root.epoch);
        assert!(follower.is_forked());
        // Neither key's roots are taken now, but a newer generation's are.
        let third = Fields {
            epoch: 3,
            previous: second.hash(),
            ..first.clone()
        };
        let third = follower.accept(&third.verified(&keys[0]));
        assert_eq!(third, Err(Refusal::Forked));
        let new = other(2, 3, second.hash()).verified(&keys[1]);
        assert_eq!(follower.accept(&new), Ok(Step::Newer));
        assert!(!follower.is_forked());
    }
}

/// What rule 12 says of a root, from the roots that were taken before it.
/// Slow and plain: it looks at the octets and the hashes, never at an order
/// that the library gives.
#[derive(Default)]
struct History {
    taken: Vec<VerifiedRoot>,
    /// The generations that showed a fork.
    forked: BTreeSet<NonZeroU32>,
}

impl History {
    fn accept(&mut self, root: &VerifiedRoot) -> Result<Step, Refusal> {
        let body = root.body();
        let generation = body.generation();
        if self
            .taken
            .iter()
            .any(|r| r.body().generation() > generation)
        {
            return Err(Refusal::OldKey);
        }
        if self.forked.contains(&generation) {
            return Err(Refusal::Forked);
        }
        // A node keeps one root, so only the last one taken can show a fork.
        if let Some(last) = self.taken.last().map(VerifiedRoot::body)
            && last.generation() == generation
        {
            if last.octets() == body.octets() {
                return Ok(Step::Same);
            }
            let (now, then) = (body.epoch().get(), last.epoch().get());
            let forks = [
                last.key_id() != body.key_id(),
                now == then,
                now == then + 1 && body.previous() != Some(&last.hash()),
                now + 1 == then && last.previous() != Some(&body.hash()),
            ];
            if forks.contains(&true) {
                self.forked.insert(generation);
                return Err(Refusal::Fork);
            }
            if now < then {
                return Err(Refusal::Older);
            }
        }
        let first = self.taken.is_empty();
        self.taken.push(*root);
        Ok(if first { Step::First } else { Step::Newer })
    }
}

#[test]
fn a_follower_agrees_with_the_model() {
    let keys = keys();
    let key = &keys[0];
    // Two bodies for each epoch, and in each next epoch one that names
    // either, in three generations. Each has a root by another key too.
    let mut pool = Vec::new();
    for generation in 1..=3 {
        let mut last = vec![[0; 32]];
        for epoch in 1..=4 {
            let mut now = Vec::new();
            for previous in last {
                for tree in [1, 2] {
                    if now.len() < 3 {
                        let fields = Fields {
                            generation,
                            epoch,
                            previous,
                            tree: [tree; 32],
                            ..Fields::first(key)
                        };
                        pool.push(fields.verified(key));
                        now.push(fields.hash());
                    }
                }
            }
            last = now;
        }
        let other = Fields {
            generation,
            epoch: u64::from(generation),
            ..Fields::first(&keys[1])
        };
        pool.push(other.verified(&keys[1]));
    }
    let mut seen: Vec<(String, u64)> = Vec::new();
    for seed in 0..runs() {
        let mut rng = Rng::seeded(seed);
        let mut history = History::default();
        let mut follower = Follower::new(realm());
        // Mostly in order, so that some histories go on for long.
        let mut near = 0;
        for _ in 0..30 {
            let at = if rng.below(3) == 0 {
                rng.below(pool.len() as u64) as usize
            } else {
                near
            };
            near = (near + rng.below(3) as usize).min(pool.len() - 1);
            let want = history.accept(&pool[at]);
            assert_eq!(follower.accept(&pool[at]), want, "seed {seed}");
            assert_eq!(follower.last(), history.taken.last(), "seed {seed}");
            if rng.below(4) == 0
                && let Some(last) = follower.last()
            {
                follower = Follower::resume(*last, follower.is_forked());
            }
            let name = format!("{want:?}");
            match seen.iter_mut().find(|(n, _)| *n == name) {
                Some((_, n)) => *n += 1,
                None => seen.push((name, 1)),
            }
        }
    }
    // Every outcome but another realm's.
    assert!(
        seen.len() == 7 && seen.iter().all(|(_, n)| *n >= 100),
        "{seen:?}"
    );
}
