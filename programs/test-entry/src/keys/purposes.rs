// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A client that has a grant for each purpose that a key can have, and one
//! for the management (C25, L4; ADR 0086, rule 7). It makes the keys that the
//! node doesn't have yet, has all six sign one message, and checks each
//! signature against every one of the keys: the right key takes it, and the
//! five others don't. Whenever the key service has another run, it does all of
//! that again, and the keys have to be the same.
//!
//! **A context separates one purpose alone.** The tree's keys sign under one
//! of their own, and the other five under the empty one. What keeps those five
//! apart is that each has a key of its own, which is what the 36 checks show.
//!
//! `xtask/src/boot_test.rs` compares the digests of the keys between the two
//! boots of a disk.

use alloc::vec::Vec;

use aspis_crypto::composite::{CompositeSignature, CompositeVerifyingKey};
use aspis_crypto::hash::sha3_256;
use aspis_interfaces::aspis::keys::manage::v1::{
    errors::Error, methods as managing, types::u2::Purpose as Made,
};
use aspis_interfaces::aspis::keys::record::v1::types::Purpose;
use aspis_interfaces::aspis::keys::v1::{
    methods as signing,
    types::{KeyState, Purpose as Said},
};

use super::signs::{certificate, now_ms};
use super::{
    Changes, Manager, Refused, Room, Signer, alloc, hex, manager, public_key, sign, signer, u,
};
use crate::{Process, opts, sleep_ms};

/// The context of the tree's signatures (ADR 0084, rule 11). It is written out
/// here, so that a change to the service's own table shows.
const TREES: &[u8] = b"aspis.tree.root/1";
/// Each purpose, the name of its grant, and the context of its signatures.
const PURPOSES: [(Purpose, &str, &[u8]); 6] = [
    (Purpose::OPERATIONAL, "operational", b""),
    (Purpose::RPC_CA, "rpc_ca", b""),
    (Purpose::HTTPS_CA, "https_ca", b""),
    (Purpose::TREE, "tree", TREES),
    (Purpose::TOKEN, "token", b""),
    (Purpose::SESSION, "session", b""),
];

/// The runs of the service that it meets at the most, with a session for each
/// purpose and one of the management.
const RUNS: u64 = 3;
/// How often it asks for one key at the most. Between two times it waits until
/// the service has something new, for 10 s.
const ASKS: u32 = 30;
const MESSAGE: &[u8] = b"purposes: the message of the boot test";

/// The six public keys, in the order of [`PURPOSES`].
type Known = Vec<Vec<u8>>;

pub fn run(p: &mut Process<'_, '_>) -> ! {
    let mut room = Room::new(p, (1 + PURPOSES.len() as u64) * RUNS);
    let mut known: Option<Known> = None;
    // Nothing in the boot waits for a key.
    p.ready();
    loop {
        // None if the service ended meanwhile.
        let Some((is, mut manager)) = once(p, &mut room) else {
            sleep_ms(super::EVERY_MS);
            continue;
        };
        if let Some(before) = &known {
            assert!(*before == is, "the node has other keys than before");
            say!(p, "the same six keys as before the restart");
        }
        known = Some(is);
        while super::status(&mut manager).is_some() {
            sleep_ms(super::EVERY_MS);
        }
        say!(p, "the service's run has ended");
    }
}

/// All of it with one run of the service.
fn once<'p>(p: &mut Process<'p, '_>, room: &mut Room) -> Option<(Known, Manager<'p>)> {
    let began = now_ms();
    let mut manager = manager(p, room);
    let changes = Changes::of(p.caller, &mut manager)?;
    // The node makes its operational key by itself, and this client the rest.
    let mut operational = session(p, &changes, PURPOSES[0].1)?;
    room.give(&mut operational.channel);
    for (purpose, name, _) in &PURPOSES[1..] {
        if make(&mut manager, &changes, *purpose)? {
            let after = now_ms() - began;
            say!(p, "made the key for {name}, after {after} ms");
        }
    }
    say!(p, "six keys are there after {} ms", now_ms() - began);

    let mut signers = Vec::new();
    signers.push(operational);
    for (_, name, _) in &PURPOSES[1..] {
        let mut one = session(p, &changes, name)?;
        room.give(&mut one.channel);
        signers.push(one);
    }
    let mut octets: Known = Vec::new();
    for ((purpose, name, _), signer) in PURPOSES.iter().zip(&mut signers) {
        let is = the_key(&mut manager, signer, *purpose)?;
        assert!(!octets.contains(&is), "{name} has another purpose's key");
        say!(p, "its key for {name} is {}", hex(&sha3_256(&is)));
        octets.push(is);
    }

    let mut signatures = Vec::new();
    let mut longest = 0;
    for signer in &mut signers {
        let before = now_ms();
        let signature = sign(signer, MESSAGE)?;
        longest = longest.max(now_ms() - before);
        match CompositeSignature::from_bytes(&signature) {
            Ok(s) => signatures.push(s),
            Err(e) => panic!("no signature: {e:?}"),
        }
    }
    let before = now_ms();
    let (good, refused) = each_pair(&octets, &signatures);
    say!(
        p,
        "{good} pairs of a key and a signature are good, and {refused} refused"
    );
    the_trees_context(&octets, &signatures);
    let checks = now_ms() - before;
    say!(
        p,
        "a signature took {longest} ms at the most, and all checks {checks} ms"
    );

    // It opens the genesis key too, beside the six: no moment has more keys
    // open but one with a next operational key or a former one.
    let (genesis, genesis_key) = public_key(&mut manager, None)?;
    assert!(!octets.contains(&genesis));
    certificate(&mut manager, &genesis_key, &octets[0])?;
    say!(
        p,
        "the genesis key vouches for the node, beside six live keys"
    );
    // They sign after that too.
    for ((signer, key), (_, name, context)) in signers.iter_mut().zip(&octets).zip(&PURPOSES) {
        let signature = sign(signer, MESSAGE)?;
        let is = CompositeSignature::from_bytes(&signature);
        let is = is.is_ok_and(|s| open(key).verify(MESSAGE, context, &s).is_ok());
        assert!(is, "{name} signs no more");
    }
    say!(p, "all six keys signed, and none did another's work");
    Some((octets, manager))
}

/// A session of the grant `name`, once the service has a key for its purpose.
/// None if the service ended.
fn session<'p>(p: &Process<'p, '_>, changes: &Changes<'p>, name: &str) -> Option<Signer<'p>> {
    for _ in 0..ASKS {
        // The count is read first, so no change is missed.
        let seen = changes.now()?;
        match signer(p, name) {
            Ok(signer) => return Some(signer),
            Err(Refused::Gone) => return None,
            Err(Refused::NoKey) => changes.wait(seen, 10_000),
        }
    }
    panic!("no key for {name}");
}

/// Makes the key for `purpose` as soon as there is a spare one. False if the
/// node has it already, and None if the service ended.
fn make(manager: &mut Manager<'_>, changes: &Changes<'_>, purpose: Purpose) -> Option<bool> {
    for _ in 0..ASKS {
        let seen = changes.now()?;
        let req = managing::create::Request {
            purpose: Made(purpose.0),
            unknown_: u(),
        };
        match manager.create(&opts(), req).map(drop) {
            Ok(()) => return Some(true),
            Err(e) => match e.app() {
                Some(Error::Exists(_)) => return Some(false),
                Some(
                    Error::NoSpare(_)
                    | Error::NotNow(_)
                    | Error::StorageOffline(_)
                    | Error::Unfinished(_),
                ) => changes.wait(seen, 10_000),
                Some(_) => panic!("no key for {purpose:?}: {e:?}"),
                None => return None,
            },
        }
    }
    panic!("the service has no key to give for {purpose:?}");
}

/// The public key of a session, which has to be live and for `purpose`, and
/// the one that the management gives for the same ID.
fn the_key(
    manager: &mut Manager<'_>,
    signer: &mut Signer<'_>,
    purpose: Purpose,
) -> Option<Vec<u8>> {
    let req = signing::info::Request { unknown_: u() };
    let info = signer.info(&opts(), req).ok()?;
    assert_eq!(
        info.purpose,
        Said(purpose.0),
        "the grant gives another purpose"
    );
    assert_eq!(info.state, KeyState::LIVE, "{purpose:?}");
    let (octets, _) = public_key(manager, Some(info.key))?;
    let req = signing::public_key::Request { unknown_: u() };
    let says = signer.public_key(&opts(), req).ok()?;
    assert!(octets == says.key.to_vec(), "{purpose:?} has two keys");
    Some(octets)
}

/// The key of these octets. No more than one is open at a time, since each
/// takes tens of KiB of this client's small heap.
fn open(octets: &[u8]) -> CompositeVerifyingKey {
    match CompositeVerifyingKey::from_bytes(octets) {
        Ok(k) => k,
        Err(e) => panic!("no public key: {e:?}"),
    }
}

/// Checks each signature with each key, under the context of the key's own
/// purpose. How many are good, and how many refused.
fn each_pair(keys: &[Vec<u8>], signatures: &[CompositeSignature]) -> (u32, u32) {
    let (mut good, mut refused) = (0, 0);
    for (k, (key, (_, checks, context))) in keys.iter().zip(&PURPOSES).enumerate() {
        let key = open(key);
        for (s, (signature, (_, signs, _))) in signatures.iter().zip(&PURPOSES).enumerate() {
            let takes = key.verify(MESSAGE, context, signature).is_ok();
            assert_eq!(takes, k == s, "{checks}'s key, and what {signs}'s signed");
            match takes {
                true => good += 1,
                false => refused += 1,
            }
        }
    }
    (good, refused)
}

/// The tree's signature is good under the tree's context alone, and nobody
/// else's is good under that one.
fn the_trees_context(keys: &[Vec<u8>], signatures: &[CompositeSignature]) {
    for ((key, signature), (purpose, name, _)) in keys.iter().zip(signatures).zip(&PURPOSES) {
        let key = open(key);
        let is_tree = *purpose == Purpose::TREE;
        let under = |context| key.verify(MESSAGE, context, signature).is_ok();
        assert_eq!(under(TREES), is_tree, "{name} under the tree's context");
        assert_eq!(under(b""), !is_tree, "{name} under the empty context");
    }
}
