// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The change of the operational key, the realm's emergency key as a node
//! that joins gets it, and the end of an identity (C36), against the model.
//!
//! What must hold after a crash, an error or a lost answer, wherever it
//! falls: one operational key signs, or none while the service doesn't know
//! yet what the disk has. Never two.

mod common;

use std::time::Instant;

use aspis_crypto::hash::sha512;
use aspis_keys::row::About;
use aspis_keys::scheme::Signature;
use aspis_keys::service::{
    Client, KeyState, ManageError, Phase, Problem, SignError, WaitsFor, Which,
};
use aspis_keys::succession::{CONTEXT, MAX_STATEMENT, Succession};
use aspis_keys::world::{Note, STORAGE_LIMIT};
use aspis_keys::{Asking, Purpose, ROWS, Row, Slot, WrappingKey, asking};
use aspis_object_id::{ObjectId, Uuid, authority};
use common::model::*;
use common::{about_root, emergency_octets};

const NOW: i64 = 1_800_000_000;
const REALM: &str = "realm.test";
const REALMS_KEYS: [Purpose; 5] = [
    Purpose::RpcCa,
    Purpose::HttpsCa,
    Purpose::Tree,
    Purpose::Token,
    Purpose::Session,
];

/// A node with an operational key, certified for the realm.
fn member(seed: u64) -> (World, Service) {
    let world = World::new(seed);
    let mut keys = world.start(true);
    settle(&mut keys);
    keys.certify_node(REALM, NOW, None, Which::Operational)
        .unwrap();
    (world, keys)
}

/// The same with a next key, and a spare again.
fn with_next(seed: u64) -> (World, Service, ObjectId, ObjectId) {
    let (world, mut keys) = member(seed);
    let old = operational(&keys);
    let next = keys.make_next().unwrap();
    settle(&mut keys);
    (world, keys, old, next)
}

/// The node whose CA is asked.
fn ca() -> Uuid {
    authority::node(&[0x5a; 2350])
}

fn operational(keys: &Service) -> ObjectId {
    keys.bind(Purpose::Operational).unwrap()
}

fn slot(world: &World) -> Slot {
    world.see().disk.slot().unwrap()
}

fn state(keys: &Service, key: &ObjectId) -> Option<KeyState> {
    keys.info(key).ok().map(|(_, state)| state)
}

fn row_of(world: &World, key: &ObjectId) -> Option<usize> {
    let keys = world.see().disk.keys();
    keys.iter().find(|k| k.1.about().key == *key).map(|k| k.0)
}

fn public_key(world: &World, key: &ObjectId) -> Vec<u8> {
    let row = row_of(world, key).unwrap();
    let keys = world.see().disk.keys();
    let (_, row) = keys.into_iter().find(|k| k.0 == row).unwrap();
    row.public_key().to_vec()
}

/// The storage server's changes since `from`.
fn changes(world: &World, from: usize) -> Vec<Op> {
    let see = world.see();
    let is = |op: &&Op| {
        matches!(
            op,
            Op::Replace | Op::Renew(_) | Op::WriteRow(_) | Op::MakeTable
        )
    };
    see.trace[from..].iter().filter(is).copied().collect()
}

fn next_boot(world: &World, keys: Service) -> Service {
    drop(keys);
    world.reboot();
    let mut keys = world.start(true);
    settle(&mut keys);
    keys
}

fn moved(world: &World, keys: Service) -> Service {
    world.sim().serial = Some(b"DISK-2".to_vec());
    next_boot(world, keys)
}

/// The operational keys that may sign, as the disk has it.
fn signers(world: &World) -> Vec<ObjectId> {
    let live = world.see().disk.live();
    let is = |about: &About| about.purpose == Purpose::Operational;
    live.iter()
        .map(|(_, row)| row.about())
        .filter(|about| is(about))
        .map(|about| about.key)
        .collect()
}

/// One operational key signs, and it is the disk's. No other key does that
/// `known` names.
fn one_signs(world: &World, keys: &mut Service, known: &[ObjectId], at: &str) -> ObjectId {
    let key = operational(keys);
    assert_eq!(signers(world), [key], "{at}");
    let signature = keys.sign(&key, &DIGEST).expect(at);
    assert!(cheap_verify(&public_key(world, &key), b"", &DIGEST, &signature).is_some());
    for other in known.iter().filter(|other| **other != key) {
        assert_eq!(keys.sign(other, &DIGEST), Err(SignError::NoKey), "{at}");
    }
    key
}

/// Nobody can sign with this key again: neither copy of the slot opens it.
fn is_gone(world: &World, secret: &[u8; 32], at: &str) {
    for copy in &world.see().disk.slot {
        assert!(!copy.windows(32).any(|w| w == secret), "{at}");
    }
}

fn secret_of(world: &World, key: &ObjectId) -> [u8; 32] {
    let row = row_of(world, key).unwrap();
    wrapping_key_in(&world.see().disk.slot[0], row).unwrap()
}

/// Another emergency key than the golden one, by its last octets.
fn emergency(n: u8) -> Vec<u8> {
    let mut key = emergency_octets().1;
    *key.last_mut().unwrap() ^= n;
    key
}

// ---- One thing after another ---------------------------------------------

/// The slot names the next key in the write that brings its wrapping key.
/// The present key goes on signing, and the next one signs nothing.
#[test]
fn a_next_key_is_made_beside_the_present_one() {
    let (world, mut keys) = member(1);
    let old = operational(&keys);
    assert_eq!(slot(&world).next, None);
    let from = world.see().trace.len();
    let next = keys.make_next().unwrap();
    let row = row_of(&world, &next).unwrap();
    assert_eq!(changes(&world, from), [Op::Replace, Op::WriteRow(row)]);
    assert_eq!(slot(&world).next, Some(row as u8));
    assert_eq!(state(&keys, &next), Some(KeyState::Next));
    let listed = keys.list();
    let of = |key| listed.iter().find(|l| l.about.as_ref().unwrap().key == key);
    assert_eq!(of(next).unwrap().state, KeyState::Next);
    assert_eq!(of(old).unwrap().state, KeyState::Live);
    assert_eq!(one_signs(&world, &mut keys, &[old, next], "made"), old);
    // A repeat makes no other, with a spare or without one.
    for _ in 0..2 {
        let from = world.see().trace.len();
        assert_eq!(keys.make_next(), Ok(next));
        assert_eq!(changes(&world, from), []);
        settle(&mut keys);
    }
    // `create` still refuses a second key.
    let exists = Err(ManageError::Exists(old));
    assert_eq!(keys.create(Purpose::Operational), exists);
    // The next start finds it as it was.
    let mut keys = next_boot(&world, keys);
    assert_eq!(state(&keys, &next), Some(KeyState::Next));
    assert_eq!(one_signs(&world, &mut keys, &[old, next], "again"), old);
}

/// One write of the slot, and then the old key's row is cleared.
#[test]
fn a_switch_is_one_write_of_the_slot() {
    let (world, mut keys, old, next) = with_next(2);
    let secret = secret_of(&world, &old);
    let row = row_of(&world, &old).unwrap();
    let from = world.see().trace.len();
    keys.switch_key(&next).unwrap();
    assert_eq!(changes(&world, from), [Op::Replace, Op::WriteRow(row)]);
    is_gone(&world, &secret, "switched");
    assert_eq!(slot(&world).next, None);
    assert_eq!(state(&keys, &old), None);
    assert_eq!(one_signs(&world, &mut keys, &[old, next], "switched"), next);
    // A caller that heard no answer asks again, in this boot or the next.
    let from = world.see().trace.len();
    assert_eq!(keys.switch_key(&next), Ok(()));
    assert_eq!(changes(&world, from), []);
    assert_eq!(keys.switch_key(&old), Err(ManageError::NoSuchKey));
    let mut keys = next_boot(&world, keys);
    assert_eq!(keys.switch_key(&next), Ok(()));
    assert_eq!(one_signs(&world, &mut keys, &[old, next], "again"), next);
    // A key of the realm is live, and is nobody's next one.
    let tree = keys.create(Purpose::Tree).unwrap();
    assert_eq!(keys.switch_key(&tree), Err(ManageError::NoSuchKey));
}

/// Twenty changes in a row need no more rows than two.
#[test]
fn many_changes() {
    let (world, mut keys) = member(3);
    let mut known = vec![operational(&keys)];
    for n in 0..20 {
        known.push(keys.make_next().unwrap());
        settle(&mut keys);
        keys.switch_key(known.last().unwrap()).unwrap();
        settle(&mut keys);
        let at = format!("change {n}");
        let signs = one_signs(&world, &mut keys, &known, &at);
        assert_eq!(Some(&signs), known.last());
        assert_eq!(keys.list().len(), 1, "{at}");
    }
}

#[test]
fn a_next_key_needs_a_spare_and_a_present_one() {
    let (world, mut keys) = member(4);
    let first = keys.make_next().unwrap();
    // The search for the next spare isn't over.
    keys.destroy(&first).unwrap();
    assert_eq!(slot(&world).next, None, "destroy ends a next key");
    assert_eq!(keys.make_next(), Err(ManageError::NoSpare));
    settle(&mut keys);
    let second = keys.make_next().unwrap();
    assert_ne!(second, first);
    for which in [Which::Operational, Which::Next] {
        assert!(keys.request(which, &ca()).is_ok());
    }
    keys.destroy(&second).unwrap();
    assert_eq!(
        keys.request(Which::Next, &ca()),
        Err(ManageError::NoSuchKey)
    );
    assert_eq!(keys.switch_key(&second), Err(ManageError::NoSuchKey));
    let answer = keys.certify_node(REALM, NOW, None, Which::Next);
    assert_eq!(answer, Err(ManageError::NoSuchKey));
}

/// Each request and each certificate is for the key that was named, and each
/// request for the CA that was named.
#[test]
fn each_key_asks_for_itself() {
    let (world, mut keys, old, next) = with_next(5);
    let genesis = slot(&world).public_key().to_vec();
    for (which, key) in [(Which::Operational, old), (Which::Next, next)] {
        let public = public_key(&world, &key);
        let asked = keys.request(which, &ca()).unwrap();
        assert_eq!(asked.request, cheap_request(&public));
        let node = slot(&world).authority();
        let said = Asking::new(ca(), node, &public).encode().unwrap();
        let digest = sha512(&said);
        let random = cheap_verify(&public, asking::CONTEXT, &digest, &asked.asking);
        assert!(world.see().given.contains(&random.unwrap()));
        assert!(cheap_verify(&public, CONTEXT, &digest, &asked.asking).is_none());
        let certificate = keys.certify_node(REALM, NOW, None, which).unwrap();
        assert_eq!(certificate, cheap_certificate(&genesis, &public, REALM));
    }
}

fn verifies(world: &World, by: &[u8], signature: &[u8], statement: &[u8]) -> bool {
    let signature: &Signature = signature.try_into().unwrap();
    let digest = sha512(statement);
    let right = cheap_verify(by, CONTEXT, &digest, signature);
    assert!(cheap_verify(by, b"", &digest, signature).is_none());
    right.is_some_and(|random| world.see().given.contains(&random))
}

/// The operational key names the next one, and a former identity's key the
/// present one. The caller names nothing.
#[test]
fn the_earlier_key_names_the_new_one() {
    let world = World::new(6);
    let mut keys = world.start(true);
    settle(&mut keys);
    keys.make_next().unwrap();
    // Without a realm there is nothing to say.
    assert_eq!(keys.succession(), Err(ManageError::NoSuchKey));
    let (world, mut keys) = member(6);
    assert_eq!(keys.succession(), Err(ManageError::NoSuchKey));
    let node = slot(&world).authority();
    let old = public_key(&world, &operational(&keys));
    let next = keys.make_next().unwrap();
    let said = keys.succession().unwrap();
    assert_eq!(said.public_key, old);
    assert!(verifies(&world, &old, &said.signature, &said.statement));
    let statement = Succession::decode(&said.statement).unwrap();
    let new = public_key(&world, &next);
    assert_eq!(
        statement,
        Succession::new(slot(&world).realm.unwrap(), node, node, &new)
    );
    settle(&mut keys);

    // A new identity: the old operational key signs for the new one, and the
    // next key is gone.
    let secret = secret_of(&world, &next);
    let mut keys = moved(&world, keys);
    is_gone(&world, &secret, "a new identity");
    let present = slot(&world).authority();
    assert_ne!(present, node);
    assert_eq!(slot(&world).next, None);
    let states: Vec<_> = keys.list().iter().map(|l| l.state).collect();
    assert_eq!(states, [KeyState::Former, KeyState::Live]);
    assert_eq!(keys.succession(), Err(ManageError::NoSuchKey), "no realm");
    keys.certify_node(REALM, NOW, None, Which::Operational)
        .unwrap();
    let said = keys.succession().unwrap();
    assert_eq!(said.public_key, old);
    assert!(verifies(&world, &old, &said.signature, &said.statement));
    let statement = Succession::decode(&said.statement).unwrap();
    let new = public_key(&world, &operational(&keys));
    assert_eq!(
        statement,
        Succession::new(slot(&world).realm.unwrap(), node, present, &new)
    );
    // With a next key, it is about that one again.
    let next = keys.make_next().unwrap();
    let said = keys.succession().unwrap();
    let statement = Succession::decode(&said.statement).unwrap();
    assert_eq!((statement.earlier, statement.present), (present, present));
    assert_eq!(said.public_key, new);
    keys.destroy(&next).unwrap();
    // Once the former key is destroyed, nobody can say it any more.
    let former = keys.list()[0].about.clone().unwrap().key;
    keys.destroy(&former).unwrap();
    assert_eq!(keys.succession(), Err(ManageError::NoSuchKey));
}

/// The longest realm's statement has the length that the interface says, and
/// each part of one is checked.
#[test]
fn a_statement_reads_back() {
    let label = "a".repeat(63);
    let longest = format!("{label}.{label}.{label}.{}", "a".repeat(57));
    let realm = |name: &str| aspis_x509::RealmDomain::parse(name).unwrap();
    let node = |n: u8| common::former(n);
    let of = |name: &str| Succession::new(realm(name), node(1), node(2), b"key");
    let octets = of(&longest).encode().unwrap();
    assert_eq!((octets.len(), MAX_STATEMENT), (319, 319));
    assert_eq!(Succession::decode(&octets), Some(of(&longest)));

    // By hand: the format, the realm, the two authorities and the hash.
    let good = of(REALM).encode().unwrap();
    let by_hand = [
        &[0, 1][..],
        &common::long(REALM.as_bytes()),
        &node(1).octets(),
        &node(2).octets(),
        &aspis_crypto::hash::sha3_256(b"key"),
    ]
    .concat();
    assert_eq!(good, by_hand);
    for len in 0..good.len() {
        assert_eq!(Succession::decode(&good[..len]), None, "{len}");
    }
    let longer = [&good[..], &[0]].concat();
    assert_eq!(Succession::decode(&longer), None);
    // Another format, a realm that isn't one, and authorities of no key.
    for (at, octet) in [(1, 2), (6, b'R'), (16 + 6, 0x11), (32 + 6, 0x11)] {
        let mut changed = good.clone();
        assert_ne!(changed[at], octet);
        changed[at] = octet;
        assert_eq!(Succession::decode(&changed), None, "{at}");
    }
}

/// Six purposes, and one key more, whatever is asked. Each call closes what
/// it opened.
#[test]
fn at_most_seven_keys_are_open() {
    let (world, mut keys) = member(7);
    for purpose in REALMS_KEYS {
        keys.create(purpose).unwrap();
        settle(&mut keys);
    }
    let count = |keys: &mut Service, what: &str, call: fn(&mut Service)| {
        assert_eq!(open_keys(), 6, "before {what}");
        most_open_keys();
        call(keys);
        assert_eq!(open_keys(), 6, "after {what}");
        let most = most_open_keys();
        assert!(most <= 7, "{most} keys were open in {what}");
        most
    };
    let certify: fn(&mut Service) = |k| {
        k.certify_node(REALM, NOW, None, Which::Next).unwrap();
    };
    type Step = (&'static str, fn(&mut Service));
    let steps: [Step; 8] = [
        ("make_next", |k| {
            k.make_next().unwrap();
        }),
        ("the next spare", |k| drop(settle(k))),
        ("request", |k| drop(k.request(Which::Next, &ca()).unwrap())),
        ("certify_node", certify),
        ("succession", |k| drop(k.succession().unwrap())),
        ("switch_key", |k| {
            let next = k.make_next().unwrap();
            k.switch_key(&next).unwrap();
        }),
        ("another next key", |k| {
            k.make_next().unwrap();
        }),
        ("take_emergency", |k| {
            k.take_emergency(REALM, &emergency(1)).unwrap();
        }),
    ];
    for (what, call) in steps {
        let most = count(&mut keys, what, call);
        // The old one was closed first.
        let own = !matches!(
            what,
            "the next spare" | "succession" | "switch_key" | "take_emergency"
        );
        assert_eq!(most, 6 + usize::from(own), "{what}");
    }
    // A start with a next key in the table opens no more than that either.
    settle(&mut keys);
    drop(keys);
    assert_eq!(open_keys(), 0);
    world.reboot();
    most_open_keys();
    let mut keys = world.start(true);
    settle(&mut keys);
    assert_eq!(open_keys(), 6);
    assert!(most_open_keys() <= 7);
    // A former identity's key is one more in `succession`. The realm's own
    // are locked.
    let mut keys = moved(&world, keys);
    keys.certify_node(REALM, NOW, None, Which::Operational)
        .unwrap();
    assert_eq!(open_keys(), 1);
    most_open_keys();
    keys.succession().unwrap();
    assert_eq!((open_keys(), most_open_keys()), (1, 2));
    // And beside them, once a person has confirmed them.
    for purpose in REALMS_KEYS {
        keys.confirm(&keys.bind(purpose).unwrap()).unwrap();
    }
    assert_eq!((open_keys(), most_open_keys()), (6, 6));
    keys.succession().unwrap();
    assert_eq!((open_keys(), most_open_keys()), (6, 7));
}

/// Six live keys, a former operational one and the next one are all that the
/// table can hold. So nothing has room beside a damaged row, until that is
/// ended by its number.
#[test]
fn eight_rows_are_enough_and_no_more() {
    let (world, mut keys) = member(13);
    for purpose in REALMS_KEYS {
        keys.create(purpose).unwrap();
        settle(&mut keys);
    }
    let mut keys = moved(&world, keys);
    settle(&mut keys);
    for purpose in REALMS_KEYS {
        keys.confirm(&keys.bind(purpose).unwrap()).unwrap();
    }
    let next = keys.make_next().unwrap();
    settle(&mut keys);
    let count = |keys: &Service, state| keys.list().iter().filter(|l| l.state == state).count();
    let states = [KeyState::Live, KeyState::Former, KeyState::Next];
    assert_eq!(states.map(|s| count(&keys, s)), [6, 1, 1]);
    assert_eq!(keys.list().len(), ROWS);
    for purpose in Purpose::ALL {
        keys.sign(&keys.bind(purpose).unwrap(), &DIGEST).unwrap();
    }

    let token = keys.bind(Purpose::Token).unwrap();
    let row = row_of(&world, &token).unwrap();
    world.sim().disk.table_mut()[row][2600] ^= 4;
    let mut keys = next_boot(&world, keys);
    settle(&mut keys);
    assert_eq!(state(&keys, &token), Some(KeyState::Damaged));
    assert_eq!(keys.create(Purpose::Token), Err(ManageError::NoRoom));
    keys.destroy_row(row as u8).unwrap();
    let new = keys.create(Purpose::Token).unwrap();
    assert_ne!(new, token);
    keys.sign(&new, &DIGEST).unwrap();
    settle(&mut keys);
    keys.switch_key(&next).unwrap();
    assert_eq!(operational(&keys), next);
}

/// While a root key is there, whatever would open another key waits for its
/// end. The emergency key opens none.
#[test]
fn nothing_beside_a_root_key() {
    let (world, mut keys, old, next) = with_next(8);
    let us = Client(1);
    keys.make_root(us, about_root()).unwrap();
    let waits = ManageError::NotNow(WaitsFor::RootKey);
    let from = world.see().trace.len();
    let node = slot(&world).authority();
    let beside = |keys: &mut Service| {
        most_open_keys();
        assert_eq!(keys.make_next(), Err(waits));
        for which in [Which::Operational, Which::Next] {
            assert_eq!(keys.request(which, &ca()), Err(waits));
            let certificate = keys.certify_node(REALM, NOW, None, which);
            assert_eq!(certificate, Err(waits));
        }
        assert_eq!(keys.succession(), Err(waits));
        assert_eq!(keys.switch_key(&next), Err(waits));
        assert_eq!(keys.renounce(&node), Err(waits));
        assert_eq!(most_open_keys(), 2, "the operational one, and the root");
    };
    beside(&mut keys);
    assert_eq!(world.see().trace.len(), from, "nothing was asked");
    keys.take_emergency(REALM, &emergency(1)).unwrap();
    beside(&mut keys);
    one_signs(&world, &mut keys, &[old, next], "beside a root key");
    keys.root_client_left(us);
    keys.succession().unwrap();
    keys.switch_key(&next).unwrap();
}

// ---- The emergency key ----------------------------------------------------

#[test]
fn an_emergency_key_is_taken_for_the_slots_realm() {
    let world = World::new(9);
    let mut keys = world.start(true);
    settle(&mut keys);
    let (one, two) = (emergency(0), emergency(1));
    let other = Err(ManageError::OtherRealm);
    // It doesn't tie the identity to a realm.
    assert_eq!(keys.take_emergency(REALM, &one), other);
    assert_eq!(slot(&world).realm, None);
    keys.certify_node(REALM, NOW, None, Which::Operational)
        .unwrap();
    for realm in ["other.test", "test", "", "Realm.test"] {
        assert_eq!(keys.take_emergency(realm, &one), other, "{realm}");
    }
    let mut not_reduced = one.clone();
    not_reduced[..2].fill(0xff);
    let bad = Err(ManageError::BadKey);
    for key in [&one[1..], &[&one[..], &[0]].concat(), &[], &not_reduced] {
        assert_eq!(keys.take_emergency(REALM, key), bad);
    }
    assert_eq!(slot(&world).emergency, None);

    let stored = || slot(&world).emergency.map(|e| e.key.octets().to_vec());
    let told = || {
        let see = world.see();
        let is = |n: &&Note| matches!(n, Note::OtherEmergency { .. });
        see.notes.iter().filter(is).count()
    };
    let from = world.see().trace.len();
    keys.take_emergency(REALM, &one).unwrap();
    assert_eq!(changes(&world, from), [Op::Replace]);
    assert_eq!((stored(), told()), (Some(one.clone()), 0));
    let digest = keys.status().emergency.unwrap();
    assert_eq!(digest, aspis_crypto::hash::sha3_256(&one));
    // The same key writes nothing. Another one is told.
    let from = world.see().trace.len();
    keys.take_emergency(REALM, &one).unwrap();
    assert_eq!(changes(&world, from), []);
    keys.take_emergency(REALM, &two).unwrap();
    assert_eq!((stored(), told()), (Some(two), 1));
}

// ---- The end of an identity -------------------------------------------------

/// Nothing signs after it, and the next start is another node, whose former
/// key says which it was.
#[test]
fn an_identity_is_given_up() {
    let (world, mut keys, old, next) = with_next(10);
    let node = slot(&world).authority();
    let other = Uuid::from_octets([0x81; 16]);
    assert_eq!(keys.renounce(&other), Err(ManageError::OtherNode));
    let changes = world.see().changes;
    keys.renounce(&node).unwrap();
    assert!(world.see().changes > changes);
    let status = keys.status();
    assert_eq!(status.phase, Phase::Stopping);
    assert_eq!(status.problem, Some(Problem::Renounced));
    assert_eq!(status.node, None);
    assert!(keys.wants_reboot());
    let last = world.see().notes.last().copied();
    assert_eq!(last, Some(Note::Stopped(Problem::Renounced)));
    for key in [&old, &next] {
        assert_eq!(keys.sign(key, &DIGEST), Err(SignError::Stopped));
    }
    assert_eq!(open_keys(), 0);
    assert_eq!(keys.renounce(&node), Err(ManageError::Stopped));
    assert_eq!(keys.make_next(), Err(ManageError::Stopped));
    turn(&mut keys);
    assert!(keys.wants_reboot(), "it stays so");

    let mut keys = next_boot(&world, keys);
    let status = keys.status();
    assert_eq!(status.former, Some(node));
    let new = status.node.unwrap();
    assert_ne!(new, node);
    assert_eq!(keys.renounce(&node), Err(ManageError::OtherNode));
    keys.certify_node(REALM, NOW, None, Which::Operational)
        .unwrap();
    let said = keys.succession().unwrap();
    let statement = Succession::decode(&said.statement).unwrap();
    assert_eq!((statement.earlier, statement.present), (node, new));
}

/// The same service run may end the identity, and it isn't ended while a row
/// holds a key of the realm, or could: live, locked, damaged, one that can't
/// be read, or a later version's.
#[test]
fn a_node_with_the_realms_keys_keeps_its_identity() {
    type Case = (&'static str, fn(&World, usize));
    let cases: [Case; 5] = [
        ("live", |_, _| {}),
        ("locked", |world, _| {
            world.sim().serial = Some(b"DISK-2".to_vec());
        }),
        ("damaged", |world, row| {
            world.sim().disk.table_mut()[row][2600] ^= 4;
        }),
        ("unreadable", |world, row| {
            world.sim().disk.unreadable.insert(row);
        }),
        ("unknown", |world, row| {
            world.sim().disk.table_mut()[row][5] = 2;
        }),
    ];
    for purpose in REALMS_KEYS {
        for (name, change) in cases {
            let (world, mut keys) = member(11);
            let key = keys.create(purpose).unwrap();
            settle(&mut keys);
            change(&world, row_of(&world, &key).unwrap());
            let mut keys = next_boot(&world, keys);
            let node = slot(&world).authority();
            let from = world.see().trace.len();
            // Whoever sees a damaged row can't know whose key it was.
            let refused = Err(match name {
                "live" | "locked" => ManageError::HasRealmKey,
                _ => ManageError::UnreadableKey,
            });
            assert_eq!(keys.renounce(&node), refused, "{name}");
            assert_eq!(changes(&world, from), [], "{name}");
            assert_eq!(keys.phase(), Phase::Serving);
            // Whoever knows better ends the key first.
            if name == "unknown" {
                continue;
            }
            let row = keys.list().iter().position(|l| {
                let about = l.about.as_ref();
                about.is_none_or(|a| a.purpose == purpose)
            });
            let row = keys.list()[row.unwrap()].row;
            if matches!(name, "damaged" | "unreadable") {
                keys.destroy_row(row as u8).unwrap();
            } else {
                keys.destroy(&key).unwrap();
            }
            keys.renounce(&node).unwrap();
            assert!(keys.wants_reboot());
        }
    }
}

// ---- Rows that don't hold what the slot says ----------------------------

/// A next key's row is damaged, or can't be read for a while. It never takes
/// the present key's place, and never comes back as a second one.
#[test]
fn a_damaged_next_key() {
    for heals in [false, true] {
        let (world, keys, old, next) = with_next(12);
        let row = row_of(&world, &next).unwrap();
        let secret = secret_of(&world, &next);
        if heals {
            world.sim().disk.unreadable.insert(row);
        } else {
            world.sim().disk.table_mut()[row][2600] ^= 4;
        }
        let mut keys = next_boot(&world, keys);
        assert_eq!(keys.list()[row].state, KeyState::Damaged);
        let gone = if heals {
            ManageError::NoSuchKey
        } else {
            ManageError::Damaged
        };
        assert_eq!(keys.switch_key(&next), Err(gone));
        assert_eq!(
            keys.request(Which::Next, &ca()),
            Err(ManageError::NoSuchKey)
        );
        // Any other write leaves its name, since it may come back.
        keys.take_emergency(REALM, &emergency(1)).unwrap();
        assert_eq!(slot(&world).next, Some(row as u8));
        if heals {
            // It can be read again.
            world.sim().disk.unreadable.clear();
            keys = next_boot(&world, keys);
            assert_eq!(state(&keys, &next), Some(KeyState::Next));
            world.sim().disk.unreadable.insert(row);
            keys = next_boot(&world, keys);
        }
        // Another next key ends it for good.
        let other = keys.make_next().unwrap();
        assert_ne!(other, next);
        is_gone(&world, &secret, "ended");
        world.sim().disk.unreadable.clear();
        settle(&mut keys);
        let known = [old, next, other];
        assert_eq!(one_signs(&world, &mut keys, &known, "damaged"), old);
        let mut keys = next_boot(&world, keys);
        assert_eq!(one_signs(&world, &mut keys, &known, "damaged"), old);
        keys.switch_key(&other).unwrap();
        assert_eq!(one_signs(&world, &mut keys, &known, "switched"), other);
    }
}

/// `destroy_row` ends a next key that can't be read, and the slot names it no
/// more. A new identity drops it too.
#[test]
fn a_next_key_that_cannot_be_read_is_ended() {
    for renews in [false, true] {
        let (world, keys, old, next) = with_next(13);
        let row = row_of(&world, &next).unwrap();
        let secret = secret_of(&world, &next);
        world.sim().disk.unreadable.insert(row);
        let mut keys = if renews {
            moved(&world, keys)
        } else {
            let mut keys = next_boot(&world, keys);
            keys.destroy_row(row as u8).unwrap();
            keys
        };
        is_gone(&world, &secret, "ended");
        assert_eq!(slot(&world).next, None);
        world.sim().disk.unreadable.clear();
        settle(&mut keys);
        let mut keys = next_boot(&world, keys);
        let signs = one_signs(&world, &mut keys, &[old, next], "ended");
        assert_eq!(signs == old, !renews);
    }
}

/// The key's own row was damaged so that its two halves aren't a pair, and
/// it was encrypted again. It takes nobody's place, and the old key signs on.
#[test]
fn a_next_key_that_is_no_pair() {
    let (world, keys, old, next) = with_next(14);
    let row = row_of(&world, &next).unwrap();
    let held = {
        let keys = world.see().disk.keys();
        keys.into_iter().find(|k| k.0 == row).unwrap().1
    };
    // To the model's stand-in scheme a real key is no pair.
    let wrapping_key = WrappingKey::new(&secret_of(&world, &next)).unwrap();
    let real = common::key("node").open();
    let sealed = Row::seal(held.about().clone(), &real, &wrapping_key, &[9; 12]).unwrap();
    let page = *sealed.page().unwrap();
    world.sim().disk.table_mut()[row] = page;
    let mut keys = next_boot(&world, keys);
    assert_eq!(state(&keys, &next), Some(KeyState::Next));
    assert_eq!(
        keys.request(Which::Next, &ca()),
        Err(ManageError::NoSuchKey)
    );
    let from = world.see().trace.len();
    assert_eq!(keys.switch_key(&next), Err(ManageError::Damaged));
    assert_eq!(changes(&world, from), []);
    assert_eq!(state(&keys, &next), Some(KeyState::Damaged));
    assert_eq!(one_signs(&world, &mut keys, &[old, next], "no pair"), old);
    keys.make_next().unwrap();
}

/// The slot names a row without a key: one that is empty, whose wrapping key
/// alone was stored, or one with a key of another kind. It is no next key, and
/// the next write of the slot says so.
#[test]
fn a_name_without_a_key() {
    let name = |world: &World, row: usize, wraps: bool| {
        let mut sim = world.sim();
        let mut slot = sim.disk.slot().unwrap();
        slot.next = Some(row as u8);
        if wraps {
            let secret = WrappingKey::new(&[9; 32]).unwrap();
            slot.wrapping_keys.set(row, Some(secret));
        }
        let record = slot.encode().unwrap().octets().to_vec();
        sim.disk.set_slot(record);
    };
    for wraps in [false, true] {
        for row in [1, ROWS - 1] {
            let (world, keys) = member(15);
            let old = operational(&keys);
            name(&world, row, wraps);
            let mut keys = next_boot(&world, keys);
            assert_eq!(slot(&world).next, Some(row as u8), "a start counts alone");
            assert_eq!(keys.list().len(), 1);
            assert_eq!(
                keys.request(Which::Next, &ca()),
                Err(ManageError::NoSuchKey)
            );
            // The key that takes row 1 isn't the next one.
            let tree = keys.create(Purpose::Tree).unwrap();
            assert_eq!(slot(&world).next, None);
            assert_eq!(state(&keys, &tree), Some(KeyState::Live));
            keys.sign(&tree, &DIGEST).unwrap();
            assert_eq!(one_signs(&world, &mut keys, &[old], "a name"), old);
        }
    }
    // A key of the realm is what it is, whatever the slot says.
    let (world, mut keys, tree) = with_tree(15);
    settle(&mut keys);
    name(&world, row_of(&world, &tree).unwrap(), false);
    let mut keys = next_boot(&world, keys);
    assert_eq!(state(&keys, &tree), Some(KeyState::Live));
    keys.sign(&tree, &DIGEST).unwrap();
    keys.make_next().unwrap();
    assert_eq!(state(&keys, &tree), Some(KeyState::Live));
    // The operational key too: it can't be named away.
    let (world, keys) = member(16);
    let old = operational(&keys);
    name(&world, row_of(&world, &old).unwrap(), false);
    let mut keys = next_boot(&world, keys);
    let new = operational(&keys);
    assert_ne!(new, old, "it was no longer the present one");
    assert_eq!(one_signs(&world, &mut keys, &[old, new], "named away"), new);
}

/// The next key's row is of a later version. Nobody writes over it, and
/// there is no other next key meanwhile.
#[test]
fn a_next_key_of_a_later_version() {
    let (world, keys, old, next) = with_next(17);
    let row = row_of(&world, &next).unwrap();
    world.sim().disk.table_mut()[row][5] = 2;
    let page = world.see().disk.table().unwrap()[row];
    let mut keys = next_boot(&world, keys);
    assert_eq!(keys.list()[row].state, KeyState::Unknown);
    assert_eq!(keys.make_next(), Err(ManageError::NoRoom));
    assert_eq!(slot(&world).next, Some(row as u8));
    assert_eq!(world.see().disk.table().unwrap()[row], page);
    assert_eq!(operational(&keys), old);
    keys.sign(&old, &DIGEST).unwrap();
}

// ---- Trouble at every operation --------------------------------------------

/// A call, and what is there before it.
struct Method {
    name: &'static str,
    /// Brings a member to where the call can be made.
    before: fn(&World, &mut Service),
    /// Makes it, and says whether it succeeded. It may be made again.
    call: fn(&mut Service) -> Result<(), ManageError>,
    /// Whether it did what it is for, once it has succeeded.
    done: fn(&World, &Service) -> bool,
}

fn next_of(keys: &Service) -> Option<ObjectId> {
    let listed = keys.list();
    let next = listed.iter().find(|l| l.state == KeyState::Next)?;
    next.about.as_ref().map(|a| a.key)
}

/// The next key's ID, or the operational one's once it has taken its place.
fn switch(keys: &mut Service) -> Result<(), ManageError> {
    let key = next_of(keys).unwrap_or_else(|| {
        keys.bind(Purpose::Operational)
            .expect("an operational key at least")
    });
    keys.switch_key(&key)
}

const METHODS: [Method; 9] = [
    Method {
        name: "make_next",
        before: |_, _| {},
        call: |k| k.make_next().map(drop),
        done: |world, keys| next_of(keys).is_some() && slot(world).next.is_some(),
    },
    Method {
        name: "make_next over a damaged one",
        before: |world, keys| {
            keys.make_next().unwrap();
            let row = slot(world).next.unwrap();
            world.sim().disk.unreadable.insert(row.into());
            world.reboot();
            *keys = world.start(true);
            settle(keys);
        },
        call: |k| k.make_next().map(drop),
        done: |_, keys| next_of(keys).is_some(),
    },
    Method {
        name: "request",
        before: |_, keys| {
            keys.make_next().unwrap();
        },
        call: |k| k.request(Which::Next, &ca()).map(drop),
        done: |_, _| true,
    },
    Method {
        name: "certify_node",
        before: |_, keys| {
            keys.make_next().unwrap();
        },
        call: |k| k.certify_node(REALM, NOW, None, Which::Next).map(drop),
        done: |_, _| true,
    },
    Method {
        name: "succession",
        before: |_, keys| {
            keys.make_next().unwrap();
        },
        call: |k| k.succession().map(drop),
        done: |_, _| true,
    },
    Method {
        name: "succession of a new identity",
        before: |world, keys| {
            world.sim().serial = Some(b"DISK-2".to_vec());
            world.reboot();
            *keys = world.start(true);
            settle(keys);
            keys.certify_node(REALM, NOW, None, Which::Operational)
                .unwrap();
        },
        call: |k| k.succession().map(drop),
        done: |_, _| true,
    },
    Method {
        name: "switch_key",
        before: |_, keys| {
            keys.make_next().unwrap();
        },
        call: switch,
        done: |world, keys| next_of(keys).is_none() && slot(world).next.is_none(),
    },
    Method {
        name: "destroy the next key",
        before: |_, keys| {
            keys.make_next().unwrap();
        },
        call: |k| match next_of(k) {
            Some(next) => k.destroy(&next),
            None => Ok(()),
        },
        done: |world, keys| next_of(keys).is_none() && signers(world).len() == 1,
    },
    Method {
        name: "take_emergency",
        before: |_, _| {},
        call: |k| k.take_emergency(REALM, &emergency(3)),
        done: |world, _| {
            let stored = slot(world).emergency.unwrap();
            stored.key.octets() == emergency(3)
        },
    },
];

/// A node that is ready for `method`.
fn before(method: &Method) -> (World, Service) {
    let (world, mut keys) = member(20);
    (method.before)(&world, &mut keys);
    settle(&mut keys);
    (world, keys)
}

/// Every key that the disk has, and had.
fn known(world: &World) -> Vec<ObjectId> {
    let keys = world.see().disk.keys();
    keys.iter().map(|k| k.1.about().key).collect()
}

/// Calls until it succeeds. In between the service has a turn, and waits
/// for whatever it waits for.
fn insist(method: &Method, keys: &mut Service, at: &str) {
    let mut bound = Bound::new(100, 20);
    while let Err(e) = (method.call)(keys) {
        bound.step();
        assert!(
            matches!(
                e,
                ManageError::NotNow(_)
                    | ManageError::Unfinished
                    | ManageError::StorageOffline
                    | ManageError::NoSpare
            ),
            "{at}: {e:?}"
        );
        turn(keys);
    }
}

/// After whatever happened: what the disk has is settled, one key signs, and
/// the call can be made again until it has succeeded.
fn ends_well(method: &Method, world: &World, keys: &mut Service, at: &str) {
    settle(keys);
    let mut seen = known(world);
    one_signs(world, keys, &seen, at);
    insist(method, keys, at);
    settle(keys);
    assert!((method.done)(world, keys), "{at}");
    seen.extend(known(world));
    one_signs(world, keys, &seen, at);
}

/// How many operations the call has.
fn operations(method: &Method) -> usize {
    let (world, mut keys) = before(method);
    let from = world.see().ops;
    (method.call)(&mut keys).unwrap();
    assert!((method.done)(&world, &keys), "{}", method.name);
    world.see().ops - from
}

#[test]
fn a_crash_at_every_operation() {
    let began = Instant::now();
    let mut crashed = 0;
    for method in &METHODS {
        for op in 1..=operations(method) {
            for when in [When::Before, When::Half, When::After] {
                for first_run in [true, false] {
                    let at = format!("{}, {op}, {when:?}", method.name);
                    let (world, mut keys) = before(method);
                    let from = world.see().ops;
                    world.sim().crash_at = Some((from + op, when));
                    let result = crashes(|| (method.call)(&mut keys));
                    assert!(result.is_err(), "{at}");
                    crashed += 1;
                    drop(keys);
                    if first_run {
                        world.reboot();
                    }
                    world.sim().crash_at = None;
                    assert!(signers(&world).len() == 1, "{at}: on the disk");
                    let mut keys = world.start(first_run);
                    ends_well(method, &world, &mut keys, &at);
                }
            }
        }
    }
    println!("{crashed} crashes in {:?}", began.elapsed());
}

/// The storage server doesn't answer, takes no change, fails in the middle,
/// or starts again. While nobody knows whether a key took another's place,
/// neither signs.
#[test]
fn trouble_at_every_operation() {
    let troubles = [
        Trouble::Offline,
        Trouble::Never { made: true },
        Trouble::Never { made: false },
        Trouble::Media,
        Trouble::Restart,
    ];
    let mut hit = 0;
    for method in &METHODS {
        for op in 1..=operations(method) {
            for trouble in troubles {
                for power_goes in [false, true] {
                    let at = format!("{}, {op}, {trouble:?}", method.name);
                    let (world, mut keys) = before(method);
                    let seen = known(&world);
                    let mut calls = world.see().ops;
                    let last = calls + op;
                    // The trouble comes at one operation of the storage
                    // server's, the first from there on.
                    world.sim().scripts.insert(
                        last,
                        Box::new(move |sim| {
                            let mut armed = true;
                            sim.trouble = Some(Box::new(move |_| {
                                std::mem::take(&mut armed).then_some(trouble)
                            }));
                        }),
                    );
                    let answer = (method.call)(&mut keys);
                    calls = world.see().ops - calls;
                    hit += u64::from(calls >= op && answer.is_err());
                    let signing = seen
                        .iter()
                        .filter(|key| keys.sign(key, &DIGEST).is_ok())
                        .count();
                    assert!(signing <= 1, "{at}");
                    if answer.is_ok() {
                        assert!((method.done)(&world, &keys), "{at}");
                    }
                    world.sim().scripts.clear();
                    if power_goes {
                        drop(keys);
                        world.reboot();
                        keys = world.start(true);
                    } else {
                        // Whoever waits for the storage server waits so long.
                        world.sim().now += 11 * STORAGE_LIMIT;
                    }
                    ends_well(method, &world, &mut keys, &at);
                }
            }
        }
    }
    assert!(hit > 150, "only {hit} calls had trouble");
}

/// The disk fails between the slot's two copies. `switch_key` succeeds only
/// once neither has the old key any more: whoever reads the other copy could
/// sign with it.
#[test]
fn a_disk_that_fails_in_the_middle_of_a_switch() {
    let (world, mut keys, old, next) = with_next(22);
    let secret = secret_of(&world, &old);
    let mut armed = true;
    world.sim().trouble = Some(Box::new(move |op| {
        (op == Op::Replace && std::mem::take(&mut armed)).then_some(Trouble::Media)
    }));
    assert_eq!(keys.switch_key(&next), Err(ManageError::Unfinished));
    for key in [&old, &next] {
        assert!(keys.sign(key, &DIGEST).is_err(), "nobody knows which signs");
    }
    let copies = world.see().disk.slot.clone();
    let has = |copy: &Vec<u8>| copy.windows(32).any(|w| w == secret);
    assert_eq!(copies.each_ref().map(has), [false, true]);
    world.sim().now += 11 * STORAGE_LIMIT;
    assert_eq!(keys.switch_key(&next), Ok(()));
    is_gone(&world, &secret, "the answer came");
    one_signs(&world, &mut keys, &[old, next], "switched");
}

/// The machine is resumed, or turns out to be a copy, before each look at the
/// restore eventcount. What was signed before a resume isn't given out, and a
/// copy gives out nothing.
#[test]
fn a_new_machine_at_every_look() {
    for method in &METHODS {
        for look in 1..20 {
            let at = format!("{}, look {look}", method.name);
            let (world, mut keys) = before(method);
            let seen = known(&world);
            let from = world.see().looks;
            world.sim().on_look = Some((look, Box::new(Sim::resume)));
            let answer = (method.call)(&mut keys);
            if world.see().looks - from < look {
                assert!(look > 1, "{at}: it never looks");
                break;
            }
            if let Err(e) = answer {
                // In the middle of `certify_node` for a realm that is stored
                // there is nothing else to say.
                let reseed = ManageError::NotNow(WaitsFor::Reseed);
                let known = [
                    reseed,
                    ManageError::StorageOffline,
                    ManageError::Unfinished,
                    ManageError::NoSpare,
                ];
                assert!(known.contains(&e), "{at}: {e:?}");
            }
            ends_well(method, &world, &mut keys, &at);

            let (world, mut keys) = before(method);
            world.sim().on_look = Some((
                look,
                Box::new(|sim| {
                    sim.become_a_copy();
                    sim.look();
                }),
            ));
            let answer = (method.call)(&mut keys);
            // A change that was stored before the look stands.
            if let Ok(()) = answer {
                assert!((method.done)(&world, &keys), "{at}");
            }
            if keys.phase() != Phase::Stopping {
                turn(&mut keys);
            }
            assert_eq!(keys.phase(), Phase::Stopping, "{at}");
            for key in &seen {
                assert_eq!(keys.sign(key, &DIGEST), Err(SignError::Stopped), "{at}");
            }
        }
    }
}

/// Every end that `renounce` can have: the identity is given up, or it isn't
/// and signs on. If nobody knows, the service finds it out.
#[test]
fn trouble_while_an_identity_is_given_up() {
    let (world, mut keys) = member(21);
    let node = slot(&world).authority();
    let from = world.see().ops;
    keys.renounce(&node).unwrap();
    let count = world.see().ops - from;
    let settled = |world: &World, mut keys: Service, at: &str| {
        // It goes on by itself to one of the two.
        let mut bound = Bound::new(100, 20);
        loop {
            bound.step();
            turn(&mut keys);
            let marked = slot(world).must_renew;
            if marked && keys.wants_reboot() {
                break;
            }
            if !marked && keys.status().node == Some(node) {
                one_signs(world, &mut keys, &[], at);
                keys.renounce(&node).expect(at);
                break;
            }
        }
        let keys = next_boot(world, keys);
        assert_eq!(keys.status().former, Some(node), "{at}");
    };
    for op in 1..=count {
        for when in [When::Before, When::Half, When::After] {
            let at = format!("{op}, {when:?}");
            let (world, mut keys) = member(21);
            let from = world.see().ops;
            world.sim().crash_at = Some((from + op, when));
            assert!(crashes(|| keys.renounce(&node)).is_err(), "{at}");
            drop(keys);
            world.reboot();
            let mut keys = world.start(true);
            settle(&mut keys);
            // Either the old identity or another.
            if keys.status().node == Some(node) {
                settled(&world, keys, &at);
            } else {
                assert_eq!(keys.status().former, Some(node), "{at}");
            }
        }
        for trouble in [
            Trouble::Offline,
            Trouble::Never { made: true },
            Trouble::Never { made: false },
            Trouble::Media,
        ] {
            let at = format!("{op}, {trouble:?}");
            let (world, mut keys) = member(21);
            let from = world.see().ops;
            world.sim().scripts.insert(
                from + op,
                Box::new(move |sim| {
                    let mut armed = true;
                    sim.trouble = Some(Box::new(move |_| {
                        std::mem::take(&mut armed).then_some(trouble)
                    }));
                }),
            );
            let answer = keys.renounce(&node);
            assert!(answer.is_ok() == keys.wants_reboot(), "{at}");
            world.sim().now += 11 * STORAGE_LIMIT;
            settled(&world, keys, &at);
        }
    }
}
