// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The sealed slot and its page: golden octets from a second encoder
//! (`data/slot.py`), that everything which the seal is bound to counts, that
//! no other key opens it, and that no two records share a body key. What it
//! leaves in memory is `crates/rt/tests/seal_secrets.rs`' business.

mod common;

use aspis_crypto::aead::ChaCha20Poly1305Key;
use aspis_seal::lock::LockKey;
use aspis_seal::slot::{IV_LEN, MOST_BODY, OVERHEAD, PAGE_LEN, SlotKey, SlotPage, open, seal};
use aspis_seal::{Error, KEY_LEN, Salt, SealCost, Step, UnlockKey};
use common::{named, salt, step, weak_unlock_key};

fn golden(name: &str) -> Vec<u8> {
    named(include_str!("data/slot.txt"), name)
}

fn array<const N: usize>(name: &str) -> [u8; N] {
    golden(name).try_into().unwrap()
}

fn number(name: &str) -> u32 {
    u32::from_be_bytes(array(name))
}

const KEY: [u8; KEY_LEN] = [0x77; KEY_LEN];
const INSIDE: &[u8] = b"a private key and all wrapping keys";

fn key() -> SlotKey<'static> {
    SlotKey::new(&KEY).unwrap()
}

/// A stand-in for the open part of a record, as `data/slot.py` has it:
/// format, sealing, the emergency key behind its length, `iv` as zeros, and
/// the length of an empty `body`.
fn open_part(format: u16, sealing: u8, emergency: &[u8]) -> Vec<u8> {
    let mut out = format.to_be_bytes().to_vec();
    out.push(sealing);
    out.extend_from_slice(&u16::try_from(emergency.len()).unwrap().to_be_bytes());
    out.extend_from_slice(emergency);
    out.extend_from_slice(&[0; IV_LEN + 4]);
    out
}

fn sealed(key: SlotKey<'_>, open_part: &[u8], contents: &[u8]) -> ([u8; IV_LEN], Vec<u8>) {
    let mut body = vec![0xee; contents.len() + OVERHEAD];
    let iv = seal(key, open_part, contents, &mut body).unwrap();
    (iv, body)
}

/// Opens into a place that isn't zeros. After a refusal it must be.
fn opened(
    key: SlotKey<'_>,
    iv: &[u8; IV_LEN],
    open_part: &[u8],
    body: &[u8],
) -> Result<Vec<u8>, Error> {
    let mut contents = vec![0xee; body.len().saturating_sub(OVERHEAD)];
    let r = open(key, iv, open_part, body, &mut contents);
    if r.is_err() {
        assert!(contents.iter().all(|o| *o == 0), "something is left");
    }
    r.map(|()| contents)
}

/// The whole way at the real cost, 256 MiB and 3 passes.
#[test]
fn golden_octets_at_the_real_cost() {
    let cost = SealCost::check(number("memory_kib"), number("passes")).unwrap();
    let mut memory = cost.reserve().unwrap();
    let salt = Salt::new(array("salt")).unwrap();
    let unlock = UnlockKey::derive(&golden("passphrase"), &salt, cost, &mut memory).unwrap();
    let [key, next] = ["step", "next_step"].map(|step| {
        let step = Step::new(array(step)).unwrap();
        unlock.slot_key(&step)
    });
    let known: [u8; KEY_LEN] = array("slot_key");
    assert_eq!(key.key(), SlotKey::new(&known).unwrap());
    let known_next: [u8; KEY_LEN] = array("next_slot_key");
    assert_eq!(next.key(), SlotKey::new(&known_next).unwrap());
    let mut copy = [0; KEY_LEN];
    key.key().copy_to(&mut copy);
    assert_eq!(copy, known);

    let emergency: Vec<u8> = (0..1216u32).map(|i| (7 * i + 3) as u8).collect();
    let (with, without) = (golden("open_with"), golden("open_without"));
    assert_eq!(open_part(1, 1, &emergency), with);
    assert_eq!(open_part(1, 1, b""), without);
    for (name, open_part, len) in [
        ("none", &with, 0),
        ("few", &with, 53),
        ("most", &with, MOST_BODY - OVERHEAD),
        ("other", &without, 53),
    ] {
        let contents = match len {
            0 => Vec::new(),
            _ => golden(&format!("contents_{name}")),
        };
        assert_eq!(contents.len(), len, "{name}");
        let (iv, body) = sealed(key.key(), open_part, &contents);
        assert_eq!(iv, array(&format!("iv_{name}")), "{name}");
        assert_eq!(body, golden(&format!("body_{name}")), "{name}");
        assert_eq!(opened(key.key(), &iv, open_part, &body), Ok(contents));
        // The second encoder's body key is the one that is at work.
        let body_key: [u8; KEY_LEN] = array(&format!("body_key_{name}"));
        let hash = aspis_crypto::hash::sha3_256(open_part);
        let bound = [&b"aspis-seal/1 slot\0"[..], &hash].concat();
        let mut contents = vec![0; len];
        ChaCha20Poly1305Key::from_bytes(&body_key)
            .open(&[0; 12], &bound, &body, &mut contents)
            .unwrap();
    }

    for (name, present, following) in [
        ("page_neither", None, None),
        ("page_present", Some(key.key()), None),
        ("page_both", Some(key.key()), Some(next.key())),
    ] {
        let whole: [u8; PAGE_LEN] = array(name);
        let want = SlotPage {
            present,
            next: following,
        };
        assert_eq!(SlotPage::read(&whole), Ok(want), "{name}");
        if let Some(present) = present {
            let mut page = [0; PAGE_LEN];
            SlotPage::write(&mut page, present, following);
            assert_eq!(page, whole, "{name}");
        }
    }
}

/// Every bit of `octets` flipped in turn.
fn each_bit(octets: &[u8]) -> impl Iterator<Item = Vec<u8>> + '_ {
    (0..8 * octets.len()).map(|bit| {
        let mut changed = octets.to_vec();
        changed[bit / 8] ^= 1 << (bit % 8);
        changed
    })
}

/// Format, sealing, the emergency key, `iv` and the body: no bit of any can
/// be changed, and nothing comes out if one was.
#[test]
fn anything_changed_is_refused() {
    let emergency: Vec<u8> = (0..64).collect();
    let part = open_part(1, 1, &emergency);
    let (iv, body) = sealed(key(), &part, INSIDE);
    assert_eq!(opened(key(), &iv, &part, &body), Ok(INSIDE.to_vec()));

    let mut tried = 0;
    let mut refused = |iv: &[u8; IV_LEN], part: &[u8], body: &[u8]| {
        assert_eq!(opened(key(), iv, part, body), Err(Error::Refused));
        tried += 1;
    };
    for other in each_bit(&part) {
        refused(&iv, &other, &body);
    }
    for other in each_bit(&iv) {
        refused(&other.try_into().unwrap(), &part, &body);
    }
    for other in each_bit(&body) {
        refused(&iv, &part, &other);
    }

    // Another version or method, no emergency key or another one, and an
    // octet that is missing or too many.
    for other in [
        open_part(2, 1, &emergency),
        open_part(1, 0, &emergency),
        open_part(1, 1, b""),
        open_part(1, 1, &[9; 64]),
        part[1..].to_vec(),
        part[..part.len() - 1].to_vec(),
        [&part[..], &[0]].concat(),
        Vec::new(),
    ] {
        refused(&iv, &other, &body);
    }
    refused(&iv, &part, &body[1..]);
    refused(&iv, &part, &body[..body.len() - 1]);
    refused(&iv, &part, &[&body[..], &[0]].concat());
    refused(&iv, &part, &body[..OVERHEAD]);
    refused(&[0; IV_LEN], &part, &body);
    let bits = 8 * (part.len() + IV_LEN + body.len());
    assert_eq!(tried, bits + 8 + 5);
}

/// Each bit of a whole emergency key, which has 1,216 octets.
#[test]
fn every_bit_of_an_emergency_key_counts() {
    let emergency: Vec<u8> = (0..1216u32).map(|i| (7 * i + 3) as u8).collect();
    let (iv, body) = sealed(key(), &open_part(1, 1, &emergency), INSIDE);
    let mut tried = 0;
    for other in each_bit(&emergency) {
        let other = open_part(1, 1, &other);
        assert_eq!(opened(key(), &iv, &other, &body), Err(Error::Refused));
        tried += 1;
    }
    assert_eq!(tried, 8 * 1216);
}

/// Another passphrase, another node, another lock, another cost and another
/// use of the same unlock key: none of their keys opens the slot, and no two
/// are the same.
#[test]
fn no_other_key_opens_it_at_a_weak_cost() {
    let part = open_part(1, 1, b"");
    let unlock = weak_unlock_key(b"the right words", &salt(1)).unwrap();
    let right = unlock.slot_key(&step(2));
    let (iv, body) = sealed(right.key(), &part, INSIDE);
    assert_eq!(
        opened(right.key(), &iv, &part, &body),
        Ok(INSIDE.to_vec()),
        "the right one"
    );
    // Derived again, after a restart.
    let again = weak_unlock_key(b"the right words", &salt(1)).unwrap();
    assert_eq!(again.slot_key(&step(2)), right);

    let mut keys: Vec<(&str, [u8; KEY_LEN])> = Vec::new();
    let mut add = |name, key: SlotKey<'_>| {
        let mut octets = [0; KEY_LEN];
        key.copy_to(&mut octets);
        keys.push((name, octets));
    };
    let of = |words: &[u8], n| weak_unlock_key(words, &salt(n)).unwrap();
    add(
        "a passphrase",
        of(b"the wrong words", 1).slot_key(&step(2)).key(),
    );
    add(
        "a salt, so a node",
        of(b"the right words", 9).slot_key(&step(2)).key(),
    );
    add("a step, so a lock", unlock.slot_key(&step(3)).key());
    let mut memory = SealCost::check(64 << 10, 1).unwrap().reserve().unwrap();
    for passes in [1, 2] {
        let cost = SealCost::check(64 << 10, passes).unwrap();
        let other = UnlockKey::derive(b"the right words", &salt(1), cost, &mut memory).unwrap();
        add("a cost", other.slot_key(&step(2)).key());
    }
    // The disk's wrapping key of the very same lock.
    let disk = unlock.disk_wrapping_key(&step(2));
    keys.push(("the disk's use", *disk.key().octets()));

    for (name, octets) in &keys {
        let key = SlotKey::new(octets).unwrap();
        assert_ne!(key, right.key(), "{name}");
        let r = opened(key, &iv, &part, &body);
        assert_eq!(r, Err(Error::Refused), "{name}");
    }
    for (i, (name, octets)) in keys.iter().enumerate() {
        assert!(keys[..i].iter().all(|k| k.1 != *octets), "{name}");
    }
    // Nor does the slot's key do for the disk's lock of the same step.
    let mut octets = [0; KEY_LEN];
    right.key().copy_to(&mut octets);
    let next = disk.next(SealCost::weak_for_tests(), salt(1));
    let volume = aspis_seal::lock::VolumeKey::new(&KEY).unwrap();
    let nonce = common::nonce(3);
    let lock = next.wrap(volume, &[5; 16], nonce).unwrap();
    let mut place = [0xee; KEY_LEN];
    let r = lock.unwrap(LockKey::new(&octets).unwrap(), &[5; 16], &mut place);
    assert_eq!((r, place), (Err(Error::Refused), [0; KEY_LEN]));
}

/// The cipher gets a nonce of zeros each time, so nothing may ever be sealed
/// under the body key of something else. Whatever differs, in the contents
/// or in the open part alone, gives another `iv`, and `iv` makes the body
/// key.
#[test]
fn no_two_records_share_a_body_key() {
    let mut own = [0; 40];
    own[7] = 1;
    let parts = open_part(1, 1, &[5; 32]);
    let first = sealed(key(), &parts, &own);
    assert_eq!(sealed(key(), &parts, &own), first, "the same is the same");

    let mut seen = vec![first.clone()];
    let mut add = |other: ([u8; IV_LEN], Vec<u8>), what: &str| {
        for (iv, body) in &seen {
            assert_ne!(other.0, *iv, "{what}: one iv twice");
            // Not one piece of what the cipher gave is the same: under one
            // key and nonce, equal contents would be equal.
            let mut pieces = other
                .1
                .as_chunks::<8>()
                .0
                .iter()
                .zip(body.as_chunks::<8>().0);
            assert!(pieces.all(|(a, b)| a != b), "{what}: one key twice");
        }
        seen.push(other);
    };
    for other in each_bit(&own) {
        add(sealed(key(), &parts, &other), "a bit of the contents");
    }
    // Zeros at the end aren't lost, nor taken for the open part's.
    for len in [0, 8, 39] {
        add(sealed(key(), &parts, &own[..len]), "shorter contents");
    }
    for more in 1..=8 {
        let longer = [&own[..], &vec![0; more]].concat();
        add(sealed(key(), &parts, &longer), "longer contents");
    }
    // The contents are the same, and the open part isn't.
    for other in each_bit(&parts) {
        add(sealed(key(), &other, &own), "a bit of the open part");
    }
    let longer = [&parts[..], &[0]].concat();
    add(sealed(key(), &longer, &own), "a longer open part");
    // An octet that goes from the one to the other.
    let moved = [&parts[..], &own[..1]].concat();
    add(sealed(key(), &moved, &own[1..]), "an octet that moved");
    // Another slot key.
    let other = [0x78; KEY_LEN];
    let other = SlotKey::new(&other).unwrap();
    add(sealed(other, &parts, &own), "another slot key");
    assert_eq!(seen.len(), 1 + 8 * 40 + 3 + 8 + 8 * parts.len() + 3);
}

/// Every length from none to one past the most.
#[test]
fn every_length() {
    let all: Vec<u8> = (0..=MOST_BODY).map(|i| (i % 251) as u8).collect();
    let part = open_part(1, 1, b"");
    for len in 0..=MOST_BODY + 1 {
        // As contents.
        let contents = &all[..len.min(all.len())];
        let mut body = vec![0xee; contents.len() + OVERHEAD];
        let r = seal(key(), &part, contents, &mut body);
        if body.len() <= MOST_BODY {
            let iv = r.unwrap();
            let back = opened(key(), &iv, &part, &body).unwrap();
            assert!(back == contents, "{len}");
        } else {
            assert_eq!(r, Err(Error::Length), "{len}");
            assert!(body.iter().all(|o| *o == 0), "{len}: something is left");
        }
        // As a body: too short for a tag, a forgery, or too long.
        let body = vec![0x5a; len];
        let want = match len {
            OVERHEAD..=MOST_BODY => Error::Refused,
            _ => Error::Length,
        };
        let r = opened(key(), &[1; IV_LEN], &part, &body);
        assert_eq!(r, Err(want), "{len}");
    }
}

/// A place of the wrong size is refused, before the tag is looked at, and
/// nothing is left in it.
#[test]
fn places_of_the_wrong_size() {
    let part = open_part(1, 1, b"");
    let (iv, body) = sealed(key(), &part, INSIDE);
    let right = INSIDE.len();
    for len in [0, 1, right - 1, right + 1, right + OVERHEAD, 7000] {
        for octets in [&body[..], &vec![1; body.len()]] {
            let mut contents = vec![0xee; len];
            let r = open(key(), &iv, &part, octets, &mut contents);
            assert_eq!(r, Err(Error::Length), "{len}");
            assert!(contents.iter().all(|o| *o == 0), "{len}");
        }
    }
    for len in [0, 1, 15, 16, right, body.len() - 1, body.len() + 1, 7000] {
        let mut place = vec![0xee; len];
        let r = seal(key(), &part, INSIDE, &mut place);
        assert_eq!(r, Err(Error::Length), "{len}");
        assert!(place.iter().all(|o| *o == 0), "{len}");
    }
}

// ---- The page ------------------------------------------------------------------

const NEXT: [u8; KEY_LEN] = [0x33; KEY_LEN];

fn page(next: bool) -> [u8; PAGE_LEN] {
    let mut page = [0; PAGE_LEN];
    let next = next.then(|| SlotKey::new(&NEXT).unwrap());
    SlotPage::write(&mut page, key(), next);
    page
}

/// Nothing of what was in the page counts, or stays there: a next key least
/// of all, which the slot would then be written under, though no lock on the
/// disk gives it.
#[test]
fn a_page_that_was_used_before() {
    let other = [0x44; KEY_LEN];
    let other = SlotKey::new(&other).unwrap();
    for next in [None, Some(SlotKey::new(&NEXT).unwrap())] {
        let mut fresh = [0; PAGE_LEN];
        SlotPage::write(&mut fresh, other, next);
        for before in [page(true), page(false), [0xff; PAGE_LEN]] {
            let mut used = before;
            SlotPage::write(&mut used, other, next);
            let read = SlotPage::read(&used).unwrap();
            assert_eq!((read.present, read.next), (Some(other), next));
            assert_eq!(used, fresh, "something is left");
        }
    }
}

#[test]
fn an_unknown_page_is_refused() {
    let whole = page(true);
    let read = SlotPage::read(&whole).unwrap();
    assert_eq!(read.present, Some(key()));
    assert_eq!(read.next, Some(SlotKey::new(&NEXT).unwrap()));
    for octets in [[0; PAGE_LEN], [0xff; PAGE_LEN]] {
        assert_eq!(SlotPage::read(&octets), Err(Error::Format));
    }
    // Any bit of magic, version, the unknown flags and the zeros after them.
    for bit in (0..16 * 8).filter(|bit| ![80, 81].contains(bit)) {
        let mut other = whole;
        other[bit / 8] ^= 1 << (bit % 8);
        assert_eq!(SlotPage::read(&other), Err(Error::Format), "bit {bit}");
    }
    // The storage server's page has the same head but for its name.
    let mut disk = whole;
    disk[..8].copy_from_slice(b"ASPISDSK");
    assert_eq!(SlotPage::read(&disk), Err(Error::Format));
    // A next key without a present one, whatever lies in its place.
    for fill in [0, 0x5a] {
        let mut alone = whole;
        alone[10] = 2;
        alone[16..48].fill(fill);
        assert_eq!(SlotPage::read(&alone), Err(Error::Format));
    }
}

#[test]
fn a_key_counts_with_its_flag_alone() {
    let whole = page(true);
    for fill in [0, 0x5a, 0xff] {
        let mut no_next = whole;
        no_next[10] = 1;
        no_next[48..].fill(fill);
        let read = SlotPage::read(&no_next).unwrap();
        assert_eq!((read.present, read.next), (Some(key()), None));
        let mut neither = whole;
        neither[10] = 0;
        neither[16..].fill(fill);
        let read = SlotPage::read(&neither).unwrap();
        assert_eq!((read.present, read.next), (None, None));
    }
    // With its flag, zeros aren't a key.
    for field in [16..48, 48..80] {
        let mut zeros = whole;
        zeros[field.clone()].fill(0);
        assert_eq!(SlotPage::read(&zeros), Err(Error::Zero), "{field:?}");
    }
    assert_eq!(SlotKey::new(&[0; KEY_LEN]), Err(Error::Zero));
    let mut one = [0; KEY_LEN];
    one[31] = 1;
    assert!(SlotKey::new(&one).is_ok());
}
