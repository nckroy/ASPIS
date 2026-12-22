// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The envelope's two layers and the mark: golden octets made apart from the
//! crate, and that nothing changed, swapped or forged is accepted.

mod common;

use aspis_seal::envelope::{MOST_BODY, WRAPPED_KEY_LEN};
use aspis_seal::{
    DataKey, Error, Head, Next, Nonce, Salt, SealCost, Step, UnlockKey, WrappingKey, check_mark,
    mark, open_body, seal_body,
};
use common::{
    array, data_key, golden, nonce, number, salt, step, weak_next, weak_unlock_key, wrapping_key,
};

/// The whole way at the real cost, 256 MiB and 3 passes: every derived value
/// and sealed octet is the one that Python and OpenSSL give.
#[test]
fn golden_octets_at_the_real_cost() {
    let (salt, step) = (array("salt"), array("step"));
    let head = Head {
        format: 1,
        method: 1,
        memory_kib: number("memory_kib"),
        passes: number("passes"),
        salt,
        step,
        key_nonce: array("key_nonce"),
        wrapped_key: array("wrapped_key"),
    };
    let judged = head.judge().unwrap();
    assert_eq!(judged.cost, SealCost::check(256 << 10, 3).unwrap());
    let mut memory = judged.cost.reserve().unwrap();
    let unlock = UnlockKey::derive(
        &golden("passphrase"),
        &judged.salt,
        judged.cost,
        &mut memory,
    )
    .unwrap();
    let wrapping = unlock.wrapping_key(&judged.step);
    let known = WrappingKey::new(&array("wrapping_key")).unwrap();
    assert_eq!(wrapping, known);

    let data = DataKey::new(&array("data_key")).unwrap();
    assert_eq!(head.unwrap(&wrapping).unwrap(), data);
    let next = Next::new(&unlock, judged.cost, judged.salt, judged.step);
    let made = next.wrap(&data, Nonce::new(array("key_nonce")).unwrap());
    assert_eq!(made.unwrap(), head);

    let (record, inside, body) = (golden("record_empty"), golden("inside"), golden("body"));
    let nonce: [u8; 12] = array("nonce");
    let sealed = seal_body(&data, Nonce::new(nonce).unwrap(), &record, &inside).unwrap();
    assert_eq!(sealed, body);
    assert_eq!(*open_body(&data, &nonce, &record, &body).unwrap(), inside);

    let (stored, tag) = (golden("record_stored"), array("mark"));
    assert_eq!(mark(&data, &stored), tag);
    assert_eq!(check_mark(&data, &stored, &tag), Ok(()));
}

/// Flips each bit of `octets` in turn.
fn each_bit<const N: usize>(octets: [u8; N]) -> impl Iterator<Item = [u8; N]> {
    (0..8 * N).map(move |bit| {
        let mut changed = octets;
        changed[bit / 8] ^= 1 << (bit % 8);
        changed
    })
}

#[test]
fn a_head_with_anything_changed_is_refused_at_a_weak_cost() {
    let unlock = weak_unlock_key(b"any words", &salt(1)).unwrap();
    let next = Next::new(&unlock, SealCost::weak_for_tests(), salt(1), step(2));
    let head = next.wrap(&data_key(3), nonce(4)).unwrap();
    let key = unlock.wrapping_key(&step(2));
    assert_eq!(head.unwrap(&key), Ok(data_key(3)));

    let mut changed = Vec::new();
    changed.extend(each_bit(head.memory_kib.to_be_bytes()).map(|m| Head {
        memory_kib: u32::from_be_bytes(m),
        ..head
    }));
    changed.extend(each_bit(head.passes.to_be_bytes()).map(|p| Head {
        passes: u32::from_be_bytes(p),
        ..head
    }));
    changed.extend(each_bit(head.salt).map(|salt| Head { salt, ..head }));
    changed.extend(each_bit(head.step).map(|step| Head { step, ..head }));
    changed.extend(each_bit(head.key_nonce).map(|key_nonce| Head { key_nonce, ..head }));
    changed.extend(each_bit(head.wrapped_key).map(|wrapped_key| Head {
        wrapped_key,
        ..head
    }));
    assert_eq!(changed.len(), 8 * (4 + 4 + 16 + 16 + 12 + WRAPPED_KEY_LEN));
    for other in changed {
        assert_eq!(other.unwrap(&key).err(), Some(Error::Refused), "{other:?}");
    }
    for format in each_bit(head.format.to_be_bytes()).map(u16::from_be_bytes) {
        let other = Head { format, ..head };
        assert_eq!(other.unwrap(&key).err(), Some(Error::Format));
    }
    for [method] in each_bit([head.method]) {
        let other = Head { method, ..head };
        assert_eq!(other.unwrap(&key).err(), Some(Error::Method));
    }
}

#[test]
fn the_wrong_key_opens_nothing_at_a_weak_cost() {
    let next = weak_next(b"the right words", salt(1), step(2));
    let head = next.wrap(&data_key(3), nonce(4)).unwrap();
    assert!(next.made(&head));
    assert_eq!(next.unwrap(&head), Ok(data_key(3)));

    // Another passphrase, another salt, another step, and any other key.
    for other in [
        weak_unlock_key(b"the wrong words", &salt(1)).unwrap(),
        weak_unlock_key(b"the right words", &salt(9)).unwrap(),
    ] {
        let key = other.wrapping_key(&step(2));
        assert_eq!(head.unwrap(&key).err(), Some(Error::Refused));
    }
    let right = weak_unlock_key(b"the right words", &salt(1)).unwrap();
    assert_eq!(head.unwrap(&right.wrapping_key(&step(2))), Ok(data_key(3)));
    for key in [right.wrapping_key(&step(3)), wrapping_key(7)] {
        assert_eq!(head.unwrap(&key).err(), Some(Error::Refused));
    }

    let body = seal_body(&data_key(3), nonce(5), b"record", b"inside").unwrap();
    let opened = open_body(&data_key(6), &[5; 12], b"record", &body);
    assert_eq!(opened.err(), Some(Error::Refused));
}

/// The next envelope of a start has another step, so the last one's isn't
/// taken for it, and its key doesn't open it.
#[test]
fn the_next_envelope_is_another_at_a_weak_cost() {
    let unlock = weak_unlock_key(b"any words", &salt(1)).unwrap();
    let next = |n| Next::new(&unlock, SealCost::weak_for_tests(), salt(1), step(n));
    let (one, two) = (next(2), next(3));
    let head = one.wrap(&data_key(4), nonce(5)).unwrap();
    assert!(one.made(&head) && !two.made(&head));
    assert_eq!(two.unwrap(&head).err(), Some(Error::Refused));
    let after_change = weak_next(b"any words", salt(8), step(2));
    assert!(!after_change.made(&head));
}

/// A wrapped key isn't a body, nor a body a wrapped key, even under one key
/// and nonce: each layer has a key and a label of its own.
#[test]
fn the_layers_cannot_be_swapped_at_a_weak_cost() {
    let same = [7; 32];
    let (data, key) = (
        DataKey::new(&same).unwrap(),
        WrappingKey::new(&same).unwrap(),
    );
    let next = weak_next(b"any words", salt(1), step(2));
    let head = next.wrap(&data, nonce(4)).unwrap();
    for record in [&b""[..], b"record"] {
        let opened = open_body(&data, &[4; 12], record, &head.wrapped_key);
        assert_eq!(opened.err(), Some(Error::Refused));
        let body = seal_body(&data, nonce(4), record, &[5; 32]).unwrap();
        let other = Head {
            wrapped_key: body.try_into().unwrap(),
            ..head
        };
        assert_eq!(other.unwrap(&key).err(), Some(Error::Refused));
        assert_eq!(next.unwrap(&other).err(), Some(Error::Refused));
    }
}

#[test]
fn a_body_with_anything_changed_is_refused() {
    let data = data_key(3);
    let record = *b"the rest of the record";
    let body: [u8; 22] = seal_body(&data, nonce(5), &record, b"inside")
        .unwrap()
        .try_into()
        .unwrap();
    let open = |nonce: &[u8; 12], record: &[u8], body: &[u8]| {
        open_body(&data, nonce, record, body).map(|inside| inside.to_vec())
    };
    assert_eq!(open(&[5; 12], &record, &body), Ok(b"inside".to_vec()));
    for other in each_bit(body) {
        assert_eq!(open(&[5; 12], &record, &other), Err(Error::Refused));
    }
    for other in each_bit([5; 12]) {
        assert_eq!(open(&other, &record, &body), Err(Error::Refused));
    }
    for other in each_bit(record) {
        assert_eq!(open(&[5; 12], &other, &body), Err(Error::Refused));
    }
    assert_eq!(open(&[5; 12], &record[1..], &body), Err(Error::Refused));
    assert_eq!(open(&[5; 12], b"", &body), Err(Error::Refused));
}

/// Every length of the inside and of the body, past what a slot of 8,192
/// octets could hold.
#[test]
fn every_length_up_to_8193() {
    let data = data_key(3);
    let inside: Vec<u8> = (0..8193u32).map(|i| (i % 251) as u8).collect();
    for len in 0..=inside.len() {
        let inside = &inside[..len];
        let sealed = seal_body(&data, nonce(5), b"record", inside);
        if len + 16 > MOST_BODY {
            assert_eq!(sealed, Err(Error::Length), "{len}");
        } else {
            let body = sealed.unwrap();
            assert_eq!(body.len(), len + 16);
            let opened = open_body(&data, &[5; 12], b"record", &body).unwrap();
            assert!(*opened == inside, "{len}");
        }
        // As a body: too short for a tag, a forgery, or too long.
        let expected = if (16..=MOST_BODY).contains(&len) {
            Error::Refused
        } else {
            Error::Length
        };
        let opened = open_body(&data, &[5; 12], b"record", inside);
        assert_eq!(opened.err(), Some(expected), "{len}");
    }
}

#[test]
fn a_forged_mark_is_refused() {
    let (data, record) = (data_key(3), b"a stored record");
    let own = mark(&data, record);
    assert_eq!(check_mark(&data, record, &own), Ok(()));
    for other in each_bit(own) {
        assert_eq!(check_mark(&data, record, &other), Err(Error::Refused));
    }
    for other in [[0; 32], [0xff; 32], [3; 32]] {
        assert_eq!(check_mark(&data, record, &other), Err(Error::Refused));
    }
    // One from another record, and one made with another data key.
    for other in [
        mark(&data, b"a stored recorc"),
        mark(&data, b"a stored record "),
        mark(&data, b""),
        mark(&data_key(4), record),
    ] {
        assert_eq!(check_mark(&data, record, &other), Err(Error::Refused));
    }
}

#[test]
fn zeros_are_refused_at_a_weak_cost() {
    assert_eq!(Salt::new([0; 16]), Err(Error::Zero));
    assert_eq!(Step::new([0; 16]), Err(Error::Zero));
    assert_eq!(Nonce::new([0; 12]), Err(Error::Zero));
    assert_eq!(DataKey::new(&[0; 32]).err(), Some(Error::Zero));
    assert_eq!(WrappingKey::new(&[0; 32]).err(), Some(Error::Zero));
    // One bit is enough.
    let mut one = [0; 32];
    one[31] = 1;
    assert!(DataKey::new(&one).is_ok());

    let head = weak_next(b"any words", salt(1), step(2))
        .wrap(&data_key(3), nonce(4))
        .unwrap();
    for other in [
        Head {
            salt: [0; 16],
            ..head
        },
        Head {
            step: [0; 16],
            ..head
        },
        Head {
            key_nonce: [0; 12],
            ..head
        },
    ] {
        assert_eq!(other.unwrap(&wrapping_key(1)).err(), Some(Error::Zero));
    }
    let body = seal_body(&data_key(3), nonce(5), b"", b"").unwrap();
    let opened = open_body(&data_key(3), &[0; 12], b"", &body);
    assert_eq!(opened.err(), Some(Error::Zero));
}
