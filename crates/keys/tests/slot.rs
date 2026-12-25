// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The genesis slot's record (ADR 0077, rule 4), and the golden file.

mod common;

use std::num::NonZeroU32;

use aspis_crypto::{composite::CompositeSignature, hash::sha3_256};
use aspis_keys::{
    Emergency, Purpose, Slot, SlotError, Unknown, WrappingKey, WrappingKeys,
    slot::{MAX_FORMER, MAX_LEN},
};
use aspis_object_id::{ObjectId, Uuid, authority};
use common::*;

/// The full golden slot, written by hand.
fn full() -> Fields {
    let genesis = key("genesis");
    let public: &[u8; 2350] = genesis.public.as_slice().try_into().unwrap();
    let mut keys = 8u32.to_be_bytes().to_vec();
    for row in 0..8 {
        keys.push(row);
        keys.extend(wrapping_octets(row));
    }
    let mut formers = 16u32.to_be_bytes().to_vec();
    for n in 0..16 {
        formers.extend(former(n).octets());
    }
    Fields(vec![
        ("format", vec![0, 1]),
        ("sealing", vec![0]),
        ("algorithm", vec![0, 1]),
        ("authority", authority::node(public).octets().to_vec()),
        ("private_key", long(&genesis.private)),
        ("public_key", long(&genesis.public)),
        ("wrapping_keys", keys),
        ("incarnation", vec![1, 2, 3, 4]),
        (
            "boots",
            vec![0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18],
        ),
        ("must_renew", vec![1]),
        ("former", formers),
        ("tail", tail(&full_tail())),
    ])
}

fn full_tail() -> Vec<(u16, Vec<u8>)> {
    vec![
        (12, long(b"ASPIS-TEST-SERIAL-20")),
        (13, long(&[0x77; 16])),
        (14, id(0x1_0001, 0x0005).octets().to_vec()),
        (15, long(REALM.as_bytes())),
    ]
}

/// The same with an emergency key.
fn emergency_tail() -> Vec<(u16, Vec<u8>)> {
    let mut fields = full_tail();
    fields.push((16, held(REALM.as_bytes(), &emergency_octets().1)));
    fields
}

/// The same with a next key.
fn next_tail() -> Vec<(u16, Vec<u8>)> {
    let mut fields = emergency_tail();
    fields.push((17, vec![2]));
    fields
}

/// An emergency key with the realm that it was given for.
fn held(realm: &[u8], key: &[u8]) -> Vec<u8> {
    [long(realm), long(key)].concat()
}

fn refusal(octets: &[u8]) -> SlotError {
    Slot::decode(octets).expect_err("a refusal")
}

fn encoded(slot: &Slot) -> Option<Vec<u8>> {
    Some(slot.encode()?.octets().to_vec())
}

#[test]
fn the_golden_records_are_written_the_same() {
    for (name, octets) in golden_records() {
        assert!(octets == golden(name), "{name}");
    }
}

/// `cargo test -p aspis-keys --test slot -- --ignored rewrite_the_golden_file`,
/// after a deliberate change of the format.
#[test]
#[ignore = "it writes the golden file again"]
fn rewrite_the_golden_file() {
    let mut out = String::from(
        "# SPDX-FileCopyrightText: 2026 Nicole Roy\n# SPDX-License-Identifier: MPL-2.0\n",
    );
    out.push_str(
        "#\n\
         # Records of aspis.keys.record/1, made of aspis-x509's test keys, which\n\
         # are public and protect nothing. tests/common/mod.rs makes them, and\n\
         # golden.py those with an emergency key, apart from this crate.\n",
    );
    for (name, octets) in golden_records() {
        out += &format!("{name} {}\n", to_hex(&octets));
    }
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/data/golden.txt");
    std::fs::write(path, out).unwrap();
}

#[test]
fn the_format_is_the_one_written_by_hand() {
    assert!(full().octets() == golden("slot-full"));
    let mut first = full();
    for (name, value) in &mut first.0 {
        match *name {
            "wrapping_keys" | "former" | "tail" => *value = vec![0; 4],
            "incarnation" => *value = vec![0, 0, 0, 1],
            "boots" => *value = vec![0; 8],
            "must_renew" => *value = vec![0],
            _ => {}
        }
    }
    assert!(first.octets() == golden("slot-first"));
    let emergency = full().with("tail", &tail(&emergency_tail()));
    assert!(emergency == golden("slot-emergency"));
    let next = full().with("tail", &tail(&next_tail()));
    assert!(next == golden("slot-next"));
}

#[test]
fn a_slot_reads_back() {
    let slot = Slot::decode(&golden("slot-full")).unwrap();
    assert_eq!(slot.public_key(), key("genesis").public);
    assert_eq!(slot.incarnation, NonZeroU32::new(0x0102_0304).unwrap());
    assert_eq!(slot.boots, 0x1112_1314_1516_1718);
    assert!(slot.must_renew);
    assert_eq!(slot.former, (0..16).map(former).collect::<Vec<_>>());
    assert_eq!(
        slot.signs.disk_serial.as_deref(),
        Some(&b"ASPIS-TEST-SERIAL-20"[..])
    );
    assert_eq!(slot.signs.vm_generation, Some([0x77; 16]));
    assert_eq!(slot.key_table, Some(id(0x1_0001, 5)));
    assert_eq!(slot.realm.as_ref().unwrap().as_str(), REALM);
    assert!((0..8).all(|row| slot.wrapping_keys.get(row).is_some()));
    assert_eq!(slot.emergency, None);
    assert!(encoded(&slot).unwrap() == golden("slot-full"));

    let slot = Slot::decode(&golden("slot-emergency")).unwrap();
    let Emergency { realm, key } = slot.emergency.as_ref().unwrap();
    assert_eq!(realm.as_str(), REALM);
    assert_eq!(key.octets(), emergency_octets().1);
    assert_eq!(*key.digest(), sha3_256(key.octets()));
    assert_eq!(slot.realm.as_ref().unwrap().as_str(), REALM);
    assert!(encoded(&slot).unwrap() == golden("slot-emergency"));
    assert_eq!(slot.next, None);

    let slot = Slot::decode(&golden("slot-next")).unwrap();
    assert_eq!(slot.next, Some(2));
    assert_eq!(slot.emergency.as_ref().unwrap().realm.as_str(), REALM);
    assert!(encoded(&slot).unwrap() == golden("slot-next"));

    let slot = Slot::decode(&golden("slot-first")).unwrap();
    assert_eq!(slot.incarnation, NonZeroU32::MIN);
    assert!((0..9).all(|row| slot.wrapping_keys.get(row).is_none()));
    assert_eq!((slot.key_table, slot.boots), (None, 0));
    assert!(encoded(&slot).unwrap() == golden("slot-first"));
}

/// The genesis key opens from the slot, and signs.
#[test]
fn the_genesis_key_opens() {
    let slot = Slot::decode(&golden("slot-full")).unwrap();
    let key = slot.open().unwrap();
    let signature = key.sign(b"statement", b"aspis", &[3; 112]).unwrap();
    let signature = CompositeSignature::from_bytes(&signature.to_bytes()).unwrap();
    key.verifying_key()
        .verify(b"statement", b"aspis", &signature)
        .unwrap();
}

/// Each field changed by itself, to what is refused and how, or to what is
/// another good slot.
#[test]
fn each_field_is_checked() {
    use SlotError::*;
    let slot = full();
    let good = slot.octets();
    let zeros = |n: usize| vec![0u8; n];
    let long_of = |n: usize| long(&vec![7; n]);
    let keys = |rows: &[u8]| {
        let mut out = (rows.len() as u32).to_be_bytes().to_vec();
        for row in rows {
            out.push(*row);
            out.extend(wrapping_octets(*row & 7));
        }
        out
    };
    let formers = |all: &[Uuid]| {
        let mut out = (all.len() as u32).to_be_bytes().to_vec();
        for a in all {
            out.extend(a.octets());
        }
        out
    };
    let own = Uuid::from_octets(slot.get("authority").try_into().unwrap());
    let optional = |tag: u16, value: Vec<u8>| {
        let mut fields = full_tail();
        fields.iter_mut().find(|(t, _)| *t == tag).unwrap().1 = value;
        tail(&fields)
    };
    let mut other = slot.get("authority").to_vec();
    other[15] ^= 1;
    let mut key_of_zeros = keys(&[2]);
    key_of_zeros[5..].fill(0);
    let mut private = slot.get("private_key").to_vec();
    private[4] ^= 1;
    let public = emergency_octets().1;
    let changed = |at: usize, octets: &[u8]| {
        let mut key = public.clone();
        key[at..at + octets.len()].copy_from_slice(octets);
        key
    };
    let emergency_of = |realm: &str, key: &[u8]| tail(&[(16, held(realm.as_bytes(), key))]);
    let emergency = |key: &[u8]| emergency_of("other.test", key);
    let realm = |r: &str| optional(15, long(r.as_bytes()));

    let cases: Vec<(&str, Vec<u8>, SlotError)> = vec![
        ("format", vec![0, 0], Unknown(self::Unknown::Format(0))),
        ("format", vec![0, 2], Unknown(self::Unknown::Format(2))),
        ("format", vec![1, 1], Unknown(self::Unknown::Format(257))),
        ("sealing", vec![1], Unknown(self::Unknown::Sealing(1))),
        ("sealing", vec![255], Unknown(self::Unknown::Sealing(255))),
        (
            "algorithm",
            vec![0, 0],
            Unknown(self::Unknown::Algorithm(0)),
        ),
        (
            "algorithm",
            vec![0, 2],
            Unknown(self::Unknown::Algorithm(2)),
        ),
        ("authority", other, Authority),
        ("authority", vec![0xff; 16], Authority),
        ("private_key", long_of(415), Malformed),
        ("private_key", long_of(417), Malformed),
        ("private_key", long(&[]), Malformed),
        ("private_key", private, Key),
        ("private_key", long(&key("node").private), Key),
        ("public_key", long_of(2349), Malformed),
        ("public_key", long_of(2351), Malformed),
        ("public_key", long_of(2350), Authority),
        ("public_key", long(&key("node").public), Authority),
        ("wrapping_keys", keys(&[1, 0]), Malformed),
        ("wrapping_keys", keys(&[3, 3]), Malformed),
        ("wrapping_keys", keys(&[8]), Malformed),
        ("wrapping_keys", keys(&[0, 255]), Malformed),
        (
            "wrapping_keys",
            keys(&[0, 1, 2, 3, 4, 5, 6, 7, 8]),
            Malformed,
        ),
        ("wrapping_keys", key_of_zeros, Malformed),
        ("incarnation", zeros(4), Malformed),
        // Not more than the 16 former ones.
        ("incarnation", vec![0, 0, 0, 16], Malformed),
        ("must_renew", vec![2], Malformed),
        ("former", formers(&[own]), Malformed),
        ("former", formers(&[Uuid::from_octets([1; 16])]), Malformed),
        (
            "former",
            formers(&(0..17).map(former).collect::<Vec<_>>()),
            Malformed,
        ),
        ("tail", optional(12, long(&[])), Malformed),
        ("tail", optional(12, long_of(21)), Malformed),
        ("tail", optional(13, long_of(15)), Malformed),
        ("tail", optional(13, long_of(17)), Malformed),
        ("tail", optional(14, zeros(31)), Malformed),
        ("tail", realm(""), Malformed),
        ("tail", realm("test"), Malformed),
        ("tail", realm("Realm.test"), Malformed),
        ("tail", realm("none.invalid"), Malformed),
        ("tail", optional(15, long(b"realm\xff.test")), Malformed),
        // A field of a later minor, which would have a later format too.
        ("tail", tail(&[(18, vec![1])]), Malformed),
        // The next key's row is one of the eight, in one octet.
        ("tail", tail(&[(17, vec![8])]), Malformed),
        ("tail", tail(&[(17, vec![255])]), Malformed),
        ("tail", tail(&[(17, vec![])]), Malformed),
        ("tail", tail(&[(17, vec![0, 1])]), Malformed),
        ("tail", emergency(&[]), Malformed),
        ("tail", emergency(&public[1..]), Malformed),
        ("tail", emergency(&[&public[..], &[0]].concat()), Malformed),
        // ML-KEM's coefficients are under its modulus, 3,329: the first, and
        // the last of the 768.
        ("tail", emergency(&changed(0, &[0x01, 0x0d])), Malformed),
        ("tail", emergency(&changed(1150, &[0x10, 0xd0])), Malformed),
        ("tail", emergency(&changed(0, &[0xff; 1216])), Malformed),
        // It has a realm, by its own rules, and nothing behind it.
        ("tail", emergency_of("", &public), Malformed),
        ("tail", emergency_of("test", &public), Malformed),
        ("tail", emergency_of("Realm.test", &public), Malformed),
        ("tail", tail(&[(16, long(&public))]), Malformed),
        (
            "tail",
            tail(&[(16, [held(b"realm.test", &public), vec![0]].concat())]),
            Malformed,
        ),
        (
            "tail",
            tail(&[full_tail()[1].clone(), full_tail()[0].clone()]),
            Malformed,
        ),
    ];
    for (n, (name, value, want)) in cases.into_iter().enumerate() {
        let changed = slot.with(name, &value);
        assert!(changed != good);
        let got = match Slot::decode(&changed) {
            Ok(slot) => slot.open().err(),
            Err(e) => Some(e),
        };
        assert_eq!(got, Some(want), "case {n}, {name}");
    }

    for (name, value) in [
        ("wrapping_keys", keys(&[0, 7])),
        ("incarnation", vec![0, 0, 0, 17]),
        ("incarnation", vec![0xff; 4]),
        ("boots", vec![0xff; 8]),
        ("must_renew", vec![0]),
        ("former", formers(&[former(1)])),
        ("tail", optional(12, long(b"x"))),
        ("tail", tail(&[])),
        ("tail", tail(&emergency_tail())),
        ("tail", tail(&next_tail())),
        ("tail", tail(&[(17, vec![0])])),
        ("tail", tail(&[(17, vec![7])])),
        // Alone, and one with 3,328 for the last coefficient.
        ("tail", emergency(&public)),
        ("tail", emergency(&changed(1150, &[0x00, 0xd0]))),
    ] {
        let changed = slot.with(name, &value);
        let slot = Slot::decode(&changed).expect(name);
        assert!(encoded(&slot).unwrap() == changed, "{name}");
        assert!(slot.open().is_ok(), "{name}");
    }
}

/// The checks go in one order: a slot with every fault names the first.
#[test]
fn the_checks_have_one_order() {
    let mut slot = full();
    let steps: [(&str, Vec<u8>, SlotError); 6] = [
        ("private_key", long(&key("node").private), SlotError::Key),
        ("authority", vec![9; 16], SlotError::Authority),
        ("must_renew", vec![9], SlotError::Malformed),
        (
            "algorithm",
            vec![0, 9],
            SlotError::Unknown(Unknown::Algorithm(9)),
        ),
        ("sealing", vec![9], SlotError::Unknown(Unknown::Sealing(9))),
        ("format", vec![0, 9], SlotError::Unknown(Unknown::Format(9))),
    ];
    for (name, value, want) in steps {
        slot.0.iter_mut().find(|(n, _)| *n == name).unwrap().1 = value;
        let got = match Slot::decode(&slot.octets()) {
            Ok(slot) => slot.open().err(),
            Err(e) => Some(e),
        };
        assert_eq!(got, Some(want), "{name}");
    }
    let mut long = slot.octets();
    long.resize(MAX_LEN + 1, 0);
    assert_eq!(refusal(&long), SlotError::Length);
}

#[test]
fn lengths_are_bounded() {
    // 8,192 octets are read, and what is after the record is refused; 8,193
    // aren't looked at.
    let mut octets = golden("slot-full");
    octets.resize(MAX_LEN, 0);
    assert_eq!(MAX_LEN, 8192);
    assert_eq!(refusal(&octets), SlotError::Malformed);
    octets.push(0);
    assert_eq!(refusal(&octets), SlotError::Length);
    // A record of a later version may fill the slot.
    octets.truncate(MAX_LEN);
    octets[1] = 2;
    assert_eq!(refusal(&octets), SlotError::Unknown(Unknown::Format(2)));
    // Every cut is refused, and none is taken for another version's.
    let good = golden("slot-full");
    for len in 0..good.len() {
        assert_eq!(refusal(&good[..len]), SlotError::Malformed, "{len}");
    }
}

/// What a slot takes: 2,820 octets at first, 5,179 at most.
#[test]
fn a_slot_is_far_under_its_bound() {
    let label = "a".repeat(63);
    let realm = format!("{label}.{label}.{label}.{}", "a".repeat(57));
    assert_eq!(realm.len(), 249);
    let most = encoded(&next_slot(&realm)).unwrap();
    println!(
        "slot: first {}, full {}, most {}; rows {} and {}",
        golden("slot-first").len(),
        golden("slot-full").len(),
        most.len(),
        golden("row-operational").len(),
        golden("row-tree").len(),
    );
    assert_eq!(golden("slot-first").len(), 2_820);
    assert_eq!(encoded(&full_slot(&realm)).unwrap().len(), 3_693);
    assert_eq!(most.len(), 5_179);
    assert!(Slot::decode(&most).is_ok());
}

/// A slot that this version wouldn't read isn't written.
#[test]
fn what_is_out_of_bounds_is_not_written() {
    let good = || full_slot(REALM);
    assert!(good().encode().is_some());
    type Change = (&'static str, fn(&mut Slot));
    let changes: [Change; 7] = [
        ("a next key in a ninth row", |s| s.next = Some(8)),
        ("no serial", |s| s.signs.disk_serial = Some(vec![])),
        ("a long serial", |s| {
            s.signs.disk_serial = Some(vec![1; 21]);
        }),
        ("17 former authorities", |s| {
            s.former = (0..=MAX_FORMER as u8).map(former).collect();
        }),
        ("an incarnation too low", |s| {
            s.incarnation = NonZeroU32::new(16).unwrap();
        }),
        ("itself as a former one", |s| s.former[3] = s.authority()),
        ("a former one that no key gives", |s| {
            s.former[0] = Uuid::from_octets([0xff; 16]);
        }),
    ];
    for (name, change) in changes {
        let mut slot = good();
        change(&mut slot);
        assert!(slot.encode().is_none(), "{name}");
    }
}

#[test]
fn wrapping_keys_are_by_row() {
    assert!(WrappingKey::new(&[0; 32]).is_none(), "nobody filled it");
    let mut keys = WrappingKeys::default();
    assert!(keys.set(5, Some(wrapping_key(5))));
    assert!(!keys.set(8, Some(wrapping_key(5))));
    let again = keys.again();
    assert!(keys.set(5, None));
    assert!(keys.get(5).is_none());
    assert!((0..8).all(|row| again.get(row).is_some() == (row == 5)));
    // A slot with a key taken out holds none of its octets.
    let mut slot = full_slot(REALM);
    let has = |slot: &Slot| {
        let octets = encoded(slot).unwrap();
        octets.windows(32).any(|w| w == wrapping_octets(3))
    };
    assert!(has(&slot));
    assert!(slot.wrapping_keys.set(3, None));
    assert!(!has(&slot));
}

/// A signature by each purpose's key fails under every other context, and all
/// have the empty one but the tree's: certificates, TLS and tokens need it.
#[test]
fn each_purpose_has_its_context() {
    let key = key("tree").open();
    let mut contexts = Vec::new();
    for purpose in Purpose::ALL {
        assert_eq!(Purpose::from_number(purpose.number()), Some(purpose));
        let signature = key.sign(b"root", purpose.context(), &[5; 112]).unwrap();
        for other in Purpose::ALL {
            let right = key
                .verifying_key()
                .verify(b"root", other.context(), &signature)
                .is_ok();
            assert_eq!(
                right,
                purpose.context() == other.context(),
                "{purpose:?} under {other:?}'s"
            );
        }
        contexts.push(purpose.context());
    }
    assert_eq!(
        contexts,
        [&b""[..], b"", b"", b"aspis.tree.root/1", b"", b""]
    );
    assert_eq!(Purpose::ALL.map(|p| p.number().0), [1, 2, 3, 4, 5, 6]);
    for number in [0, 7, 255] {
        let number = aspis_interfaces::aspis::keys::record::v1::types::Purpose(number);
        assert_eq!(Purpose::from_number(number), None);
    }
}

/// The table's ID may be of any class: storage chose it.
#[test]
fn the_key_table_is_any_object() {
    let mut slot = first_slot();
    slot.key_table = Some(ObjectId::from_octets([0xee; 32]));
    let octets = encoded(&slot).unwrap();
    assert_eq!(
        Slot::decode(&octets).unwrap().key_table,
        Some(ObjectId::from_octets([0xee; 32]))
    );
}
