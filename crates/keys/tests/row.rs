// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A row of the key table: it opens under its own wrapping key, unchanged,
//! or not at all.

mod common;

use aspis_keys::{
    About, Page, Purpose, Row, RowError, Slot, Unknown, WrappingKey,
    row::{Date, PAGE},
};
use aspis_object_id::ObjectId;
use common::*;

/// The golden row of the tree's key, field by field.
fn tree() -> Fields {
    let octets = golden("row-tree");
    let wrapped = octets[octets.len() - 22 - 432..octets.len() - 22].to_vec();
    let fields = Fields(vec![
        ("format", vec![0, 1]),
        ("state", vec![1]),
        ("algorithm", vec![0, 1]),
        ("purpose", vec![4]),
        ("incarnation", vec![0, 0, 0, 2]),
        ("key", id(0x2_0003, 0x000f).octets().to_vec()),
        ("public_key", long(&key("tree").public)),
        ("nonce", nonce(3).to_vec()),
        ("wrapped", long(&wrapped)),
        ("tail", tail(&[(10, date(1_798_000_000, 999_999_999))])),
    ]);
    assert!(fields.octets() == octets, "the format, by hand");
    fields
}

fn date(seconds: i64, nanos: u32) -> Vec<u8> {
    [&seconds.to_be_bytes()[..], &nanos.to_be_bytes()].concat()
}

/// Reads a row and opens it: what S does with one.
fn load(row: &[u8], key: Option<&WrappingKey>) -> Result<Option<Row>, RowError> {
    match Page::read(&page_of(row), key.is_some())? {
        Page::Key(row) => {
            row.open(key.unwrap())?;
            Ok(Some(row))
        }
        Page::Empty | Page::Destroyed => Ok(None),
    }
}

#[test]
fn a_row_opens_with_its_own_wrapping_key() {
    for (name, row, purpose) in [
        ("tree", 3, Purpose::Tree),
        ("node", 0, Purpose::Operational),
    ] {
        let golden = golden(if row == 3 {
            "row-tree"
        } else {
            "row-operational"
        });
        let read = load(&golden, Some(&wrapping_key(row))).unwrap().unwrap();
        assert_eq!(read.about().purpose, purpose);
        assert_eq!(read.about().key, id(0x2_0000 + u64::from(row), 0x000f));
        assert_eq!(read.about().incarnation.get(), 2);
        assert_eq!(read.public_key(), key(name).public);
        let open = read.open(&wrapping_key(row)).unwrap();
        assert!(open.to_bytes()[..] == key(name).private, "{name}");
        assert!(read.page().unwrap()[..] == page_of(&golden));
    }
}

/// No field can be changed: not one that is read, and not one bit of any.
#[test]
fn each_field_is_bound_to_the_key() {
    let row = tree();
    let wrapping = wrapping_key(3);
    let damaged = |name: &str, value: Vec<u8>| (name.to_string(), value, RowError::Damaged);
    let unknown =
        |name: &str, value: Vec<u8>, what| (name.to_string(), value, RowError::Unknown(what));
    let mut cases = vec![
        unknown("format", vec![0, 0], Unknown::Format(0)),
        unknown("format", vec![0, 2], Unknown::Format(2)),
        unknown("state", vec![0], Unknown::State(0)),
        unknown("state", vec![2], Unknown::State(2)),
        unknown("algorithm", vec![0, 2], Unknown::Algorithm(2)),
        unknown("purpose", vec![0], Unknown::Purpose(0)),
        unknown("purpose", vec![5], Unknown::Purpose(5)),
        damaged("incarnation", vec![0; 4]),
        // Another incarnation, older and newer.
        damaged("incarnation", vec![0, 0, 0, 1]),
        damaged("incarnation", vec![0, 0, 0, 3]),
        damaged("public_key", long(&key("node").public)),
        damaged("public_key", long(&key("tree").public[1..])),
        damaged("nonce", nonce(2).to_vec()),
        damaged("nonce", vec![0; 12]),
        damaged("wrapped", long(&[])),
        damaged("wrapped", long(&[1; 431])),
        damaged("wrapped", long(&[1; 432])),
        damaged("wrapped", long(&[1; 433])),
        damaged("tail", tail(&[])),
        damaged("tail", tail(&[(10, date(1_798_000_001, 999_999_999))])),
        damaged("tail", tail(&[(10, date(0, 1_000_000_000))])),
        damaged("tail", tail(&[(11, vec![1])])),
    ];
    // Every other purpose, and every other key.
    cases.extend((1..4).map(|p| damaged("purpose", vec![p])));
    cases.extend(
        [(0x2_0004, 0x000f), (0x2_0003, 0x0005)]
            .map(|(sequence, class)| damaged("key", id(sequence, class).octets().to_vec())),
    );
    for (n, (name, value, want)) in cases.into_iter().enumerate() {
        let changed = row.with(&name, &value);
        assert_eq!(load(&changed, Some(&wrapping)), Err(want), "{n}, {name}");
    }

    // One bit of every octet of the short fields, and of some of the long
    // ones.
    let good = row.octets();
    for at in (0..good.len()).filter(|at| *at < 48 || at % 7 == 0 || at + 480 > good.len()) {
        let mut changed = good.clone();
        changed[at] ^= 1 << (at % 8);
        assert!(load(&changed, Some(&wrapping)).is_err(), "octet {at}");
    }
}

/// Rows that change places, and a row under another row's wrapping key.
#[test]
fn a_row_opens_in_no_other_row() {
    let (node, tree) = (golden("row-operational"), golden("row-tree"));
    for (row, own) in [(&node, 0), (&tree, 3)] {
        for other in 0..8 {
            let got = load(row, Some(&wrapping_key(other)));
            assert_eq!(got.is_ok(), other == own, "row {own} in {other}");
            if other != own {
                assert_eq!(got, Err(RowError::Damaged));
            }
        }
    }
}

/// A row without a wrapping key is destroyed, whatever is left of it, and
/// not damaged. But a later version's isn't.
#[test]
fn a_row_without_a_wrapping_key_is_destroyed() {
    let good = page_of(&golden("row-tree"));
    let mut cut = good.clone();
    cut[1000..].fill(0);
    let mut noise = good.clone();
    noise[..512].fill(0xff);
    for (name, page) in [("whole", &good), ("cut", &cut), ("noise", &noise)] {
        assert_eq!(Page::read(page, false), Ok(Page::Destroyed), "{name}");
    }
    assert_eq!(Page::read(&cut, true), Err(RowError::Damaged));
    assert_eq!(Page::read(&noise, true), Err(RowError::Damaged));
    let later = page_of(&tree().with("format", &[0, 2]));
    for has in [true, false] {
        assert_eq!(
            Page::read(&later, has),
            Err(RowError::Unknown(Unknown::Format(2)))
        );
        assert_eq!(Page::read(&[0; PAGE], has), Ok(Page::Empty));
    }

    // With the slot: the key is gone from it, and the row's page still has
    // all it had.
    let mut slot = Slot::decode(&golden("slot-full")).unwrap();
    assert!(slot.wrapping_keys.set(3, None));
    let slot = Slot::decode(slot.encode().unwrap().octets()).unwrap();
    let has = slot.wrapping_keys.get(3).is_some();
    assert_eq!(Page::read(&good, has), Ok(Page::Destroyed));
}

/// The checks go in one order: a row with every fault names the first.
#[test]
fn the_checks_have_one_order() {
    let mut row = tree();
    for (name, value, want) in [
        ("purpose", 9, Unknown::Purpose(9)),
        ("algorithm", 9, Unknown::Algorithm(9)),
        ("state", 9, Unknown::State(9)),
        ("format", 9, Unknown::Format(9)),
    ] {
        let (_, at) = row.0.iter_mut().find(|(n, _)| *n == name).unwrap();
        *at.last_mut().unwrap() = value;
        assert_eq!(
            load(&row.octets(), Some(&wrapping_key(3))),
            Err(RowError::Unknown(want)),
            "{name}"
        );
    }
}

#[test]
fn a_page_holds_one_row_and_zeros() {
    let good = page_of(&golden("row-tree"));
    let damaged = Err(RowError::Damaged);
    assert_eq!(Page::read(&good[..PAGE - 1], true), damaged);
    assert_eq!(Page::read(&[&good[..], &[0]].concat(), true), damaged);
    assert_eq!(Page::read(&[], true), damaged);
    for at in [PAGE - 1, good.iter().rposition(|b| *b != 0).unwrap() + 2] {
        let mut page = good.clone();
        page[at] = 1;
        assert_eq!(Page::read(&page, true), damaged, "octet {at}");
    }
    for length in [0u32, 1, 4, 5, 2881, 4092, 4093, u32::MAX] {
        let mut page = good.clone();
        page[..4].copy_from_slice(&length.to_be_bytes());
        assert_eq!(Page::read(&page, true), damaged, "length {length}");
    }
}

/// A sealed row whose private and public keys aren't one pair: only who
/// has the wrapping key could make one.
#[test]
fn a_pair_that_is_not_one_is_refused() {
    use aspis_crypto::aead::ChaCha20Poly1305Key;
    let mut row = tree();
    let seal = |row: &Fields, private: &[u8]| {
        let data = row.with("wrapped", &[0; 4]);
        let mut out = vec![0; 432];
        ChaCha20Poly1305Key::from_bytes(&wrapping_octets(3))
            .seal(&nonce(3), &data, private, &mut out)
            .unwrap();
        row.with("wrapped", &long(&out))
    };
    // The associated data is the row's octets with `wrapped` empty.
    assert!(seal(&row, &key("tree").private) == golden("row-tree"));
    let wrapping = wrapping_key(3);
    let node = &key("node").private;
    assert_eq!(
        load(&seal(&row, node), Some(&wrapping)),
        Err(RowError::Damaged)
    );
    let (_, public) = row.0.iter_mut().find(|(n, _)| *n == "public_key").unwrap();
    *public = long(&key("node").public);
    assert!(load(&seal(&row, node), Some(&wrapping)).is_ok());
    assert_eq!(
        load(&seal(&row, &key("tree").private), Some(&wrapping)),
        Err(RowError::Damaged)
    );
    *row.0.iter_mut().find(|(n, _)| *n == "public_key").unwrap() = ("public_key", long(&[7; 2350]));
    assert_eq!(
        load(&seal(&row, node), Some(&wrapping)),
        Err(RowError::Damaged)
    );
}

/// A row that this version wouldn't read isn't written.
#[test]
fn what_is_out_of_bounds_is_not_sealed() {
    let tree = key("tree").open();
    let seal = |about: About, nonce: [u8; 12]| Row::seal(about, &tree, &wrapping_key(1), &nonce);
    let good = || about(1, Purpose::Tree);
    assert!(seal(good(), nonce(1)).is_some());
    assert!(seal(good(), [0; 12]).is_none(), "a nonce nobody filled");
    let of = |key: ObjectId| About { key, ..good() };
    assert!(seal(of(id(1, 0x0005)), nonce(1)).is_none(), "its class");
    for (at, what) in [(24, "its version"), (6, "its authority")] {
        let mut octets = good().key.octets();
        octets[at] = 0;
        let about = of(ObjectId::from_octets(octets));
        assert!(seal(about, nonce(1)).is_none(), "{what}");
    }
    let dated = About {
        created: Some(Date {
            seconds: 0,
            nanos: 1_000_000_000,
        }),
        ..good()
    };
    assert!(seal(dated, nonce(1)).is_none(), "a date");
}

/// Two writes of one key, as `confirm` makes them, have two nonces and
/// share no ciphertext.
#[test]
fn a_fresh_nonce_changes_the_ciphertext() {
    let (key, wrapping) = (key("tree").open(), wrapping_key(3));
    let write = |nonce: [u8; 12]| {
        let row = Row::seal(about(3, Purpose::Tree), &key, &wrapping, &nonce).unwrap();
        assert!(row.open(&wrapping).is_ok());
        row_octets(&row.page().unwrap()[..])
    };
    let (a, b) = (write([1; 12]), write([2; 12]));
    let wrapped = |row: &[u8]| row[row.len() - 436..row.len() - 4].to_vec();
    let (a, b) = (wrapped(&a), wrapped(&b));
    let same = a.iter().zip(&b).filter(|(a, b)| a == b).count();
    assert!(same < 16, "{same} octets the same");
}
