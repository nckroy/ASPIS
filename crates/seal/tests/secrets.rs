// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What each secret type promises (ADR 0069, rule 5): it says that it clears
//! itself on drop, compares in constant time, and prints none of its octets.
//! That it does clear itself is tested in `crates/rt/tests/seal_secrets.rs`,
//! which may use `unsafe` to look at freed memory. That none is `Clone` or
//! `Copy` is checked by review of their definitions.

mod common;

use aspis_seal::prompt::Key;
use aspis_seal::{
    DataKey, DiskWrappingKey, HeldSlotKey, Phrase, SealCost, UnlockKey, WrappingKey,
    disk::DiskPage,
    lock::{LockKey, VolumeKey},
    page,
    slot::{PAGE_LEN, SlotKey, SlotPage},
};
use common::{data_key, salt, step, weak_next, weak_unlock_key, wrapping_key};
use subtle::ConstantTimeEq;
use zeroize::ZeroizeOnDrop;

#[test]
fn secret_types_at_a_weak_cost() {
    fn zod<T: ZeroizeOnDrop>() {}
    fn ct<T: ConstantTimeEq + Eq>() {}
    zod::<UnlockKey>();
    zod::<WrappingKey>();
    zod::<DiskWrappingKey>();
    zod::<HeldSlotKey>();
    zod::<DataKey>();
    zod::<Phrase>();
    ct::<UnlockKey>();
    ct::<WrappingKey>();
    ct::<DiskWrappingKey>();
    ct::<HeldSlotKey>();
    ct::<SlotKey<'_>>();
    ct::<VolumeKey<'_>>();
    ct::<LockKey<'_>>();
    ct::<DataKey>();
    ct::<Phrase>();
    // The memory of a derivation, which SealCost::reserve gives.
    fn cleared<T: ZeroizeOnDrop>(_: &T) {}
    cleared(&SealCost::weak_for_tests().reserve().unwrap());
}

#[test]
fn debug_prints_no_secret_at_a_weak_cost() {
    let mut phrase = Phrase::new();
    for c in "~~~~~~~~~~~~~~~~".chars() {
        phrase.push(c);
    }
    let next = weak_next(b"~~~~~~~~~~~~~~~~", salt(1), step(2));
    let mut octets = [0; page::LEN];
    page::write(&mut octets, Some(&data_key(0x5a)), Some(&next));
    for (printed, expected) in [
        (format!("{phrase:?}"), "Phrase(..)"),
        (format!("{:?}", Key::Char('~')), "Key(..)"),
        (format!("{:?}", data_key(0x5a)), "DataKey(..)"),
        (format!("{:?}", wrapping_key(0x5a)), "WrappingKey(..)"),
        (
            format!("{:?}", weak_unlock_key(b"~~~", &salt(1)).unwrap()),
            "UnlockKey(..)",
        ),
        (
            format!("{:?}", VolumeKey::new(&[0x5a; 32]).unwrap()),
            "VolumeKey(..)",
        ),
        (
            format!("{:?}", LockKey::new(&[0x5a; 32]).unwrap()),
            "LockKey(..)",
        ),
        (
            format!(
                "{:?}",
                weak_unlock_key(b"~~~", &salt(1))
                    .unwrap()
                    .disk_wrapping_key(&step(2))
            ),
            "DiskWrappingKey(..)",
        ),
        (
            format!(
                "{:?}",
                weak_unlock_key(b"~~~", &salt(1))
                    .unwrap()
                    .slot_key(&step(2))
            ),
            "HeldSlotKey(..)",
        ),
        (
            format!("{:?}", SlotKey::new(&[0x5a; 32]).unwrap()),
            "SlotKey(..)",
        ),
    ] {
        assert_eq!(printed, expected);
    }
    let printed = format!("{:?}", page::read(&octets).unwrap());
    assert!(printed.contains("DataKey(..)") && printed.contains("WrappingKey(..)"));
    assert!(!printed.contains("90, 90"), "{printed}");

    let (present, next) = ([0x5a; 32], [0x5b; 32]);
    let mut octets = [0; PAGE_LEN];
    let next = SlotKey::new(&next).unwrap();
    SlotPage::write(&mut octets, SlotKey::new(&present).unwrap(), Some(next));
    assert_eq!(
        format!("{:?}", SlotPage::read(&octets).unwrap()),
        "SlotPage { present: Some(SlotKey(..)), next: Some(SlotKey(..)) }"
    );

    // A view of the disk's page says what is there, and none of it.
    let mut octets = [0; page::LEN];
    let mut view = DiskPage::make(&mut octets);
    view.place().fill(0x5a);
    view.keep_key().unwrap();
    assert_eq!(
        format!("{view:?}"),
        "DiskPage { has_key: true, has_next: false, .. }"
    );
    let following = format!("{:?}", view.split().unwrap());
    assert_eq!(
        following,
        "(Some(VolumeKey(..)), Following { is_there: false, .. })"
    );
}

#[test]
fn equality_sees_every_octet_at_a_weak_cost() {
    let own = [7; 32];
    for at in 0..32 {
        let mut other = own;
        other[at] ^= 0x80;
        assert_ne!(DataKey::new(&own).unwrap(), DataKey::new(&other).unwrap());
        assert_ne!(VolumeKey::new(&own), VolumeKey::new(&other));
        assert_ne!(LockKey::new(&own), LockKey::new(&other));
        assert_ne!(SlotKey::new(&own), SlotKey::new(&other));
        let keys = (WrappingKey::new(&own), WrappingKey::new(&other));
        assert_ne!(keys.0.unwrap(), keys.1.unwrap());
    }
    assert_eq!(data_key(7), data_key(7));
    assert_eq!(wrapping_key(7), wrapping_key(7));
    let unlock = |n| weak_unlock_key(b"any words", &salt(n)).unwrap();
    assert_eq!(unlock(1), unlock(1));
    assert_ne!(unlock(1), unlock(2));
    assert_eq!(unlock(1).slot_key(&step(3)), unlock(1).slot_key(&step(3)));
    assert_ne!(unlock(1).slot_key(&step(3)), unlock(1).slot_key(&step(4)));
}
