// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The page that is handed on: its golden octets, and which pages are read.
//! That a change can be cut off anywhere is tested in `src/page.rs`, which
//! sees each write.

mod common;

use aspis_seal::page::{LEN, Page, clear, clear_next, read, replace_data_key, write};
use aspis_seal::{DataKey, Error, Next, Salt, SealCost, Step, UnlockKey};
use common::{array, data_key, golden, number, salt, step, weak_next};

fn page(present: Option<&DataKey>, next: Option<&Next>) -> [u8; LEN] {
    let mut page = [0; LEN];
    write(&mut page, present, next);
    page
}

#[test]
fn golden_octets_at_the_real_cost() {
    let cost = SealCost::check(number("memory_kib"), number("passes")).unwrap();
    let salt = Salt::new(array("salt")).unwrap();
    let mut memory = cost.reserve().unwrap();
    let unlock = UnlockKey::derive(&golden("passphrase"), &salt, cost, &mut memory).unwrap();
    let data = DataKey::new(&array("data_key")).unwrap();
    let next = || Next::new(&unlock, cost, salt, Step::new(array("step")).unwrap());

    for (name, present, there) in [
        ("page_neither", false, false),
        ("page_present", true, false),
        ("page_next", false, true),
        ("page_both", true, true),
    ] {
        let whole = Page {
            present: present.then(|| DataKey::new(&array("data_key")).unwrap()),
            next: there.then(next),
        };
        let octets = page(whole.present.as_ref(), whole.next.as_ref());
        assert_eq!(octets, array::<LEN>(name), "{name}");
        assert_eq!(read(&octets), Ok(whole), "{name}");
    }
    // What a change and the clearings leave.
    let mut both: [u8; LEN] = array("page_both");
    replace_data_key(&mut both, &data).unwrap();
    assert_eq!(both, array::<LEN>("page_present"));
    let mut first: [u8; LEN] = array("page_next");
    replace_data_key(&mut first, &data).unwrap();
    assert_eq!(first, array::<LEN>("page_present"));
    let mut both: [u8; LEN] = array("page_both");
    clear_next(&mut both);
    assert_eq!(both, array::<LEN>("page_present"));
    clear(&mut both);
    assert_eq!(both, array::<LEN>("page_neither"));
}

#[test]
fn an_unknown_page_is_refused_at_a_weak_cost() {
    let whole = page(
        Some(&data_key(1)),
        Some(&weak_next(b"any words", salt(2), step(3))),
    );
    assert!(read(&whole).is_ok());
    assert_eq!(read(&[0; LEN]), Err(Error::Format));
    assert_eq!(read(&[0xff; LEN]), Err(Error::Format));
    // Any bit of magic, version, the unknown flags and the zeros after them.
    for bit in (0..16 * 8).filter(|bit| ![80, 81].contains(bit)) {
        let mut other = whole;
        other[bit / 8] ^= 1 << (bit % 8);
        assert_eq!(read(&other), Err(Error::Format), "bit {bit}");
    }
}

/// A field whose flag is absent isn't there, whatever its octets are.
#[test]
fn a_field_without_its_flag_is_not_there_at_a_weak_cost() {
    let next = weak_next(b"any words", salt(2), step(3));
    let data = data_key(1);
    let whole = page(Some(&data), Some(&next));
    for fill in [0, 0x5a, 0xff] {
        let mut no_data = whole;
        no_data[10] = 2;
        no_data[16..48].fill(fill);
        let read_page = read(&no_data).unwrap();
        assert_eq!(
            (read_page.present, read_page.next.as_ref()),
            (None, Some(&next))
        );

        let mut no_next = whole;
        no_next[10] = 1;
        no_next[48..].fill(fill);
        let read_page = read(&no_next).unwrap();
        assert_eq!(
            (read_page.present.as_ref(), read_page.next),
            (Some(&data), None)
        );

        let mut neither = whole;
        neither[10] = 0;
        neither[16..].fill(fill);
        let empty = Page {
            present: None,
            next: None,
        };
        assert_eq!(read(&neither), Ok(empty));
    }
    // With its flag, zeros aren't a value.
    for field in [16..48, 48..64, 72..88, 88..120] {
        let mut zeros = whole;
        zeros[field.clone()].fill(0);
        assert_eq!(read(&zeros), Err(Error::Zero), "{field:?}");
    }
}

#[test]
fn a_page_without_a_next_envelope_keeps_its_data_key() {
    let mut present = page(Some(&data_key(1)), None);
    let before = present;
    assert_eq!(
        replace_data_key(&mut present, &data_key(2)),
        Err(Error::NoNext)
    );
    assert_eq!(present, before);
}
