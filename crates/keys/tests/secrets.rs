// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! No secret is printed, and no refusal says anything of one.

mod common;

use std::fmt::Debug;

use aspis_crypto::composite::CompositeSigningKey;
use aspis_keys::{Page, PrivateKey, Record, Slot};
use common::*;

/// Whether `text` shows 4 octets in a row of any secret, as hex or as
/// `Debug` prints octets.
fn shows(text: &str, secrets: &[&[u8]]) -> bool {
    let plain: String = text
        .to_lowercase()
        .split([',', ' ', '\n', '_'])
        .collect::<Vec<_>>()
        .join(" ");
    let words: String = plain.split_whitespace().collect::<Vec<_>>().join(" ");
    secrets.iter().any(|secret| {
        secret.windows(4).any(|w| {
            let decimal: Vec<_> = w.iter().map(u8::to_string).collect();
            let spaced: Vec<_> = w.iter().map(|b| format!("{b:02x}")).collect();
            words.contains(&decimal.join(" ")) || words.contains(&spaced.concat())
        })
    })
}

fn print(value: &dyn Debug) -> [String; 2] {
    [format!("{value:?}"), format!("{value:#?}")]
}

#[test]
fn no_type_prints_a_secret() {
    let genesis = key("genesis");
    let wrapping: Vec<_> = (0..8).map(wrapping_octets).collect();
    let mut secrets: Vec<&[u8]> = vec![&genesis.private, &key("tree").private];
    secrets.extend(wrapping.iter().map(|k| &k[..]));

    // The search finds one that is printed.
    for text in print(&&genesis.private[..]) {
        assert!(shows(&text, &secrets));
    }
    assert!(shows(&to_hex(&wrapping[2]), &secrets));

    let slot = full_slot(REALM);
    let record = slot.encode().unwrap();
    let row = tree_row();
    let sealed = golden("row-tree");
    let sealed = &sealed[sealed.len() - 22 - 432..sealed.len() - 22];
    secrets.push(sealed);
    let open: Box<CompositeSigningKey> = row.open(&wrapping_key(3)).unwrap();
    let private = PrivateKey::of(&open);
    let page = Page::Key(row.clone());
    let values: [(&str, &dyn Debug); 9] = [
        ("slot", &slot),
        ("wrapping keys", &slot.wrapping_keys),
        ("wrapping key", &wrapping_key(3)),
        ("record", &record),
        ("private key", &private),
        ("open key", &open),
        ("row", &row),
        ("page", &page),
        ("a copy", &Record::zeros(3)),
    ];
    for (name, value) in values {
        for text in print(value) {
            assert!(!shows(&text, &secrets), "{name} prints a secret");
        }
    }
    assert_eq!(format!("{:?}", wrapping_key(3)), "WrappingKey(..)");
    assert_eq!(format!("{private:?}"), "PrivateKey(..)");
    assert_eq!(format!("{record:?}"), "Record(..)");
}

/// The refusals of changed slots, of which none shows an octet of a key.
#[test]
fn no_refusal_shows_a_secret() {
    let good = golden("slot-full");
    let secrets: [&[u8]; 1] = [&key("genesis").private];
    for at in 0..good.len() {
        let mut changed = good.clone();
        changed[at] ^= 0x80;
        if let Err(e) = Slot::decode(&changed) {
            assert!(!shows(&format!("{e:?}"), &secrets), "octet {at}");
        }
    }
}
