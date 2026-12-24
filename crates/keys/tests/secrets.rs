// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! No secret is printed, and no refusal says anything of one.

mod common;

use std::fmt::Debug;

use aspis_crypto::composite::CompositeSigningKey;
use aspis_keys::service::{Client, Which};
use aspis_keys::{Page, PrivateKey, Record, RecoveryKey, RootFile, Slot};
use common::model::*;
use common::*;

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

    let slot = emergency_slot(REALM);
    let record = slot.encode().unwrap();
    let row = tree_row();
    let sealed = golden("row-tree");
    let sealed = &sealed[sealed.len() - 22 - 432..sealed.len() - 22];
    secrets.push(sealed);
    let open: Box<CompositeSigningKey> = row.open(&wrapping_key(3)).unwrap();
    let private = PrivateKey::of(&open);
    let page = Page::Key(row.clone());
    let (emergency, _) = emergency_octets();
    secrets.push(&emergency);
    let both = root_secrets("tree");
    let values: [(&str, &dyn Debug); 11] = [
        ("emergency secret", &both.emergency),
        ("root secrets", &both),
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
    assert_eq!(format!("{:?}", both.emergency), "EmergencySecret(..)");
    // The public key shows the first octets of its digest.
    let shown = format!("{:?}", slot.emergency.as_ref().unwrap().key);
    let digest = to_hex(emergency_key().digest());
    assert_eq!(shown, format!("EmergencyKey({}..)", &digest[..16]));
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

/// The disk never has the emergency secret, nor the root key or the recovery
/// key, at any point of a founding, and neither does what the service says.
/// The file has both secrets only encrypted. What is left on the stack and in
/// freed memory is `crates/rt/tests/root_key_stack.rs`' business.
#[test]
fn the_emergency_secret_is_in_no_place_but_the_file() {
    let world = World::new(1);
    let mut keys = world.start(true);
    settle(&mut keys);
    let us = Client(1);
    let mut said = String::new();
    let mut disks = vec![world.see().disk.clone()];
    let saved = save_root(&mut keys, us, about_root()).unwrap();
    said += &format!("{keys:?} {:?}", keys.status());
    disks.push(world.see().disk.clone());
    keys.end_root(us).unwrap();
    keys.certify_node(
        REALM,
        1_800_000_000,
        Some(&saved.emergency),
        Which::Operational,
    )
    .unwrap();
    settle(&mut keys);
    said += &format!("{keys:?} {:?} {:?}", keys.status(), world.see().notes);
    disks.push(world.see().disk.clone());

    let recovery = RecoveryKey::new(&saved.recovery).unwrap();
    let file = RootFile::read(&saved.file).unwrap();
    let opened = file.open(&recovery).unwrap();
    let secrets: [&[u8]; 3] = [
        opened.emergency.octets(),
        opened.private_key.octets(),
        &saved.recovery,
    ];
    assert!(!shows(&said, &secrets));
    let has = |octets: &[u8]| {
        let any = |secret: &&[u8]| {
            let pieces = secret.as_chunks::<16>().0;
            pieces.iter().any(|p| octets.windows(16).any(|w| w == p))
        };
        secrets.iter().any(any)
    };
    assert!(has(&saved.recovery) && !has(&saved.file));
    for disk in &disks {
        assert!(!disk.slot.iter().any(|copy| has(copy)));
        assert!(!disk.objects.values().flatten().any(|page| has(page)));
    }
    let slot = disks[2].slot().unwrap();
    assert_eq!(*slot.emergency.unwrap().key.digest(), saved.emergency);
}
