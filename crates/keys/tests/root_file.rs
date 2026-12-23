// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The file of a saved root key: it opens under its own recovery key,
//! unchanged, or not at all. The root key here is a committed test key.

mod common;

use std::num::NonZeroU32;

use aspis_crypto::aead::ChaCha20Poly1305Key;
use aspis_keys::root::MAX_FILE;
use aspis_keys::{
    AboutRoot, Composite, EmergencySecret, FileError, RecoveryKey, RootFile, RootSecrets, Scheme,
    Unknown,
};
use aspis_object_id::ObjectId;
use common::*;

/// Where the encrypted key's octets begin and end.
fn wrapped_at(file: &[u8]) -> std::ops::Range<usize> {
    file.len() - 4 - 464..file.len() - 4
}

/// The golden file, field by field.
fn fields() -> Fields {
    let octets = golden("root-file");
    let fields = Fields(vec![
        ("format", vec![0, 1]),
        ("algorithm", vec![0, 1]),
        ("protection", vec![1]),
        ("generation", vec![0, 0, 0, 1]),
        ("realm", id(0x3_0000, 0x0002).octets().to_vec()),
        ("public_key", long(&key("root").public)),
        ("nonce", vec![0xb0; 12]),
        ("wrapped", long(&octets[wrapped_at(&octets)])),
        ("tail", tail(&[])),
    ]);
    assert!(fields.octets() == octets, "the format, by hand");
    fields
}

fn recovery() -> RecoveryKey {
    RecoveryKey::new(&RECOVERY).unwrap()
}

/// Reads a file and opens it: what the service does with one, down to the
/// pair.
fn load(file: &[u8]) -> Result<(RootFile, RootSecrets), FileError> {
    let file = RootFile::read(file)?;
    let secrets = file.open(&recovery())?;
    Composite::open(&secrets.private_key, file.public_key()).ok_or(FileError::Damaged)?;
    Ok((file, secrets))
}

#[test]
fn the_golden_file_opens() {
    let golden = golden("root-file");
    println!("the file is {} octets", golden.len());
    assert_eq!(golden.len(), 2_879);
    assert!(golden.len() < MAX_FILE);
    assert!(root_file().octets().unwrap().octets() == golden);
    let (file, secrets) = load(&golden).unwrap();
    assert_eq!(*file.about(), about_root());
    assert_eq!(file.public_key(), key("root").public);
    assert!(secrets.private_key.octets()[..] == key("root").private);
    let (secret, public) = emergency_octets();
    assert!(*secrets.emergency.octets() == secret);
    assert_eq!(secrets.emergency.public_key().unwrap().octets(), public);
    let opens = secrets.emergency.secret_key().unwrap();
    assert!(opens.public_key().to_bytes()[..] == public);
    assert!(file.octets().unwrap().octets() == golden);

    // The encryption by hand: the associated data is the file with `wrapped`
    // empty, and one tag covers both secrets.
    let covered = fields().with("wrapped", &[0; 4]);
    let plain = [&key("root").private[..], &secret].concat();
    let mut wrapped = vec![0; 464];
    ChaCha20Poly1305Key::from_bytes(&RECOVERY)
        .seal(&[0xb0; 12], &covered, &plain, &mut wrapped)
        .unwrap();
    assert!(wrapped == golden[wrapped_at(&golden)]);
}

/// Every length but the file's own, whether it is cut or goes on.
#[test]
fn no_other_length_is_a_file() {
    let golden = golden("root-file");
    let mut long = golden.clone();
    long.resize(2_933, 0);
    assert!(long.len() > golden.len());
    for len in 0..=2_932 {
        let read = RootFile::read(&long[..len]);
        if len == golden.len() {
            assert!(read.is_ok());
        } else {
            assert_eq!(read, Err(FileError::Damaged), "{len} octets");
        }
    }
    for len in [MAX_FILE, MAX_FILE + 1, 1 << 16] {
        long.resize(len, 0);
        assert_eq!(RootFile::read(&long), Err(FileError::Damaged));
    }
}

/// One bit of every octet, and each octet turned over.
#[test]
fn a_flipped_bit_anywhere_is_refused() {
    let golden = golden("root-file");
    for at in 0..golden.len() {
        for change in [1 << (at % 8), 0xff] {
            let mut changed = golden.clone();
            changed[at] ^= change;
            // The tag covers the public key, so no pair is needed for this.
            let read = RootFile::read(&changed).and_then(|file| file.open(&recovery()));
            assert!(read.is_err(), "octet {at}");
        }
    }
    assert!(golden.len() > 2_800);
}

/// Each field's wrong values, and which refusal they are.
#[test]
fn each_field_is_bound_to_the_key() {
    let file = fields();
    let realm = |sequence, class| id(sequence, class).octets().to_vec();
    let other = |at: usize| {
        let mut octets = realm(0x3_0000, 0x0002);
        octets[at] = 0;
        octets
    };
    use Unknown::{Algorithm, Format, Protection};
    for (n, (name, value, unknown)) in [
        ("format", vec![0, 0], Some(Format(0))),
        ("format", vec![0, 2], Some(Format(2))),
        ("algorithm", vec![0, 2], Some(Algorithm(2))),
        ("protection", vec![0], Some(Protection(0))),
        ("protection", vec![2], Some(Protection(2))),
        ("generation", vec![0; 4], None),
        ("generation", vec![0, 0, 0, 2], None),
        ("realm", realm(0x3_0001, 0x0002), None),
        // A key's class, no version, and no node's authority.
        ("realm", realm(0x3_0000, 0x000f), None),
        ("realm", other(24), None),
        ("realm", other(6), None),
        ("public_key", long(&key("node").public), None),
        ("public_key", long(&key("root").public[1..]), None),
        ("nonce", vec![0; 12], None),
        ("nonce", vec![0xb1; 12], None),
        ("wrapped", long(&[]), None),
        // The length without an emergency secret, and those next to its own.
        ("wrapped", long(&[1; 432]), None),
        ("wrapped", long(&[1; 463]), None),
        ("wrapped", long(&[1; 464]), None),
        ("wrapped", long(&[1; 465]), None),
        ("tail", tail(&[(9, vec![1])]), None),
    ]
    .into_iter()
    .enumerate()
    {
        let want = unknown.map_or(FileError::Damaged, FileError::Unknown);
        let got = load(&file.with(name, &value)).map(|_| ());
        assert_eq!(got, Err(want), "{n}, {name}");
    }
}

/// A later version's file is told apart from damage by its first octets,
/// also if the rest has another form.
#[test]
fn the_checks_have_one_order() {
    let mut file = fields();
    *file.0.last_mut().unwrap() = ("tail", vec![9]);
    let mut check = |name: &str, value: Vec<u8>, want| {
        let (_, at) = file.0.iter_mut().find(|(n, _)| *n == name).unwrap();
        *at = value;
        let got = RootFile::read(&file.octets()).map(|_| ());
        assert_eq!(got, Err(want), "{name}");
    };
    let unknown = FileError::Unknown;
    check("generation", vec![0; 4], FileError::Damaged);
    check("protection", vec![7], unknown(Unknown::Protection(7)));
    check("algorithm", vec![0, 7], unknown(Unknown::Algorithm(7)));
    check("format", vec![0, 7], unknown(Unknown::Format(7)));
}

/// No other recovery key opens it: not one that is a bit off, and not
/// zeros.
#[test]
fn a_wrong_recovery_key_opens_nothing() {
    let file = RootFile::read(&golden("root-file")).unwrap();
    for at in 0..32 {
        let mut octets = RECOVERY;
        octets[at] ^= 0x80;
        let wrong = RecoveryKey::new(&octets).unwrap();
        assert_eq!(file.open(&wrong).unwrap_err(), FileError::Damaged, "{at}");
    }
    assert!(RecoveryKey::new(&[0; 32]).is_none());
}

/// Only who has the recovery key can make a file whose two halves are no
/// pair, and it doesn't open either.
#[test]
fn a_pair_that_is_not_one_is_refused() {
    let seal = |private: &str, public: &str| {
        let secrets = root_secrets(private);
        let public = &key(public).public;
        let file = RootFile::seal(about_root(), &secrets, public, &recovery(), &[1; 12]);
        file.unwrap().octets().unwrap().octets().to_vec()
    };
    load(&seal("node", "node")).unwrap();
    for (private, public) in [("node", "root"), ("root", "node")] {
        let file = seal(private, public);
        assert!(RootFile::read(&file).unwrap().open(&recovery()).is_ok());
        assert_eq!(load(&file).map(|_| ()).unwrap_err(), FileError::Damaged);
    }
}

/// A file whose emergency secret is zeros was made by nobody's service, though
/// its tag is right, and one that is as long as a file without that secret
/// isn't read, right tag or not.
#[test]
fn a_file_without_an_emergency_secret_is_refused() {
    let fields = fields();
    let covered = fields.with("wrapped", &[0; 4]);
    let sealed = |plain: &[u8]| {
        let mut wrapped = vec![0; plain.len() + 16];
        ChaCha20Poly1305Key::from_bytes(&RECOVERY)
            .seal(&[0xb0; 12], &covered, plain, &mut wrapped)
            .unwrap();
        load(&fields.with("wrapped", &long(&wrapped))).map(|_| ())
    };
    let (private, secret) = (&key("root").private[..], emergency_octets().0);
    assert_eq!(sealed(&[private, &secret].concat()), Ok(()));
    let refused = Err(FileError::Damaged);
    assert_eq!(sealed(&[private, &[0; 32]].concat()), refused);
    assert_eq!(sealed(private), refused);
    assert_eq!(sealed(&[private, &secret, &[1]].concat()), refused);
    assert!(EmergencySecret::new(&[0; 32]).is_none());
}

/// What this version wouldn't read isn't written.
#[test]
fn what_is_out_of_bounds_is_not_sealed() {
    let root = key("root");
    let secrets = root_secrets("root");
    let seal = |realm: ObjectId, public: &[u8], nonce: &[u8; 12]| {
        let about = AboutRoot {
            realm,
            generation: NonZeroU32::MAX,
        };
        RootFile::seal(about, &secrets, public, &recovery(), nonce).is_some()
    };
    let realm = about_root().realm;
    assert!(seal(realm, &root.public, &[1; 12]));
    assert!(!seal(realm, &root.public, &[0; 12]), "nobody filled it");
    assert!(!seal(realm, &root.public[1..], &[1; 12]));
    assert!(!seal(id(0x3_0000, 0x0005), &root.public, &[1; 12]));
}

/// Nothing of it is printed, and no refusal shows an octet of it.
#[test]
fn nothing_shows_a_secret() {
    let golden = golden("root-file");
    let sealed = golden[wrapped_at(&golden)].to_vec();
    let emergency = emergency_octets().0;
    let secrets: [&[u8]; 4] = [&key("root").private, &RECOVERY, &sealed, &emergency];
    let (file, opened) = load(&golden).unwrap();
    let record = file.octets().unwrap();
    for text in [
        format!("{file:?} {file:#?}"),
        format!("{opened:?} {opened:#?} {:?} {record:?}", recovery()),
        format!("{:?}", load(&golden[1..]).map(|_| ())),
        format!("{:?}", Some(FileError::Damaged)),
    ] {
        assert!(!shows(&text, &secrets), "{text}");
    }
    assert!(shows(&format!("{RECOVERY:?}"), &secrets));
    assert_eq!(format!("{:?}", recovery()), "RecoveryKey(..)");
}
