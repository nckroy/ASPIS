// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What the tests share: committed keys, a writer of the wire encoding that
//! takes nothing from the IDL's runtime, and the records of the golden file.

#![allow(dead_code)]

pub mod model;

use std::num::NonZeroU32;
use std::sync::LazyLock;

use aspis_crypto::composite::{CompositeSigningKey, CompositeVerifyingKey};
use aspis_keys::{
    About, AboutRoot, Emergency, EmergencyKey, EmergencySecret, PrivateKey, Purpose, RecoveryKey,
    RootFile, RootSecrets, Row, Signs, Slot, WrappingKey, row::Date,
};
use aspis_object_id::{ObjectId, Uuid, authority};
use aspis_x509::RealmDomain;

/// A committed test key. Its private octets are public, and protect nothing.
pub struct TestKey {
    pub name: String,
    pub private: Vec<u8>,
    pub public: Vec<u8>,
}

impl TestKey {
    pub fn open(&self) -> CompositeSigningKey {
        let public = CompositeVerifyingKey::from_bytes(&self.public).unwrap();
        CompositeSigningKey::from_bytes(&self.private, &public).unwrap()
    }
}

/// The 14 keys of aspis-x509's tests (`crates/x509/tests/data/README.md`).
static KEYS: LazyLock<Vec<TestKey>> = LazyLock::new(|| {
    let text = include_str!("../../../x509/tests/data/keys.json");
    let field = |name: &str| -> Vec<String> {
        text.split(&format!("\"{name}\": \""))
            .skip(1)
            .map(|rest| rest.split('"').next().unwrap().to_string())
            .collect()
    };
    let keys: Vec<_> = field("name")
        .into_iter()
        .zip(field("private").iter().zip(field("public")))
        .map(|(name, (private, public))| TestKey {
            name,
            private: hex(private),
            public: hex(&public),
        })
        .collect();
    assert_eq!(keys.len(), 14);
    keys
});

/// The test key of this name.
pub fn key(name: &str) -> &'static TestKey {
    KEYS.iter().find(|k| k.name == name).expect(name)
}

pub fn hex(s: &str) -> Vec<u8> {
    assert_eq!(s.len() % 2, 0);
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}

pub fn to_hex(octets: &[u8]) -> String {
    octets.iter().map(|b| format!("{b:02x}")).collect()
}

/// Whether `text` shows 4 octets in a row of any secret, as hex or as
/// `Debug` prints octets.
pub fn shows(text: &str, secrets: &[&[u8]]) -> bool {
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

// ---- The wire encoding, by hand (docs/design/call-language.md) ----------

/// Octets after their length.
pub fn long(octets: &[u8]) -> Vec<u8> {
    [&(octets.len() as u32).to_be_bytes()[..], octets].concat()
}

/// The optional fields that end a struct, each a tag and a value.
pub fn tail(fields: &[(u16, Vec<u8>)]) -> Vec<u8> {
    let mut out = (fields.len() as u32).to_be_bytes().to_vec();
    for (tag, value) in fields {
        out.extend(tag.to_be_bytes());
        out.extend(long(value));
    }
    out
}

/// The fields of a slot or a row, each with its name, so that a test can
/// change one.
#[derive(Clone)]
pub struct Fields(pub Vec<(&'static str, Vec<u8>)>);

impl Fields {
    pub fn octets(&self) -> Vec<u8> {
        self.0.iter().flat_map(|(_, v)| v.clone()).collect()
    }

    /// The same with one field's octets replaced.
    pub fn with(&self, name: &str, value: &[u8]) -> Vec<u8> {
        let mut out = self.clone();
        let (_, at) = out.0.iter_mut().find(|(n, _)| *n == name).expect(name);
        *at = value.to_vec();
        out.octets()
    }

    pub fn get(&self, name: &str) -> &[u8] {
        &self.0.iter().find(|(n, _)| *n == name).expect(name).1
    }
}

// ---- The golden records -------------------------------------------------

pub const FORMER: [u8; 16] = [1, 1, 1, 1, 1, 1, 0x81, 1, 0x81, 1, 1, 1, 1, 1, 1, 1];
pub const REALM: &str = "realm.test";

/// Former authority `n`.
pub fn former(n: u8) -> Uuid {
    let mut octets = FORMER;
    octets[15] = n;
    Uuid::from_octets(octets)
}

/// The octets of row `n`'s wrapping key.
pub fn wrapping_octets(row: u8) -> [u8; 32] {
    std::array::from_fn(|i| 0x40 + 0x10 * row + i as u8)
}

pub fn wrapping_key(row: u8) -> WrappingKey {
    WrappingKey::new(&wrapping_octets(row)).unwrap()
}

pub fn nonce(row: u8) -> [u8; 12] {
    [0xa0 + row; 12]
}

/// Object `sequence` of `class`, by the authority of the key `genesis`.
pub fn id(sequence: u64, class: u16) -> ObjectId {
    let public: &[u8; 2350] = key("genesis").public.as_slice().try_into().unwrap();
    let mut out = [0; 32];
    out[..16].copy_from_slice(&authority::node(public).octets());
    out[16..24].copy_from_slice(&sequence.to_be_bytes());
    out[24] = 1;
    out[25..27].copy_from_slice(&class.to_be_bytes());
    out[27..].copy_from_slice(&[9; 5]);
    ObjectId::from_octets(out)
}

/// The volume's first slot, with nothing in it but the identity.
pub fn first_slot() -> Slot {
    Slot::new(&key("genesis").open())
}

/// The longest slot there is without an emergency key, but for the realm's
/// name.
pub fn full_slot(realm: &str) -> Slot {
    let mut slot = first_slot();
    for row in 0..8 {
        assert!(slot.wrapping_keys.set(row.into(), Some(wrapping_key(row))));
    }
    slot.incarnation = NonZeroU32::new(0x0102_0304).unwrap();
    slot.boots = 0x1112_1314_1516_1718;
    slot.must_renew = true;
    slot.former = (0..16).map(former).collect();
    slot.signs = Signs {
        disk_serial: Some(b"ASPIS-TEST-SERIAL-20".to_vec()),
        vm_generation: Some([0x77; 16]),
    };
    slot.key_table = Some(id(0x1_0001, 0x0005));
    slot.realm = Some(RealmDomain::parse(realm).unwrap());
    slot
}

/// The same with an emergency key.
pub fn emergency_slot(realm: &str) -> Slot {
    let mut slot = full_slot(realm);
    slot.emergency = Some(emergency(realm));
    slot
}

/// The same with a next operational key in row 2: the longest slot there is,
/// but for the realm's name.
pub fn next_slot(realm: &str) -> Slot {
    let mut slot = emergency_slot(realm);
    slot.next = Some(2);
    slot
}

pub fn about(row: u8, purpose: Purpose) -> About {
    About {
        key: id(0x2_0000 + u64::from(row), 0x000f),
        purpose,
        incarnation: NonZeroU32::new(2).unwrap(),
        created: None,
    }
}

/// The row of the tree's key, in row 3, with a date.
pub fn tree_row() -> Row {
    let about = About {
        created: Some(Date {
            seconds: 1_798_000_000,
            nanos: 999_999_999,
        }),
        ..about(3, Purpose::Tree)
    };
    Row::seal(about, &key("tree").open(), &wrapping_key(3), &nonce(3)).unwrap()
}

/// The row of the node's operational key, in row 0.
pub fn node_row() -> Row {
    let about = about(0, Purpose::Operational);
    Row::seal(about, &key("node").open(), &wrapping_key(0), &nonce(0)).unwrap()
}

/// The recovery key of the golden root key's file. **A test key's.**
pub const RECOVERY: [u8; 32] = {
    let mut octets = [0xc0; 32];
    let mut i = 0;
    while i < 32 {
        octets[i] += i as u8;
        i += 1;
    }
    octets
};

/// The emergency pair of the golden records, the secret and the public key:
/// the first test vector of X-Wing's draft, so no code of ours made it.
pub fn emergency_octets() -> ([u8; 32], Vec<u8>) {
    let text = include_str!("../../../crypto/tests/data/xwing-11.json");
    let field = |name: &str| {
        let (_, rest) = text.split_once(&format!("\"{name}\": \"")).unwrap();
        hex(rest.split('"').next().unwrap())
    };
    (field("sk").try_into().unwrap(), field("pk"))
}

pub fn emergency_key() -> EmergencyKey {
    EmergencyKey::new(&emergency_octets().1).unwrap()
}

/// The same key, given for a realm.
pub fn emergency(realm: &str) -> Emergency {
    Emergency {
        realm: RealmDomain::parse(realm).unwrap(),
        key: emergency_key(),
    }
}

/// The two secrets of the root key that is this test key.
pub fn root_secrets(name: &str) -> RootSecrets {
    RootSecrets {
        private_key: PrivateKey::copied(&key(name).private).unwrap(),
        emergency: EmergencySecret::new(&emergency_octets().0).unwrap(),
    }
}

/// The realm of the golden root key's file, and its first root.
pub fn about_root() -> AboutRoot {
    AboutRoot {
        realm: id(0x3_0000, 0x0002),
        generation: NonZeroU32::MIN,
    }
}

/// The file of the test key `root`, under [`RECOVERY`].
pub fn root_file() -> RootFile {
    let root = key("root");
    RootFile::seal(
        about_root(),
        &root_secrets("root"),
        &root.public,
        &RecoveryKey::new(&RECOVERY).unwrap(),
        &[0xb0; 12],
    )
    .unwrap()
}

/// The octets of the row in a page, without its length and the zeros.
pub fn row_octets(page: &[u8]) -> Vec<u8> {
    let len = u32::from_be_bytes(page[..4].try_into().unwrap()) as usize;
    assert!(page[4 + len..].iter().all(|b| *b == 0));
    page[4..4 + len].to_vec()
}

/// A page with these octets as its row.
pub fn page_of(row: &[u8]) -> Vec<u8> {
    let mut page = long(row);
    assert!(page.len() <= 4096);
    page.resize(4096, 0);
    page
}

/// Each golden record's name and octets.
pub fn golden_records() -> Vec<(&'static str, Vec<u8>)> {
    let slot = |s: Slot| s.encode().unwrap().octets().to_vec();
    let row = |r: Row| row_octets(&r.page().unwrap()[..]);
    vec![
        ("slot-first", slot(first_slot())),
        ("slot-full", slot(full_slot(REALM))),
        ("slot-emergency", slot(emergency_slot(REALM))),
        ("row-operational", row(node_row())),
        ("row-tree", row(tree_row())),
        ("root-file", root_file().octets().unwrap().octets().to_vec()),
        ("slot-next", slot(next_slot(REALM))),
    ]
}

/// The octets of a golden record, as committed.
pub fn golden(name: &str) -> Vec<u8> {
    include_str!("../data/golden.txt")
        .lines()
        .filter(|l| !l.starts_with('#'))
        .find_map(|l| l.strip_prefix(name)?.strip_prefix(' '))
        .map(hex)
        .expect(name)
}
