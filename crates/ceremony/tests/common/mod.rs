// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What the tests share: the committed test keys, a disk in memory, and the
//! realm's IDs.

#![allow(dead_code)]

pub mod realm;

use std::sync::LazyLock;

use aspis_ceremony::{
    disk::{Disk, SECTOR},
    ids::{IDS, Ids},
};
use aspis_crypto::{
    composite::{CompositeSigningKey, CompositeVerifyingKey, PRIVATE_KEY_LEN},
    fuzz::test_key,
    hash::sha3_256,
};
use aspis_object_id::{Counter, Uuid, authority};

/// The disk's sectors, to the end of the last area.
pub const SECTORS: usize = 768;

/// **A committed TEST key.** Its private octets are public, and protect
/// nothing.
pub struct TestKey {
    name: String,
    private: Vec<u8>,
    public: Vec<u8>,
}

impl TestKey {
    pub fn public(&self) -> CompositeVerifyingKey {
        CompositeVerifyingKey::from_bytes(&self.public).unwrap()
    }

    pub fn open(&self) -> CompositeSigningKey {
        CompositeSigningKey::from_bytes(&self.private, &self.public()).unwrap()
    }
}

/// The 14 test keys of aspis-x509 (`crates/x509/tests/data/README.md`), and
/// [`MORE`].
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
    // The same primes with other seeds make as many more as a realm needs in
    // some months. A real search never finds a key twice either.
    let more = (0..MORE).map(|n| {
        let mut private: [u8; PRIVATE_KEY_LEN] = keys[n % 14].private[..].try_into().unwrap();
        private[..32].copy_from_slice(&sha3_256(format!("test key {n}").as_bytes()));
        let public = test_key(&private).unwrap().verifying_key().to_bytes();
        TestKey {
            name: more(n),
            private: private.to_vec(),
            public: public.to_vec(),
        }
    });
    let more: Vec<_> = more.collect();
    keys.into_iter().chain(more).collect()
});

/// How many keys there are beside the 14 committed ones.
pub const MORE: usize = 24;

/// The name of the `n`th of these.
pub fn more(n: usize) -> String {
    format!("more-{n}")
}

/// All of them, the committed ones first.
pub fn keys() -> &'static [TestKey] {
    &KEYS
}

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

/// The authority of the node whose genesis key is the test key `genesis`.
pub fn node() -> Uuid {
    authority::node(&key("genesis").public().to_bytes())
}

/// The new realm's IDs, with random parts of 1 to 7.
pub fn ids() -> Ids {
    let mut counter = Counter::new();
    let mut block = counter.reserve(32).unwrap().recorded();
    let random: [_; IDS] = std::array::from_fn(|i| [i as u8 + 1; 5]);
    Ids::make(node(), &mut block, &random).unwrap()
}

/// A realm's name of 249 octets, the longest there is.
pub fn longest_name() -> String {
    let name = [&"a".repeat(63)[..]; 3].join(".") + "." + &"b".repeat(57);
    assert_eq!(name.len(), 249);
    name
}

/// The disk failed.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Broken;

/// A disk in memory. It counts what is read, and can fail at a write.
#[derive(Clone)]
pub struct MemDisk {
    pub octets: Vec<u8>,
    /// How many sectors were read.
    pub read: usize,
    /// The sectors written, in order.
    pub written: Vec<u32>,
    /// How many sectors can still be written.
    pub writes_left: usize,
}

impl MemDisk {
    pub fn new() -> Self {
        Self {
            octets: vec![0; SECTORS * SECTOR],
            read: 0,
            written: Vec::new(),
            writes_left: usize::MAX,
        }
    }

    fn range(first: u32, len: usize) -> std::ops::Range<usize> {
        assert!(len > 0 && len.is_multiple_of(SECTOR), "whole sectors only");
        let from = first as usize * SECTOR;
        from..from + len
    }
}

impl Disk for MemDisk {
    type Error = Broken;

    fn read(&mut self, first: u32, to: &mut [u8]) -> Result<(), Broken> {
        self.read += to.len() / SECTOR;
        to.copy_from_slice(&self.octets[Self::range(first, to.len())]);
        Ok(())
    }

    fn write(&mut self, first: u32, from: &[u8]) -> Result<(), Broken> {
        for (number, sector) in (first..).zip(from.chunks(SECTOR)) {
            if self.writes_left == 0 {
                return Err(Broken);
            }
            self.writes_left -= 1;
            self.octets[Self::range(number, SECTOR)].copy_from_slice(sector);
            self.written.push(number);
        }
        Ok(())
    }
}
