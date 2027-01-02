// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What the tests share: servers that crashed (`aspis-core-dump`'s own), a
//! medium in memory, and fixed keys.

#![allow(dead_code)]

#[path = "../../../core-dump/tests/common/mod.rs"]
pub mod cores;

use std::collections::HashMap;

use aspis_core_dump::{Mapping, PAGE};
use aspis_crash_copy::eschatology::partition_len;
use aspis_crash_copy::types::{Date, EndKind, KeyKind};
use aspis_crash_copy::{
    About, Copied, CopyError, Failed, Medium, Name, OpenError, PLACES, Place, Recipients, Room,
    SEALED, Spare, copy, open,
};
use aspis_crypto::xwing::XWingSecretKey;
use cores::Fixture;

/// The secret keys of the two pairs, as `data/golden.py` has them.
pub fn secret(kind: KeyKind) -> XWingSecretKey {
    let first = match kind {
        KeyKind::Administrator => 0x01,
        KeyKind::Emergency => 0x81,
    };
    XWingSecretKey::from_bytes(&core::array::from_fn(|i| first + i as u8)).unwrap()
}

/// The random octets of a copy.
pub const RANDOM: [u8; 32] = {
    let mut out = [0; 32];
    let mut i = 0;
    while i < 32 {
        out[i] = 0x40 + i as u8;
        i += 1;
    }
    out
};

pub const BOTH: [KeyKind; 2] = [KeyKind::Administrator, KeyKind::Emergency];

pub fn recipients(kinds: &[KeyKind]) -> Recipients {
    let public = |kind| kinds.contains(&kind).then(|| secret(kind).public_key());
    Recipients {
        salt: core::array::from_fn(|i| 0x10 + i as u8),
        memory_kib: 256 << 10,
        passes: 3,
        administrator: public(KeyKind::Administrator),
        emergency: public(KeyKind::Emergency),
    }
}

pub fn about(server: &str) -> About {
    About {
        server: Name::new(server).unwrap(),
        run: 3,
        ended: EndKind::Fault,
        time: Some(Date {
            seconds: 1_800_000_000,
            nanos: 5,
        }),
        threads_left_out: 0,
        image: [0x11; 32],
        program: [0x22; 32],
    }
}

pub fn spare() -> Spare {
    let mut spare = Spare::empty();
    spare.fill(&mut RANDOM.clone(), 1).unwrap();
    spare
}

pub fn room() -> Box<Room> {
    Box::default()
}

/// A server with 36 pages more than `cores::two_threads`, one of which can't
/// be read when it is copied. Its core has three pieces.
pub fn large() -> Fixture {
    let mut server = with_pages(36);
    server.evicted.insert(MORE + 7 * PAGE as u64);
    server
}

pub const MORE: u64 = 0x5000_0000;

/// `cores::two_threads` with `pages` resident pages more.
pub fn with_pages(pages: u64) -> Fixture {
    let mut server = cores::two_threads();
    if pages != 0 {
        let before = |m: &Mapping| m.address < MORE;
        let at = server.mappings.iter().filter(|m| before(m)).count();
        let more = Mapping {
            address: MORE,
            pages,
            offset: 0,
            flags: 3 | 1 << 4,
            fetch_timeout: 0,
        };
        server.mappings.insert(at, more);
        server
            .resident
            .extend((0..pages).map(|n| MORE + n * PAGE as u64));
    }
    server
}

/// A medium in memory, of whole pages, which are zeros until they are written.
/// It keeps every octet that was ever written to it.
#[derive(Clone, Default)]
pub struct Memory {
    pub pages: HashMap<u64, Box<[u8; PAGE]>>,
    /// What was written, in order.
    pub log: Vec<(u64, Vec<u8>)>,
    /// Where in `log` a flush came.
    pub flushes: Vec<usize>,
    /// How many more reads, writes and flushes work before one fails.
    pub left: Option<usize>,
    /// Whether only that one fails, and those behind it work.
    pub once: bool,
}

impl Memory {
    pub fn get(&self, mut at: u64, mut to: &mut [u8]) {
        while !to.is_empty() {
            let from = at as usize % PAGE;
            let (part, rest) = to.split_at_mut(to.len().min(PAGE - from));
            match self.pages.get(&(at / PAGE as u64)) {
                Some(page) => part.copy_from_slice(&page[from..from + part.len()]),
                None => part.fill(0),
            }
            at += part.len() as u64;
            to = rest;
        }
    }

    pub fn octets(&self, at: u64, len: usize) -> Vec<u8> {
        let mut out = vec![0; len];
        self.get(at, &mut out);
        out
    }

    pub fn set(&mut self, mut at: u64, mut from: &[u8]) {
        while !from.is_empty() {
            let to = at as usize % PAGE;
            let (part, rest) = from.split_at(from.len().min(PAGE - to));
            let page = self.pages.entry(at / PAGE as u64);
            page.or_insert_with(|| Box::new([0; PAGE]))[to..to + part.len()].copy_from_slice(part);
            at += part.len() as u64;
            from = rest;
        }
    }

    pub fn page(&self) -> [u8; PAGE] {
        self.octets(0, PAGE).try_into().unwrap()
    }

    fn spend(&mut self) -> Result<(), Failed> {
        if let Some(left) = &mut self.left {
            let Some(less) = left.checked_sub(1) else {
                if self.once {
                    self.left = None;
                }
                return Err(Failed);
            };
            *left = less;
        }
        Ok(())
    }
}

impl Medium for Memory {
    fn read(&mut self, at: u64, to: &mut [u8]) -> Result<(), Failed> {
        self.spend()?;
        assert!(at + to.len() as u64 <= partition_len(PLACES as u64));
        self.get(at, to);
        Ok(())
    }

    fn write(&mut self, at: u64, from: &[u8]) -> Result<(), Failed> {
        self.spend()?;
        assert!(at + from.len() as u64 <= partition_len(PLACES as u64));
        self.set(at, from);
        self.log.push((at, from.to_vec()));
        Ok(())
    }

    fn flush(&mut self) -> Result<(), Failed> {
        self.spend()?;
        self.flushes.push(self.log.len());
        Ok(())
    }
}

/// Copies `server` into an empty medium, for `kinds`.
pub fn copied(server: &mut Fixture, kinds: &[KeyKind]) -> (Memory, Copied) {
    let mut memory = Memory::default();
    let done = copy_to(&mut memory, server, kinds);
    (memory, done.unwrap())
}

pub fn copy_to(
    memory: &mut Memory,
    server: &mut Fixture,
    kinds: &[KeyKind],
) -> Result<Copied, CopyError> {
    copy(
        server,
        &mut Place::first(memory),
        &about("storage-server"),
        &recipients(kinds),
        (7, 0x01_2345_6789),
        &mut spare(),
        &mut room(),
    )
}

/// Opens a copy. Gives what came out, and how it ended.
pub fn try_open(
    memory: &mut Memory,
    kind: KeyKind,
    secret: &XWingSecretKey,
) -> (Vec<u8>, Result<u32, OpenError>) {
    let mut out = Vec::new();
    let mut buffer = Box::new([0xEE; SEALED]);
    let done = open(
        &mut Place::first(memory),
        kind,
        secret,
        &mut buffer,
        &mut |octets| {
            out.extend_from_slice(octets);
            Ok(())
        },
    );
    // It is cleared once a head was read.
    let zeros = buffer.iter().all(|o| *o == 0);
    assert!(
        zeros
            || matches!(
                done,
                Err(OpenError::Empty | OpenError::Head(_) | OpenError::Medium)
            )
    );
    (out, done)
}

/// Opens a copy with the pair of `kind`, which must work.
pub fn opened(memory: &mut Memory, kind: KeyKind) -> Vec<u8> {
    let (out, done) = try_open(memory, kind, &secret(kind));
    assert_eq!(done, Ok(out.len() as u32));
    out
}
