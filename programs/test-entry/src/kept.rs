// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The exchange of the persisted seed (C21; ADR 0076, rule 11), with the real
//! service, and with the process's keep memory in the disk's place. Its first
//! run draws a seed and keeps it. The next one hands that in first, and then
//! puts a new one in its place.
//!
//! The first run also sees who opened the gate, on a processor without the
//! register RNDRRS: the driver of the virtio random number generator, alone.

use aspis_boot::check::KEEP_MEMORY;
use aspis_random::{DRAW, Heard, PersistedSeed, SEED_LEN, Service};
use aspis_rt::window::Rw;

use crate::randomness::{Client, SourceKind, SourceState};
use crate::{Process, prefix, stay};

/// How long a request may take: 20 s, on a machine that may be slow.
const MS: u64 = 20_000;
/// Where the seed is in the page. Its first word says whether there is one.
const SEED_AT: u64 = 8;
const THERE: u64 = 1;

/// The keep memory's page.
struct Disk(Rw);

impl Disk {
    fn read(&self) -> Option<[u8; SEED_LEN]> {
        let mut seed = [0; SEED_LEN];
        let there = self.0.read_word(0) == Some(THERE);
        (there && self.0.read(SEED_AT, &mut seed)).then_some(seed)
    }

    fn write(&self, seed: &[u8; SEED_LEN]) {
        let done = self.0.write(SEED_AT, seed) && self.0.write_word(0, THERE);
        assert!(done, "the keep memory isn't mapped");
    }
}

/// The virtio device's samples opened the gate, and nothing else's.
fn opened(p: &Process<'_, '_>, c: &mut Client<'_>) {
    let s = c.status();
    assert!(s.open && s.generation > 0, "{s:?}");
    let v = s.source(SourceKind::VIRTIO_RNG);
    assert_eq!((v.state, v.alarms), (SourceState::HEALTHY, 0));
    for other in [
        SourceKind::RNDRRS,
        SourceKind::PERSISTED_SEED,
        SourceKind::OPERATOR,
    ] {
        assert_eq!(s.source(other).state, SourceState::ABSENT, "{other:?}");
    }
    assert_eq!(s.source(SourceKind::JITTER).credit, 0);
    say!(p, "virtio-rng alone opened the gate");
}

pub fn run(p: &mut Process<'_, '_>) -> ! {
    assert!(!prefix::is_tagged(), "a number after the gate");
    let disk = p.named(KEEP_MEMORY);
    let disk = Disk(p.map(disk, 1));
    let mut c = Client::new(p);
    let old = disk.read();
    if let Some(seed) = &old {
        let mut source = PersistedSeed::new(p.caller, p.named("entropy"), p.name);
        let by = source.within(MS);
        assert_eq!(source.submit(seed, by), Ok(Heard::Mixed), "the seed");
        // It earns nothing, so it could never open a gate.
        let s = c.status().source(SourceKind::PERSISTED_SEED);
        assert_ne!(s.state, SourceState::ABSENT);
        assert_eq!((s.credit, s.alarms), (0, 0));
        // And once is enough.
        let by = source.within(MS);
        assert_eq!(source.submit(seed, by), Ok(Heard::Dropped), "again");
    } else {
        opened(p, &mut c);
    }
    let mut service = Service::new(p.caller, p.named("entropy"), DRAW, p.name, ());
    let mut new = [0; SEED_LEN];
    let by = service.within(MS);
    assert_eq!(service.generate(&mut new, by), Ok(()), "a new seed");
    assert_ne!(Some(new), old, "the same seed again");
    disk.write(&new);
    match old {
        Some(_) => say!(p, "the last run's seed is mixed in, and a new one is kept"),
        None => say!(p, "its first seed is kept"),
    }
    p.ready();
    stay()
}
