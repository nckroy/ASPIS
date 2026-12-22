// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What the tests share: a service with the world around it, sources whose
//! octets never repeat, and seeded random numbers.
#![allow(dead_code)]

use aspis_entropy::{
    Entropy, Kind, Refusal, Refused, Signal, Status,
    model::World,
    source::{SourceStatus, USED},
};

/// xorshift64*, seeded through splitmix64.
pub struct Rng(u64);

impl Rng {
    pub fn new(seed: u64) -> Rng {
        // Neighbors must not begin alike.
        let mut z = seed.wrapping_add(0x9e37_79b9_7f4a_7c15);
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        Rng((z ^ (z >> 31)) | 1)
    }

    pub fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    pub fn below(&mut self, n: u64) -> u64 {
        (self.next() >> 16) % n
    }

    /// Octets of an honest device.
    pub fn octets(&mut self, n: usize) -> Vec<u8> {
        let mut out: Vec<u8> = (0..n.div_ceil(8))
            .flat_map(|_| self.next().to_be_bytes())
            .collect();
        out.truncate(n);
        out
    }
}

/// `n` runs per change, times `KSCHED_RUNS_SCALE` if it is set, as the
/// nightly workflow sets it for every seeded test.
pub fn runs(n: u64) -> u64 {
    let scale = std::env::var("KSCHED_RUNS_SCALE")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(1)
        .max(1);
    n.saturating_mul(scale)
}

/// Runs `case` for each seed, and names the seed that fails.
pub fn each(n: u64, case: impl Fn(&mut Rng) + std::panic::RefUnwindSafe) {
    for seed in 0..runs(n) {
        let run = std::panic::catch_unwind(|| case(&mut Rng::new(seed)));
        if let Err(e) = run {
            eprintln!("seed {seed}");
            std::panic::resume_unwind(e);
        }
    }
}

/// A service, the world around it, a clock in ms, and an honest device.
pub struct Bench {
    pub service: Entropy,
    pub world: World,
    pub now: u64,
    pub device: Rng,
}

impl Bench {
    pub fn new() -> Bench {
        Bench::on(None)
    }

    /// On a platform with this generation ID.
    pub fn on(machine: Option<[u8; 16]>) -> Bench {
        let mut world = World {
            machine,
            ..World::default()
        };
        Bench {
            service: Entropy::new(None, &mut world),
            world,
            now: 1_000,
            device: Rng::new(7),
        }
    }

    /// With its gate open, by virtio-rng's three submissions on session 1.
    pub fn open() -> Bench {
        let mut b = Bench::new();
        b.opens();
        b
    }

    pub fn opens(&mut self) {
        for more in [true, true, false] {
            assert_eq!(self.fresh(Kind::VirtioRng, 512), Ok(more));
        }
        assert!(self.status().open);
        self.world.signals.clear();
    }

    /// Fresh octets from a source on session 1.
    pub fn fresh(&mut self, kind: Kind, n: usize) -> Result<bool, Refused> {
        let samples = self.device.octets(n);
        self.give(kind, 1, &samples)
    }

    pub fn give(&mut self, kind: Kind, session: u64, samples: &[u8]) -> Result<bool, Refused> {
        self.service
            .submit(kind, session, samples, self.now, &mut self.world)
    }

    pub fn draw(&mut self) -> Result<[u8; 32], Refusal> {
        let mut out = [0; 32];
        self.service
            .generate(0, &mut out, self.now, &mut self.world)?;
        Ok(out)
    }

    pub fn draw_pr(&mut self) -> Result<[u8; 32], Refusal> {
        let mut out = [0; 32];
        self.service
            .generate_pr(0, &mut out, self.now, &mut self.world)?;
        Ok(out)
    }

    pub fn status(&mut self) -> Status {
        self.service.status(self.now, &mut self.world)
    }

    pub fn source(&mut self, kind: Kind) -> SourceStatus {
        let at = USED.iter().position(|&k| k == kind).unwrap();
        self.status().sources[at]
    }

    /// The signals since this was last asked.
    pub fn signals(&mut self) -> Vec<Signal> {
        std::mem::take(&mut self.world.signals)
    }
}
