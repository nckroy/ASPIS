// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What the tests share: a driver of the model device, and seeded random
//! numbers. The model counts every access, and gives up after 1,000,000,
//! unless a test sets another limit.
#![allow(dead_code)]

use std::cell::RefCell;

use aspis_virtio::model::{Bench, DATA, Device, EMPTY, FEATURE, QUEUES, add, answer};
use aspis_virtio::queue::RINGS;
use aspis_virtio::{Fault, Features, Queue, Regions, Segment, Shared, Transport};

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

/// Finds the device's registers.
pub fn find(bench: Bench<'_, '_>) -> Result<Regions, Fault> {
    let word = |at: u16| Some(bench.0.borrow().space[usize::from(at / 4)]);
    Regions::find(word, |bar| bench.0.borrow().bar(bar))
}

/// An honest device, but for what `change` changes.
pub fn device<'d>(change: impl FnOnce(&mut Device<'d>)) -> RefCell<Device<'d>> {
    let mut d = Device::new();
    change(&mut d);
    RefCell::new(d)
}

/// The model device, and a driver of it.
pub struct Driver<'a, 'd> {
    pub bench: Bench<'a, 'd>,
    pub transport: Transport<Bench<'a, 'd>>,
    pub queues: [Queue; QUEUES],
}

pub const FEATURES: Features = Features {
    needed: 0,
    wanted: FEATURE,
};

impl<'a, 'd> Driver<'a, 'd> {
    pub fn new(device: &'a RefCell<Device<'d>>) -> Driver<'a, 'd> {
        let bench = Bench(device);
        Driver {
            bench,
            transport: Transport::new(bench, find(bench).expect("its registers")),
            queues: [Queue::new(0), Queue::new(RINGS)],
        }
    }

    /// Resets the device, and settles its features.
    pub fn settle(&mut self) -> Result<u64, Fault> {
        self.device(|d| d.next_step(&[]));
        self.transport.reset(&mut self.bench)?;
        self.transport.negotiate(FEATURES, || {
            self.bench.0.borrow_mut().master();
            true
        })
    }

    pub fn start(&mut self) -> Result<(), Fault> {
        self.settle()?;
        for (i, q) in self.queues.iter_mut().enumerate() {
            let vector = Some(i as u16 + 1);
            self.transport
                .attach(&mut self.bench, q, i as u16, vector)?;
        }
        self.transport.run()
    }

    pub fn device<T>(&self, f: impl FnOnce(&mut Device<'d>) -> T) -> T {
        f(&mut self.bench.0.borrow_mut())
    }

    /// The device finishes the `pick`th request that it holds.
    pub fn serve(&self, q: usize, pick: usize, limit: u32) -> Option<u32> {
        self.device(|d| d.serve(q, pick, limit))
    }

    pub fn notify(&mut self, q: usize) -> bool {
        self.device(|d| d.next_step(&[]));
        let told = self.transport.notify(&mut self.bench, &self.queues[q]);
        told.expect("a device that runs")
    }

    /// A poll, as the tags and the octets.
    pub fn poll(&mut self, q: usize) -> Result<Vec<(u32, u32)>, aspis_virtio::Broken> {
        self.device(|d| d.next_step(&[]));
        let done = self.queues[q].poll(&mut self.bench)?;
        Ok(done.as_slice().iter().map(|c| (c.tag, c.octets)).collect())
    }

    pub fn copy_out(&mut self, at: usize, octets: usize) -> Vec<u8> {
        let mut v = vec![0; octets];
        self.bench.copy_out(at, &mut v);
        v
    }

    /// Holds a request's data to the honest answer.
    pub fn is_answered(&mut self, segments: &[Segment], octets: u32) {
        let mut sum = EMPTY;
        let mut n = 0;
        for s in segments {
            for o in self.copy_out(s.at, s.octets as usize) {
                if !s.writable {
                    sum = add(sum, o);
                } else if n < octets {
                    assert_eq!(o, answer(sum, n), "octet {n} of the answer");
                    n += 1;
                }
            }
        }
        assert_eq!(n, octets);
    }
}

/// Slot `n` of 64 octets in the pages of data.
pub const fn slot(n: usize) -> usize {
    DATA + 64 * n
}
