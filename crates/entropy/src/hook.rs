// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The seed hook of test builds (ADR 0036, rule 7; ADR 0076, rule 13): all
//! output comes from one seed, so a run replays.
//!
//! **What replays is what each client draws, in the order in which it draws
//! it.** With one generator for all, that would depend on how the clients'
//! calls happen to interleave. So each client has a generator of its own,
//! made from the seed and the client's number, which is its grant's and the
//! same in every run.
//!
//! - Nothing depends on the time: there is no timed reseed.
//! - Nothing else is mixed in. Sources that earn credit get `not_wanted`,
//!   and the others their usual answer.
//! - The hook counts as physical: `generate_pr` reseeds the client's
//!   generator from the hook's stream, and answers at once.
//! - A restore reseeds every generator from that stream, without a pause.
//!
//! It is compiled only with the feature `hook`, and `check-production` refuses
//! a production image that holds [`MARKER`].

use aspis_crypto::{Zeroizing, hash::Sha512};

use crate::generator::Generator;

/// In every program that holds the hook.
pub static MARKER: [u8; 18] = *b"ASPIS-ENTROPY-HOOK";

/// Most clients: a manager has at most 16 grants (`crates/boot`, rule 14).
pub const CLIENTS: usize = 16;

/// The lengths that a seed may have.
pub const SEED: core::ops::RangeInclusive<usize> = 32..=64;

const PERSONALIZATION: &[u8] = b"ASPIS entropy service, seed hook, version 1";

struct Client {
    number: u32,
    generator: Generator,
    /// Its requests for physical entropy.
    physical: u64,
}

pub(crate) struct Hook {
    /// SHA-512 of the seed.
    seed: Zeroizing<[u8; 64]>,
    clients: [Option<Client>; CLIENTS],
    restores: u64,
}

impl Hook {
    pub(crate) fn new(seed: &[u8]) -> Option<Self> {
        core::hint::black_box(&MARKER);
        if !SEED.contains(&seed.len()) {
            return None;
        }
        let mut hash = Sha512::new();
        hash.update(PERSONALIZATION);
        hash.update(seed);
        Some(Self {
            seed: Zeroizing::new(hash.finalize()),
            clients: [const { None }; CLIENTS],
            restores: 0,
        })
    }

    /// Octets of the hook's stream: `what` they are for, whose, and which.
    fn stream(seed: &[u8; 64], what: u8, client: u32, number: u64) -> Zeroizing<[u8; 64]> {
        let mut hash = Sha512::new();
        hash.update(seed);
        hash.update(&[what]);
        hash.update(&client.to_be_bytes());
        hash.update(&number.to_be_bytes());
        Zeroizing::new(hash.finalize())
    }

    /// The client's generator, made at its first request.
    ///
    /// # Panics
    ///
    /// On more than [`CLIENTS`] clients, which no manifest has. Only a test
    /// build gets here.
    fn client(&mut self, number: u32) -> &mut Client {
        let at = self
            .clients
            .iter()
            .position(|c| c.as_ref().is_none_or(|c| c.number == number))
            .expect("the seed hook has room for 16 clients");
        let seed = &self.seed;
        self.clients[at].get_or_insert_with(|| Client {
            number,
            generator: Generator::new(&Self::stream(seed, 1, number, 0), PERSONALIZATION),
            physical: 0,
        })
    }

    pub(crate) fn generate(&mut self, client: u32, octets: &mut [u8]) {
        let generator = &mut self.client(client).generator;
        generator
            .generate(octets, &[])
            .expect("a test makes 2^48 requests");
    }

    /// Reseeds one client's generator, as from physical entropy.
    pub(crate) fn reseed(&mut self, client: u32) {
        let c = self.client(client);
        c.physical += 1;
        let number = c.physical;
        let octets = Self::stream(&self.seed, 2, client, number);
        self.client(client).generator.reseed(&octets[..], &[]);
    }

    /// Reseeds every generator that there is.
    pub(crate) fn restore(&mut self) {
        self.restores += 1;
        for c in self.clients.iter_mut().flatten() {
            let octets = Self::stream(&self.seed, 3, c.number, self.restores);
            c.generator.reseed(&octets[..], &[]);
        }
    }
}
