// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The seed hook of test builds (ADR 0036, rule 7; ADR 0076, rule 13): all
//! output comes from one seed, so a run replays.
//!
//! **What replays is what each client draws, in the order in which it draws
//! it.** With one generator for all, that would depend on how the clients'
//! calls happen to interleave. So each request has a generator of its own,
//! made from the seed, the client's number, which is its grant's and the same
//! in every run, and how many requests that client made before.
//!
//! - A request that comes again gets the same octets ([`Hook::begin`]). A
//!   client whose budget ends in a call sends it again, and by then the
//!   service may have answered it. How often that happens depends on the
//!   machine.
//! - Nothing depends on the time: there is no timed reseed.
//! - Nothing else is mixed in. Sources that earn credit get `not_wanted`,
//!   and the others their usual answer.
//! - The hook counts as physical: `generate_pr` answers at once, from another
//!   part of the hook's stream than `generate` does.
//! - After a restore everything comes from another part, without a pause.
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
    /// Its draws so far.
    draws: u64,
    /// The last request that said which it is and drew, and how many draws
    /// there were before it.
    last: Option<([u8; 16], u64)>,
}

pub(crate) struct Hook {
    /// SHA-512 of the seed.
    seed: Zeroizing<[u8; 64]>,
    clients: [Option<Client>; CLIENTS],
    /// The request that is being served, and whose it is.
    served: Option<(u32, [u8; 16])>,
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
            served: None,
            restores: 0,
        })
    }

    /// The client, from its first draw on.
    ///
    /// # Panics
    ///
    /// On more than [`CLIENTS`] clients that draw, which no manifest has:
    /// each has a grant. Only a test build gets here.
    fn client(&mut self, number: u32) -> &mut Client {
        let at = self
            .clients
            .iter()
            .position(|c| c.as_ref().is_none_or(|c| c.number == number))
            .expect("the seed hook has room for 16 clients");
        self.clients[at].get_or_insert(Client {
            number,
            draws: 0,
            last: None,
        })
    }

    /// What the client draws next is for the request `id`. If that is the one
    /// it drew for last, it draws the same again.
    ///
    /// This takes no place in the table. The service says it of every
    /// request, and its own sampler makes some, which draws nothing and has
    /// no grant.
    pub(crate) fn begin(&mut self, client: u32, id: [u8; 16]) {
        self.served = Some((client, id));
    }

    /// Fills `octets`. `physical` is whether the request wants physical
    /// entropy.
    pub(crate) fn generate(&mut self, client: u32, octets: &mut [u8], physical: bool) {
        let restores = self.restores;
        let served = self.served.take().filter(|s| s.0 == client);
        let c = self.client(client);
        if let Some((_, id)) = served {
            match c.last {
                Some((last, before)) if last == id => c.draws = before,
                _ => c.last = Some((id, c.draws)),
            }
        }
        let draw = c.draws;
        c.draws += 1;
        let mut hash = Sha512::new();
        hash.update(&self.seed[..]);
        hash.update(&[u8::from(physical)]);
        hash.update(&client.to_be_bytes());
        hash.update(&draw.to_be_bytes());
        hash.update(&restores.to_be_bytes());
        let seed = Zeroizing::new(hash.finalize());
        Generator::new(&seed, PERSONALIZATION)
            .generate(octets, &[])
            .expect("a new generator answers");
    }

    pub(crate) fn restore(&mut self) {
        self.restores += 1;
    }
}
