// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! [`PersistedSeed`], the source that hands in the seed of the last run
//! (ADR 0076, rule 11): the storage server's second session, on the same
//! grant as its [`Service`](crate::Service).
//!
//! The exchange, after the gate:
//!
//! 1. Read the seed that the store has, and [`submit`](PersistedSeed::submit)
//!    it. It is mixed in at once, and earns no credit. Without one, begin at
//!    2.
//! 2. Draw a new one with [`Service::generate`](crate::Service::generate),
//!    and put it in the old one's place.
//! 3. Do 2 again at an orderly shutdown, and once the service has reseeded
//!    after a restore.
//!
//! A crash between 1 and 2 has the next boot hand in the same seed. That
//! costs nothing: it is only ever added to a generator that is full.

use aspis_interfaces::aspis::entropy::source::v1::{self as source, errors::Error as Refused};
use aspis_rt::slots::CSlot;
use aspis_session::{Caller, Kernel, Session};
use idl_rt::view::{Bytes, Unknown};

use crate::link::{Error, Link, Try};

/// The octets of a persisted seed.
pub const SEED_LEN: usize = 64;

/// What the service did with the seed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Heard {
    /// It is mixed in. What the service gives from now on depends on it.
    Mixed,
    /// The service had no use for it: it took one from this session already,
    /// or takes none.
    Dropped,
}

/// The source "persisted seed". Its grant's role says that it is one.
pub struct PersistedSeed<'a, K: Kernel> {
    link: Link<'a, K, source::Client<Session<'a, K>>>,
}

impl<'a, K: Kernel> PersistedSeed<'a, K> {
    /// A source through the grant in this slot, which stays the caller's.
    /// This does nothing yet.
    pub fn new(caller: &Caller<'a, K>, grant: CSlot, label: &'a str) -> Self {
        let client = |channel| source::Client { channel };
        PersistedSeed {
            link: Link::new(caller, grant, &source::META, None, label, client),
        }
    }

    /// The limit that is this many milliseconds from now.
    pub fn within(&self, ms: u64) -> u64 {
        self.link.within(ms)
    }

    /// Hands the seed in. The caller then clears its copy.
    pub fn submit(&mut self, seed: &[u8; SEED_LEN], by: u64) -> Result<Heard, Error> {
        self.link.ask(by, |client, opts| {
            let request = source::methods::submit::Request {
                samples: Bytes::Borrowed(seed),
                unknown_: Unknown::default(),
            };
            match client.submit(opts, request) {
                Ok(_) => Ok(Heard::Mixed),
                Err(e) => match e.app() {
                    Some(Refused::NotWanted(_) | Refused::Stopped(_)) => Ok(Heard::Dropped),
                    _ => Err(Try::of(&e)),
                },
            }
        })
    }
}
