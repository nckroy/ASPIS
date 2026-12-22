// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What a handshake asks its caller, and the box that carries a question
//! out of rustls.

use alloc::{sync::Arc, vec::Vec};
use core::sync::atomic::{AtomicU8, Ordering};

use aspis_crypto::composite::{CompositeVerifyingKey, PREHASH_LEN};
use aspis_crypto::hash::Sha3_256;

/// What a handshake waits for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Question {
    /// Names this question. An [`Answer`] carries it, so that one that comes
    /// late or twice can't be taken for another's.
    pub id: [u8; 32],
    /// What is asked.
    pub ask: Ask,
}

/// The two things that a handshake can't find out by itself.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Ask {
    /// Sign the message with this SHA-512 digest with this node's key, under
    /// the empty context: a composite signature of ML-DSA-65 and RSA-3072
    /// (`aspis_crypto::composite`).
    Signature {
        /// The digest of the message, `aspis_crypto::composite::prehash`.
        digest: [u8; PREHASH_LEN],
    },
    /// May this peer be talked to?
    Verdict {
        /// Its certificates in DER, its own first, as they came. Copies of
        /// the question share them.
        chain: Arc<[Vec<u8>]>,
    },
}

/// The answer to a [`Question`].
#[derive(Clone, Debug)]
pub enum Answer {
    /// The signature that was asked for.
    Signature {
        /// The question's `id`.
        question: [u8; 32],
        /// The composite signature.
        signature: Vec<u8>,
    },
    /// The peer may be talked to.
    Approved {
        /// The question's `id`.
        question: [u8; 32],
        /// The public key in the peer's own certificate. The handshake's
        /// signature is checked with it.
        key: CompositeVerifyingKey,
    },
    /// No: this node doesn't sign, or the peer isn't let in. The handshake
    /// ends.
    Refused {
        /// The question's `id`.
        question: [u8; 32],
    },
}

impl Answer {
    /// The question that this answers.
    pub fn question(&self) -> &[u8; 32] {
        match self {
            Self::Signature { question, .. }
            | Self::Approved { question, .. }
            | Self::Refused { question } => question,
        }
    }
}

/// The identifier of a request for a signature.
pub(crate) fn signature_id(digest: &[u8; PREHASH_LEN]) -> [u8; 32] {
    let mut hash = Sha3_256::new();
    hash.update(b"ASPIS aspis-quic signature v1");
    hash.update(digest);
    hash.finalize()
}

/// The identifier of a chain, which is also what "the same chain" means.
pub(crate) fn chain_id<'a>(chain: impl Iterator<Item = &'a [u8]>) -> [u8; 32] {
    let mut hash = Sha3_256::new();
    hash.update(b"ASPIS aspis-quic certificate chain v1");
    for certificate in chain {
        hash.update(&(certificate.len() as u64).to_be_bytes());
        hash.update(certificate);
    }
    hash.finalize()
}

/// What rustls's signer or verifier left behind before it failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Asked {
    Signature([u8; PREHASH_LEN]),
    /// The identifier of the chain that rustls showed.
    Verdict([u8; 32]),
}

const NOTHING: u8 = 0;
const SIGNATURE: u8 = 1;
const VERDICT: u8 = 2;

/// Carries a question from rustls's traits, which are `Send + Sync` and give
/// `&self`, to the handshake. Atomic octets do that without `unsafe` and
/// without a lock. One thread writes and then reads it, so no order is
/// needed.
#[derive(Debug, Default)]
pub(crate) struct Outbox {
    kind: AtomicU8,
    octets: [Octets<32>; 2],
    /// Whether `verified` is set.
    has_verified: AtomicU8,
    /// The peer's signature that was checked and found good.
    verified: Octets<32>,
}

#[derive(Debug)]
struct Octets<const N: usize>([AtomicU8; N]);

impl<const N: usize> Default for Octets<N> {
    fn default() -> Self {
        Self([const { AtomicU8::new(0) }; N])
    }
}

impl<const N: usize> Octets<N> {
    fn store(&self, from: &[u8; N]) {
        for (to, from) in self.0.iter().zip(from) {
            to.store(*from, Ordering::Relaxed);
        }
    }
    fn load(&self) -> [u8; N] {
        let mut out = [0; N];
        for (to, from) in out.iter_mut().zip(&self.0) {
            *to = from.load(Ordering::Relaxed);
        }
        out
    }
}

impl Outbox {
    pub(crate) fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    pub(crate) fn ask(&self, asked: Asked) {
        let [first, second] = &self.octets;
        let kind = match asked {
            Asked::Signature(digest) => {
                let (a, b) = digest.split_at(32);
                // Both halves have 32 octets.
                if let (Ok(a), Ok(b)) = (a.try_into(), b.try_into()) {
                    first.store(a);
                    second.store(b);
                }
                SIGNATURE
            }
            Asked::Verdict(chain) => {
                first.store(&chain);
                VERDICT
            }
        };
        self.kind.store(kind, Ordering::Relaxed);
    }

    /// Takes the question out.
    pub(crate) fn take(&self) -> Option<Asked> {
        let [first, second] = &self.octets;
        match self.kind.swap(NOTHING, Ordering::Relaxed) {
            SIGNATURE => {
                let mut digest = [0; PREHASH_LEN];
                let (a, b) = digest.split_at_mut(32);
                a.copy_from_slice(&first.load());
                b.copy_from_slice(&second.load());
                Some(Asked::Signature(digest))
            }
            VERDICT => Some(Asked::Verdict(first.load())),
            _ => None,
        }
    }

    pub(crate) fn set_verified(&self, signature: &[u8; 32]) {
        self.verified.store(signature);
        self.has_verified.store(1, Ordering::Relaxed);
    }

    pub(crate) fn verified(&self) -> Option<[u8; 32]> {
        (self.has_verified.load(Ordering::Relaxed) == 1).then(|| self.verified.load())
    }
}
