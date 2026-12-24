// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What this crate's tests and the fuzz gate share (feature `testing`): the
//! counts of the library's work, the parser of each rule of
//! `grammars/token.abnf`, and a checker that takes a stand-in for
//! signatures. No product crate turns the feature on.

use core::sync::atomic::{AtomicU64, Ordering};

use aspis_crypto::composite::{CompositeVerifyingKey, PREHASH_LEN, SIGNATURE_LEN, prehash};
use aspis_x509::RealmDomain;

use crate::check::Signatures;
use crate::form::{
    AccessClaims, Cursor, ProofClaims, WorkloadClaims, read_header, read_jwk, split,
};
use crate::names::{Bind, Thumbprint, TokenHash, TokenId};
use crate::scopes::Scopes;
use crate::{Checker, KeysError, Kind, Token, Unsigned, WriteError};

pub(crate) static STEPS: AtomicU64 = AtomicU64::new(0);
pub(crate) static SIGNATURE_CHECKS: AtomicU64 = AtomicU64::new(0);

/// The octets that every thread of the process has looked at in this
/// library, each time that it did. What aspis-crypto and `base64ct` do with
/// an octet counts as one.
pub fn steps() -> u64 {
    STEPS.load(Ordering::Relaxed)
}

/// The signatures that every thread of the process has checked, with the
/// stand-in too.
pub fn signature_checks() -> u64 {
    SIGNATURE_CHECKS.load(Ordering::Relaxed)
}

/// Whether the library reads `text` as this rule of the grammar. `None` for
/// a rule that it has no parser of.
pub fn reads(rule: &str, text: &[u8]) -> Option<bool> {
    Some(match rule {
        "access-header" => read_header(Kind::Access, text).is_ok(),
        "wit-header" => read_header(Kind::Workload, text).is_ok(),
        "proof-header" => read_header(Kind::Proof, text).is_ok(),
        "access-claims" => AccessClaims::read(text).is_ok(),
        "wit-claims" => WorkloadClaims::read(text).is_ok(),
        "proof-claims" => ProofClaims::read(text).is_ok(),
        "token-scope" => Scopes::parse(text).is_some(),
        "token-jwk" => {
            let mut at = Cursor::new(text);
            read_jwk(&mut at).is_ok_and(|_| at.is_at_end())
        }
        "proof-audience" => Bind::parse(text).is_some(),
        "token-hash" => Thumbprint::parse(text).is_some() && TokenHash::parse(text).is_some(),
        "token-id" => TokenId::parse(text).is_some(),
        // The kind with the longest texts.
        "token" => split(Kind::Access, text).is_ok(),
        _ => return None,
    })
}

/// A checker that takes [`sign`]'s signatures, and no real one.
pub fn checker(realm: RealmDomain, keys: &[CompositeVerifyingKey]) -> Result<Checker, KeysError> {
    Checker::with(realm, keys, Signatures::StandIn)
}

/// The stand-in for `key`'s signature over `signed`. Anybody can make it.
pub fn stand_in(key: &CompositeVerifyingKey, signed: &[u8]) -> [u8; SIGNATURE_LEN] {
    let mut seed = [0; 32 + PREHASH_LEN];
    seed[..32].copy_from_slice(Thumbprint::of(key).octets());
    seed[32..].copy_from_slice(&prehash(signed));
    let block = prehash(&seed);
    core::array::from_fn(|i| block[i % block.len()])
}

/// Signs a token with the stand-in.
pub fn sign(unsigned: Unsigned) -> Result<Token, WriteError> {
    let signature = stand_in(unsigned.signer(), unsigned.message());
    unsigned.finish_with(Signatures::StandIn, &signature)
}
