// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What this crate's tests and the fuzz gate share (feature `testing`): the
//! counts of the library's work, the parser of each rule of
//! `grammars/token.abnf`, what a token says, and a checker that takes a
//! stand-in for signatures. No product crate turns the feature on.

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

use aspis_crypto::composite::{CompositeVerifyingKey, PREHASH_LEN, SIGNATURE_LEN, prehash};
use aspis_x509::RealmDomain;

use crate::check::Signatures;
use crate::form::{
    AccessClaims, Cursor, ProofClaims, WorkloadClaims, read_header, read_jwk, split,
};
use crate::names::{Bind, Thumbprint, TokenHash, TokenId};
use crate::scopes::Scopes;
use crate::{Checker, Forgotten, KeysError, Kind, Reason, Token, Unsigned, WriteError};

pub(crate) static STEPS: AtomicU64 = AtomicU64::new(0);
pub(crate) static SIGNATURE_CHECKS: AtomicU64 = AtomicU64::new(0);

/// The octets that every thread of the process has looked at in this
/// library, each time that it did, **as far as the code says so** with
/// `work::step`. What aspis-crypto and `base64ct` do with an octet counts as
/// one. A new loop that says nothing isn't in here.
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

/// Reads a whole token as a checker does, without checking anything that it
/// says: each member's name and its value, written anew from what was read.
/// Two objects' only members are here by the path of what they hold.
pub fn said(kind: Kind, text: &[u8]) -> Result<Vec<(&'static str, String)>, Reason> {
    let parts = split(kind, text)?;
    let kid = read_header(kind, &parts.header)?;
    let mut said: Vec<_> = kid.map(|kid| ("kid", kid.text())).into_iter().collect();
    said.extend(match kind {
        Kind::Access => {
            let claims = AccessClaims::read(&parts.claims)?;
            vec![
                ("acr", claims.login.text().into()),
                ("aud", format!("spiffe://{}", claims.audience)),
                ("auth_time", claims.authenticated.to_string()),
                ("client_id", claims.program.to_string()),
                ("cnf.jkt", claims.key.text()),
                ("exp", claims.dates.end.to_string()),
                ("iat", claims.dates.issued.to_string()),
                ("iss", format!("https://{}", claims.issuer)),
                ("jti", claims.id.text()),
                ("nbf", claims.dates.start.to_string()),
                ("scope", claims.scopes.as_str().into()),
                ("sub", claims.person.to_string()),
            ]
        }
        Kind::Workload => {
            let claims = WorkloadClaims::read(&parts.claims)?;
            vec![
                ("cnf.jwk.pub", crate::base64url::encode(&claims.key[..])),
                ("exp", claims.dates.end.to_string()),
                ("iat", claims.dates.issued.to_string()),
                ("iss", format!("https://{}", claims.issuer)),
                ("jti", claims.id.text()),
                ("nbf", claims.dates.start.to_string()),
                ("sub", claims.program.to_string()),
            ]
        }
        Kind::Proof => {
            let claims = ProofClaims::read(&parts.claims)?;
            let mut said = vec![
                ("aud", claims.bind.text()),
                ("exp", claims.end.to_string()),
                ("jti", claims.id.text()),
            ];
            said.extend(claims.access_token.map(|h| ("oth.access_token", h.text())));
            said.push(("wth", claims.workload_token.text()));
            said
        }
    });
    Ok(said)
}

/// A checker that takes [`sign`]'s signatures, and no real one.
pub fn checker(realm: RealmDomain, keys: &[CompositeVerifyingKey]) -> Result<Checker, KeysError> {
    Checker::with(realm, keys, Signatures::StandIn)
}

/// A manager's memory that never forgot a proof.
pub fn nothing_forgotten() -> Forgotten {
    Forgotten::nothing()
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
