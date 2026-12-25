// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Checking tokens (ADR 0099, rules 5 to 9).
//!
//! The cheap checks come first and the signature last, so a token costs a
//! signature check only if nothing else is wrong with it, and never more
//! than one.

use alloc::vec::Vec;
use core::fmt;

use aspis_crypto::composite::{CompositeSignature, CompositeVerifyingKey};
use aspis_object_id::ObjectId;
use aspis_x509::{Identity, RealmDomain};

use crate::date::Now;
use crate::forgotten::{Forgotten, remember_until};
use crate::form::{self, AccessClaims, Parts, ProofClaims, WorkloadClaims};
use crate::names::{Bind, Login, Thumbprint, TokenHash, TokenId, quiet};
use crate::scopes::Scopes;
use crate::{Kind, Reason, Refused};

/// How a signature is checked.
#[derive(Clone, Copy)]
pub(crate) enum Signatures {
    /// With the composite, and an empty context (ADR 0015, rule 3).
    Composite,
    /// With what tests and the fuzz gate take in its place.
    #[cfg(feature = "testing")]
    StandIn,
}

impl Signatures {
    /// Whether `signature` is one of `key` over `signed`.
    pub(crate) fn hold(
        self,
        key: &CompositeVerifyingKey,
        signed: &[u8],
        signature: &[u8],
    ) -> Result<(), Reason> {
        let holds = match self {
            Self::Composite => verify(key, signed, signature),
            #[cfg(feature = "testing")]
            Self::StandIn => {
                crate::work::signature_check(signed.len());
                crate::testing::stand_in(key, signed)[..] == *signature
            }
        };
        holds.then_some(()).ok_or(Reason::Signature)
    }
}

/// Whether `signature` is the composite's, with an empty context. **Nothing
/// else in this crate verifies a signature,** so that each time is counted
/// (`tests/bounds.rs`).
fn verify(key: &CompositeVerifyingKey, signed: &[u8], signature: &[u8]) -> bool {
    crate::work::signature_check(signed.len());
    CompositeSignature::from_bytes(signature)
        .and_then(|signature| key.verify(signed, b"", &signature))
        .is_ok()
}

impl AccessClaims {
    /// What holds of an access token at any time and in any realm: it is
    /// about a person who uses a program, and its dates are in order.
    pub(crate) fn sound(&self) -> Result<(), Reason> {
        let minted = |id| Identity::new(self.issuer.clone(), id).is_workload();
        if !minted(self.person) || !minted(self.program) || self.person == self.program {
            return Err(Reason::Subject);
        }
        self.dates.sound(Kind::Access)?;
        if self.authenticated > self.dates.issued {
            return Err(Reason::Dates);
        }
        Ok(())
    }
}

impl WorkloadClaims {
    /// What holds of a WIT at any time and in any realm.
    pub(crate) fn sound(&self) -> Result<(), Reason> {
        if !self.program.is_workload() || *self.program.realm() != self.issuer {
            return Err(Reason::Subject);
        }
        self.dates.sound(Kind::Workload)
    }
}

/// Why a [`Checker`] can't be made.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeysError {
    /// No key, or more than [`Checker::MAX_KEYS`].
    Count,
    /// One key twice.
    Repeated,
}

impl fmt::Display for KeysError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Count => "no token key, or too many",
            Self::Repeated => "a token key twice",
        })
    }
}

impl core::error::Error for KeysError {}

/// Checks a realm's tokens. It has the realm's domain and the keys that
/// sign its tokens, which the caller knows from the realm's signed tree.
pub struct Checker {
    realm: RealmDomain,
    keys: Vec<(Thumbprint, CompositeVerifyingKey)>,
    signatures: Signatures,
}

impl Checker {
    /// The most token keys of a realm at one time.
    pub const MAX_KEYS: usize = 4;

    /// A checker for `realm`, whose tokens are signed with one of `keys`.
    pub fn new(realm: RealmDomain, keys: &[CompositeVerifyingKey]) -> Result<Self, KeysError> {
        Self::with(realm, keys, Signatures::Composite)
    }

    pub(crate) fn with(
        realm: RealmDomain,
        keys: &[CompositeVerifyingKey],
        signatures: Signatures,
    ) -> Result<Self, KeysError> {
        if keys.is_empty() || keys.len() > Self::MAX_KEYS {
            return Err(KeysError::Count);
        }
        let keys: Vec<_> = keys
            .iter()
            .map(|key| (Thumbprint::of(key), key.clone()))
            .collect();
        let repeated = |i: usize| keys[..i].iter().any(|(name, _)| *name == keys[i].0);
        if (1..keys.len()).any(repeated) {
            return Err(KeysError::Repeated);
        }
        Ok(Self {
            realm,
            keys,
            signatures,
        })
    }

    /// The realm whose tokens this checks.
    pub fn realm(&self) -> &RealmDomain {
        &self.realm
    }

    /// The realm's token key with this name.
    fn key(&self, name: &Thumbprint) -> Result<&CompositeVerifyingKey, Reason> {
        self.keys
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, key)| key)
            .ok_or(Reason::UnknownKey)
    }

    /// Checks an access token. `None` for `now` means that there is no date,
    /// and then nothing is checked.
    pub fn access_token(&self, text: &[u8], now: Option<Now>) -> Result<AccessToken, Refused> {
        self.read_access(text, now)
            .map_err(|reason| reason.of(Kind::Access))
    }

    fn read_access(&self, text: &[u8], now: Option<Now>) -> Result<AccessToken, Reason> {
        let now = now.ok_or(Reason::NoDate)?;
        let (parts, signer) = signed(Kind::Access, text)?;
        let claims = AccessClaims::read(&parts.claims)?;
        let key = self.key(&signer)?;
        if claims.issuer != self.realm {
            return Err(Reason::Issuer);
        }
        if claims.audience != self.realm {
            return Err(Reason::Audience);
        }
        claims.sound()?;
        claims.dates.hold(now)?;
        self.signatures.hold(key, parts.signed, &parts.signature)?;
        Ok(AccessToken {
            claims,
            signer,
            hash: TokenHash::of(text),
        })
    }

    /// Checks a workload identity token.
    pub fn workload_token(&self, text: &[u8], now: Option<Now>) -> Result<WorkloadToken, Refused> {
        self.read_workload(text, now)
            .map_err(|reason| reason.of(Kind::Workload))
    }

    fn read_workload(&self, text: &[u8], now: Option<Now>) -> Result<WorkloadToken, Reason> {
        let now = now.ok_or(Reason::NoDate)?;
        let (parts, signer) = signed(Kind::Workload, text)?;
        let claims = WorkloadClaims::read(&parts.claims)?;
        let key = self.key(&signer)?;
        if claims.issuer != self.realm {
            return Err(Reason::Issuer);
        }
        claims.sound()?;
        claims.dates.hold(now)?;
        let name = Thumbprint::of_octets(&claims.key);
        if self.key(&name).is_ok() {
            return Err(Reason::KeyReuse);
        }
        self.signatures.hold(key, parts.signed, &parts.signature)?;
        // Only now, so that nobody else can have a key decoded.
        let key = CompositeVerifyingKey::from_bytes(&claims.key[..]).map_err(|_| Reason::Key)?;
        Ok(WorkloadToken {
            program: claims.program,
            dates: claims.dates,
            id: claims.id,
            key,
            key_name: name,
            signer,
            hash: TokenHash::of(text),
        })
    }

    /// Whether an access token that was checked before holds at `now` too,
    /// and the key that signed it is still one of the realm's.
    pub fn access_token_holds(&self, token: &AccessToken, now: Option<Now>) -> Result<(), Refused> {
        let now = now.ok_or(Reason::NoDate.of(Kind::Access))?;
        self.own(&token.claims.issuer, &token.signer)
            .and_then(|()| token.claims.dates.hold(now))
            .map_err(|reason| reason.of(Kind::Access))
    }

    /// Whether a WIT that was checked before holds at `now` too, and the key
    /// that signed it is still one of the realm's.
    pub fn workload_token_holds(
        &self,
        token: &WorkloadToken,
        now: Option<Now>,
    ) -> Result<(), Refused> {
        let now = now.ok_or(Reason::NoDate.of(Kind::Workload))?;
        self.own(token.program.realm(), &token.signer)
            .and_then(|()| token.dates.hold(now))
            .map_err(|reason| reason.of(Kind::Workload))
    }

    /// Whether this realm issued a token, with a key that it still has.
    fn own(&self, issuer: &RealmDomain, signer: &Thumbprint) -> Result<(), Reason> {
        if *issuer != self.realm {
            return Err(Reason::Issuer);
        }
        self.key(signer).map(|_| ())
    }

    /// Checks a proof for `bind`, with the WIT and the access token that were
    /// shown beside it. Both are looked at again, since they may have been
    /// checked some time ago.
    ///
    /// **A proof is for one use.** The caller remembers its
    /// [`id`](Proof::id) and [`key`](Proof::key) until
    /// [`remember_until`](Proof::remember_until), refuses a second one, and
    /// says in `forgotten` what it no longer remembers.
    pub fn proof(
        &self,
        text: &[u8],
        workload_token: &WorkloadToken,
        access_token: Option<&AccessToken>,
        bind: &Bind,
        forgotten: &Forgotten,
        now: Option<Now>,
    ) -> Result<Proof, Refused> {
        let of_proof = |reason: Reason| reason.of(Kind::Proof);
        self.workload_token_holds(workload_token, now)?;
        if let Some(token) = access_token {
            self.access_token_holds(token, now)?;
            if token.claims.key != workload_token.key_name {
                return Err(of_proof(Reason::OtherKey));
            }
            if token.claims.program != *workload_token.program.id() {
                return Err(of_proof(Reason::OtherProgram));
            }
        }
        self.read_proof(text, workload_token, access_token, bind, forgotten, now)
            .map_err(of_proof)
    }

    fn read_proof(
        &self,
        text: &[u8],
        workload_token: &WorkloadToken,
        access_token: Option<&AccessToken>,
        bind: &Bind,
        forgotten: &Forgotten,
        now: Option<Now>,
    ) -> Result<Proof, Reason> {
        let now = now.ok_or(Reason::NoDate)?;
        let parts = form::split(Kind::Proof, text)?;
        form::read_header(Kind::Proof, &parts.header)?;
        let claims = ProofClaims::read(&parts.claims)?;
        if claims.bind != *bind {
            return Err(Reason::Audience);
        }
        now.before(claims.end)?;
        forgotten.knows(claims.end)?;
        now.near(claims.end)?;
        if claims.workload_token != workload_token.hash {
            return Err(Reason::OtherWorkloadToken);
        }
        if claims.access_token != access_token.map(|token| token.hash) {
            return Err(Reason::OtherAccessToken);
        }
        self.signatures
            .hold(&workload_token.key, parts.signed, &parts.signature)?;
        Ok(Proof {
            id: claims.id,
            key: workload_token.key_name,
            end: claims.end,
        })
    }
}

impl fmt::Debug for Checker {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Checker({}, {} keys)", self.realm, self.keys.len())
    }
}

/// The parts of a token that the realm signs, and the name of the key that
/// it says signed it.
pub(crate) fn signed(kind: Kind, text: &[u8]) -> Result<(Parts<'_>, Thumbprint), Reason> {
    let parts = form::split(kind, text)?;
    let signer = form::read_header(kind, &parts.header)?.ok_or(Reason::Form)?;
    Ok((parts, signer))
}

/// An access token that was checked: a person, who uses a program.
#[derive(Clone)]
pub struct AccessToken {
    claims: AccessClaims,
    signer: Thumbprint,
    hash: TokenHash,
}

impl AccessToken {
    /// The person's object ID.
    pub fn person(&self) -> &ObjectId {
        &self.claims.person
    }

    /// The object ID of the program that the token was issued to.
    pub fn program(&self) -> &ObjectId {
        &self.claims.program
    }

    /// The most that the token is good for.
    pub fn scopes(&self) -> &Scopes {
        &self.claims.scopes
    }

    /// How the person proved who they are.
    pub fn login(&self) -> Login {
        self.claims.login
    }

    /// When that was, in seconds since 1970.
    pub fn authenticated(&self) -> u64 {
        self.claims.authenticated
    }

    /// When the token ends, in seconds since 1970, without any leeway.
    pub fn end(&self) -> u64 {
        self.claims.dates.end
    }

    /// The token's own name.
    pub fn id(&self) -> &TokenId {
        &self.claims.id
    }

    /// The name of the program's key.
    pub fn key(&self) -> &Thumbprint {
        &self.claims.key
    }

    /// The hash of the token's text.
    pub fn hash(&self) -> &TokenHash {
        &self.hash
    }
}

/// A workload identity token that was checked: a program, and its key.
#[derive(Clone)]
pub struct WorkloadToken {
    program: Identity,
    dates: crate::date::Dates,
    id: TokenId,
    key: CompositeVerifyingKey,
    key_name: Thumbprint,
    signer: Thumbprint,
    hash: TokenHash,
}

impl WorkloadToken {
    /// The program's identity.
    pub fn program(&self) -> &Identity {
        &self.program
    }

    /// When the token ends, in seconds since 1970, without any leeway.
    pub fn end(&self) -> u64 {
        self.dates.end
    }

    /// The token's own name.
    pub fn id(&self) -> &TokenId {
        &self.id
    }

    /// The name of the program's key.
    pub fn key(&self) -> &Thumbprint {
        &self.key_name
    }

    /// The hash of the token's text.
    pub fn hash(&self) -> &TokenHash {
        &self.hash
    }
}

/// A proof that was checked: the program holds its key, and wants this bind.
/// It counts once.
#[derive(Clone)]
#[must_use = "a proof counts only if its id wasn't used before"]
pub struct Proof {
    id: TokenId,
    key: Thumbprint,
    end: u64,
}

impl Proof {
    /// The proof's own name. With [`Self::key`] it says which proof this is:
    /// another program may use the same name.
    pub fn id(&self) -> &TokenId {
        &self.id
    }

    /// The name of the key that signed it.
    pub fn key(&self) -> &Thumbprint {
        &self.key
    }

    /// The date, in seconds since 1970, until which the caller remembers the
    /// proof. It is at most 180 seconds away. From then on the proof has
    /// ended, however unsure the clock is. **But a date may step back** (ADR
    /// 0088, rule 2), and then the proof would hold again. So whoever forgets
    /// it says so with [`Forgotten::forget`].
    pub fn remember_until(&self) -> u64 {
        remember_until(self.end)
    }
}

quiet!(AccessToken, WorkloadToken, Proof);
