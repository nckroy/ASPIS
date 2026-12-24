// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Writing tokens (ADR 0099, rule 1). Signing takes two steps, because the
//! key service signs in another process:
//!
//! ```text
//! let unsigned = spec.unsigned(&key)?;
//! let signature = key_service.sign(unsigned.prehash());
//! let token = unsigned.finish(&signature)?;
//! ```

use alloc::boxed::Box;
use alloc::string::String;
use core::fmt;

use aspis_crypto::composite::{
    self, CompositeSignature, CompositeVerifyingKey, PREHASH_LEN, SIGNATURE_LEN,
};
use aspis_object_id::ObjectId;
use aspis_x509::{Identity, RealmDomain};

use crate::check::{Signatures, signed};
use crate::date::Dates;
use crate::form::{self, AccessClaims, ProofClaims, WorkloadClaims};
use crate::names::{Bind, Login, Thumbprint, TokenHash, TokenId, quiet};
use crate::scopes::Scopes;
use crate::{Kind, Reason};

/// Why a token isn't written.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WriteError {
    /// No scope, too many, too long, or one that isn't an action string.
    Scopes,
    /// Any checker would refuse the token, for this reason.
    Refused(Reason),
}

impl fmt::Display for WriteError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Scopes => f.write_str("not a list of scopes"),
            Self::Refused(reason) => write!(f, "every checker would refuse it: {reason}"),
        }
    }
}

impl core::error::Error for WriteError {}

impl From<Reason> for WriteError {
    fn from(reason: Reason) -> Self {
        Self::Refused(reason)
    }
}

/// What may vary in an access token.
#[derive(Clone, Copy)]
pub struct AccessSpec<'a> {
    /// The realm that issues it, and that it is for.
    pub realm: &'a RealmDomain,
    /// Whom it is about.
    pub person: ObjectId,
    /// The program that asks for the person.
    pub program: ObjectId,
    /// The name of the key in that program's WIT.
    pub key: Thumbprint,
    /// The most that it is good for.
    pub scopes: &'a Scopes,
    /// How the person proved who they are.
    pub login: Login,
    /// When that was, in seconds since 1970.
    pub authenticated: u64,
    /// The date, in seconds since 1970.
    pub issued: u64,
    /// How long it holds, in seconds: at most [`Kind::max_life`].
    pub life: u64,
    /// Its own name.
    pub id: TokenId,
}

impl AccessSpec<'_> {
    /// The token, for `signer` to sign: the realm's token key.
    pub fn unsigned(&self, signer: &CompositeVerifyingKey) -> Result<Unsigned, WriteError> {
        let claims = AccessClaims {
            login: self.login,
            audience: self.realm.clone(),
            authenticated: self.authenticated,
            program: self.program,
            key: self.key,
            dates: Dates::from(self.issued, self.life),
            issuer: self.realm.clone(),
            id: self.id,
            scopes: self.scopes.clone(),
            person: self.person,
        };
        claims.sound()?;
        let unsigned = Unsigned::new(Kind::Access, &claims.write(), signer);
        let blank = unsigned.blank();
        let (parts, _) = signed(Kind::Access, blank.as_bytes())?;
        same(&AccessClaims::read(&parts.claims)?, &claims)?;
        Ok(unsigned)
    }
}

/// What may vary in a workload identity token.
#[derive(Clone, Copy)]
pub struct WorkloadSpec<'a> {
    /// The program, in the realm that issues the token.
    pub program: &'a Identity,
    /// The program's key.
    pub key: &'a CompositeVerifyingKey,
    /// The date, in seconds since 1970.
    pub issued: u64,
    /// How long it holds, in seconds: at most [`Kind::max_life`].
    pub life: u64,
    /// Its own name.
    pub id: TokenId,
}

impl WorkloadSpec<'_> {
    /// The token, for `signer` to sign: the realm's token key.
    pub fn unsigned(&self, signer: &CompositeVerifyingKey) -> Result<Unsigned, WriteError> {
        if self.key == signer {
            return Err(Reason::KeyReuse.into());
        }
        let claims = WorkloadClaims {
            key: Box::new(self.key.to_bytes()),
            dates: Dates::from(self.issued, self.life),
            issuer: self.program.realm().clone(),
            id: self.id,
            program: self.program.clone(),
        };
        claims.sound()?;
        let unsigned = Unsigned::new(Kind::Workload, &claims.write(), signer);
        let blank = unsigned.blank();
        let (parts, _) = signed(Kind::Workload, blank.as_bytes())?;
        same(&WorkloadClaims::read(&parts.claims)?, &claims)?;
        Ok(unsigned)
    }
}

/// What may vary in a proof.
#[derive(Clone, Copy)]
pub struct ProofSpec<'a> {
    /// What the program binds to.
    pub bind: &'a Bind,
    /// The WIT that goes with it.
    pub workload_token: TokenHash,
    /// The access token that goes with it, if one does.
    pub access_token: Option<TokenHash>,
    /// The date, in seconds since 1970.
    pub issued: u64,
    /// How long it holds, in seconds: at most [`Kind::max_life`].
    pub life: u64,
    /// Its own name. It is what makes the proof count once.
    pub id: TokenId,
}

impl ProofSpec<'_> {
    /// The proof, for `signer` to sign: the key in the WIT.
    pub fn unsigned(&self, signer: &CompositeVerifyingKey) -> Result<Unsigned, WriteError> {
        // A proof has no date of issue, so only its writer can tell its life.
        let dates = Dates::from(self.issued, self.life);
        dates.sound(Kind::Proof)?;
        let claims = ProofClaims {
            bind: *self.bind,
            end: dates.end,
            id: self.id,
            access_token: self.access_token,
            workload_token: self.workload_token,
        };
        let unsigned = Unsigned::new(Kind::Proof, &claims.write(), signer);
        let blank = unsigned.blank();
        let parts = form::split(Kind::Proof, blank.as_bytes())?;
        form::read_header(Kind::Proof, &parts.header)?;
        same(&ProofClaims::read(&parts.claims)?, &claims)?;
        Ok(unsigned)
    }
}

/// Refuses a text that doesn't say what was asked for.
fn same<T: PartialEq>(read: &T, asked: &T) -> Result<(), Reason> {
    if read == asked {
        Ok(())
    } else {
        Err(Reason::Form)
    }
}

/// A token that waits for its signature. It was read back already, so
/// nobody signs a text that this library would refuse.
#[must_use = "an unsigned token is of no use until it is signed"]
pub struct Unsigned {
    kind: Kind,
    signed: String,
    signer: CompositeVerifyingKey,
}

impl Unsigned {
    fn new(kind: Kind, claims: &str, signer: &CompositeVerifyingKey) -> Self {
        let kid = (kind != Kind::Proof).then(|| Thumbprint::of(signer));
        let header = form::write_header(kind, kid.as_ref());
        Self {
            kind,
            signed: form::signed_part(&header, claims),
            signer: signer.clone(),
        }
    }

    /// The token with a signature that isn't one, for reading it back.
    fn blank(&self) -> String {
        form::compact(&self.signed, &[0; SIGNATURE_LEN])
    }

    /// The octets to sign, with an empty context.
    pub fn message(&self) -> &[u8] {
        self.signed.as_bytes()
    }

    /// The digest of [`Self::message`] that the key service signs
    /// (`CompositeSigningKey::sign_prehashed`), with an empty context.
    pub fn prehash(&self) -> [u8; PREHASH_LEN] {
        composite::prehash(self.message())
    }

    /// The key that must sign.
    pub fn signer(&self) -> &CompositeVerifyingKey {
        &self.signer
    }

    /// The signed token. The signature is verified first, so no token
    /// leaves here that every checker would refuse.
    pub fn finish(self, signature: &CompositeSignature) -> Result<Token, WriteError> {
        self.finish_with(Signatures::Composite, &signature.to_bytes())
    }

    pub(crate) fn finish_with(
        self,
        signatures: Signatures,
        signature: &[u8; SIGNATURE_LEN],
    ) -> Result<Token, WriteError> {
        signatures.hold(&self.signer, self.message(), signature)?;
        Ok(Token {
            kind: self.kind,
            text: form::compact(&self.signed, signature),
        })
    }
}

/// A signed token's text. It is for the one who asked for it, and for no
/// log.
#[derive(Clone, PartialEq, Eq)]
pub struct Token {
    kind: Kind,
    text: String,
}

impl Token {
    /// Which of the three it is.
    pub fn kind(&self) -> Kind {
        self.kind
    }

    /// The text to send.
    pub fn as_str(&self) -> &str {
        &self.text
    }

    /// The text to send.
    pub fn into_string(self) -> String {
        self.text
    }

    /// The hash that a proof names this token by.
    pub fn hash(&self) -> TokenHash {
        TokenHash::of(self.text.as_bytes())
    }
}

quiet!(
    AccessSpec<'_>,
    WorkloadSpec<'_>,
    ProofSpec<'_>,
    Unsigned,
    Token
);
