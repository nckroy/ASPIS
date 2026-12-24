// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The one text of each token (ADR 0099, rules 2 to 4), as
//! `grammars/token.abnf` gives it: written, and read back by a cursor that
//! compares.
//!
//! What a text says is judged in `check.rs`. Here it is only in the form or
//! not.

use alloc::boxed::Box;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::str;

use aspis_crypto::composite::{PUBLIC_KEY_LEN, SIGNATURE_LEN};
use aspis_object_id::ObjectId;
use aspis_x509::{Identity, RealmDomain};

use crate::base64url::{self, decode, decode_array, text_len};
use crate::date::{Dates, MAX_DATE};
use crate::names::{Bind, Login, Thumbprint, TokenHash, TokenId, jwk};
use crate::scopes::Scopes;
use crate::work::step;
use crate::{Kind, Reason};

/// The composite's name in JOSE (ADR 0015, rule 3). `tests/grammar.rs`
/// compares it with aspis-crypto's table.
pub(crate) const ALG: &str = "urn:oid:1.3.6.1.5.5.7.6.41";
/// The kind of key that carries its algorithm's name (RFC 9964).
pub(crate) const KEY_TYPE: &str = "AKP";
/// What the issuer's URI starts with.
const ISSUER: &str = "https://";

impl Kind {
    /// The length of the longest token of this kind, in octets: that of the
    /// longest text that the grammar allows. A longer one isn't read.
    pub const fn max_len(self) -> usize {
        match self {
            Self::Access => 11_770,
            Self::Workload => 10_295,
            Self::Proof => 5_456,
        }
    }

    /// The header's `typ`.
    pub(crate) const fn typ(self) -> &'static str {
        match self {
            Self::Access => "at+jwt",
            Self::Workload => "wit+jwt",
            Self::Proof => "wpt+jwt",
        }
    }
}

/// Reads a text that has one form, from its start.
pub(crate) struct Cursor<'a> {
    rest: &'a [u8],
}

impl<'a> Cursor<'a> {
    pub(crate) fn new(text: &'a [u8]) -> Self {
        Self { rest: text }
    }

    /// Passes over `text`, if it is next.
    fn take(&mut self, text: &str) -> bool {
        step(text.len());
        match self.rest.strip_prefix(text.as_bytes()) {
            Some(rest) => {
                self.rest = rest;
                true
            }
            None => false,
        }
    }

    /// Passes over `text`, which must be next.
    fn expect(&mut self, text: &str) -> Result<(), Reason> {
        self.take(text).then_some(()).ok_or(Reason::Form)
    }

    /// The octets up to the next quotation mark, and passes over it. Who
    /// reads them knows an alphabet without escapes.
    fn string(&mut self) -> Result<&'a [u8], Reason> {
        let end = self.rest.iter().position(|&octet| octet == b'"');
        let end = end.ok_or(Reason::Form)?;
        step(end + 1);
        let (text, rest) = self.rest.split_at(end);
        self.rest = &rest[1..];
        Ok(text)
    }

    /// The string that comes next, as `parse` reads it.
    fn parsed<T>(&mut self, parse: impl FnOnce(&'a [u8]) -> Option<T>) -> Result<T, Reason> {
        parse(self.string()?).ok_or(Reason::Form)
    }

    /// A date: digits without a leading zero, at most [`MAX_DATE`].
    fn date(&mut self) -> Result<u64, Reason> {
        // MAX_DATE has 19 digits, so 20 are enough to see that it is over.
        let len = self
            .rest
            .iter()
            .take(20)
            .take_while(|octet| octet.is_ascii_digit())
            .count();
        step(len + 1);
        let (digits, rest) = self.rest.split_at(len);
        if len == 0 || (len > 1 && digits[0] == b'0') {
            return Err(Reason::Form);
        }
        let date = digits.iter().try_fold(0u64, |date, digit| {
            date.checked_mul(10)?.checked_add(u64::from(digit - b'0'))
        });
        self.rest = rest;
        date.filter(|&date| date <= MAX_DATE).ok_or(Reason::Form)
    }

    /// Whether nothing is left.
    pub(crate) fn is_at_end(&self) -> bool {
        self.rest.is_empty()
    }

    /// Nothing may be left.
    fn end(&self) -> Result<(), Reason> {
        self.is_at_end().then_some(()).ok_or(Reason::Form)
    }
}

fn domain(text: &[u8]) -> Option<RealmDomain> {
    step(text.len());
    RealmDomain::parse(str::from_utf8(text).ok()?).ok()
}

fn issuer(text: &[u8]) -> Option<RealmDomain> {
    domain(text.strip_prefix(ISSUER.as_bytes())?)
}

fn realm(text: &[u8]) -> Option<RealmDomain> {
    domain(text.strip_prefix(Identity::SCHEME.as_bytes())?)
}

fn identity(text: &[u8]) -> Option<Identity> {
    step(text.len());
    Identity::parse(str::from_utf8(text).ok()?).ok()
}

fn object(text: &[u8]) -> Option<ObjectId> {
    step(text.len());
    ObjectId::parse_text(text).ok()
}

/// A header. `kid` is there except in a proof.
pub(crate) fn write_header(kind: Kind, kid: Option<&Thumbprint>) -> String {
    let kid = kid.map_or(String::new(), |k| format!(r#""kid":"{}","#, k.text()));
    format!(r#"{{"alg":"{ALG}",{kid}"typ":"{}"}}"#, kind.typ())
}

/// The key's name in the header of a token of this kind.
pub(crate) fn read_header(kind: Kind, text: &[u8]) -> Result<Option<Thumbprint>, Reason> {
    let mut at = Cursor::new(text);
    at.expect(r#"{"alg":""#)?;
    if at.string()? != ALG.as_bytes() {
        return Err(Reason::Algorithm);
    }
    let kid = match kind {
        Kind::Proof => None,
        Kind::Access | Kind::Workload => {
            at.expect(r#","kid":""#)?;
            Some(at.parsed(Thumbprint::parse)?)
        }
    };
    at.expect(r#","typ":""#)?;
    if at.string()? != kind.typ().as_bytes() {
        return Err(Reason::Type);
    }
    at.expect("}")?;
    at.end()?;
    Ok(kid)
}

/// What an access token says.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct AccessClaims {
    pub(crate) login: Login,
    pub(crate) audience: RealmDomain,
    pub(crate) authenticated: u64,
    pub(crate) program: ObjectId,
    pub(crate) key: Thumbprint,
    pub(crate) dates: Dates,
    pub(crate) issuer: RealmDomain,
    pub(crate) id: TokenId,
    pub(crate) scopes: Scopes,
    pub(crate) person: ObjectId,
}

impl AccessClaims {
    pub(crate) fn write(&self) -> String {
        format!(
            concat!(
                r#"{{"acr":"{}","aud":"{}{}","auth_time":{},"client_id":"{}","#,
                r#""cnf":{{"jkt":"{}"}},"exp":{},"iat":{},"iss":"{}{}","jti":"{}","#,
                r#""nbf":{},"scope":"{}","sub":"{}"}}"#
            ),
            self.login.text(),
            Identity::SCHEME,
            self.audience,
            self.authenticated,
            self.program,
            self.key.text(),
            self.dates.end,
            self.dates.issued,
            ISSUER,
            self.issuer,
            self.id.text(),
            self.dates.start,
            self.scopes.as_str(),
            self.person,
        )
    }

    pub(crate) fn read(text: &[u8]) -> Result<Self, Reason> {
        let mut at = Cursor::new(text);
        at.expect(r#"{"acr":""#)?;
        let login = at.parsed(Login::parse)?;
        at.expect(r#","aud":""#)?;
        let audience = at.parsed(realm)?;
        at.expect(r#","auth_time":"#)?;
        let authenticated = at.date()?;
        at.expect(r#","client_id":""#)?;
        let program = at.parsed(object)?;
        at.expect(r#","cnf":{"jkt":""#)?;
        let key = at.parsed(Thumbprint::parse)?;
        at.expect(r#"},"exp":"#)?;
        let end = at.date()?;
        at.expect(r#","iat":"#)?;
        let issued = at.date()?;
        at.expect(r#","iss":""#)?;
        let issuer = at.parsed(issuer)?;
        at.expect(r#","jti":""#)?;
        let id = at.parsed(TokenId::parse)?;
        at.expect(r#","nbf":"#)?;
        let start = at.date()?;
        at.expect(r#","scope":""#)?;
        let scopes = at.parsed(Scopes::parse)?;
        at.expect(r#","sub":""#)?;
        let person = at.parsed(object)?;
        at.expect("}")?;
        at.end()?;
        Ok(Self {
            login,
            audience,
            authenticated,
            program,
            key,
            dates: Dates { issued, start, end },
            issuer,
            id,
            scopes,
            person,
        })
    }
}

/// The octets of a WIT's key. Nobody has looked yet whether they are a key.
pub(crate) type KeyOctets = Box<[u8; PUBLIC_KEY_LEN]>;

/// What a WIT says.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct WorkloadClaims {
    pub(crate) key: KeyOctets,
    pub(crate) dates: Dates,
    pub(crate) issuer: RealmDomain,
    pub(crate) id: TokenId,
    pub(crate) program: Identity,
}

/// A key as [`jwk`] writes it, at the cursor.
pub(crate) fn read_jwk(at: &mut Cursor<'_>) -> Result<KeyOctets, Reason> {
    at.expect(r#"{"alg":""#)?;
    if at.string()? != ALG.as_bytes() {
        return Err(Reason::Algorithm);
    }
    at.expect(r#","kty":""#)?;
    at.expect(KEY_TYPE)?;
    at.expect(r#"","pub":""#)?;
    let key = at.parsed(|text| {
        let octets = (text.len() == text_len(PUBLIC_KEY_LEN)).then(|| decode(text))??;
        octets.into_boxed_slice().try_into().ok()
    })?;
    at.expect("}")?;
    Ok(key)
}

impl WorkloadClaims {
    pub(crate) fn write(&self) -> String {
        format!(
            concat!(
                r#"{{"cnf":{{"jwk":{}}},"exp":{},"iat":{},"iss":"{}{}","#,
                r#""jti":"{}","nbf":{},"sub":"{}"}}"#
            ),
            jwk(&self.key),
            self.dates.end,
            self.dates.issued,
            ISSUER,
            self.issuer,
            self.id.text(),
            self.dates.start,
            self.program,
        )
    }

    pub(crate) fn read(text: &[u8]) -> Result<Self, Reason> {
        let mut at = Cursor::new(text);
        at.expect(r#"{"cnf":{"jwk":"#)?;
        let key = read_jwk(&mut at)?;
        at.expect(r#"},"exp":"#)?;
        let end = at.date()?;
        at.expect(r#","iat":"#)?;
        let issued = at.date()?;
        at.expect(r#","iss":""#)?;
        let issuer = at.parsed(issuer)?;
        at.expect(r#","jti":""#)?;
        let id = at.parsed(TokenId::parse)?;
        at.expect(r#","nbf":"#)?;
        let start = at.date()?;
        at.expect(r#","sub":""#)?;
        let program = at.parsed(identity)?;
        at.expect("}")?;
        at.end()?;
        Ok(Self {
            key,
            dates: Dates { issued, start, end },
            issuer,
            id,
            program,
        })
    }
}

/// What a proof says.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct ProofClaims {
    pub(crate) bind: Bind,
    pub(crate) end: u64,
    pub(crate) id: TokenId,
    pub(crate) access_token: Option<TokenHash>,
    pub(crate) workload_token: TokenHash,
}

impl ProofClaims {
    pub(crate) fn write(&self) -> String {
        let other = self.access_token.map_or(String::new(), |hash| {
            format!(r#""oth":{{"access_token":"{}"}},"#, hash.text())
        });
        format!(
            r#"{{"aud":"{}","exp":{},"jti":"{}",{other}"wth":"{}"}}"#,
            self.bind.text(),
            self.end,
            self.id.text(),
            self.workload_token.text(),
        )
    }

    pub(crate) fn read(text: &[u8]) -> Result<Self, Reason> {
        let mut at = Cursor::new(text);
        at.expect(r#"{"aud":""#)?;
        let bind = at.parsed(Bind::parse)?;
        at.expect(r#","exp":"#)?;
        let end = at.date()?;
        at.expect(r#","jti":""#)?;
        let id = at.parsed(TokenId::parse)?;
        let access_token = if at.take(r#","oth":{"access_token":""#) {
            let hash = at.parsed(TokenHash::parse)?;
            at.expect("}")?;
            Some(hash)
        } else {
            None
        };
        at.expect(r#","wth":""#)?;
        let workload_token = at.parsed(TokenHash::parse)?;
        at.expect("}")?;
        at.end()?;
        Ok(Self {
            bind,
            end,
            id,
            access_token,
            workload_token,
        })
    }
}

/// The octets that a signature covers: the header and the claims, in
/// base64url with a dot between them (RFC 7515, section 5.1).
pub(crate) fn signed_part(header: &str, claims: &str) -> String {
    let mut text = base64url::encode(header.as_bytes());
    text.push('.');
    text.push_str(&base64url::encode(claims.as_bytes()));
    text
}

/// A whole token's text.
pub(crate) fn compact(signed: &str, signature: &[u8; SIGNATURE_LEN]) -> String {
    format!("{signed}.{}", base64url::encode(signature))
}

/// A token's three parts, decoded.
pub(crate) struct Parts<'a> {
    /// What the signature covers.
    pub(crate) signed: &'a [u8],
    pub(crate) header: Vec<u8>,
    pub(crate) claims: Vec<u8>,
    pub(crate) signature: Vec<u8>,
}

/// The parts of a token of this kind.
pub(crate) fn split(kind: Kind, text: &[u8]) -> Result<Parts<'_>, Reason> {
    if text.len() > kind.max_len() {
        return Err(Reason::TooLong);
    }
    step(text.len());
    let mut parts = text.split(|&octet| octet == b'.');
    let (Some(header), Some(claims), Some(signature), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(Reason::Form);
    };
    let signed = &text[..header.len() + 1 + claims.len()];
    Ok(Parts {
        signed,
        header: decode(header).ok_or(Reason::Form)?,
        claims: decode(claims).ok_or(Reason::Form)?,
        signature: decode_array::<SIGNATURE_LEN>(signature)
            .ok_or(Reason::Form)?
            .into(),
    })
}
