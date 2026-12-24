// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What a token names: keys, other tokens, itself, the bind it is for, and
//! how a person proved who they are (ADR 0099, rules 3 to 6).

use alloc::format;
use alloc::string::String;

use aspis_crypto::composite::{CompositeVerifyingKey, PUBLIC_KEY_LEN};
use aspis_crypto::hash::sha256;
use aspis_object_id::{Class, ObjectId};
use idl_rt::names::number;

use crate::form::ALG;
use crate::work::step;
use crate::{base64url, form};

/// A key's name: SHA-256 of the key as a JSON Web Key in its one form (RFC
/// 7638; RFC 9964, section 6). A header's `kid` and an access token's `jkt`
/// are one.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Thumbprint([u8; 32]);

impl Thumbprint {
    /// The name of this key.
    pub fn of(key: &CompositeVerifyingKey) -> Self {
        Self::of_octets(&key.to_bytes())
    }

    /// The name of the key with these octets, if they are one.
    pub(crate) fn of_octets(key: &[u8; PUBLIC_KEY_LEN]) -> Self {
        let text = jwk(key);
        step(text.len());
        Self(sha256(text.as_bytes()))
    }

    /// SHA-256's octets.
    pub const fn octets(&self) -> &[u8; 32] {
        &self.0
    }

    pub(crate) fn text(&self) -> String {
        base64url::encode(&self.0)
    }

    pub(crate) fn parse(text: &[u8]) -> Option<Self> {
        base64url::decode_array(text).map(Self)
    }
}

/// A key as a JSON Web Key (RFC 9964): the members that its thumbprint
/// covers, in that order, and no other.
pub(crate) fn jwk(key: &[u8; PUBLIC_KEY_LEN]) -> String {
    format!(
        r#"{{"alg":"{ALG}","kty":"{}","pub":"{}"}}"#,
        form::KEY_TYPE,
        base64url::encode(key)
    )
}

/// SHA-256 of a token's exact text: what a proof says about the tokens
/// beside it.
///
/// It may serve to find a token that was checked before. **It never serves
/// to refuse one,** since one set of claims has many signatures and so many
/// texts (ADR 0099, rule 12).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TokenHash([u8; 32]);

impl TokenHash {
    /// The hash of this text.
    pub fn of(token: &[u8]) -> Self {
        step(token.len());
        Self(sha256(token))
    }

    /// SHA-256's octets.
    pub const fn octets(&self) -> &[u8; 32] {
        &self.0
    }

    pub(crate) fn text(&self) -> String {
        base64url::encode(&self.0)
    }

    pub(crate) fn parse(text: &[u8]) -> Option<Self> {
        base64url::decode_array(text).map(Self)
    }
}

/// A token's own name, `jti`: 16 octets that nobody can guess and nothing
/// else has.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TokenId([u8; 16]);

impl TokenId {
    /// The name with these octets. They come fresh from the entropy service
    /// or the process's own generator, for each token.
    pub const fn from_random(octets: [u8; 16]) -> Self {
        Self(octets)
    }

    /// The octets.
    pub const fn octets(&self) -> &[u8; 16] {
        &self.0
    }

    pub(crate) fn text(&self) -> String {
        base64url::encode(&self.0)
    }

    pub(crate) fn parse(text: &[u8]) -> Option<Self> {
        base64url::decode_array(text).map(Self)
    }
}

/// What a bind asks for, and so what its proof is for: an object, one of its
/// interfaces, and the major and the minimum minor.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Bind {
    object: ObjectId,
    interface: ObjectId,
    major: u16,
    minor: u16,
}

impl Bind {
    /// The bind of `interface`, at `major` and at least `minor`, of
    /// `object`. `None` if `interface` isn't an interface's ID, so that
    /// nobody can mix up the two.
    pub fn new(object: ObjectId, interface: ObjectId, major: u16, minor: u16) -> Option<Self> {
        (interface.class() == Class::INTERFACE).then_some(Self {
            object,
            interface,
            major,
            minor,
        })
    }

    /// The proof's audience. This is the one place that writes the form.
    pub(crate) fn text(&self) -> String {
        format!(
            "{}/{}/{}.{}",
            self.object, self.interface, self.major, self.minor
        )
    }

    /// The bind that `text` spells, whatever the IDs' classes are.
    pub(crate) fn parse(text: &[u8]) -> Option<Self> {
        step(text.len());
        let id = |text| ObjectId::parse_text(text).ok();
        let (object, rest) = text.split_at_checked(ObjectId::TEXT_LEN)?;
        let rest = rest.strip_prefix(b"/")?;
        let (interface, rest) = rest.split_at_checked(ObjectId::TEXT_LEN)?;
        let rest = rest.strip_prefix(b"/")?;
        let (major, len) = number(rest)?;
        let rest = rest[len..].strip_prefix(b".")?;
        let (minor, len) = number(rest)?;
        (len == rest.len()).then_some(Self {
            object: id(object)?,
            interface: id(interface)?,
            major,
            minor,
        })
    }
}

/// How a person proved who they are, `acr`. This is the one closed table
/// (ADR 0099, rule 5).
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Login {
    /// A name and a passphrase.
    Passphrase,
}

impl Login {
    const TABLE: &[(Self, &str)] = &[(Self::Passphrase, "passphrase")];

    pub(crate) fn text(self) -> &'static str {
        Self::TABLE
            .iter()
            .find(|(login, _)| *login == self)
            .map_or("", |(_, text)| text)
    }

    pub(crate) fn parse(text: &[u8]) -> Option<Self> {
        Self::TABLE
            .iter()
            .find(|(_, t)| t.as_bytes() == text)
            .map(|(login, _)| *login)
    }
}

/// Prints the type's name alone: what a token says goes into no log.
macro_rules! quiet {
    ($($type:ty),*) => {$(
        impl core::fmt::Debug for $type {
            fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                f.write_str(concat!(stringify!($type), "(..)"))
            }
        }
    )*};
}
pub(crate) use quiet;

quiet!(Thumbprint, TokenHash, TokenId, Bind, Login);
