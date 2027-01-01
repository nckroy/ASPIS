// SPDX-FileCopyrightText: 2026-2027 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A second reader of the realm's tokens, written from ADR 0099, rules 2 to 7,
//! for `token-read` and `token-check` (C37a).
//!
//! It shares no code with `crates/token`, and works the other way around.
//! The library compares a text with the one form, from its start. This parses
//! the JSON with `serde_json`, holds the tree to a table of members, and
//! writes it again in the one form to see that the text was that. Object IDs,
//! action strings, a realm's name and an identity's URI are read by their own
//! crates, each a target of its own.

use aspis_object_id::ObjectId;
use aspis_token::{Kind, Reason};
use aspis_x509::{Identity, RealmDomain};
use idl_rt::names::parse_action_ref;
use serde_json::Value;

/// The composite's name (rule 3).
pub const ALG: &str = "urn:oid:1.3.6.1.5.5.7.6.41";
/// The octets of the composite's signature and public key (RFC 10073).
pub const SIGNATURE_LEN: usize = 3_693;
const KEY_LEN: usize = 2_350;

/// What a member holds.
#[derive(Clone, Copy)]
pub enum What {
    /// Just this text. It isn't among what a token says.
    Fixed(&'static str),
    /// How the person proved who they are (rule 5).
    Login,
    /// `spiffe://` and a realm's name.
    Realm,
    /// `https://` and a realm's name.
    Issuer,
    /// An object ID's text.
    Id,
    /// An identity's URI.
    Program,
    /// Seconds since 1970, up to 2^63 - 1.
    Date,
    /// 32 octets.
    Hash,
    /// 16 octets.
    Name,
    /// Octets of a composite public key's length.
    Key,
    /// 1 to 64 action strings of at most 4,096 octets.
    Scope,
    /// `<object>/<interface>/<major>.<minor>`.
    Bind,
    /// An object with just these members.
    Object(Members),
}

type Members = &'static [(&'static str, What)];

const JWK: Members = &[
    ("alg", What::Fixed(ALG)),
    ("kty", What::Fixed("AKP")),
    ("pub", What::Key),
];
const ACCESS: Members = &[
    ("acr", What::Login),
    ("aud", What::Realm),
    ("auth_time", What::Date),
    ("client_id", What::Id),
    ("cnf", What::Object(&[("jkt", What::Hash)])),
    ("exp", What::Date),
    ("iat", What::Date),
    ("iss", What::Issuer),
    ("jti", What::Name),
    ("nbf", What::Date),
    ("scope", What::Scope),
    ("sub", What::Id),
];
const WORKLOAD: Members = &[
    ("cnf", What::Object(&[("jwk", What::Object(JWK))])),
    ("exp", What::Date),
    ("iat", What::Date),
    ("iss", What::Issuer),
    ("jti", What::Name),
    ("nbf", What::Date),
    ("sub", What::Program),
];
const PROOF: Members = &[
    ("aud", What::Bind),
    ("exp", What::Date),
    ("jti", What::Name),
    ("oth", What::Object(&[("access_token", What::Hash)])),
    ("rqh", What::Hash),
    ("wth", What::Hash),
];
const ALONE: Members = &[
    ("aud", What::Bind),
    ("exp", What::Date),
    ("jti", What::Name),
    ("rqh", What::Hash),
    ("wth", What::Hash),
];

/// `typ`, the most octets of a token, and the grammar's rules for its header
/// and its claims.
pub fn kind(kind: Kind) -> (&'static str, usize, &'static str, &'static str) {
    match kind {
        Kind::Access => ("at+jwt", 11_770, "access-header", "access-claims"),
        Kind::Workload => ("wit+jwt", 10_295, "wit-header", "wit-claims"),
        Kind::Proof => ("wpt+jwt", 5_526, "proof-header", "proof-claims"),
    }
}

const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// Base64url without padding.
pub fn base64url(octets: &[u8]) -> String {
    let mut out = String::with_capacity(octets.len().div_ceil(3) * 4);
    for chunk in octets.chunks(3) {
        let octet = |i: usize| u32::from(*chunk.get(i).unwrap_or(&0));
        let bits = octet(0) << 16 | octet(1) << 8 | octet(2);
        for i in 0..=chunk.len() {
            out.push(char::from(ALPHABET[(bits >> (18 - 6 * i) & 63) as usize]));
        }
    }
    out
}

/// The octets that have just this text. None have the empty one.
pub fn unbase64url(text: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(text.len() * 3 / 4);
    let (mut bits, mut held) = (0u32, 0);
    for octet in text {
        let six = ALPHABET.iter().position(|a| a == octet)?;
        bits = bits << 6 | six as u32;
        held += 6;
        if held >= 8 {
            held -= 8;
            out.push((bits >> held) as u8);
            bits &= (1 << held) - 1;
        }
    }
    // What is left over is zero, and less than a character.
    (!text.is_empty() && held < 6 && bits == 0).then_some(out)
}

/// The one form of a tree: members in their names' order, no space and no
/// escape. None for what no token has.
fn render(v: &Value) -> Option<String> {
    let quoted = |s: &str| {
        let plain = |b: u8| (0x20..0x7f).contains(&b) && b != b'"' && b != b'\\';
        s.bytes().all(plain).then(|| format!("\"{s}\""))
    };
    match v {
        Value::String(s) => quoted(s),
        Value::Number(n) => n.as_u64().map(|n| n.to_string()),
        Value::Object(o) => {
            let mut members: Vec<_> = o.iter().collect();
            members.sort_by_key(|(name, _)| name.as_bytes());
            let members: Option<Vec<_>> = members
                .into_iter()
                .map(|(name, v)| Some(format!("{}:{}", quoted(name)?, render(v)?)))
                .collect();
            Some(format!("{{{}}}", members?.join(",")))
        }
        _ => None,
    }
}

/// Each member's path and its value's text, in the token's order.
pub type Said = Vec<(String, String)>;

/// The value at `path`. The caller knows that it is there.
pub fn get<'a>(said: &'a Said, path: &str) -> &'a str {
    find(said, path).unwrap_or_else(|| panic!("no {path}"))
}

/// The value at `path`.
pub fn find<'a>(said: &'a Said, path: &str) -> Option<&'a str> {
    said.iter().find(|(p, _)| p == path).map(|(_, v)| &**v)
}

/// Adds what `v` says, if it is of this sort.
fn take(v: &Value, what: What, path: &str, said: &mut Said) -> Option<()> {
    if let What::Object(members) = what {
        let o = v.as_object().filter(|o| o.len() == members.len())?;
        return members.iter().try_for_each(|(name, what)| {
            let path = match path {
                "" => name.to_string(),
                path => format!("{path}.{name}"),
            };
            take(o.get(*name)?, *what, &path, said)
        });
    }
    if let What::Date = what {
        let date = v.as_u64().filter(|date| *date < 1 << 63)?;
        said.push((path.into(), date.to_string()));
        return Some(());
    }
    let s = v.as_str()?;
    if !fits(s, what) {
        return None;
    }
    if !matches!(what, What::Fixed(_)) {
        said.push((path.into(), s.into()));
    }
    Some(())
}

/// Whether a string is of this sort.
pub fn fits(s: &str, what: What) -> bool {
    let octets = |n| unbase64url(s.as_bytes()).is_some_and(|octets| octets.len() == n);
    let id = |s: &str| s.parse::<ObjectId>().is_ok();
    match what {
        What::Fixed(text) => s == text,
        What::Login => s == "passphrase",
        What::Realm => s
            .strip_prefix("spiffe://")
            .is_some_and(|name| RealmDomain::parse(name).is_ok()),
        What::Issuer => s
            .strip_prefix("https://")
            .is_some_and(|name| RealmDomain::parse(name).is_ok()),
        What::Id => id(s),
        What::Program => Identity::parse(s).is_ok(),
        What::Hash => octets(32),
        What::Name => octets(16),
        What::Key => octets(KEY_LEN),
        What::Scope => {
            let mut scopes = s.split(' ');
            s.len() <= 4_096
                && s.split(' ').count() <= 64
                && scopes.all(|s| parse_action_ref(s.as_bytes()).is_ok())
        }
        What::Bind => {
            let number = |s: &str| s.parse::<u16>().is_ok_and(|n| n.to_string() == s);
            let parts: Vec<_> = s.split('/').collect();
            matches!(parts[..], [object, interface, version]
                if id(object) && id(interface)
                    && version.split_once('.').is_some_and(|(a, b)| number(a) && number(b)))
        }
        What::Date | What::Object(_) => false,
    }
}

/// What an object says that has just these members and is in the one form.
fn object(text: &[u8], members: Members) -> Option<Said> {
    let tree: Value = serde_json::from_slice(text).ok()?;
    let mut said = Said::new();
    take(&tree, What::Object(members), "", &mut said)?;
    (render(&tree)?.as_bytes() == text).then_some(said)
}

/// Whether `text` is a key as a JSON Web Key in its one form.
pub fn is_jwk(text: &[u8]) -> bool {
    object(text, JWK).is_some()
}

/// The string that stands right behind the first `start` in `text`, and where
/// it starts.
fn string_after<'a>(text: &'a [u8], start: &str) -> Option<(usize, &'a [u8])> {
    let found = |w: &[u8]| w == start.as_bytes();
    let at = text.windows(start.len()).position(found)? + start.len();
    let end = text[at..].iter().position(|&b| b == b'"')?;
    Some((at, &text[at..at + end]))
}

/// Whether `text` starts with `start` and a string that isn't the algorithm.
fn other_algorithm(text: &[u8], start: &str) -> bool {
    string_after(text, start).is_some_and(|(at, alg)| at == start.len() && alg != ALG.as_bytes())
}

/// The header and the claims of a token, decoded, and the octets that its
/// signature covers and those of the signature.
pub struct Parts {
    pub header: Vec<u8>,
    pub claims: Vec<u8>,
    pub signed: Vec<u8>,
    pub signature: Vec<u8>,
}

/// Splits a text into its parts, whatever they say.
pub fn split(text: &[u8]) -> Option<Parts> {
    let parts: Vec<&[u8]> = text.split(|&b| b == b'.').collect();
    let [header, claims, signature] = parts[..] else {
        return None;
    };
    Some(Parts {
        header: unbase64url(header)?,
        claims: unbase64url(claims)?,
        signed: [header, b".", claims].concat(),
        signature: unbase64url(signature).filter(|s| s.len() == SIGNATURE_LEN)?,
    })
}

/// What a token of this kind says, the key's name in its header first as
/// `kid`; or the first thing that is wrong with it.
pub fn read(of: Kind, text: &[u8]) -> Result<Said, Reason> {
    let (typ, max, ..) = kind(of);
    if text.len() > max {
        return Err(Reason::TooLong);
    }
    let parts = split(text).ok_or(Reason::Form)?;
    let mut said = header(&parts.header, of, typ)?;
    if other_algorithm(&parts.claims, r#"{"cnf":{"jwk":{"alg":""#) && of == Kind::Workload {
        return Err(Reason::Algorithm);
    }
    let shapes: &[Members] = match of {
        Kind::Access => &[ACCESS],
        Kind::Workload => &[WORKLOAD],
        Kind::Proof => &[PROOF, ALONE],
    };
    let claims = shapes.iter().find_map(|m| object(&parts.claims, m));
    said.extend(claims.ok_or(Reason::Form)?);
    Ok(said)
}

fn header(text: &[u8], of: Kind, typ: &'static str) -> Result<Said, Reason> {
    if other_algorithm(text, r#"{"alg":""#) {
        return Err(Reason::Algorithm);
    }
    let read = |text: &[u8]| {
        let tree: Value = serde_json::from_slice(text).ok()?;
        let o = tree.as_object()?;
        let mut said = Said::new();
        if of != Kind::Proof {
            take(o.get("kid")?, What::Hash, "kid", &mut said)?;
        }
        let whole = o.len() == 2 + said.len()
            && o.get("alg")?.as_str() == Some(ALG)
            && o.get("typ")?.as_str() == Some(typ)
            && render(&tree)?.as_bytes() == text;
        whole.then_some(said)
    };
    if let Some(said) = read(text) {
        return Ok(said);
    }
    // Is it only the type that is wrong, as far as anybody looks?
    let other = string_after(text, r#""typ":""#).is_some_and(|(at, other)| {
        let right = [&text[..at], typ.as_bytes(), br#""}"#].concat();
        other != typ.as_bytes() && read(&right).is_some()
    });
    Err(if other { Reason::Type } else { Reason::Form })
}
