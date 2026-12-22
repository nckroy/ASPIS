// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Fuzz support (ADR 0068, rules 2 and 5; docs/design/call-language.md,
//! "Fuzz entry points").
//!
//! The fuzz targets `x509-certificate`, `x509-request`, `x509-crl`,
//! `x509-bundle` and `x509-path` wrap these functions in libFuzzer inside
//! `fuzz/`, its own workspace; nothing here depends on a fuzz crate. They
//! are plain and public, so this crate's tests run them too.
//!
//! Each runs a decoder and, for what it accepts, checks with `assert!`, so
//! a broken property is a panic:
//!
//! - **the round trip:** what was decoded is the input, and the values,
//!   written by this crate's own writer, are the input's octets again. The
//!   writer shares nothing with the decoder;
//! - **the names:** a CA's name and an identity write back the same;
//! - **the bounds:** the lengths and counts of ADR 0083, rule 2, and the
//!   order of every list that has one.
//!
//! [`path()`] runs the path validator, with answers from the input in place
//! of its signature checks, so the fuzzer gets past them. It holds what the
//! validator accepts to a second statement of ADR 0083's rules, which looks
//! at decoded values where the validator compares octets with the profile's.
//!
//! The functions return the refusal the input met, and the `*_kind`
//! functions name it, for the gate's kinds.

// A broken property is a panic, which the fuzz target reports.
#![allow(clippy::indexing_slicing, clippy::expect_used, clippy::panic)]

use alloc::string::{String, ToString};
use alloc::vec::Vec;

use crate::ext::{Extensions, MAX_EXTENSIONS};
use crate::request::{CaRequest, CaRequestSpec};
use crate::shape::{self, Limits};
use crate::write::{self, SEQUENCE, SET, context_constructed, element, sequence};
use crate::{
    Bundle, CaName, Certificate, Crl, DecodeError, Identity, KeyId, Name, NameError, ProfileError,
    RealmDomain, RealmPolicy, Request, Role, SerialNumber, TrustAnchor, VerifiedCrl, bundle, crl,
    oid,
};

/// Generates a kind function and its list of every kind from one table, so
/// the match, which names every variant, and the list can't drift apart
/// (ADR 0068, rule 5: every outcome is in the gate's table).
macro_rules! kinds {
    (
        $(#[$fm:meta])* fn $f:ident($t:ident);
        $(#[$cm:meta])* const $c:ident;
        { $($variant:ident => $name:literal,)* }
    ) => {
        $(#[$fm])*
        pub fn $f(e: $t) -> &'static str {
            match e {
                $($t::$variant => $name,)*
            }
        }

        $(#[$cm])*
        pub const $c: &[&str] = &[$($name,)*];
    };
}

kinds! {
    /// The kind name of a decoder's refusal.
    fn decode_kind(DecodeError);
    /// Every decoder's refusal, in [`DecodeError`]'s order. No structure
    /// reaches all of them.
    const DECODE_KINDS;
    {
        TooLong => "too-long",
        TooMany => "too-many",
        TooDeep => "too-deep",
        Truncated => "truncated",
        Length => "length",
        Tag => "tag",
        ObjectIdentifier => "object-identifier",
        Trailing => "trailing",
        Syntax => "syntax",
        NotCanonical => "not-canonical",
        Version => "version",
        UniqueId => "unique-id",
        Serial => "serial",
        Algorithm => "algorithm",
        Key => "key",
        Signature => "signature",
        Name => "name",
        Validity => "validity",
        Extensions => "extensions",
        DuplicateExtension => "duplicate-extension",
        Empty => "empty",
        Subtree => "subtree",
        Time => "time",
        Attribute => "attribute",
        NextUpdate => "next-update",
        Order => "order",
        Revocation => "revocation",
        CrlExtension => "crl-extension",
        CrlNumber => "crl-number",
    }
}

kinds! {
    /// The kind name of a refused identity or CA's name.
    fn name_kind(NameError);
    /// Every such refusal, in [`NameError`]'s order.
    const NAME_KINDS;
    {
        TooLong => "name-too-long",
        LabelCount => "name-label-count",
        Label => "name-label",
        Character => "name-character",
        Reserved => "name-reserved",
        Scheme => "name-scheme",
        ObjectId => "name-object-id",
        CaName => "name-not-a-ca",
        Generation => "name-generation",
    }
}

kinds! {
    /// The kind name of a certificate, a request or a CRL that decodes and
    /// isn't in the profile.
    fn profile_kind(ProfileError);
    /// Every such refusal, in [`ProfileError`]'s order.
    const PROFILE_KINDS;
    {
        Key => "profile-key",
        Signature => "profile-signature",
        Subject => "profile-subject",
        Issuer => "profile-issuer",
        Lifetime => "profile-lifetime",
        Critical => "profile-critical",
        UnknownExtension => "profile-unknown-extension",
        BasicConstraints => "profile-basic-constraints",
        KeyUsage => "profile-key-usage",
        SubjectAltName => "profile-subject-alt-name",
        NameConstraints => "profile-name-constraints",
        ExtendedKeyUsage => "profile-extended-key-usage",
        CertificatePolicies => "profile-certificate-policies",
        SubjectKeyId => "profile-subject-key-id",
        AuthorityKeyId => "profile-authority-key-id",
        AuthorityInfoAccess => "profile-authority-info-access",
        CrlDistributionPoints => "profile-crl-distribution-points",
        NoRevAvail => "profile-no-rev-avail",
    }
}

// ---- What signed structures share --------------------------------------

/// Checks that `der` is `tbs`, the realm's algorithm, and the signature
/// whose octets `der` ends with.
fn check_signed(der: &[u8], tbs: &[u8]) {
    let (_, signature) = der
        .split_last_chunk()
        .expect("an accepted structure holds a signature");
    assert_eq!(write::signed(tbs, signature), der, "the round trip");
}

/// The value of the one element that `octets` are, which has this tag.
fn inside(octets: &[u8], tag: u8) -> &[u8] {
    let found = shape::element(octets, 0, octets.len()).expect("an accepted element");
    assert_eq!((found.tag, found.end), (tag, octets.len()), "one element");
    &octets[found.value..]
}

/// The elements that `octets` are, one after another.
fn elements(octets: &[u8]) -> Vec<&[u8]> {
    let (mut found, mut at) = (Vec::new(), 0);
    while at < octets.len() {
        let next = shape::element(octets, at, octets.len()).expect("an accepted element");
        found.push(&octets[at..next.end]);
        // At least a tag and a length further on.
        at = next.end;
    }
    found
}

/// Checks that `octets`, an `Extensions`, hold what was decoded from them,
/// and nothing else.
fn check_extensions(octets: &[u8], decoded: &Extensions) {
    let known: Vec<Vec<u8>> = decoded
        .known()
        .into_iter()
        .filter_map(|(id, found, _)| {
            let (critical, value) = found?;
            Some(write::extension(&id, critical, value))
        })
        .collect();
    let list = elements(inside(octets, SEQUENCE));
    let mut unknown = decoded.unknown.iter();
    for (i, extension) in list.iter().enumerate() {
        assert!(!list[..i].contains(extension), "an extension twice");
        if known.iter().any(|k| k == extension) {
            continue;
        }
        // One that the profile doesn't know, in the certificate's order.
        let (id, critical) = unknown.next().expect("an extension was dropped");
        let value = elements(inside(extension, SEQUENCE));
        let value = value.last().expect("an extension has a value");
        let value = inside(value, write::OCTET_STRING);
        assert_eq!(write::extension(id, *critical, value), *extension);
    }
    assert_eq!(unknown.count(), 0, "an extension was made up");
    assert_eq!(known.len() + decoded.unknown.len(), list.len());
    assert!((1..=MAX_EXTENSIONS).contains(&list.len()));
}

/// Reads `name` as a CA's, and checks that it writes back the same.
fn check_name(name: &Name) -> Result<CaName, NameError> {
    assert!(elements(inside(name.as_der(), SEQUENCE)).len() <= crate::MAX_RDNS);
    let read = CaName::parse(name)?;
    let again = CaName::new(read.realm().clone(), read.role(), read.generation());
    assert_eq!(again.as_ref(), Ok(&read), "a CA's name changed");
    assert_eq!(read.to_name(), *name, "a CA's name writes back");
    Ok(read)
}

fn check_serial(serial: &SerialNumber) {
    let octets = serial.as_octets();
    assert!((1..=SerialNumber::MAX_LEN).contains(&octets.len()));
    assert!(octets[0] < 0x80 && octets.iter().any(|&o| o != 0));
}

// ---- The decoders ------------------------------------------------------

/// Decodes `der` as a certificate and, if it is accepted, checks it (module
/// docs). It looks at no signature.
pub fn certificate(der: &[u8]) -> Result<Certificate, DecodeError> {
    let read = Certificate::decode(der)?;
    assert_eq!(read.as_der(), der);
    assert!(der.len() <= Limits::CERTIFICATE.octets);
    check_signed(der, read.tbs());

    // Everything before the extensions, from the values.
    let dates = [read.validity().not_before(), read.validity().not_after()];
    assert!(dates[0] <= dates[1]);
    let dates = dates.map(write::time);
    let front = [
        &element(context_constructed(0), &[&write::integer(2)])[..],
        &element(write::INTEGER, &[read.serial().as_octets()]),
        &write::algorithm(),
        read.issuer().as_der(),
        &sequence(&[&dates[0], &dates[1]]),
        read.subject().as_der(),
        &write::key_info(read.public_key_octets()),
    ]
    .concat();
    let content = inside(read.tbs(), SEQUENCE);
    let rest = content
        .strip_prefix(&front[..])
        .expect("the values changed");
    check_extensions(inside(rest, context_constructed(3)), read.extensions());

    check_serial(read.serial());
    assert_eq!(read.key_id(), KeyId::of(read.public_key_octets()));
    let _ = (check_name(read.issuer()), check_name(read.subject()));
    Ok(read)
}

/// The CA that issued `certificate`, by the name it gives.
pub fn issuer(certificate: &Certificate) -> Result<CaName, NameError> {
    check_name(certificate.issuer())
}

/// Reads `text` as the identity of a node or a workload and, if it is one,
/// checks it: it writes back the same, and its parts make it again.
pub fn identity(text: &[u8]) -> Result<Identity, NameError> {
    // What isn't UTF-8 gets a character that no identity has.
    let read = Identity::parse(&String::from_utf8_lossy(text))?;
    assert_eq!(read.to_string().as_bytes(), text, "it writes back");
    assert!(text.len() <= Identity::MAX_LEN);
    let realm = read.realm();
    assert_eq!(RealmDomain::parse(realm.as_str()).as_ref(), Ok(realm));
    assert!(realm.as_str() != RealmDomain::NONE);
    assert_eq!(Identity::new(realm.clone(), *read.id()), read);
    assert!(!(read.is_node() && read.is_workload()), "it is one or none");
    Ok(read)
}

/// Decodes `der` as a request and, if it is accepted, checks it (module
/// docs). Then it asks for the request of a CA of `realm`, whose policies
/// are `policy`. Only a request with that CA's name and extensions gets as
/// far as its signature, which is really checked.
pub fn request(
    der: &[u8],
    realm: &RealmDomain,
    policy: &RealmPolicy,
) -> Result<Result<CaRequest, ProfileError>, DecodeError> {
    let read = Request::decode(der)?;
    assert_eq!(read.as_der(), der);
    assert!(der.len() <= Limits::CERTIFICATE.octets);
    let outer = elements(inside(der, SEQUENCE));
    check_signed(der, outer[0]);

    let content = inside(outer[0], SEQUENCE);
    let front = [&write::integer(0), read.subject().as_der()].concat();
    let rest = content
        .strip_prefix(&front[..])
        .expect("the values changed");
    let [info, attributes] = elements(rest)[..] else {
        panic!("a request has four fields");
    };
    let (_, key) = info.split_last_chunk().expect("a request holds a key");
    assert_eq!(write::key_info(key), info);
    assert_eq!(read.key_id(), KeyId::of(key));
    let attributes = inside(attributes, context_constructed(0));
    match read.extensions() {
        None => assert!(attributes.is_empty(), "an attribute was dropped"),
        Some(extensions) => {
            let attribute = inside(attributes, SEQUENCE);
            let set = attribute.strip_prefix(&write::oid(&oid::EXTENSION_REQUEST)[..]);
            let set = set.expect("the one attribute");
            check_extensions(inside(set, SET), extensions);
        }
    }
    let name = check_name(read.subject());

    let asked = read.as_ca_request(realm, policy);
    if let Ok(asked) = &asked {
        assert_eq!(name.as_ref(), Ok(asked.name()));
        assert_eq!(asked.name().realm(), realm);
        let role = asked.name().role();
        assert!(matches!(role, Role::RpcCa | Role::HttpsCa));
        assert_eq!(policy.of(role), Some(asked.policy()));
        assert_eq!(&asked.key().to_bytes(), key);
        // It is the request the writer makes, with the extensions in any
        // order, so the octets are the same ones.
        let spec = CaRequestSpec {
            name: asked.name(),
            policy,
            key: asked.key(),
        };
        let written = spec.unsigned().expect("an accepted request writes");
        let sorted = |octets: &[u8]| {
            let mut octets = octets.to_vec();
            octets.sort_unstable();
            octets
        };
        assert_eq!(sorted(written.message()), sorted(outer[0]));
    }
    Ok(asked)
}

/// Decodes `der` as a CRL and, if it is accepted, checks it (module docs).
/// Then it asks whether `anchor` issued it. Only a CRL with that root's name
/// and key identifier gets as far as its signature, which is really checked.
pub fn crl(
    der: &[u8],
    anchor: &TrustAnchor,
) -> Result<Result<VerifiedCrl, ProfileError>, DecodeError> {
    let read = Crl::decode(der)?;
    assert_eq!(read.as_der(), der);
    assert!(der.len() <= Limits::CRL.octets);
    check_signed(der, read.content());
    assert!(
        read.written_again().iter().any(|w| w == read.content()),
        "the values changed"
    );
    let revocations = read.unverified().to_vec();
    assert!(revocations.len() <= crl::MAX_REVOCATIONS);
    revocations.iter().for_each(|r| check_serial(&r.serial));
    let ascends = revocations.windows(2).all(|w| w[0].serial < w[1].serial);
    assert!(ascends, "out of order");

    let verified = read.verify(anchor);
    if let Ok(list) = &verified {
        assert_eq!(list.issuer_key(), anchor.key_id());
        assert_eq!(list.revocations(), revocations);
        for revocation in &revocations {
            assert_eq!(list.find(&revocation.serial), Some(revocation));
        }
        assert!(list.this_update() <= list.next_update());
        assert!(!list.is_expired(list.next_update()));
    }
    Ok(verified)
}

/// Decodes `der` as a bundle and, if it is accepted, checks it (module
/// docs). Its certificates may be anything the scan lets through, so each
/// goes to [`certificate`] as well.
pub fn bundle(der: &[u8]) -> Result<Bundle, DecodeError> {
    let read = Bundle::decode(der)?;
    assert_eq!(read.as_der(), der);
    assert!(der.len() <= bundle::MAX_OCTETS);
    let certificates: Vec<&[u8]> = read.certificates().collect();
    assert!((1..=bundle::MAX_CERTIFICATES).contains(&certificates.len()));
    assert!(certificates.windows(2).all(|w| w[0] < w[1]), "out of order");
    let backwards: Vec<&[u8]> = certificates.iter().rev().copied().collect();
    let again = Bundle::new(&backwards).expect("an accepted bundle writes");
    assert_eq!(again.as_der(), der, "the round trip");
    for der in certificates {
        assert_eq!(elements(der), [der], "one element");
        let _ = certificate(der);
    }
    Ok(read)
}

#[cfg(feature = "testing")]
mod path;
#[cfg(feature = "testing")]
pub use path::{PATH_KINDS, World, frame, path, path_kind};
