// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A certificate's extensions, decoded (ADR 0083, rule 5).
//!
//! Decoding checks each extension's form, whether it is marked critical or
//! not. Which ones a certificate must have, and which are critical, is its
//! profile's to check.

use alloc::string::String;
use alloc::vec::Vec;

use der::asn1::{Ia5String, Null};
use der::{Decode, Encode};
use x509_cert::ext::Extension as Decoded;
use x509_cert::ext::pkix;
use x509_cert::ext::pkix::name::{DistributionPointName, GeneralName as DecodedName};

use crate::oid::{self, Oid};
use crate::shape::Limits;
use crate::strict::strict;
use crate::{DecodeError, ProfileError};

/// The most extensions a certificate may have.
pub const MAX_EXTENSIONS: usize = 16;

/// One extension.
#[derive(Clone, Debug)]
pub struct Extension<T> {
    critical: bool,
    der: Vec<u8>,
    value: T,
}

impl<T> Extension<T> {
    /// Whether a verifier that doesn't know the extension must refuse the
    /// certificate.
    pub fn is_critical(&self) -> bool {
        self.critical
    }

    /// The value's DER octets, inside the OCTET STRING.
    pub fn as_der(&self) -> &[u8] {
        &self.der
    }

    /// The value.
    pub fn value(&self) -> &T {
        &self.value
    }
}

/// `basicConstraints`: whether the certificate is a CA's, and how many CAs
/// may follow it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BasicConstraints {
    /// Whether the certificate is a CA's.
    pub ca: bool,
    /// The most CA certificates that may follow it on a path.
    pub path_length: Option<u8>,
}

/// `keyUsage`: a bit for each use the key is good for. RFC 5280's bit *n*
/// is `1 << n` here.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KeyUsage(pub u16);

impl KeyUsage {
    /// `digitalSignature`, bit 0: what a leaf's key does.
    pub const DIGITAL_SIGNATURE: KeyUsage = KeyUsage(1);
    /// `keyCertSign` and `cRLSign`, bits 5 and 6: what a CA's key does.
    pub const CA: KeyUsage = KeyUsage(1 << 5 | 1 << 6);
}

/// A name of one of the kinds an extension may hold.
///
/// The text is what the certificate has, unchecked: it may hold any ASCII
/// character, the zero octet included. Parse it before using it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GeneralName {
    /// A URI.
    Uri(String),
    /// A DNS name.
    Dns(String),
    /// A name of a kind that no ASPIS certificate has.
    Other,
}

/// `authorityKeyIdentifier`: which of the issuer's keys signed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthorityKeyId {
    /// The issuer's key identifier.
    pub key_id: Option<Vec<u8>>,
    /// Whether it also names the issuer's own certificate, which no ASPIS
    /// certificate does.
    pub names_certificate: bool,
}

/// A certificate's extensions: the ones ASPIS's profile knows, by name, and
/// the rest.
#[derive(Clone, Debug, Default)]
#[non_exhaustive]
pub struct Extensions {
    /// `basicConstraints`.
    pub basic_constraints: Option<Extension<BasicConstraints>>,
    /// `keyUsage`. It names at least one usage.
    pub key_usage: Option<Extension<KeyUsage>>,
    /// `subjectAltName`. It isn't empty.
    pub subject_alt_name: Option<Extension<Vec<GeneralName>>>,
    /// `nameConstraints`. It has a constraint, none with a minimum or a
    /// maximum. A profile compares its octets.
    pub name_constraints: Option<Extension<()>>,
    /// `extKeyUsage`: the key purposes. It isn't empty.
    pub extended_key_usage: Option<Extension<Vec<Oid>>>,
    /// `certificatePolicies`: the policies. It isn't empty.
    pub certificate_policies: Option<Extension<Vec<Oid>>>,
    /// `subjectKeyIdentifier`.
    pub subject_key_id: Option<Extension<Vec<u8>>>,
    /// `authorityKeyIdentifier`.
    pub authority_key_id: Option<Extension<AuthorityKeyId>>,
    /// `authorityInfoAccess`. It isn't empty. A profile compares its octets.
    pub authority_info_access: Option<Extension<()>>,
    /// `cRLDistributionPoints`. It isn't empty. A profile compares its
    /// octets.
    pub crl_distribution_points: Option<Extension<()>>,
    /// `noRevAvail`.
    pub no_rev_avail: Option<Extension<()>>,
    /// The extensions the profile doesn't know: each one's OID, and whether
    /// it is critical. Their values aren't looked at.
    pub unknown: Vec<(Oid, bool)>,
}

impl Extensions {
    /// The extensions `list`, from a certificate or a request.
    pub(crate) fn from_decoded(list: &[Decoded]) -> Result<Self, DecodeError> {
        if list.is_empty() || list.len() > MAX_EXTENSIONS {
            return Err(DecodeError::Extensions);
        }
        let mut found = Self::default();
        for (i, e) in list.iter().enumerate() {
            if list
                .iter()
                .take(i)
                .any(|before| before.extn_id == e.extn_id)
            {
                return Err(DecodeError::DuplicateExtension);
            }
            found.add(e)?;
        }
        Ok(found)
    }

    /// Every extension the profile knows: its OID, whether it is critical
    /// and its value's octets if it is here, and the error that names it.
    pub(crate) fn known(&self) -> [Known<'_>; 11] {
        use ProfileError as E;
        fn row<'a, T>(id: Oid, e: &'a Option<Extension<T>>, error: E) -> Known<'a> {
            (id, e.as_ref().map(|e| (e.critical, e.as_der())), error)
        }
        [
            row(
                oid::BASIC_CONSTRAINTS,
                &self.basic_constraints,
                E::BasicConstraints,
            ),
            row(oid::KEY_USAGE, &self.key_usage, E::KeyUsage),
            row(
                oid::SUBJECT_ALT_NAME,
                &self.subject_alt_name,
                E::SubjectAltName,
            ),
            row(
                oid::NAME_CONSTRAINTS,
                &self.name_constraints,
                E::NameConstraints,
            ),
            row(
                oid::EXTENDED_KEY_USAGE,
                &self.extended_key_usage,
                E::ExtendedKeyUsage,
            ),
            row(
                oid::CERTIFICATE_POLICIES,
                &self.certificate_policies,
                E::CertificatePolicies,
            ),
            row(
                oid::SUBJECT_KEY_IDENTIFIER,
                &self.subject_key_id,
                E::SubjectKeyId,
            ),
            row(
                oid::AUTHORITY_KEY_IDENTIFIER,
                &self.authority_key_id,
                E::AuthorityKeyId,
            ),
            row(
                oid::AUTHORITY_INFO_ACCESS,
                &self.authority_info_access,
                E::AuthorityInfoAccess,
            ),
            row(
                oid::CRL_DISTRIBUTION_POINTS,
                &self.crl_distribution_points,
                E::CrlDistributionPoints,
            ),
            row(oid::NO_REV_AVAIL, &self.no_rev_avail, E::NoRevAvail),
        ]
    }

    /// Decodes one extension into its place.
    fn add(&mut self, e: &Decoded) -> Result<(), DecodeError> {
        match e.extn_id {
            oid::BASIC_CONSTRAINTS => {
                self.basic_constraints = Some(read(e, |v: pkix::BasicConstraints| {
                    Ok(BasicConstraints {
                        ca: v.ca,
                        path_length: v.path_len_constraint,
                    })
                })?);
            }
            oid::KEY_USAGE => {
                self.key_usage = Some(read(e, |v: pkix::KeyUsage| match v.0.bits() {
                    0 => Err(DecodeError::Empty),
                    bits => Ok(KeyUsage(bits)),
                })?);
            }
            oid::SUBJECT_ALT_NAME => {
                self.subject_alt_name = Some(read(e, |v: pkix::SubjectAltName| {
                    Ok(filled(v.0)?.iter().map(general_name).collect())
                })?);
            }
            oid::NAME_CONSTRAINTS => {
                self.name_constraints = Some(read(e, name_constraints)?);
            }
            oid::EXTENDED_KEY_USAGE => {
                self.extended_key_usage = Some(read(e, |v: pkix::ExtendedKeyUsage| filled(v.0))?);
            }
            oid::CERTIFICATE_POLICIES => {
                self.certificate_policies = Some(read(e, |v: pkix::CertificatePolicies| {
                    let policies = filled(v.0)?;
                    if policies
                        .iter()
                        .any(|p| p.policy_qualifiers.as_ref().is_some_and(Vec::is_empty))
                    {
                        return Err(DecodeError::Empty);
                    }
                    Ok(policies.iter().map(|p| p.policy_identifier).collect())
                })?);
            }
            oid::SUBJECT_KEY_IDENTIFIER => {
                self.subject_key_id = Some(read(e, |v: pkix::SubjectKeyIdentifier| {
                    Ok(v.0.into_bytes().into_vec())
                })?);
            }
            oid::AUTHORITY_KEY_IDENTIFIER => {
                self.authority_key_id = Some(read(e, |v: pkix::AuthorityKeyIdentifier| {
                    Ok(AuthorityKeyId {
                        key_id: v.key_identifier.map(|k| k.into_bytes().into_vec()),
                        names_certificate: v.authority_cert_issuer.is_some()
                            || v.authority_cert_serial_number.is_some(),
                    })
                })?);
            }
            oid::AUTHORITY_INFO_ACCESS => {
                self.authority_info_access =
                    Some(read(e, |v: pkix::AuthorityInfoAccessSyntax| {
                        filled(v.0).map(drop)
                    })?);
            }
            oid::CRL_DISTRIBUTION_POINTS => {
                self.crl_distribution_points = Some(read(e, distribution_points)?);
            }
            oid::NO_REV_AVAIL => {
                self.no_rev_avail = Some(read(e, |_: Null| Ok(()))?);
            }
            other => self.unknown.push((other, e.critical)),
        }
        Ok(())
    }
}

/// One row of [`Extensions::known`].
pub(crate) type Known<'a> = (Oid, Option<(bool, &'a [u8])>, ProfileError);

/// Decodes the value of `e` strictly as a `T`, then makes of it what is
/// kept.
pub(crate) fn read<T, U>(
    e: &Decoded,
    keep: impl FnOnce(T) -> Result<U, DecodeError>,
) -> Result<Extension<U>, DecodeError>
where
    T: for<'a> Decode<'a, Error = der::Error> + Encode,
{
    let der = e.extn_value.as_bytes();
    let value = keep(strict::<T>(der, &Limits::EXTENSION)?)?;
    Ok(Extension {
        critical: e.critical,
        der: der.to_vec(),
        value,
    })
}

/// `list`, unless it is empty: RFC 5280 gives each of these lists at least
/// one element, and `x509-cert` doesn't check.
fn filled<T>(list: Vec<T>) -> Result<Vec<T>, DecodeError> {
    if list.is_empty() {
        return Err(DecodeError::Empty);
    }
    Ok(list)
}

fn general_name(name: &DecodedName) -> GeneralName {
    let text = |s: &Ia5String| String::from(AsRef::<str>::as_ref(s));
    match name {
        DecodedName::UniformResourceIdentifier(uri) => GeneralName::Uri(text(uri)),
        DecodedName::DnsName(dns) => GeneralName::Dns(text(dns)),
        _ => GeneralName::Other,
    }
}

/// RFC 5280, section 4.2.1.10: at least one of the two lists, neither
/// empty, every minimum 0 and no maximum.
fn name_constraints(v: pkix::NameConstraints) -> Result<(), DecodeError> {
    let lists = [&v.permitted_subtrees, &v.excluded_subtrees];
    let mut present = lists.into_iter().flatten().peekable();
    if present.peek().is_none() {
        return Err(DecodeError::Empty);
    }
    for list in present {
        if list.is_empty() {
            return Err(DecodeError::Empty);
        }
        if list.iter().any(|s| s.minimum != 0 || s.maximum.is_some()) {
            return Err(DecodeError::Subtree);
        }
    }
    Ok(())
}

/// RFC 5280, section 4.2.1.13: at least one point, each with a name or a
/// CRL issuer, and no empty list of names.
fn distribution_points(v: pkix::CrlDistributionPoints) -> Result<(), DecodeError> {
    for point in filled(v.0)? {
        let no_name = match &point.distribution_point {
            Some(DistributionPointName::FullName(names)) => names.is_empty(),
            Some(DistributionPointName::NameRelativeToCRLIssuer(_)) => false,
            None => point.crl_issuer.is_none(),
        };
        if no_name || point.crl_issuer.is_some_and(|names| names.is_empty()) {
            return Err(DecodeError::Empty);
        }
    }
    Ok(())
}
