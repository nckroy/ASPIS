// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! One certificate, read strictly (RFC 5280, section 4.1).

use alloc::vec::Vec;

use aspis_crypto::outside::rsa::RsaVerifyingKey;
use aspis_x509::shape::{Limits, scan};
use aspis_x509::{DecodeError, UnixTime, oid};
use der::asn1::{AnyRef, ObjectIdentifier};
use der::{Decode, Encode};
use x509_cert::Version;
use x509_cert::ext::Extension;
use x509_cert::ext::pkix::name::GeneralName;
use x509_cert::ext::pkix::{BasicConstraints, ExtendedKeyUsage, KeyUsage, SubjectAltName};
use x509_cert::spki::AlgorithmIdentifierOwned;
use x509_cert::time::Time;

use crate::{Error, MAX_CERTIFICATE, MAX_EXTENSIONS, Span};

/// `sha256WithRSAEncryption` (RFC 4055, section 5).
const SHA256_WITH_RSA: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.11");
/// `rsaEncryption`, an RSA key for any use (RFC 3279, section 2.3.1).
const RSA_ENCRYPTION: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.1");

/// What a certificate, and the value of each extension, may cost to read.
/// The largest seen has 88 elements.
const LIMITS: Limits = Limits {
    octets: MAX_CERTIFICATE,
    items: 256,
};

/// A certificate's parts that the check looks at.
pub(crate) struct Certificate {
    /// The octets that the signature covers.
    pub content: Vec<u8>,
    pub signature: Vec<u8>,
    /// The issuer's and the subject's name, in DER.
    pub issuer: Vec<u8>,
    pub subject: Vec<u8>,
    pub span: Span,
    /// The certified key, and the DER it was read from.
    pub key: RsaVerifyingKey,
    pub key_der: Vec<u8>,
    pub extensions: Extensions,
}

/// The extensions that the check looks at.
#[derive(Default)]
pub(crate) struct Extensions {
    pub basic_constraints: Option<BasicConstraints>,
    pub key_usage: Option<KeyUsage>,
    pub extended_key_usage: Option<ExtendedKeyUsage>,
    pub subject_alt_name: Option<SubjectAltName>,
}

impl Certificate {
    /// Reads one certificate. Everything about it alone is checked here, and
    /// nothing about its place in a chain.
    pub fn read(der: &[u8]) -> Result<Self, Error> {
        let whole: x509_cert::Certificate = strict(der).map_err(Error::Decode)?;
        let tbs = whole.tbs_certificate();
        if tbs.version() != Version::V3 {
            return Err(Error::Version);
        }
        if tbs.issuer_unique_id().is_some() || tbs.subject_unique_id().is_some() {
            return Err(Error::UniqueId);
        }
        if tbs.signature() != whole.signature_algorithm() {
            return Err(Error::AlgorithmMismatch);
        }
        if !is_plain(tbs.signature(), SHA256_WITH_RSA) {
            return Err(Error::Algorithm);
        }
        let info = tbs.subject_public_key_info();
        if !is_plain(&info.algorithm, RSA_ENCRYPTION) {
            return Err(Error::Key);
        }
        let key_der = info.subject_public_key.as_bytes().ok_or(Error::Key)?;
        let key = RsaVerifyingKey::from_der(key_der).map_err(|e| match e {
            aspis_crypto::Error::Length => Error::KeySize,
            _ => Error::Key,
        })?;
        let span = Span::new(
            time(&tbs.validity().not_before)?,
            time(&tbs.validity().not_after)?,
        )
        .ok_or(Error::Validity)?;
        let extensions = tbs.extensions().ok_or(Error::Extensions)?;
        Ok(Self {
            // `strict` found that these types write the octets they were
            // read from, so this is the part of the input that was signed.
            content: written(tbs)?,
            signature: whole
                .signature()
                .as_bytes()
                .ok_or(Error::Signature)?
                .to_vec(),
            issuer: written(tbs.issuer())?,
            subject: written(tbs.subject())?,
            span,
            key,
            key_der: key_der.to_vec(),
            extensions: Extensions::read(extensions)?,
        })
    }
}

impl Extensions {
    fn read(list: &[Extension]) -> Result<Self, Error> {
        if list.is_empty() || list.len() > MAX_EXTENSIONS {
            return Err(Error::Extensions);
        }
        let mut found = Self::default();
        for (i, e) in list.iter().enumerate() {
            if list.iter().take(i).any(|b| b.extn_id == e.extn_id) {
                return Err(Error::DuplicateExtension);
            }
            let value = e.extn_value.as_bytes();
            match e.extn_id {
                oid::BASIC_CONSTRAINTS => found.basic_constraints = Some(form(value)?),
                oid::KEY_USAGE => found.key_usage = Some(form(value)?),
                oid::EXTENDED_KEY_USAGE => found.extended_key_usage = Some(form(value)?),
                oid::SUBJECT_ALT_NAME => found.subject_alt_name = Some(form(value)?),
                oid::NAME_CONSTRAINTS => return Err(Error::NameConstraints),
                _ if e.critical => return Err(Error::UnknownCritical),
                // Not critical and not checked, so its value isn't read.
                _ => {}
            }
        }
        Ok(found)
    }

    /// Whether the certificate is a CA's.
    pub fn is_ca(&self) -> bool {
        self.basic_constraints.as_ref().is_some_and(|c| c.ca)
    }

    /// Whether it allows `count` CAs beneath it.
    pub fn allows_beneath(&self, count: usize) -> bool {
        self.basic_constraints
            .as_ref()
            .and_then(|c| c.path_len_constraint)
            .is_none_or(|most| count <= usize::from(most))
    }

    /// Whether it names `serverAuth`, or `None` if it names no purposes.
    /// `anyExtendedKeyUsage` doesn't count.
    pub fn serves_tls(&self) -> Option<bool> {
        let purposes = self.extended_key_usage.as_ref()?;
        Some(purposes.0.contains(&oid::SERVER_AUTH))
    }

    /// Whether one of its DNS names is `name`, octet for octet.
    pub fn names(&self, name: &str) -> bool {
        self.subject_alt_name.as_ref().is_some_and(|names| {
            names.0.iter().any(
                |n| matches!(n, GeneralName::DnsName(dns) if AsRef::<str>::as_ref(dns) == name),
            )
        })
    }
}

/// Decodes `bytes` as a `T`, and refuses them unless they are the encoding
/// that `T` itself writes. The scan comes first, and bounds what the other
/// steps cost.
fn strict<T>(bytes: &[u8]) -> Result<T, DecodeError>
where
    T: for<'a> Decode<'a, Error = der::Error> + Encode,
{
    scan(bytes, &LIMITS)?;
    let value = T::from_der(bytes).map_err(|_| DecodeError::Syntax)?;
    match value.to_der() {
        Ok(again) if again == bytes => Ok(value),
        _ => Err(DecodeError::NotCanonical),
    }
}

/// An extension's value.
fn form<T>(value: &[u8]) -> Result<T, Error>
where
    T: for<'a> Decode<'a, Error = der::Error> + Encode,
{
    strict(value).map_err(|_| Error::ExtensionForm)
}

/// The DER of a part of a certificate that was decoded.
fn written(part: &impl Encode) -> Result<Vec<u8>, Error> {
    part.to_der()
        .map_err(|_| Error::Decode(DecodeError::NotCanonical))
}

/// Whether `algorithm` is `oid` with the parameters NULL. RFC 4055 asks for
/// them, and so do the CA/Browser Forum's Baseline Requirements (section
/// 7.1.3), so a certificate without them is refused.
fn is_plain(algorithm: &AlgorithmIdentifierOwned, oid: ObjectIdentifier) -> bool {
    algorithm.oid == oid
        && algorithm
            .parameters
            .as_ref()
            .is_some_and(|p| AnyRef::from(p) == AnyRef::NULL)
}

/// A date. The type writes a date through 2049 as UTCTime alone, so
/// `strict` has refused every other form.
fn time(time: &Time) -> Result<UnixTime, Error> {
    i64::try_from(time.to_unix_duration().as_secs())
        .ok()
        .and_then(|s| UnixTime::new(s).ok())
        .ok_or(Error::Validity)
}
