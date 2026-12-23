// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Why a chain is refused.

use core::fmt;

use aspis_x509::DecodeError;

/// Why a chain is refused. It says which rule the chain broke, and holds
/// nothing of the chain.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// No certificate at all.
    Empty,
    /// More than [`crate::MAX_CERTIFICATES`] certificates.
    TooManyCertificates,
    /// A certificate of over [`crate::MAX_CERTIFICATE`] octets.
    CertificateTooLong,
    /// Over [`crate::MAX_CHAIN`] octets together.
    ChainTooLong,

    /// A certificate that isn't one in DER, or is too deep or has too many
    /// elements.
    Decode(DecodeError),
    /// A version other than 3.
    Version,
    /// An issuer or subject unique ID.
    UniqueId,
    /// A certificate isn't signed with `sha256WithRSAEncryption`.
    Algorithm,
    /// The two places that name the signature's algorithm differ.
    AlgorithmMismatch,
    /// An RSA key of under 2,048 or over 4,096 bits.
    KeySize,
    /// A key that isn't RSA's with the exponent 65537 and an odd modulus.
    Key,
    /// A certificate that ends before it starts, or in a year that isn't
    /// from 1970 to 9999.
    Validity,

    /// No extensions, or more than [`crate::MAX_EXTENSIONS`].
    Extensions,
    /// An extension is there twice.
    DuplicateExtension,
    /// An extension that is checked here doesn't have its form.
    ExtensionForm,
    /// A critical extension that isn't checked here.
    UnknownCritical,
    /// Name constraints, critical or not.
    NameConstraints,

    /// The server's certificate is a CA's.
    ServerIsCa,
    /// An issuer's certificate isn't a CA's.
    NotCa,
    /// More CAs beneath one than its certificate allows.
    PathLength,
    /// The key usage is missing or doesn't allow what the key is used for.
    KeyUsage,
    /// The extended key usage doesn't allow serving TLS, or the server's
    /// certificate has none.
    ExtendedKeyUsage,

    /// A certificate's issuer is neither the root nor the subject of the
    /// next one.
    Issuer,
    /// The chain ends before the root.
    NoRoot,
    /// The issuer's key didn't sign a certificate.
    Signature,
    /// There is no time at which the whole chain is valid.
    Span,
    /// The root itself can't be read.
    Root,
    /// All else is right, but the certificate isn't for this name.
    Name,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Empty => "no certificate",
            Self::TooManyCertificates => "too many certificates",
            Self::CertificateTooLong => "a certificate is too long",
            Self::ChainTooLong => "the chain is too long",
            Self::Decode(why) => return write!(f, "a certificate doesn't decode: {why}"),
            Self::Version => "a certificate isn't version 3",
            Self::UniqueId => "a certificate has a unique ID",
            Self::Algorithm => "a signature isn't sha256WithRSAEncryption",
            Self::AlgorithmMismatch => "a certificate names two signature algorithms",
            Self::KeySize => "an RSA key isn't of 2,048 to 4,096 bits",
            Self::Key => "a key isn't RSA's with the exponent 65537",
            Self::Validity => "a certificate's dates are out of order or out of range",
            Self::Extensions => "a certificate has no extensions, or too many",
            Self::DuplicateExtension => "an extension is there twice",
            Self::ExtensionForm => "an extension doesn't have its form",
            Self::UnknownCritical => "a critical extension isn't known",
            Self::NameConstraints => "a certificate has name constraints",
            Self::ServerIsCa => "the server's certificate is a CA's",
            Self::NotCa => "an issuer isn't a CA",
            Self::PathLength => "more CAs than one of them allows",
            Self::KeyUsage => "a key isn't allowed its use",
            Self::ExtendedKeyUsage => "a certificate isn't for serving TLS",
            Self::Issuer => "a certificate's issuer isn't the next one's subject",
            Self::NoRoot => "the chain doesn't reach the server's root",
            Self::Signature => "a signature isn't the issuer's",
            Self::Span => "the certificates are never valid together",
            Self::Root => "the root can't be read",
            Self::Name => "the certificate isn't for this name",
        })
    }
}

impl core::error::Error for Error {}
