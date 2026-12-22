// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The crate's errors. None carries data from the input: an error says which
//! rule the input broke, and its test names that rule.

use core::fmt;

/// Defines a fieldless error enum, whose `Display` text is each variant's
/// literal.
macro_rules! errors {
    (
        $(#[$meta:meta])*
        $name:ident {
            $( $(#[$doc:meta])* $variant:ident => $text:literal, )*
        }
    ) => {
        $(#[$meta])*
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        #[non_exhaustive]
        pub enum $name {
            $( $(#[$doc])* $variant, )*
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(match self {
                    $( Self::$variant => $text, )*
                })
            }
        }

        impl core::error::Error for $name {}
    };
}

errors! {
    /// Why octets aren't a structure this library reads (ADR 0083, rule 2).
    ///
    /// The first group comes from the scan, before anything is allocated.
    /// The second comes from decoding, and the third from ASPIS's own checks
    /// of what decoding lets through.
    DecodeError {
        /// More octets than the structure may have.
        TooLong => "too many octets",
        /// More elements than the structure may have.
        TooMany => "too many elements",
        /// Elements nested too deeply.
        TooDeep => "nested too deeply",
        /// The input ends inside an element, or an element runs past the one
        /// that holds it.
        Truncated => "an element is cut short",
        /// An indefinite length, or one not written in its shortest form.
        Length => "a length isn't in DER's form",
        /// A tag that no structure here uses, or that has the wrong form:
        /// tag 0, a number over 30, a string in parts, or a SEQUENCE or SET
        /// that isn't constructed.
        Tag => "a tag isn't in DER's form",
        /// An OBJECT IDENTIFIER that is empty, ends inside a number, or has
        /// a number with zeros in front.
        ObjectIdentifier => "an object identifier isn't in DER's form",
        /// Octets after the structure.
        Trailing => "octets after the structure",

        /// The elements aren't the structure's.
        Syntax => "not the expected structure",
        /// The structure's one DER encoding has other octets.
        NotCanonical => "not the DER encoding",

        /// A version other than the structure's one: 3 for a certificate, 2
        /// for a CRL.
        Version => "wrong version",
        /// An issuer or subject unique ID.
        UniqueId => "a unique ID is present",
        /// A serial number that is zero, negative or over 20 octets.
        Serial => "serial number out of range",
        /// An algorithm other than ADR 0020's, or parameters on it.
        Algorithm => "not the realm's signature algorithm",
        /// A public key that isn't 2,350 whole octets.
        Key => "public key of the wrong length",
        /// A signature that isn't 3,693 whole octets.
        Signature => "signature of the wrong length",
        /// A distinguished name with more than 16 parts, a part that doesn't
        /// hold exactly one attribute, or a value that isn't 1 to 64 octets
        /// of a string type, with no control character.
        Name => "a name isn't in the accepted form",
        /// Dates in the wrong order.
        Validity => "the dates are out of order",
        /// No extensions, or more than 16.
        Extensions => "no extensions, or too many",
        /// Two extensions with the same OID.
        DuplicateExtension => "an extension appears twice",
        /// A list that must hold something is empty, or a key usage names no
        /// usage.
        Empty => "a list is empty",
        /// A name constraint with a minimum or a maximum.
        Subtree => "a name constraint has a minimum or maximum",
        /// A date before 1970 or after 9999, or a date before 2050 written
        /// as GeneralizedTime.
        Time => "a date isn't in the accepted form",
        /// A request with an attribute other than one `extensionRequest`
        /// with one value.
        Attribute => "an attribute a request may not have",
        /// A CRL without a next update.
        NextUpdate => "no next update",
        /// A list that must be in ascending order isn't, or repeats an
        /// element: a CRL's serial numbers, or a bundle's certificates.
        Order => "out of order, or repeated",
        /// A revocation with an extension other than a reason that ASPIS
        /// uses, not critical.
        Revocation => "a revocation isn't in the accepted form",
        /// A CRL whose extensions aren't an authority key identifier with
        /// the key identifier alone and a CRL number, neither critical. A
        /// delta CRL, and one of limited scope, have others.
        CrlExtension => "a CRL extension is missing or not accepted",
        /// A CRL number over 64 bits.
        CrlNumber => "CRL number too large",
    }
}

errors! {
    /// Why a certificate, request or CRL that decodes isn't one this library
    /// vouches for (ADR 0083, rules 3 to 8).
    ///
    /// An extension's own error means that it is missing, holds other octets
    /// than its profile gives, or has no place in the profile.
    ProfileError {
        /// The public key's octets aren't a key.
        Key => "the public key is malformed",
        /// The signature doesn't verify under the issuer's key.
        Signature => "the signature doesn't verify",
        /// The subject isn't the expected name.
        Subject => "not the expected subject",
        /// The issuer isn't the expected name.
        Issuer => "not the expected issuer",
        /// A leaf's certificate lives longer than 7 days.
        Lifetime => "lives too long",
        /// An extension that is critical and shouldn't be, or the other way
        /// round.
        Critical => "an extension has the wrong criticality",
        /// An extension that no ASPIS certificate has.
        UnknownExtension => "an extension outside the profile",
        /// `basicConstraints`.
        BasicConstraints => "basicConstraints isn't the profile's",
        /// `keyUsage`.
        KeyUsage => "keyUsage isn't the profile's",
        /// `subjectAltName`.
        SubjectAltName => "subjectAltName isn't the profile's",
        /// `nameConstraints`.
        NameConstraints => "nameConstraints isn't the profile's",
        /// `extKeyUsage`.
        ExtendedKeyUsage => "extKeyUsage isn't the profile's",
        /// `certificatePolicies`.
        CertificatePolicies => "certificatePolicies isn't the profile's",
        /// `subjectKeyIdentifier`, which must be the certified key's.
        SubjectKeyId => "subjectKeyIdentifier isn't the key's",
        /// `authorityKeyIdentifier`, which must be the issuer's key's. A
        /// CRL's too.
        AuthorityKeyId => "authorityKeyIdentifier isn't the issuer's",
        /// `authorityInfoAccess`.
        AuthorityInfoAccess => "authorityInfoAccess isn't the profile's",
        /// `cRLDistributionPoints`.
        CrlDistributionPoints => "cRLDistributionPoints isn't the profile's",
        /// `noRevAvail`.
        NoRevAvail => "noRevAvail isn't the profile's",
    }
}

errors! {
    /// Why a text or a distinguished name isn't one of ASPIS's names (ADR
    /// 0083, rule 3).
    NameError {
        /// A domain longer than 249 octets.
        TooLong => "domain too long",
        /// Fewer than 2 labels, or more than 8.
        LabelCount => "not 2 to 8 labels",
        /// A label that is empty, longer than 63 octets, or starts or ends
        /// with a hyphen, or a last label that doesn't start with a letter.
        Label => "malformed label",
        /// A character other than a lowercase letter, a digit or a hyphen.
        Character => "character not allowed in a domain",
        /// `none.invalid`, which the name constraints use for "no host".
        Reserved => "reserved domain",
        /// An identity that doesn't start with `spiffe://`.
        Scheme => "not a spiffe:// identity",
        /// An identity whose path isn't one object ID in its text form.
        ObjectId => "the path isn't an object ID",
        /// A distinguished name that isn't a CA's or the tree's.
        CaName => "not a CA's name",
        /// Generation 0.
        Generation => "generation 0",
    }
}

errors! {
    /// Why a number or an OID isn't usable in a certificate (ADR 0083, rules
    /// 4 and 9).
    NumberError {
        /// Randomness that is all zeros, as from an unchecked entropy read.
        Randomness => "the randomness is all zeros",
        /// Enterprise number 0, which IANA reserves.
        Reserved => "reserved enterprise number",
        /// 32473, the enterprise number for documentation, or an OID under
        /// it.
        Example => "the enterprise number for documentation",
        /// An ID whose class isn't `realm`.
        NotRealm => "not a realm's ID",
        /// An OID that can't be a realm's policy arc: too short, too long,
        /// or `anyPolicy`.
        PolicyArc => "not usable as a policy arc",
        /// A time before 1970 or after 9999.
        Time => "time out of range",
    }
}

/// Why the writer refused a specification, or a signature (ADR 0083, rule
/// 2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum WriteError {
    /// What it would write doesn't decode: something is too long, too many
    /// or repeated.
    Decode(DecodeError),
    /// What it would write isn't in the profile, or the signature isn't the
    /// issuer's.
    Profile(ProfileError),
    /// A number can't be written.
    Number(NumberError),
    /// A CA's name with another role than the specification's.
    Role,
    /// A name in another realm than the issuer's, or, in a
    /// cross-certificate, in the same one.
    Realm,
    /// It would be valid after its issuer's own certificate has expired.
    Outlives,
    /// The certified key is one that signs certificates here: the issuer's,
    /// or a node's genesis key (ADR 0020, rules 1 and 4).
    KeyReuse,
    /// The object ID isn't a node's or a workload's, whichever the
    /// certificate is for.
    ObjectId,
    /// Not 1 to 16 DNS names, or a name that is repeated, malformed or
    /// outside the realm's domain. A wildcard is malformed.
    Host,
}

impl From<DecodeError> for WriteError {
    fn from(error: DecodeError) -> Self {
        Self::Decode(error)
    }
}

impl From<ProfileError> for WriteError {
    fn from(error: ProfileError) -> Self {
        Self::Profile(error)
    }
}

impl From<NumberError> for WriteError {
    fn from(error: NumberError) -> Self {
        Self::Number(error)
    }
}

impl fmt::Display for WriteError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Decode(error) => return error.fmt(f),
            Self::Profile(error) => return error.fmt(f),
            Self::Number(error) => return error.fmt(f),
            Self::Role => "not the role of this certificate",
            Self::Realm => "a name in the wrong realm",
            Self::Outlives => "outlives its issuer's certificate",
            Self::KeyReuse => "the key already signs certificates",
            Self::ObjectId => "not the object ID of such a principal",
            Self::Host => "not 1 to 16 DNS names in the realm's domain",
        })
    }
}

impl core::error::Error for WriteError {}

/// Why a certificate isn't good for the purpose it was shown for (ADR 0083,
/// rule 1).
///
/// The checks run in a fixed order, the cheap ones first and the signatures
/// last. When no candidate leads to the root, the error is that of the
/// candidate that got furthest.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum PathError {
    /// More than 8 candidate CA certificates. None was looked at.
    TooManyCandidates,
    /// The time is outside the root's dates.
    RootDates,
    /// The certificate isn't one of the purpose's profile, or its signature
    /// isn't its issuer's.
    Certificate(ProfileError),
    /// The certificate names another realm than the one the peer should be
    /// in. An HTTPS server's must be the root's own.
    Realm,
    /// The certified object is of another kind than the purpose's: a
    /// workload where a node should be, or the other way round.
    Principal,
    /// The certificate doesn't have the host that was asked for.
    Host,
    /// The time is outside the certificate's dates.
    Dates,
    /// No candidate has the name and the key identifier of the issuer.
    NoIssuer,
    /// The issuer's certificate isn't one of a CA's profile under this root,
    /// or its signature isn't the root's.
    Ca(ProfileError),
    /// The time is outside the dates of the issuer's certificate.
    CaDates,
    /// The certificate has another policy than its issuer's.
    Policy,
    /// The certified key is the genesis key that signed the certificate.
    KeyReuse,
    /// The authorization tree of the root's realm doesn't list the issuer's
    /// certificate.
    CaNotListed,
    /// The issuer's certificate was revoked. When a realm stops trusting
    /// another, that is the other realm's cross-certificate.
    CaRevoked,
    /// The authorization tree doesn't list the certificate.
    NotListed,
    /// The certificate was revoked.
    Revoked,
    /// The revocation list is another root's.
    Crl,
}

impl PathError {
    /// How far the candidate got that failed with this error.
    fn stage(self) -> u8 {
        match self {
            Self::Ca(ProfileError::Signature) => 4,
            Self::Policy => 3,
            Self::CaDates => 2,
            Self::Ca(_) => 1,
            _ => 0,
        }
    }

    /// The error of the candidate that got further. The earlier one wins a
    /// tie.
    pub(crate) fn further(self, other: Self) -> Self {
        if other.stage() > self.stage() {
            other
        } else {
            self
        }
    }
}

impl fmt::Display for PathError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::TooManyCandidates => "more than 8 candidate CA certificates",
            Self::RootDates => "outside the root's dates",
            Self::Certificate(error) => return error.fmt(f),
            Self::Realm => "a name in the wrong realm",
            Self::Principal => "not a principal of this kind",
            Self::Host => "not a certificate for this host",
            Self::Dates => "outside the certificate's dates",
            Self::NoIssuer => "no candidate is the issuer",
            Self::Ca(error) => return write!(f, "the issuer's certificate: {error}"),
            Self::CaDates => "outside the dates of the issuer's certificate",
            Self::Policy => "not the issuer's policy",
            Self::KeyReuse => "the genesis key certifies itself",
            Self::CaNotListed => "the issuer's certificate: not in the authorization tree",
            Self::CaRevoked => "the issuer's certificate: revoked",
            Self::NotListed => "not in the authorization tree",
            Self::Revoked => "revoked",
            Self::Crl => "another root's revocation list",
        })
    }
}

impl core::error::Error for PathError {}
