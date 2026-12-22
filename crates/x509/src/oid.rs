// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Every object identifier (OID) that ASPIS's certificates use.

pub use der::asn1::ObjectIdentifier as Oid;

/// `id-MLDSA65-RSA3072-PSS-SHA512` (RFC 10073), the only signature and key
/// algorithm (ADR 0020, rule 2).
pub const COMPOSITE: Oid = Oid::new_unwrap("1.3.6.1.5.5.7.6.41");

/// `basicConstraints` (RFC 5280, section 4.2.1.9).
pub const BASIC_CONSTRAINTS: Oid = Oid::new_unwrap("2.5.29.19");
/// `keyUsage` (section 4.2.1.3).
pub const KEY_USAGE: Oid = Oid::new_unwrap("2.5.29.15");
/// `subjectAltName` (section 4.2.1.6).
pub const SUBJECT_ALT_NAME: Oid = Oid::new_unwrap("2.5.29.17");
/// `nameConstraints` (section 4.2.1.10).
pub const NAME_CONSTRAINTS: Oid = Oid::new_unwrap("2.5.29.30");
/// `extKeyUsage` (section 4.2.1.12).
pub const EXTENDED_KEY_USAGE: Oid = Oid::new_unwrap("2.5.29.37");
/// `certificatePolicies` (section 4.2.1.4).
pub const CERTIFICATE_POLICIES: Oid = Oid::new_unwrap("2.5.29.32");
/// `subjectKeyIdentifier` (section 4.2.1.2).
pub const SUBJECT_KEY_IDENTIFIER: Oid = Oid::new_unwrap("2.5.29.14");
/// `authorityKeyIdentifier` (section 4.2.1.1).
pub const AUTHORITY_KEY_IDENTIFIER: Oid = Oid::new_unwrap("2.5.29.35");
/// `authorityInfoAccess` (section 4.2.2.1).
pub const AUTHORITY_INFO_ACCESS: Oid = Oid::new_unwrap("1.3.6.1.5.5.7.1.1");
/// `cRLDistributionPoints` (section 4.2.1.13).
pub const CRL_DISTRIBUTION_POINTS: Oid = Oid::new_unwrap("2.5.29.31");
/// `noRevAvail` (RFC 9608).
pub const NO_REV_AVAIL: Oid = Oid::new_unwrap("2.5.29.56");

/// The access method `id-ad-caIssuers` (RFC 5280, section 4.2.2.1).
pub const CA_ISSUERS: Oid = Oid::new_unwrap("1.3.6.1.5.5.7.48.2");
/// The key purpose `id-kp-serverAuth` (section 4.2.1.12).
pub const SERVER_AUTH: Oid = Oid::new_unwrap("1.3.6.1.5.5.7.3.1");
/// The key purpose `id-kp-clientAuth` (section 4.2.1.12).
pub const CLIENT_AUTH: Oid = Oid::new_unwrap("1.3.6.1.5.5.7.3.2");
/// The policy `anyPolicy` (section 4.2.1.4), which no realm uses.
pub const ANY_POLICY: Oid = Oid::new_unwrap("2.5.29.32.0");

/// The attribute `domainComponent` (RFC 4519, section 2.4).
pub const DOMAIN_COMPONENT: Oid = Oid::new_unwrap("0.9.2342.19200300.100.1.25");
/// The attribute `commonName` (RFC 5280, appendix A.1).
pub const COMMON_NAME: Oid = Oid::new_unwrap("2.5.4.3");

/// The request attribute `extensionRequest` (RFC 2985, section 5.4.2).
pub const EXTENSION_REQUEST: Oid = Oid::new_unwrap("1.2.840.113549.1.9.14");
/// The CRL extension `cRLNumber` (RFC 5280, section 5.2.3).
pub const CRL_NUMBER: Oid = Oid::new_unwrap("2.5.29.20");
/// The CRL entry extension `reasonCode` (section 5.3.1).
pub const CRL_REASON: Oid = Oid::new_unwrap("2.5.29.21");
