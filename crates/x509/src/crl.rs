// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The root's certificate revocation list, CRL (RFC 5280, section 5; ADR
//! 0083, rule 10): one full list for each generation of the root. It covers
//! the CA certificates, the cross-certificates and the tree-signing key's.

use alloc::vec::Vec;
use core::fmt;

use aspis_crypto::composite::CompositeVerifyingKey;
use der::asn1::Uint;
use x509_cert::Version;
use x509_cert::crl::{CertificateList, RevokedCert};
use x509_cert::ext::Extension;
use x509_cert::ext::pkix::AuthorityKeyIdentifier;

use crate::ca::TrustAnchor;
use crate::ext::read;
use crate::issue::{Signable, Unsigned, sealed};
use crate::oid;
use crate::profile::key_id_only;
use crate::shape::Limits;
use crate::signed::{Signed, check_algorithm};
use crate::strict::strict;
use crate::write::{self, context_constructed, sequence};
use crate::{
    CaName, DecodeError, KeyId, Name, ProfileError, SerialNumber, UnixTime, Validity, WriteError,
};

/// The most certificates a CRL may revoke.
pub const MAX_REVOCATIONS: usize = 1_024;

/// ENUMERATED's tag, which only a reason has.
const ENUMERATED: u8 = 0x0a;

/// Why a certificate was revoked (RFC 5280, section 5.3.1).
///
/// These are the reasons that can hold for a certificate the root signed.
/// Left out are the hold, since a revocation is final, and the reasons for
/// delta CRLs and attribute certificates, which ASPIS doesn't have. A
/// revocation without a reason gives none, as RFC 5280 asks.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum Reason {
    /// The certified key was stolen, or may have been.
    KeyCompromise = 1,
    /// The CA's own key was.
    CaCompromise = 2,
    /// The subject's name or realm changed.
    AffiliationChanged = 3,
    /// Another certificate took its place.
    Superseded = 4,
    /// It is no longer needed.
    CessationOfOperation = 5,
    /// The subject may no longer do what it certifies, such as a realm that
    /// is no longer trusted.
    PrivilegeWithdrawn = 9,
}

impl Reason {
    /// Every reason.
    pub const ALL: [Reason; 6] = [
        Reason::KeyCompromise,
        Reason::CaCompromise,
        Reason::AffiliationChanged,
        Reason::Superseded,
        Reason::CessationOfOperation,
        Reason::PrivilegeWithdrawn,
    ];

    /// RFC 5280's number of the reason.
    pub const fn code(self) -> u8 {
        self as u8
    }
}

/// One revoked certificate.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Revocation {
    /// Its serial number.
    pub serial: SerialNumber,
    /// When it was revoked.
    pub at: UnixTime,
    /// Why, if the CRL says.
    pub reason: Option<Reason>,
}

/// A CRL that decodes strictly. That says nothing of who signed it: see
/// [`Self::verify`].
#[derive(Clone)]
pub struct Crl {
    signed: Signed,
    issuer: Name,
    /// From this update to the next one.
    updates: Validity,
    /// By ascending serial number.
    revocations: Vec<Revocation>,
    issuer_key: KeyId,
    number: u64,
}

impl Crl {
    /// Decodes the DER octets of a CRL: at most 64 KiB and
    /// [`MAX_REVOCATIONS`], version 2 with the realm's one algorithm, a
    /// next update, and exactly two extensions, the root's key identifier
    /// and the CRL's number.
    pub fn decode(der: &[u8]) -> Result<Self, DecodeError> {
        let decoded: CertificateList = strict(der, &Limits::CRL)?;
        let list = &decoded.tbs_cert_list;
        if list.version != Version::V2 {
            return Err(DecodeError::Version);
        }
        check_algorithm(&list.signature)?;
        let signed = Signed::new(der, &decoded.signature_algorithm, &decoded.signature)?;
        let issuer = Name::from_decoded(&list.issuer)?;
        // The comparison of octets doesn't find a date in the wrong form
        // here, as it does in a certificate. `from_decoded` does.
        let this_update = UnixTime::from_decoded(&list.this_update)?;
        let next_update = list.next_update.as_ref().ok_or(DecodeError::NextUpdate)?;
        let next_update = UnixTime::from_decoded(next_update)?;
        let updates = Validity::new(this_update, next_update).ok_or(DecodeError::Validity)?;
        let revocations = revocations(list.revoked_certificates.as_deref())?;
        let (issuer_key, number) = extensions(list.crl_extensions.as_deref())?;
        Ok(Self {
            signed,
            issuer,
            updates,
            revocations,
            issuer_key,
            number,
        })
    }

    /// The CRL's DER octets, the ones that were decoded.
    pub fn as_der(&self) -> &[u8] {
        self.signed.as_der()
    }

    /// Checks that `anchor` issued the CRL, and gives what can be asked.
    ///
    /// It doesn't check the dates, or whether a newer CRL exists: those are
    /// for the caller, from [`VerifiedCrl::number`] and
    /// [`VerifiedCrl::is_expired`].
    pub fn verify(self, anchor: &TrustAnchor) -> Result<VerifiedCrl, ProfileError> {
        self.check_issuer(&Expectation::of(anchor))?;
        self.signed.verify(anchor.key())?;
        Ok(VerifiedCrl(self))
    }

    fn check_issuer(&self, expected: &Expectation) -> Result<(), ProfileError> {
        if self.issuer != expected.issuer {
            return Err(ProfileError::Issuer);
        }
        if self.issuer_key != expected.key {
            return Err(ProfileError::AuthorityKeyId);
        }
        Ok(())
    }

    /// The signed content written again from the values, with the two
    /// extensions in either order, for the fuzz target ([`crate::fuzz`]).
    pub(crate) fn written_again(&self) -> [Vec<u8>; 2] {
        let [key, number] = write_extensions(self.issuer_key, self.number);
        [[&key, &number], [&number, &key]]
            .map(|[first, second]| self.write_content(&sequence(&[first, second])))
    }

    fn write_content(&self, extensions: &[u8]) -> Vec<u8> {
        content(&self.issuer, &self.updates, &self.revocations, extensions)
    }

    /// The signed content's octets.
    pub(crate) fn content(&self) -> &[u8] {
        self.signed.content()
    }

    /// The revoked certificates, by ascending serial number. Nobody has
    /// vouched for them.
    pub(crate) fn unverified(&self) -> &[Revocation] {
        &self.revocations
    }
}

impl fmt::Debug for Crl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Crl")
            .field("issuer", &self.issuer)
            .field("number", &self.number)
            .field("updates", &self.updates)
            .field("revocations", &self.revocations.len())
            .finish_non_exhaustive()
    }
}

/// The revoked certificates. A CRL that revokes none has no list, rather
/// than an empty one (RFC 5280, section 5.1.2.6).
fn revocations(list: Option<&[RevokedCert]>) -> Result<Vec<Revocation>, DecodeError> {
    let list = match list {
        None => return Ok(Vec::new()),
        Some([]) => return Err(DecodeError::Empty),
        Some(list) if list.len() > MAX_REVOCATIONS => return Err(DecodeError::TooMany),
        Some(list) => list,
    };
    let mut found: Vec<Revocation> = Vec::with_capacity(list.len());
    for entry in list {
        let revocation = Revocation {
            serial: SerialNumber::from_content(entry.serial_number.as_bytes())?,
            at: UnixTime::from_decoded(&entry.revocation_date)?,
            reason: match &entry.crl_entry_extensions {
                None => None,
                Some(extensions) => Some(reason(extensions)?),
            },
        };
        if found.last().is_some_and(|l| l.serial >= revocation.serial) {
            return Err(DecodeError::Order);
        }
        found.push(revocation);
    }
    Ok(found)
}

/// The reason, which must be a revocation's only extension.
fn reason(extensions: &[Extension]) -> Result<Reason, DecodeError> {
    let code = match extensions {
        [e] if e.extn_id == oid::CRL_REASON && !e.critical => match e.extn_value.as_bytes() {
            [ENUMERATED, 1, code] => Some(*code),
            _ => None,
        },
        _ => None,
    };
    Reason::ALL
        .into_iter()
        .find(|r| Some(r.code()) == code)
        .ok_or(DecodeError::Revocation)
}

/// The issuer's key identifier and the CRL's number, which must be the
/// CRL's only extensions, in either order.
fn extensions(list: Option<&[Extension]>) -> Result<(KeyId, u64), DecodeError> {
    let (mut key, mut number) = (None, None);
    for e in list.unwrap_or_default() {
        let repeated = match e.extn_id {
            _ if e.critical => true,
            oid::AUTHORITY_KEY_IDENTIFIER => key.replace(authority_key_id(e)?).is_some(),
            oid::CRL_NUMBER => number.replace(crl_number(e)?).is_some(),
            _ => true,
        };
        if repeated {
            return Err(DecodeError::CrlExtension);
        }
    }
    key.zip(number).ok_or(DecodeError::CrlExtension)
}

fn authority_key_id(e: &Extension) -> Result<KeyId, DecodeError> {
    read(e, |v: AuthorityKeyIdentifier| {
        let alone = v.authority_cert_issuer.is_none() && v.authority_cert_serial_number.is_none();
        v.key_identifier
            .filter(|_| alone)
            .and_then(|key| KeyId::from_octets(key.as_bytes()))
            .ok_or(DecodeError::CrlExtension)
    })
    .map(|e| *e.value())
}

fn crl_number(e: &Extension) -> Result<u64, DecodeError> {
    read(e, |v: Uint| {
        // Without the leading zeros.
        let octets = v.as_bytes();
        if octets.len() > size_of::<u64>() {
            return Err(DecodeError::CrlNumber);
        }
        Ok(octets.iter().fold(0, |n, &o| n << 8 | u64::from(o)))
    })
    .map(|e| *e.value())
}

/// A CRL that a root issued: [`Crl::verify`] makes it.
#[derive(Clone, Debug)]
pub struct VerifiedCrl(Crl);

impl VerifiedCrl {
    /// The CRL's number. A later CRL of the same root has a higher one, so
    /// a caller that remembers it can refuse an old CRL.
    pub fn number(&self) -> u64 {
        self.0.number
    }

    /// When the CRL was issued.
    pub fn this_update(&self) -> UnixTime {
        self.0.updates.not_before()
    }

    /// When a newer CRL is due.
    pub fn next_update(&self) -> UnixTime {
        self.0.updates.not_after()
    }

    /// Whether a newer CRL should exist at `now`.
    pub fn is_expired(&self, now: UnixTime) -> bool {
        now > self.next_update()
    }

    /// The identifier of the key of the root that issued it.
    pub fn issuer_key(&self) -> KeyId {
        self.0.issuer_key
    }

    /// Whether the root with this name and key issued it.
    pub(crate) fn is_from(&self, name: &CaName, key: KeyId) -> bool {
        self.0.issuer == name.to_name() && self.0.issuer_key == key
    }

    /// The revoked certificates, by ascending serial number.
    pub fn revocations(&self) -> &[Revocation] {
        &self.0.revocations
    }

    /// The revocation of the certificate that the root issued with this
    /// serial number, if it is revoked.
    pub fn find(&self, serial: &SerialNumber) -> Option<&Revocation> {
        let list = &self.0.revocations;
        let at = list.binary_search_by(|r| r.serial.cmp(serial)).ok()?;
        list.get(at)
    }

    /// The CRL.
    pub fn crl(&self) -> &Crl {
        &self.0
    }
}

/// The root a CRL must name.
#[derive(Clone, Debug)]
pub struct Expectation {
    issuer: Name,
    key: KeyId,
}

impl Expectation {
    fn of(anchor: &TrustAnchor) -> Self {
        Self {
            issuer: anchor.name().to_name(),
            key: anchor.key_id(),
        }
    }
}

impl sealed::Object for Crl {
    type Expected = Expectation;

    fn read(der: &[u8]) -> Result<Self, DecodeError> {
        Self::decode(der)
    }

    fn check(&self, expected: &Expectation) -> Result<(), ProfileError> {
        self.check_issuer(expected)
    }

    fn check_signature(&self, key: &CompositeVerifyingKey) -> Result<(), ProfileError> {
        self.signed.verify(key)
    }
}

impl Signable for Crl {}

/// A root's CRL.
#[derive(Clone, Copy, Debug)]
pub struct CrlSpec<'a> {
    /// The root that signs.
    pub anchor: &'a TrustAnchor,
    /// The CRL's number, over every earlier one's.
    pub number: u64,
    /// When it is issued, and when the next one is due.
    pub updates: Validity,
    /// The revoked certificates, in any order, each once.
    pub revocations: &'a [Revocation],
}

impl CrlSpec<'_> {
    /// The CRL, to be signed by the root.
    pub fn unsigned(&self) -> Result<Unsigned<Crl>, WriteError> {
        let expected = Expectation::of(self.anchor);
        let mut sorted = self.revocations.to_vec();
        sorted.sort_unstable_by_key(|r| r.serial);
        let [key, number] = write_extensions(expected.key, self.number);
        let extensions = sequence(&[&key, &number]);
        let content = content(&expected.issuer, &self.updates, &sorted, &extensions);
        Unsigned::new(content, self.anchor.key().clone(), expected)
    }
}

/// The two extensions of the CRL with this number, of the root with this
/// key.
fn write_extensions(key: KeyId, number: u64) -> [Vec<u8>; 2] {
    let (id, number_id) = (&oid::AUTHORITY_KEY_IDENTIFIER, &oid::CRL_NUMBER);
    [
        write::extension(id, false, &key_id_only(key)),
        write::extension(number_id, false, &write::integer(number)),
    ]
}

/// What a root signs: its name, the dates, `revocations` in ascending order,
/// and `extensions`.
fn content(
    issuer: &Name,
    updates: &Validity,
    revocations: &[Revocation],
    extensions: &[u8],
) -> Vec<u8> {
    let list: Vec<u8> = revocations.iter().flat_map(entry).collect();
    let list = match list.as_slice() {
        [] => Vec::new(),
        entries => sequence(&[entries]),
    };
    sequence(&[
        // Version 2 is written as 1.
        &write::integer(1),
        &write::algorithm(),
        issuer.as_der(),
        &write::time(updates.not_before()),
        &write::time(updates.not_after()),
        &list,
        &write::element(context_constructed(0), &[extensions]),
    ])
}

/// One revoked certificate's element of the list.
fn entry(revocation: &Revocation) -> Vec<u8> {
    let extensions = revocation.reason.map_or(Vec::new(), |reason| {
        let code = write::element(ENUMERATED, &[&[reason.code()]]);
        sequence(&[&write::extension(&oid::CRL_REASON, false, &code)])
    });
    sequence(&[
        &write::element(write::INTEGER, &[revocation.serial.as_octets()]),
        &write::time(revocation.at),
        &extensions,
    ])
}
