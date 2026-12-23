// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What this crate's tests and the fuzz gate share (feature
//! `test-chains`). No
//! product crate turns the feature on.
//!
//! [`verify_with`] is [`crate::verify`] with another signature check.
//!
//! A [`Plan`] describes a chain. [`Plan::build`] writes its certificates and
//! says, from the description alone, what the verifier must give:
//! [`Built::judge`] holds it to that, **both ways**. So a rule that the
//! verifier forgets shows, and so does one that it adds. Each signature is a
//! cheap stand-in, a hash of the issuer's key and the content, so that a
//! seeded test or a fuzzer gets past it.

use alloc::vec;
use alloc::vec::Vec;

use aspis_crypto::hash::sha256;
use der::asn1::{GeneralizedTime, UtcTime};
use der::{DateTime, Encode};

use crate::verify::Signed;
use crate::{
    DecodeError, Error, MAX_CERTIFICATE, MAX_CERTIFICATES, MAX_CHAIN, Root, Span, UnixTime, verify,
};

/// [`crate::verify`], with `good` in place of the RSA signature check.
pub fn verify_with(
    good: impl FnMut(&Signed<'_>) -> bool,
    chain: &[&[u8]],
    name: &str,
    root: &Root<'_>,
) -> Result<Span, Error> {
    verify::verify_with(good, chain, name, root)
}

/// The stand-in for a signature by the key `key_der` over `content`.
pub fn stand_in(key_der: &[u8], content: &[u8]) -> [u8; 32] {
    sha256(&[key_der, content].concat())
}

/// One list for a table and a match without a wildcard, so that a new
/// [`Error`] doesn't compile until it has a name.
macro_rules! kinds {
    ($($error:ident => $name:literal,)+) => {
        /// The name of each [`Error`] but [`Error::Decode`], whose reasons
        /// have names of their own (`aspis_x509::fuzz::DECODE_KINDS`).
        pub const KINDS: &[&str] = &[$($name),+];

        /// The name of `error`, for the fuzz target's table.
        pub const fn kind(error: Error) -> &'static str {
            match error {
                Error::Decode(_) => "decode",
                $(Error::$error => $name,)+
            }
        }
    };
}

kinds! {
    Empty => "no-certificate",
    TooManyCertificates => "too-many-certificates",
    CertificateTooLong => "certificate-too-long",
    ChainTooLong => "chain-too-long",
    Version => "version",
    UniqueId => "unique-id",
    Algorithm => "algorithm",
    AlgorithmMismatch => "algorithm-mismatch",
    KeySize => "key-size",
    Key => "key",
    Validity => "validity",
    Extensions => "extensions",
    DuplicateExtension => "duplicate-extension",
    ExtensionForm => "extension-form",
    UnknownCritical => "unknown-critical",
    NameConstraints => "name-constraints",
    ServerIsCa => "server-is-ca",
    NotCa => "not-ca",
    PathLength => "path-length",
    KeyUsage => "key-usage",
    ExtendedKeyUsage => "extended-key-usage",
    Issuer => "issuer",
    NoRoot => "no-root",
    Signature => "signature",
    Span => "span",
    Root => "root",
    Name => "name",
}

// ---- DER ---------------------------------------------------------------

/// The element with the tag `tag` and the contents `parts`, one after the
/// other.
pub fn tlv(tag: u8, parts: &[&[u8]]) -> Vec<u8> {
    let body = parts.concat();
    let mut out = vec![tag];
    let len = (body.len() as u32).to_be_bytes();
    match body.len() {
        0..0x80 => out.push(len[3]),
        0x80..0x100 => out.extend([0x81, len[3]]),
        0x100..0x1_0000 => out.extend([0x82, len[2], len[3]]),
        _ => out.extend([0x83, len[1], len[2], len[3]]),
    }
    out.extend(body);
    out
}

const SEQUENCE: u8 = 0x30;
const SET: u8 = 0x31;
const OCTETS: u8 = 4;
const BITS: u8 = 3;
const UTF8: u8 = 12;
/// NULL, whole.
const NULL: &[u8] = &[5, 0];

/// `sha256WithRSAEncryption`, whole, and the last octet's change to
/// `sha384WithRSAEncryption`.
const SHA256_WITH_RSA: [u8; 11] = [6, 9, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 1, 11];
const SHA384_WITH_RSA: [u8; 11] = [6, 9, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 1, 12];
/// `rsaEncryption`, whole.
const RSA_ENCRYPTION: [u8; 11] = [6, 9, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 1, 1];
/// `serverAuth` and `clientAuth`, whole.
const SERVER_AUTH: [u8; 10] = [6, 8, 0x2b, 6, 1, 5, 5, 7, 3, 1];
const CLIENT_AUTH: [u8; 10] = [6, 8, 0x2b, 6, 1, 5, 5, 7, 3, 2];

/// The last arc of each extension under `id-ce`, 2.5.29.
const KEY_USAGE: u8 = 15;
const SUBJECT_ALT_NAME: u8 = 17;
const BASIC_CONSTRAINTS: u8 = 19;
const NAME_CONSTRAINTS: u8 = 30;
const POLICY_CONSTRAINTS: u8 = 36;
const EXTENDED_KEY_USAGE: u8 = 37;

/// The extension 2.5.29.`arc` with `value` in its OCTET STRING.
fn extension(arc: u8, critical: bool, value: &[u8]) -> Vec<u8> {
    let critical: &[u8] = if critical { &[1, 1, 0xff] } else { &[] };
    let value = tlv(OCTETS, &[value]);
    tlv(SEQUENCE, &[&[6, 3, 0x55, 0x1d, arc], critical, &value])
}

/// A name with one attribute, the `commonName` `text`.
fn name(text: &[u8]) -> Vec<u8> {
    let value = tlv(UTF8, &[text]);
    let attribute = tlv(SEQUENCE, &[&[6, 3, 0x55, 4, 3], &value]);
    tlv(SEQUENCE, &[&tlv(SET, &[&attribute])])
}

/// A date in the form that RFC 5280 gives it.
fn date(time: UnixTime) -> Vec<u8> {
    let since = core::time::Duration::from_secs(time.seconds() as u64);
    let date = DateTime::from_unix_duration(since).unwrap();
    if date.year() < 2050 {
        UtcTime::from_date_time(date).unwrap().to_der().unwrap()
    } else {
        GeneralizedTime::from_date_time(date).to_der().unwrap()
    }
}

/// An odd number of `len` octets with its top bit set, which stands in for
/// the modulus of the certificate `index`.
fn modulus(index: usize, len: usize) -> Vec<u8> {
    let mut n: Vec<u8> = sha256(&[index as u8])
        .into_iter()
        .cycle()
        .take(len)
        .collect();
    n[0] |= 0x80;
    n[len - 1] |= 1;
    n
}

/// The DER of an `RSAPublicKey`.
fn rsa_key(n: &[u8], e: &[u8]) -> Vec<u8> {
    tlv(SEQUENCE, &[&tlv(2, &[&[0], n]), &tlv(2, &[e])])
}

// ---- What can be wrong with one certificate ----------------------------

/// A change to one certificate.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Change {
    /// None.
    None,
    /// The key usage isn't critical.
    KeyUsageNotCritical,
    /// The basic constraints are there, for a server that needs none, or
    /// aren't critical, for a CA.
    ConstraintsOtherwise,
    /// An unknown extension that isn't critical.
    UnknownExtension,
    /// Version 1.
    VersionOne,
    /// A subject unique ID.
    UniqueId,
    /// `sha384WithRSAEncryption` in both places.
    Sha384,
    /// It in the signed place alone.
    Sha384Inside,
    /// It in the other place alone.
    Sha384Outside,
    /// The right algorithm without its parameters.
    NoParameters,
    /// A key of 2,040 bits.
    ShortKey,
    /// A key of 4,104 bits.
    LongKey,
    /// A key of 16,384 bits.
    HugeKey,
    /// The exponent 3.
    ExponentThree,
    /// An even modulus.
    EvenModulus,
    /// A key for another algorithm.
    OtherKey,
    /// It ends before it starts.
    DatesReversed,
    /// No extensions.
    NoExtensions,
    /// More extensions than allowed.
    ManyExtensions,
    /// The key usage twice.
    Duplicate,
    /// An unknown critical extension.
    UnknownCritical,
    /// Name constraints that aren't critical.
    NameConstraints,
    /// Critical ones.
    NameConstraintsCritical,
    /// No key usage.
    NoKeyUsage,
    /// A key usage that doesn't allow the key's use.
    OtherKeyUsage,
    /// Purposes without `serverAuth`.
    OtherPurpose,
    /// No purposes, which a CA may have.
    NoPurpose,
    /// A server that is a CA, or a CA that isn't.
    OtherRole,
    /// No basic constraints, which a server may have.
    NoConstraints,
    /// Basic constraints with an octet after them.
    ConstraintsForm,
    /// A signature with a changed octet.
    Signature,
    /// Content that was changed after it was signed.
    Content,
    /// An issuer that nobody is.
    OtherIssuer,
    /// An octet after the certificate.
    Trailing,
    /// The certificate without its last octet.
    Truncated,
    /// A length that isn't in its shortest form.
    LongLength,
    /// A subject that is nested too deeply.
    Deep,
    /// A subject with too many elements.
    Many,
}

impl Change {
    /// Every change, in an order that the fuzz corpus depends on: add new
    /// ones at the end.
    pub const ALL: [Change; 40] = {
        use Change::*;
        [
            None,
            KeyUsageNotCritical,
            ConstraintsOtherwise,
            UnknownExtension,
            VersionOne,
            UniqueId,
            Sha384,
            Sha384Inside,
            Sha384Outside,
            NoParameters,
            ShortKey,
            LongKey,
            HugeKey,
            ExponentThree,
            EvenModulus,
            OtherKey,
            DatesReversed,
            NoExtensions,
            ManyExtensions,
            Duplicate,
            UnknownCritical,
            NameConstraints,
            NameConstraintsCritical,
            NoKeyUsage,
            OtherKeyUsage,
            OtherPurpose,
            NoPurpose,
            OtherRole,
            NoConstraints,
            ConstraintsForm,
            Signature,
            Content,
            OtherIssuer,
            Trailing,
            Truncated,
            LongLength,
            Deep,
            Many,
            // Room for two more, so that `% 40` keeps its meaning.
            None,
            None,
        ]
    };

    /// What the verifier may give for it, nothing if it does no harm. The
    /// certificate is the server's or a CA's.
    fn errors(self, server: bool) -> &'static [Error] {
        use Change as C;
        use DecodeError as D;
        use Error as E;
        match self {
            C::None | C::KeyUsageNotCritical | C::ConstraintsOtherwise | C::UnknownExtension => &[],
            C::VersionOne => &[E::Version],
            C::UniqueId => &[E::UniqueId],
            C::Sha384 | C::NoParameters => &[E::Algorithm],
            C::Sha384Inside | C::Sha384Outside => &[E::AlgorithmMismatch],
            C::ShortKey | C::LongKey | C::HugeKey => &[E::KeySize],
            C::ExponentThree | C::EvenModulus | C::OtherKey => &[E::Key],
            C::DatesReversed => &[E::Validity],
            C::NoExtensions | C::ManyExtensions => &[E::Extensions],
            C::Duplicate => &[E::DuplicateExtension],
            C::UnknownCritical => &[E::UnknownCritical],
            C::NameConstraints | C::NameConstraintsCritical => &[E::NameConstraints],
            C::NoKeyUsage | C::OtherKeyUsage => &[E::KeyUsage],
            C::NoPurpose if !server => &[],
            C::OtherPurpose | C::NoPurpose => &[E::ExtendedKeyUsage],
            C::OtherRole if server => &[E::ServerIsCa],
            C::NoConstraints if server => &[],
            C::OtherRole | C::NoConstraints => &[E::NotCa],
            C::ConstraintsForm => &[E::ExtensionForm],
            C::Signature | C::Content => &[E::Signature],
            C::OtherIssuer => NO_ISSUER,
            C::Trailing => &[E::Decode(D::Trailing)],
            C::Truncated => &[E::Decode(D::Truncated)],
            C::LongLength => &[E::Decode(D::Length)],
            C::Deep => &[E::Decode(D::TooDeep)],
            C::Many => &[E::Decode(D::TooMany)],
        }
    }
}

/// What the verifier may give when an issuer isn't where it should be: it
/// then takes what comes next for the issuer, and that may be one of
/// [`Extra`]'s.
const NO_ISSUER: &[Error] = &[
    Error::Issuer,
    Error::NoRoot,
    Error::Decode(DecodeError::Tag),
    Error::Decode(DecodeError::Truncated),
];

/// What a server sends after the last certificate that is needed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Extra {
    /// The root itself.
    Root,
    /// Octets that are no certificate.
    Junk,
    /// A certificate of no octets.
    Empty,
    /// Junk of the greatest length.
    LongJunk,
}

// ---- The name ----------------------------------------------------------

/// The name that every plan's server is asked by.
pub const NAME: &str = "time.example.test";

/// The names in the server's certificate, each with its `GeneralName` tag,
/// and whether one of them is [`NAME`].
const NAMES: [(bool, &[(u8, &str)]); 16] = {
    const DNS: u8 = 0x82;
    [
        (true, &[(DNS, NAME)]),
        (true, &[(DNS, "other.test"), (DNS, NAME)]),
        (true, &[(DNS, "*.example.test"), (DNS, NAME), (0x86, "x:")]),
        (false, &[]),
        (false, &[(DNS, "*.example.test")]),
        (false, &[(DNS, "example.test")]),
        (false, &[(DNS, "Time.example.test")]),
        (false, &[(DNS, "time.example.test.")]),
        (false, &[(DNS, "time.example.test\0.other.test")]),
        (false, &[(DNS, "time.example.test.other.test")]),
        (false, &[(DNS, "a.time.example.test")]),
        // An email address, a URI and a registered ID.
        (false, &[(0x81, NAME)]),
        (false, &[(0x86, NAME)]),
        (false, &[(0x86, "https://time.example.test/")]),
        (false, &[(DNS, "*")]),
        (false, &[(DNS, "")]),
    ]
};

// ---- A chain -----------------------------------------------------------

/// The most CAs that a plan has.
pub const MOST_CAS: usize = 6;

/// A description of a chain. The certificates are counted from the server's,
/// 0, through the CAs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Plan {
    /// How many CAs there are between the root and the server.
    pub cas: usize,
    /// The change to each certificate.
    pub changes: [Change; 1 + MOST_CAS],
    /// How many CAs each CA allows beneath it. The server's isn't used.
    pub path_lengths: [Option<u8>; 1 + MOST_CAS],
    /// When each certificate starts and ends, in steps of [`STEP`] seconds
    /// from [`START`]. The last is the root's.
    pub dates: [(u8, u8); 2 + MOST_CAS],
    /// How many octets of an unknown extension each certificate has.
    pub padding: [u16; 1 + MOST_CAS],
    /// A row of the table of names.
    pub names: usize,
    /// A CA that the server doesn't send.
    pub missing: Option<usize>,
    /// A CA that changes places with the next one.
    pub swapped: Option<usize>,
    /// What comes after the last certificate that is needed.
    pub extras: Vec<Extra>,
}

/// 2026-01-01T00:00:00Z, the first date of a plan.
pub const START: i64 = 1_767_225_600;
/// 97 days, so that the 256 dates run to 2093 and have both forms.
pub const STEP: i64 = 97 * 86_400;

fn at(step: u8) -> UnixTime {
    UnixTime::new(START + STEP * i64::from(step)).unwrap()
}

impl Default for Plan {
    /// A good chain with one CA.
    fn default() -> Self {
        Self {
            cas: 1,
            changes: [Change::None; 1 + MOST_CAS],
            path_lengths: [None; 1 + MOST_CAS],
            dates: [(0, 255); 2 + MOST_CAS],
            padding: [0; 1 + MOST_CAS],
            names: 0,
            missing: None,
            swapped: None,
            extras: Vec::new(),
        }
    }
}

/// How many octets [`Plan::read`] reads.
pub const PLAN_LEN: usize = 6 + 7 * (1 + MOST_CAS) + 2;

impl Plan {
    /// The plan that `data` describes. Every input describes one. Missing
    /// octets are zeros, and the plan of zeros alone is a good chain.
    ///
    /// Octets 0 to 5 are the number of CAs less 1 (modulo 7), the names
    /// (modulo 16), the missing CA and the swapped one (0 for none, modulo
    /// 7), the number of extras (modulo 3), and their kinds, two bits each.
    /// Then come 7 octets for each certificate: its change (modulo 40), its
    /// path length (0 for none, else less 1, modulo 7), its start and how
    /// long before the last date it ends, and three octets of padding, of
    /// which the first says whether there is any (when its low two bits are
    /// 3). The last two octets are the root's dates.
    pub fn read(data: &[u8]) -> Self {
        let byte = |i: usize| data.get(i).copied().unwrap_or(0);
        let number = |i: usize| usize::from(byte(i));
        let cas = (number(0) + 1) % (MOST_CAS + 1);
        let some_ca = |i: usize| (1..=cas).find(|ca| *ca == number(i) % (MOST_CAS + 1));
        let mut plan = Self {
            cas,
            names: number(1) % NAMES.len(),
            missing: some_ca(2),
            swapped: some_ca(3).filter(|ca| *ca < cas),
            extras: (0..number(4) % 3)
                .map(|i| {
                    [Extra::Root, Extra::Junk, Extra::Empty, Extra::LongJunk]
                        [number(5) >> (2 * i) & 3]
                })
                .collect(),
            ..Self::default()
        };
        for i in 0..=MOST_CAS {
            let row = 6 + 7 * i;
            plan.changes[i] = Change::ALL[number(row) % Change::ALL.len()];
            plan.path_lengths[i] = (byte(row + 1) % 8).checked_sub(1);
            plan.dates[i] = (byte(row + 2), 255 - byte(row + 3));
            if byte(row + 4) & 3 == 3 {
                plan.padding[i] = u16::from_be_bytes([byte(row + 5), byte(row + 6)]) % 6000;
            }
        }
        let root = 6 + 7 * (1 + MOST_CAS);
        // A root's dates are in order, or it can't be read.
        let (start, end) = (byte(root), 255 - byte(root + 1));
        plan.dates[1 + MOST_CAS] = (start.min(end), start.max(end));
        plan
    }

    /// Writes the chain, and says what it must give.
    pub fn build(&self) -> Built {
        let mut errors: Vec<Error> = Vec::new();
        let root_dates = self.dates[1 + MOST_CAS];
        let root = Certificate {
            plan: self,
            index: ROOT,
        }
        .build();
        let mut chain: Vec<Vec<u8>> = (0..=self.cas)
            .map(|index| Certificate { plan: self, index }.build())
            .collect();

        // One certificate at a time.
        let (mut start, mut end) = root_dates;
        for index in 0..=self.cas {
            errors.extend(self.changes[index].errors(index == 0));
            let (from, to) = self.dates[index];
            if from > to {
                errors.push(Error::Validity);
            }
            start = start.max(from);
            end = end.min(to);
            if index > 0 && self.path_lengths[index].is_some_and(|n| usize::from(n) < index - 1) {
                errors.push(Error::PathLength);
            }
        }
        if start > end {
            errors.push(Error::Span);
        }

        // The chain as a whole.
        if let Some(ca) = self.swapped {
            chain.swap(ca, ca + 1);
            errors.push(Error::Issuer);
        }
        if let Some(ca) = self.missing {
            chain.remove(ca);
            errors.extend(NO_ISSUER);
        }
        for extra in &self.extras {
            chain.push(match extra {
                Extra::Root => root.clone(),
                Extra::Junk => vec![0xff; 100],
                Extra::Empty => Vec::new(),
                Extra::LongJunk => vec![0xff; MAX_CERTIFICATE],
            });
        }
        if chain.len() > MAX_CERTIFICATES {
            errors.push(Error::TooManyCertificates);
        }
        if chain.iter().any(|c| c.len() > MAX_CERTIFICATE) {
            errors.push(Error::CertificateTooLong);
        }
        if chain.iter().map(Vec::len).sum::<usize>() > MAX_CHAIN {
            errors.push(Error::ChainTooLong);
        }

        // The name comes last.
        if errors.is_empty() && !NAMES[self.names].0 {
            errors.push(Error::Name);
        }
        let expected = if errors.is_empty() {
            Ok(Span::new(at(start), at(end)).unwrap())
        } else {
            Err(errors)
        };
        Built {
            chain,
            root,
            expected,
        }
    }
}

/// A plan's chain.
#[derive(Clone, Debug)]
pub struct Built {
    /// The certificates, as the server sends them.
    pub chain: Vec<Vec<u8>>,
    /// The root's certificate.
    pub root: Vec<u8>,
    /// The span, or the errors that the verifier may give, in no order.
    pub expected: Result<Span, Vec<Error>>,
}

impl Built {
    /// Asks the verifier, with the stand-in for signatures, and panics if
    /// its answer isn't the expected one, or if it checked more signatures
    /// than there are certificates.
    pub fn judge(&self) -> Result<Span, Error> {
        let chain: Vec<&[u8]> = self.chain.iter().map(Vec::as_slice).collect();
        let mut checks = 0;
        let answer = verify_with(
            |s| {
                checks += 1;
                s.signature == stand_in(s.key_der, s.content)
            },
            &chain,
            NAME,
            &Root::new("a plan's", &self.root),
        );
        match (&answer, &self.expected) {
            (Ok(span), Ok(expected)) => assert_eq!(span, expected),
            (Err(error), Err(errors)) => assert!(errors.contains(error), "{error:?}: {errors:?}"),
            _ => panic!("{answer:?}, not {:?}", self.expected),
        }
        assert!(checks <= MAX_CERTIFICATES, "{checks} signature checks");
        answer
    }
}

/// The root's index.
const ROOT: usize = 1 + MOST_CAS;

/// One certificate of a plan.
struct Certificate<'a> {
    plan: &'a Plan,
    index: usize,
}

impl Certificate<'_> {
    fn change(&self) -> Change {
        // The root has none.
        *self.plan.changes.get(self.index).unwrap_or(&Change::None)
    }

    /// The index of its issuer.
    fn issuer(&self) -> usize {
        if self.index >= self.plan.cas {
            ROOT
        } else {
            self.index + 1
        }
    }

    fn name_of(index: usize) -> Vec<u8> {
        match index {
            0 => name(b"the server"),
            ROOT => name(b"the root"),
            ca => name(&[b'C', b'A', b' ', b'0' + ca as u8]),
        }
    }

    /// The certified key of `index`, as its issuer signs it when nothing is
    /// changed: the one that signs for it.
    fn key_of(index: usize) -> Vec<u8> {
        rsa_key(&modulus(index, 256), &[1, 0, 1])
    }

    /// Its own key, with its change.
    fn key(&self) -> Vec<u8> {
        let n = |len| modulus(self.index, len);
        match self.change() {
            Change::ShortKey => rsa_key(&n(255), &[1, 0, 1]),
            Change::LongKey => rsa_key(&n(513), &[1, 0, 1]),
            Change::HugeKey => rsa_key(&n(2048), &[1, 0, 1]),
            Change::ExponentThree => rsa_key(&n(256), &[3]),
            Change::EvenModulus => {
                let mut n = n(256);
                n[255] ^= 1;
                rsa_key(&n, &[1, 0, 1])
            }
            _ => Self::key_of(self.index),
        }
    }

    fn subject(&self) -> Vec<u8> {
        match self.change() {
            Change::Deep => {
                let mut deep = NULL.to_vec();
                for _ in 0..20 {
                    deep = tlv(SEQUENCE, &[&deep]);
                }
                let attribute = tlv(SEQUENCE, &[&[6, 3, 0x55, 4, 3], &deep]);
                tlv(SEQUENCE, &[&tlv(SET, &[&attribute])])
            }
            Change::Many => {
                let one = tlv(SEQUENCE, &[&[6, 3, 0x55, 4, 3], &tlv(UTF8, &[b"x"])]);
                tlv(SEQUENCE, &[&tlv(SET, &[&one]).repeat(90)])
            }
            _ => Self::name_of(self.index),
        }
    }

    fn extensions(&self) -> Vec<u8> {
        let (change, server) = (self.change(), self.index == 0);
        let mut out: Vec<Vec<u8>> = Vec::new();

        // digitalSignature is bit 0, and keyCertSign and cRLSign 5 and 6.
        let usage: [&[u8]; 2] = [&[3, 2, 7, 0x80], &[3, 2, 1, 6]];
        let right = usize::from(!server);
        let usage = usage[if change == Change::OtherKeyUsage {
            1 - right
        } else {
            right
        }];
        let usage = extension(KEY_USAGE, change != Change::KeyUsageNotCritical, usage);
        if change != Change::NoKeyUsage {
            out.push(usage.clone());
        }
        if change == Change::Duplicate {
            out.push(usage);
        }

        let purposes = match change {
            Change::OtherPurpose => Some(tlv(SEQUENCE, &[&CLIENT_AUTH])),
            Change::NoPurpose => None,
            _ => Some(tlv(SEQUENCE, &[&CLIENT_AUTH, &SERVER_AUTH])),
        };
        out.extend(purposes.map(|p| extension(EXTENDED_KEY_USAGE, false, &p)));

        let is_ca = server == (change == Change::OtherRole);
        let mut constraints = if is_ca {
            let most = self.plan.path_lengths.get(self.index).copied().flatten();
            let most = most.map_or(Vec::new(), |n| tlv(2, &[&[n]]));
            tlv(SEQUENCE, &[&[1, 1, 0xff], &most])
        } else {
            tlv(SEQUENCE, &[])
        };
        if change == Change::ConstraintsForm {
            constraints.push(0);
        }
        let otherwise = change == Change::ConstraintsOtherwise;
        let shown = !server || otherwise || is_ca || change == Change::ConstraintsForm;
        if shown && change != Change::NoConstraints {
            out.push(extension(BASIC_CONSTRAINTS, !otherwise, &constraints));
        }

        let names = NAMES[self.plan.names].1;
        if server && !names.is_empty() {
            let names: Vec<Vec<u8>> = names
                .iter()
                .map(|(tag, text)| tlv(*tag, &[text.as_bytes()]))
                .collect();
            let names: Vec<&[u8]> = names.iter().map(Vec::as_slice).collect();
            out.push(extension(SUBJECT_ALT_NAME, false, &tlv(SEQUENCE, &names)));
        }

        let padding = *self.plan.padding.get(self.index).unwrap_or(&0);
        if padding > 0 || change == Change::UnknownExtension {
            out.push(extension(99, false, &vec![0; usize::from(padding)]));
        }
        match change {
            Change::UnknownCritical => {
                let value = tlv(SEQUENCE, &[&[0x80, 1, 0]]);
                out.push(extension(POLICY_CONSTRAINTS, true, &value));
            }
            Change::NameConstraints | Change::NameConstraintsCritical => {
                // Only names under example.test, which NAME is.
                let subtree = tlv(SEQUENCE, &[&tlv(0x82, &[b"example.test"])]);
                let value = tlv(SEQUENCE, &[&tlv(0xa0, &[&subtree])]);
                let critical = change == Change::NameConstraintsCritical;
                out.push(extension(NAME_CONSTRAINTS, critical, &value));
            }
            Change::ManyExtensions => {
                out.extend((100..116).map(|arc| extension(arc, false, &[])));
            }
            _ => {}
        }
        out.concat()
    }

    fn build(&self) -> Vec<u8> {
        let change = self.change();
        let algorithm = |other: bool| {
            let oid = if other {
                SHA384_WITH_RSA
            } else {
                SHA256_WITH_RSA
            };
            let null = if change == Change::NoParameters {
                &[]
            } else {
                NULL
            };
            tlv(SEQUENCE, &[&oid, null])
        };
        let sha384 = change == Change::Sha384;
        let inside = algorithm(sha384 || change == Change::Sha384Inside);
        let outside = algorithm(sha384 || change == Change::Sha384Outside);

        let version: &[u8] = if change == Change::VersionOne {
            &[]
        } else {
            &[0xa0, 3, 2, 1, 2]
        };
        let issuer = if change == Change::OtherIssuer {
            name(b"nobody")
        } else {
            Self::name_of(self.issuer())
        };
        let (from, to) = self.plan.dates[self.index];
        let (from, to) = if change == Change::DatesReversed {
            (at(1), at(0))
        } else {
            (at(from), at(to))
        };
        let dates = tlv(SEQUENCE, &[&date(from), &date(to)]);
        let kind = if change == Change::OtherKey {
            // The same key, for RSASSA-PSS alone.
            let mut pss = RSA_ENCRYPTION;
            pss[10] = 10;
            pss
        } else {
            RSA_ENCRYPTION
        };
        let key = tlv(BITS, &[&[0], &self.key()]);
        let key = tlv(SEQUENCE, &[&tlv(SEQUENCE, &[&kind, NULL]), &key]);
        let unique: &[u8] = if change == Change::UniqueId {
            &[0x82, 2, 0, 1]
        } else {
            &[]
        };
        let extensions = if change == Change::NoExtensions {
            Vec::new()
        } else {
            tlv(0xa3, &[&tlv(SEQUENCE, &[&self.extensions()])])
        };
        let content = |serial: u8| {
            tlv(
                SEQUENCE,
                &[
                    version,
                    &[2, 1, serial],
                    &inside,
                    &issuer,
                    &dates,
                    &self.subject(),
                    &key,
                    unique,
                    &extensions,
                ],
            )
        };
        let signed = content(1);
        let mut signature = stand_in(&Self::key_of(self.issuer()), &signed);
        if change == Change::Signature {
            signature[31] ^= 1;
        }
        let shown = if change == Change::Content {
            content(2)
        } else {
            signed
        };
        let signature = tlv(BITS, &[&[0], &signature]);
        let mut whole = tlv(SEQUENCE, &[&shown, &outside, &signature]);
        match change {
            Change::Trailing => whole.push(0),
            Change::Truncated => {
                whole.pop();
            }
            // Every certificate has from 256 to 65,535 octets, so its length
            // has two.
            Change::LongLength => {
                whole[1] = 0x83;
                whole.insert(2, 0);
            }
            _ => {}
        }
        whole
    }
}
