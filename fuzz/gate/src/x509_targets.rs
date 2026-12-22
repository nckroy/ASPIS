// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! C28's targets: the parsers of what a peer, a partner or a file says
//! about identity (ADR 0083; ADR 0068, rules 4 and 5; docs/design/
//! call-language.md, "Trust-boundary parsers"). Each wraps an entry of
//! [`aspis_x509::fuzz`], which holds what it accepts to the round trip and
//! the bounds.
//!
//! - **`x509-certificate`** decodes a certificate. It is also the target of
//!   the identity URI: the input's octets themselves, and every URI and DNS
//!   name of an accepted certificate, go to [`aspis_x509::Identity`]'s or
//!   [`aspis_x509::RealmDomain`]'s parser, which must agree with
//!   `grammars/identity-uri.abnf`. The reference matcher tries every end of
//!   a label, so its work grows with the longest run of label octets, and
//!   a text over [`IDENTITY_JUDGED`] octets, which both limits refuse
//!   several times over, isn't compared.
//! - **`x509-request`** decodes a certificate signing request, then reads it
//!   as a CA's of the test realm.
//! - **`x509-crl`** decodes a revocation list, then asks whether the test
//!   realm's root issued it.
//! - **`x509-bundle`** decodes a bundle, then each certificate in it.
//! - **`x509-path`** runs the path validator, the tree signer's check and
//!   the genesis check, with the answers of the signature checks taken from
//!   the input (`aspis_x509::fuzz::path`).
//!
//! In `x509-request` and `x509-crl` the signature check is the real one. An
//! input gets that far only when it is the committed file but for a few
//! octets.
//!
//! The seeds and the test realm are aspis-x509's tests' own
//! (`crates/x509/tests/common`), included by path, so there is one DER
//! writer for hand-made certificates and one list of refusals. The
//! differential against a second validator is `fuzz/x509-oracle`'s test.

use std::sync::LazyLock;

use aspis_x509::ext::GeneralName;
use aspis_x509::fuzz::{self, World};
use aspis_x509::{Identity, ProfileError, RealmDomain, RealmPolicy, TrustAnchor, bundle, shape};

use crate::{KIB, oracle, seeds};

/// aspis-x509's tests' realm, writers and seeds. They read aspis-crypto's
/// vectors with the same files as [`crate::crypto_repo`].
#[allow(clippy::duplicate_mod)]
#[path = "../../../crates/x509/tests/common/mod.rs"]
pub(crate) mod common;

use common::pki;

/// The longest inputs: each format's limit plus 1 KiB.
pub const CERTIFICATE_MAX: usize = shape::Limits::CERTIFICATE.octets + KIB;
/// `x509-crl`'s.
pub const CRL_MAX: usize = shape::Limits::CRL.octets + KIB;
/// `x509-bundle`'s.
pub const BUNDLE_MAX: usize = bundle::MAX_OCTETS + KIB;
/// `x509-path`'s: a leaf and 8 candidates of the longest, each after its
/// length, and the header of 8 octets.
pub const PATH_MAX: usize = 9 * (shape::Limits::CERTIFICATE.octets + 2) + 8 + KIB;

/// The longest text compared with the identity URI's grammar: the longest
/// identity is 331 octets.
pub const IDENTITY_JUDGED: usize = KIB;

// ---- The fixed world ---------------------------------------------------

/// The test realm's root, whose certificate and signature are checked once
/// a process.
static ANCHOR: LazyLock<TrustAnchor> = LazyLock::new(|| {
    let root = aspis_x509::Certificate::decode(pki::golden("root.cer")).expect("the golden root");
    TrustAnchor::from_root(&root, &REALM).expect("the golden root's signature")
});
static REALM: LazyLock<RealmDomain> = LazyLock::new(pki::realm);
static POLICY: LazyLock<RealmPolicy> = LazyLock::new(pki::policy);
static WORLD: LazyLock<World> = LazyLock::new(|| {
    World::new(
        [
            (pki::golden("root.cer"), REALM.as_str()),
            (pki::golden("partner-root.cer"), pki::PARTNER),
        ],
        pki::golden("root.crl"),
        pki::public("genesis").clone(),
    )
    .expect("the golden files make a world")
});

// ---- x509-certificate --------------------------------------------------

/// Holds the identity parser to the grammar on `text`, and gives its kind.
fn judge_identity(text: &[u8]) -> &'static str {
    let read = fuzz::identity(text);
    if text.len() <= IDENTITY_JUDGED {
        agree("identity-uri", text, read.is_ok());
    } else {
        assert!(read.is_err(), "an identity of {} octets", text.len());
    }
    read.map_or_else(fuzz::name_kind, |_| "identity")
}

/// Holds a domain's parser to the grammar on `text`.
fn judge_domain(text: &str) {
    let read = RealmDomain::parse(text);
    if let Ok(read) = &read {
        assert_eq!(read.as_str(), text, "a domain writes back");
        assert!(read.covers(text) && !read.covers(&format!("x{text}")));
    }
    if text.len() <= IDENTITY_JUDGED {
        agree("realm-domain", text.as_bytes(), read.is_ok());
    } else {
        assert!(read.is_err(), "a domain of {} octets", text.len());
    }
}

fn agree(rule: &str, text: &[u8], accepted: bool) {
    let grammar = oracle::grammar_accepts("identity-uri", rule, text);
    assert_eq!(accepted, grammar, "{rule}: the parser, then the grammar");
}

fn run_certificate(data: &[u8]) -> Vec<&'static str> {
    let text = judge_identity(data);
    let read = match fuzz::certificate(data) {
        Err(error) => {
            // DER's first octet is a SEQUENCE's, which no text here starts
            // with: an input is one or the other.
            return match data.first() {
                Some(&0x30) | None => vec![fuzz::decode_kind(error)],
                Some(_) => vec![fuzz::decode_kind(error), text],
            };
        }
        Ok(read) => read,
    };
    assert_ne!(text, "identity", "a certificate and an identity");
    let names = read.extensions().subject_alt_name.as_ref();
    for name in names.map(|e| e.value().as_slice()).unwrap_or_default() {
        match name {
            GeneralName::Uri(uri) => {
                judge_identity(uri.as_bytes());
                if let Some(host) = uri.strip_prefix(Identity::SCHEME) {
                    judge_domain(host);
                }
            }
            GeneralName::Dns(host) => judge_domain(host),
            GeneralName::Other => {}
        }
    }
    let issuer = fuzz::issuer(&read).map_or_else(fuzz::name_kind, |_| "ca-name");
    vec!["accepted", issuer]
}

/// `x509-certificate`'s kinds. The decoder's others are a request's or a
/// CRL's, and a CA's name of generation 0 is no CA's name.
pub const CERTIFICATE_KINDS: &[&str] = &[
    "accepted",
    "ca-name",
    "identity",
    "too-long",
    "too-many",
    "too-deep",
    "truncated",
    "length",
    "tag",
    "object-identifier",
    "trailing",
    "syntax",
    "not-canonical",
    "version",
    "unique-id",
    "serial",
    "algorithm",
    "key",
    "signature",
    "name",
    "validity",
    "extensions",
    "duplicate-extension",
    "empty",
    "subtree",
    "name-too-long",
    "name-label-count",
    "name-label",
    "name-character",
    "name-reserved",
    "name-scheme",
    "name-object-id",
    "name-not-a-ca",
];

/// `x509-certificate`: any input as a certificate, and as an identity.
pub fn certificate(data: &[u8]) {
    run_certificate(data);
}

/// The kinds an input reaches in `x509-certificate`.
pub fn certificate_kinds(data: &[u8]) -> Vec<&'static str> {
    run_certificate(data)
}

/// `x509-certificate`'s generated seeds: aspis-x509's, every vector line of
/// `grammars/identity-uri.vectors`, and the texts that cost the reference
/// matcher most.
pub fn certificate_seeds() -> Seeds {
    let mut out = common::seeds::certificates();
    out.extend(seeds::octets_of("identity-uri"));
    let id = common::paths::node_id();
    let of = |host: String| format!("spiffe://{host}/{id}").into_bytes();
    let room = IDENTITY_JUDGED - of(String::new()).len();
    out.push(("one-long-label".into(), of("a".repeat(room))));
    out.push(("many-labels".into(), of("a.".repeat(room / 2))));
    let label = "a".repeat(63) + ".";
    out.push(("long-labels".into(), of(label.repeat(room / 64))));
    out.push(("hyphens".into(), of("a-".repeat(room / 2))));
    let mut longest = of("a.b".into());
    longest.resize(CERTIFICATE_MAX, b'0');
    out.push(("max-len".into(), longest));
    out
}

/// Seeds, as the target table has them.
type Seeds = Vec<(String, Vec<u8>)>;

// ---- x509-request, x509-crl and x509-bundle ----------------------------

/// What a decoded structure's second check gave.
fn profile<T>(answer: Result<T, ProfileError>) -> &'static str {
    answer.map_or_else(fuzz::profile_kind, |_| "accepted")
}

/// `x509-request`'s kinds. A request has no version but one, no serial
/// number, no dates and no issuer.
pub const REQUEST_KINDS: &[&str] = &[
    "accepted",
    "too-long",
    "too-many",
    "too-deep",
    "truncated",
    "length",
    "tag",
    "object-identifier",
    "trailing",
    "syntax",
    "not-canonical",
    "algorithm",
    "key",
    "signature",
    "name",
    "extensions",
    "duplicate-extension",
    "empty",
    "subtree",
    "attribute",
    "profile-key",
    "profile-signature",
    "profile-subject",
    "profile-critical",
    "profile-unknown-extension",
    "profile-basic-constraints",
    "profile-key-usage",
    "profile-subject-alt-name",
    "profile-name-constraints",
    "profile-extended-key-usage",
    "profile-certificate-policies",
    "profile-subject-key-id",
    "profile-authority-key-id",
    "profile-authority-info-access",
    "profile-crl-distribution-points",
    "profile-no-rev-avail",
];

/// `x509-request`: any input as a request, and as one of a CA.
pub fn request(data: &[u8]) {
    request_kinds(data);
}

/// The kind an input reaches in `x509-request`.
pub fn request_kinds(data: &[u8]) -> Vec<&'static str> {
    let answer = fuzz::request(data, &REALM, &POLICY);
    vec![answer.map_or_else(fuzz::decode_kind, profile)]
}

/// `x509-request`'s generated seeds.
pub fn request_seeds() -> Seeds {
    common::seeds::requests()
}

/// `x509-crl`'s kinds.
pub const CRL_KINDS: &[&str] = &[
    "accepted",
    "too-long",
    "too-many",
    "too-deep",
    "truncated",
    "length",
    "tag",
    "object-identifier",
    "trailing",
    "syntax",
    "not-canonical",
    "version",
    "serial",
    "algorithm",
    "signature",
    "name",
    "validity",
    "empty",
    "time",
    "next-update",
    "order",
    "revocation",
    "crl-extension",
    "crl-number",
    "profile-issuer",
    "profile-authority-key-id",
    "profile-signature",
];

/// `x509-crl`: any input as a revocation list of the test realm's root.
pub fn crl(data: &[u8]) {
    crl_kinds(data);
}

/// The kind an input reaches in `x509-crl`.
pub fn crl_kinds(data: &[u8]) -> Vec<&'static str> {
    vec![fuzz::crl(data, &ANCHOR).map_or_else(fuzz::decode_kind, profile)]
}

/// `x509-crl`'s generated seeds.
pub fn crl_seeds() -> Seeds {
    common::seeds::crls()
}

/// `x509-bundle`'s kinds.
pub const BUNDLE_KINDS: &[&str] = &[
    "accepted",
    "too-long",
    "too-many",
    "too-deep",
    "truncated",
    "length",
    "tag",
    "object-identifier",
    "trailing",
    "syntax",
    "empty",
    "order",
];

/// `x509-bundle`: any input as a bundle of certificates.
pub fn bundle(data: &[u8]) {
    bundle_kinds(data);
}

/// The kind an input reaches in `x509-bundle`.
pub fn bundle_kinds(data: &[u8]) -> Vec<&'static str> {
    vec![fuzz::bundle(data).map_or_else(fuzz::decode_kind, |_| "accepted")]
}

/// `x509-bundle`'s generated seeds.
pub fn bundle_seeds() -> Seeds {
    let mut out = common::seeds::bundles();
    out.push(("max-len".into(), vec![0x30; BUNDLE_MAX]));
    out
}

// ---- x509-path ---------------------------------------------------------

/// `x509-path`: any input as a question to the validator.
pub fn path(data: &[u8]) {
    path_kinds(data);
}

/// The kind an input reaches in `x509-path`, one of
/// [`aspis_x509::fuzz::PATH_KINDS`].
pub fn path_kinds(data: &[u8]) -> Vec<&'static str> {
    vec![fuzz::path(data, &WORLD)]
}

/// `x509-path`'s generated seeds, and the longest input: RFC 10073's
/// certificate, which is on no path, and a candidate that isn't DER.
pub fn path_seeds() -> Seeds {
    let mut out: Seeds = common::seeds::framed()
        .into_iter()
        .map(|(name, input, _)| (name, input))
        .collect();
    let now = u32::try_from(pki::NOW).expect("a time before 2106");
    let mut longest = fuzz::frame(0, 0, 0x8001, now, &[&common::rfc10073("x5c")]);
    out.push(("no-certificate".into(), Vec::new()));
    out.push(("rfc10073".into(), longest.clone()));
    longest.resize(PATH_MAX, 0xff);
    out.push(("max-len".into(), longest));
    out
}

/// Pieces of certificates for the dictionaries: whole elements, which a
/// mutation can put in another's place.
pub(crate) mod pieces {
    use super::common::{ALGORITHM, columns as c, id_ce, paths, pki};

    /// The OBJECT IDENTIFIERs of extensions, purposes and policies, the
    /// algorithm, and the values that have one form.
    pub fn der() -> Vec<Vec<u8>> {
        let mut out: Vec<Vec<u8>> = [14, 15, 17, 19, 20, 21, 27, 28, 30, 31, 32, 35, 37, 46, 56]
            .map(id_ce)
            .to_vec();
        out.extend([
            ALGORITHM.to_vec(),
            c::AIA.to_vec(),
            c::SERVER.to_vec(),
            c::CLIENT.to_vec(),
            c::ANY_PURPOSE.to_vec(),
            c::TREE.to_vec(),
            c::OCSP.to_vec(),
            c::ISSUERS.to_vec(),
            c::CA_USAGE.to_vec(),
            c::LEAF_USAGE.to_vec(),
            c::CA.to_vec(),
            c::CA_0.to_vec(),
            c::NO_CA.to_vec(),
            c::NULL.to_vec(),
            // Critical, and the same written out as false.
            vec![1, 1, 0xff],
            vec![1, 1, 0],
        ]);
        out.extend(c::any_ip());
        for policy in [pki::policy(), pki::partner_policy()] {
            for oid in [policy.nodes(), policy.servers()] {
                out.push(super::common::tlv(6, &[oid.as_bytes()]));
            }
        }
        for date in [c::ISSUED, c::YEARS_3, c::WEEK, b"491231235959Z"] {
            out.push(paths::date(date));
        }
        out.push(super::common::crls::generalized(b"20500101000000Z"));
        for key in ["root", "rpc-ca", "https-ca", "node", "partner-rpc-ca"] {
            out.push(c::key_id(key));
        }
        out
    }

    /// Names, whole and in parts.
    pub fn text() -> Vec<Vec<u8>> {
        [
            "spiffe://",
            "realm.test",
            "www.realm.test",
            "partner.test",
            "none.invalid",
            "http://pki.",
            "/root-g1.crl",
            "/rpc-g1.p7c",
            "/https-g1.p7c",
            "ASPIS Root CA G1",
            "ASPIS RPC CA G1",
            "ASPIS HTTPS CA G1",
            "ASPIS Tree G1",
        ]
        .map(|t| t.as_bytes().to_vec())
        .to_vec()
    }

    /// The times at which something of the test realm starts or ends, as
    /// `x509-path` reads one.
    pub fn times() -> Vec<Vec<u8>> {
        use aspis_x509::time::life;
        let start = pki::NOW - life::BACKDATE;
        [0, life::WORKLOAD, life::NODE, life::CA, life::ROOT]
            .into_iter()
            .flat_map(|life| [start + life - 1, start + life])
            .map(|t| (t as u32).to_be_bytes().to_vec())
            .collect()
    }
}
