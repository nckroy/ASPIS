// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The test chains that `data/make-chains.py` made with OpenSSL: the exact
//! reason that each bad one must give, and OpenSSL's own verdict beside it.
//!
//! The two disagree in both directions, and each such row says why:
//!
//! - **OpenSSL refuses what this crate lets through** for one reason alone,
//!   the date. The verifier gives the dates back instead.
//! - **OpenSSL lets more through:** other signature algorithms, shorter
//!   keys, missing key usage and purposes, wildcards, names in capitals,
//!   and constraints that it checks and this crate doesn't.

mod common;

use aspis_public_cert::Error::{self, *};
use aspis_public_cert::testing::NAME;
use aspis_public_cert::{Root, UnixTime, verify};
use common::{made, made_one, saved, slices};

const NO_ISSUER: &str = "unable to get local issuer certificate";
const BAD_SIGNATURE: &str = "certificate signature failure";
const HOSTNAME: &str = "hostname mismatch";
const INVALID_CA: &str = "invalid CA certificate";
const PURPOSE: &str = "unsuitable certificate purpose";
const NOT_YET: &str = "certificate is not yet valid or the system clock is incorrect";

/// Each chain, the verifier's answer (`None` if it passes) and OpenSSL's.
const CHAINS: &[(&str, Option<Error>, &str)] = &[
    // The shapes of the three servers of the list whose chains weren't
    // saved: RSA-3072 and RSA-2048 under a CA of 2,048 bits, that under one
    // of 4,096, and that under a root of 4,096; and RSA-4096 under a CA and a
    // root of 2,048.
    ("shape-ptb", None, "OK"),
    ("shape-mbix", None, "OK"),
    ("shape-cambridge", None, "OK"),
    // Other good ones. What follows the root's child is ignored.
    ("root-alone", None, "OK"),
    ("root-sent", None, "OK"),
    ("root-crossed", None, "OK"),
    ("rubbish-above", None, "OK"),
    ("five-certificates", None, "OK"),
    ("two-names", None, "OK"),
    // The path. OpenSSL looks for the certificates in any order.
    ("no-intermediate", Some(NoRoot), NO_ISSUER),
    ("no-upper-ca", Some(NoRoot), NO_ISSUER),
    ("wrong-order", Some(Issuer), "OK"),
    ("self-signed", Some(NoRoot), "self-signed certificate"),
    ("another-root", Some(NoRoot), NO_ISSUER),
    ("signature-changed", Some(Signature), BAD_SIGNATURE),
    ("content-changed", Some(Signature), BAD_SIGNATURE),
    ("ca-signature-changed", Some(Signature), BAD_SIGNATURE),
    ("another-key", Some(Signature), BAD_SIGNATURE),
    ("root-of-that-name", Some(Signature), BAD_SIGNATURE),
    ("six-certificates", Some(TooManyCertificates), "OK"),
    // Roles. OpenSSL takes a missing key usage or purpose for leave to do
    // anything, a CA for a server, and a key that may only encipher for one
    // of RSA key exchange.
    ("server-is-ca", Some(ServerIsCa), "OK"),
    ("server-as-ca", Some(NotCa), INVALID_CA),
    ("no-key-usage", Some(KeyUsage), "OK"),
    ("key-encipherment-alone", Some(KeyUsage), "OK"),
    ("no-purpose", Some(ExtendedKeyUsage), "OK"),
    ("client-alone", Some(ExtendedKeyUsage), PURPOSE),
    ("any-purpose", Some(ExtendedKeyUsage), PURPOSE),
    ("ca-no-constraints", Some(NotCa), INVALID_CA),
    ("ca-is-no-ca", Some(NotCa), INVALID_CA),
    ("ca-no-key-usage", Some(KeyUsage), "OK"),
    ("ca-key-usage", Some(KeyUsage), INVALID_CA),
    ("ca-client-alone", Some(ExtendedKeyUsage), PURPOSE),
    (
        "path-length",
        Some(PathLength),
        "path length constraint exceeded",
    ),
    // Names. OpenSSL lets a wildcard stand for one label, and compares
    // letters without their case.
    ("other-name", Some(Name), HOSTNAME),
    ("wildcard", Some(Name), "OK"),
    ("upper-case", Some(Name), "OK"),
    ("name-and-zero", Some(Name), HOSTNAME),
    ("name-as-email", Some(Name), HOSTNAME),
    ("name-as-uri", Some(Name), HOSTNAME),
    ("common-name-alone", Some(Name), HOSTNAME),
    // Extensions. OpenSSL checks both kinds of constraints, and here they
    // hold.
    (
        "unknown-critical",
        Some(UnknownCritical),
        "unhandled critical extension",
    ),
    ("policy-constraints", Some(UnknownCritical), "OK"),
    ("name-constraints", Some(NameConstraints), "OK"),
    ("name-constraints-not-critical", Some(NameConstraints), "OK"),
    (
        "extension-twice",
        Some(DuplicateExtension),
        "error: unsupported",
    ),
    ("version-1", Some(Version), HOSTNAME),
    // Algorithms and keys. OpenSSL's default level lets these through in a
    // check of a file.
    ("sha384", Some(Algorithm), "OK"),
    ("sha1", Some(Algorithm), "OK"),
    ("pss", Some(Algorithm), "OK"),
    ("no-parameters", Some(Algorithm), "OK"),
    ("two-algorithms", Some(AlgorithmMismatch), BAD_SIGNATURE),
    ("rsa-1024", Some(KeySize), "OK"),
    ("ca-rsa-1024", Some(KeySize), "OK"),
    ("exponent-3", Some(Key), "OK"),
    ("rsa-16384", Some(KeySize), "OK"),
    ("elliptic-curve-key", Some(Key), "OK"),
    // Dates. The second passes, and its span says when it was good.
    ("never-together", Some(Span), NOT_YET),
    ("expired", None, "certificate has expired"),
    ("dates-reversed", Some(Validity), NOT_YET),
];

#[test]
fn each_chain_gives_its_reason() {
    let made = made();
    let names: Vec<&str> = made.iter().map(|m| m.name.as_str()).collect();
    let listed: Vec<&str> = CHAINS.iter().map(|c| c.0).collect();
    assert_eq!(names, listed, "the script's chains and this table's");
    for (m, (name, expected, openssl)) in made.iter().zip(CHAINS) {
        assert_eq!(m.verify().err(), *expected, "{name}");
        assert_eq!(m.openssl, *openssl, "{name}: OpenSSL's verdict");
        // A name that no certificate has is refused, and never before
        // another reason.
        let root = Root::new("a test root", &m.root);
        for other in ["nobody.example.test", "*.example.test", "TIME.EXAMPLE.TEST"] {
            let answer = verify(&slices(&m.chain), other, &root);
            assert_eq!(answer, Err(expected.unwrap_or(Name)), "{name}: {other}");
        }
    }
}

/// A chain passes for the whole of the time in which all of it is valid,
/// and the span says so to the second.
#[test]
fn the_span_is_what_all_have_in_common() {
    let time = |t| UnixTime::new(t).unwrap();
    // From 2026-01-01T00:00:00Z.
    let start = 1_767_225_600;
    for (name, end, now) in [
        // The root of `shape-ptb` ends first, at the start of 2045.
        ("shape-ptb", 2_366_841_600, true),
        // The start of June 2026.
        ("expired", 1_780_272_000, false),
    ] {
        let span = made_one(name).verify().unwrap();
        assert_eq!(span.not_before(), time(start), "{name}");
        assert_eq!(span.not_after(), time(end), "{name}");
        assert_eq!(span.contains(saved()), now, "{name}");
        assert!(span.contains(time(end)) && !span.contains(time(end + 1)));
        assert!(!span.contains(time(start - 1)));
    }
}

/// The servers' names in the certificates are the one that is asked for.
#[test]
fn the_script_and_the_tests_use_one_name() {
    let script = include_str!("data/make-chains.py");
    assert!(script.contains(&format!("NAME = b\"{NAME}\"\n")));
    assert!(script.contains("NOW = 1797940800\n"));
}
