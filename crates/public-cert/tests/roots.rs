// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The three public roots are the ones that Mozilla's list had on
//! 2026-12-22. Their SHA-256 is what every list of roots names them by, so
//! anybody can compare these numbers with another source.

use aspis_crypto::hash::sha256;
use aspis_public_cert::roots::{ALL, DIGICERT_GLOBAL_G2, HARICA_TLS_RSA_2021, ISRG_ROOT_X1};
use aspis_public_cert::{Error, Root, Span, UnixTime, verify};

fn hex(octets: &[u8]) -> String {
    octets.iter().map(|o| format!("{o:02x}")).collect()
}

#[test]
fn the_roots_are_mozillas() {
    for (root, name, len, sha) in [
        (
            ISRG_ROOT_X1,
            "ISRG Root X1",
            1391,
            "96bcec06264976f37460779acf28c5a7cfe8a3c0aae11a8ffcee05c0bddf08c6",
        ),
        (
            HARICA_TLS_RSA_2021,
            "HARICA TLS RSA Root CA 2021",
            1448,
            "d95d0e8eda79525bf9beb11b14d2100d3294985f0c62d9fabd9cd999eccb7b1d",
        ),
        (
            DIGICERT_GLOBAL_G2,
            "DigiCert Global Root G2",
            914,
            "cb3ccbb76031e5e0138f8dd39a23f9de47ffc35e43c1144cea27d46a5ab1cb5f",
        ),
    ] {
        assert_eq!(root.name(), name);
        assert_eq!(root.certificate().len(), len, "{name}");
        assert_eq!(hex(&sha256(root.certificate())), sha, "{name}");
        assert!(ALL.contains(&root), "{name}");
    }
}

/// Each root's dates, as `openssl x509 -dates` gives them.
#[test]
fn the_roots_have_their_dates() {
    let time = |t| UnixTime::new(t).unwrap();
    for (root, from, to) in [
        (ISRG_ROOT_X1, 1_433_415_878, 2_064_567_878),
        (HARICA_TLS_RSA_2021, 1_613_732_138, 2_370_596_137),
        (DIGICERT_GLOBAL_G2, 1_375_358_400, 2_147_169_600),
    ] {
        assert_eq!(
            root.span().ok(),
            Span::new(time(from), time(to)),
            "{root:?}"
        );
    }
}

/// Each root can be read: with a chain that is no good, the verifier
/// doesn't blame the root. A root that isn't a certificate is refused, and
/// so is one that only has a certificate's beginning.
#[test]
fn the_roots_can_be_read() {
    for root in ALL {
        assert_eq!(verify(&[], "a.test", &root), Err(Error::Empty), "{root:?}");
        let short = &root.certificate()[..root.certificate().len() - 1];
        let short = Root::new("short", short);
        assert_eq!(verify(&[], "a.test", &short), Err(Error::Root));
    }
    let nothing = Root::new("nothing", &[]);
    assert_eq!(verify(&[], "a.test", &nothing), Err(Error::Root));
}
