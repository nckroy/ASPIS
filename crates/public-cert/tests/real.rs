// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The chains that five public time servers sent on 2026-12-22, judged as
//! of that day. Two are of servers on the list. The other three of the list
//! weren't saved: `chains.rs` has test chains of their shapes.

mod common;

use aspis_public_cert::roots::{ALL, DIGICERT_GLOBAL_G2, HARICA_TLS_RSA_2021, ISRG_ROOT_X1};
use aspis_public_cert::servers::SERVERS;
use aspis_public_cert::{Error, Root, Span, UnixTime, verify};
use common::{REAL, real, saved, slices};

fn ask(server: &str, name: &str, root: &Root<'_>) -> Result<Span, Error> {
    verify(&slices(&real(server)), name, root)
}

/// The good ones pass under their own root, and as of the day they were
/// saved. Each span is that of the server's certificate, whose dates OpenSSL
/// printed: public servers' certificates live shorter than what vouches for
/// them.
#[test]
fn good_chains_pass() {
    for (name, root, dates) in [
        (
            "any.time.nl",
            HARICA_TLS_RSA_2021,
            [1_795_080_727, 1_812_274_326],
        ),
        (
            "nts.netnod.se",
            ISRG_ROOT_X1,
            [1_796_512_225, 1_804_288_224],
        ),
        (
            "ohio.time.system76.com",
            ISRG_ROOT_X1,
            [1_793_471_081, 1_801_247_080],
        ),
    ] {
        let span = ask(name, name, &root).unwrap_or_else(|e| panic!("{name}: {e}"));
        assert!(span.contains(saved()), "{name}");
        let [from, to] = dates.map(|t| UnixTime::new(t).unwrap());
        assert_eq!(Some(span), Span::new(from, to), "{name}");
        // Under any other root it fails, though each root is a good one.
        for other in ALL.iter().filter(|r| **r != root) {
            assert_eq!(ask(name, name, other), Err(Error::NoRoot), "{name}");
        }
        // And so it does for another server's name.
        for server in SERVERS.iter().filter(|s| s.name != name) {
            assert_eq!(ask(name, server.name, &root), Err(Error::Name), "{name}");
        }
        // Without the CA under the root there is no path to it.
        let chain = real(name);
        assert_eq!(
            verify(&slices(&chain[..1]), name, &root),
            Err(Error::NoRoot)
        );
    }
}

/// Those of the list pass under the root that the list gives them.
#[test]
fn the_list_has_their_roots() {
    let on_the_list = SERVERS.iter().filter(|s| REAL.contains(&s.name));
    let passed: Vec<_> = on_the_list
        .map(|s| (s.name, ask(s.name, s.name, &s.root).is_ok()))
        .collect();
    assert_eq!(passed, [("nts.netnod.se", true), ("any.time.nl", true)]);
}

/// Meta's certificate is for `*.meta.com` and `meta.com`. The name is
/// checked last, so this shows that all else about a chain under DigiCert's
/// root is right, and it passes for the one name it has in full.
#[test]
fn a_wildcard_fails_for_its_name_alone() {
    let ask = |name| ask("nts.meta.com", name, &DIGICERT_GLOBAL_G2);
    assert_eq!(ask("nts.meta.com"), Err(Error::Name));
    assert_eq!(ask("*.meta.com"), Err(Error::Name));
    assert!(ask("meta.com").is_ok_and(|span| span.contains(saved())));
}

/// This server's certificate is signed with an elliptic curve's key.
#[test]
fn an_elliptic_curve_fails_for_its_algorithm() {
    for root in ALL {
        let answer = ask("time.web-clock.ca", "time.web-clock.ca", &root);
        assert_eq!(answer, Err(Error::Algorithm));
    }
}
