// SPDX-FileCopyrightText: 2026-2027 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Which versions have a name, and which (ADR 0101).

use aspis_version::{NAME, NAME_ASCII, NEXT, VERSION, Version};
use std::collections::HashMap;

fn names(version: &str) -> (String, String) {
    let v = Version::parse(version).unwrap_or_else(|| panic!("{version} has no name"));
    (v.name().as_str().into(), v.name_ascii().as_str().into())
}

#[test]
fn a_release_and_a_beta_have_a_name() {
    for (version, name, ascii) in [
        ("1.0.0-beta.1", "ASPIS SR \u{3b2}1.0", "ASPIS SR beta 1.0"),
        ("1.0.0-beta.2", "ASPIS SR β1.0-2", "ASPIS SR beta 1.0-2"),
        ("1.0.0", "ASPIS SR 1.0", "ASPIS SR 1.0"),
        ("1.0.1", "ASPIS SR 1.0.1", "ASPIS SR 1.0.1"),
        ("1.1.0", "ASPIS SR 1.1", "ASPIS SR 1.1"),
        ("1.1.0-beta.1", "ASPIS SR β1.1", "ASPIS SR beta 1.1"),
        (
            "12.34.56-beta.10",
            "ASPIS SR β12.34.56-10",
            "ASPIS SR beta 12.34.56-10",
        ),
        (
            "4294967295.4294967295.4294967295-beta.4294967295",
            "ASPIS SR β4294967295.4294967295.4294967295-4294967295",
            "ASPIS SR beta 4294967295.4294967295.4294967295-4294967295",
        ),
    ] {
        assert_eq!(names(version), (name.into(), ascii.into()), "{version}");
    }
}

#[test]
fn no_other_version_has_a_name() {
    for version in [
        "",
        ".",
        "1",
        "1.0",
        "1.0.0.0",
        "1..0",
        ".1.0",
        "1.0.",
        "1.0.0-",
        "0.0.0",
        "0.1.0",
        "0.1.0-beta.1",
        "1.0.0-alpha.1",
        "1.0.0-rc.1",
        "1.0.0-beta",
        "1.0.0-beta.",
        "1.0.0-beta.0",
        "1.0.0-beta.01",
        "1.0.0-beta.1.2",
        "1.0.0-beta.1-2",
        "1.0.0-beta1",
        "1.0.0-Beta.1",
        "1.0.0-β.1",
        "1.0.0beta.1",
        "1.0.0+x",
        "1.0.0-beta.1+x",
        "01.0.0",
        "1.00.0",
        "1.0.00",
        "v1.0.0",
        "+1.0.0",
        "-1.0.0",
        "1.-0.0",
        " 1.0.0",
        "1.0.0 ",
        "1. 0.0",
        "1.0.0\n",
        "1.0.0\0",
        "1.0.x",
        "a.0.0",
        "1,0,0",
        "\u{661}.0.0",
        "\u{ff11}.0.0",
        "4294967296.0.0",
        "1.4294967296.0",
        "1.0.4294967296",
        "1.0.0-beta.4294967296",
        "99999999999999999999999.0.0",
    ] {
        assert_eq!(Version::parse(version), None, "{version:?}");
    }
}

#[test]
fn two_versions_never_share_a_name() {
    let numbers = [0, 1, 2, 10, 11, 12, 21, 110, 111];
    let mut seen = HashMap::new();
    for major in &numbers[1..] {
        for minor in &numbers {
            for patch in &numbers {
                for beta in &numbers {
                    let mut version = format!("{major}.{minor}.{patch}");
                    if *beta > 0 {
                        version += &format!("-beta.{beta}");
                    }
                    let (name, ascii) = names(&version);
                    assert!(ascii.is_ascii());
                    // Nor does one's name stand for another's ASCII form.
                    let mut both = vec![name];
                    if both[0] != ascii {
                        both.push(ascii);
                    }
                    for name in both {
                        if let Some(other) = seen.insert(name.clone(), version.clone()) {
                            panic!("{other} and {version} are both {name}");
                        }
                    }
                }
            }
        }
    }
    assert!(seen.len() > 8 * 9 * 9 * 9);
}

/// The preview has a name of its own, which no version has. So nobody takes it for
/// the beta that it leads to.
#[test]
fn the_constants_are_the_previews() {
    assert_eq!(VERSION, env!("CARGO_PKG_VERSION"));
    assert_eq!((NAME, NAME_ASCII), ("ASPIS 0.01a", "ASPIS 0.01a"));
    assert_eq!(Version::parse(VERSION), Some(NEXT));
    // Every version's name begins so.
    for name in [NEXT.name(), NEXT.name_ascii()] {
        assert!(name.as_str().starts_with("ASPIS SR "));
    }
}
