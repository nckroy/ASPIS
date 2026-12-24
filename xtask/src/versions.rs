// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! ASPIS has one version, in the root `Cargo.toml` (ADR 0101). These tests
//! hold the other two workspaces and every package of ours to it, and leave
//! `aspis-version` as the only reader.

use crate::{grammars::tracked, root};
use std::fs;

/// The folders of the three workspaces. The first has the version.
const WORKSPACES: [&str; 3] = ["", "std-programs/", "fuzz/"];

/// The packages that aren't registry packages and still have a version of
/// their own: each stands in for a published crate.
const OWN_VERSION: &[(&str, &str)] = &[
    ("quinn-proto", "vendored in third_party/"),
    (
        "stacker",
        "in std-programs/, instead of the published crate",
    ),
];

/// What to do about a wrong version, for whoever merges two branches.
const ADVICE: &str = "\
ASPIS has one version (ADR 0101). Give the three workspaces' Cargo.toml the \
same `version` under [workspace.package], and each new crate `version.workspace = true`. \
Then run `cargo metadata --offline --format-version 1` once in the root, in fuzz/ and in \
std-programs/, without --locked, and look that only our own packages changed in the lock files.";

/// The value of a line `key = "value"`.
fn value<'a>(line: &'a str, key: &str) -> Option<&'a str> {
    let rest = line.trim().strip_prefix(key)?.trim_start();
    let text = rest.strip_prefix('=')?.trim_start().strip_prefix('"')?;
    text.split_once('"').map(|(v, _)| v)
}

/// The version under `[workspace.package]` in a manifest.
fn workspace_version(manifest: &str) -> Option<&str> {
    manifest
        .lines()
        .skip_while(|l| l.trim() != "[workspace.package]")
        .skip(1)
        .take_while(|l| !l.starts_with('['))
        .find_map(|l| value(l, "version"))
}

/// The packages of a lock file that come from no registry, with their
/// versions.
fn own_packages(lock: &str) -> Vec<(&str, &str)> {
    lock.split("[[package]]")
        .skip(1)
        .filter(|p| !p.lines().any(|l| l.starts_with("source = ")))
        .map(|p| {
            let of = |key| p.lines().find_map(|l| value(l, key)).unwrap_or("none");
            (of("name"), of("version"))
        })
        .collect()
}

/// What is wrong in the workspaces, each given as its folder, its manifest
/// and its lock file.
fn wrong_versions(workspaces: &[(&str, String, String)]) -> Vec<String> {
    let mut wrong = Vec::new();
    let Some(want) = workspaces
        .first()
        .and_then(|(_, manifest, _)| workspace_version(manifest))
    else {
        return vec!["Cargo.toml has no version under [workspace.package]".into()];
    };
    for (folder, manifest, lock) in workspaces {
        let have = workspace_version(manifest).unwrap_or("none");
        if have != want {
            wrong.push(format!("{folder}Cargo.toml: {have}, not {want}"));
        }
        for (name, version) in own_packages(lock) {
            if version != want && !OWN_VERSION.iter().any(|(n, _)| *n == name) {
                wrong.push(format!("{folder}Cargo.lock: {name} {version}, not {want}"));
            }
        }
    }
    wrong
}

fn workspaces() -> Vec<(&'static str, String, String)> {
    let read = |file: String| {
        fs::read_to_string(root().join(&file)).unwrap_or_else(|e| panic!("{file}: {e}"))
    };
    WORKSPACES
        .iter()
        .map(|w| {
            (
                *w,
                read(format!("{w}Cargo.toml")),
                read(format!("{w}Cargo.lock")),
            )
        })
        .collect()
}

#[test]
fn every_package_has_the_one_version() {
    let all = workspaces();
    let wrong = wrong_versions(&all);
    assert!(wrong.is_empty(), "{wrong:#?}\n{ADVICE}");
    // aspis-version names this version, so xtask was built from it too.
    assert_eq!(workspace_version(&all[0].1), Some(aspis_version::VERSION));
    // The parse found our packages, and each exception is still needed.
    for (_, _, lock) in &all {
        assert!(own_packages(lock).len() > 10);
    }
    for (name, why) in OWN_VERSION {
        assert!(
            all.iter()
                .any(|(_, _, lock)| own_packages(lock).iter().any(|(n, _)| n == name)),
            "no lock file has {name}, {why}: take the exception out"
        );
    }
}

#[test]
fn a_wrong_version_is_seen() {
    let good = workspaces();
    let line = format!("version = \"{}\"", aspis_version::VERSION);
    let other = "version = \"0.1.0\"";
    for (i, folder) in WORKSPACES.iter().enumerate() {
        // A manifest that wasn't changed with the others.
        let mut all = good.clone();
        assert_eq!(all[i].1.matches(&line).count(), 1, "{folder}");
        all[i].1 = all[i].1.replace(&line, other);
        let wrong = wrong_versions(&all);
        let says = format!("{folder}Cargo.toml: ");
        assert!(
            // With a wrong first one, all the others differ from it.
            i == 0 && wrong.len() > 100 || wrong.len() == 1 && wrong[0].starts_with(&says),
            "{wrong:#?}"
        );
        // A crate from another branch, in a lock file.
        let mut all = good.clone();
        all[i].2 += &format!("\n[[package]]\nname = \"aspis-new\"\n{other}\n");
        let want = format!(
            "{folder}Cargo.lock: aspis-new 0.1.0, not {}",
            aspis_version::VERSION
        );
        assert_eq!(wrong_versions(&all), [want]);
        // The same of a registry's crate is right.
        all[i].2 += "source = \"registry+https://github.com/rust-lang/crates.io-index\"\n";
        assert_eq!(wrong_versions(&all), Vec::<String>::new());
    }
    // No version at all.
    let mut all = good;
    all[0].1 = all[0].1.replace(&line, "");
    assert_eq!(wrong_versions(&all).len(), 1);
}

/// A second reader could show the version in another form than its name.
#[test]
fn only_aspis_version_reads_the_packages_version() {
    let variable = concat!("CARGO_PKG_", "VERSION");
    let mut readers = Vec::new();
    for file in tracked(&["*.rs"]) {
        // One that was deleted and not yet committed is on the list.
        let Ok(text) = fs::read_to_string(root().join(&file)) else {
            continue;
        };
        if text.contains(variable) && !file.starts_with("third_party/") {
            readers.push(file);
        }
    }
    assert_eq!(
        readers,
        ["crates/version/src/lib.rs", "crates/version/tests/names.rs"],
        "take aspis_version::NAME or VERSION instead (ADR 0101)"
    );
}
