// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The settings' parser against `grammars/net-settings.abnf` (ADR 0013,
//! rule 6): it agrees with every vector, and with the grammar on changed
//! ones. Every setting can also be given as a kernel argument.

use std::{fs, path::PathBuf};

use abnf::{Context, Grammar, LoadOptions, vectors};
use aspis_net::{
    Prefix,
    locator::Location,
    settings::{Setting, SettingError},
};
use aspis_object_id::Uuid;

const NODE: &str = "5c146b14-3c52-8afd-938a-375d0df1fbf6";

fn read(file: &str) -> Vec<u8> {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../grammars");
    fs::read(dir.join(file)).unwrap()
}

fn load(name: &str) -> Grammar {
    let mut resolve = |n: &str| Some(read(&format!("{n}.abnf")));
    let text = read(&format!("{name}.abnf"));
    Grammar::load(name, &text, &mut resolve, &LoadOptions::default()).unwrap()
}

/// A variable as an environment holds it: a name, `=` and a value.
fn parse(variable: &[u8]) -> Option<Result<Setting, SettingError>> {
    let at = variable.iter().position(|b| *b == b'=')?;
    let name = str::from_utf8(&variable[..at]).ok()?;
    Setting::parse(name, &variable[at + 1..])
}

/// Whether the parser finds a variable written well.
fn formed(variable: &[u8]) -> bool {
    matches!(
        parse(variable),
        Some(Ok(_)) | Some(Err(SettingError::Address))
    )
}

fn address(ip: &str, length: u8) -> Option<Result<Setting, SettingError>> {
    let ip = ip.parse().unwrap();
    Some(Ok(Setting::Address {
        ip,
        prefix: Prefix::new(ip, length).unwrap(),
    }))
}

#[test]
fn settings_mean_what_they_say() {
    assert_eq!(
        parse(b"address=[2001:db8::7]/64"),
        address("2001:db8::7", 64)
    );
    assert_eq!(
        parse(b"gateway=[fe80::1]"),
        Some(Ok(Setting::Gateway("fe80::1".parse().unwrap())))
    );
    let peer = format!("peer-3={NODE}@[2001:db8::9]:443");
    assert_eq!(
        parse(peer.as_bytes()),
        Some(Ok(Setting::Peer {
            authority: Uuid::parse_text(NODE.as_bytes()).unwrap(),
            location: Location::new("2001:db8::9".parse().unwrap(), 443).unwrap(),
        }))
    );
}

/// A server is given other variables too, and leaves them alone. One that
/// was meant for it and is wrong is an error, so that it can be logged.
#[test]
fn other_variables_are_somebody_elses() {
    for name in ["ASPIS_RUN", "Address", "addresses", "peer", "peer1", ""] {
        assert_eq!(Setting::parse(name, b"[fe80::1]"), None, "{name}");
    }
    let form = Some(Err(SettingError::Form));
    for name in ["address", "gateway", "peer-1", "peer-0", "peer-", "peer-x"] {
        assert_eq!(Setting::parse(name, b"x"), form, "{name}");
        assert_eq!(Setting::parse(name, b"[fe80::1\xff]"), form, "{name}");
    }
}

#[test]
fn the_parser_agrees_with_the_vectors() {
    let grammar = load("net-settings");
    let text = read("net-settings.vectors");
    let file = vectors::parse(&text).unwrap();
    let report = vectors::check(&grammar, &file);
    assert_eq!(report.disagree, 0, "the grammar disagrees with its vectors");
    let refused = text
        .split(|b| *b == b'\n')
        .position(|l| l.starts_with(b"# ---- Written well, and refused"))
        .expect("the section");
    let mut counts = [0; 3];
    for v in &file.vectors {
        let ok = v.tag == vectors::Tag::Ok;
        let say = String::from_utf8_lossy(&v.octets);
        match v.rule.as_str() {
            "net-setting" => {
                assert_eq!(formed(&v.octets), ok, "line {}: {say}", v.line);
                if ok {
                    // Lines count from 1.
                    let taken = v.line <= refused;
                    assert_eq!(
                        matches!(parse(&v.octets), Some(Ok(_))),
                        taken,
                        "line {}: {say}",
                        v.line
                    );
                    counts[usize::from(taken)] += 1;
                }
            }
            "ipv6-address" => {
                let variable = [b"gateway=[", &v.octets[..], b"]"].concat();
                assert_eq!(formed(&variable), ok, "line {}: {say}", v.line);
            }
            other => panic!("no parser for {other}"),
        }
        counts[2] += 1;
    }
    assert!(counts[0] >= 13 && counts[1] >= 14, "{counts:?}");
    assert!(counts[2] >= 120, "{counts:?}");
}

/// Texts with one octet changed, put in or taken out, against the grammar's
/// own verdict.
#[test]
fn the_grammar_agrees_on_near_misses() {
    let grammar = load("net-settings");
    let rule = grammar.rule("net-setting").unwrap();
    let mut agreed = [0; 2];
    for text in [
        "address=[2001:db8::7]/64".into(),
        "address=[1:2:3:4:5:6:7:8]/128".into(),
        "address=[::2:3:4:5:6:192.0.2.25]/9".into(),
        "gateway=[1:2:3:4:5:6:7::]".into(),
        format!("peer-12={NODE}@[fe80::9]:6553"),
    ] {
        for at in 0..=text.len() {
            for octet in 0..=255 {
                for (cut, put) in [(1, true), (0, true), (1, false)] {
                    // Taking one out is the same for every octet.
                    if at + cut > text.len() || (!put && octet > 0) {
                        continue;
                    }
                    let mut t = text.clone().into_bytes();
                    t.splice(at..at + cut, put.then_some(octet));
                    let ours = formed(&t);
                    assert_eq!(
                        ours,
                        grammar
                            .matches_constrained(rule, &t, &Context::default())
                            .unwrap(),
                        "{:?}",
                        String::from_utf8_lossy(&t)
                    );
                    agreed[usize::from(ours)] += 1;
                }
            }
        }
    }
    assert!(agreed.iter().all(|n| *n > 500), "{agreed:?}");
}

/// An operator gives a setting as `root.<entry>.<name>=<value>` (ADR 0073,
/// rule 10), bare, and the kernel's parser gives back the same text.
#[test]
fn every_setting_is_a_kernel_argument() {
    let grammar = load("kernel-args");
    let rule = grammar.rule("kernel-args").unwrap();
    let file = vectors::parse(&read("net-settings.vectors")).unwrap();
    let mut count = 0;
    for v in &file.vectors {
        if v.rule != "net-setting" || v.tag != vectors::Tag::Ok {
            continue;
        }
        let line = [b"quiet root.ip-server.", &v.octets[..]].concat();
        assert!(
            grammar
                .matches_constrained(rule, &line, &Context::default())
                .unwrap(),
            "line {}",
            v.line
        );
        let arg = kargs::parse(&line).nth(1).unwrap().unwrap();
        let name = arg.key.strip_prefix("root.ip-server.").unwrap();
        let value = arg.value.expect("a value").raw().as_bytes();
        assert_eq!(Setting::parse(name, value), parse(&v.octets));
        count += 1;
    }
    assert!(count >= 27, "{count}");
}
