// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Chains written from descriptions, each of which says whether its chain
//! is good (`aspis_public_cert::testing`). The verdict must be the same,
//! both ways.

use std::collections::BTreeMap;

use aspis_public_cert::Error;
use aspis_public_cert::testing::{Change, Extra, MOST_CAS, PLAN_LEN, Plan};

/// Each change to each certificate of a chain with two CAs, alone. A change
/// that does harm gives its one reason, and no change is without effect on
/// both a server and a CA by mistake: the harmless ones are named here.
#[test]
fn each_change_alone() {
    use Change as C;
    for index in 0..3 {
        for change in C::ALL {
            let mut plan = Plan {
                cas: 2,
                ..Plan::default()
            };
            plan.changes[index] = change;
            let built = plan.build();
            let answer = built.judge();
            let harmless = matches!(
                (change, index),
                (
                    C::None
                        | C::KeyUsageNotCritical
                        | C::ConstraintsOtherwise
                        | C::UnknownExtension,
                    _
                ) | (C::NoConstraints, 0)
                    | (C::NoPurpose, 1..)
            );
            assert_eq!(answer.is_ok(), harmless, "{change:?} of {index}");
            // One change has one reason, but for an issuer that isn't there:
            // it is another one when there is something above.
            if let Err(errors) = built.expected
                && change != C::OtherIssuer
            {
                assert_eq!(errors.len(), 1, "{change:?}");
            }
        }
    }
}

/// The path length is exact, for each CA of the longest chain.
#[test]
fn path_lengths_are_exact() {
    for ca in 1..=4u8 {
        for most in 0..5u8 {
            let mut plan = Plan {
                cas: 4,
                ..Plan::default()
            };
            plan.path_lengths[usize::from(ca)] = Some(most);
            let expected = if most < ca - 1 {
                Err(Error::PathLength)
            } else {
                Ok(())
            };
            assert_eq!(plan.build().judge().map(drop), expected, "{ca} {most}");
        }
    }
}

/// With each number of CAs, what follows the last one doesn't matter, but
/// for its size.
#[test]
fn what_follows_is_ignored() {
    for cas in 0..=MOST_CAS {
        for extra in [Extra::Root, Extra::Junk, Extra::Empty, Extra::LongJunk] {
            let plan = Plan {
                cas,
                extras: vec![extra],
                ..Plan::default()
            };
            assert_eq!(plan.build().judge().is_ok(), cas <= 3, "{cas} {extra:?}");
        }
    }
}

/// Seeded plans: some 30,000, of which enough are good, and among which each
/// reason is found. Most octets are zeros, or no chain would be good.
#[test]
fn seeded_plans() {
    let mut state = 0x9e37_79b9_7f4a_7c15_u64;
    let mut next = || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    let mut answers: BTreeMap<String, usize> = BTreeMap::new();
    for seed in 0..30_000u64 {
        let zeros = [2, 8, 30][seed as usize % 3];
        let mut data: Vec<u8> = (0..PLAN_LEN)
            .map(|i| {
                let r = next();
                // The dates' octets are small, so that some overlap.
                let small = i > 6 && matches!((i - 6) % 7, 2 | 3);
                match (r >> 8) % zeros {
                    0 if small => r as u8 % 0x90,
                    0 => r as u8,
                    _ => 0,
                }
            })
            .collect();
        // Now and then, each certificate is long, but none too long.
        if seed % 50 == 0 {
            for row in 0..=MOST_CAS {
                let at = 6 + 7 * row + 4;
                data[at..at + 3].copy_from_slice(&[3, 0x0d, 0x00]);
            }
        }
        let plan = Plan::read(&data);
        let answer = std::panic::catch_unwind(|| plan.build().judge())
            .unwrap_or_else(|_| panic!("seed {seed}: {plan:?}"));
        let answer = answer.map_or_else(|e| format!("{e:?}"), |_| "good".into());
        *answers.entry(answer).or_default() += 1;
    }
    eprintln!("{answers:#?}");
    assert!(answers["good"] > 3_000);
    for reason in [
        "TooManyCertificates",
        "CertificateTooLong",
        "ChainTooLong",
        "Version",
        "UniqueId",
        "Algorithm",
        "AlgorithmMismatch",
        "KeySize",
        "Key",
        "Validity",
        "Extensions",
        "DuplicateExtension",
        "ExtensionForm",
        "UnknownCritical",
        "NameConstraints",
        "ServerIsCa",
        "NotCa",
        "PathLength",
        "KeyUsage",
        "ExtendedKeyUsage",
        "Issuer",
        "NoRoot",
        "Signature",
        "Span",
        "Name",
    ] {
        assert!(answers.contains_key(reason), "no plan gives {reason}");
    }
}

/// The description of zeros alone is a good chain, and so is no octet.
#[test]
fn the_empty_description() {
    let plan = Plan::read(&[]);
    assert_eq!(plan, Plan::default());
    assert_eq!(plan, Plan::read(&[0; PLAN_LEN]));
    assert!(plan.build().judge().is_ok());
}
