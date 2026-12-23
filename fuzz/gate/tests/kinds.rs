// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Every error kind of every target's parser is reached by some seed
//! ("The gate for each target", item 4), and the kinds the seeds reach
//! are the table's. The loader targets' and `initfs-parse`'s tables are
//! their crates' names.

mod common;

use std::collections::BTreeSet;

use fuzz_gate::TARGETS;

#[test]
fn every_kind_is_reached() {
    let handles: Vec<_> = TARGETS
        .iter()
        .map(|t| {
            std::thread::Builder::new()
                .stack_size(16 << 20)
                .spawn(move || {
                    let mut reached = BTreeSet::new();
                    for (name, bytes) in common::all_seeds(t) {
                        for k in (t.kinds_of)(&bytes) {
                            assert!(t.kinds.contains(&k), "{}: {name} reaches {k}", t.name);
                            reached.insert(k);
                        }
                    }
                    let missing: Vec<_> =
                        t.kinds.iter().filter(|k| !reached.contains(*k)).collect();
                    (t.name, reached.len(), t.kinds.len(), missing)
                })
                .unwrap()
        })
        .collect();
    let mut missing = Vec::new();
    for h in handles {
        let (name, reached, total, m) = h.join().unwrap();
        eprintln!("{name}: {reached}/{total} kinds reached");
        missing.extend(m.iter().map(|k| format!("{name}: {k}")));
    }
    assert!(
        missing.is_empty(),
        "kinds no seed reaches (add a seed to fuzz/seeds/<target>/):\n{}",
        missing.join("\n")
    );
}

#[test]
fn kinds_are_unique() {
    for t in TARGETS {
        let set: BTreeSet<_> = t.kinds.iter().collect();
        assert_eq!(set.len(), t.kinds.len(), "{}", t.name);
    }
}

/// `initfs-parse`'s table is `initfs::fuzz`'s lists, the refusals and the
/// round trips, and `not-matched`, so no kind `initfs::fuzz::kind` names
/// is left out of the table, where `every_kind_is_reached` couldn't see
/// it.
#[test]
fn initfs_kinds_are_the_crates() {
    let expected = [
        initfs::fuzz::ERROR_KINDS,
        initfs::fuzz::REBUILD_KINDS,
        &["not-matched"],
    ]
    .concat();
    assert_eq!(fuzz_gate::loader_targets::INITFS_KINDS, expected);
}

/// `elf-load-plan`'s table names each refusal as `aspis_elf::Error::name`
/// does, and holds exactly its two extras and every error, so a renamed
/// kind can't drift from the crate's name for it.
#[test]
fn elf_kinds_are_the_crates() {
    use fuzz_gate::loader_targets::{ELF_KINDS, elf_kind};
    for e in aspis_elf::Error::ALL {
        assert_eq!(elf_kind(e), e.name(), "{e:?}");
    }
    let names = aspis_elf::Error::ALL.map(|e| e.name());
    let expected = [&["accepted", "not-placed"][..], &names].concat();
    assert_eq!(ELF_KINDS, expected);
}

/// `startup-block`'s table likewise, against
/// `aspis_startup_block::Error::name`.
#[test]
fn block_kinds_are_the_crates() {
    use fuzz_gate::loader_targets::{BLOCK_KINDS, block_kind};
    for e in aspis_startup_block::Error::ALL {
        assert_eq!(block_kind(e), e.name(), "{e:?}");
    }
    let names = aspis_startup_block::Error::ALL.map(|e| e.name());
    let extras = [
        "accepted",
        "unknown-record",
        "higher-minor",
        "id-present",
        "request-id-prefix",
        "ranges",
        "cpu-features",
        "namespace",
    ];
    let expected = [&extras[..], &names].concat();
    assert_eq!(BLOCK_KINDS, expected);
}

/// The `x509-` targets' tables hold only names aspis-x509 gives and their
/// accepted kinds; and together they name every refusal it has, but for
/// two that these structures can't have, so none is left without a target.
#[test]
fn x509_kinds_are_the_crates() {
    use aspis_x509::fuzz::{DECODE_KINDS, NAME_KINDS, PATH_KINDS, PROFILE_KINDS};
    use fuzz_gate::x509_targets::*;
    let own: BTreeSet<_> = [DECODE_KINDS, NAME_KINDS, PROFILE_KINDS]
        .concat()
        .into_iter()
        .collect();
    let mut seen = BTreeSet::new();
    for kinds in [CERTIFICATE_KINDS, REQUEST_KINDS, CRL_KINDS, BUNDLE_KINDS] {
        for kind in kinds {
            let accepted = ["accepted", "ca-name", "identity"].contains(kind);
            assert!(accepted ^ own.contains(kind), "{kind}");
            seen.insert(*kind);
        }
    }
    let missing: Vec<_> = own.difference(&seen).copied().collect();
    // A CA's name of generation 0 is no CA's name. Only a certificate has a
    // lifetime, which `x509-path` checks.
    assert_eq!(missing, ["name-generation", "profile-lifetime"]);
    assert!(PATH_KINDS.contains(&"leaf-lifetime"));
}

/// `public-cert`'s table is what an input was, the decoder's reasons, and
/// each other refusal of aspis-public-cert but one: every root that the
/// target has can be read.
#[test]
fn public_cert_kinds_are_the_crates() {
    use aspis_public_cert::testing::KINDS;
    let own = fuzz_gate::public_cert_targets::KINDS;
    assert_eq!(own[..3], ["octets", "description", "accepted"]);
    let (decode, rest): (Vec<&str>, Vec<&str>) = own[3..]
        .iter()
        .partition(|k| aspis_x509::fuzz::DECODE_KINDS[..10].contains(k));
    assert_eq!(decode.len(), 9);
    let all = KINDS.iter().copied().filter(|k| *k != "root");
    assert_eq!(rest, all.collect::<Vec<_>>());
}

/// The `call-` targets' tables are their accepted kinds and their
/// refusals, by `aspis_call::Error::name`; and together the three name
/// every refusal the crate has, so none is left without a target.
#[test]
fn call_kinds_are_the_crates() {
    use aspis_call::Error;
    use fuzz_gate::call_targets::*;
    let mut seen = BTreeSet::new();
    for (kinds, accepted, errors) in [
        (HEADER_KINDS, HEADER_ACCEPTED, &HEADER_ERRORS[..]),
        (PROTOCOL_KINDS, PROTOCOL_ACCEPTED, &PROTOCOL_ERRORS),
        (STREAM_KINDS, STREAM_ACCEPTED, &STREAM_ERRORS),
    ] {
        let names: Vec<_> = errors.iter().map(|e| e.name()).collect();
        assert_eq!(kinds, [accepted, &names].concat());
        seen.extend(names);
    }
    assert_eq!(seen, Error::ALL.iter().map(|e| e.name()).collect());
}

/// The store's and the partition table's tables name each refusal and
/// each error as the crates do, and hold exactly them and the outcomes. A
/// refusal of the log's position has a name of its own, since a log that
/// is accepted is `log`.
#[test]
fn store_and_gpt_kinds_are_the_crates() {
    use aspis_store::format::Refusal;
    use fuzz_gate::{gpt_targets::*, store_targets::*};
    fn table(
        kinds: &[&str],
        outcomes: usize,
        errors: impl IntoIterator<Item = (&'static str, &'static str)>,
    ) {
        let (ours, crates): (Vec<_>, Vec<_>) = errors.into_iter().unzip();
        assert_eq!(ours, crates);
        assert_eq!(kinds[outcomes..], ours);
    }
    table(
        FORMAT_KINDS,
        7,
        Refusal::ALL.iter().map(|r| match r {
            Refusal::Log => (refusal_kind(r), "log-position"),
            r => (refusal_kind(r), r.name()),
        }),
    );
    let errors = aspis_store::Error::ALL.iter();
    table(MOUNT_KINDS, 15, errors.map(|e| (store_kind(e), e.name())));
    let errors = aspis_gpt::Error::ALL.iter();
    table(GPT_KINDS, 2, errors.map(|e| (gpt_kind(e), e.name())));
}

/// So does `names-resolve`'s, after the five forms and the three ends.
#[test]
fn names_kinds_are_the_crates() {
    use fuzz_gate::names_target::{NAMES_KINDS, names_kind};
    let all = aspis_names::resolve::Error::ALL;
    assert_eq!(all.map(names_kind), all.map(|e| e.name()));
    assert_eq!(NAMES_KINDS[8..], all.map(names_kind));
}

/// The same for the `rpc-` targets and `aspis_rpc::Error::name`.
#[test]
fn rpc_kinds_are_the_crates() {
    use aspis_rpc::Error;
    use fuzz_gate::rpc_targets::*;
    let mut seen = BTreeSet::new();
    for (kinds, accepted, errors) in [
        (FRAME_KINDS, FRAME_ACCEPTED, &FRAME_ERRORS[..]),
        (TRANSLATE_KINDS, TRANSLATE_DONE, &TRANSLATE_ERRORS),
    ] {
        let names: Vec<_> = errors.iter().map(|e| e.name()).collect();
        assert_eq!(kinds, [accepted, &names].concat());
        seen.extend(names);
    }
    assert_eq!(seen, Error::ALL.iter().map(|e| e.name()).collect());
}
