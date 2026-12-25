// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The target table agrees with the files: the bins, the target files,
//! the seed and regression directories, the embedded grammars, the
//! crates each target covers, and the product lock.

mod common;

use std::collections::{BTreeMap, BTreeSet};

use abnf::{Grammar, Kind, LoadOptions};
use common::{committed, root, tracked};
use fuzz_gate::{
    ORACLE_LIMITS, PROBES, TARGETS, crypto_repo, harness,
    idl_repo::{self, INTERFACES},
    idl_targets::{self, Class},
    repo,
};
use idl::{
    conformance::Judged,
    layout::Types,
    schema::{Schema, Top},
};
use idl_rt::rules::{Module, Op, Verdict};

#[test]
fn names_are_unique_and_plain() {
    let mut names = BTreeSet::new();
    for t in TARGETS {
        assert!(names.insert(t.name), "{} twice", t.name);
        assert!(
            harness::valid_name(t.name) && !t.name.contains('.'),
            "{}",
            t.name
        );
    }
    for p in PROBES {
        assert!(!names.contains(p), "{p} is a probe and a target");
    }
    // Its regressions' directory is the kernel-call fuzzer's.
    assert!(
        !names.contains(fuzz_gate::KERNEL_REGRESSIONS),
        "a target can't be named {}",
        fuzz_gate::KERNEL_REGRESSIONS
    );
}

#[test]
fn bins_files_and_table_agree() {
    let manifest = std::fs::read_to_string(root().join("fuzz/Cargo.toml")).unwrap();
    let mut bins = BTreeSet::new();
    let mut in_bin = false;
    for line in manifest.lines().map(str::trim) {
        if line.starts_with('[') {
            in_bin = line == "[[bin]]";
        } else if in_bin && let Some(v) = line.strip_prefix("name = ") {
            bins.insert(v.trim_matches('"').to_string());
        }
    }
    let files: BTreeSet<String> = tracked(&["fuzz/fuzz_targets"])
        .iter()
        .map(|p| {
            p.strip_prefix("fuzz/fuzz_targets/")
                .and_then(|f| f.strip_suffix(".rs"))
                .unwrap_or_else(|| panic!("{p} isn't a target file"))
                .to_string()
        })
        .collect();
    let table: BTreeSet<String> = TARGETS
        .iter()
        .map(|t| t.name)
        .chain(PROBES.iter().copied())
        .map(String::from)
        .collect();
    assert_eq!(bins, table, "fuzz/Cargo.toml's [[bin]]s and TARGETS");
    assert_eq!(files, table, "fuzz/fuzz_targets/ and TARGETS");
}

#[test]
fn committed_inputs_belong_to_targets() {
    for kind in ["seeds", "regressions"] {
        for p in tracked(&[&format!("fuzz/{kind}")]) {
            let rest = p.strip_prefix(&format!("fuzz/{kind}/")).unwrap();
            let (target, name) = rest
                .split_once('/')
                .unwrap_or_else(|| panic!("{p} isn't in a target's directory"));
            // The kernel-call fuzzer's programs, which its own command
            // reads, and refuses if this build wouldn't write them.
            let kernel = kind == "regressions" && target == fuzz_gate::KERNEL_REGRESSIONS;
            assert!(
                kernel || fuzz_gate::target(target).is_some(),
                "{p}: no target {target}"
            );
            assert!(
                harness::valid_name(name) && !name.contains('/'),
                "{p}: names are lowercase letters, digits, hyphens and dots"
            );
        }
    }
}

#[test]
fn every_seed_fits_max_len() {
    for t in TARGETS {
        for (name, bytes) in common::all_seeds(t) {
            assert!(
                bytes.len() <= t.max_len,
                "{}: {name} is {} octets, over max_len {}",
                t.name,
                bytes.len(),
                t.max_len
            );
        }
        for (name, _) in (t.seeds)() {
            assert!(harness::valid_name(&name), "{}: generated {name}", t.name);
        }
    }
}

#[test]
fn limits_are_sane() {
    for t in TARGETS {
        assert!(t.timeout_s >= 1, "{}", t.name);
        assert!(
            t.malloc_limit_mb >= 1 && t.malloc_limit_mb < t.rss_limit_mb,
            "{}",
            t.name
        );
        assert!(t.max_len >= 1024, "{}", t.name);
    }
}

#[test]
fn paths_exist_and_parsers_forbid_unsafe() {
    for t in TARGETS {
        for p in t.paths.iter().chain(t.extra_paths) {
            assert!(root().join(p).exists(), "{}: {p} doesn't exist", t.name);
            // A crate a target reaches parses input from across a trust
            // boundary (ADR 0068, rule 2). Only a crate's root counts, as
            // in `harness::coverage_dirs`: `crates/idl/tests/data/...`
            // is data.
            let crates = ["crates/", "std-programs/"];
            let name = crates.iter().find_map(|folder| p.strip_prefix(folder));
            if name.is_some_and(|c| !c.contains('/') && !c.contains('.')) {
                let lib = std::fs::read_to_string(root().join(p).join("src/lib.rs")).unwrap();
                assert!(
                    lib.lines().any(|l| l.trim() == "#![forbid(unsafe_code)]"),
                    "{p} doesn't forbid unsafe code"
                );
            }
        }
    }
}

#[test]
fn every_grammar_is_embedded() {
    let tracked: BTreeSet<String> = tracked(&["grammars/*.abnf", "crates/abnf/tests/data/*.abnf"])
        .into_iter()
        .collect();
    let embedded: BTreeSet<String> = repo::GRAMMARS.iter().map(|g| g.path.to_string()).collect();
    assert_eq!(embedded, tracked);
    for g in repo::GRAMMARS {
        assert_eq!(
            std::fs::read(root().join(g.path)).unwrap(),
            g.text,
            "{}",
            g.path
        );
        assert_eq!(
            std::fs::read(root().join(g.vectors_path)).unwrap(),
            g.vectors,
            "{}",
            g.vectors_path
        );
    }
}

#[test]
fn the_product_lock_holds_no_fuzz_engine() {
    let lock = std::fs::read_to_string(root().join("Cargo.lock")).unwrap();
    assert_eq!(harness::engine_crates_in(&lock), Vec::<&str>::new());
}

/// Each registry package of a `Cargo.lock`: its name and its versions.
fn registry_versions(lock: &str) -> BTreeMap<String, BTreeSet<String>> {
    let mut out: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for package in lock.split("[[package]]").skip(1) {
        let value = |key: &str| {
            package.lines().find_map(|l| {
                l.trim()
                    .strip_prefix(key)
                    .and_then(|v| v.strip_prefix(" = "))
                    .map(|v| v.trim_matches('"').to_string())
            })
        };
        if value("source").is_some_and(|s| s.starts_with("registry+")) {
            let (name, version) = (value("name").unwrap(), value("version").unwrap());
            out.entry(name).or_default().insert(version);
        }
    }
    out
}

/// Versions of crates the product lock also has that only the fuzz lock
/// may hold, each with the crate that needs it there. No `cargo update
/// --precise` can bring them to the product's, which semver counts as
/// incompatible. Cedar brings three, which the programs with `std` have too
/// (C26a), and the oracles the others, so no product crate is ever fuzzed
/// with a version that it doesn't ship with.
const FUZZ_ONLY_VERSIONS: &[(&str, &str)] = &[
    // cedar-policy-formatter's `pretty`.
    ("arrayvec", "0.5.2"),
    // The build script of `psm`, through cedar-policy-core's `stacker`.
    ("object", "0.39.1"),
    // cedar-policy's `miette`, for its messages. aspis-pad and aspis-words
    // have 0.2 (C46).
    ("unicode-width", "0.1.14"),
    // slh-dsa 0.2.0-rc.5, which certval's `pqc` feature brings, asks for
    // sha3 0.11. Only `x509-oracle` builds it.
    ("sha3", "0.11.0"),
    // smoltcp, `net-frame`'s oracle, asks for bitflags 1. Only it uses that.
    ("bitflags", "1.3.2"),
];

/// The fuzz workspace builds the product crates it fuzzes, so the
/// third-party crates both locks name must be the ones the product ships
/// (ADR 0068, rule 3): every version of a shared crate in `Cargo.lock`
/// is in `fuzz/Cargo.lock`, and the fuzz lock has no other version of it
/// unless [`FUZZ_ONLY_VERSIONS`] allows it. A crate of which the fuzz lock
/// has only such versions is shared in name alone: no product crate built
/// here uses it, or its product version would be in the lock too. A bump
/// in the product lock alone leaves the fuzz lock valid, so this fails
/// until `fuzz/Cargo.lock` follows.
#[test]
fn shared_registry_crates_keep_one_version_set() {
    let read = |p: &str| std::fs::read_to_string(root().join(p)).unwrap();
    let product = registry_versions(&read("Cargo.lock"));
    let fuzz = registry_versions(&read("fuzz/Cargo.lock"));
    let fuzz_only = |n: &str, v: &str| FUZZ_ONLY_VERSIONS.contains(&(n, v));
    let mut wrong = Vec::new();
    // An exception that nothing needs any more is taken out.
    for (n, v) in FUZZ_ONLY_VERSIONS {
        if !fuzz.get(*n).is_some_and(|theirs| theirs.contains(*v)) {
            wrong.push(format!("{n} {v}: an exception, not in fuzz/Cargo.lock"));
        }
    }
    for (name, versions) in &product {
        let Some(theirs) = fuzz.get(name) else {
            continue;
        };
        if theirs.iter().all(|v| fuzz_only(name, v)) {
            continue;
        }
        for v in versions.difference(theirs) {
            wrong.push(format!("{name} {v}: in Cargo.lock, not in fuzz/Cargo.lock"));
        }
        for v in theirs.difference(versions) {
            if !fuzz_only(name, v) {
                wrong.push(format!("{name} {v}: in fuzz/Cargo.lock only"));
            }
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
    // The parse found the crates the two share.
    assert!(product.contains_key("sha2") && fuzz.contains_key("sha2"));
}

/// The versions that only the programs with `std` have, of crates that the
/// product's lock file has too: `arrayvec` is `pretty`'s, in Cedar, and
/// `unicode-width` is `miette`'s, which Cedar's messages need.
const STD_ONLY_VERSIONS: &[(&str, &str)] = &[("arrayvec", "0.5.2"), ("unicode-width", "0.1.14")];

/// Whatever the policy decision point is linked with (C26a;
/// `std-programs/Cargo.lock`), the other two lock files have in the same
/// version, if they have it: the product's, but for [`STD_ONLY_VERSIONS`], and
/// the fuzz workspace's, whose Cedar is so the one that ships.
#[test]
fn the_programs_with_std_have_the_same_versions() {
    let read = |p: &str| registry_versions(&std::fs::read_to_string(root().join(p)).unwrap());
    let with_std = read("std-programs/Cargo.lock");
    let (product, fuzz) = (read("Cargo.lock"), read("fuzz/Cargo.lock"));
    assert_eq!(
        differing(&with_std, &product, STD_ONLY_VERSIONS),
        Vec::<String>::new()
    );
    assert_eq!(differing(&with_std, &fuzz, &[]), Vec::<String>::new());
    for (n, v) in STD_ONLY_VERSIONS {
        assert!(with_std[*n].contains(*v), "{n} {v}: an exception too many");
    }
    assert!(with_std.contains_key("cedar-policy") && fuzz.contains_key("cedar-policy"));

    // It sees a difference.
    let mut other = product.clone();
    other.insert("memchr".into(), ["0.0.1".to_string()].into());
    assert_eq!(differing(&with_std, &other, STD_ONLY_VERSIONS).len(), 1);
}

/// The crates of `a` with a version that `b` lacks, though it has the crate.
fn differing(
    a: &BTreeMap<String, BTreeSet<String>>,
    b: &BTreeMap<String, BTreeSet<String>>,
    exceptions: &[(&str, &str)],
) -> Vec<String> {
    let mut wrong = Vec::new();
    for (name, versions) in a {
        for v in versions {
            let excepted = exceptions.contains(&(name, v));
            if !excepted && b.get(name).is_some_and(|theirs| !theirs.contains(v)) {
                wrong.push(format!("{name} {v}"));
            }
        }
    }
    wrong
}

/// [`harness::ORACLE_CRATES`] is every Cedar and libcrux crate in the fuzz
/// lock, so the product-lock check catches any of them.
#[test]
fn oracle_crates_are_every_cedar_and_libcrux_crate() {
    let lock = std::fs::read_to_string(root().join("fuzz/Cargo.lock")).unwrap();
    let oracles: BTreeSet<String> = registry_versions(&lock)
        .into_keys()
        .filter(|n| n.starts_with("libcrux") || n.starts_with("cedar"))
        .collect();
    let listed: BTreeSet<String> = harness::ORACLE_CRATES
        .iter()
        .map(|c| c.to_string())
        .collect();
    assert_eq!(listed, oracles);
}

/// `crypto_repo::VECTOR_FILES` is every tracked JSON file of
/// aspis-crypto's vectors, byte for byte.
#[test]
fn every_crypto_vector_file_is_embedded() {
    let tracked: BTreeSet<String> = tracked(&["crates/crypto/tests/data"])
        .into_iter()
        .filter(|p| p.ends_with(".json"))
        .collect();
    let embedded: BTreeSet<String> = crypto_repo::VECTOR_FILES
        .iter()
        .map(|f| f.path.to_string())
        .collect();
    assert_eq!(embedded, tracked);
    for f in crypto_repo::VECTOR_FILES {
        assert_eq!(
            std::fs::read_to_string(root().join(f.path)).unwrap(),
            f.text,
            "{}",
            f.path
        );
    }
}

/// The tracked files under an interface root: the IDL files, and the wire
/// grammars and vectors (the text ones aren't embedded).
fn interface_files(root: &str) -> [BTreeSet<String>; 3] {
    let of = |ext: &str| -> BTreeSet<String> {
        tracked(&[&format!("{root}/*{ext}")])
            .into_iter()
            .filter(|p| p.ends_with(ext) && !p.contains(".text."))
            .collect()
    };
    [of(".idl"), of(".abnf"), of(".vectors")]
}

#[test]
fn every_interface_is_embedded() {
    let mut want: [BTreeSet<String>; 3] = Default::default();
    for r in ["interfaces", "crates/idl/tests/data/interfaces"] {
        for (w, got) in want.iter_mut().zip(interface_files(r)) {
            w.extend(got);
        }
    }
    let mut have: [BTreeSet<String>; 3] = Default::default();
    for i in INTERFACES {
        have[0].insert(i.path.to_string());
        assert_eq!(
            std::fs::read(root().join(i.path)).unwrap(),
            i.idl,
            "{}",
            i.path
        );
        for w in i.wire {
            have[1].insert(w.abnf_path.to_string());
            have[2].insert(w.vectors_path.to_string());
            assert_eq!(std::fs::read(root().join(w.abnf_path)).unwrap(), w.abnf);
            assert_eq!(
                std::fs::read(root().join(w.vectors_path)).unwrap(),
                w.vectors
            );
        }
    }
    // A shadowed fixture's files are left out, and its real interface,
    // the same path under `interfaces/`, must be embedded.
    for dir in idl_repo::SHADOWED {
        let real = dir.replace("crates/idl/tests/data/interfaces", "interfaces");
        assert!(
            INTERFACES
                .iter()
                .any(|i| i.path.starts_with(&format!("{real}/"))),
            "{dir} is shadowed, but {real} isn't embedded"
        );
        let prefix = format!("{dir}/");
        let mut gone = 0;
        for w in want.iter_mut() {
            let before = w.len();
            w.retain(|p| !p.starts_with(&prefix));
            gone += before - w.len();
        }
        assert!(gone > 0, "{dir} is shadowed but tracks no files");
    }
    assert_eq!(have, want, "idl_repo::INTERFACES and the tracked files");
    // Each interface's wire minors are its minors, or none for a
    // `[kernel]` interface.
    for i in idl_repo::LOADED.iter() {
        let n = i.repo.wire.len();
        assert!(
            n == 0 || n == usize::from(i.version()) + 1,
            "{}: {n} wire minors, version 1.{}",
            i.repo.path,
            i.version()
        );
        assert_eq!(
            n == 0,
            i.checked
                .unit()
                .file
                .interface
                .attrs
                .iter()
                .any(|a| a.name.name == "kernel"),
            "{}",
            i.repo.path
        );
    }
}

/// The embedded `[kernel]` conformance corpus is every tracked file of
/// its `ok/` and `bad/`, byte for byte, and each is one of
/// `idl-front-end`'s seeds.
#[test]
fn the_kernel_corpus_is_embedded() {
    let want: BTreeSet<String> = tracked(&[
        "crates/idl/tests/data/kernel/ok/*.idl",
        "crates/idl/tests/data/kernel/bad/*.idl",
    ])
    .into_iter()
    .collect();
    assert!(want.len() >= 40, "the corpus has {} files", want.len());
    let have: BTreeSet<String> = idl_repo::KERNEL_CORPUS
        .iter()
        .map(|c| c.path.to_string())
        .collect();
    assert_eq!(have, want, "idl_repo::KERNEL_CORPUS and the tracked files");
    for c in idl_repo::KERNEL_CORPUS {
        assert_eq!(
            std::fs::read(root().join(c.path)).unwrap(),
            c.idl,
            "{}",
            c.path
        );
    }
    let seeds = idl_targets::front_end_seeds();
    let corpus = idl_targets::kernel_corpus_seeds();
    assert_eq!(corpus.len(), idl_repo::KERNEL_CORPUS.len());
    for (name, bytes) in &corpus {
        assert!(harness::valid_name(name), "{name}");
        assert!(
            seeds.iter().any(|(n, b)| n == name && b == bytes),
            "{name} isn't a seed of idl-front-end"
        );
    }
}

#[test]
fn every_module_has_an_interface_and_a_frame() {
    let mut frames = BTreeSet::new();
    assert!(!idl_repo::MODULES.is_empty());
    for &m in idl_repo::MODULES.iter() {
        let i = idl_repo::interface_of(m)
            .unwrap_or_else(|| panic!("{}/{}: no embedded interface", m.name, m.major));
        assert!(m.minor <= i.version(), "{}/{}.{}", m.name, m.major, m.minor);
        let f = idl_repo::frame(m);
        assert!(f.len() <= idl_targets::FRAME_MAX, "{f}");
        assert!(frames.insert(f.clone()), "{f} twice");
        let mut input = f.clone().into_bytes();
        input.extend_from_slice(b"xyz");
        let (back, rest) = idl_targets::split_frame(&input).unwrap();
        assert!(std::ptr::eq(back, m), "{f} names another module");
        assert_eq!(rest, b"xyz");
        // Fewer than 256 rules, so the first octet reaches each.
        assert!(!m.rules.is_empty() && m.rules.len() < 256, "{f}");
    }
    assert!(idl_targets::split_frame(b"org.example.none/1.0\n...").is_none());
    assert!(idl_targets::split_frame(b"aspis.rpc/1.0").is_none());
}

/// What C07's entry passed to the module's `rule`, recorded by [`record`].
type Seen = Option<(String, u16, u8, Vec<u8>)>;

std::thread_local! {
    static SEEN: std::cell::RefCell<Seen> = const { std::cell::RefCell::new(None) };
}

/// A module's `rule` that records what it was asked to decode, and
/// refuses it, so `idl_rt::fuzz::decode` stops there.
fn record(rule: &str, minor: u16, caps: u8, input: &[u8], _: Op<'_, '_>) -> Verdict {
    SEEN.with(|s| *s.borrow_mut() = Some((rule.into(), minor, caps, input.to_vec())));
    Verdict::Malformed
}

/// Every ok vector a module reads, and every sample of a `[kernel]`
/// interface, framed as the seeds frame them: the rule, minor, count and
/// message that `idl_targets::pick` gives, and that C07's entry
/// (`idl_rt::fuzz::decode`, through a module that records them) passes
/// to the module, are the ones framed, and the module accepts them. A
/// drift between `pick` and idl-rt's own mapping would make the seeds
/// reach other rules than they name, and the gate's differential judge
/// other rules than C07's entry checks.
#[test]
fn decode_frames_pick_what_c07_picks() {
    let mut checked = 0;
    for &m in idl_repo::MODULES.iter() {
        let i = idl_repo::interface_of(m).unwrap();
        for minor in 0..=m.minor {
            let cases: Vec<(String, u8, Vec<u8>)> = match i.repo.wire.get(usize::from(minor)) {
                Some(w) => fuzz_gate::seeds::wire_vectors(w)
                    .into_iter()
                    .filter(|v| v.tag == abnf::vectors::Tag::Ok)
                    .map(|v| (v.rule, v.caps, v.octets))
                    .collect(),
                None => {
                    let s = Schema::new(&i.checked, minor);
                    idl::vectors::samples(&s, &idl::vectors::Budget::default())
                        .unwrap()
                        .into_iter()
                        .map(|x| (s.top_rule(x.top), x.caps, x.octets))
                        .collect()
                }
            };
            for (rule, caps, octets) in cases {
                let d = idl_targets::decode_input(m, &rule, minor, caps, &octets).unwrap();
                let (back, rest) = idl_targets::split_frame(&d).unwrap();
                let p = idl_targets::pick(back, rest).unwrap();
                assert_eq!(
                    (p.rule, p.minor, p.caps, p.msg),
                    (rule.as_str(), minor, caps, &octets[..])
                );
                let rec = Module {
                    rule: record,
                    ..*back
                };
                SEEN.with(|s| *s.borrow_mut() = None);
                idl_rt::fuzz::decode(&rec, rest);
                assert_eq!(
                    SEEN.with(|s| s.borrow_mut().take()),
                    Some((rule.clone(), minor, caps, octets.clone())),
                    "{}/{}.{}: C07's entry picks another rule, minor, count or message",
                    m.name,
                    m.major,
                    m.minor
                );
                let mut out = vec![0u8; octets.len() + 64];
                let v = (m.rule)(p.rule, p.minor, p.caps, p.msg, Op::Encode(&mut out));
                assert!(
                    matches!(v, Verdict::Ok { .. }),
                    "{}/{}.{} {rule}: {v:?}",
                    m.name,
                    m.major,
                    m.minor
                );
                checked += 1;
            }
        }
    }
    assert!(checked > 500, "{checked}");
}

/// Rules whose worst-case body doesn't fit idl-rt's 16 KiB cap with 1 KiB
/// to spare, so `idl-decode` can't reach their upper range. Three of the
/// interfaces are stored, and no message has one of their rules as its body:
///
/// - The boot manifest's (C19; `idl_targets::GRAMMAR_MAX`) the root server reads
///   from the initial image, whose digest covers it, and C19's
///   `boot-manifest` target is to read longer ones.
/// - The authorization tree's (C27) are the records with a policy's text of
///   up to 48 KiB, and the union of the records, at most 65,536 octets each,
///   and `tree-record` reads them at their full size.
/// - The realm ceremony's (C35) are its results, with up to 96 KiB of the
///   realm's public files as one string of octets. `aspis-ceremony`'s tests
///   read one at its full size.
///
/// The fourth's are messages: every request and answer of the policy decision
/// point's (C31), each one string of at most 65,536 octets. Past 16 KiB only
/// the string's length differs, and
/// [`the_longest_texts_of_the_pdp_are_judged`] judges both sides of that
/// bound.
///
/// The authorization service's (C30a) are its writers' requests and the
/// entries of its log. Their lists reach their bounds within 16 KiB, but
/// for a list of 256 removed items, and
/// [`the_longest_sets_are_judged`] judges both sides of every bound.
///
/// The log's (C74a) is the answer of `read`: 64 records, each with a text of
/// 1,024 octets. The log service itself ends every answer at 8 KiB. Each
/// bound alone is reached within 16 KiB, and
/// [`the_longest_answer_of_the_log_is_judged`] judges all of them together.
///
/// The certification authority's (C36) are its request, with two
/// certificates and an earlier key, and its answer, with certificates, a CRL
/// and proofs. [`the_longest_request_and_answer_of_the_ca_are_judged`] judges
/// both sides of every bound.
///
/// A node's own side of its realm (C36) answers with three certificates, and
/// what it stores, which no message has, holds up to five.
/// [`the_longest_credentials_of_a_node_are_judged`] judges both sides of every
/// bound.
///
/// The network server passes a node's first call on (C36): the three
/// certificates, the request and its answer, which it doesn't read.
/// [`the_longest_first_call_is_judged`] judges both sides of every bound.
///
/// The registry's row of a node (C36), which no message has either, holds two
/// certificates. [`the_longest_row_of_the_registry_is_judged`] judges both
/// sides of every bound.
///
/// The policy service's (C33) are the requests with a policy's, a template's
/// or a fragment's text of up to 48 KiB, and the same test judges them.
///
/// A surface's (C45a) is the request with a batch of 64 KiB, which
/// [`the_longest_batch_of_a_surface_is_judged`] judges.
const OUT_OF_REACH: &[&str] = &[
    "aspis.audit 1.0 t-change-set",
    "aspis.audit 1.0 r-change-set",
    "aspis.audit 1.0 t-removed",
    "aspis.audit 1.0 r-removed",
    "aspis.audit 1.0 t-new-key",
    "aspis.audit 1.0 r-new-key",
    "aspis.audit 1.0 t-what",
    "aspis.audit 1.0 r-what",
    "aspis.authz 1.0 submit request",
    "aspis.authz 1.0 found request",
    "aspis.authz 1.0 replace_key request",
    "aspis.authz 1.0 set_crl request",
    "aspis.boot.manifest 1.0 t-entry",
    "aspis.boot.manifest 1.0 t-manifest",
    "aspis.ca 1.0 enroll request",
    "aspis.ca 1.0 enroll reply",
    "aspis.ca 1.0 renew request",
    "aspis.ca 1.0 renew reply",
    "aspis.ca 1.0 t-request",
    "aspis.ca 1.0 r-request",
    "aspis.ca 1.0 t-answer",
    "aspis.ca 1.0 r-answer",
    "aspis.ceremony.record 1.0 t-results",
    "aspis.ceremony.record 1.0 r-results",
    "aspis.log 1.0 read reply",
    "aspis.identity 1.0 credentials reply",
    "aspis.identity 1.0 t-stored-certificate",
    "aspis.identity 1.0 t-stored",
    "aspis.identity 1.0 r-stored",
    "aspis.pdp 1.0 evaluate request",
    "aspis.pdp 1.0 evaluate reply",
    "aspis.pdp 1.0 evaluations request",
    "aspis.pdp 1.0 evaluations reply",
    "aspis.pdp 1.0 search_subject request",
    "aspis.pdp 1.0 search_subject reply",
    "aspis.pdp 1.0 search_action request",
    "aspis.pdp 1.0 search_action reply",
    "aspis.registry 1.0 t-stored-row",
    "aspis.registry 1.0 r-stored-row",
    "aspis.rpc.peers 1.0 first_chain reply",
    "aspis.rpc.peers 1.0 first_call request",
    "aspis.rpc.peers 1.0 first_call reply",
    "aspis.policy 1.0 check request",
    "aspis.policy 1.0 put_policy request",
    "aspis.policy 1.0 put_template request",
    "aspis.policy 1.0 put_fragment request",
    "aspis.policy 1.0 t-new-policy",
    "aspis.policy 1.0 t-new-template",
    "aspis.policy 1.0 t-fragment",
    "aspis.policy 1.0 t-change",
    "aspis.policy 1.0 r-new-policy",
    "aspis.policy 1.0 r-new-template",
    "aspis.policy 1.0 r-fragment",
    "aspis.policy 1.0 r-change",
    "aspis.surface 1.0 change request",
    "aspis.tree.record 1.0 t-template",
    "aspis.tree.record 1.0 r-template",
    "aspis.tree.record 1.0 t-static-policy",
    "aspis.tree.record 1.0 r-static-policy",
    "aspis.tree.record 1.0 t-schema-fragment",
    "aspis.tree.record 1.0 r-schema-fragment",
    "aspis.tree.record 1.0 t-entry",
    "aspis.tree.record 1.0 r-entry",
];

/// `aspis.pdp`'s requests and answers past what `idl-decode` reads: the
/// binding, the dynamic codec and the wire grammar all take a text of
/// 65,536 octets, and refuse one an octet longer, one that isn't UTF-8 at
/// its end, and one cut short. The targets' grammars take 64 KiB of input,
/// so this one is loaded with the oracles' limits, which are linear in the
/// input (`fuzz_gate::ORACLE_LIMITS`).
#[test]
fn the_longest_texts_of_the_pdp_are_judged() {
    const MAX: usize = 65_536;
    let i = idl_repo::LOADED
        .iter()
        .find(|i| i.repo.name == "aspis.pdp")
        .unwrap();
    let m = *idl_repo::MODULES
        .iter()
        .find(|m| m.name == "aspis.pdp")
        .unwrap();
    let s = Schema::new(&i.checked, 0);
    let grammar = Grammar::load(
        "v1.0",
        i.repo.wire[0].abnf,
        &mut repo::resolve,
        &LoadOptions {
            limits: ORACLE_LIMITS,
            kind: Kind::Strict,
        },
    )
    .unwrap();
    // A length, the text and an empty tail.
    let body = |text: &[u8]| {
        let mut out = (text.len() as u32).to_be_bytes().to_vec();
        out.extend(text);
        out.extend([0; 4]);
        out
    };
    let mut not_utf8 = vec![b'a'; MAX];
    not_utf8[MAX - 1] = 0xc3;
    let mut two_octets = vec![b'a'; MAX - 2];
    two_octets.extend("\u{e9}".as_bytes());
    let mut cut = body(&[b'a'; MAX]);
    cut.truncate(MAX - 1);
    let cases = [
        ("at the bound", body(&[b'a'; MAX]), true, Judged::Accepted),
        (
            "two octets last",
            body(&two_octets),
            false,
            Judged::Accepted,
        ),
        (
            "an octet over",
            body(&[b'a'; MAX + 1]),
            true,
            Judged::Refused,
        ),
        ("not UTF-8", body(&not_utf8), false, Judged::Refused),
        ("cut short", cut, false, Judged::Refused),
    ];
    let mut judged = 0;
    for top in s.tops() {
        if !matches!(top, Top::Request(_) | Top::Reply(_)) {
            continue;
        }
        let rule = s.top_rule(top);
        for (what, octets, judges, want) in &cases {
            // The eight bodies have one shape, so the grammar, which is slow
            // on a text this long, judges one method's at the bound.
            let g = (rule.starts_with("m-evaluate--") && *judges).then_some(&grammar);
            let j = idl_targets::differential_of(m, &s, g, &rule, 0, octets);
            assert_eq!(j, *want, "{rule}: {what}");
            judged += 1;
        }
    }
    assert_eq!(judged, 8 * cases.len());
}

/// The authorization service's longest requests and log entries, and the
/// policy service's longest changes, past what `idl-decode` reads: the binding and the dynamic codec take every list and
/// every run of octets at its bound, and refuse one more. The grammar judges
/// the certificate revocation list, the one that fits its limit.
#[test]
fn the_longest_sets_are_judged() {
    let run = |n: usize| [&(n as u32).to_be_bytes()[..], &vec![0x5a; n]].concat();
    let list = |n: usize, one: &[u8]| [&(n as u32).to_be_bytes()[..], &one.repeat(n)].concat();
    let arm = |n: u8, body: &[u8]| {
        let length = (body.len() as u32).to_be_bytes();
        [&[0, n][..], &length, body].concat()
    };
    // The longest change: a path, a length, and a hash.
    let put = arm(1, &[&[1; 37][..], &[1], &[2; 32]].concat());
    let changes = |n| list(n, &put);
    let leaf = arm(1, &[3; 65]);
    let files = |n| list(n, &[1, 0, 0, 0, 9]);
    // A tail with `next` and `actor`, by their tags.
    let tail = |next: u8| {
        let mut out = vec![0, 0, 0, 2, 0, next, 0, 0, 0, 8, 0, 0, 0, 0, 0, 0, 0, 7];
        out.extend([0, next + 1, 0, 0, 0, 32]);
        out.extend([4; 32]);
        out
    };
    let actor = [&[0, 0, 0, 1, 0, 6, 0, 0, 0, 32][..], &[4; 32]].concat();
    let none = vec![0; 4];
    // A tail with one hash.
    let hash = |tag: u8| [&[0, 0, 0, 1, 0, tag, 0, 0, 0, 32][..], &[5; 32]].concat();
    let fragment = [&[6; 32][..], &[0, 1, 0, 0], &run(49_152), &hash(5)].concat();
    // Each body is its parts, and each part with a bound has one past it.
    type Part = (Vec<u8>, Option<Vec<u8>>);
    let fixed = |octets: Vec<u8>| -> Part { (octets, None) };
    let runs = |n| -> Part { (run(n), Some(run(n + 1))) };
    let sets = || -> Part { (changes(64), Some(changes(65))) };
    // The first set of a realm, and so any set in the log.
    let first = || -> Part { (changes(96), Some(changes(97))) };
    let epoch = || fixed(vec![1; 8]);
    let policy = || vec![runs(255), runs(49_152), fixed(hash(3))];
    let actions = |n| list(n, &run(326));
    let template = || {
        let actions = (actions(32), Some(actions(33)));
        vec![runs(255), actions, runs(49_152), fixed(hash(4))]
    };
    let fragments = || vec![(list(8, &fragment), Some(list(9, &fragment)))];
    // A request has a tail of its own behind its one parameter.
    let alone = |mut parts: Vec<Part>| {
        parts.push(fixed(vec![0; 4]));
        parts
    };
    let bodies: Vec<(&str, &str, u8, Vec<Part>)> = vec![
        (
            "aspis.authz",
            "submit",
            0,
            vec![sets(), runs(131_072), fixed(tail(3))],
        ),
        (
            "aspis.authz",
            "found",
            0,
            vec![
                fixed(vec![6; 32]),
                first(),
                runs(65_536),
                (files(8), Some(files(9))),
                runs(98_304),
                fixed(actor),
            ],
        ),
        (
            "aspis.authz",
            "replace-key",
            0,
            vec![
                runs(10_240),
                runs(65_536),
                sets(),
                runs(65_536),
                fixed(tail(5)),
            ],
        ),
        (
            "aspis.authz",
            "set-crl",
            0,
            vec![runs(65_536), fixed(none.clone())],
        ),
        (
            "aspis.audit",
            "t-what",
            1,
            vec![epoch(), first(), runs(131_072), fixed(none.clone())],
        ),
        (
            "aspis.audit",
            "t-what",
            2,
            vec![
                (list(256, &leaf), Some(list(257, &leaf))),
                fixed(none.clone()),
            ],
        ),
        (
            "aspis.audit",
            "t-what",
            3,
            vec![
                fixed(vec![1; 8 + 4 + 32 + 8]),
                sets(),
                runs(131_072),
                fixed(none),
            ],
        ),
        ("aspis.policy", "put-policy", 0, alone(policy())),
        ("aspis.policy", "put-template", 0, alone(template())),
        ("aspis.policy", "put-fragment", 0, alone(fragments())),
        ("aspis.policy", "t-change", 1, policy()),
        ("aspis.policy", "t-change", 3, template()),
        ("aspis.policy", "t-change", 5, fragments()),
    ];
    let mut refused = 0;
    for (interface, name, in_arm, parts) in bodies {
        let named = |i: &&idl_repo::Interface| i.repo.name == interface;
        let i = idl_repo::LOADED.iter().find(named).unwrap();
        let mut modules = idl_repo::MODULES.iter();
        let m = *modules.find(|m| m.name == interface).unwrap();
        let s = Schema::new(&i.checked, 0);
        let rules: Vec<String> = s
            .tops()
            .into_iter()
            .filter(|t| !matches!(t, Top::Reply(_)))
            .map(|t| s.top_rule(t))
            .filter(|r| r == name || r.starts_with(&format!("m-{name}--")))
            .collect();
        let [rule] = &rules[..] else {
            panic!("{name}: {rules:?}")
        };
        let body = |past: Option<usize>| {
            let part = |(at, (good, over)): (usize, &Part)| match over {
                Some(over) if past == Some(at) => over.clone(),
                _ => good.clone(),
            };
            let body = parts
                .iter()
                .enumerate()
                .map(part)
                .collect::<Vec<_>>()
                .concat();
            if in_arm == 0 {
                body
            } else {
                arm(in_arm, &body)
            }
        };
        let good = body(None);
        let judge = |octets: &[u8]| {
            let grammar = (name == "set-crl").then(|| {
                let opts = LoadOptions {
                    limits: ORACLE_LIMITS,
                    kind: Kind::Strict,
                };
                Grammar::load("v1.0", i.repo.wire[0].abnf, &mut repo::resolve, &opts).unwrap()
            });
            idl_targets::differential_of(m, &s, grammar.as_ref(), rule, 0, octets)
        };
        assert_eq!(judge(&good), Judged::Accepted, "{name}, arm {in_arm}");
        assert_eq!(judge(&good[..good.len() - 1]), Judged::Refused, "{name}");
        for (at, (_, over)) in parts.iter().enumerate() {
            if over.is_some() {
                assert_eq!(judge(&body(Some(at))), Judged::Refused, "{name}, part {at}");
                refused += 1;
            }
        }
    }
    assert_eq!(refused, 2 + 4 + 4 + 1 + 2 + 1 + 2 + 2 * (2 + 3 + 1));
}

/// The log's `read` answers with its longest list of its longest records, past
/// what `idl-decode` reads: the binding and the dynamic codec take each bound
/// and refuse one more. The grammar judges those that are short.
#[test]
fn the_longest_answer_of_the_log_is_judged() {
    let named = |i: &&idl_repo::Interface| i.repo.name == "aspis.log";
    let i = idl_repo::LOADED.iter().find(named).unwrap();
    let mut modules = idl_repo::MODULES.iter();
    let m = *modules.find(|m| m.name == "aspis.log").unwrap();
    let s = Schema::new(&i.checked, 0);
    let replies = s.tops().into_iter().filter(|t| matches!(t, Top::Reply(_)));
    let mut rules = replies.map(|t| s.top_rule(t));
    let rule = rules.find(|r| r.starts_with("m-read--")).unwrap();
    let opts = LoadOptions {
        limits: ORACLE_LIMITS,
        kind: Kind::Strict,
    };
    let grammar = Grammar::load("v1.0", i.repo.wire[0].abnf, &mut repo::resolve, &opts).unwrap();
    let string = |n: usize| [&(n as u32).to_be_bytes()[..], &vec![b'a'; n]].concat();
    let none = [0; 4];
    let kept = |name: usize, text: usize| {
        let written = [&[0; 8][..], &[9, 0, 1], &string(text), &none].concat();
        let head = [&string(name)[..], &[0; 4 + 8 + 8 + 4 + 4]].concat();
        [&head[..], &written, &none].concat()
    };
    let answer = |count: usize, one: Vec<u8>| {
        let list = [&(count as u32).to_be_bytes()[..], &one.repeat(count)].concat();
        // The cursor, `more`, and an empty tail.
        [&list[..], &[0; 4 + 4 * 8], &[1], &none].concat()
    };
    for (count, name, text, judges, want) in [
        (0, 0, 0, true, Judged::Accepted),
        (64, 1, 1, true, Judged::Accepted),
        (65, 1, 1, true, Judged::Refused),
        (1, 32, 1_024, true, Judged::Accepted),
        (1, 33, 1_024, true, Judged::Refused),
        (1, 32, 1_025, true, Judged::Refused),
        (64, 32, 1_024, false, Judged::Accepted),
        (65, 32, 1_024, false, Judged::Refused),
        (64, 32, 1_025, false, Judged::Refused),
    ] {
        let octets = answer(count, kept(name, text));
        let grammar = judges.then_some(&grammar);
        let judged = idl_targets::differential_of(m, &s, grammar, &rule, 0, &octets);
        assert_eq!(judged, want, "{count} records, {name} and {text} octets");
    }
}

/// The longest request to the certification authority and its longest answer,
/// past what `idl-decode` reads: the binding and the dynamic codec take every
/// part at its bound, all of them at once, and refuse each that is an octet
/// or an item longer. The wire grammar judges the requests too. An answer is
/// longer than its limit.
#[test]
fn the_longest_request_and_answer_of_the_ca_are_judged() {
    let run = |n: usize| [&(n as u32).to_be_bytes()[..], &vec![0x5a; n]].concat();
    let list = |n: usize, one: &[u8]| [&(n as u32).to_be_bytes()[..], &one.repeat(n)].concat();
    // An address, whose port isn't checked here.
    let addresses = |n| list(n, &[3; 18]);
    // A tail with the field `earlier`, by its tag.
    let earlier = |statement, key, signature| {
        let body = [run(statement), run(key), run(signature)].concat();
        let length = (body.len() as u32).to_be_bytes();
        [&[0, 0, 0, 1, 0, 8][..], &length, &body].concat()
    };
    let proof = |record, proof| [&[1; 33][..], &[1], &run(record), &run(proof)].concat();
    let proofs = |n| list(n, &proof(3_072, 8_876));
    let none = vec![0; 4];
    // Each part, and what is past its bounds.
    type Part = (Vec<u8>, Vec<Vec<u8>>);
    let runs = |n| -> Part { (run(n), vec![run(n + 1)]) };
    let request: Vec<Part> = vec![
        runs(2_350),
        runs(7_168),
        runs(7_168),
        runs(3_693),
        (vec![0, 0, 0, 0, 0, 0, 0, 9, 1], vec![]),
        (addresses(4), vec![addresses(5)]),
        (
            earlier(319, 2_350, 3_693),
            vec![
                earlier(320, 2_350, 3_693),
                earlier(319, 2_351, 3_693),
                earlier(319, 2_350, 3_694),
            ],
        ),
    ];
    let one = |record, octets| list(1, &proof(record, octets));
    let answer: Vec<Part> = vec![
        runs(10_240),
        runs(10_240),
        runs(10_240),
        runs(10_240),
        runs(65_536),
        runs(3_898),
        (
            proofs(7),
            vec![proofs(8), one(3_073, 8_876), one(3_072, 8_877)],
        ),
        (none.clone(), vec![]),
    ];
    let i = idl_repo::LOADED
        .iter()
        .find(|i| i.repo.name == "aspis.ca")
        .unwrap();
    let mut modules = idl_repo::MODULES.iter();
    let m = *modules.find(|m| m.name == "aspis.ca").unwrap();
    let s = Schema::new(&i.checked, 0);
    let opts = LoadOptions {
        limits: ORACLE_LIMITS,
        kind: Kind::Strict,
    };
    let grammar = Grammar::load("v1.0", i.repo.wire[0].abnf, &mut repo::resolve, &opts).unwrap();
    let mut judged = [0; 2];
    for top in s.tops() {
        let rule = s.top_rule(top);
        // A method's body has an empty tail of its own.
        let (parts, end, is_request) = match (top, &rule[..]) {
            (Top::Request(_), _) => (&request, &none[..], true),
            (Top::Reply(_), _) => (&answer, &none[..], false),
            (_, "t-request" | "r-request") => (&request, &[][..], true),
            (_, "t-answer" | "r-answer") => (&answer, &[][..], false),
            _ => continue,
        };
        let g = is_request.then_some(&grammar);
        let judge = |octets: &[u8]| idl_targets::differential_of(m, &s, g, &rule, 0, octets);
        let body = |past: Option<(usize, &Vec<u8>)>| {
            let mut out = Vec::new();
            for (at, (good, _)) in parts.iter().enumerate() {
                out.extend(match past {
                    Some((n, over)) if n == at => over,
                    _ => good,
                });
            }
            out.extend(end);
            out
        };
        let good = body(None);
        let most = if is_request { 32 << 10 } else { 192 << 10 };
        assert!(good.len() <= most, "{rule}: {} octets", good.len());
        assert_eq!(judge(&good), Judged::Accepted, "{rule}");
        assert_eq!(judge(&good[..good.len() - 1]), Judged::Refused, "{rule}");
        for (at, (_, past)) in parts.iter().enumerate() {
            for over in past {
                let octets = body(Some((at, over)));
                assert_eq!(judge(&octets), Judged::Refused, "{rule}, part {at}");
                judged[usize::from(is_request)] += 1;
            }
        }
    }
    assert_eq!(judged, [4 * 9, 4 * 8], "answers and requests");
}

/// What `aspis.identity` shows of a node, and what a node stores, with every
/// certificate at its bound: the binding, the dynamic codec and the wire grammar take it, and
/// refuse each part that is an octet or an item longer.
#[test]
fn the_longest_credentials_of_a_node_are_judged() {
    let i = idl_repo::LOADED
        .iter()
        .find(|i| i.repo.name == "aspis.identity")
        .unwrap();
    let mut modules = idl_repo::MODULES.iter();
    let m = *modules.find(|m| m.name == "aspis.identity").unwrap();
    let s = Schema::new(&i.checked, 0);
    let opts = LoadOptions {
        limits: ORACLE_LIMITS,
        kind: Kind::Strict,
    };
    let grammar = Grammar::load("v1.0", i.repo.wire[0].abnf, &mut repo::resolve, &opts).unwrap();
    let run = |n: usize| [&(n as u32).to_be_bytes()[..], &vec![b'a'; n]].concat();
    let body = |domain, root, certificates: usize, certificate| {
        let chain = run(certificate).repeat(certificates);
        let mut out = [run(domain), vec![6; 32], run(root)].concat();
        out.extend((certificates as u32).to_be_bytes());
        out.extend([&chain[..], &[7; 32], &[0; 4]].concat());
        out
    };
    let present = |octets: Vec<u8>| [vec![1], octets].concat();
    // A certificate that is stored, with its CA's and a date.
    let kept = |certificate, ca| {
        let ca = present(run(ca));
        [vec![7; 32], vec![8; 32], run(certificate), ca, vec![0; 12]].concat()
    };
    let realm = |root, emergency| {
        let hash = present(vec![9; 32]);
        [
            vec![6; 32],
            run(root),
            1_u32.to_be_bytes().to_vec(),
            2_u64.to_be_bytes().to_vec(),
            hash.clone(),
            7_u64.to_be_bytes().to_vec(),
            hash.clone(),
            vec![0],
            600_u32.to_be_bytes().to_vec(),
            present(run(emergency)),
            hash,
        ]
        .concat()
    };
    let stored = |domain, addresses: usize, fields: [&[u8]; 4]| {
        let mut out = [vec![0, 1], vec![5; 16], vec![0], run(domain), vec![4; 32]].concat();
        out.extend([0, 0, 0, 1]);
        out.extend((addresses as u32).to_be_bytes());
        out.extend([3; 18].repeat(addresses));
        out.extend([0, 0, 0, 4]);
        for (tag, field) in (8..).zip(fields) {
            out.extend([0, tag]);
            out.extend((field.len() as u32).to_be_bytes());
            out.extend(field);
        }
        out
    };
    let (r, k) = (realm(10_240, 1_216), kept(10_240, 10_240));
    let ended = [5; 16];
    let over = [kept(10_241, 10_240), kept(10_240, 10_241)];
    // Each shape's longest body, and those past a bound.
    let shapes = [
        (
            "m-credentials--",
            body(249, 10_240, 2, 10_240),
            vec![
                body(250, 10_240, 2, 10_240),
                body(249, 10_241, 2, 10_240),
                body(249, 10_240, 3, 100),
                body(249, 10_240, 2, 10_241),
            ],
        ),
        ("stored-certificate", k.clone(), over.to_vec()),
        (
            "stored",
            stored(249, 4, [&r, &k, &k, &ended]),
            vec![
                stored(250, 4, [&r, &k, &k, &ended]),
                stored(249, 5, [&r, &k, &k, &ended]),
                stored(249, 4, [&realm(10_241, 1_216), &k, &k, &ended]),
                stored(249, 4, [&realm(10_240, 1_217), &k, &k, &ended]),
                stored(249, 4, [&r, &over[0], &k, &ended]),
                stored(249, 4, [&r, &k, &over[1], &ended]),
                stored(249, 4, [&r, &k, &k, &[5; 17]]),
            ],
        ),
    ];
    let mut judged = 0;
    for top in s.tops() {
        let rule = s.top_rule(top);
        let is_shape = |name: &str| match top {
            Top::Reply(_) => rule.starts_with(name),
            _ => rule == format!("t-{name}") || rule == format!("r-{name}"),
        };
        let Some((_, good, past)) = shapes.iter().find(|(name, ..)| is_shape(name)) else {
            continue;
        };
        let judge =
            |octets: &[u8]| idl_targets::differential_of(m, &s, Some(&grammar), &rule, 0, octets);
        assert_eq!(judge(good), Judged::Accepted, "{rule}");
        assert_eq!(judge(&good[..good.len() - 1]), Judged::Refused, "{rule}");
        for (n, octets) in past.iter().enumerate() {
            assert_eq!(judge(octets), Judged::Refused, "{rule}, {n}");
            judged += 1;
        }
    }
    assert_eq!(judged, 4 + 2 + 2 * 7);
}

/// A surface's longest batch, past what `idl-decode` reads: the binding, the
/// dynamic codec and the wire grammar take it, and refuse an octet more and
/// one cut short.
#[test]
fn the_longest_batch_of_a_surface_is_judged() {
    let i = idl_repo::LOADED
        .iter()
        .find(|i| i.repo.name == "aspis.surface")
        .unwrap();
    let mut modules = idl_repo::MODULES.iter();
    let m = *modules.find(|m| m.name == "aspis.surface").unwrap();
    let s = Schema::new(&i.checked, 0);
    let opts = LoadOptions {
        limits: ORACLE_LIMITS,
        kind: Kind::Strict,
    };
    let grammar = Grammar::load("v1.0", i.repo.wire[0].abnf, &mut repo::resolve, &opts).unwrap();
    // A number, the octets and an empty tail.
    let body = |n: u32| {
        let octets = vec![0x5a; n as usize];
        [&[7; 8][..], &n.to_be_bytes(), &octets, &[0; 4]].concat()
    };
    let mut cut = body(65_536);
    cut.pop();
    let mut tops = s.tops().into_iter();
    let request = tops
        .find(|t| matches!(t, Top::Request(_)) && s.top_rule(*t).starts_with("m-change--"))
        .unwrap();
    let rule = s.top_rule(request);
    let judge =
        |octets: &[u8]| idl_targets::differential_of(m, &s, Some(&grammar), &rule, 0, octets);
    assert_eq!(judge(&body(65_536)), Judged::Accepted);
    assert_eq!(judge(&body(65_537)), Judged::Refused);
    assert_eq!(judge(&cut), Judged::Refused);
}

/// The octets that a node's first call takes through its network server, past
/// what `idl-decode` reads. The wire grammar judges all but the answer.
#[test]
fn the_longest_first_call_is_judged() {
    let i = idl_repo::LOADED
        .iter()
        .find(|i| i.repo.name == "aspis.rpc.peers")
        .unwrap();
    let mut modules = idl_repo::MODULES.iter();
    let m = *modules.find(|m| m.name == "aspis.rpc.peers").unwrap();
    let s = Schema::new(&i.checked, 0);
    let opts = LoadOptions {
        limits: ORACLE_LIMITS,
        kind: Kind::Strict,
    };
    let grammar = Grammar::load("v1.0", i.repo.wire[0].abnf, &mut repo::resolve, &opts).unwrap();
    let run = |n: usize| [&(n as u32).to_be_bytes()[..], &vec![0x5a; n]].concat();
    let chain = |lengths: [usize; 3]| [&lengths.map(run).concat()[..], &[0; 4]].concat();
    let request = |n| [&run(n)[..], &[0; 4]].concat();
    let answer = |n| [&[1], &run(n)[..], &[0; 4]].concat();
    let most = 10_240;
    // Each body's longest, those past a bound, and whether the grammar sees
    // them.
    let shapes = [
        (
            "m-first-chain--",
            false,
            chain([most; 3]),
            vec![
                chain([most + 1, most, most]),
                chain([most, most + 1, most]),
                chain([most, most, most + 1]),
            ],
            true,
        ),
        (
            "m-first-call--",
            true,
            request(32_768),
            vec![request(32_769)],
            true,
        ),
        (
            "m-first-call--",
            false,
            answer(196_608),
            vec![answer(196_609)],
            false,
        ),
    ];
    let mut judged = 0;
    for top in s.tops() {
        let rule = s.top_rule(top);
        let is_request = matches!(top, Top::Request(_));
        let is_body = is_request || matches!(top, Top::Reply(_));
        let found = shapes
            .iter()
            .find(|(name, request, ..)| rule.starts_with(name) && *request == is_request);
        let Some((_, _, good, past, by_grammar)) = found.filter(|_| is_body) else {
            continue;
        };
        let grammar = by_grammar.then_some(&grammar);
        let judge = |octets: &[u8]| idl_targets::differential_of(m, &s, grammar, &rule, 0, octets);
        assert_eq!(judge(good), Judged::Accepted, "{rule}");
        assert_eq!(judge(&good[..good.len() - 1]), Judged::Refused, "{rule}");
        for octets in past {
            assert_eq!(judge(octets), Judged::Refused, "{rule}");
            judged += 1;
        }
    }
    assert_eq!(judged, 3 + 1 + 1);
}

/// What the registry stores of a node, with everything at its bound: the
/// binding, the dynamic codec and the wire grammar take it, and refuse each
/// part that is an octet or an item longer.
#[test]
fn the_longest_row_of_the_registry_is_judged() {
    let i = idl_repo::LOADED
        .iter()
        .find(|i| i.repo.name == "aspis.registry")
        .unwrap();
    let mut modules = idl_repo::MODULES.iter();
    let m = *modules.find(|m| m.name == "aspis.registry").unwrap();
    let s = Schema::new(&i.checked, 0);
    let opts = LoadOptions {
        limits: ORACLE_LIMITS,
        kind: Kind::Strict,
    };
    let grammar = Grammar::load("v1.0", i.repo.wire[0].abnf, &mut repo::resolve, &opts).unwrap();
    let run = |n: usize| [&(n as u32).to_be_bytes()[..], &vec![b'a'; n]].concat();
    let list = |n: usize, one: &[u8]| [&(n as u32).to_be_bytes()[..], &one.repeat(n)].concat();
    // A key that was pushed aside, with a date and an address.
    let key = [&[7; 32][..], &[0, 1], &[0; 12], &[0; 12], &[1], &[3; 18]].concat();
    let row = |genesis: [usize; 2], certificate: usize, keys: [usize; 2], addresses: usize| {
        let [keys, others] = keys.map(|n| list(n, &key));
        let mut out = [vec![0, 1], vec![5; 16], keys, others, vec![1]].concat();
        out.extend([0, 0, 0, 0, 0, 0, 0, 9, 0, 0, 0, 2, 0x0f]);
        out.extend(list(addresses, &[3; 18]));
        let former = [&[6; 16][..], &[1], &[0; 12]].concat();
        let tail = [
            (3, run(genesis[0])),
            (4, run(genesis[1])),
            (5, run(certificate)),
            (6, vec![1]),
            (7, vec![4; 32]),
            (11, vec![1]),
            (14, vec![0; 12]),
            (16, vec![0; 12]),
            (17, former),
        ];
        out.extend((tail.len() as u32).to_be_bytes());
        for (tag, field) in tail {
            out.extend([0, tag]);
            out.extend((field.len() as u32).to_be_bytes());
            out.extend(field);
        }
        out
    };
    let genesis = [2_350, 7_168];
    let good = row(genesis, 10_240, [6, 2], 4);
    assert!(good.len() <= 24 << 10, "{} octets", good.len());
    let past = [
        row([2_351, 7_168], 10_240, [6, 2], 4),
        row([2_350, 7_169], 10_240, [6, 2], 4),
        row(genesis, 10_241, [6, 2], 4),
        row(genesis, 10_240, [7, 2], 4),
        row(genesis, 10_240, [6, 3], 4),
        row(genesis, 10_240, [6, 2], 5),
        good[..good.len() - 1].to_vec(),
    ];
    let mut judged = 0;
    for rule in ["t-stored-row", "r-stored-row"] {
        let judge =
            |octets: &[u8]| idl_targets::differential_of(m, &s, Some(&grammar), rule, 0, octets);
        assert_eq!(judge(&good), Judged::Accepted, "{rule}");
        for octets in &past {
            assert_eq!(judge(octets), Judged::Refused, "{rule}");
            judged += 1;
        }
    }
    assert_eq!(judged, 2 * 7);
}

#[test]
fn every_body_fits_the_decode_limit() {
    let cap = idl_rt::fuzz::MAX_MESSAGE as u64;
    let mut largest = (0, String::new());
    for i in idl_repo::LOADED.iter() {
        for minor in 0..=i.version() {
            let c = i.checked.project(minor);
            let mut bodies: Vec<(String, u64)> = Vec::new();
            for ml in &c.layout.methods {
                bodies.push((format!("{} request", ml.name), ml.request.max));
                if let Some(r) = ml.reply {
                    bodies.push((format!("{} reply", ml.name), r.max));
                }
                if let Some(st) = ml.stream {
                    bodies.push((format!("{} item", ml.name), st.item_max));
                }
            }
            for e in &c.layout.errors {
                bodies.push((format!("error {}", e.code), e.detail.max));
            }
            let s = Schema::new(&i.checked, minor);
            let mut types = Types::new(&i.checked.model);
            for t in s.tops() {
                if let Top::Type(id, _) = t {
                    bodies.push((s.top_rule(t), types.named(id).max));
                }
            }
            for (what, max) in bodies {
                let name = format!("{} 1.{minor} {what}", i.repo.name);
                if max > largest.0 {
                    largest = (max, name.clone());
                }
                assert!(
                    max + 1024 <= cap || OUT_OF_REACH.contains(&name.as_str()),
                    "{name}: a worst case of {max} octets doesn't fit idl-decode's {cap}"
                );
            }
        }
    }
    eprintln!(
        "the largest worst case: {} octets, {}",
        largest.0, largest.1
    );
}

#[test]
fn bound_seeds_reach_both_sides() {
    let seeds = idl_targets::bound_seeds();
    for (name, d) in &seeds {
        let (m, rest) = idl_targets::split_frame(d).unwrap();
        let want = if name.ends_with("-bound") {
            "ok"
        } else {
            "malformed"
        };
        match idl_targets::classify(m, rest) {
            Class::Read(_, _, v) => {
                assert_eq!(idl_targets::decode_kinds(d), [want], "{name}: {v:?}")
            }
            _ => panic!("{name}: not read"),
        }
    }
    let names: BTreeSet<&str> = seeds.iter().map(|(n, _)| n.as_str()).collect();
    for want in [
        "aspis.catalog-1.1-m-register--req-proof-bound",
        "aspis.catalog-1.1-m-register--req-proof-over",
        "aspis.catalog-1.1-m-list--rep-entries-bound",
        "aspis.catalog-1.1-m-list--rep-entries-over",
    ] {
        assert!(names.contains(want), "no seed {want}: {names:?}");
    }
}

/// The regression of C07's canonical-form panic: a file of the source
/// limit whose canonical form is about twice as long is refused with
/// `Code::Limit`, and one whose form fits checks, with the form within
/// 16 KiB of the limit, so the seed stays the target's costliest.
#[test]
fn canonical_seeds_reach_both_sides() {
    let limit = idl::Limits::default().source;
    let seeds = idl_targets::front_end_seeds();
    let seed = |name: &str| {
        &seeds
            .iter()
            .find(|(n, _)| n == name)
            .unwrap_or_else(|| panic!("no seed {name}"))
            .1
    };
    let over = seed("canonical-over-source");
    assert_eq!(over.len(), limit);
    assert_eq!(idl_targets::front_end_kinds(over), ["limit"]);
    let at = seed("canonical-at-source");
    assert_eq!(at.len(), limit);
    assert_eq!(idl_targets::front_end_kinds(at), ["ok"]);
    let mut none = |_: &idl_rt::names::InterfaceRef<'_>| None;
    let c = idl::check(at, &mut none, &idl::Limits::default()).unwrap();
    let n = idl::generate::canonical(&c, 0).len();
    assert!(n <= limit && n > limit - 16384, "{n}");
}

/// `idl-generated` picks a top-level body at any reading minor; every
/// module has one at each, and the rule of each, so its early returns
/// never happen.
#[test]
fn every_module_has_tops_at_every_minor() {
    for &m in idl_repo::MODULES.iter() {
        let i = idl_repo::interface_of(m).unwrap();
        for minor in 0..=m.minor {
            let s = Schema::new(&i.checked, minor);
            let tops = s.tops();
            assert!(
                !tops.is_empty(),
                "{}/{}.{} at {minor}",
                m.name,
                m.major,
                m.minor
            );
            for t in tops {
                let rule = s.top_rule(t);
                assert!(
                    m.rules.contains(&rule.as_str()),
                    "{}/{}.{} at {minor}: no {rule}",
                    m.name,
                    m.major,
                    m.minor
                );
            }
        }
    }
}

#[test]
fn seed_names_are_valid_and_unique() {
    for t in TARGETS {
        let mut names = BTreeSet::new();
        for (name, _) in (t.seeds)() {
            assert!(harness::valid_name(&name), "{}: {name}", t.name);
            assert!(names.insert(name.clone()), "{}: {name} twice", t.name);
        }
    }
}

/// `idl-decode`'s hand-made seeds on `org.example.kinds` reach what they
/// were made for: the strict reader's too-new tags past 8, two values
/// too new in one message, and each `note` text embedded or written as a
/// string, which the wire takes either way.
#[test]
fn kinds_seeds_reach_their_verdicts() {
    let seeds = idl_targets::kinds_seeds();
    assert_eq!(
        seeds.len(),
        3 + idl_targets::NOTE_JSON.len() + 2,
        "{:?}",
        seeds.iter().map(|(n, _)| n).collect::<Vec<_>>()
    );
    for (name, d) in &seeds {
        let want = if name.contains("-too-new-") {
            "field-too-new"
        } else if name.ends_with("two-too-new") {
            "value-too-new"
        } else {
            "ok"
        };
        assert_eq!(idl_targets::decode_kinds(d), [want], "{name}");
        assert_ne!(
            idl_targets::decode_judged(d),
            Some(idl::conformance::Judged::Unjudged),
            "{name}"
        );
    }
}

/// The limit seeds added for the parser's per-list limits: the one at
/// each limit gets past the parser, and the one over is refused with
/// `Code::Limit` alone.
#[test]
fn list_limit_seeds_reach_both_sides() {
    let seeds = idl_targets::front_end_seeds();
    for what in ["imported-names", "errors", "items", "qualifiers"] {
        let seed = |side: &str| {
            let name = format!("limit-{what}-{side}");
            seeds
                .iter()
                .find(|(n, _)| *n == name)
                .unwrap_or_else(|| panic!("no seed {name}"))
                .1
                .clone()
        };
        let at = idl_targets::front_end_kinds(&seed("at"));
        assert!(
            !at.contains(&"limit") && !at.contains(&"syntax"),
            "{what}: {at:?}"
        );
        assert_eq!(
            idl_targets::front_end_kinds(&seed("over")),
            ["limit"],
            "{what}"
        );
    }
}

/// Every comment seed is refused at its trailing comment, so each reaches
/// the parser's error return after trivia at its place; the source they
/// are cut from checks.
#[test]
fn comment_cut_seeds_end_in_a_bad_comment() {
    let seeds = idl_targets::comment_cut_seeds();
    assert!(seeds.len() > 100, "{}", seeds.len());
    let limits = idl::Limits::default();
    for (name, d) in &seeds {
        let msg = match idl::parse::parse_rule(idl::parse::Rule::IdlFile, d, &limits) {
            Err(e) => e.message,
            Ok(_) => panic!("{name}: parses"),
        };
        assert!(msg.contains("comment"), "{name}: {msg}");
    }
    assert_eq!(
        idl_targets::front_end_kinds(idl_targets::CUT_SOURCE.as_bytes()),
        ["ok"]
    );
}

/// The checker's refusals that the coverage review of the `idl-` targets'
/// campaign found missing. Replay guards only the two stream files, which
/// panic in the oracle without their rule; the other two are files the
/// checker accepted, so their verdicts are pinned here. So is C17a's
/// `kernel-struct-fan-out`, a `[kernel]` file of structs that each hold
/// the next twice, which the checker accepts, and which replay holds to
/// the target's timeout: the checker once walked every path through it.
/// Every file under `fuzz/regressions/idl-front-end/` is listed, so a new
/// one needs a row.
#[test]
fn front_end_regressions_keep_their_verdicts() {
    let want = [
        ("kernel-struct-fan-out", ["ok"]),
        ("closed-enum-with-no-value", ["type"]),
        ("second-use-line-names-no-type", ["import"]),
        ("stream-after-newer-than-method", ["since"]),
        ("stream-item-newer-than-method", ["since"]),
    ];
    let files = committed("regressions", "idl-front-end");
    assert_eq!(
        files.len(),
        want.len(),
        "{:?}",
        files.iter().map(|(p, _)| p).collect::<Vec<_>>()
    );
    for (path, data) in &files {
        let name = path.rsplit('/').next().unwrap();
        let (_, kinds) = want
            .iter()
            .find(|(n, _)| *n == name)
            .unwrap_or_else(|| panic!("{path}: no verdict listed"));
        assert_eq!(idl_targets::front_end_kinds(data), kinds, "{path}");
    }
}

/// The fuzz build's RUSTFLAGS are xtask's `CRYPTO_SOFT_BACKENDS`, the
/// software backends aspis-crypto's known answers also run under, less
/// ChaCha20's: `aarch64-unknown-none` builds ChaCha20's NEON backend and
/// the others' software ones, so the `crypto-` targets fuzz what it
/// ships.
#[test]
fn fuzz_build_uses_the_shipped_backends() {
    let source = std::fs::read_to_string(root().join("xtask/src/main.rs")).unwrap();
    let start = source
        .find("const CRYPTO_SOFT_BACKENDS: &str = \"")
        .expect("xtask has CRYPTO_SOFT_BACKENDS");
    let body = &source[start..];
    let body = &body[body.find('"').unwrap() + 1..];
    let body = &body[..body.find("\";").expect("the literal's end")];
    // The literal's escapes: `\"`, and `\` before a line break, which
    // drops the break and the next line's indentation.
    let mut text = String::new();
    let mut chars = body.chars().peekable();
    while let Some(c) = chars.next() {
        match (c, chars.peek()) {
            ('\\', Some('"')) => {
                text.push('"');
                chars.next();
            }
            ('\\', Some('\n')) => {
                while chars.peek().is_some_and(|c| c.is_whitespace()) {
                    chars.next();
                }
            }
            _ => text.push(c),
        }
    }
    let cfgs = |s: &str| -> Vec<String> {
        let words: Vec<&str> = s.split_whitespace().collect();
        let (pairs, rest) = words.as_chunks::<2>();
        assert!(rest.is_empty(), "{s}");
        pairs
            .iter()
            .map(|[flag, cfg]| {
                assert_eq!(*flag, "--cfg", "{s}");
                cfg.to_string()
            })
            .collect()
    };
    let xtask = cfgs(&text);
    assert!(
        xtask.contains(&"chacha20_backend=\"soft\"".to_string()),
        "{xtask:?}"
    );
    let want: Vec<String> = xtask
        .into_iter()
        .filter(|c| !c.starts_with("chacha20_backend="))
        .collect();
    assert_eq!(cfgs(harness::CRYPTO_SHIPPED_BACKENDS), want);
}

/// A `[kernel]` interface has an `idl-kernel-` row exactly when its
/// generated word codec has arms (`fuzz::WORD_ARMS`): a declared struct,
/// enum or flags type, or a buffer-borne result;
/// `idl_targets::KERNEL_WORD_ARMS` names every `[kernel]` interface and no
/// other; and each row's target file runs its own interface's entry under
/// its own row's memory bound (`fuzz_gate::idl_targets::kernel`;
/// docs/design/call-language.md, "Trust-boundary parsers"). An interface
/// that gains its first arm or loses its last fails this until its row is
/// added or removed.
#[test]
fn kernel_rows_are_the_interfaces_with_word_arms() {
    let kernel: BTreeSet<String> = idl_repo::LOADED
        .iter()
        .filter(|i| {
            i.checked
                .unit()
                .file
                .interface
                .attrs
                .iter()
                .any(|a| a.name.name == "kernel")
        })
        .map(|i| {
            let name = i.repo.name;
            assert!(name.starts_with("aspis.kernel."), "{name}");
            assert_eq!(i.repo.major, 1, "{name}: KERNEL_WORD_ARMS reads v1");
            name.trim_start_matches("aspis.kernel.").to_string()
        })
        .collect();
    let listed: BTreeSet<String> = idl_targets::KERNEL_WORD_ARMS
        .iter()
        .map(|(o, _)| o.to_string())
        .collect();
    assert_eq!(
        listed, kernel,
        "idl_targets::KERNEL_WORD_ARMS and the [kernel] interfaces"
    );
    let want: BTreeSet<String> = idl_targets::KERNEL_WORD_ARMS
        .iter()
        .filter(|(_, arms)| !arms.is_empty())
        .map(|(o, _)| o.to_string())
        .collect();
    let have: BTreeSet<String> = TARGETS
        .iter()
        .filter_map(|t| t.name.strip_prefix("idl-kernel-"))
        .map(|o| o.replace('-', "_"))
        .collect();
    assert_eq!(
        have, want,
        "idl-kernel- rows and the [kernel] interfaces with word codec arms"
    );
    for o in &want {
        let name = format!("idl-kernel-{}", o.replace('_', "-"));
        let file = format!("fuzz/fuzz_targets/{name}.rs");
        let text = std::fs::read_to_string(root().join(&file)).unwrap();
        let run = format!("fuzz_gate::idl_targets::kernel::{o}::run(data)");
        let limit = format!(
            "fuzz_gate::IDL_KERNEL_{}.malloc_limit_mb",
            o.to_ascii_uppercase()
        );
        assert!(text.contains(&run), "{file}: no `{run}`");
        assert!(text.contains(&limit), "{file}: no `{limit}`");
    }
    // No target file is left of a row that went (iCloud's conflict
    // copies, whose names hold a space, aside).
    for e in std::fs::read_dir(root().join("fuzz/fuzz_targets")).unwrap() {
        let f = e.unwrap().file_name().to_string_lossy().into_owned();
        if f.contains(' ') {
            continue;
        }
        if let Some(o) = f
            .strip_prefix("idl-kernel-")
            .and_then(|f| f.strip_suffix(".rs"))
        {
            assert!(
                want.contains(&o.replace('-', "_")),
                "fuzz/fuzz_targets/{f}: no row"
            );
        }
    }
}

/// Each arm of each `idl-kernel-` row accepts its first seed, the value
/// all-zero words decode to, re-encoded, and holds it to its round trip
/// (`fuzz::words`, generated by idl's `kernel_fuzz`). Every arm has that
/// seed: one whose zero words don't decode, or whose encoding doesn't
/// fit, would get none, so the count is checked against the row's arms.
#[test]
fn every_word_codec_arm_accepts_its_seed() {
    for t in TARGETS.iter().filter(|t| t.name.starts_with("idl-kernel-")) {
        assert_eq!(t.kinds, fuzz_gate::idl_targets::WORDS_KINDS, "{}", t.name);
        let object = t.name["idl-kernel-".len()..].replace('-', "_");
        let (_, want) = idl_targets::KERNEL_WORD_ARMS
            .iter()
            .find(|(o, _)| *o == object)
            .unwrap_or_else(|| panic!("{}: not in KERNEL_WORD_ARMS", t.name));
        let mut arms = 0;
        for (name, data) in (t.seeds)() {
            if name == "short"
                || name.ends_with("-mid-word")
                || name.ends_with("-empty")
                || name.ends_with("-max")
            {
                continue;
            }
            arms += 1;
            assert_eq!((t.kinds_of)(&data), ["ok"], "{}: {name}", t.name);
        }
        assert!(arms > 0, "{}: no arm", t.name);
        assert_eq!(arms, want.len(), "{}: arms with a first seed", t.name);
    }
}

/// The `idl-kernel-` rows' dictionary holds each sequence, string and
/// bytes bound the `[kernel]` interfaces use, and one past it, read from
/// their IDL files (`fuzz_gate::dict::idl_kernel_bounds`).
#[test]
fn the_kernel_dictionary_holds_every_bound() {
    let bounds = fuzz_gate::dict::idl_kernel_bounds();
    // Endpoint's capability addresses, badges and receive slots, the log
    // record's tag, job's path, a message's data and the record's text.
    for b in [3, 16, 32, 960, 1024] {
        assert!(bounds.contains(&b), "{b} isn't among {bounds:?}");
    }
    let words = fuzz_gate::dict::idl_kernel_words();
    for b in bounds {
        for v in [b, b + 1] {
            assert!(words.contains(&v.to_le_bytes().to_vec()), "{v}");
        }
    }
}

/// Every line of `grammars/call-header.vectors` is a seed of a `call-`
/// or an `rpc-` target, or tests a rule that no decoder here reads: the
/// error key alone, which the kernel interfaces' bindings read.
#[test]
fn every_call_header_vector_is_a_seed() {
    use fuzz_gate::call_targets;
    let seeds: BTreeSet<String> = [
        call_targets::header_seeds(),
        call_targets::protocol_seeds(),
        call_targets::stream_seeds(),
        fuzz_gate::rpc_targets::frame_seeds(),
    ]
    .into_iter()
    .flatten()
    .map(|(name, _)| name)
    .collect();
    let mut without = BTreeSet::new();
    for (name, rule, _, _) in call_targets::vectors() {
        if !seeds.contains(&name) {
            without.insert(rule);
        }
    }
    let want = ["error-key"];
    assert_eq!(without, want.map(String::from).into());
}

/// `call-envelope` reads through the errors of every binding whose
/// interface has messages, each once, and `aspis.rpc`'s. `call-text` writes
/// every method of the interfaces it lists, in the IDL's order, and elides
/// every `[sensitive]` parameter of theirs.
#[test]
fn the_call_tables_are_the_bindings() {
    use fuzz_gate::call_core_targets::{METHODS, TABLES};
    use idl::ast::MemberKind;
    let name = |m: &idl_rt::rules::Module| (m.name, m.major, m.minor);
    let kernel = |m: &idl_rt::rules::Module| {
        let i = idl_repo::interface_of(m).unwrap();
        idl::schema::Schema::new(&i.checked, m.minor).is_kernel()
    };
    let have: BTreeSet<_> = TABLES.iter().map(|t| name(t.module)).collect();
    assert_eq!(have.len(), TABLES.len());
    // aspis.ceremony.record, aspis.crash.record, aspis.keys.record, aspis.log,
    // aspis.time.date and aspis.tree.record declare neither methods nor errors,
    // so no reply can name an error of theirs. Nor do aspis.boot.manifest (C19) and
    // aspis.directory.record (C23), which have rows all the same: an input
    // names its row by its place, so the rows stay.
    let has_messages = |m: &idl_rt::rules::Module| {
        let i = idl_repo::interface_of(m).unwrap();
        let mut members = i.checked.unit().members().iter();
        members.any(|m| matches!(m.kind, MemberKind::Method(_) | MemberKind::Error { .. }))
    };
    let kept = |m: &idl_rt::rules::Module| {
        ["aspis.boot.manifest", "aspis.directory.record"].contains(&m.name)
    };
    let want: BTreeSet<_> = idl_repo::MODULES
        .iter()
        .filter(|m| !kernel(m) && (has_messages(m) || kept(m)))
        .map(|m| name(m))
        .collect();
    assert_eq!(have, want);

    let mut of: Vec<_> = METHODS
        .iter()
        .map(|m| (m.module.name, m.module.major))
        .collect();
    of.dedup();
    for (interface, major) in of {
        let i = idl_repo::interface(interface, major).unwrap();
        let (mut want, mut hidden) = (Vec::new(), Vec::new());
        for m in i.checked.unit().members() {
            if let MemberKind::Method(m) = &m.kind {
                want.push(m.name.name.as_str());
                for p in &m.params {
                    if idl::ast::has_attr(&p.attrs, "sensitive") {
                        hidden.push((m.name.name.as_str(), p.name.name.as_str()));
                    }
                }
            }
        }
        let have: Vec<_> = METHODS
            .iter()
            .filter(|m| m.module.name == interface)
            .map(|m| m.name)
            .collect();
        assert_eq!(have, want, "{interface}");
        for (method, param) in hidden {
            let m = METHODS
                .iter()
                .find(|m| m.name == method && m.module.name == interface);
            assert!(m.unwrap().hidden.contains(&param), "{method}'s {param}");
        }
    }
}
