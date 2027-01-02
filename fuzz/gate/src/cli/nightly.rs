// SPDX-FileCopyrightText: 2026-2027 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! `nightly`: every target for a fixed time on the merged, cached corpus
//! (ADR 0068, rule 8; docs/design/call-language.md, "Nightly" and "The
//! harness").
//!
//! It builds and replays, then runs each target in turn, and after each
//! run merges the target's corpus (`-merge=1` into a fresh directory,
//! which then replaces it), so the cache the nightly saves stays small.
//! It keeps going after a finding, and fails at the end, so one target's
//! finding doesn't cost the others their night. Then it reports
//! coverage and the run records.
//!
//! `--budget s` caps the fuzzing time of all the targets together: each
//! gets `--time` seconds or its share of the budget, whichever is less,
//! so a new target shortens the others' runs instead of pushing the job
//! past its time limit. `--shard i/n` runs every n-th target from the
//! i-th: the nightly job is a matrix of `fuzz_gate::NIGHTLY_SHARDS`
//! shards, since one job's share fell well under `--time` at 11 targets,
//! and two shards' at C17a's 28; C22's three rows took it to 43, and the
//! shards from 5 to 6, C20b's two to 45, C19's boot manifest to 46, C23's two
//! to 48, C21's to 49, and the shards to 7, C18's `call-reader` to 50, C28's
//! five to 55, C27's three to 58, and the shards to eight, C31's one to 59,
//! C25's one to 60, C75's two to 62, C29's four to 66, and the shards to
//! nine, C30a's one to 67, C75's `net-dhcp` to 68, C85's `crash-copy` to 69,
//! C34c's three to 72, C29's `rpc-peer` to 73, and the shards to ten, C75's
//! `net-settings` to 74, C26a's `policy-text` to 75, C74a's `log-ring` and
//! `log-kept` to 77, C36's `ca-request` to 78, C32's `authzen-request` to 79,
//! C33's `schema-text` to 80, and the shards went to eleven for the targets
//! of M6, C37's two first, to 82, C44's `raster-path` to 83, its
//! `svg-operations` to 84, C45a's `surface-batch` to 85, C86's `input-events`
//! to 86, and C46's `pad-content` to 87 and `words-line` to 88, and
//! the shards went to twelve for C48's `virtio-gpu-answers`, the 89th, and
//! C63's `sdcard-answers`, the 90th. C44's `font-file` is the 91st and its
//! `font-calls` the 92nd, 8 or 7 targets each.

use fuzz_gate::{Target, engine, harness};

use crate::{
    binary,
    cli::{
        campaign::{self, parse_opts},
        coverage,
    },
    fail, fuzz_build, replay_targets, root, shard_targets,
};

/// Merges a target's corpus ([`engine::Merge`]), and gives what of it
/// failed, for the nightly's last line.
fn merge(t: &Target) -> Vec<String> {
    let artifacts = fuzz_build().join("artifacts").join(t.name);
    let log = fuzz_build()
        .join("logs")
        .join(format!("{}-merge.log", t.name));
    let merged = engine::Merge {
        program: &binary(t.name),
        flags: &harness::libfuzzer_flags(t),
        cwd: &root(),
        corpus: &fuzz_build().join("corpus").join(t.name),
        fresh: &fuzz_build().join("corpus.new").join(t.name),
        artifacts: &artifacts,
        log: &log,
    }
    .run();
    let mut failed = Vec::new();
    for f in &merged.findings {
        eprintln!(
            "xtask fuzz: finding: merge {}: the corpus had an input that ends libFuzzer: {}",
            t.name,
            artifacts.join(f).display()
        );
    }
    if !merged.findings.is_empty() {
        failed.push(format!("{} (finding in the merge)", t.name));
    }
    match merged.inputs {
        Some((before, after)) => {
            eprintln!("xtask fuzz: merge {}: {before} inputs to {after}", t.name)
        }
        None => {
            eprintln!(
                "xtask fuzz: merge {}: failed; the corpus is kept as it was: {} (log {})",
                t.name,
                merged.why,
                log.display()
            );
            failed.push(format!("{} (merge)", t.name));
        }
    }
    failed
}

/// `nightly [--time s] [--budget s] [--jobs n] [--seed s] [--shard i/n]`.
pub fn nightly(args: &[String]) {
    const USAGE: &str = "usage: cargo xtask fuzz nightly [--time s] [--budget s] [--jobs n] [--seed s] [--shard i/n]";
    let mut spec = None;
    let mut budget = None;
    let mut rest = Vec::new();
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--shard" => spec = it.next().cloned(),
            "--budget" => {
                budget = Some(
                    it.next()
                        .and_then(|n| n.parse::<u32>().ok())
                        .unwrap_or_else(|| fail(USAGE)),
                )
            }
            _ => rest.push(a.clone()),
        }
    }
    let (mut opts, pos) = parse_opts(&rest, 600);
    if !pos.is_empty() {
        fail(USAGE);
    }
    let targets = shard_targets(spec.as_deref());
    if let Some(b) = budget {
        opts.time = harness::time_box(targets.len(), opts.time, b);
    }
    eprintln!(
        "xtask fuzz: nightly: {} for {} s each, {} worker{}, -seed={}",
        targets
            .iter()
            .map(|t| t.name)
            .collect::<Vec<_>>()
            .join(", "),
        opts.time,
        opts.jobs,
        if opts.jobs == 1 { "" } else { "s" },
        opts.seed
    );

    crate::build(&[]);
    let mut failed: Vec<String> = replay_targets(&targets, &[], 1)
        .into_iter()
        .map(|t| format!("{t} (replay)"))
        .collect();
    for t in &targets {
        if failed
            .iter()
            .any(|f| f.starts_with(&format!("{} ", t.name)))
        {
            continue;
        }
        if !campaign::run_target(t, &opts).passed {
            failed.push(format!("{} (finding)", t.name));
        }
        failed.extend(merge(t));
    }
    failed.extend(
        coverage::coverage_of(&targets)
            .into_iter()
            .map(|t| format!("{t} (coverage)")),
    );
    let names: Vec<String> = targets.iter().map(|t| t.name.to_string()).collect();
    campaign::report(&names);
    if !failed.is_empty() {
        fail(format!("nightly: {}", failed.join(", ")));
    }
    eprintln!("xtask fuzz: nightly: no finding");
}
