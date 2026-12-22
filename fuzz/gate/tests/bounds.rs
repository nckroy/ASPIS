// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The `idl-` and `crypto-` targets' limits, `abnf-generated`'s,
//! `abnf-vectors`' and `object-id-text`'s, C17b's three loader targets',
//! C18's framing and runtime targets' and C22's three, hold on their seeds ("The gate for each target", item 1; fuzz/README.md, "Passing the gate",
//! step 2). This test build (opt-level 1) is faster than the fuzz
//! build, which adds debug assertions, overflow checks and coverage
//! instrumentation: on `idl-front-end`'s costliest seed the fuzz binary
//! took about twice as long. So each time here is multiplied by
//! [`FUZZ_BUILD`] first, or by the factor measured on the target's
//! costliest seed where that is larger ([`fuzz_build`]). The README
//! sets a timeout so the slowest seed takes under a quarter of it on
//! the machine that measures; this test holds the slowest seed to half,
//! so a CI runner up to twice as slow still passes. The peak memory
//! stays under half the bound. It prints each target's slowest three
//! seeds and peak, as `fuzz measure` does. `fuzz replay` runs the same
//! seeds in the fuzz binary, under the timeout itself.
//!
//! `idl-front-end`'s costliest seed is `dense-minors`
//! (`idl_targets::dense_minors_file`): the largest file of its kind that
//! checks, at the most minors C07's entry visits, 19.
//!
//! The `crypto-` targets' costliest seeds are ML-DSA-65 and composite
//! verification in `crypto-decode` (twice inside the entry, and twice
//! for the target's determinism check), and composite signing on both
//! sides, with its own verification and the one-bit-flip check, in
//! `crypto-differential`. In the fuzz binary composite signing
//! (`composite-ctx-255-flip-rsa`) took about 78 ms against 27 ms here,
//! most of it RSA's, and composite verification about 2.4 ms against 0.9
//! ms: up to 2.9 times as long, under 8% of their 1 s timeouts. `fuzz
//! replay` runs them in the fuzz binary under the timeout itself. Both
//! builds run libcrux's portable code (the `LIBCRUX_DISABLE_SIMD`
//! variables in `.cargo/config.toml`). Part of the gap is the backends:
//! the fuzz build runs the ones `aarch64-unknown-none` builds
//! (`harness::CRYPTO_SHIPPED_BACKENDS`), software SHA-2, SHA-3, AES and
//! POLYVAL, while this build runs the host's. RSA has one backend, so its
//! gap is the fuzz build's own. `aspis-crypto` allocates, since its
//! `composite` feature turns `alloc` on: RSA's big integers, and ML-KEM's
//! and ML-DSA's larger state. Of the oracle's libcrux calls, RSA's and
//! HKDF's expand allocate, the second two buffers a call, of about the
//! output's and the info's length, at most about 12 KiB. The targets'
//! peaks are about 0.1 MiB.
//!
//! `abnf-vectors` checks each file twice within 1 M steps a check
//! (`VECTORS_LIMITS`). The test adds a file of long `kernel-args` lines,
//! whose steps are the costliest measured, which spends them all.
//!
//! `abnf-generated`'s costliest inputs are cases whose matches run out of
//! steps: each match keeps a budget of 250,000 steps, and every match of
//! a case takes its steps from one allowance of 1 M
//! (`SYNTHETIC_LIMITS.file_steps`). The test prints the most steps a seed
//! or regression took from the allowance, and checks that
//! `every-input-runs-out`, which took 7.6 M steps before the allowance
//! and over the 1 s timeout on CI's runner, spends all of it. That shows
//! its matches draw on the allowance. A match that didn't would take
//! steps the allowance doesn't count, so the time is the check that
//! bounds them: a case that spends the whole allowance took about 21 ms
//! here and 74 ms in the fuzz binary on a laptop, 3.5 times as long, and
//! the test holds it to half the timeout at that factor. The old 7.6 M
//! steps took 132 ms here, about 460 ms at that factor, just under half
//! the timeout on a laptop and over it on a runner as slow as CI's.
//!
//! It is its own test binary, with one test, so no other test's
//! allocations reach the peak it measures.

mod common;

use std::time::Instant;

use fuzz_gate::{SYNTHETIC_LIMITS, TARGETS, abnf_targets, idl_targets};

/// How many times longer the fuzz build takes than this test build:
/// measured about 2 on `idl-front-end`'s `dense-minors`.
const FUZZ_BUILD: f64 = 2.0;

/// [`FUZZ_BUILD`], or the factor measured on the target's costliest seed
/// where that is larger: on a laptop, 3.5 for `abnf-generated`'s
/// `every-input-runs-out`, 2.8 for `abnf-vectors`' long `kernel-args`
/// lines, 2.9 for `crypto-differential`'s composite signing (2.6 for
/// `crypto-decode`'s composite verification), 2.6 for
/// `initfs-parse`'s `max-entries` (64 to 66 ms here, 163 to 168 ms in
/// the fuzz binary; `grammar-max` took 40 ms and 84 to 89 ms), and 6.2
/// for `elf-load-plan`'s `most-relocations` (1.3 ms here, 8 ms there,
/// its 40,960 relocations read several times over), and 5 for
/// `store-mount`'s `max-len` (3 ms here, 15 ms there).
fn fuzz_build(target: &str) -> f64 {
    match target {
        "abnf-generated" => 3.5,
        "abnf-vectors" => 2.8,
        "initfs-parse" => 2.6,
        "elf-load-plan" => 6.2,
        "store-mount" => 5.0,
        t if t.starts_with("crypto-") => 2.9,
        _ => FUZZ_BUILD,
    }
}

/// A vector file of long `kernel-args` lines, whose steps are the
/// costliest measured: 12 lines of 12,002 octets, each about 1 M steps.
/// With 8 M steps a file, two checks of it took about 1.2 s here and
/// over the 2 s timeout in the fuzz binary. With `VECTORS_LIMITS`' 1 M
/// they took about 175 ms here and 0.5 s in the fuzz binary, 2.8 times as
/// long ([`fuzz_build`]).
fn kernel_args_lines() -> Vec<u8> {
    let mut f = b"# rule: kernel-args\n".to_vec();
    for _ in 0..12 {
        f.extend_from_slice(b"ok\tx=");
        f.extend_from_slice(&[b'1'; 12_000]);
        f.push(b'\n');
    }
    f
}

/// Counts allocations, so the peak can be measured.
#[global_allocator]
static ALLOC: fuzz_alloc::Bounded = fuzz_alloc::Bounded::unlimited();

#[test]
fn targets_stay_within_their_bounds() {
    common::on_big_stack(|| {
        let measured = |t: &&fuzz_gate::Target| {
            t.name.starts_with("idl-")
                || t.name.starts_with("crypto-")
                || t.name == "abnf-generated"
                || t.name == "abnf-vectors"
                || t.name == "object-id-text"
                || t.chunk == "C17b"
                || t.chunk == "C18"
                || t.chunk == "C22"
                || t.chunk == "C20b"
        };
        for t in TARGETS.iter().filter(measured) {
            let mut seeds = common::all_seeds(t);
            if t.name == "abnf-vectors" {
                seeds.push(("long kernel-args lines".into(), kernel_args_lines()));
            }
            // The first run loads the embedded interfaces and grammars,
            // once a process, as libFuzzer's first input does.
            (t.run)(&seeds[0].1);
            let mut times = Vec::new();
            let mut peak = 0usize;
            for (name, bytes) in &seeds {
                fuzz_alloc::reset_peak();
                let base = fuzz_alloc::live();
                let start = Instant::now();
                (t.run)(bytes);
                let secs = start.elapsed().as_secs_f64();
                peak = peak.max(fuzz_alloc::peak().saturating_sub(base));
                times.push((secs, name.as_str()));
            }
            times.sort_by(|a, b| b.0.total_cmp(&a.0));
            let slowest: Vec<String> = times
                .iter()
                .take(3)
                .map(|(s, n)| format!("{n} {:.1} ms", s * 1e3))
                .collect();
            eprintln!(
                "{}: {} seeds; slowest {}; peak {:.1} MiB",
                t.name,
                seeds.len(),
                slowest.join(", "),
                peak as f64 / f64::from(1u32 << 20)
            );
            assert!(
                times[0].0 * fuzz_build(t.name) < f64::from(t.timeout_s) / 2.0,
                "{}: {} took {:.0} ms, which in the fuzz build is over half the {} s timeout",
                t.name,
                times[0].1,
                times[0].0 * 1e3,
                t.timeout_s
            );
            assert!(
                peak < (t.malloc_limit_mb as usize) << 19,
                "{}: a peak of {peak} bytes, over half of {} MiB",
                t.name,
                t.malloc_limit_mb
            );
        }
        // The steps a generated case takes from its allowance. They can't
        // be more than it holds, so this only reports them; the time
        // above bounds the case.
        let generated = fuzz_gate::target("abnf-generated").unwrap();
        let allowance = SYNTHETIC_LIMITS.file_steps;
        let costliest = common::all_seeds(generated)
            .into_iter()
            .map(|(name, bytes)| (abnf_targets::generated_steps(&bytes), name))
            .max()
            .expect("abnf-generated has seeds");
        eprintln!(
            "abnf-generated: costliest case {} with {} of {allowance} steps",
            costliest.1, costliest.0
        );
        // The nightly's timeout spends it all, so its matches draw on the
        // allowance. If a change to the generator makes it a cheaper case,
        // it no longer tests the allowance.
        let (_, bytes) = common::committed("regressions", "abnf-generated")
            .into_iter()
            .find(|(p, _)| p.ends_with("/every-input-runs-out"))
            .expect("the regression is committed");
        assert_eq!(abnf_targets::generated_steps(&bytes), allowance);
        let file = idl_targets::dense_minors_file(idl_targets::DENSE_MINORS);
        assert_eq!(idl_targets::front_end_kinds(&file), ["ok"]);
        let limits = idl::Limits::default();
        let c = idl::check(&file, &mut |_: &_| None, &limits).unwrap();
        assert_eq!(idl::fuzz::minors(&c).len(), 19);
        // Each struct adds about 6 KiB to the canonical form, so three
        // more put it over the limit: the seed is near the largest file
        // of its kind that checks.
        let form = idl::generate::canonical(&c, c.unit().version.minor).len();
        assert!(
            form <= limits.source && form + (18 << 10) > limits.source,
            "{form}"
        );
    });
}
