// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The fuzzing gate's targets (ADR 0068; docs/design/call-language.md,
//! "The fuzzing gate" and "The harness").
//!
//! Everything that runs inside a fuzz target lives here, so plain
//! `cargo test` runs it too: the entry functions, each panicking only on a
//! broken property; the target table, [`TARGETS`]; and the generated
//! seeds. `cargo xtask test` replays every target's seeds and regressions
//! through the same entry functions without libFuzzer (ADR 0068, rule 7),
//! and the `fuzz-gate` binary is the harness `cargo xtask fuzz` runs.
//!
//! The crate is a member of the `fuzz/` workspace, not the product one,
//! so nothing about fuzzing enters the product lock file (ADR 0068,
//! rule 3): not the engine, and not libcrux, `crypto-differential`'s
//! oracle ([`crypto_oracle`]). It builds the parsers it wraps, ABNF's,
//! `kargs`, C07's, `aspis-crypto` (with its `quic` feature), C09's
//! `aspis-object-id`, C18's `aspis-call`, C22's `aspis-store` and `aspis-gpt`,
//! C19's `aspis-boot`, C23's `aspis-names`, C28's `aspis-x509`, C27's
//! `aspis-tree`, C25's `aspis-keys`, C75's `aspis-net`, C29's `aspis-rpc`,
//! C85's `aspis-crash-copy`, C34c's `aspis-public-cert` and `aspis-nts`,
//! C36's `aspis-registry` and `aspis-node-identity`, C37's `aspis-token`,
//! C44's `aspis-raster` and `aspis-svg`, C45a's `aspis-display-svg`, C86's
//! `aspis-input`, C46's `aspis-pad` and `aspis-words`, and C63's
//! `aspis-sdcard`, from their paths.
//! It is `std` and host-only; the parsers it tests stay `no_std` and
//! `#![forbid(unsafe_code)]` (rule 2), and so does this crate.

#![forbid(unsafe_code)]

/// A target's kinds table and the functions that name its outcomes, from
/// one list, so they can't drift apart: each function is a `match`
/// without a wildcard, so a new error variant fails to compile until it
/// has a name, and the name is then in the table, which `tests/kinds.rs`
/// asks some seed to reach.
///
/// ```text
/// kinds! {
///     pub const TABLE = ["extra", ...];      // names no function gives
///     fn name_of(x: &Type) { Pattern => "name", ... }   // or pub fn
///     ...
/// }
/// ```
macro_rules! kinds {
    (
        $(#[$cm:meta])* $cvis:vis const $table:ident = [$($extra:literal),* $(,)?];
        $(
            $(#[$fm:meta])* $fvis:vis fn $f:ident($arg:ident: $ty:ty) {
                $($pat:pat => $name:literal),+ $(,)?
            }
        )+
    ) => {
        $(#[$cm])* $cvis const $table: &[&str] = &[$($extra,)* $($($name,)+)+];
        $(
            $(#[$fm])* $fvis fn $f($arg: $ty) -> &'static str {
                match $arg {
                    $($pat => $name,)+
                }
            }
        )+
    };
}

pub mod abnf_targets;
pub mod authz_model;
pub mod authz_targets;
pub mod authzen_targets;
pub mod boot_programs;
pub mod boot_targets;
pub mod ca_model;
pub mod ca_targets;
pub mod call_client_target;
pub mod call_core_targets;
pub mod call_reader_target;
pub mod call_server_target;
pub mod call_targets;
pub mod crash_model;
pub mod crash_targets;
pub mod crypto_oracle;
pub mod crypto_repo;
pub mod crypto_targets;
pub mod device_targets;
pub mod dict;
pub mod engine;
pub mod entropy_targets;
pub mod font_calls_target;
pub mod font_target;
pub mod generate;
pub mod gpt_targets;
pub mod harness;
pub mod idl_repo;
pub mod idl_targets;
pub mod input_target;
pub mod kargs_targets;
pub mod key_model;
pub mod key_targets;
pub mod late_alarm;
pub mod loader_targets;
pub mod log_kept_model;
pub mod log_kept_target;
pub mod log_model;
pub mod log_target;
pub mod names_target;
pub mod net_settings_target;
pub mod net_targets;
pub mod nts_targets;
pub mod object_id_targets;
pub mod oracle;
pub mod pad_target;
pub mod policy_targets;
pub mod public_cert_targets;
pub mod quic_handshake_target;
pub mod quic_targets;
pub mod raster_target;
pub mod repo;
pub mod request_target;
pub mod rpc_peer_target;
pub mod rpc_targets;
pub mod schema_targets;
pub mod sdcard_target;
pub mod seeds;
pub mod store_targets;
pub mod stored_target;
pub mod surface_target;
pub mod svg_target;
pub mod token_check_target;
pub mod token_model;
pub mod token_read_target;
pub mod tree_model;
pub mod tree_targets;
pub mod verdict;
pub mod virtio_gpu_target;
pub mod words_target;
pub mod x509_targets;

use abnf::Limits;

/// The match budgets every target matches with: the defaults, with the
/// per-match steps, the per-file steps and the match memory cut, so the
/// slowest input stays under a quarter of its target's timeout and the
/// average one is fast enough for coverage to grow. A match gets 1 M
/// steps and a vector file 8 M: the longest repository vectors, whole
/// interface files in C07's `grammars/idl.vectors` of about 6.4 KiB,
/// take about 450,000 steps a match and 3 M for the file, and every
/// repository vector must be judged within these budgets
/// (`tests/linear.rs`). The repository's grammars are linear, at about
/// 12 ns a step uninstrumented, so only an input that needs the steps
/// takes them. But steps' costs differ by grammar. The quadratic matcher
/// fixtures' took about 117 ns each in the instrumented build (C71), and
/// they keep a smaller budget, [`SYNTHETIC_LIMITS`], as generated grammars
/// do. The costliest measured since are `kernel-args`', about 250 ns each
/// in the fuzz build on a laptop: `abnf-match`'s two matches of a 64 KiB
/// line take its 2 M steps in about 0.5 s, a quarter of its timeout. No
/// figure bounds every grammar: a step compares a literal with the input,
/// so a long literal makes a step costlier. So
/// `abnf-vectors`, which checks a file twice, checks with less,
/// [`VECTORS_LIMITS`], and the 8 M a file is `tests/linear.rs`'.
/// The load limits are the defaults, so the loader's
/// own limits are what is fuzzed; the defaults' match budgets stay
/// covered by `crates/abnf/tests/budgets.rs` (docs/design/call-language.md,
/// "The harness").
pub const FUZZ_LIMITS: Limits = Limits {
    grammar_octets: 1 << 20,
    rules: 16_384,
    nodes: 262_144,
    nesting: 64,
    uses_depth: 8,
    input_octets: 64 << 10,
    steps_base: 1_000_000,
    steps_per_octet: 10_000,
    steps_max: 1_000_000,
    file_steps: 8_000_000,
    memory: 16 << 20,
    depth: 768,
};

/// The budgets `abnf-vectors` checks a file with: [`FUZZ_LIMITS`] with
/// 1 M steps a file, every match together. The target checks each file
/// twice, to show the checker is deterministic, so one input takes at
/// most 2 M steps, about 0.5 s at `kernel-args`' cost, a quarter of the
/// 2 s timeout. With [`FUZZ_LIMITS`]' 8 M a file, a file of long
/// `kernel-args` lines took 1.4 to 1.75 s a check, so two checks ran over
/// the timeout. Every seed is still judged within 1 M: the costliest,
/// a single line of `grammars/idl.vectors`, takes about 760,000 steps,
/// and the costliest whole file, `grammars/names.vectors`, about 130,000.
/// [`FUZZ_LIMITS`] keeps 8 M a file for `tests/linear.rs`, which judges
/// every repository file whole.
pub const VECTORS_LIMITS: Limits = Limits {
    file_steps: 1_000_000,
    ..FUZZ_LIMITS
};

/// The match budgets for grammars that aren't the repository's:
/// `abnf-match`'s budget fixtures and `abnf-generated`'s and the
/// differential's generated grammars. They are [`FUZZ_LIMITS`] with
/// 250,000 steps a match and 1 M a file. A fixture's steps are costly
/// (about 117 ns each instrumented), and a valid generated grammar can
/// make a match exponential, so these grammars don't take the larger
/// step budget that long repository vectors need.
/// `abnf-generated` makes up to 38 matches a case (6 shortest derivations,
/// and 16 inputs matched twice), so every match of a case takes its steps
/// from one allowance of `file_steps`, as a vector file's do: a case
/// takes at most 1 M steps in all, however many of its matches run out.
/// The costliest case measured, of 1,163 seeds, regressions and corpus
/// inputs, spent it all in about 74 ms in the fuzz binary on a laptop.
/// At the fixtures' 117 ns a step it would take 117 ms, and at
/// `kernel-args`' 250 ns, the costliest measured, 250 ms: at most a
/// quarter of the 1 s timeout. Those grammars' literals are short, and a
/// generated grammar's are at most 3 octets, against inputs of at most
/// 64, so their steps compare little. Without the allowance a case could
/// take 9.5 M, and the nightly found one of 7.6 M, which ran over the
/// timeout on CI's runner. The allowance costs checks in costly cases:
/// over the same inputs, 14 of 6,867 context-free verdicts (3 cases) and
/// 77 of 6,856 comparisons of a constrained verdict with a context-free
/// one (13 cases), the target's only check of the constrained matcher.
/// An allowance of 2 M would cost 6 comparisons (3 cases), at about
/// 150 ms a case at the costliest generated case's 74 ns a step.
/// `abnf-match` makes at most four matches an input, and
/// the differential, outside the fuzzer, one, so the per-match budget
/// bounds them.
pub const SYNTHETIC_LIMITS: Limits = Limits {
    steps_max: 250_000,
    file_steps: 1_000_000,
    ..FUZZ_LIMITS
};

/// The match budgets of the generated wire grammars, which `idl-decode`
/// and `idl-generated` match with: [`FUZZ_LIMITS`] with 8 M steps a
/// match. A wire grammar's repetitions stop at the declared bounds, so
/// its work is linear, but a message of 16 KiB, `idl-decode`'s longest,
/// can take more than [`FUZZ_LIMITS`]' 1 M: the fixtures' structs with
/// an open tail, padded to 16 KiB, took 3.1 M, about 190 steps an octet.
/// So every input the targets take gets a verdict, with about 2.5 times
/// room, and an input they can't judge is a finding, as for the
/// agreement oracles below (`tests/linear.rs`).
pub const WIRE_LIMITS: Limits = Limits {
    steps_max: 8_000_000,
    ..FUZZ_LIMITS
};

/// The longest input the agreement oracles judge ("The gate for each
/// target", item 3): the matcher's default input limit, which every
/// vector is held to, plus 1 KiB. Every input up to it gets a verdict;
/// a longer one isn't compared with the grammar. Only `abnf-constraint`
/// and `idl-front-end` take longer inputs (1 MiB, the grammar loader's
/// and the IDL front end's limits): judging a 1 MiB constraint line takes
/// the reference matcher about 2 s and 320 MiB, over the target's bounds,
/// so `tests/linear.rs` judges such inputs outside the fuzzer.
pub const AGREEMENT_MAX: usize = 64 * KIB + KIB;

/// The budgets the agreement oracles judge with: [`FUZZ_LIMITS`], with
/// room for inputs up to [`AGREEMENT_MAX`] and a step budget linear in
/// the input with no cap, so the reference matcher gives a verdict on
/// every input it is asked about. `tests/linear.rs` shows that
/// `kernel-args`, `constraint`, `names` and `idl` judge inputs of that
/// length within them and within the targets' time and memory bounds; an
/// input they can't judge is a finding, since the grammars are linear
/// (item 6). The one exception is a long run of name octets, on which
/// the constrained match of a label or member name is quadratic
/// ([`oracle::names_grammar_accepts`]).
pub const ORACLE_LIMITS: Limits = Limits {
    input_octets: AGREEMENT_MAX,
    steps_base: 100_000,
    steps_per_octet: 1_000,
    steps_max: u64::MAX,
    memory: 64 << 20,
    ..FUZZ_LIMITS
};

/// The directory of the kernel-call fuzzer's committed regressions,
/// `fuzz/regressions/kernel/` (C71; ADR 0068, rule 13). It is no target of
/// this harness's: each file is a program of `aspis-kfuzz`'s, which
/// `cargo xtask fuzz kernel regressions` boots, and `cargo xtask test`
/// with it. It has no seeds.
pub const KERNEL_REGRESSIONS: &str = "kernel";

/// One fuzz target: a `fuzz/fuzz_targets/<name>.rs` file and its `[[bin]]`
/// in `fuzz/Cargo.toml`, its committed `fuzz/seeds/<name>/` and
/// `fuzz/regressions/<name>/`, and what the harness needs to run it.
pub struct Target {
    /// The target's name: its bin, and its seeds and regressions
    /// directories.
    pub name: &'static str,
    /// The chunks that own the parser (docs/design/build-plan.md).
    pub chunk: &'static str,
    /// The record that makes it a target.
    pub adr: &'static str,
    /// The files and directories whose change selects it for per-change
    /// fuzzing, besides fuzz/ itself (and `crates/abnf`, the reference
    /// matcher, for a target with a `grammar`). Its coverage is reported
    /// on the `crates/<name>` among them.
    pub paths: &'static [&'static str],
    /// Paths whose change also selects the target for per-change fuzzing,
    /// but whose `src/` isn't counted in its coverage: the reference
    /// matcher its oracle uses, crates whose code is generated into
    /// `OUT_DIR` (so `src/` holds only an `include!`; `coverage` counts the
    /// generated files instead, `cli/generated.rs`), tools that regenerate
    /// committed files, and ASPIS crates the entry calls that have targets
    /// of their own, such as `aspis-crypto`'s SHA3-256 for the IDL front
    /// end.
    pub extra_paths: &'static [&'static str],
    /// libFuzzer's `-max_len`: the format's limit plus 1 KiB, or 1 MiB for
    /// a format without one ("The gate for each target", item 1).
    pub max_len: usize,
    /// libFuzzer's `-timeout`, in seconds.
    pub timeout_s: u32,
    /// libFuzzer's `-rss_limit_mb`, a backstop only.
    pub rss_limit_mb: u32,
    /// The memory bound, in MiB, which [`fuzz_alloc::Bounded`] enforces.
    pub malloc_limit_mb: u32,
    /// The grammar and rule the parser must agree with, if it has one.
    pub grammar: Option<(&'static str, &'static str)>,
    /// The entry function: it panics only on a broken property.
    pub run: fn(&[u8]),
    /// Every error kind the parser has, and its other outcomes.
    pub kinds: &'static [&'static str],
    /// The kinds an input reaches.
    pub kinds_of: fn(&[u8]) -> Vec<&'static str>,
    /// The generated seeds: vector lines and limit inputs, named.
    pub seeds: fn() -> Vec<(String, Vec<u8>)>,
    /// The dictionary's entries ([`dict`]).
    pub dict: fn() -> Vec<Vec<u8>>,
}

/// The gate's defaults ("The gate for each target", item 1).
const TIMEOUT_S: u32 = 1;
const RSS_LIMIT_MB: u32 = 512;
const MALLOC_LIMIT_MB: u32 = 64;
const MIB: usize = 1 << 20;
const KIB: usize = 1 << 10;

/// The ABNF toolchain's parsers (C06): the text parser and loader.
pub const ABNF_GRAMMAR: Target = Target {
    name: "abnf-grammar",
    chunk: "C06",
    adr: "0062, rule 8; 0027, rule 2",
    paths: &["crates/abnf", "grammars"],
    extra_paths: &[],
    // The loader's limit is 1 MiB of grammar text.
    max_len: MIB + KIB,
    // Three loads of a grammar at the loader's limits, and up to 40
    // matches of 100,000 steps each and 500,000 in all
    // (`abnf_targets::MATCH_STEPS`): the slowest seed took 307 ms in C71.
    timeout_s: 2,
    // libFuzzer holds its corpus in memory, and with inputs of up to
    // 1 MiB the process's peak RSS passed 512 MB within a minute in C71
    // (the corpus, and pages the system allocator keeps after loads of
    // 50 MiB): 2048 MB leaves room. The bound that counts is the next one.
    rss_limit_mb: 2048,
    // Auto and Strict loads are held at once, to compare them: 51 MiB at
    // the loader's node limit, measured in C71.
    malloc_limit_mb: 128,
    grammar: None,
    run: abnf_targets::grammar,
    kinds: abnf_targets::GRAMMAR_KINDS,
    kinds_of: abnf_targets::grammar_kinds,
    seeds: abnf_targets::grammar_seeds,
    dict: dict::grammar,
};

/// The matcher, context-free and with constraints (C06).
pub const ABNF_MATCH: Target = Target {
    name: "abnf-match",
    chunk: "C06",
    adr: "0062, rule 8; 0027, rule 2",
    paths: &["crates/abnf", "grammars"],
    extra_paths: &[],
    // One input of at most 64 KiB, after a frame of at most 64 octets.
    max_len: 64 * KIB + KIB + 64,
    // Up to four matches, of 250,000 steps on a fixture
    // (SYNTHETIC_LIMITS) and 1 M on a repository grammar (FUZZ_LIMITS).
    // With 1 M steps on the quadratic `fixture-steps`, the slowest seed
    // took 464 ms in C71; 2 s leaves room for corpus inputs near 64 KiB.
    timeout_s: 2,
    rss_limit_mb: RSS_LIMIT_MB,
    malloc_limit_mb: MALLOC_LIMIT_MB,
    grammar: None,
    run: abnf_targets::match_framed,
    kinds: abnf_targets::MATCH_KINDS,
    kinds_of: abnf_targets::match_kinds,
    seeds: abnf_targets::match_seeds,
    dict: dict::matcher,
};

/// The vector-file reader and checker (C06).
pub const ABNF_VECTORS: Target = Target {
    name: "abnf-vectors",
    chunk: "C06",
    adr: "0013, rule 6; 0062, rule 8",
    paths: &["crates/abnf", "grammars"],
    extra_paths: &[],
    // No format limit.
    max_len: MIB,
    // Two checks of up to 1 M steps each (VECTORS_LIMITS). A file of long
    // `kernel-args` lines, whose steps are the costliest measured, spends
    // them in 0.4 to 0.5 s in the fuzz build on a laptop, a quarter of
    // 2 s, as `abnf-match`'s two matches of a 64 KiB `kernel-args` line
    // do; with FUZZ_LIMITS' 8 M a file it ran over 2 s. The slowest seed
    // took 279 ms in C71 (`kernel-args-vectors`, with its 4096-octet
    // lines).
    timeout_s: 2,
    rss_limit_mb: RSS_LIMIT_MB,
    malloc_limit_mb: MALLOC_LIMIT_MB,
    grammar: None,
    run: abnf_targets::vectors,
    kinds: abnf_targets::VECTORS_KINDS,
    kinds_of: abnf_targets::vectors_kinds,
    seeds: abnf_targets::vectors_seeds,
    dict: dict::vectors,
};

/// The constraint vocabulary's reader (C06).
pub const ABNF_CONSTRAINT: Target = Target {
    name: "abnf-constraint",
    chunk: "C06",
    adr: "0062, rules 7 and 8",
    paths: &[
        "crates/abnf",
        "grammars/constraint.abnf",
        "grammars/constraint.vectors",
    ],
    extra_paths: &[],
    // No format limit.
    max_len: MIB,
    timeout_s: TIMEOUT_S,
    rss_limit_mb: RSS_LIMIT_MB,
    malloc_limit_mb: MALLOC_LIMIT_MB,
    grammar: Some(("constraint", "constraint")),
    run: abnf_targets::constraint,
    kinds: abnf_targets::CONSTRAINT_KINDS,
    kinds_of: abnf_targets::constraint_kinds,
    seeds: abnf_targets::constraint_seeds,
    dict: dict::constraint,
};

/// The loader and matcher on valid grammars from [`generate`] (C06).
pub const ABNF_GENERATED: Target = Target {
    name: "abnf-generated",
    chunk: "C06",
    adr: "0062, rule 8; 0068, rule 6",
    paths: &["crates/abnf"],
    extra_paths: &[],
    // The generator reads a few hundred octets at most; the rest is
    // ignored.
    max_len: 16 * KIB,
    // A case's matches take at most 1 M steps in all (SYNTHETIC_LIMITS):
    // a case that spent them took about 74 ms in the fuzz build.
    timeout_s: TIMEOUT_S,
    rss_limit_mb: RSS_LIMIT_MB,
    malloc_limit_mb: MALLOC_LIMIT_MB,
    grammar: None,
    run: abnf_targets::generated,
    kinds: abnf_targets::GENERATED_KINDS,
    kinds_of: abnf_targets::generated_kinds,
    seeds: abnf_targets::generated_seeds,
    dict: dict::none,
};

/// The kernel-argument parser (C04, C05).
pub const KARGS_PARSE: Target = Target {
    name: "kargs-parse",
    chunk: "C04, C05",
    adr: "0041, rule 5",
    paths: &[
        "crates/kargs",
        "grammars/kernel-args.abnf",
        "grammars/kernel-args.vectors",
    ],
    extra_paths: &[],
    max_len: kargs::MAX_LEN + KIB,
    timeout_s: TIMEOUT_S,
    rss_limit_mb: RSS_LIMIT_MB,
    malloc_limit_mb: MALLOC_LIMIT_MB,
    grammar: Some(("kernel-args", "kernel-args")),
    run: kargs_targets::parse,
    kinds: kargs_targets::PARSE_KINDS,
    kinds_of: kargs_targets::parse_kinds,
    seeds: kargs_targets::parse_seeds,
    dict: dict::kargs_parse,
};

/// The stub's conversion of GRUB's command line (C05).
pub const KARGS_GRUB: Target = Target {
    name: "kargs-grub",
    chunk: "C05",
    adr: "0041, rule 5",
    // The oracle copies the stub's buffer sizes, so a change to the stub
    // selects the target too.
    paths: &[
        "crates/kargs",
        "boot/stub/src/main.rs",
        "grammars/kernel-args.abnf",
        "grammars/kernel-args.vectors",
    ],
    extra_paths: &[],
    // No format limit: the stub converts whatever UEFI gives it.
    max_len: MIB,
    timeout_s: TIMEOUT_S,
    rss_limit_mb: RSS_LIMIT_MB,
    malloc_limit_mb: MALLOC_LIMIT_MB,
    grammar: None,
    run: kargs_targets::grub,
    kinds: kargs_targets::GRUB_KINDS,
    kinds_of: kargs_targets::grub_kinds,
    seeds: kargs_targets::grub_seeds,
    dict: dict::kargs_grub,
};

/// The name parsers (C06, C07): `interface-ref`, `action-ref` and
/// `error-ref`, and the predicates they rest on. Its `grammar` is the
/// longest form; the oracle holds the parsers to seven of
/// `grammars/names.abnf`'s rules (`oracle::NAMES_RULES`).
pub const IDL_NAMES: Target = Target {
    name: "idl-names",
    chunk: "C06, C07",
    adr: "0063, rule 10; 0068, rule 4",
    paths: &[
        "crates/idl-rt",
        "grammars/names.abnf",
        "grammars/names.vectors",
    ],
    // The grammars names.abnf uses, which its oracle loads, and the
    // object ID library, whose text form error-ref's parser takes (ADR
    // 0070, rule 2).
    extra_paths: &[
        "grammars/json.abnf",
        "grammars/core.abnf",
        "grammars/object-id.abnf",
        "crates/object-id",
    ],
    max_len: idl_rt::names::MAX_ACTION_REF + KIB,
    timeout_s: TIMEOUT_S,
    rss_limit_mb: RSS_LIMIT_MB,
    malloc_limit_mb: MALLOC_LIMIT_MB,
    grammar: Some(("names", "action-ref")),
    run: idl_targets::names,
    kinds: idl_targets::NAMES_KINDS,
    kinds_of: idl_targets::names_kinds,
    seeds: idl_targets::names_seeds,
    dict: dict::idl_names,
};

/// The IDL front end, projection, canonical form and compatibility
/// checker (C07), as the catalog runs them on publishers' files.
pub const IDL_FRONT_END: Target = Target {
    name: "idl-front-end",
    chunk: "C07",
    adr: "0067, rule 11; 0068, rule 4",
    paths: &[
        "crates/idl",
        "crates/idl-rt",
        "grammars/idl.abnf",
        "grammars/idl.vectors",
        "interfaces",
        "crates/idl/tests/data/interfaces",
    ],
    // The grammars idl.abnf uses, which its oracle loads; the object ID
    // library, which parses an ID's text form (ADR 0070, rule 2); idlc,
    // which regenerates the interfaces' committed files; aspis-crypto,
    // whose SHA3-256 hashes each canonical form (ADR 0069, rule 2); and
    // the root manifest, which pins sha3, as for the crypto- targets.
    extra_paths: &[
        "grammars/core.abnf",
        "grammars/names.abnf",
        "grammars/json.abnf",
        "grammars/object-id.abnf",
        "crates/object-id",
        "tools/idlc",
        "crates/crypto",
        "Cargo.toml",
    ],
    // The front end's source limit (`idl::Limits::default().source`).
    max_len: MIB + KIB,
    // C07's entry checks a file, then each visited minor's canonical form
    // again; the target checks it twice more, for determinism. The
    // checker refuses a file whose canonical form is over the source
    // limit, so each form is at most 1 MiB. The slowest seed,
    // `dense-minors`, an 864 KiB file checked at the most minors the
    // entry visits, 19, is near the largest of its kind that checks
    // (`idl_targets::dense_minors_file`). It took 1.7 to 1.9 s in the
    // fuzz build (0.84 s in the test build): under a fifth of 10 s, and on
    // a CI runner three times as slow under 6 s (`tests/bounds.rs`).
    timeout_s: 10,
    // libFuzzer holds a corpus of inputs up to 1 MiB, as for
    // abnf-grammar.
    rss_limit_mb: 2048,
    // C07's entry holds a file's model and its projections, and checks
    // each canonical form: the seeds peaked at 82 MiB, under half of
    // 192 MiB.
    malloc_limit_mb: 192,
    grammar: Some(("idl", "idl-file")),
    run: idl_targets::front_end,
    kinds: idl_targets::FRONT_END_KINDS,
    kinds_of: idl_targets::front_end_kinds,
    seeds: idl_targets::front_end_seeds,
    dict: dict::idl_front_end,
};

/// The paths besides its own that select `idl-decode`, `idl-generated`
/// and each `idl-kernel-` row: the reference matcher, the crates whose
/// modules are generated into OUT_DIR, the core grammar the generated
/// grammars use, idlc, and the object ID library, which idl-rt and idl
/// use (ADR 0070, rule 11).
const IDL_DECODE_EXTRA_PATHS: &[&str] = &[
    "crates/abnf",
    "crates/interfaces",
    "crates/idl-fixtures",
    "grammars/core.abnf",
    "tools/idlc",
    "crates/object-id",
];

/// The generated decoders (C07): the generic decoding runtime, through
/// every generated module (aspis.rpc, the bootstrap protocol; the
/// catalog's two minors; a `[kernel]` interface; aspis.kernel.fault and
/// aspis.kernel.pager, the `[local]` interfaces the kernel sends (C15),
/// and aspis.kernel.memory_request (C16); and the compiler's fixtures,
/// which cover every type kind and older minors' bindings, less the one a
/// real interface shadows, [`idl_repo::SHADOWED`]), against each minor's
/// generated grammar and the dynamic codec. Each module's grammar is its own, so `grammar` is None.
pub const IDL_DECODE: Target = Target {
    name: "idl-decode",
    chunk: "C07",
    adr: "0068, rules 4 and 6; 0067, rule 10",
    paths: &[
        "crates/idl-rt",
        "crates/idl",
        "interfaces",
        "crates/idl/tests/data/interfaces",
    ],
    extra_paths: IDL_DECODE_EXTRA_PATHS,
    // A body, spilled or not, up to idl-rt's 16 KiB cap
    // (`idl_rt::fuzz::MAX_MESSAGE`), after the frame and three octets:
    // the embedded interfaces declare bodies past 2 KiB, whose upper
    // range a 960-octet IPC message would never reach.
    max_len: idl_targets::FRAME_MAX + 3 + idl_rt::fuzz::MAX_MESSAGE,
    // The wire grammar judges every input ([`WIRE_LIMITS`]), and a 16 KiB
    // message takes it millions of steps a match. The costliest found, a
    // request of `aspis.authz` (C30a) padded to the longest input, took 1.42
    // to 1.47 s in the fuzz build on a busy laptop, under a fifth of 8 s.
    // The slowest seeds, the 10 KiB certificates of its `replace_key`, took
    // 660 to 710 ms there.
    timeout_s: 8,
    rss_limit_mb: RSS_LIMIT_MB,
    malloc_limit_mb: MALLOC_LIMIT_MB,
    grammar: None,
    run: idl_targets::decode,
    kinds: idl_targets::DECODE_KINDS,
    kinds_of: idl_targets::decode_kinds,
    seeds: idl_targets::decode_seeds,
    dict: dict::idl_decode,
};

/// The generated decoders and the dynamic codec on valid structured
/// messages from C07's generator (`idl::fuzz::generate`), driven by
/// libFuzzer's octets: deep valid messages, and `decode(encode(x)) == x`.
pub const IDL_GENERATED: Target = Target {
    name: "idl-generated",
    chunk: "C07",
    adr: "0068, rule 6; 0067, rule 9",
    paths: &[
        "crates/idl-rt",
        "crates/idl",
        "interfaces",
        "crates/idl/tests/data/interfaces",
    ],
    extra_paths: IDL_DECODE_EXTRA_PATHS,
    // The generator reads a few KiB at most (a budget of 256 values); the
    // rest is ignored, as for abnf-generated.
    max_len: idl_targets::FRAME_MAX + 3 + 16 * KIB,
    timeout_s: TIMEOUT_S,
    rss_limit_mb: RSS_LIMIT_MB,
    malloc_limit_mb: MALLOC_LIMIT_MB,
    grammar: None,
    run: idl_targets::generated,
    kinds: idl_targets::GENERATED_KINDS,
    kinds_of: idl_targets::generated_kinds,
    seeds: idl_targets::generated_seeds,
    dict: dict::idl_frames,
};

/// `aspis-crypto`'s eight decoding entries (`aspis_crypto::fuzz`): public
/// keys, the ML-KEM-768 ciphertext, X25519MLKEM768's key shares, signatures,
/// decoding with verification, algorithm identifiers, X-Wing's public keys
/// and ciphertexts, and what servers outside a realm send. Octet 0 picks
/// the entry; the rest is the entry's own input ([`crypto_targets`]).
pub const CRYPTO_DECODE: Target = Target {
    name: "crypto-decode",
    chunk: "C08",
    adr: "0069, rules 5 and 8; 0068, rule 4",
    // Code, vectors, the test reader the seeds use, and the manifest.
    paths: &["crates/crypto"],
    // The product's root manifest, whose `[workspace.dependencies]` pins
    // aspis-crypto's primitives: their versions and features. A change
    // to features alone changes neither lock.
    extra_paths: &["Cargo.toml"],
    // The entry's octet and `verify`'s limit, the largest of the eight
    // (aspis_crypto::fuzz's module doc).
    max_len: crypto_targets::DECODE_MAX,
    // The slowest seeds, composite verification (twice in the entry and
    // twice for the target), took about 2.4 ms in the fuzz build (0.9 ms
    // in the test build). Peak memory, 0.1 MiB: aspis-crypto allocates for
    // RSA's big integers, and, with its `alloc` feature, for ML-KEM's and
    // ML-DSA's larger state.
    timeout_s: TIMEOUT_S,
    rss_limit_mb: RSS_LIMIT_MB,
    malloc_limit_mb: MALLOC_LIMIT_MB,
    grammar: None,
    run: crypto_targets::decode,
    kinds: crypto_targets::DECODE_KINDS,
    kinds_of: crypto_targets::decode_kinds,
    seeds: crypto_targets::decode_seeds,
    dict: dict::crypto_decode,
};

/// C08's AEAD opening (`aspis_crypto::fuzz::aead_open`): TLS records and
/// QUIC packets, with ChaCha20-Poly1305, AES-256-GCM and, with the
/// `quic` feature the fuzz workspace builds, AES-128-GCM.
pub const CRYPTO_AEAD: Target = Target {
    name: "crypto-aead",
    chunk: "C08",
    adr: "0069, rule 5; 0068, rule 4",
    paths: &["crates/crypto"],
    // The root manifest, which pins the primitives, as for crypto-decode.
    extra_paths: &["Cargo.toml"],
    // TLS 1.3's protected record, after the nonce and an aad of up to 255
    // octets (aspis_crypto::fuzz's module doc).
    max_len: crypto_targets::AEAD_MAX,
    // The slowest seeds, 16 KiB records, took about 0.3 ms in the fuzz
    // build (0.2 ms in the test build).
    timeout_s: TIMEOUT_S,
    rss_limit_mb: RSS_LIMIT_MB,
    malloc_limit_mb: MALLOC_LIMIT_MB,
    grammar: None,
    run: crypto_targets::aead,
    kinds: crypto_targets::AEAD_KINDS,
    kinds_of: crypto_targets::aead_kinds,
    seeds: crypto_targets::aead_seeds,
    dict: dict::crypto_aead,
};

/// C08's differential (`aspis_crypto::fuzz::differential`): its 27
/// primitives against libcrux ([`crypto_oracle::Libcrux`]; ADR 0069,
/// rule 8).
pub const CRYPTO_DIFFERENTIAL: Target = Target {
    name: "crypto-differential",
    chunk: "C08",
    adr: "0069, rule 8; 0068, rule 6",
    paths: &["crates/crypto"],
    // The root manifest, which pins the primitives, as for crypto-decode.
    extra_paths: &["Cargo.toml"],
    // ML-DSA-65 verification's key, signature and context, and 1 KiB of
    // message (aspis_crypto::fuzz's module doc).
    max_len: crypto_targets::DIFFERENTIAL_MAX,
    // The slowest seed, composite signing on both sides with its own
    // verification and the one-bit-flip check
    // (composite-ctx-255-flip-rsa), took about 78 ms in the fuzz build (27
    // ms in the test build, which also runs libcrux's portable code). Most
    // of it is RSA: signing on both sides took about 65 ms on its own, and
    // ML-DSA-65 signing 5. Peak memory, 0.1 MiB: RSA allocates on both
    // sides.
    timeout_s: TIMEOUT_S,
    rss_limit_mb: RSS_LIMIT_MB,
    malloc_limit_mb: MALLOC_LIMIT_MB,
    grammar: None,
    run: crypto_targets::differential,
    kinds: crypto_targets::DIFFERENTIAL_KINDS,
    kinds_of: crypto_targets::differential_kinds,
    seeds: crypto_targets::differential_seeds,
    dict: dict::crypto_differential,
};

/// The object ID text form's parsers (C09): an ID's text and an
/// authority's UUID string, against `grammars/object-id.abnf`, and the
/// class registry and well-known table's lookups on every ID it reads
/// ([`object_id_targets`]).
pub const OBJECT_ID_TEXT: Target = Target {
    name: "object-id-text",
    chunk: "C09",
    adr: "0070, rule 2; 0068, rule 4",
    paths: &[
        "crates/object-id",
        "grammars/object-id.abnf",
        "grammars/object-id.vectors",
    ],
    // The grammar uses only RFC 5234's DIGIT, so it loads no other.
    extra_paths: &[],
    // The text form's fixed length plus 1 KiB.
    max_len: aspis_object_id::ObjectId::TEXT_LEN + KIB,
    // The two parsers run a few times each, the grammar's fixed-length
    // rules match three times (two agreements and the round trip), and
    // the registry's and the table's lookups run on up to three IDs. The
    // slowest seed took 2 ms in the test build and 3 ms in the fuzz
    // binary, both the first input, which loads the grammar; the others
    // take about 0.1 ms. Peak memory, 0.6 MiB.
    timeout_s: TIMEOUT_S,
    rss_limit_mb: RSS_LIMIT_MB,
    malloc_limit_mb: MALLOC_LIMIT_MB,
    grammar: Some(("object-id", "object-id-text")),
    run: object_id_targets::text,
    kinds: object_id_targets::TEXT_KINDS,
    kinds_of: object_id_targets::text_kinds,
    seeds: object_id_targets::text_seeds,
    dict: dict::object_id_text,
};

/// The paths besides its own that select an `idl-kernel-` row: the crate
/// its module is generated into, idlc, and the object ID library, which
/// idl-rt and idl use. Not the reference matcher or the core grammar,
/// since a `[kernel]` interface has no wire grammar, nor the fixtures.
const KERNEL_EXTRA_PATHS: &[&str] = &["crates/interfaces", "tools/idlc", "crates/object-id"];

/// One `[kernel]` interface's word codec (C17a; ADR 0068, rule 4;
/// call-language's "Trust-boundary parsers"): its arms, each declared
/// struct's and enum's `Words` decoder, flags types included, and each
/// buffer-borne result's generated decoder, which the interface's
/// generated `fuzz::words` holds to re-encoding: the decoders are strict,
/// so an accepted value re-encodes to exactly the octets it was decoded
/// from ([`idl_targets::kernel`]).
/// A `[kernel]` interface has a row exactly when its generated
/// `fuzz::WORD_ARMS` isn't empty ([`idl_targets::KERNEL_WORD_ARMS`]),
/// which isn't the same as carrying a value in the IPC buffer: 6 rows'
/// arms include a buffer decoder `aspis-rt` runs on what the kernel wrote
/// (address_space, boot_framebuffer, job, job_memory, log_ring and
/// thread), and the others decode register results, as device's
/// `fault_reason` is read through `from_word`, or types `aspis-rt` only encodes or reads through its own
/// code. There is no wire grammar, so `grammar` is None.
/// Coverage is counted on idl-rt and idl, as for `idl-decode`, and on the
/// row's own module, which is generated into `aspis-interfaces`' OUT_DIR:
/// `coverage` reports its word codec's submodules on a row of their own
/// (`cli/generated.rs`).
macro_rules! kernel_row {
    ($row:ident, $name:literal, $object:ident) => {
        #[doc = concat!("`aspis.kernel.", stringify!($object), "`'s word codec ([`kernel_row`]).")]
        pub const $row: Target = Target {
            name: $name,
            chunk: "C17a",
            adr: "0068, rule 4; 0067, rule 10",
            paths: &[
                concat!("interfaces/aspis/kernel/", stringify!($object)),
                "crates/idl-rt",
                "crates/idl",
            ],
            extra_paths: KERNEL_EXTRA_PATHS,
            // The arm's octet and the larger of a page, the IPC buffer's
            // size, though a buffer-borne value is at most 928 octets of
            // it, and a whole stream item, which a stream item arm decodes
            // as `aspis-rt` assembles it from pieces
            // (`idl::kernel::STREAM_ITEM_MAX`).
            max_len: 1 + if idl_rt::kernel::buffer::SIZE as u64 > idl::kernel::STREAM_ITEM_MAX {
                idl_rt::kernel::buffer::SIZE
            } else {
                idl::kernel::STREAM_ITEM_MAX as usize
            },
            // No grammar judges the input, and the codec is linear in it:
            // every seed of the five largest rows (job, cnode, endpoint,
            // log_ring, thread) took under 1 ms, and peaked at 0.1 MiB,
            // in C17a (`cargo xtask fuzz measure`).
            timeout_s: TIMEOUT_S,
            rss_limit_mb: RSS_LIMIT_MB,
            malloc_limit_mb: MALLOC_LIMIT_MB,
            grammar: None,
            run: idl_targets::kernel::$object::run,
            kinds: idl_targets::WORDS_KINDS,
            kinds_of: idl_targets::kernel::$object::kinds,
            seeds: idl_targets::kernel::$object::seeds,
            dict: dict::idl_kernel_words,
        };
    };
}

kernel_row!(IDL_KERNEL_ENDPOINT, "idl-kernel-endpoint", endpoint);
kernel_row!(IDL_KERNEL_REPLY, "idl-kernel-reply", reply);
kernel_row!(IDL_KERNEL_THREAD, "idl-kernel-thread", thread);
kernel_row!(IDL_KERNEL_CNODE, "idl-kernel-cnode", cnode);
kernel_row!(IDL_KERNEL_UNTYPED, "idl-kernel-untyped", untyped);
kernel_row!(
    IDL_KERNEL_ADDRESS_SPACE,
    "idl-kernel-address-space",
    address_space
);
kernel_row!(IDL_KERNEL_MEMORY, "idl-kernel-memory", memory);
kernel_row!(
    IDL_KERNEL_PAGER_OBJECT,
    "idl-kernel-pager-object",
    pager_object
);
kernel_row!(IDL_KERNEL_JOB, "idl-kernel-job", job);
kernel_row!(IDL_KERNEL_LOG_RING, "idl-kernel-log-ring", log_ring);
kernel_row!(
    IDL_KERNEL_BOOT_FRAMEBUFFER,
    "idl-kernel-boot-framebuffer",
    boot_framebuffer
);
kernel_row!(
    IDL_KERNEL_DEVICE_MEMORY,
    "idl-kernel-device-memory",
    device_memory
);
kernel_row!(IDL_KERNEL_JOB_MEMORY, "idl-kernel-job-memory", job_memory);
// C20a's, after C18's rows in [`TARGETS`].
kernel_row!(IDL_KERNEL_DEVICE, "idl-kernel-device", device);

/// The ELF load policy (C17b; K79): `aspis_elf::plan` on any file, the
/// placement of accepted plans, and the `object` crate's low-level reader
/// as a second oracle ([`loader_targets`]). No grammar: ELF has none
/// here.
pub const ELF_LOAD_PLAN: Target = Target {
    name: "elf-load-plan",
    chunk: "C17b",
    adr: "0068, rule 4; 0035, rule 5",
    paths: &["crates/elf"],
    extra_paths: &[],
    // The root server's ELF is 37 KiB stripped, and test-root's, the
    // largest committed seed, 433 KiB; 1 MiB holds programs of that kind
    // with room, and a relocation table of 40,960 entries.
    max_len: MIB,
    // The plan, the second oracle and a placement of up to PLACE_MAX
    // (8 MiB). The slowest seeds, the longest relocation table and a span
    // of PLACE_MAX, took 1.3 ms in the test build and 8 ms in the
    // fuzz binary. Peak memory, 16 MiB: the placement's two copies.
    timeout_s: TIMEOUT_S,
    rss_limit_mb: RSS_LIMIT_MB,
    malloc_limit_mb: MALLOC_LIMIT_MB,
    grammar: None,
    run: loader_targets::elf_load_plan,
    kinds: loader_targets::ELF_KINDS,
    kinds_of: loader_targets::elf_load_plan_kinds,
    seeds: loader_targets::elf_load_plan_seeds,
    dict: dict::elf_load_plan,
};

/// The startup block's decoder (C17b; K65): the round trip, the values
/// and the bounds, and the writer's refusals ([`loader_targets`]). No
/// grammar (C17b).
pub const STARTUP_BLOCK: Target = Target {
    name: "startup-block",
    chunk: "C17b",
    adr: "0068, rule 4; 0060, rule 4",
    paths: &["crates/startup-block"],
    extra_paths: &[],
    // The block is one page at most; 1 KiB past it reaches the length
    // checks.
    max_len: aspis_startup_block::PAGE + KIB,
    // One decode with its round trip, and two writes of at most a page:
    // under 0.1 ms a seed in the test build. Peak memory, near zero.
    timeout_s: TIMEOUT_S,
    rss_limit_mb: RSS_LIMIT_MB,
    malloc_limit_mb: MALLOC_LIMIT_MB,
    grammar: None,
    run: loader_targets::startup_block,
    kinds: loader_targets::BLOCK_KINDS,
    kinds_of: loader_targets::startup_block_kinds,
    seeds: loader_targets::startup_block_seeds,
    dict: dict::startup_block,
};

/// The initial image's reader (C17b; ADR 0037, rule 2; K80): its own
/// properties, the round trip by value, and a one-way match of
/// `grammars/initfs.abnf` up to [`loader_targets::INITFS_GRAMMAR_MAX`]
/// ([`loader_targets`]). The grammar's agreement is one way, so `grammar`
/// is `None`, and the matcher is an extra path, as is the root manifest,
/// which pins the SHA-512 the entries' digests are checked with.
pub const INITFS_PARSE: Target = Target {
    name: "initfs-parse",
    chunk: "C17b",
    adr: "0037, rule 2; 0068, rules 4 and 5",
    paths: &[
        "crates/initfs",
        "grammars/initfs.abnf",
        "grammars/initfs.vectors",
    ],
    extra_paths: &["crates/abnf", "Cargo.toml"],
    // No format limit below the stub's; 1 MiB holds images of every
    // shape with room, and the rebuild's bound skips larger rebuilds
    // (`initfs::fuzz::REBUILD_MAX`).
    max_len: MIB,
    // The reader's checks, the rebuild of up to REBUILD_MAX (8 MiB), and
    // the grammar's matches of up to INITFS_GRAMMAR_MAX (32 KiB). The
    // costliest axis is the entry count, which only max_len bounds: the
    // slowest seed, `max-entries`, the 8,191 entries 1 MiB holds with
    // names that don't ascend, took 64 to 66 ms in the test build and 163
    // to 168 ms in the fuzz binary, about half of it the reader's two
    // quadratic duplicate checks, the parse's and the determinism check's
    // (C17b's coverage review, which found the oracle quadratic too and
    // timing out at 4,095 entries). That is under a quarter of 1 s here,
    // but half of it on a CI runner three times as slow, the slowest that
    // `tests/bounds.rs` allows for when it holds the seeds to a third of
    // the timeout here. So the timeout is 2 s: the fuzz binary takes under
    // a tenth of it here, and about a quarter on such a runner.
    // `grammar-max` took 40 ms and 84 to 89 ms. Peak memory,
    // 16 MiB, on `rebuild-max`: the rebuild's two images of 8 MiB.
    timeout_s: 2,
    rss_limit_mb: RSS_LIMIT_MB,
    malloc_limit_mb: MALLOC_LIMIT_MB,
    grammar: None,
    run: loader_targets::initfs_parse,
    kinds: loader_targets::INITFS_KINDS,
    kinds_of: loader_targets::initfs_parse_kinds,
    seeds: loader_targets::initfs_parse_seeds,
    dict: dict::initfs_parse,
};

/// What selects each `call-` target: the framing crate, and the grammar
/// with the vectors its seeds are made from.
const CALL_PATHS: &[&str] = &[
    "crates/call",
    "grammars/call-header.abnf",
    "grammars/call-header.vectors",
];

/// What else does: the core grammar that call-header.abnf uses, and idl-rt,
/// whose reader, writer, struct tails and envelope the framing is built
/// on.
const CALL_EXTRA_PATHS: &[&str] = &["grammars/core.abnf", "crates/idl-rt"];

/// A whole message on kernel IPC (C18): word 0, the request header, its
/// extensions and the spill descriptor, against the grammar's
/// `ipc-message` ([`call_targets`]).
pub const CALL_HEADER: Target = Target {
    name: "call-header",
    chunk: "C18",
    adr: "0064, rules 2 to 7, 10 and 11; 0068, rules 4 and 5",
    paths: CALL_PATHS,
    extra_paths: CALL_EXTRA_PATHS,
    // One message on kernel IPC, 960 octets, plus 1 KiB.
    max_len: call_targets::HEADER_MAX,
    // The slowest seed, `max-len`, took 0.6 ms in the test build and 5 ms
    // in the fuzz binary, as its first input, which loads the grammars.
    // Peak memory, 0.2 MiB, the reference matcher's.
    timeout_s: TIMEOUT_S,
    rss_limit_mb: RSS_LIMIT_MB,
    malloc_limit_mb: MALLOC_LIMIT_MB,
    grammar: Some(("call-header", "ipc-message")),
    run: call_targets::header,
    kinds: call_targets::HEADER_KINDS,
    kinds_of: call_targets::header_kinds,
    seeds: call_targets::header_seeds,
    dict: dict::call,
};

/// The bodies of the protocol methods that ride any session, and of their
/// replies (C18). Its `grammar` is the longest body; the oracle holds the
/// decoders to eleven of the grammar's rules ([`call_targets`]).
pub const CALL_PROTOCOL: Target = Target {
    name: "call-protocol",
    chunk: "C18",
    adr: "0064, rule 8; 0066, rules 5 and 8; 0068, rules 4 and 5",
    paths: CALL_PATHS,
    extra_paths: CALL_EXTRA_PATHS,
    // Two selectors, a body beside word 0, 952 octets, plus 1 KiB.
    max_len: call_targets::PROTOCOL_MAX,
    // The slowest seed, `max-len`, a tail of 328 fields matched twice,
    // took 1.5 ms in the test build and 6 ms in the fuzz binary, as its
    // first input. Peak memory, near zero.
    timeout_s: TIMEOUT_S,
    rss_limit_mb: RSS_LIMIT_MB,
    malloc_limit_mb: MALLOC_LIMIT_MB,
    grammar: Some(("call-header", "session-dup-rep")),
    run: call_targets::protocol,
    kinds: call_targets::PROTOCOL_KINDS,
    kinds_of: call_targets::protocol_kinds,
    seeds: call_targets::protocol_seeds,
    dict: dict::call,
};

/// The bodies of stream messages (C18): an opening reply's prefix, a batch
/// of entries, and a stream end with its error envelope. Its `grammar` is
/// the longest body; the oracle holds the decoders to three of the
/// grammar's rules ([`call_targets`]).
pub const CALL_STREAM: Target = Target {
    name: "call-stream",
    chunk: "C18",
    adr: "0066, rules 6 to 8; 0065, rule 1; 0068, rules 4 and 5",
    paths: CALL_PATHS,
    extra_paths: CALL_EXTRA_PATHS,
    // A selector, a body beside word 0, 952 octets, plus 1 KiB.
    max_len: call_targets::STREAM_MAX,
    // The slowest seed, `max-len`, 219 entries, took 0.5 ms in the test
    // build and 5 ms in the fuzz binary, as its first input. Peak memory,
    // 0.1 MiB.
    timeout_s: TIMEOUT_S,
    rss_limit_mb: RSS_LIMIT_MB,
    malloc_limit_mb: MALLOC_LIMIT_MB,
    grammar: Some(("call-header", "stream-batch")),
    run: call_targets::stream,
    kinds: call_targets::STREAM_KINDS,
    kinds_of: call_targets::stream_kinds,
    seeds: call_targets::stream_seeds,
    dict: dict::call,
};

/// What selects the targets of the call protocol's runtime, besides the
/// framing's paths: the vectors are their seeds too. The reference matcher
/// judges a server's answers, and the runtime serves and calls through the
/// bind interfaces' bindings.
const CALL_CORE_EXTRA_PATHS: &[&str] = &[
    "crates/abnf",
    "grammars/core.abnf",
    "crates/idl-rt",
    "crates/interfaces",
    "interfaces/aspis/bind",
];

/// A server's runtime (C18), against a script of its clients', the
/// kernel's, its spawner's and the clock's doings, with a reference model
/// ([`call_server_target`]).
pub const CALL_SERVER: Target = Target {
    name: "call-server",
    chunk: "C18",
    adr: "0071; 0072; 0066, rules 4 to 8; 0068, rules 4 and 5",
    paths: CALL_PATHS,
    extra_paths: CALL_CORE_EXTRA_PATHS,
    // A script has no format limit, and stops at 256 records.
    max_len: call_server_target::SERVER_MAX,
    // The slowest seed took 3 ms in the test build, peak memory 0.7 MiB.
    // The fuzz binary ran 476 scripts a second.
    timeout_s: TIMEOUT_S,
    rss_limit_mb: RSS_LIMIT_MB,
    malloc_limit_mb: MALLOC_LIMIT_MB,
    // The answers match `ipc-message`; a script has no grammar.
    grammar: None,
    run: call_server_target::server,
    kinds: call_server_target::SERVER_KINDS,
    kinds_of: call_server_target::server_kinds,
    seeds: call_server_target::server_seeds,
    dict: dict::call_server,
};

/// A client's runtime (C18), and the stubs that call through it, against a
/// kernel and a server that answer anything ([`call_client_target`]).
pub const CALL_CLIENT: Target = Target {
    name: "call-client",
    chunk: "C18",
    adr: "0071; 0064, rule 6; 0065, rules 2 to 5; 0068, rules 4 and 5",
    paths: CALL_PATHS,
    extra_paths: CALL_CORE_EXTRA_PATHS,
    // A script has no format limit, and stops at 16 results: 16 KiB holds
    // as many of the longest message.
    max_len: call_client_target::CLIENT_MAX,
    // Every seed took under 1 ms in the test build, with next to no heap.
    timeout_s: TIMEOUT_S,
    rss_limit_mb: RSS_LIMIT_MB,
    malloc_limit_mb: MALLOC_LIMIT_MB,
    grammar: None,
    run: call_client_target::client,
    kinds: call_client_target::CLIENT_KINDS,
    kinds_of: call_client_target::client_kinds,
    seeds: call_client_target::client_seeds,
    dict: dict::call_client,
};

/// What selects the targets that read through the bindings: the runtime's,
/// and the compiler that makes the bindings and holds the dynamic codec
/// they are judged by.
const CALL_BINDING_EXTRA_PATHS: &[&str] = &[
    "grammars/core.abnf",
    "grammars/names.abnf",
    "crates/idl-rt",
    "crates/interfaces",
    "crates/idl-fixtures",
    "crates/idl",
    "crates/abnf",
    "crates/object-id",
    "tools/idlc",
    "interfaces",
];

/// An error reply as a stub reads it (C18): the envelope and its causes,
/// then its detail through a binding's errors, against the grammar and the
/// IDL compiler's dynamic codec ([`call_core_targets`]).
pub const CALL_ENVELOPE: Target = Target {
    name: "call-envelope",
    chunk: "C18",
    adr: "0065; 0064, rule 6; 0068, rules 4 and 5",
    paths: CALL_PATHS,
    extra_paths: CALL_BINDING_EXTRA_PATHS,
    max_len: call_core_targets::ENVELOPE_INPUT_MAX,
    // The slowest seed, one with a long chain of causes, took 2 ms in the
    // test build. Peak memory, 0.7 MiB.
    timeout_s: TIMEOUT_S,
    rss_limit_mb: RSS_LIMIT_MB,
    malloc_limit_mb: MALLOC_LIMIT_MB,
    grammar: Some(("call-header", "error")),
    run: call_core_targets::envelope,
    kinds: call_core_targets::ENVELOPE_KINDS,
    kinds_of: call_core_targets::envelope_kinds,
    seeds: call_core_targets::envelope_seeds,
    dict: dict::call_envelope,
};

/// The canonical text of a call and of its reply (C18), from their octets,
/// against the names grammar and the dynamic codec's JSON
/// ([`call_core_targets`]).
pub const CALL_TEXT: Target = Target {
    name: "call-text",
    chunk: "C18",
    adr: "0063, rule 9; 0068, rules 4 and 5",
    paths: CALL_PATHS,
    extra_paths: CALL_BINDING_EXTRA_PATHS,
    max_len: call_core_targets::TEXT_MAX,
    // The slowest seed took 2 ms in the test build. Peak memory, 0.7 MiB.
    timeout_s: TIMEOUT_S,
    rss_limit_mb: RSS_LIMIT_MB,
    malloc_limit_mb: MALLOC_LIMIT_MB,
    grammar: None,
    run: call_core_targets::text,
    kinds: call_core_targets::TEXT_KINDS,
    kinds_of: call_core_targets::text_kinds,
    seeds: call_core_targets::text_seeds,
    dict: dict::call_text,
};

/// A bind's request (C18): its generated decoder, then the runtime's
/// decision on it ([`call_core_targets`]).
pub const IDL_BIND: Target = Target {
    name: "idl-bind",
    chunk: "C18",
    adr: "0072; 0067, rule 9; 0068, rules 4 and 5",
    paths: CALL_PATHS,
    extra_paths: CALL_BINDING_EXTRA_PATHS,
    max_len: call_core_targets::BIND_MAX,
    // The slowest seed took 1 ms in the test build, with next to no heap.
    timeout_s: TIMEOUT_S,
    rss_limit_mb: RSS_LIMIT_MB,
    malloc_limit_mb: MALLOC_LIMIT_MB,
    grammar: None,
    run: call_core_targets::bind,
    kinds: call_core_targets::BIND_KINDS,
    kinds_of: call_core_targets::bind_kinds,
    seeds: call_core_targets::bind_seeds,
    dict: dict::idl_bind,
};

/// What selects the object store's targets, besides its crate: the
/// encryption's and the object IDs' libraries, which have targets of their
/// own.
const STORE_EXTRA_PATHS: &[&str] = &["crates/crypto", "crates/object-id"];

/// The codecs of the object store's blocks (C22), each held to its round
/// trip ([`store_targets`]).
pub const STORE_FORMAT: Target = Target {
    name: "store-format",
    chunk: "C22",
    adr: "0077, rules 2, 3, 5 and 10; 0068, rules 1, 4 and 5",
    paths: &["crates/store"],
    extra_paths: STORE_EXTRA_PATHS,
    // Four blocks of a log and its position.
    max_len: store_targets::FORMAT_MAX,
    // Every seed took under 1 ms in the test build. Peak memory, 0.1 MiB.
    // The fuzz binary ran 11,600 inputs a second.
    timeout_s: TIMEOUT_S,
    rss_limit_mb: RSS_LIMIT_MB,
    malloc_limit_mb: MALLOC_LIMIT_MB,
    grammar: None,
    run: store_targets::store_format,
    kinds: store_targets::FORMAT_KINDS,
    kinds_of: store_targets::store_format_kinds,
    seeds: store_targets::store_format_seeds,
    dict: dict::store_format,
};

/// A small volume of the object store (C22), changed, mounted and used
/// ([`store_targets`]).
pub const STORE_MOUNT: Target = Target {
    name: "store-mount",
    chunk: "C22",
    adr: "0077, rules 2, 3, 5, 6 and 10; 0068, rules 1, 4 and 5",
    paths: &["crates/store"],
    extra_paths: STORE_EXTRA_PATHS,
    // A script has no format limit, and stops at 96 records.
    max_len: store_targets::MOUNT_MAX,
    // The slowest seeds, `calls-full` and `max-len`, took 10 ms and 7 ms in
    // the test build, and about 17 ms and 12 ms in the fuzz binary, whose
    // first input takes 20 ms more, to make the volumes. Peak memory,
    // 0.7 MiB. The fuzz binary ran 240 scripts a second.
    timeout_s: TIMEOUT_S,
    rss_limit_mb: RSS_LIMIT_MB,
    malloc_limit_mb: MALLOC_LIMIT_MB,
    grammar: None,
    run: store_targets::store_mount,
    kinds: store_targets::MOUNT_KINDS,
    kinds_of: store_targets::store_mount_kinds,
    seeds: store_targets::store_mount_seeds,
    dict: dict::store_mount,
};

/// The partition table's reader (C22), against a second one
/// ([`gpt_targets`]).
pub const GPT_READ: Target = Target {
    name: "gpt-read",
    chunk: "C22",
    adr: "0077, rule 9; 0068, rules 1, 4 and 5",
    paths: &["crates/gpt"],
    extra_paths: &[],
    // The smallest disk that has a partition, whole. The reader reads no
    // more than 67 sectors of a larger one, which a script can make.
    max_len: gpt_targets::GPT_MAX,
    // The slowest seed took 1 ms in the test build, with next to no heap.
    // The fuzz binary ran 1,400 disks a second.
    timeout_s: TIMEOUT_S,
    rss_limit_mb: RSS_LIMIT_MB,
    malloc_limit_mb: MALLOC_LIMIT_MB,
    grammar: None,
    run: gpt_targets::gpt_read,
    kinds: gpt_targets::GPT_KINDS,
    kinds_of: gpt_targets::gpt_read_kinds,
    seeds: gpt_targets::gpt_read_seeds,
    dict: dict::gpt_read,
};

/// The PCIe driver's reading of configuration space (C20b; ADR 0075, rule
/// 5): the scan of a hostile bus, the places of its BARs, and each
/// function's `open` and stop ([`device_targets`]).
pub const PCI_CONFIG: Target = Target {
    name: "pci-config",
    chunk: "C20b",
    adr: "0075, rule 5; 0068, rules 1 and 5",
    paths: &["crates/pci"],
    extra_paths: &[],
    max_len: device_targets::PCI_INPUT + KIB,
    // The slowest seed took under 0.1 ms in the test build, and none
    // allocates.
    timeout_s: TIMEOUT_S,
    rss_limit_mb: RSS_LIMIT_MB,
    malloc_limit_mb: MALLOC_LIMIT_MB,
    grammar: None,
    run: device_targets::pci_config,
    kinds: device_targets::PCI_KINDS,
    kinds_of: device_targets::pci_config_kinds,
    seeds: device_targets::pci_config_seeds,
    dict: dict::pci_config,
};

/// The virtio drivers' transport and split queue (C20b; ADR 0075, rules 6
/// and 8), under a script, against a hostile device ([`device_targets`]).
pub const VIRTIO_DEVICE: Target = Target {
    name: "virtio-device",
    chunk: "C20b",
    adr: "0075, rules 6 and 8; 0068, rules 1 and 5",
    paths: &["crates/virtio"],
    extra_paths: &[],
    max_len: device_targets::VIRTIO_INPUT + KIB,
    timeout_s: TIMEOUT_S,
    rss_limit_mb: RSS_LIMIT_MB,
    malloc_limit_mb: MALLOC_LIMIT_MB,
    grammar: None,
    run: device_targets::virtio_device,
    kinds: device_targets::VIRTIO_KINDS,
    kinds_of: device_targets::virtio_device_kinds,
    seeds: device_targets::virtio_device_seeds,
    dict: dict::virtio_device,
};

/// The boot manifest's decoder and checks (C19), which the root server
/// relies on ([`boot_targets`]).
pub const BOOT_MANIFEST: Target = Target {
    name: "boot-manifest",
    chunk: "C19",
    adr: "0073, rules 1 and 8; 0068, rules 1, 4 and 5",
    paths: &["crates/boot"],
    // What a prefix of a namespace is, is the startup block's (C23).
    extra_paths: &[
        "crates/startup-block/src/namespace.rs",
        "interfaces/aspis/boot",
        "crates/idl-rt",
        "crates/interfaces",
    ],
    max_len: boot_targets::BOOT_MAX,
    timeout_s: TIMEOUT_S,
    rss_limit_mb: RSS_LIMIT_MB,
    malloc_limit_mb: MALLOC_LIMIT_MB,
    grammar: None,
    run: boot_targets::boot_manifest,
    kinds: boot_targets::BOOT_KINDS,
    kinds_of: boot_targets::boot_manifest_kinds,
    seeds: boot_targets::boot_manifest_seeds,
    dict: dict::boot_manifest,
};

/// The names of the namespace and the client's path resolver (C23), under a
/// script, against the grammar and a resolver that goes a name at a time
/// ([`names_target`]).
pub const NAMES_RESOLVE: Target = Target {
    name: "names-resolve",
    chunk: "C23",
    adr: "0078, rules 4, 8, 9, 10 and 12; 0068, rules 1, 4 and 5",
    paths: &[
        "crates/names",
        "grammars/namespace.abnf",
        "grammars/namespace.vectors",
    ],
    // What a clean path and a prefix are is the startup block's.
    extra_paths: &["crates/startup-block/src/namespace.rs"],
    max_len: names_target::NAMES_MAX,
    // The slowest seed took 2 ms in the test build, once the grammar was
    // loaded, with 0.7 MiB. A loop of long links in a full tree took less.
    timeout_s: TIMEOUT_S,
    rss_limit_mb: RSS_LIMIT_MB,
    malloc_limit_mb: MALLOC_LIMIT_MB,
    grammar: Some(("namespace", "walk-path")),
    run: names_target::names_resolve,
    kinds: names_target::NAMES_KINDS,
    kinds_of: names_target::names_resolve_kinds,
    seeds: names_target::names_resolve_seeds,
    dict: dict::names_resolve,
};

/// Stored directories (C23): a store of any pages, which a tree is read
/// from, and changes to it, some of which fail ([`stored_target`]).
pub const NAMES_STORED: Target = Target {
    name: "names-stored",
    chunk: "C23",
    adr: "0078, rules 7 and 11; 0068, rules 1, 4 and 5",
    paths: &["crates/names"],
    // The record's form, and the changes feed's history and rows.
    extra_paths: &[
        "crates/manager/src/feed.rs",
        "interfaces/aspis/directory/record",
    ],
    max_len: stored_target::STORED_MAX,
    // The slowest seed took under 1 ms in the fuzz build, with 0.1 MiB: the
    // tree is a small one.
    timeout_s: TIMEOUT_S,
    rss_limit_mb: RSS_LIMIT_MB,
    malloc_limit_mb: MALLOC_LIMIT_MB,
    grammar: None,
    run: stored_target::names_stored,
    kinds: stored_target::STORED_KINDS,
    kinds_of: stored_target::names_stored_kinds,
    seeds: stored_target::names_stored_seeds,
    dict: dict::names_stored,
};

/// The entropy service's logic (C21; ADR 0076, rules 2 to 11), by a script,
/// against a model that keeps every octet ([`entropy_targets`]).
pub const ENTROPY_CORE: Target = Target {
    name: "entropy-core",
    chunk: "C21",
    adr: "0076, rules 2 to 11; 0068, rules 1 and 5",
    paths: &["crates/entropy"],
    extra_paths: &[],
    max_len: entropy_targets::ENTROPY_INPUT + KIB,
    timeout_s: TIMEOUT_S,
    rss_limit_mb: RSS_LIMIT_MB,
    malloc_limit_mb: MALLOC_LIMIT_MB,
    grammar: None,
    run: entropy_targets::entropy_core,
    kinds: entropy_targets::ENTROPY_KINDS,
    kinds_of: entropy_targets::entropy_core_kinds,
    seeds: entropy_targets::entropy_core_seeds,
    dict: dict::entropy_core,
};

/// What a client does next with a stream (C18), against a server that
/// answers anything, with a model that keeps all that happened
/// ([`call_reader_target`]).
pub const CALL_READER: Target = Target {
    name: "call-reader",
    chunk: "C18",
    adr: "0066, rules 6 to 8; 0068, rules 1, 4 and 5",
    paths: CALL_PATHS,
    // idl-rt's reader is under the batches' decoder.
    extra_paths: &["crates/idl-rt"],
    // A stream has no format limit, and stops at 64 events here.
    max_len: call_reader_target::READER_MAX,
    // Every seed took well under 1 ms in the test build, with next to no
    // heap.
    timeout_s: TIMEOUT_S,
    rss_limit_mb: RSS_LIMIT_MB,
    malloc_limit_mb: MALLOC_LIMIT_MB,
    // The batches and the ends have call-stream's oracle.
    grammar: None,
    run: call_reader_target::reader,
    kinds: call_reader_target::READER_KINDS,
    kinds_of: call_reader_target::reader_kinds,
    seeds: call_reader_target::reader_seeds,
    dict: dict::call_reader,
};

/// What selects C28's targets besides `crates/x509`: the library's
/// primitives and object IDs, and the root manifest, which pins `x509-cert`
/// and `der`, its decoder.
const X509_EXTRA_PATHS: &[&str] = &["crates/crypto", "crates/object-id", "Cargo.toml"];

/// The certificate decoder, and the identity URI's parser (C28;
/// [`x509_targets`]).
pub const X509_CERTIFICATE: Target = Target {
    name: "x509-certificate",
    chunk: "C28",
    adr: "0083, rules 2 to 5 and 8; 0022, rule 2; 0068, rules 4 and 5",
    paths: &[
        "crates/x509",
        "grammars/identity-uri.abnf",
        "grammars/identity-uri.vectors",
    ],
    // The grammar uses these two, and crates/abnf matches it.
    extra_paths: &[
        "crates/crypto",
        "crates/object-id",
        "Cargo.toml",
        "crates/abnf",
        "grammars/core.abnf",
        "grammars/object-id.abnf",
    ],
    max_len: x509_targets::CERTIFICATE_MAX,
    timeout_s: TIMEOUT_S,
    rss_limit_mb: RSS_LIMIT_MB,
    malloc_limit_mb: MALLOC_LIMIT_MB,
    grammar: Some(("identity-uri", "identity-uri")),
    run: x509_targets::certificate,
    kinds: x509_targets::CERTIFICATE_KINDS,
    kinds_of: x509_targets::certificate_kinds,
    seeds: x509_targets::certificate_seeds,
    dict: dict::x509_certificate,
};

/// The certificate signing request's decoder, and the check of a CA's (C28;
/// [`x509_targets`]).
pub const X509_REQUEST: Target = Target {
    name: "x509-request",
    chunk: "C28",
    adr: "0083, rules 2 and 10; 0020, rule 8; 0068, rules 4 and 5",
    paths: &["crates/x509"],
    extra_paths: X509_EXTRA_PATHS,
    max_len: x509_targets::CERTIFICATE_MAX,
    timeout_s: TIMEOUT_S,
    rss_limit_mb: RSS_LIMIT_MB,
    malloc_limit_mb: MALLOC_LIMIT_MB,
    grammar: None,
    run: x509_targets::request,
    kinds: x509_targets::REQUEST_KINDS,
    kinds_of: x509_targets::request_kinds,
    seeds: x509_targets::request_seeds,
    dict: dict::x509,
};

/// The revocation list's decoder, and the check of who issued it (C28;
/// [`x509_targets`]).
pub const X509_CRL: Target = Target {
    name: "x509-crl",
    chunk: "C28",
    adr: "0083, rules 2 and 10; 0068, rules 4 and 5",
    paths: &["crates/x509"],
    extra_paths: X509_EXTRA_PATHS,
    max_len: x509_targets::CRL_MAX,
    timeout_s: TIMEOUT_S,
    rss_limit_mb: RSS_LIMIT_MB,
    malloc_limit_mb: MALLOC_LIMIT_MB,
    grammar: None,
    run: x509_targets::crl,
    kinds: x509_targets::CRL_KINDS,
    kinds_of: x509_targets::crl_kinds,
    seeds: x509_targets::crl_seeds,
    dict: dict::x509,
};

/// The bundle's decoder (C28; [`x509_targets`]).
pub const X509_BUNDLE: Target = Target {
    name: "x509-bundle",
    chunk: "C28",
    adr: "0083, rules 2 and 10; 0020, rule 9; 0068, rules 4 and 5",
    paths: &["crates/x509"],
    extra_paths: X509_EXTRA_PATHS,
    max_len: x509_targets::BUNDLE_MAX,
    timeout_s: TIMEOUT_S,
    rss_limit_mb: RSS_LIMIT_MB,
    malloc_limit_mb: MALLOC_LIMIT_MB,
    grammar: None,
    run: x509_targets::bundle,
    kinds: x509_targets::BUNDLE_KINDS,
    kinds_of: x509_targets::bundle_kinds,
    seeds: x509_targets::bundle_seeds,
    dict: dict::x509,
};

/// The path validator, the tree signer's check and the genesis check, with
/// the signature checks' answers from the input (C28; [`x509_targets`]).
pub const X509_PATH: Target = Target {
    name: "x509-path",
    chunk: "C28",
    adr: "0083, rules 1 and 5 to 9; 0020, rules 5, 7 and 10; 0068, rules 4 and 5",
    paths: &["crates/x509"],
    extra_paths: X509_EXTRA_PATHS,
    max_len: x509_targets::PATH_MAX,
    timeout_s: TIMEOUT_S,
    rss_limit_mb: RSS_LIMIT_MB,
    malloc_limit_mb: MALLOC_LIMIT_MB,
    grammar: None,
    run: x509_targets::path,
    kinds: aspis_x509::fuzz::PATH_KINDS,
    kinds_of: x509_targets::path_kinds,
    seeds: x509_targets::path_seeds,
    dict: dict::x509_path,
};

/// A public time server's certificates, as octets with real signatures and
/// as descriptions (C34c; [`public_cert_targets`]). What selects it besides
/// its crate is what that builds on: the scan and the times of `aspis-x509`,
/// the RSA of `aspis-crypto`, and the root manifest, which pins `x509-cert`
/// and `der`.
pub const PUBLIC_CERT: Target = Target {
    name: "public-cert",
    chunk: "C34c",
    adr: "0068, rules 4 and 5",
    paths: &["crates/public-cert"],
    extra_paths: &["crates/x509", "crates/crypto", "Cargo.toml"],
    max_len: public_cert_targets::MAX,
    timeout_s: TIMEOUT_S,
    rss_limit_mb: RSS_LIMIT_MB,
    malloc_limit_mb: MALLOC_LIMIT_MB,
    grammar: None,
    run: public_cert_targets::public_cert,
    kinds: public_cert_targets::KINDS,
    kinds_of: public_cert_targets::kinds,
    seeds: public_cert_targets::seeds,
    dict: dict::public_cert,
};

/// What answers a client that asks public servers for the time: a name
/// server, a server's keys, and its time (C34c; [`nts_targets`]). The tags
/// are `aspis-crypto`'s.
pub const NTS_WIRE: Target = Target {
    name: "nts-wire",
    chunk: "C34c",
    adr: "0068, rules 4 and 5",
    paths: &["crates/nts"],
    extra_paths: &["crates/crypto"],
    max_len: nts_targets::WIRE_MAX,
    timeout_s: TIMEOUT_S,
    rss_limit_mb: RSS_LIMIT_MB,
    malloc_limit_mb: MALLOC_LIMIT_MB,
    grammar: None,
    run: nts_targets::nts_wire,
    kinds: nts_targets::WIRE_KINDS,
    kinds_of: nts_targets::wire_kinds,
    seeds: nts_targets::wire_seeds,
    dict: dict::nts_wire,
};

/// The TCP client that asks for the keys, against scripts of segments and
/// against smoltcp's TCP over a bad link (C34c; [`nts_targets`]).
pub const TCP_CLIENT: Target = Target {
    name: "tcp-client",
    chunk: "C34c",
    adr: "0068, rules 4 and 5",
    paths: &["crates/nts"],
    extra_paths: &[],
    max_len: nts_targets::TCP_MAX,
    timeout_s: TIMEOUT_S,
    rss_limit_mb: RSS_LIMIT_MB,
    malloc_limit_mb: MALLOC_LIMIT_MB,
    grammar: None,
    run: nts_targets::tcp_client,
    kinds: nts_targets::TCP_KINDS,
    kinds_of: nts_targets::tcp_kinds,
    seeds: nts_targets::tcp_seeds,
    dict: dict::tcp_client,
};

/// The authorization tree's format (C27), which each of its targets reads.
const TREE_PATHS: &[&str] = &[
    "crates/tree",
    "grammars/authorization-tree.abnf",
    "grammars/authorization-tree.vectors",
];

/// What `aspis-tree` builds on besides: the core grammar that the tree's
/// uses, the object ID library, `aspis-crypto`'s SHA3-256 and composite
/// signature, and the root manifest, which pins its primitives.
const TREE_EXTRA_PATHS: &[&str] = &[
    "grammars/core.abnf",
    "crates/object-id",
    "crates/crypto",
    "Cargo.toml",
];

/// A proof of what a fixed tree says about a path, and a stored node
/// (C27; [`tree_targets`]).
pub const TREE_PROOF: Target = Target {
    name: "tree-proof",
    chunk: "C27",
    adr: "0084, rules 3 to 5 and 8; 0068, rules 4 and 5",
    paths: TREE_PATHS,
    extra_paths: TREE_EXTRA_PATHS,
    max_len: tree_targets::PROOF_MAX,
    // The longest proof, of 260 steps, checked, and made twice: 5 ms in
    // the fuzz build. The first input builds the trees too, in 15 ms.
    timeout_s: TIMEOUT_S,
    rss_limit_mb: RSS_LIMIT_MB,
    malloc_limit_mb: MALLOC_LIMIT_MB,
    grammar: Some(("authorization-tree", "tree-proof")),
    run: tree_targets::proof,
    kinds: tree_targets::PROOF_KINDS,
    kinds_of: tree_targets::proof_kinds,
    seeds: tree_targets::proof_seeds,
    dict: dict::tree_proof,
};

/// A signed root, its body, and the order of roots (C27;
/// [`tree_targets`]).
pub const TREE_ROOT: Target = Target {
    name: "tree-root",
    chunk: "C27",
    adr: "0084, rules 11 and 12; 0068, rules 4 and 5",
    paths: TREE_PATHS,
    extra_paths: TREE_EXTRA_PATHS,
    max_len: tree_targets::ROOT_MAX,
    // One composite signature verified: 2 ms in the fuzz build. The first
    // input verifies the 12 known roots too, in 22 ms.
    timeout_s: TIMEOUT_S,
    rss_limit_mb: RSS_LIMIT_MB,
    malloc_limit_mb: MALLOC_LIMIT_MB,
    grammar: Some(("authorization-tree", "signed-root")),
    run: tree_targets::root,
    kinds: tree_targets::ROOT_KINDS,
    kinds_of: tree_targets::root_kinds,
    seeds: tree_targets::root_seeds,
    dict: dict::tree_root,
};

/// A stored record, and the path it is checked at (C27;
/// [`tree_targets`]). Its grammar is the generated one of
/// `aspis.tree.record/1`, so `grammar` is None, as for `idl-decode`.
pub const TREE_RECORD: Target = Target {
    name: "tree-record",
    chunk: "C27",
    adr: "0084, rules 9 and 10; 0068, rules 4 and 5",
    paths: &["crates/tree"],
    // The reference matcher, and what the interface's binding is made of.
    extra_paths: &[
        "crates/abnf",
        "crates/interfaces",
        "crates/idl-rt",
        "crates/idl",
        "tools/idlc",
        "interfaces/aspis/tree/record",
        "interfaces/aspis/time/date",
        "grammars/core.abnf",
        "crates/object-id",
        "crates/crypto",
        "Cargo.toml",
    ],
    max_len: tree_targets::RECORD_INPUT_MAX,
    // The grammar judges each record that isn't over the limit. The
    // slowest seed, the longest template, took 232 ms in the fuzz build
    // on a laptop, and one filled up to 65,536 octets with later fields
    // 265 ms: under a seventh of 2 s, for a CI runner 3 times as slow.
    timeout_s: 2,
    rss_limit_mb: RSS_LIMIT_MB,
    malloc_limit_mb: MALLOC_LIMIT_MB,
    grammar: None,
    run: tree_targets::record,
    kinds: tree_targets::RECORD_KINDS,
    kinds_of: tree_targets::record_kinds,
    seeds: tree_targets::record_seeds,
    dict: dict::tree_record,
};

/// The reader of a policy decision point's answers (C31), against a model of
/// ADR 0085's rules over `serde_json` ([`authzen_targets`]).
pub const AUTHZEN_ANSWER: Target = Target {
    name: "authzen-answer",
    chunk: "C31",
    adr: "0085, rules 6 to 8; 0068, rules 4 and 5",
    paths: &[
        "crates/authzen",
        "grammars/authzen.abnf",
        "grammars/authzen.vectors",
    ],
    // The grammars its own uses, the matcher, and the two crates whose
    // parsers it calls: the I-JSON check, action strings and object IDs.
    extra_paths: &[
        "crates/abnf",
        "crates/idl-rt",
        "crates/object-id",
        "grammars/core.abnf",
        "grammars/json.abnf",
        "grammars/names.abnf",
        "grammars/object-id.abnf",
    ],
    // One octet that says how to read the answer, and an answer of the
    // longest length, and 1 KiB.
    max_len: 1 + aspis_authzen::MAX_TEXT + KIB,
    // The slowest seed, `long-names`, took 26 ms in the test build
    // (`tests/bounds.rs`), and its like 36 ms in the fuzz binary.
    timeout_s: TIMEOUT_S,
    rss_limit_mb: RSS_LIMIT_MB,
    malloc_limit_mb: MALLOC_LIMIT_MB,
    // Only one way: the reader takes more than the grammar does.
    grammar: None,
    run: authzen_targets::answer,
    kinds: authzen_targets::ANSWER_KINDS,
    kinds_of: authzen_targets::answer_kinds,
    seeds: authzen_targets::answer_seeds,
    dict: dict::authzen_answer,
};

/// The key service's slot and rows (C25; [`key_targets`]). Its grammar is
/// the generated one of `aspis.keys.record/1`, so `grammar` is None, as for
/// `tree-record`.
pub const KEY_RECORD: Target = Target {
    name: "key-record",
    chunk: "C25",
    adr: "0086, rules 2 to 4; 0068, rules 4 and 5",
    paths: &["crates/keys"],
    // The slot's seal, the reference matcher, what the interface's binding is
    // made of, the realm's name, and the keys of the seeds.
    extra_paths: &[
        "crates/seal/src/slot.rs",
        "crates/abnf",
        "crates/interfaces",
        "crates/idl-rt",
        "crates/idl",
        "tools/idlc",
        "interfaces/aspis/keys/record",
        "grammars/core.abnf",
        "crates/object-id",
        "crates/crypto",
        "crates/x509/src/name.rs",
        "crates/x509/tests/data/keys.json",
        "Cargo.toml",
    ],
    max_len: key_targets::RECORD_MAX,
    timeout_s: TIMEOUT_S,
    rss_limit_mb: RSS_LIMIT_MB,
    malloc_limit_mb: MALLOC_LIMIT_MB,
    grammar: None,
    run: key_targets::record,
    kinds: key_targets::RECORD_KINDS,
    kinds_of: key_targets::record_kinds,
    seeds: key_targets::record_seeds,
    dict: dict::key_record,
};

/// What a node asks its realm's CA for, and what a CA answers (C36;
/// [`ca_targets`]). Its layouts are the target's own, written from
/// `aspis.ca/1`, whose grammar the `idl-` targets hold the binding to.
pub const CA_REQUEST: Target = Target {
    name: "ca-request",
    chunk: "C36",
    adr: "0095, rules 2 and 7; 0087, rule 8; 0068, rules 4 and 5",
    paths: &["crates/registry", "crates/node-identity"],
    // What both checks are made of, the statement, and the realm that signs
    // the good ones.
    extra_paths: &[
        "crates/keys/src/succession.rs",
        "crates/x509",
        "crates/tree",
        "crates/tree-replica",
        "crates/crypto",
        "crates/object-id",
        "crates/ceremony",
        "crates/interfaces",
        "crates/idl-rt",
        "crates/idl",
        "tools/idlc",
        "interfaces/aspis/ca",
        "interfaces/aspis/registry",
        "interfaces/aspis/tree/record",
        "Cargo.toml",
    ],
    max_len: ca_targets::CA_MAX,
    timeout_s: TIMEOUT_S,
    rss_limit_mb: RSS_LIMIT_MB,
    malloc_limit_mb: MALLOC_LIMIT_MB,
    grammar: None,
    run: ca_targets::ca_request,
    kinds: ca_targets::CA_KINDS,
    kinds_of: ca_targets::ca_kinds,
    seeds: ca_targets::ca_seeds,
    dict: dict::ca_request,
};

/// A frame from a network, against smoltcp's codec (C75;
/// [`net_targets`]).
pub const NET_FRAME: Target = Target {
    name: "net-frame",
    chunk: "C75",
    adr: "0089, rule 2; 0068, rules 4 and 5",
    paths: &["crates/net"],
    extra_paths: &[],
    max_len: net_targets::FRAME_MAX,
    timeout_s: TIMEOUT_S,
    rss_limit_mb: RSS_LIMIT_MB,
    malloc_limit_mb: MALLOC_LIMIT_MB,
    grammar: None,
    run: net_targets::frame,
    kinds: &net_targets::FRAME_KINDS,
    kinds_of: net_targets::frame_kinds,
    seeds: net_targets::frame_seeds,
    dict: dict::net_frame,
};

/// Frames, sends and jumps of the clock for the network's stack, watched as
/// in the seeded tests (C75; [`net_targets`]).
pub const NET_STACK: Target = Target {
    name: "net-stack",
    chunk: "C75",
    adr: "0089, rules 3 and 12 to 14; 0068, rules 4 and 5",
    paths: &["crates/net"],
    // The hash that makes identifiers and random numbers.
    extra_paths: &["crates/crypto", "Cargo.toml"],
    max_len: aspis_net::testing::script::INPUT_MAX,
    timeout_s: TIMEOUT_S,
    rss_limit_mb: RSS_LIMIT_MB,
    malloc_limit_mb: MALLOC_LIMIT_MB,
    grammar: None,
    run: net_targets::stack,
    kinds: aspis_net::testing::script::KINDS,
    kinds_of: aspis_net::testing::script::run,
    seeds: aspis_net::testing::script::seeds,
    dict: dict::net_frame,
};

/// A message from a DHCPv6 server, against a second reader (C75;
/// [`net_targets`]).
pub const NET_DHCP: Target = Target {
    name: "net-dhcp",
    chunk: "C75",
    adr: "0089, rules 2 and 11; 0068, rules 4 and 5",
    paths: &["crates/net"],
    // Not aspis-crypto: the exchange's names are fixed, and no hash is made.
    extra_paths: &[],
    max_len: net_targets::DHCP_MAX,
    timeout_s: TIMEOUT_S,
    rss_limit_mb: RSS_LIMIT_MB,
    malloc_limit_mb: MALLOC_LIMIT_MB,
    grammar: None,
    run: net_targets::dhcp,
    kinds: &net_targets::DHCP_KINDS,
    kinds_of: net_targets::dhcp_kinds,
    seeds: net_targets::dhcp_seeds,
    dict: dict::net_dhcp,
};

/// What a peer's datagrams do to an endpoint and a connection of the
/// vendored quinn-proto, under keys that the target knows (C29;
/// [`quic_targets`]). QUIC has no ABNF here: RFC 9000's own notation
/// describes it.
pub const QUIC_DATAGRAM: Target = Target {
    name: "quic-datagram",
    chunk: "C29",
    adr: "0064, rule 12; 0068, rules 2, 4 and 5",
    paths: &["third_party/quinn-proto", "crates/quic-std"],
    extra_paths: &["Cargo.toml"],
    max_len: quic_targets::INPUT_MAX,
    timeout_s: TIMEOUT_S,
    rss_limit_mb: RSS_LIMIT_MB,
    malloc_limit_mb: MALLOC_LIMIT_MB,
    grammar: None,
    run: quic_targets::datagram,
    kinds: quic_targets::DATAGRAM_KINDS,
    kinds_of: quic_targets::datagram_kinds,
    seeds: quic_targets::datagram_seeds,
    dict: quic_targets::datagram_dict,
};

/// A TLS handshake of `aspis-quic`'s, both ends of it, with changed
/// messages and with answers that are late, wrong or missing (C29;
/// [`quic_handshake_target`]). TLS has no ABNF: RFC 9846's own notation
/// describes it.
pub const QUIC_HANDSHAKE: Target = Target {
    name: "quic-handshake",
    chunk: "C29",
    adr: "0003, rule 5; 0068, rules 2, 4 and 5; 0069, rule 1",
    paths: &["crates/quic"],
    // The cryptography, and the versions of rustls and of what is below.
    extra_paths: &["crates/crypto", "Cargo.toml"],
    max_len: quic_handshake_target::INPUT_MAX,
    timeout_s: TIMEOUT_S,
    rss_limit_mb: RSS_LIMIT_MB,
    malloc_limit_mb: MALLOC_LIMIT_MB,
    grammar: None,
    run: quic_handshake_target::handshake,
    kinds: quic_handshake_target::KINDS,
    kinds_of: quic_handshake_target::handshake_kinds,
    seeds: quic_handshake_target::handshake_seeds,
    dict: quic_handshake_target::handshake_dict,
};

/// What the `rpc-` targets test: the wire format between nodes, its grammar
/// and its vectors.
const RPC_PATHS: &[&str] = &[
    "crates/rpc",
    "grammars/call-header.abnf",
    "grammars/call-header.vectors",
];

/// What `aspis-rpc` builds on: the core grammar, the wire codecs and the
/// messages of kernel IPC.
const RPC_EXTRA_PATHS: &[&str] = &["grammars/core.abnf", "crates/idl-rt", "crates/call"];

/// A frame between nodes, its head in pieces, a capability descriptor, and
/// the bodies of the methods between network servers (C29;
/// [`rpc_targets`]). Its `grammar` is the frame's; the oracle holds the
/// decoders to seven of the grammar's rules.
pub const RPC_FRAME: Target = Target {
    name: "rpc-frame",
    chunk: "C29",
    adr: "0064, rules 8, 12 and 14; 0066, rule 4; 0068, rules 4 and 5",
    paths: RPC_PATHS,
    extra_paths: RPC_EXTRA_PATHS,
    max_len: rpc_targets::FRAME_MAX,
    timeout_s: TIMEOUT_S,
    rss_limit_mb: RSS_LIMIT_MB,
    malloc_limit_mb: MALLOC_LIMIT_MB,
    grammar: Some(("call-header", "rpc-frame")),
    run: rpc_targets::frame,
    kinds: rpc_targets::FRAME_KINDS,
    kinds_of: rpc_targets::frame_kinds,
    seeds: rpc_targets::frame_seeds,
    dict: dict::rpc,
};

/// A message from kernel IPC to RPC and back, and a frame the other way
/// (C29; [`rpc_targets`]).
pub const RPC_TRANSLATE: Target = Target {
    name: "rpc-translate",
    chunk: "C29",
    adr: "0064, rule 13; 0071, rule 7; 0068, rules 4 to 6",
    paths: RPC_PATHS,
    extra_paths: RPC_EXTRA_PATHS,
    max_len: rpc_targets::TRANSLATE_MAX,
    timeout_s: TIMEOUT_S,
    rss_limit_mb: RSS_LIMIT_MB,
    malloc_limit_mb: MALLOC_LIMIT_MB,
    grammar: Some(("call-header", "rpc-frame")),
    run: rpc_targets::translate,
    kinds: rpc_targets::TRANSLATE_KINDS,
    kinds_of: rpc_targets::translate_kinds,
    seeds: rpc_targets::translate_seeds,
    dict: dict::rpc,
};

/// What the authorization service stores beside the tree (C30a;
/// [`authz_targets`]). A part of a log's entry is judged by the generated
/// grammar of `aspis.audit/1`, and a root's body by the tree's, so `grammar`
/// is None, as for `tree-record`.
pub const AUTHZ_STATE: Target = Target {
    name: "authz-state",
    chunk: "C30a",
    adr: "0084, rules 3 and 11; 0068, rules 4 and 5",
    paths: &["crates/authz"],
    // The tree's hashes and roots, the reference matcher and the two
    // grammars, and what the interface's binding is made of.
    extra_paths: &[
        "crates/tree",
        "grammars/authorization-tree.abnf",
        "crates/abnf",
        "crates/interfaces",
        "crates/idl-rt",
        "crates/idl",
        "tools/idlc",
        "interfaces/aspis/audit",
        "interfaces/aspis/time/date",
        "grammars/core.abnf",
        "crates/object-id",
        "crates/crypto",
        "Cargo.toml",
    ],
    max_len: authz_targets::STATE_MAX,
    timeout_s: TIMEOUT_S,
    rss_limit_mb: RSS_LIMIT_MB,
    malloc_limit_mb: MALLOC_LIMIT_MB,
    grammar: None,
    run: authz_targets::state,
    kinds: authz_targets::STATE_KINDS,
    kinds_of: authz_targets::state_kinds,
    seeds: authz_targets::state_seeds,
    dict: dict::authz_state,
};

/// An encrypted copy of a crashed server's memory, its head, and eschatology,
/// the partition of a disk that it lies in, with that one's own head (C85; [`crash_targets`]). A head's form is judged by the
/// generated grammar of `aspis.crash.record/1`, so `grammar` is None, as for
/// `key-record`.
pub const CRASH_COPY: Target = Target {
    name: "crash-copy",
    chunk: "C85",
    adr: "0098, rules 3 to 8 and 11; 0068, rules 4 and 5",
    paths: &["crates/crash-copy"],
    // The reference matcher, what the interface's binding is made of, the
    // cryptography, and the writer of the core files.
    extra_paths: &[
        "crates/abnf",
        "crates/interfaces",
        "crates/idl-rt",
        "crates/idl",
        "tools/idlc",
        "interfaces/aspis/crash/record",
        "interfaces/aspis/time/date",
        "grammars/core.abnf",
        "crates/core-dump",
        "crates/crypto",
        "Cargo.toml",
    ],
    max_len: crash_targets::CRASH_MAX,
    timeout_s: TIMEOUT_S,
    rss_limit_mb: RSS_LIMIT_MB,
    malloc_limit_mb: MALLOC_LIMIT_MB,
    grammar: None,
    run: crash_targets::crash_copy,
    kinds: crash_targets::CRASH_KINDS,
    kinds_of: crash_targets::crash_kinds,
    seeds: crash_targets::crash_seeds,
    dict: dict::crash_copy,
};

/// What another node does to the calls of a network server, with two
/// managers behind it (C29; [`rpc_peer_target`]). What it says is made of
/// frames, whose grammar `rpc-frame` tests, so `grammar` is None.
pub const RPC_PEER: Target = Target {
    name: "rpc-peer",
    chunk: "C29",
    adr: "0064, rules 12 to 14; 0066, rule 4; 0068, rules 2, 4 and 5",
    paths: &["crates/rpc"],
    // Below the calls are the connections. The managers and the client are
    // made of the runtime, and the peers' names of certificates.
    extra_paths: &[
        "crates/call",
        "crates/idl-rt",
        "crates/interfaces",
        "interfaces/aspis/bind",
        "crates/net",
        "crates/quic",
        "crates/quic-std",
        "third_party/quinn-proto",
        "crates/x509",
        "crates/object-id",
        "crates/crypto",
        "Cargo.toml",
    ],
    max_len: rpc_peer_target::INPUT_MAX,
    timeout_s: TIMEOUT_S,
    rss_limit_mb: RSS_LIMIT_MB,
    malloc_limit_mb: MALLOC_LIMIT_MB,
    grammar: None,
    run: rpc_peer_target::peer,
    kinds: rpc_peer_target::PEER_KINDS,
    kinds_of: rpc_peer_target::peer_kinds,
    seeds: rpc_peer_target::peer_seeds,
    dict: rpc_peer_target::peer_dict,
};

/// What an operator sets for a node's network (C75;
/// [`net_settings_target`]).
pub const NET_SETTINGS: Target = Target {
    name: "net-settings",
    chunk: "C75",
    adr: "0089, rules 6 and 11; 0068, rules 1, 4 and 5",
    paths: &[
        "crates/net",
        "grammars/net-settings.abnf",
        "grammars/net-settings.vectors",
    ],
    // The grammar takes an authority's rules from the ID's, which the parser
    // calls too.
    extra_paths: &["crates/abnf", "crates/object-id", "grammars/object-id.abnf"],
    max_len: net_settings_target::SETTINGS_MAX,
    timeout_s: TIMEOUT_S,
    rss_limit_mb: RSS_LIMIT_MB,
    malloc_limit_mb: MALLOC_LIMIT_MB,
    grammar: Some(("net-settings", "net-setting")),
    run: net_settings_target::settings,
    kinds: net_settings_target::SETTINGS_KINDS,
    kinds_of: net_settings_target::settings_kinds,
    seeds: net_settings_target::settings_seeds,
    dict: dict::net_settings,
};

/// The text of a policy, and the context of a request, on their way to Cedar
/// (C26a; [`policy_targets`]). Cedar's language is another project's, and a
/// policy's text is no protocol, so `grammar` is None.
pub const POLICY_TEXT: Target = Target {
    name: "policy-text",
    chunk: "C26a",
    adr: "0090, rule 9; 0068, rules 2, 4 and 5",
    paths: &["std-programs/policy-load"],
    // The versions that it is built with there, and the policies that ship.
    extra_paths: &["std-programs/Cargo.toml", "crates/ceremony/policies"],
    max_len: policy_targets::TEXT_MAX,
    // The slowest seed, `worst-open-then-numbers`, is read twice: 126 ms in
    // the test build and 221 ms in the fuzz binary, on the development Mac.
    timeout_s: 2,
    rss_limit_mb: RSS_LIMIT_MB,
    // The most is 6.1 MiB, for `worst-heap`.
    malloc_limit_mb: policy_targets::HEAP_MIB,
    grammar: None,
    run: policy_targets::text,
    kinds: policy_targets::TEXT_KINDS,
    kinds_of: policy_targets::text_kinds,
    seeds: policy_targets::text_seeds,
    dict: dict::policy_text,
};

/// A server's log ring and its counters' page, as the log service reads them
/// (C74a; [`log_target`]). Whether some octets are a record is the generated
/// grammar of `aspis.log/1` to say, so `grammar` is None, as for
/// `key-record`.
pub const LOG_RING: Target = Target {
    name: "log-ring",
    chunk: "C74a",
    adr: "0042, rule 5; 0068, rules 1, 4 and 5",
    paths: &["crates/log"],
    // The reference matcher, and what the interface's binding is made of.
    extra_paths: &[
        "crates/abnf",
        "crates/interfaces",
        "crates/idl-rt",
        "crates/idl",
        "tools/idlc",
        "interfaces/aspis/log",
        "interfaces/aspis/time/date",
        "grammars/core.abnf",
    ],
    max_len: log_target::LOG_MAX,
    timeout_s: TIMEOUT_S,
    rss_limit_mb: RSS_LIMIT_MB,
    malloc_limit_mb: MALLOC_LIMIT_MB,
    grammar: None,
    run: log_target::log_ring,
    kinds: log_target::LOG_KINDS,
    kinds_of: log_target::log_kinds,
    seeds: log_target::log_seeds,
    dict: dict::log_ring,
};

/// The pages of the object in which the log service keeps the node's logs,
/// and the cursor of whoever reads them (C74a; [`log_kept_target`]). As for
/// `log-ring`, the generated grammar says only what a record is.
pub const LOG_KEPT: Target = Target {
    name: "log-kept",
    chunk: "C74a",
    adr: "0068, rules 1, 4 and 5",
    paths: &["crates/log-service"],
    extra_paths: &[
        "crates/log",
        "crates/abnf",
        "crates/interfaces",
        "crates/idl-rt",
        "crates/idl",
        "tools/idlc",
        "interfaces/aspis/log",
        "interfaces/aspis/time/date",
        "grammars/core.abnf",
        "crates/object-id",
    ],
    max_len: log_kept_target::KEPT_MAX,
    timeout_s: TIMEOUT_S,
    rss_limit_mb: RSS_LIMIT_MB,
    malloc_limit_mb: MALLOC_LIMIT_MB,
    grammar: None,
    run: log_kept_target::log_kept,
    kinds: log_kept_target::KEPT_KINDS,
    kinds_of: log_kept_target::kept_kinds,
    seeds: log_kept_target::kept_seeds,
    dict: dict::log_kept,
};

/// The reader of what managers ask the policy decision point (C32), against a
/// model over `serde_json` and against `aspis-authzen`'s writer
/// ([`request_target`]).
pub const AUTHZEN_REQUEST: Target = Target {
    name: "authzen-request",
    chunk: "C32",
    adr: "0085, rules 6 and 7; 0068, rules 4 and 5",
    paths: &["crates/policy"],
    // The writer, whose walks over a value the reader uses, and what
    // `authzen-answer` has for the same reasons.
    extra_paths: &[
        "crates/authzen",
        "crates/abnf",
        "crates/idl-rt",
        "crates/object-id",
        "grammars/authzen.abnf",
        "grammars/authzen.vectors",
        "grammars/core.abnf",
        "grammars/json.abnf",
        "grammars/names.abnf",
        "grammars/object-id.abnf",
    ],
    // One octet that says how to read the request, and a request of the
    // longest length, and 1 KiB.
    max_len: 1 + aspis_authzen::MAX_TEXT + KIB,
    timeout_s: TIMEOUT_S,
    rss_limit_mb: RSS_LIMIT_MB,
    malloc_limit_mb: MALLOC_LIMIT_MB,
    // Only one way: the reader takes more than the grammar does.
    grammar: None,
    run: request_target::request,
    kinds: request_target::REQUEST_KINDS,
    kinds_of: request_target::request_kinds,
    seeds: request_target::request_seeds,
    dict: dict::authzen_request,
};

/// The text of a Cedar schema fragment, and the forms of policies that the
/// policy service refuses (C33; [`schema_targets`]). As with [`POLICY_TEXT`],
/// `grammar` is None.
pub const SCHEMA_TEXT: Target = Target {
    name: "schema-text",
    chunk: "C33",
    adr: "0090, rule 9; 0092, rules 6, 8 and 11; 0068, rules 2, 4 and 5",
    paths: &["std-programs/policy-load"],
    // The versions that it is built with there, the policies that ship, and
    // the fragments of the realm that a text is put into.
    extra_paths: &[
        "std-programs/Cargo.toml",
        "crates/ceremony/policies",
        "interfaces/aspis/pdp/v1.cedarschema",
        "interfaces/aspis/directory/v1.cedarschema",
        "interfaces/aspis/policy/v1.cedarschema",
        "interfaces/aspis/ca/v1.cedarschema",
        "interfaces/aspis/registry/v1.cedarschema",
        "interfaces/aspis/people/v1.cedarschema",
        "interfaces/aspis/node/v1.cedarschema",
        "interfaces/aspis/settings/v1.cedarschema",
        "crates/idl/tests/data/interfaces/org/example/shelf/v1.cedarschema",
    ],
    max_len: schema_targets::SCHEMA_MAX,
    timeout_s: 2,
    rss_limit_mb: RSS_LIMIT_MB,
    malloc_limit_mb: schema_targets::HEAP_MIB,
    grammar: None,
    run: schema_targets::schema,
    kinds: schema_targets::SCHEMA_KINDS,
    kinds_of: schema_targets::schema_kinds,
    seeds: schema_targets::schema_seeds,
    dict: dict::schema_text,
};

/// The reader of the realm's three tokens (C37), against its grammar and a
/// second reader over `serde_json` ([`token_read_target`]).
pub const TOKEN_READ: Target = Target {
    name: "token-read",
    chunk: "C37",
    adr: "0099, rules 1 to 5; 0068, rules 1, 4 and 5",
    paths: &[
        "crates/token",
        "grammars/token.abnf",
        "grammars/token.vectors",
    ],
    // The parsers of the values, which are targets of their own, the
    // composite's lengths, and what the grammar uses.
    extra_paths: &[
        "crates/abnf",
        "crates/crypto",
        "crates/idl-rt",
        "crates/object-id",
        "crates/x509/src/identity.rs",
        "crates/x509/src/name.rs",
        // The version of `base64ct`.
        "Cargo.toml",
        "grammars/core.abnf",
        "grammars/identity-uri.abnf",
        "grammars/json.abnf",
        "grammars/names.abnf",
        "grammars/object-id.abnf",
    ],
    max_len: token_read_target::READ_MAX,
    timeout_s: TIMEOUT_S,
    rss_limit_mb: RSS_LIMIT_MB,
    malloc_limit_mb: MALLOC_LIMIT_MB,
    grammar: Some(("token", "token")),
    run: token_read_target::read,
    kinds: token_read_target::READ_KINDS,
    kinds_of: token_read_target::read_kinds,
    seeds: token_read_target::read_seeds,
    dict: dict::token_read,
};

/// Three tokens before the checker, with a stand-in for signatures (C37),
/// against a second checker written from the record's rules
/// ([`token_check_target`]).
pub const TOKEN_CHECK: Target = Target {
    name: "token-check",
    chunk: "C37",
    adr: "0099, rules 5 to 9, 11 and 12; 0068, rules 1, 4 and 5",
    paths: &["crates/token"],
    // The parsers of the values, the hashes and the lengths, and the test
    // keys.
    extra_paths: &[
        "crates/crypto",
        "crates/idl-rt",
        "crates/object-id",
        "crates/x509/src/identity.rs",
        "crates/x509/src/name.rs",
        "crates/x509/tests/data/keys.json",
        // The version of `base64ct`.
        "Cargo.toml",
    ],
    max_len: token_check_target::CHECK_MAX,
    timeout_s: TIMEOUT_S,
    rss_limit_mb: RSS_LIMIT_MB,
    malloc_limit_mb: MALLOC_LIMIT_MB,
    // What a token may say is `token-read`'s.
    grammar: None,
    run: token_check_target::check,
    kinds: token_check_target::CHECK_KINDS,
    kinds_of: token_check_target::check_kinds,
    seeds: token_check_target::check_seeds,
    dict: dict::token_check,
};

/// Any path with any transform, fill rule, clip and paint, drawn by the
/// library that the display's text and pictures go through (C44a;
/// [`raster_target`]). SVG documents have `svg-operations`, and fonts
/// `font-file`.
pub const RASTER_PATH: Target = Target {
    name: "raster-path",
    chunk: "C44",
    adr: "0010, rules 10 and 11; 0068, rules 1, 4 and 5",
    paths: &["crates/raster"],
    extra_paths: &[],
    max_len: raster_target::RASTER_MAX,
    timeout_s: TIMEOUT_S,
    rss_limit_mb: RSS_LIMIT_MB,
    malloc_limit_mb: raster_target::HEAP_MIB,
    grammar: None,
    run: raster_target::raster_path,
    kinds: raster_target::RASTER_KINDS,
    kinds_of: raster_target::raster_kinds,
    seeds: raster_target::raster_seeds,
    dict: dict::raster_path,
};

/// Any batches of operations on an SVG document, with drawings and searches
/// between them, as a client of the display sends them (C44a;
/// [`svg_target`]), in the wire encoding of `aspis.surface`'s operations.
pub const SVG_OPERATIONS: Target = Target {
    name: "svg-operations",
    chunk: "C44",
    adr: "0010, rules 7, 10 and 11; 0068, rules 1, 4 and 5",
    paths: &["crates/svg", "crates/raster"],
    extra_paths: &[
        "interfaces/aspis/surface",
        "crates/display-svg/src/batch.rs",
    ],
    max_len: svg_target::SVG_MAX,
    timeout_s: TIMEOUT_S,
    rss_limit_mb: RSS_LIMIT_MB,
    malloc_limit_mb: svg_target::HEAP_MIB,
    grammar: None,
    run: svg_target::svg_operations,
    kinds: svg_target::SVG_KINDS,
    kinds_of: svg_target::svg_kinds,
    seeds: svg_target::svg_seeds,
    dict: dict::svg_operations,
};

/// Any octets as a font file, all that the font library can be asked about them,
/// and the letters that whoever draws makes of its answers (C44;
/// [`font_target`]).
pub const FONT_FILE: Target = Target {
    name: "font-file",
    chunk: "C44",
    adr: "0010, rule 11; 0068, rules 1, 4 and 5",
    paths: &["crates/fonts", "crates/font-info", "crates/text"],
    // What it is drawn with.
    extra_paths: &["crates/svg/src/work.rs", "crates/raster"],
    max_len: font_target::FONT_MAX,
    timeout_s: TIMEOUT_S,
    rss_limit_mb: RSS_LIMIT_MB,
    malloc_limit_mb: font_target::HEAP_MIB,
    grammar: None,
    run: font_target::font_file,
    kinds: font_target::FONT_KINDS,
    kinds_of: font_target::font_kinds,
    seeds: font_target::font_seeds,
    dict: dict::font_file,
};

/// What the font service and whoever draws tell each other, with either of them
/// hostile (C44; [`font_calls_target`]).
pub const FONT_CALLS: Target = Target {
    name: "font-calls",
    chunk: "C44",
    adr: "0010, rule 11; 0068, rules 1, 4 and 5",
    paths: &["crates/fonts", "crates/font-info", "crates/text"],
    extra_paths: &[
        "interfaces/aspis/font",
        "crates/svg/src/work.rs",
        "crates/raster",
    ],
    max_len: font_calls_target::CALLS_MAX,
    timeout_s: TIMEOUT_S,
    rss_limit_mb: RSS_LIMIT_MB,
    malloc_limit_mb: font_calls_target::HEAP_MIB,
    grammar: None,
    run: font_calls_target::font_calls,
    kinds: font_calls_target::CALLS_KINDS,
    kinds_of: font_calls_target::calls_kinds,
    seeds: font_calls_target::calls_seeds,
    dict: dict::font_calls,
};

/// Display SVG's surfaces, the focus and the attention key (C45a, step D1), by a
/// script that both halves of the server run, against the crate's tests' model
/// ([`surface_target`]).
pub const SURFACE_BATCH: Target = Target {
    name: "surface-batch",
    chunk: "C45a",
    adr: "0103, rules 5 to 14; 0010, rules 7 to 9 and 11",
    // Its document is the tests', but the pixels to draw are counted by these.
    paths: &["crates/display-svg", "crates/svg", "crates/raster"],
    extra_paths: &["interfaces/aspis/surface", "interfaces/aspis/screen"],
    max_len: surface_target::SURFACE_MAX,
    timeout_s: TIMEOUT_S,
    rss_limit_mb: RSS_LIMIT_MB,
    malloc_limit_mb: MALLOC_LIMIT_MB,
    grammar: None,
    run: surface_target::surface,
    kinds: surface_target::SURFACE_KINDS,
    kinds_of: surface_target::surface_kinds,
    seeds: surface_target::surface_seeds,
    dict: dict::surface_batch,
};

/// Keyboards and pointers (C86): what their drivers push, in which order, and
/// what comes out, by a script, against a model ([`input_target`]).
pub const INPUT_EVENTS: Target = Target {
    name: "input-events",
    chunk: "C86",
    adr: "0100 (proposed), rules 1 to 10; 0068, rules 1, 4 and 5",
    paths: &["crates/input"],
    extra_paths: &["interfaces/aspis/input/source"],
    max_len: input_target::INPUT_MAX + KIB,
    timeout_s: TIMEOUT_S,
    rss_limit_mb: RSS_LIMIT_MB,
    malloc_limit_mb: MALLOC_LIMIT_MB,
    grammar: None,
    run: input_target::events,
    kinds: input_target::INPUT_KINDS,
    kinds_of: input_target::events_kinds,
    seeds: input_target::events_seeds,
    dict: dict::input_events,
};

/// Whatever programs write into a window and a person does with it, over the
/// text that the display manager shows (C46; [`pad_target`]).
pub const PAD_CONTENT: Target = Target {
    name: "pad-content",
    chunk: "C46",
    adr: "0068, rules 1, 4 and 5",
    paths: &["crates/pad"],
    extra_paths: &[],
    max_len: pad_target::PAD_MAX,
    // 64 pictures of the widest windows, two thirds of it the crate's own
    // work: 0.7 to 0.8 s in the fuzz build on a laptop
    // (`pad_target::costliest`), and a runner is up to four times as slow.
    timeout_s: 4,
    rss_limit_mb: RSS_LIMIT_MB,
    malloc_limit_mb: pad_target::HEAP_MIB,
    grammar: None,
    run: pad_target::pad_content,
    kinds: pad_target::PAD_KINDS,
    kinds_of: pad_target::pad_kinds,
    seeds: pad_target::pad_seeds,
    dict: dict::pad_content,
};

/// What a person types, and what a command shows of what others say (C46;
/// [`words_target`]). The language has no grammar (ADR 0031), so a slow reader
/// in the crate's own tests judges it.
pub const WORDS_LINE: Target = Target {
    name: "words-line",
    chunk: "C46",
    adr: "0068, rules 1, 4 and 5",
    paths: &["crates/words"],
    extra_paths: &[],
    max_len: words_target::WORDS_MAX,
    timeout_s: TIMEOUT_S,
    rss_limit_mb: RSS_LIMIT_MB,
    malloc_limit_mb: words_target::HEAP_MIB,
    grammar: None,
    run: words_target::words_line,
    kinds: words_target::WORDS_KINDS,
    kinds_of: words_target::words_kinds,
    seeds: words_target::words_seeds,
    dict: dict::words_line,
};

/// Whatever a virtio GPU answers, and when, while clients draw (C48;
/// [`virtio_gpu_target`]).
pub const VIRTIO_GPU_ANSWERS: Target = Target {
    name: "virtio-gpu-answers",
    chunk: "C48",
    adr: "0080; 0068, rules 4 and 5",
    paths: &["crates/virtio-gpu", "crates/display", "crates/driver"],
    extra_paths: &[],
    max_len: virtio_gpu_target::GPU_MAX,
    timeout_s: TIMEOUT_S,
    rss_limit_mb: RSS_LIMIT_MB,
    malloc_limit_mb: virtio_gpu_target::HEAP_MIB,
    grammar: None,
    run: virtio_gpu_target::virtio_gpu_answers,
    kinds: virtio_gpu_target::GPU_KINDS,
    kinds_of: virtio_gpu_target::virtio_gpu_kinds,
    seeds: virtio_gpu_target::virtio_gpu_seeds,
    dict: dict::virtio_gpu_answers,
};

/// The SD card of the Raspberry Pi 4 (C63), by a script, with a card that lies
/// ([`sdcard_target`]).
pub const SDCARD_ANSWERS: Target = Target {
    name: "sdcard-answers",
    chunk: "C63",
    adr: "0068, rules 1, 4 and 5",
    paths: &["crates/sdcard"],
    extra_paths: &[],
    max_len: sdcard_target::INPUT_MAX + KIB,
    // The slowest seed took 13 ms in the test build, and 0.5 MiB was the most
    // that any input used. The fuzz binary runs about 240 scripts a second.
    timeout_s: TIMEOUT_S,
    rss_limit_mb: RSS_LIMIT_MB,
    malloc_limit_mb: MALLOC_LIMIT_MB,
    grammar: None,
    run: sdcard_target::answers,
    kinds: sdcard_target::SDCARD_KINDS,
    kinds_of: sdcard_target::answers_kinds,
    seeds: sdcard_target::answers_seeds,
    dict: dict::sdcard_answers,
};

/// Every gate target. A later trust-boundary parser joins with one row
/// here, one file in `fuzz/fuzz_targets/` and one `[[bin]]`. C07's
/// parsers are the four rows `idl-names`, `idl-front-end`, `idl-decode`
/// and `idl-generated`, which wrap C07's own fuzz entry functions, and C08's are the three `crypto-` rows, which wrap
/// `aspis_crypto::fuzz`'s (docs/design/call-language.md, "The harness",
/// for why eight entries are three targets), and C09's is
/// `object-id-text`, appended last so no earlier row changes shard. Each
/// `[kernel]` interface with word codec arms has a row of its own from
/// C17a, the first 13 `idl-kernel-` rows ([`kernel_row`]), appended after C09's
/// for the same reason. The 8 `[kernel]` interfaces whose generated
/// `fuzz::WORD_ARMS` is empty have none
/// ([`idl_targets::KERNEL_WORD_ARMS`]). C17b's loader parsers, the ELF
/// load policy, the startup block and `crates/initfs`, are the three rows
/// after them ([`loader_targets`]), C18's framing codecs are the three
/// `call-` rows after those ([`call_targets`]), and its runtime's five rows
/// come next ([`call_server_target`], [`call_client_target`],
/// [`call_core_targets`]). C20a's `idl-kernel-device` follows them, then
/// C22's three, for the object store and the partition table
/// ([`store_targets`], [`gpt_targets`]), then C20b's two
/// ([`device_targets`]), then C19's `boot-manifest` ([`boot_targets`]), then
/// C23's `names-resolve` and `names-stored` ([`names_target`],
/// [`stored_target`]), then C21's `entropy-core` ([`entropy_targets`]), then
/// C18's `call-reader` ([`call_reader_target`]), apart from its others for
/// the reason above. M4's rows follow: C28's five `x509-` rows
/// ([`x509_targets`]), the authorization tree's three `tree-` rows (C27;
/// [`tree_targets`]), C31's reader of authorization answers
/// ([`authzen_targets`]), the key service's `key-record` (C25;
/// [`key_targets`]), the network's three `net-` rows (C75; [`net_targets`]),
/// C29's two `quic-` rows ([`quic_targets`]) and two `rpc-` rows
/// ([`rpc_targets`]), the authorization service's `authz-state` (C30a;
/// [`authz_targets`]), the crash copies' `crash-copy` (C85;
/// [`crash_targets`]), C34c's `public-cert` ([`public_cert_targets`]),
/// `nts-wire` and `tcp-client` ([`nts_targets`]), C29's `rpc-peer`
/// ([`rpc_peer_target`]), C75's `net-settings` ([`net_settings_target`]),
/// C26a's `policy-text` ([`policy_targets`]), the servers' `log-ring` (C74a;
/// [`log_target`]), the log service's `log-kept` (C74a; [`log_kept_target`]),
/// C36's `ca-request` ([`ca_targets`]), C32's `authzen-request`
/// ([`request_target`]), and C33's `schema-text` ([`schema_targets`]). M6's
/// come after them: C37's `token-read` ([`token_read_target`]) and
/// `token-check` ([`token_check_target`]), C44's `raster-path`
/// ([`raster_target`]) and `svg-operations` ([`svg_target`]), C45a's
/// `surface-batch` ([`surface_target`]), C86's `input-events`
/// ([`input_target`]), and C46's `pad-content` ([`pad_target`]) and
/// `words-line` ([`words_target`]), and C48's `virtio-gpu-answers`
/// ([`virtio_gpu_target`]), the Raspberry Pi 4's `sdcard-answers` (C63;
/// [`sdcard_target`]), and C44's `font-file` ([`font_target`]) and `font-calls`
/// ([`font_calls_target`]), which is last. The order matters: the nightly deals the rows out to its shards in turn ([`harness::in_shard`]), so a row inserted mid-table moves the rows
/// after it to other shards. Each shard restores every shard's corpus cache
/// and keeps its own targets' directories, so a moved target keeps its
/// corpus.
pub const TARGETS: &[Target] = &[
    ABNF_GRAMMAR,
    ABNF_MATCH,
    ABNF_VECTORS,
    ABNF_CONSTRAINT,
    ABNF_GENERATED,
    KARGS_PARSE,
    KARGS_GRUB,
    IDL_NAMES,
    IDL_FRONT_END,
    IDL_DECODE,
    IDL_GENERATED,
    CRYPTO_DECODE,
    CRYPTO_AEAD,
    CRYPTO_DIFFERENTIAL,
    OBJECT_ID_TEXT,
    IDL_KERNEL_ENDPOINT,
    IDL_KERNEL_REPLY,
    IDL_KERNEL_THREAD,
    IDL_KERNEL_CNODE,
    IDL_KERNEL_UNTYPED,
    IDL_KERNEL_ADDRESS_SPACE,
    IDL_KERNEL_MEMORY,
    IDL_KERNEL_PAGER_OBJECT,
    IDL_KERNEL_JOB,
    IDL_KERNEL_LOG_RING,
    IDL_KERNEL_BOOT_FRAMEBUFFER,
    IDL_KERNEL_DEVICE_MEMORY,
    IDL_KERNEL_JOB_MEMORY,
    ELF_LOAD_PLAN,
    STARTUP_BLOCK,
    INITFS_PARSE,
    CALL_HEADER,
    CALL_PROTOCOL,
    CALL_STREAM,
    CALL_SERVER,
    CALL_CLIENT,
    CALL_ENVELOPE,
    CALL_TEXT,
    IDL_BIND,
    IDL_KERNEL_DEVICE,
    STORE_FORMAT,
    STORE_MOUNT,
    GPT_READ,
    PCI_CONFIG,
    VIRTIO_DEVICE,
    BOOT_MANIFEST,
    NAMES_RESOLVE,
    NAMES_STORED,
    ENTROPY_CORE,
    CALL_READER,
    X509_CERTIFICATE,
    X509_REQUEST,
    X509_CRL,
    X509_BUNDLE,
    X509_PATH,
    TREE_PROOF,
    TREE_ROOT,
    TREE_RECORD,
    AUTHZEN_ANSWER,
    KEY_RECORD,
    NET_FRAME,
    NET_STACK,
    NET_DHCP,
    QUIC_DATAGRAM,
    RPC_FRAME,
    RPC_TRANSLATE,
    QUIC_HANDSHAKE,
    AUTHZ_STATE,
    CRASH_COPY,
    PUBLIC_CERT,
    NTS_WIRE,
    TCP_CLIENT,
    RPC_PEER,
    NET_SETTINGS,
    POLICY_TEXT,
    LOG_RING,
    LOG_KEPT,
    CA_REQUEST,
    AUTHZEN_REQUEST,
    SCHEMA_TEXT,
    TOKEN_READ,
    TOKEN_CHECK,
    RASTER_PATH,
    SVG_OPERATIONS,
    SURFACE_BATCH,
    INPUT_EVENTS,
    PAD_CONTENT,
    WORDS_LINE,
    VIRTIO_GPU_ANSWERS,
    SDCARD_ANSWERS,
    FONT_FILE,
    FONT_CALLS,
];

/// The nightly's fuzz shards: `.github/workflows/nightly.yml`'s fuzz
/// matrix runs `--shard i/n` for i from 1 to this, and both workflows
/// restore one corpus cache per shard (`tests/harness.rs` checks both
/// files against it). Twelve, since C48's `virtio-gpu-answers`, hold 8 or
/// 7 of the 92 targets each, so each gets 525 s or the full 600 s inside its
/// shard's 4,200 s budget; a shard past 8 targets fails `nightly_shards`, and a
/// thirteenth comes, at 97 targets (docs/design/call-language.md, "Seams for
/// later", `--shard`).
pub const NIGHTLY_SHARDS: usize = 12;

/// The bins in `fuzz/Cargo.toml` that aren't gate targets: `build` runs
/// them to check the fuzz build's oracle.
pub const PROBES: &[&str] = &["oracle-probe"];

/// A target by name.
pub fn target(name: &str) -> Option<&'static Target> {
    TARGETS.iter().find(|t| t.name == name)
}

/// The oracle probe's entry (`fuzz/fuzz_targets/oracle-probe.rs`). An
/// input starting `overflow` adds past `u8::MAX`, which must panic with
/// overflow checks on; one starting `debug` fails a `debug_assert!`,
/// which must panic with debug assertions on; one starting `alloc` asks
/// for 256 MiB, which the memory bound must refuse. Anything else does
/// nothing.
pub fn oracle_probe(data: &[u8]) {
    if data.starts_with(b"debug") {
        debug_assert!(
            std::hint::black_box(data.is_empty()),
            "aspis-debug-assertions"
        );
    } else if let Some(rest) = data.strip_prefix(b"overflow") {
        let x = std::hint::black_box(rest.len() as u8).wrapping_add(200);
        let y = std::hint::black_box(100u8);
        std::hint::black_box(x + y);
    } else if data.starts_with(b"alloc") {
        let v = std::hint::black_box(vec![1u8; 256 << 20]);
        std::hint::black_box(v.len());
    }
}
