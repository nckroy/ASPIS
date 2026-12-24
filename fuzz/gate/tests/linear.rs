// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Deterministic, linear work with depth limits ("The gate for each
//! target", item 6).
//!
//! - **Budgets.** On the repository's grammars, inputs built to 64 KiB
//!   match within a linear step budget, so the matcher's work on them is
//!   provably linear; on any other grammar the budget refuses superlinear
//!   work (L22). Every repository vector is judged within [`FUZZ_LIMITS`].
//! - **Scaling.** Each parser's processor time on 16n octets is at most 64
//!   times its time on n: linear work gives about 16, quadratic about 256.
//!   The two are timed in turn, and the median of several rounds taken, so
//!   a slow or busy machine gives the same ratio ([`cost::growth`]).
//! - **One that isn't linear.** Cedar's parser, behind `policy-text`, takes
//!   time that grows a little faster than the square of the number of words,
//!   after an error (ADR 0090, rule 9). So it is held to less than the third
//!   power, and what is past the limit on words to linear time, since the
//!   count comes first.
//! - **Depth.** Nesting 64 loads and 65 doesn't; the matcher's depth limit
//!   ends a deep match with `Exhausted::Depth`, without overflowing the
//!   stack.

mod common;

use abnf::{Exhausted, Grammar, GrammarErrorKind, Kind, Limits, LoadOptions, constraint, vectors};
use common::cost;
use fuzz_gate::{
    AGREEMENT_MAX, FUZZ_LIMITS,
    repo::{self, GRAMMARS},
    seeds,
};

/// Counts allocations, so the oracle test can show its peak.
#[global_allocator]
static ALLOC: fuzz_alloc::Bounded = fuzz_alloc::Bounded::unlimited();

/// The allocator's peak and the processor time are process-wide, so this
/// file's tests take turns: another test's allocations would otherwise
/// count against the oracle test's peak, and its work against every cost.
static SERIAL: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn serial() -> std::sync::MutexGuard<'static, ()> {
    SERIAL
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// A step budget linear in the input: 10,000 steps, and 200 an octet.
fn linear_limits() -> Limits {
    Limits {
        steps_base: 10_000,
        steps_per_octet: 200,
        steps_max: u64::MAX,
        ..Limits::default()
    }
}

fn load_with(name: &str, limits: Limits) -> Grammar {
    let g = GRAMMARS.iter().find(|g| g.name == name).unwrap();
    let opts = LoadOptions {
        limits,
        kind: if name == "core" {
            Kind::Core
        } else {
            Kind::Auto
        },
    };
    Grammar::load(name, g.text, &mut repo::resolve, &opts).unwrap()
}

#[test]
fn repository_grammars_match_within_a_linear_budget() {
    let _turn = serial();
    common::on_big_stack(|| {
        let max = 64 << 10;
        let mut words = b"not word".to_vec();
        while words.len() + 2 <= max {
            words.extend_from_slice(b" w");
        }
        // core's `text`: a 4-octet big-endian length, then that many
        // characters, which its constraint holds it to.
        let n = max - 4;
        let mut text = (n as u32).to_be_bytes().to_vec();
        text.extend(vec![b'a'; n]);
        let cases: Vec<(&str, &str, Vec<u8>)> = vec![
            ("kernel-args", "kernel-args", seeds::kargs_line(max)),
            ("constraint", "constraint", words),
            ("core", "text", text),
        ];
        for (grammar, rule, input) in cases {
            let g = load_with(grammar, linear_limits());
            let r = g.rule(rule).unwrap();
            assert_eq!(
                g.matches(r, &input),
                Ok(true),
                "{grammar}/{rule}: {} octets within {} steps an octet",
                input.len(),
                linear_limits().steps_per_octet
            );
            // With its constraints too.
            assert_eq!(
                g.matches_constrained(r, &input, &abnf::Context::default()),
                Ok(true),
                "{grammar}/{rule}: {} octets within {} steps an octet",
                input.len(),
                linear_limits().steps_per_octet
            );
        }
    });
}

/// An IDL file of exactly `n` octets that `idl-file` in idl.abnf accepts:
/// one interface with structs of 64 fields, and its last line padded
/// with spaces before its `}`. The grammar is all these tests ask: at
/// 1 MiB the checker refuses the file with `Code::Limit`, since its
/// canonical form writes every field's position and is over the source
/// limit.
fn idl_file(n: usize) -> Vec<u8> {
    let head = "edition 2026;\n[id(org.example.y), object_id(reserved(0x0301)), version(1.0)]\ninterface y {\n";
    let mut f = head.as_bytes().to_vec();
    let mut k = 0;
    loop {
        let mut s = format!("    struct s{k} {{ ");
        for i in 0..64 {
            s += &format!("f{i}: u32, ");
        }
        s += "}\n";
        if f.len() + s.len() + 2 > n {
            break;
        }
        f.extend_from_slice(s.as_bytes());
        k += 1;
    }
    f.resize(n - 2, b' ');
    f.extend_from_slice(b"}\n");
    f
}

/// The agreement oracles' grammars give a verdict on inputs of
/// [`AGREEMENT_MAX`] octets, accepting and rejecting, within
/// [`ORACLE_LIMITS`](fuzz_gate::ORACLE_LIMITS), within half the targets'
/// memory bound and within their share of the timeout ([`cost::LONGEST`]:
/// half on the laptop, all of it on Linux), so no input up to it is
/// skipped (`oracle::grammar_accepts` panics on one the matcher can't
/// judge).
/// Inputs of 1 MiB, `abnf-constraint`'s longest, are judged here, beside
/// the fuzzer, since one takes longer than the target's timeout.
#[test]
fn the_oracles_judge_their_targets_longest_inputs() {
    let _turn = serial();
    common::on_big_stack(|| {
        let words = |n: usize, tail: &[u8]| {
            let mut w = b"not word".to_vec();
            while w.len() + 2 + tail.len() <= n {
                w.extend_from_slice(b" w");
            }
            w.extend_from_slice(tail);
            w
        };
        let comment = |n: usize| {
            let mut c = b"; constraint: ".to_vec();
            c.extend(words(n - 14, b""));
            c
        };
        let ints = |n: usize| {
            let mut t = b"not one of 1".to_vec();
            while t.len() + 3 <= n {
                t.extend_from_slice(b", 2");
            }
            t
        };
        let mut kargs_bad = seeds::kargs_line(kargs::MAX_LEN - 1);
        kargs_bad.push(b'"');
        // An IDL file of exactly `n` octets that the grammar accepts, and
        // one with a stray octet after its interface.
        let idl_bad = |n: usize| {
            let mut f = idl_file(n - 1);
            f.push(b'x');
            f
        };
        // The longest action reference, from `idl-names`' seeds, and
        // that target's longest input, which no rule takes.
        let action = fuzz_gate::idl_targets::names_seeds()
            .into_iter()
            .find(|(n, _)| n == "names-action-326")
            .unwrap()
            .1;
        let names_max = fuzz_gate::target("idl-names").unwrap().max_len;
        let constraint = fuzz_gate::target("abnf-constraint").unwrap();
        for (n, bounded) in [(AGREEMENT_MAX, true), (constraint.max_len, false)] {
            let mut cases: Vec<(&str, &str, Vec<u8>, bool)> = vec![
                ("constraint", "constraint", words(n, b""), true),
                ("constraint", "constraint", words(n, b"  "), false),
                ("constraint", "constraint", ints(n), true),
                ("constraint", "constraint", vec![b'w'; n], false),
                ("constraint", "constraint-comment", comment(n), true),
                ("constraint", "constraint-comment", ints(n), false),
                (
                    "kernel-args",
                    "kernel-args",
                    seeds::kargs_line(kargs::MAX_LEN),
                    true,
                ),
                ("kernel-args", "kernel-args", kargs_bad.clone(), false),
                // `idl-front-end`'s inputs reach 1 MiB, like
                // `abnf-constraint`'s, so they are judged here at both.
                ("idl", "idl-file", idl_file(n), true),
                ("idl", "idl-file", idl_bad(n), false),
            ];
            // `idl-names`' inputs are at most 1350 octets, under
            // AGREEMENT_MAX, so one size is enough.
            if bounded {
                cases.push(("names", "action-ref", action.clone(), true));
                let dotted = b"a.".repeat(names_max / 2);
                cases.push(("names", "action-ref", dotted.clone(), false));
                cases.push(("names", "name", dotted, false));
            }
            for (grammar, rule, input, want) in cases {
                let g = if bounded {
                    repo::oracle(grammar).unwrap()
                } else {
                    &load_with(
                        grammar,
                        Limits {
                            input_octets: n,
                            memory: 1 << 30,
                            ..fuzz_gate::ORACLE_LIMITS
                        },
                    )
                };
                let what = format!("{grammar}/{rule} on {} octets", input.len());
                let watch = cost::Watch::new(&what);
                let judge = || {
                    g.matches_constrained(g.rule(rule).unwrap(), &input, &abnf::Context::default())
                };
                fuzz_alloc::reset_peak();
                let base = fuzz_alloc::live();
                let mut got = None;
                let first = cost::once(|| got = Some(judge()));
                let peak = fuzz_alloc::peak().saturating_sub(base);
                eprintln!(
                    "{what}, {want}: {:.0} ms of {}, peak {:.1} MiB",
                    first * 1e3,
                    cost::TIME,
                    peak as f64 / f64::from(1u32 << 20)
                );
                assert_eq!(got, Some(Ok(want)), "{what}");
                if bounded {
                    let t = fuzz_gate::TARGETS
                        .iter()
                        .find(|t| t.grammar.is_some_and(|(g, _)| g == grammar))
                        .unwrap();
                    assert!(
                        peak < (t.malloc_limit_mb as usize) << 19,
                        "{grammar}/{rule}: {peak} bytes"
                    );
                    let mut c = cost::cost(&watch, &what, || {
                        std::hint::black_box(judge()).unwrap();
                    });
                    c.once = c.once.max(first);
                    // The fresh processes below have watches of their own.
                    drop(watch);
                    let limit = cost::limit(t, cost::LONGEST);
                    eprintln!(
                        "    costs {:.1} of {:.1} ms",
                        c.secs * 1e3,
                        limit.secs * 1e3
                    );
                    let test = "the_oracles_judge_their_targets_longest_inputs";
                    assert!(
                        !cost::over(c, limit, test),
                        "{what}: {:.0} ms of {}, and {:.0} ms in one run",
                        c.secs * 1e3,
                        cost::TIME,
                        c.once * 1e3
                    );
                }
            }
        }
    });
}

#[test]
fn every_repository_vector_is_judged_within_the_fuzz_limits() {
    let _turn = serial();
    common::on_big_stack(|| {
        for g in GRAMMARS {
            let f = vectors::parse(g.vectors).unwrap();
            let r = vectors::check(repo::loaded(g.name).unwrap(), &f);
            assert_eq!(
                (r.disagree, r.unjudged),
                (0, 0),
                "{}: {:?}",
                g.vectors_path,
                r.results
                    .iter()
                    .filter(|(_, v)| *v != vectors::Verdict::Agrees)
                    .collect::<Vec<_>>()
            );
        }
    });
}

/// Every repository wire vector, read by every module of its interface
/// that knows its minor, is judged by `idl-decode`'s differential within
/// the limits the target matches with ([`WIRE_LIMITS`](fuzz_gate::WIRE_LIMITS)), and agrees: the
/// same claim as for the grammar vectors above.
#[test]
fn every_wire_vector_is_judged() {
    let _turn = serial();
    use fuzz_gate::{idl_repo, idl_targets};
    use idl::{conformance::Judged, schema::Schema};
    common::on_big_stack(|| {
        let mut judged = 0;
        for i in idl_repo::LOADED.iter() {
            for (minor, w) in i.repo.wire.iter().enumerate() {
                let minor = minor as u16;
                let s = Schema::new(&i.checked, minor);
                let g = i.wire_grammar(minor);
                let readers = idl_repo::MODULES.iter().copied().filter(|m| {
                    m.name == i.repo.name && m.major == i.repo.major && m.minor >= minor
                });
                for m in readers {
                    for v in seeds::wire_vectors(w) {
                        let j = idl_targets::differential_of(m, &s, g, &v.rule, v.caps, &v.octets);
                        assert_ne!(
                            j,
                            Judged::Unjudged,
                            "{}:{} read by {}/{}.{}",
                            w.vectors_path,
                            v.line,
                            m.name,
                            m.major,
                            m.minor
                        );
                        judged += 1;
                    }
                }
            }
        }
        eprintln!("{judged} wire vectors judged");
        assert!(judged > 500, "{judged}");
    });
}

/// Measures `f` on `small` and on `large` (16 times as long), and asserts
/// that `large` takes at most 64 times as long.
fn scales_linearly(what: &str, small: &[u8], large: &[u8], f: impl Fn(&[u8])) {
    assert!(large.len() >= 15 * small.len(), "{what}: the inputs");
    let _watch = cost::Watch::new(what);
    let ratio = cost::growth(
        || f(std::hint::black_box(small)),
        || f(std::hint::black_box(large)),
    );
    eprintln!(
        "{what}: {} and {} octets, ratio {ratio:.1}",
        small.len(),
        large.len()
    );
    assert!(
        ratio <= 64.0,
        "{what}: 16 times the input took {ratio:.0} times as long"
    );
}

/// A long alternation of `n` octets, as the loader's limit seeds make.
fn alternation(n: usize) -> Vec<u8> {
    let mut t = b"a = \"x\"".to_vec();
    while t.len() + 6 < n {
        t.extend_from_slice(b" / \"x\"");
    }
    t.push(b'\n');
    t
}

/// About `n` octets of rules, each referring to the next. 256 KiB of
/// them stays under the loader's 16,384 rules.
fn many_rules(n: usize) -> Vec<u8> {
    let mut t = Vec::new();
    let mut i = 0;
    while t.len() + 64 < n {
        t.extend_from_slice(format!("r{i} = \"x\" / r{} \"y\"\n", i + 1).as_bytes());
        i += 1;
    }
    t.extend_from_slice(format!("r{i} = \"z\"\n").as_bytes());
    t
}

fn load(text: &[u8]) {
    let opts = LoadOptions {
        limits: FUZZ_LIMITS,
        kind: Kind::Auto,
    };
    Grammar::load("t", text, &mut repo::resolve, &opts).unwrap();
}

/// The slowest text that is known to read, with a sixteenth of the words
/// that a policy may have and with all. The square would be 256 times the time,
/// and the third power 4,096. It takes about 450, since the parser copies its
/// stack at each try, and that grows too. The bound is the power two and a
/// half. And a text of too
/// many words costs its count alone, as a context costs its one pass.
#[test]
fn policies_scale_below_the_third_power() {
    use aspis_policy_load::{Kind, Policies, Refused, TEXT, VALUES, WORDS, context, worst};
    let _turn = serial();
    common::on_big_stack(|| {
        let load = |text: &str| Policies::new().load(Kind::Policy, "p", text);
        let slowest = |words: usize| {
            let half = (words - aspis_policy_load::count(worst::INSIDE.as_bytes())) / 2;
            format!("{}{}{}", worst::INSIDE, "(".repeat(half), "1 ".repeat(half))
        };
        let (small, large) = (slowest(WORDS / 16), slowest(WORDS));
        for text in [&small, &large] {
            assert!(matches!(load(text), Err(Refused::Unreadable(_))));
        }
        let what = "a policy with an error";
        let _watch = cost::Watch::new(what);
        let ratio = cost::growth(
            || drop(std::hint::black_box(load(&small))),
            || drop(std::hint::black_box(load(&large))),
        );
        eprintln!("{what}: {} and {WORDS} words, ratio {ratio:.1}", WORDS / 16);
        assert!(
            ratio <= 1024.0,
            "{what}: 16 times the words took {ratio:.0} times as long"
        );

        let past = |n: usize| vec![b'('; n];
        scales_linearly(
            "a policy of too many words",
            &past(TEXT / 16),
            &past(TEXT),
            |t| {
                let answer = load(std::str::from_utf8(t).unwrap());
                assert!(matches!(answer, Err(Refused::TooManyWords(_))));
            },
        );
        let list = |n: usize| format!("{{\"a\":[1{}]}}", ",1".repeat(n - 3)).into_bytes();
        scales_linearly("a context", &list(VALUES / 16), &list(VALUES), |t| {
            assert!(context(std::str::from_utf8(t).unwrap()).is_ok());
        });
    });
}

/// A schema fragment has few levels, so its worst error costs in proportion to
/// it: strings where Cedar's parser wants a declaration.
#[test]
fn fragments_scale_linearly() {
    use aspis_policy_load::{
        Schemas, TEXT,
        schema::{FRAGMENT_WORDS, Fault, NoSchema, scan},
    };
    let _turn = serial();
    common::on_big_stack(|| {
        let text = |words: usize| {
            let strings = "\"\" ".repeat(words - 3);
            format!("namespace a {{ {strings}").into_bytes()
        };
        let (small, large) = (text(FRAGMENT_WORDS / 16), text(FRAGMENT_WORDS));
        scales_linearly("a fragment with an error", &small, &large, |t| {
            let answer = Schemas::join([std::str::from_utf8(t).unwrap()]).err();
            let unreadable = |f: &Fault| matches!(f, Fault::Unreadable(_));
            assert!(matches!(answer, Some(NoSchema::Fragment(0, f)) if unreadable(&f)));
        });
        let words = |n: usize| "a ".repeat(n / 2).into_bytes();
        let (small, large) = (words(TEXT / 16), words(TEXT));
        scales_linearly("the count of a fragment's words", &small, &large, |t| {
            assert!(scan(std::str::from_utf8(t).unwrap()).is_ok());
        });
    });
}

/// `surface-batch`, whole: 16 times as many keys, clicks and calls cost no more
/// than 16 times as much, however much waits.
#[test]
fn a_display_servers_events_scale_linearly() {
    use fuzz_gate::surface_target::{SURFACE_MAX, surface};
    let _turn = serial();
    common::on_big_stack(|| {
        // The window manager's next step, a key, a click and a read, each with
        // zeros for what it chooses.
        let script = |n: usize| {
            let steps = [36, 0, 0, 0, 0, 11, 0, 0, 44, 0, 0, 0, 0, 0, 79, 0];
            steps.into_iter().cycle().take(n).collect::<Vec<u8>>()
        };
        let (small, large) = (script(SURFACE_MAX / 16), script(SURFACE_MAX));
        scales_linearly("surface-batch", &small, &large, surface);
    });
}

#[test]
fn parsers_scale_linearly() {
    let _turn = serial();
    common::on_big_stack(|| {
        let line = |n| seeds::kargs_line(n);
        scales_linearly("kargs::parse", &line(256), &line(4096), |l| {
            assert!(kargs::parse(l).all(|a| a.is_ok()));
        });
        let grub = |n: usize| {
            let mut g = b"BOOT_IMAGE=/x ".to_vec();
            while g.len() < n {
                g.extend_from_slice(b"\"a=b c\" d=e\\\\f ");
            }
            g
        };
        scales_linearly("kargs::from_grub", &grub(4096), &grub(65536), |l| {
            let mut out = vec![0u8; l.len() * 2 + 16];
            let mut word = vec![0u8; l.len() + 1];
            kargs::from_grub(l, &mut out, &mut word).unwrap();
        });
        scales_linearly(
            "Grammar::load, an alternation",
            &alternation(64 << 10),
            &alternation(1 << 20),
            load,
        );
        scales_linearly(
            "Grammar::load, many rules",
            &many_rules(16 << 10),
            &many_rules(256 << 10),
            load,
        );
        let words = |n: usize| {
            let mut w = b"not word".to_vec();
            while w.len() < n {
                w.extend_from_slice(b" w");
            }
            w
        };
        scales_linearly("constraint::parse", &words(4096), &words(65536), |t| {
            constraint::parse(std::str::from_utf8(t).unwrap()).unwrap();
        });
        let file = |n: usize| {
            let mut f = b"# rule: a\n".to_vec();
            while f.len() < n {
                f.extend_from_slice(b"ok\tabc\\x20\\t\nerr@b\t\\\"\n");
            }
            f
        };
        scales_linearly("vectors::parse", &file(64 << 10), &file(1 << 20), |t| {
            vectors::parse(t).unwrap();
        });
        // C07's targets, whole: the front end on a file of n members and
        // one of 16n, both within the agreement check's reach, so both
        // run the grammar oracle; then on files of structs either side of
        // it, 65 KiB and 1 MiB, on which only the front end runs. Their
        // fields write their positions, so each canonical form is shorter
        // than its file, and within the source limit.
        let file = |body: String| {
            format!(
                "edition 2026;\n[id(org.example.y), object_id(reserved(0x0301)), version(1.0)]\ninterface y {{\n{body}}}\n"
            )
            .into_bytes()
        };
        let members = |n: usize| file((1..=n).map(|k| format!("    @{k} m{k}();\n")).collect());
        let (small, large) = (members(200), members(3200));
        assert!(large.len() <= AGREEMENT_MAX, "{}", large.len());
        scales_linearly(
            "idl-front-end",
            &small,
            &large,
            fuzz_gate::idl_targets::front_end,
        );
        let structs = |n: usize| {
            let mut body = String::new();
            let mut k = 0;
            while body.len() + 3400 < n {
                body += &format!("    struct s{k} {{ ");
                for f in 0..200 {
                    body += &format!("@{} f{f}: u32, ", f + 1);
                }
                body += "}\n";
                k += 1;
            }
            file(body)
        };
        let (small, large) = (structs(AGREEMENT_MAX + 3400), structs(1 << 20));
        assert!(small.len() > AGREEMENT_MAX, "{}", small.len());
        assert_eq!(fuzz_gate::idl_targets::front_end_kinds(&large), ["ok"]);
        scales_linearly(
            "idl-front-end, past the agreement check",
            &small,
            &large,
            fuzz_gate::idl_targets::front_end,
        );
        // A decoder on a byte string 16 times longer: the catalog's
        // `proof`, at 512 octets and at its bound, 8192. Only the short
        // one is judged a third time with its grammar (`REJUDGE_MAX`),
        // which lowers the ratio by at most a third: quadratic work would
        // still give about 170.
        let (small, large) = proofs(512, 8192);
        scales_linearly("idl-decode", &small, &large, fuzz_gate::idl_targets::decode);
        // C18's framing codecs, whole: their longest inputs are short, so
        // each decoder runs alone too, on a spilled batch's 64 KiB.
        use fuzz_gate::call_targets as call;
        let body = |n: usize| {
            let mut m = vec![1, 2, 0, 0, 0, 1, 1, 0];
            m.resize(n, 0x5A);
            m
        };
        let max = call::HEADER_MAX;
        scales_linearly("call-header", &body(max / 16), &body(max), call::header);
        let batch = |entries: u32| {
            let mut b = vec![call::BATCH];
            b.extend(entries.to_be_bytes());
            for p in 0..u64::from(entries) {
                b.push(2);
                b.extend(p.to_be_bytes());
            }
            b
        };
        let most = (call::STREAM_MAX as u32 - 5) / 9;
        let (small, large) = (batch(most / 16), batch(most));
        scales_linearly("call-stream, a batch", &small, &large, call::stream);
        scales_linearly(
            "StreamBatch::decode",
            &batch(450)[1..],
            &batch(7200)[1..],
            |b| {
                assert_eq!(
                    aspis_call::stream::StreamBatch::decode(b).unwrap().len() as usize,
                    b.len() / 9
                );
            },
        );
        let tail = |fields: u32| {
            let mut b = vec![0];
            b.extend(fields.to_be_bytes());
            for tag in 0..fields as u16 {
                b.extend((tag + 2).to_be_bytes());
                b.extend([0; 4]);
            }
            use aspis_call::protocol::ProtocolMethod::SessionDup;
            call::protocol_input(SessionDup, true, 1, &b)
        };
        let most = (call::PROTOCOL_MAX as u32 - 7) / 6;
        scales_linearly(
            "call-protocol, a tail",
            &tail(most / 16),
            &tail(most),
            call::protocol,
        );
        // C29's frames: a body 16 times longer, and the most descriptors
        // there are, in pieces of one octet.
        use fuzz_gate::rpc_targets as rpc;
        let framed = |n: usize| {
            let mut f = vec![0, 0, 0, 0, 0, 0, 0, 0, 1, 2, 0, 0, 0, 1, 1, 0];
            f.resize(n, 0x5A);
            let length = n as u32 - 4;
            f[..4].copy_from_slice(&length.to_be_bytes());
            f
        };
        let most = rpc::FRAME_MAX - 2;
        let input = |n: usize| [&[0, 0][..], &framed(n)].concat();
        scales_linearly("rpc-frame", &input(most / 16), &input(most), rpc::frame);
        let input = |n: usize| {
            let mut b = vec![1, 0];
            b.resize(rpc::PREFIX, 1);
            b.extend(framed(n - rpc::PREFIX));
            b
        };
        let most = rpc::TRANSLATE_MAX;
        scales_linearly(
            "rpc-translate",
            &input(most / 16),
            &input(most),
            rpc::translate,
        );
        // Its calls: a peer that calls twice, and one that calls 48 times,
        // each refused by the manager, so that nothing is kept.
        use fuzz_gate::rpc_peer_target::{how, peer, step};
        let input = |n: usize| {
            let call = |session: u8, method: u8| {
                let head = [step::CALL, how::ENDS, session, 0, method, 0];
                [&head[..], &[0, u8::from(session != 0)]].concat()
            };
            let mut b = [&[0][..], &call(0, 1)].concat();
            for _ in 0..n {
                b.extend(call(1, 6));
                b.push(0);
            }
            b
        };
        scales_linearly("rpc-peer", &input(2), &input(48), peer);
        // C18's runtime: a server with 16 requests, and with 256, under
        // the same few sessions, IDs and answers kept.
        use fuzz_gate::call_server_target::{RECORDS, Script, op, server};
        let script = |n: usize| {
            let bound = Script::new(0).add(op::SHAPED, &[0, 12, 0, 0, 1, 0, 0, 0]);
            let next = |s: Script, i: usize| s.add(op::SHAPED, &[7, 1, 0, 9, i as u8, 0, 0, 0]);
            (1..n).fold(bound, next).0
        };
        let (small, large) = (script(RECORDS / 16), script(RECORDS));
        scales_linearly("call-server", &small, &large, server);
        // And a stream's reader: a batch of few entries, and of many.
        use fuzz_gate::call_reader_target as stream;
        let long = |entries: u64| {
            let all: Vec<_> = (1..=entries).collect();
            stream::input(0, u32::MAX, &[stream::batch(&all)])
        };
        let most = (stream::READER_MAX as u64 - 19) / 9;
        let (small, large) = (long(most / 16), long(most));
        scales_linearly("call-reader, a batch", &small, &large, stream::reader);
        // C27's records: as many later fields as fit, at a sixteenth of the
        // limit and at the limit.
        use fuzz_gate::tree_targets::{later_fields, record, record_kinds};
        let (small, large) = (later_fields(4_096), later_fields(65_536));
        assert_eq!(record_kinds(&large), ["later-field", "realm"]);
        scales_linearly("tree-record, later fields", &small, &large, record);
    });
}

/// `idl-decode` inputs of aspis.catalog/1.1's register request, with its
/// `proof` `small` and `large` octets long: built from its bound seed,
/// which `tests/targets.rs` holds to be there.
fn proofs(small: usize, large: usize) -> (Vec<u8>, Vec<u8>) {
    use fuzz_gate::{idl_repo, idl_targets};
    use idl::{schema::Schema, value::Value};
    let m = idl_repo::MODULES
        .iter()
        .copied()
        .find(|m| m.name == "aspis.catalog" && m.minor == 1)
        .unwrap();
    let i = idl_repo::interface_of(m).unwrap();
    let s = Schema::new(&i.checked, 1);
    let x = idl::vectors::samples(&s, &idl::vectors::Budget::default())
        .unwrap()
        .into_iter()
        .find(|x| s.top_rule(x.top) == "m-register--req")
        .unwrap();
    let w = idl_targets::widen(&s, x.top, &x.value)
        .into_iter()
        .find(|w| w.path == "proof")
        .unwrap();
    assert_eq!(w.bound, large as u64);
    // The widened value with its proof cut to `n` octets.
    fn cut(v: &Value, n: usize) -> Value {
        match v {
            Value::Bytes(b) if b.len() > n => Value::Bytes(b[..n].to_vec()),
            Value::Text(t) if t.len() > n => Value::Text(t[..n].to_string()),
            Value::Struct(f) => Value::Struct(idl::value::Fields {
                known: f
                    .known
                    .iter()
                    .map(|x| x.as_ref().map(|x| cut(x, n)))
                    .collect(),
                unknown: f.unknown.clone(),
            }),
            Value::Opt(Some(x)) => Value::Opt(Some(Box::new(cut(x, n)))),
            other => other.clone(),
        }
    }
    let input = |n: usize| {
        let enc = idl::value::encode(&s, x.top, &cut(&w.at, n), true);
        assert!(!enc.refused);
        idl_targets::decode_input(m, "m-register--req", 1, enc.caps, &enc.octets).unwrap()
    };
    (input(small), input(large))
}

/// The same on inputs that are rejected, with the error at the end, and
/// on inputs dense with escapes: a quadratic error or escape path would
/// pass every accepting case above.
#[test]
fn rejecting_and_escaping_scale_linearly() {
    let _turn = serial();
    common::on_big_stack(|| {
        // Quoted values made of `\\` and `\"` escapes.
        let escapes = |n: usize| {
            let mut l = Vec::new();
            while l.len() + 16 <= n {
                l.extend_from_slice(b"k=\"\\\\\\\"\\\\\\\"\" ");
            }
            l
        };
        scales_linearly(
            "kargs::parse, escapes",
            &escapes(256),
            &escapes(4096),
            |l| {
                assert!(kargs::parse(l).all(|a| a.is_ok()));
            },
        );
        // Valid arguments, then an unterminated quote at the very end.
        let bad_end = |n: usize| {
            let mut l = seeds::kargs_line(n - 3);
            l.extend_from_slice(b"k=\"");
            l
        };
        scales_linearly(
            "kargs::parse, error at the end",
            &bad_end(256),
            &bad_end(4096),
            |l| {
                assert!(kargs::parse(l).last().is_some_and(|a| a.is_err()));
            },
        );
        // GRUB's escapes, then a trailing backslash.
        let grub_bad = |n: usize| {
            let mut g = b"BOOT_IMAGE=/x ".to_vec();
            while g.len() < n {
                g.extend_from_slice(b"\\\\\\'\\\" ");
            }
            g.push(b'\\');
            g
        };
        scales_linearly(
            "kargs::from_grub, error at the end",
            &grub_bad(4096),
            &grub_bad(65536),
            |l| {
                let mut out = vec![0u8; l.len() * 2 + 16];
                let mut word = vec![0u8; l.len() + 1];
                assert!(kargs::from_grub(l, &mut out, &mut word).is_err());
            },
        );
        // A long `not one of` list, accepted, and one with a dangling
        // comma at the end.
        let list = |n: usize, tail: &str| {
            let mut t = b"not one of 1".to_vec();
            while t.len() + 3 + tail.len() < n {
                t.extend_from_slice(b", 2");
            }
            t.extend_from_slice(tail.as_bytes());
            String::from_utf8(t).unwrap()
        };
        scales_linearly(
            "constraint::parse, a long list",
            list(4096, "").as_bytes(),
            list(65536, "").as_bytes(),
            |t| {
                constraint::parse(std::str::from_utf8(t).unwrap()).unwrap();
            },
        );
        scales_linearly(
            "constraint::parse, error at the end",
            list(4096, ",").as_bytes(),
            list(65536, ",").as_bytes(),
            |t| {
                constraint::parse(std::str::from_utf8(t).unwrap()).unwrap_err();
            },
        );
        // Vector lines of `\xHH` escapes, then a malformed last line.
        let hex = |n: usize| {
            let mut f = b"# rule: a\n".to_vec();
            while f.len() < n {
                f.extend_from_slice(b"ok\t\\x41\\x42\\x43\\x44\\x45\\x46\\x47\\x48\n");
            }
            f.extend_from_slice(b"ok\t\\x4\n");
            f
        };
        scales_linearly(
            "vectors::parse, error at the end",
            &hex(64 << 10),
            &hex(1 << 20),
            |t| {
                vectors::parse(t).unwrap_err();
            },
        );
        // A long alternation with a syntax error at its end.
        let alt_bad = |n: usize| {
            let mut t = alternation(n - 2);
            t.pop();
            t.extend_from_slice(b" /\n");
            t
        };
        let opts = LoadOptions {
            limits: FUZZ_LIMITS,
            kind: Kind::Auto,
        };
        scales_linearly(
            "Grammar::load, error at the end",
            &alt_bad(64 << 10),
            &alt_bad(1 << 20),
            |t| {
                let e = Grammar::load("t", t, &mut repo::resolve, &opts).unwrap_err();
                assert_eq!(e.kind, GrammarErrorKind::Syntax);
            },
        );
        // `idl-names` on labels joined by dots with a bad octet at the
        // end, 84 and 1344 octets: every parser refuses them, and the
        // agreement check judges every rule.
        let dotted = |n: usize| {
            let mut d = b"a.".repeat(n / 2 - 1);
            d.extend_from_slice(b"a!");
            d
        };
        scales_linearly(
            "idl-names, error at the end",
            &dotted(84),
            &dotted(1344),
            |d| {
                assert_eq!(fuzz_gate::idl_targets::names_kinds(d), ["refused"]);
                fuzz_gate::idl_targets::names(d);
            },
        );
    });
}

#[test]
fn depth_is_limited() {
    let _turn = serial();
    common::on_big_stack(|| {
        let opts = LoadOptions {
            limits: FUZZ_LIMITS,
            kind: Kind::Auto,
        };
        let nest = |n: usize| format!("a = {}\"x\"{}\n", "(".repeat(n), ")".repeat(n));
        assert!(Grammar::load("t", nest(64).as_bytes(), &mut repo::resolve, &opts).is_ok());
        let e = Grammar::load("t", nest(65).as_bytes(), &mut repo::resolve, &opts).unwrap_err();
        assert_eq!(e.kind, GrammarErrorKind::TooDeep);
        // The matcher's own limit, at the fuzz limits' depth: 30,000
        // nested calls asked for, 768 allowed.
        let g = Grammar::load(
            "t",
            b"a = \"(\" a \")\" / \"x\"\n",
            &mut repo::resolve,
            &opts,
        )
        .unwrap();
        let mut deep = vec![b'('; 30_000];
        deep.push(b'x');
        deep.extend(vec![b')'; 30_000]);
        assert_eq!(
            g.matches(g.rule("a").unwrap(), &deep),
            Err(Exhausted::Depth)
        );
    });
}

/// The values of an interface with a length up to which its wire grammar
/// judges ([`GRAMMAR_MAX`](fuzz_gate::idl_targets::GRAMMAR_MAX)) get a
/// verdict within the wire grammars' limits, with twice room: 200 generated
/// values of each type and body, whole or cut to that length, and
/// `idl-decode`'s seeds padded to it, as
/// [`idl_decode_judges_its_longest_inputs`] pads them.
#[test]
fn values_are_judged_up_to_their_grammars_length() {
    use fuzz_gate::idl_targets::{self, GRAMMAR_MAX, judging_grammar};
    let _turn = serial();
    common::on_big_stack(|| {
        let whole = fuzz_gate::WIRE_LIMITS.steps_max;
        let seeds = (fuzz_gate::target("idl-decode").unwrap().seeds)();
        for (name, max) in GRAMMAR_MAX {
            let i = fuzz_gate::idl_repo::LOADED
                .iter()
                .find(|i| i.repo.name == *name)
                .unwrap();
            let s = idl::schema::Schema::new(&i.checked, i.version());
            let g = judging_grammar(i, i.version(), *max).unwrap();
            assert!(judging_grammar(i, i.version(), *max + 1).is_none());
            let mut worst = (0, String::new());
            let mut judge = |rule: &str, octets: &[u8], what: String| {
                let mut left = whole;
                let verdict = g.matches_within(g.rule(rule).unwrap(), octets, None, &mut left);
                assert!(verdict.is_ok(), "{rule}, {what}: {verdict:?}");
                let cost = (whole - left, format!("{rule}, {what}"));
                if cost > worst {
                    worst = cost;
                }
            };
            for top in s.tops() {
                for k in 0..200 {
                    let mut src = fuzz_gate::generate::SplitMix64(k);
                    let choices: Vec<u8> = (0..512)
                        .flat_map(|_| src.next_u64().to_le_bytes())
                        .collect();
                    let Some(v) = idl::fuzz::generate(&s, top, &choices) else {
                        continue;
                    };
                    let mut octets = idl::value::encode(&s, top, &v, true).octets;
                    octets.truncate(*max);
                    judge(&s.top_rule(top), &octets, format!("seed {k}"));
                }
            }
            let mut padded = 0;
            for (_, bytes) in &seeds {
                let Some((m, rest)) = idl_targets::split_frame(bytes) else {
                    continue;
                };
                let Some(p) = idl_targets::pick(m, rest).filter(|_| m.name == *name) else {
                    continue;
                };
                // None for a rule the reading minor lacks.
                if g.rule(p.rule).is_none() {
                    continue;
                }
                for pad in [b'a', 0xff] {
                    let mut octets = p.msg.to_vec();
                    octets.resize(*max, pad);
                    judge(p.rule, &octets, format!("padded with {pad:#04x}"));
                    padded += 1;
                }
            }
            assert!(padded > 0, "{name}: no seed");
            eprintln!("{name}: the costliest took {} steps: {}", worst.0, worst.1);
            assert!(worst.0 < whole / 2, "{worst:?}");
        }
    });
}

/// `idl-decode` judges its longest inputs within the limits its wire
/// grammars match with ([`WIRE_LIMITS`](fuzz_gate::WIRE_LIMITS)), and
/// within its share of the timeout ([`cost::LONGEST`]: half on the laptop,
/// all of it on Linux): for each rule each module reads, its longest seed
/// padded to the target's longest input, a message past idl-rt's 16 KiB
/// cap, with `a` (a text octet, which a string or an open tail takes) and
/// with `0xff`. An input the grammar can't judge panics.
#[test]
fn idl_decode_judges_its_longest_inputs() {
    use fuzz_gate::idl_targets;

    let _turn = serial();
    common::on_big_stack(|| {
        let t = fuzz_gate::target("idl-decode").unwrap();
        let mut longest = std::collections::BTreeMap::new();
        for (_, bytes) in (t.seeds)() {
            let Some((m, rest)) = idl_targets::split_frame(&bytes) else {
                continue;
            };
            let Some(p) = idl_targets::pick(m, rest) else {
                continue;
            };
            let key = (m.name, m.major, m.minor, p.minor, p.rule);
            let e = longest.entry(key).or_insert_with(Vec::new);
            if bytes.len() > e.len() {
                *e = bytes.clone();
            }
        }
        let max = t.max_len;
        let inputs: Vec<(String, Vec<u8>)> = longest
            .iter()
            .flat_map(|(key, bytes)| {
                [b'a', 0xff].map(|pad| {
                    let mut input = bytes.clone();
                    input.resize(max, pad);
                    (format!("{key:?} padded with {pad:#04x}"), input)
                })
            })
            .collect();
        let names: Vec<&str> = inputs.iter().map(|(n, _)| n.as_str()).collect();
        // None for a rule the reading minor lacks.
        let mut judged = vec![false; inputs.len()];
        let limit = cost::limit(t, cost::LONGEST);
        let most = cost::costliest(&names, limit.secs, |i| {
            judged[i] = idl_targets::decode_judged(&inputs[i].1).is_some();
        });
        let judged = judged.into_iter().filter(|&j| j).count();
        let name = names[most.input];
        eprintln!(
            "idl-decode: {} rules padded to {max} octets, {judged} judged; {name} costs {:.1} of {:.1} ms",
            longest.len(),
            most.cost.secs * 1e3,
            limit.secs * 1e3
        );
        assert!(judged > 500, "{judged}");
        let test = "idl_decode_judges_its_longest_inputs";
        assert!(
            !cost::over(most.cost, limit, test),
            "{name}: {:.0} ms of {}, and {:.0} ms in one run of {}",
            most.cost.secs * 1e3,
            cost::TIME,
            most.cost.once * 1e3,
            names[most.once]
        );
    });
}

/// Every message C07's generator makes is judged within the limits
/// `idl-generated` matches with ([`WIRE_LIMITS`](fuzz_gate::WIRE_LIMITS):
/// 8 M steps a match):
/// every seed, and 16 inputs of [`SplitMix64`](fuzz_gate::generate::SplitMix64)
/// octets for each top-level body of every module at every minor it
/// reads, of 0, 8, ..., 120 octets, as `crates/idl/tests/fuzz.rs` grows
/// them. Each must be accepted by the binding, the grammar and the
/// dynamic codec, and none may run out of the grammar's budget: C07's
/// own test asserts `matches_constrained == Ok(true)` on such values, and
/// this shows the target's limits keep that.
#[test]
fn generated_messages_are_judged() {
    let _turn = serial();
    use fuzz_gate::{generate::SplitMix64, idl_repo, idl_targets};
    use idl::{conformance::Judged, schema::Schema};
    common::on_big_stack(|| {
        let t = fuzz_gate::target("idl-generated").unwrap();
        let mut judged = 0;
        for (name, bytes) in (t.seeds)() {
            let j = idl_targets::generated_judged(&bytes);
            assert_ne!(j, Some(Judged::Unjudged), "{name}");
            judged += usize::from(j.is_some());
        }
        for &m in idl_repo::MODULES.iter() {
            let i = idl_repo::interface_of(m).unwrap();
            for minor in 0..=m.minor {
                let s = Schema::new(&i.checked, minor);
                for (k, top) in s.tops().into_iter().enumerate() {
                    let mut src = SplitMix64(u64::from(minor) << 16 | k as u64);
                    for n in 0..16 {
                        let choices: Vec<u8> =
                            (0..n).flat_map(|_| src.next_u64().to_le_bytes()).collect();
                        let j = idl_targets::generated_with(m, m, minor, top, &choices);
                        assert_eq!(
                            j,
                            Some(Judged::Accepted),
                            "{}/{}.{} at {minor}: {}",
                            m.name,
                            m.major,
                            m.minor,
                            s.top_rule(top)
                        );
                        judged += 1;
                    }
                }
            }
        }
        eprintln!("{judged} generated messages judged");
    });
}
