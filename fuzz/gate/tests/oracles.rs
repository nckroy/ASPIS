// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Each oracle catches a wrong subject. An oracle that passes everything
//! would make the gate's CPU-hours worthless, so each one is handed a
//! subject with a deliberate bug and must fail on an input that shows it
//! (and pass the real subject on the same input).

mod common;

use std::panic::{AssertUnwindSafe, catch_unwind};

use abnf::{
    constraint::Constraint,
    vectors::{self, Verdict},
};
use fuzz_gate::{generate::SplitMix64, idl_repo, idl_targets, oracle, repo};
use idl::{conformance::Judged, schema::Schema};
use idl_rt::{
    conformance::Subject,
    json::JsonWriter,
    rules::{Module, Op, Verdict as Decoded},
};

/// Held while the panic hook is swapped: the hook is global, and the
/// tests run on several threads.
static HOOK: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// Whether `f` panics, with the panic's message kept off the test output.
fn panics(f: impl FnOnce()) -> bool {
    let _held = HOOK.lock().unwrap_or_else(|e| e.into_inner());
    let hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(|_| {}));
    let r = catch_unwind(AssertUnwindSafe(f)).is_err();
    std::panic::set_hook(hook);
    r
}

#[test]
fn kargs_agreement_catches_a_lenient_parser() {
    common::on_big_stack(|| {
        // A parser that also takes a trailing tab, which the grammar
        // doesn't allow.
        let lenient = |l: &[u8]| {
            oracle::kargs_accepts(l) || l.strip_suffix(b"\t").is_some_and(oracle::kargs_accepts)
        };
        let line = b"console=uart\t";
        assert!(!panics(|| oracle::check_kargs_agreement(
            line,
            oracle::kargs_accepts
        )));
        assert!(panics(|| oracle::check_kargs_agreement(line, lenient)));
        // And one that refuses a value with an escaped quote.
        let strict = |l: &[u8]| oracle::kargs_accepts(l) && !l.contains(&b'\\');
        let line = br#"a="say \"hi\"""#;
        assert!(!panics(|| oracle::check_kargs_agreement(
            line,
            oracle::kargs_accepts
        )));
        assert!(panics(|| oracle::check_kargs_agreement(line, strict)));
    });
}

#[test]
fn constraint_agreement_catches_a_wrong_reader() {
    common::on_big_stack(|| {
        // A reader that takes "-0", which the grammar excludes.
        let lenient = |t: &str| oracle::constraint_accepts(t) || t == "not -0";
        let real = || {
            oracle::check_constraint_agreement(
                b"not -0",
                oracle::constraint_accepts,
                oracle::comment_accepts,
            )
        };
        assert!(!panics(real));
        assert!(panics(|| oracle::check_constraint_agreement(
            b"not -0",
            lenient,
            oracle::comment_accepts
        )));
        // A comment reader that needs no space after the marker.
        let lenient =
            |c: &str| oracle::comment_accepts(c) || oracle::comment_accepts(&c.replace(":", ": "));
        let c = b"; constraint:not 1";
        assert!(!panics(|| oracle::check_constraint_agreement(
            c,
            oracle::constraint_accepts,
            oracle::comment_accepts
        )));
        assert!(panics(|| oracle::check_constraint_agreement(
            c,
            oracle::constraint_accepts,
            lenient
        )));
    });
}

#[test]
fn constraint_round_trip_catches_a_lossy_encoder() {
    // An encoder that drops the last word of a word list.
    let lossy = |c: &Constraint| match c {
        Constraint::NotWord(w) if w.len() > 1 => format!("not word {}", w[..w.len() - 1].join(" ")),
        c => oracle::render_constraint(c),
    };
    let text = "not word a b c";
    assert!(!panics(|| oracle::check_constraint_round_trip(
        text,
        oracle::render_constraint
    )));
    assert!(panics(|| oracle::check_constraint_round_trip(text, lossy)));
    // Every vector line of grammars/constraint.vectors round-trips.
    for (_, line) in fuzz_gate::seeds::octets_of("constraint") {
        if let Ok(s) = std::str::from_utf8(&line) {
            oracle::check_constraint_round_trip(s, oracle::render_constraint);
        }
    }
}

#[test]
fn kargs_round_trip_catches_a_lossy_renderer() {
    // A renderer that forgets to escape a backslash in a quoted value.
    let lossy = |args: &[kargs::Arg<'_>]| {
        let out = oracle::render_kargs(args);
        String::from_utf8(out)
            .unwrap()
            .replace("\\\\", "\\")
            .into_bytes()
    };
    let line = br#"a="x y\\z""#;
    assert!(!panics(|| oracle::check_kargs_round_trip(
        line,
        oracle::render_kargs
    )));
    assert!(panics(|| oracle::check_kargs_round_trip(line, lossy)));
}

#[test]
fn grub_round_trip_catches_a_wrong_encoder() {
    // An encoder that forgets to escape `\` (GRUB escapes `\`, `'` and
    // `"`). Forgetting `'` alone would go unseen: the stub reads `'` as
    // itself, so `it's` and `it\'s` both convert to `it's`.
    let no_backslash = |words: &[Vec<u8>]| {
        let mut w: Vec<Vec<u8>> = words.to_vec();
        for x in &mut w {
            // Hide the backslashes from the real encoder, then put them
            // back unescaped.
            for b in x.iter_mut() {
                if *b == b'\\' {
                    *b = 0x01;
                }
            }
        }
        oracle::grub_encode(&w)
            .into_iter()
            .map(|b| if b == 0x01 { b'\\' } else { b })
            .collect()
    };
    let line = br#"a=b\c"#;
    assert!(!panics(|| oracle::check_grub_round_trip(
        line,
        oracle::grub_encode
    )));
    assert!(panics(|| oracle::check_grub_round_trip(line, no_backslash)));
    // And one that forgets to quote a word with a space.
    let no_quotes = |words: &[Vec<u8>]| {
        let mut out = b"BOOT_IMAGE=/x".to_vec();
        for w in words {
            out.push(b' ');
            out.extend_from_slice(w);
        }
        out
    };
    let line = br#"root.name="a b""#;
    assert!(!panics(|| oracle::check_grub_round_trip(
        line,
        oracle::grub_encode
    )));
    assert!(panics(|| oracle::check_grub_round_trip(line, no_quotes)));
}

#[test]
fn report_invariants_catch_a_miscount() {
    common::on_big_stack(|| {
        let g = repo::loaded("kernel-args").unwrap();
        let f = vectors::parse(b"# rule: kernel-args\nok\ta=b\nerr\tA\nok\tx\n").unwrap();
        let r = vectors::check(g, &f);
        assert!(!panics(|| oracle::check_report(&f, &r)));
        let mut off = r.clone();
        off.agree += 1;
        assert!(panics(|| oracle::check_report(&f, &off)));
        let mut off = r.clone();
        off.results[1].1 = Verdict::Disagrees {
            context_free: false,
            constrained: true,
        };
        off.agree -= 1;
        off.disagree += 1;
        assert!(panics(|| oracle::check_report(&f, &off)));
        let mut off = r;
        off.results.pop();
        assert!(panics(|| oracle::check_report(&f, &off)));
    });
}

#[test]
fn names_agreement_catches_a_lenient_parser() {
    common::on_big_stack(|| {
        // A parser that also takes uppercase letters in a label, which
        // the grammar doesn't allow.
        let lenient =
            |rule: &str, input: &[u8]| oracle::names_accepts(rule, &input.to_ascii_lowercase());
        let input = b"org.Example/1";
        assert!(!panics(|| oracle::check_names_agreement(
            input,
            oracle::names_accepts
        )));
        assert!(panics(|| oracle::check_names_agreement(input, lenient)));
    });
}

#[test]
fn object_id_agreement_catches_a_lenient_parser() {
    use aspis_object_id::{ObjectId, Uuid};
    use oracle::{ID_FORM, UUID_FORM};
    common::on_big_stack(|| {
        // A parser that also reads uppercase, as RFC 9562 does on input,
        // which ADR 0070, rule 2 doesn't allow.
        let lenient = |i: &[u8]| ObjectId::parse_text(&i.to_ascii_lowercase()).is_ok();
        let upper = Uuid::MAX.to_text().to_ascii_uppercase();
        let input = [&upper[..], b"-0000000000000001-01-0006-0000000000"].concat();
        let real = |i: &[u8]| ObjectId::parse_text(i).is_ok();
        assert!(!panics(|| oracle::check_text_agreement(
            &ID_FORM, &input, real
        )));
        assert!(panics(|| oracle::check_text_agreement(
            &ID_FORM, &input, lenient
        )));
        // And a UUID parser that refuses the Max UUID.
        let strict = |i: &[u8]| Uuid::parse_text(i).is_ok_and(|u| u != Uuid::MAX);
        let max = Uuid::MAX.to_text();
        let real = |i: &[u8]| Uuid::parse_text(i).is_ok();
        assert!(!panics(|| oracle::check_text_agreement(
            &UUID_FORM, &max, real
        )));
        assert!(panics(|| oracle::check_text_agreement(
            &UUID_FORM, &max, strict
        )));
        // An over-long input is refused without asking the grammar.
        let long = vec![b'0'; fuzz_gate::AGREEMENT_MAX + 1];
        assert!(panics(|| oracle::check_text_agreement(
            &ID_FORM,
            &long,
            |_| true
        )));
    });
}

#[test]
fn object_id_faults_catch_a_wrong_error() {
    use aspis_object_id::{ObjectId, TextError, TextErrorKind};
    use oracle::ID_FORM;
    let parse = |i: &[u8]| ObjectId::parse_text(i).map(|_| ());
    // Two faults: an uppercase digit at 0 and a `g` at 40. The parser
    // names the first.
    let mut input = aspis_object_id::well_known::rpc().to_text();
    input[0] = b'F';
    input[40] = b'g';
    assert!(!panics(|| oracle::check_text_fault(
        &ID_FORM,
        &input,
        parse(&input)
    )));
    // An error that names the last fault, one with the wrong kind, one
    // past the input, and a refusal of a good text are each caught.
    let wrong = |at, kind| Err(TextError { at, kind });
    for verdict in [
        wrong(40, TextErrorKind::NotHexDigit),
        wrong(0, TextErrorKind::NotHexDigit),
        wrong(73, TextErrorKind::Uppercase),
    ] {
        assert!(panics(|| oracle::check_text_fault(
            &ID_FORM, &input, verdict
        )));
    }
    let good = aspis_object_id::well_known::rpc().to_text();
    assert!(panics(|| oracle::check_text_fault(
        &ID_FORM,
        &good,
        wrong(0, TextErrorKind::Length)
    )));
    // A short input is a length fault at its end, and only that.
    assert!(!panics(|| oracle::check_text_fault(
        &ID_FORM,
        b"ffff",
        wrong(4, TextErrorKind::Length)
    )));
    assert!(panics(|| oracle::check_text_fault(
        &ID_FORM,
        b"ffff",
        wrong(0, TextErrorKind::Length)
    )));
}

#[test]
fn object_id_round_trip_and_order_catch_a_wrong_renderer() {
    use aspis_object_id::ObjectId;
    common::on_big_stack(|| {
        let real = |id: &ObjectId| id.to_text().to_vec();
        let id = ObjectId::from_octets([0xab; 32]);
        assert!(!panics(|| oracle::check_id_round_trip(&id, real)));
        // A renderer that writes uppercase, which the grammar refuses.
        let upper = |id: &ObjectId| id.to_text().to_ascii_uppercase();
        assert!(panics(|| oracle::check_id_round_trip(&id, upper)));
        // One that drops the random field's last octet, writing zeros:
        // the text is the form, but reads back differently.
        let lossy = |id: &ObjectId| {
            let mut o = id.octets();
            o[31] = 0;
            ObjectId::from_octets(o).to_text().to_vec()
        };
        assert!(panics(|| oracle::check_id_round_trip(&id, lossy)));
        // And one that writes the sequence little-endian: each text is
        // the form, but 0x0100's sorts below 0x0001's.
        let a = ObjectId::from_parts(
            aspis_object_id::Uuid::MAX,
            0x0100,
            1,
            aspis_object_id::Class::INTERFACE,
            aspis_object_id::Random::ZERO,
        );
        let b = ObjectId::from_parts(
            aspis_object_id::Uuid::MAX,
            0x0001,
            1,
            aspis_object_id::Class::INTERFACE,
            aspis_object_id::Random::ZERO,
        );
        let little = |id: &ObjectId| {
            let s = id.sequence().swap_bytes();
            ObjectId::from_parts(id.authority(), s, id.version(), id.class(), id.random())
                .to_text()
                .to_vec()
        };
        assert!(!panics(|| oracle::check_id_order(&a, &b, real)));
        assert!(panics(|| oracle::check_id_order(&a, &b, little)));
    });
}

#[test]
fn idl_agreement_catches_a_wrong_parser() {
    common::on_big_stack(|| {
        // A parser that flips its verdict.
        let flipped = |f: &[u8]| oracle::idl_file_verdict(f).map(|v| !v);
        let file = idl_repo::INTERFACES[0].idl;
        assert!(!panics(|| oracle::check_idl_agreement(
            file,
            oracle::idl_file_verdict
        )));
        assert!(panics(|| oracle::check_idl_agreement(file, flipped)));
        let bad = b"edition 2026;\ninterface";
        assert!(!panics(|| oracle::check_idl_agreement(
            bad,
            oracle::idl_file_verdict
        )));
        assert!(panics(|| oracle::check_idl_agreement(bad, flipped)));
    });
}

/// A binding with a deliberate bug, around a real module.
struct Broken {
    inner: &'static Module,
    bug: Bug,
}

#[derive(Clone, Copy)]
enum Bug {
    /// Every message of the rule is malformed.
    Refuses(&'static str),
    /// Every message is malformed.
    RefusesAll,
    /// The re-encoding's first octet is flipped.
    Encodes,
    /// The JSON of a `point` has `x` and `y` swapped, while the
    /// re-encoding stays right: a decoder and encoder that share one bug.
    SwapsJson,
}

impl Subject for Broken {
    fn name(&self) -> &str {
        self.inner.name
    }

    fn major(&self) -> u16 {
        self.inner.major
    }

    fn minor(&self) -> u16 {
        self.inner.minor
    }

    fn run(&self, rule: &str, minor: u16, caps: u8, input: &[u8], op: Op<'_, '_>) -> Decoded {
        match (self.bug, op) {
            (Bug::Refuses(r), _) if r == rule => Decoded::Malformed,
            (Bug::RefusesAll, _) => Decoded::Malformed,
            (Bug::Encodes, Op::Encode(out)) => {
                let v = self.inner.run(rule, minor, caps, input, Op::Encode(out));
                if let Decoded::Ok { len, .. } = v
                    && len > 0
                {
                    out[0] ^= 1;
                }
                v
            }
            (Bug::SwapsJson, Op::Json(j)) if rule == "t-point" => {
                let mut buf = vec![0u8; 4096];
                let mut own = JsonWriter::new(&mut buf);
                let v = self.inner.run(rule, minor, caps, input, Op::Json(&mut own));
                let text = std::str::from_utf8(own.finish().unwrap()).unwrap();
                j.embedded(&swap_xy(text));
                v
            }
            (_, op) => self.inner.run(rule, minor, caps, input, op),
        }
    }
}

/// A point's JSON with its `x` and `y` values swapped.
fn swap_xy(json: &str) -> String {
    let span = |key: &str| {
        let start = json.find(key).unwrap() + key.len();
        let end = start + json[start..].find([',', '}']).unwrap();
        (start, end)
    };
    let (xs, xe) = span("\"x\":");
    let (ys, ye) = span("\"y\":");
    format!(
        "{}{}{}{}{}",
        &json[..xs],
        &json[ys..ye],
        &json[xe..ys],
        &json[xs..xe],
        &json[ye..]
    )
}

fn module(name: &str) -> &'static Module {
    idl_repo::MODULES
        .iter()
        .copied()
        .filter(|m| m.name == name)
        .max_by_key(|m| m.minor)
        .unwrap()
}

#[test]
fn differential_catches_a_wrong_decoder() {
    common::on_big_stack(|| {
        let m = module("aspis.rpc");
        let i = idl_repo::interface_of(m).unwrap();
        let s = Schema::new(&i.checked, 0);
        let g = i.wire_grammar(0);
        // An ok vector of aspis.rpc/1.0's `e-malformed`: an empty detail.
        let msg = [0u8; 4];
        assert_eq!(
            idl_targets::differential_of(m, &s, g, "e-malformed", 0, &msg),
            Judged::Accepted
        );
        for bug in [Bug::Refuses("e-malformed"), Bug::Encodes] {
            let broken = Broken { inner: m, bug };
            assert!(panics(|| {
                idl_targets::differential_of(&broken, &s, g, "e-malformed", 0, &msg);
            }));
        }
    });
}

#[test]
fn generated_catches_a_refusing_decoder() {
    common::on_big_stack(|| {
        let m = module("aspis.rpc");
        let i = idl_repo::interface_of(m).unwrap();
        let s = Schema::new(&i.checked, 0);
        let top = s.tops()[0];
        let refusing = Broken {
            inner: m,
            bug: Bug::RefusesAll,
        };
        assert_eq!(
            idl_targets::generated_with(m, m, 0, top, &[]),
            Some(Judged::Accepted)
        );
        assert!(panics(|| {
            idl_targets::generated_with(&refusing, m, 0, top, &[]);
        }));
    });
}

/// A decoder and encoder that share one bug (here, `x` and `y` read into
/// each other's place and written back from it) re-encode byte for byte
/// and agree with the grammar, so the differential passes them; only the
/// value check, the binding's JSON against the dynamic codec's, catches
/// them, on a vector and on a generated value.
#[test]
fn the_value_check_catches_a_shared_bug() {
    common::on_big_stack(|| {
        assert_eq!(
            swap_xy(r#"{"x":1,"y":-2,"z":3}"#),
            r#"{"x":-2,"y":1,"z":3}"#
        );
        let m = module("org.example.base");
        let swapped = Broken {
            inner: m,
            bug: Bug::SwapsJson,
        };
        let i = idl_repo::interface_of(m).unwrap();
        let s = Schema::new(&i.checked, m.minor);
        // A point with x 1 and y 0, and no tail.
        let msg = [0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0];
        let g = i.wire_grammar(m.minor);
        assert_eq!(
            idl_targets::differential_of(&swapped, &s, g, "t-point", 0, &msg),
            Judged::Accepted
        );
        let rest = idl_targets::decode_input(m, "t-point", m.minor, 0, &msg).unwrap();
        let rest = &rest[idl_repo::frame(m).len()..];
        assert_eq!(idl_targets::decode_with(m, m, rest), Some(Judged::Accepted));
        assert!(panics(|| {
            idl_targets::decode_with(&swapped, m, rest);
        }));
        // Generated points: some has x and y apart.
        let top = idl_targets::top_of(&s, "t-point").unwrap();
        let mut caught = 0;
        for n in 1..16 {
            let mut src = SplitMix64(n);
            let choices: Vec<u8> = (0..4).flat_map(|_| src.next_u64().to_le_bytes()).collect();
            assert_eq!(
                idl_targets::generated_with(m, m, m.minor, top, &choices),
                Some(Judged::Accepted)
            );
            caught += usize::from(panics(|| {
                idl_targets::generated_with(&swapped, m, m.minor, top, &choices);
            }));
        }
        assert!(caught > 0, "no generated point had x and y apart");
    });
}

/// With its constraints, the reference matcher's work on a label or
/// member name is quadratic in its length, so a long run of name octets
/// runs it out of steps. The agreement checks leave such an input
/// unjudged, and only such an input.
#[test]
fn long_name_runs_are_left_unjudged() {
    common::on_big_stack(|| {
        assert_eq!(
            oracle::name_run_steps(b"ab_9.Cd/x"),
            4 * 4 / 2 * oracle::NAME_RUN_TRIES
        );
        let run = vec![b'a'; 1350];
        assert_eq!(
            oracle::names_grammar_accepts("names", "action-ref", &run),
            None
        );
        assert!(!panics(|| oracle::check_names_agreement(
            &run,
            oracle::names_accepts
        )));
        // A wrong parser is still caught on the rules the matcher judges.
        assert!(panics(|| oracle::check_names_agreement(&run, |_, _| true)));
        let file = format!(
            "edition 2026;\n[id(org.example.y)]\ninterface {} {{\n}}\n",
            "a".repeat(64 << 10)
        );
        assert_eq!(
            oracle::names_grammar_accepts("idl", "idl-file", file.as_bytes()),
            None
        );
        assert!(!panics(|| oracle::check_idl_agreement(
            file.as_bytes(),
            oracle::idl_file_verdict
        )));
        // Running out of steps is still a finding on an input whose name
        // runs don't explain it: the hex groups of an `object_id`, or of an
        // interface ID's text form, are runs of name octets too, of at most
        // 16 octets (ADR 0070, rule 2).
        for i in idl_repo::INTERFACES {
            assert!(!oracle::name_runs_explain_exhaustion(i.idl), "{}", i.path);
            assert!(panics(|| {
                oracle::names_verdict("idl", "idl-file", i.idl, Err(abnf::Exhausted::Steps));
            }));
            assert_eq!(
                oracle::names_verdict("idl", "idl-file", i.idl, Ok(true)),
                Some(true)
            );
        }
        let id_text = "ffffffff-ffff-ffff-ffff-ffffffffffff-0000000000000001-01-0006-0000000000";
        assert!(panics(|| {
            oracle::names_verdict(
                "names",
                "interface-ref",
                id_text.as_bytes(),
                Err(abnf::Exhausted::Steps),
            );
        }));
        // A long run explains it, but no other budget.
        assert!(oracle::name_runs_explain_exhaustion(&run));
        assert!(panics(|| {
            oracle::names_verdict("names", "action-ref", &run, Err(abnf::Exhausted::Memory));
        }));
        // A short run is judged.
        assert_eq!(
            oracle::names_grammar_accepts("names", "label", &[b'a'; 64]),
            Some(false)
        );
        assert_eq!(
            oracle::names_grammar_accepts("names", "label", &[b'a'; 63]),
            Some(true)
        );
    });
}

/// A seed of a `call-` target, by name.
fn call_seed(seeds: Vec<(String, Vec<u8>)>, name: &str) -> Vec<u8> {
    let found = seeds.into_iter().find(|(n, _)| n == name);
    found.unwrap_or_else(|| panic!("no seed {name}")).1
}

/// `call-header`'s checks, each against a decoder or an encoder with one
/// bug: one that takes what a receiver must refuse, one that gives another
/// reason, one that refuses an unknown informational flag, one that
/// miscounts capabilities, one that loses those flags, one that takes
/// method 0 on another answer or refuses it on an error reply, and one that
/// can't answer a request or echoes the wrong method.
#[test]
fn call_header_checks_catch_wrong_codecs() {
    use aspis_call::{
        Error,
        extension::Extensions,
        header::{Answer, Body, Cancel, Info, Message, Request, RequestHead, RequestId},
        header::{Response, ResponseHead},
        spill::SpillRef,
    };
    use fuzz_gate::call_targets::encode_message;
    common::on_big_stack(|| {
        let real = |d: &[u8]| Message::decode(d).map(drop);
        let request = |info: u8, body: Body<'_>| {
            encode_message(&Message::Request(Request {
                head: RequestHead {
                    info: Info(info),
                    method: 1,
                    deadline: 0,
                    id: RequestId([1; 16]),
                    extensions: Extensions::NONE,
                },
                body,
            }))
        };
        // Word 4 is a critical extension of a kind nobody knows.
        let mut critical = request(0, Body::Inline(&[0x80, 0, 0, 0, 0, 0, 0, 0]));
        critical[6] = 5;
        let mut cut = request(0, Body::Inline(&[0; 15]));
        cut[3] = 1;
        let spill = SpillRef {
            offset: 0,
            length: (1 << 24) - 32,
        };
        let mut long = request(0, Body::Spilled(spill));
        *long.last_mut().unwrap() += 1;
        for (input, why) in [
            (&critical, Error::CriticalExtension),
            (&cut, Error::SpillDescriptor),
            (&long, Error::TooLarge),
        ] {
            assert_eq!(real(input), Err(why));
            oracle::check_message_agreement(input, real);
            assert!(panics(|| oracle::check_message_agreement(
                input,
                |_| Ok(())
            )));
            assert!(panics(|| oracle::check_message_agreement(input, |_| {
                Err(Error::Truncated)
            })));
        }
        let later = request(0x80, Body::Inline(b"body"));
        oracle::check_message_agreement(&later, real);
        assert!(panics(|| oracle::check_message_agreement(&later, |d| {
            if d[2] > 1 { Err(Error::Flags) } else { real(d) }
        })));
        // A message the grammar rejects, taken, or refused for a reason
        // that says the grammar takes it.
        assert!(panics(|| oracle::check_message_agreement(
            &later[..31],
            |_| { Ok(()) }
        )));
        assert!(panics(|| oracle::check_message_agreement(
            &later[..31],
            |_| { Err(Error::TooLarge) }
        )));

        // Method 0: an error reply's, and no other message's.
        for code in 1..=6u8 {
            let words = [4, 1, 1, 3, 1, 1][usize::from(code) - 1];
            let mut m = vec![1, code, 0, 0, 0, 0, words, 0];
            m.resize(usize::from(words) * 8, 1);
            oracle::check_message_agreement(&m, real);
            let wrong = real(&m).err().map_or(Err(Error::Method), |_| Ok(()));
            assert_eq!(wrong.is_err(), code == 3, "type {code}");
            assert!(panics(|| oracle::check_message_agreement(&m, |_| wrong)));
        }
        let head = |d: &[u8]| {
            let mut buf = [0; ResponseHead::OCTETS];
            let mut w = idl_rt::wire::Writer::new(&mut buf);
            ResponseHead::error_to(d).encode(&mut w, None)?;
            Ok(buf.to_vec())
        };
        let mut unnamed = later.clone();
        unnamed[4..6].fill(0);
        for input in [&later, &unnamed, &later[..5].to_vec(), &Vec::new()] {
            oracle::check_error_head(input, head);
            assert!(panics(|| oracle::check_error_head(input, |_| {
                Err(idl_rt::wire::EncodeError::Bounds)
            })));
        }
        // One that never echoes, and one that reads a method that is cut.
        assert!(panics(|| oracle::check_error_head(&later, |_| head(&[]))));
        let mut cut = later[..5].to_vec();
        cut[4] = 7;
        assert!(panics(|| oracle::check_error_head(&cut, |d| {
            head(&[d, &[0]].concat())
        })));

        oracle::check_message_round_trip(&later, encode_message);
        assert!(panics(|| oracle::check_message_round_trip(&later, |m| {
            let mut b = encode_message(m);
            b[2] &= 1;
            b
        })));

        // A spilled stream item has one capability: its memory object.
        let item = Response {
            head: ResponseHead {
                answer: Answer::Item,
                info: Info::NONE,
                method: 1,
            },
            body: Body::Spilled(spill),
        };
        let input = encode_message(&Message::Response(item));
        oracle::check_own_caps(&input, |n| item.own_caps(n));
        assert!(panics(|| oracle::check_own_caps(&input, |n| {
            n.checked_sub(1).ok_or(Error::Capabilities)
        })));
        assert!(panics(|| oracle::check_own_caps(&input, Ok)));

        // A cancel: its informational flags are ignored and kept, as any
        // message's are, and it has no capabilities.
        let cancel = Message::Cancel(Cancel {
            info: Info(0x80),
            method: 1,
            id: RequestId([1; 16]),
        });
        let input = encode_message(&cancel);
        oracle::check_message_agreement(&input, real);
        assert!(panics(|| oracle::check_message_agreement(&input, |_| {
            Err(Error::Flags)
        })));
        oracle::check_own_caps(&input, |n| cancel.own_caps(n));
        assert!(panics(|| oracle::check_own_caps(&input, |n| {
            if n <= 3 {
                Ok(n)
            } else {
                Err(Error::Capabilities)
            }
        })));
    });
}

/// `call-protocol`'s agreement, against decoders that ignore the
/// capability count or index, or give the wrong reason.
#[test]
fn call_protocol_agreement_catches_wrong_decoders() {
    use aspis_call::{Error, protocol::ProtocolMethod as M};
    common::on_big_stack(|| {
        let check = |m, reply, body: &[u8], caps, got| {
            !panics(|| oracle::check_protocol_agreement(m, reply, body, caps, got))
        };
        let caps = Err(Error::Capabilities);
        let empty = [0u8; 5];
        assert!(check(M::SessionDup, true, &empty, 1, Ok(())));
        assert!(!check(M::SessionDup, true, &empty, 1, caps));
        for n in [0, 2, 3, 4] {
            assert!(check(M::SessionDup, true, &empty, n, caps), "{n}");
            assert!(!check(M::SessionDup, true, &empty, n, Ok(())), "{n}");
        }
        let other = [1, 0, 0, 0, 0];
        assert!(check(M::StreamReady, true, &other, 1, caps));
        assert!(!check(M::StreamReady, true, &other, 1, Ok(())));
        let stream = 7u32.to_be_bytes();
        assert!(check(M::StreamClose, false, &stream, 0, Ok(())));
        assert!(check(M::StreamClose, false, &stream, 1, caps));
        assert!(!check(M::StreamClose, false, &stream, 1, Ok(())));
        // Stream 0, taken, or blamed on the capabilities.
        assert!(check(
            M::StreamClose,
            false,
            &[0; 4],
            1,
            Err(Error::StreamId)
        ));
        assert!(!check(M::StreamClose, false, &[0; 4], 0, Ok(())));
        assert!(!check(M::StreamClose, false, &[0; 4], 1, caps));
        // The empty replies, and the reply that doesn't exist.
        assert!(check(M::SessionClose, true, &[], 0, Ok(())));
        assert!(!check(M::SessionClose, true, &[0], 0, Ok(())));
        assert!(check(M::StreamNext, true, &[], 0, Err(Error::Type)));
        assert!(!check(M::StreamNext, true, &[], 0, Ok(())));
    });
}

/// `call-stream`'s checks, against decoders that take positions out of
/// order, stream 0 or a cause nested 4 deep, and a writer that drops an
/// entry or splits one.
#[test]
fn call_stream_checks_catch_wrong_codecs() {
    use aspis_call::{Error, stream::StreamBatch};
    use fuzz_gate::call_targets::{stream_seeds, write_batch};
    common::on_big_stack(|| {
        let twice = [&[0, 0, 0, 2][..], &[2; 9], &[2; 9]].concat();
        oracle::check_batch_agreement(&twice, Err(Error::Position));
        assert!(panics(|| oracle::check_batch_agreement(&twice, Ok(()))));
        oracle::check_open_agreement(&[0; 12], Err(Error::StreamId));
        assert!(panics(|| oracle::check_open_agreement(&[0; 12], Ok(()))));

        let deep = |name: &str| call_seed(stream_seeds(), name)[1..].to_vec();
        let refused = Err(Error::Envelope);
        for name in ["nested-3", "nested-3-768"] {
            oracle::check_end_agreement(&deep(name), Ok(()));
            assert!(panics(|| oracle::check_end_agreement(&deep(name), refused)));
        }
        oracle::check_end_agreement(&deep("nested-4"), refused);
        assert!(panics(|| {
            oracle::check_end_agreement(&deep("nested-4"), Ok(()));
        }));

        let batch = call_seed(stream_seeds(), "most-entries")[1..].to_vec();
        let entries: Vec<_> = StreamBatch::decode(&batch).unwrap().iter().collect();
        oracle::check_batch_writer(&batch, &entries, write_batch);
        assert!(panics(|| {
            oracle::check_batch_writer(&batch, &entries, |e, room| write_batch(&e[1..], room));
        }));
        // Right with room for all, and short when there isn't.
        assert!(panics(|| {
            oracle::check_batch_writer(&batch, &entries, |e, room| {
                let n = if room < batch.len() { 1 } else { e.len() };
                write_batch(&e[..n], room)
            });
        }));
    });
}

/// `call-server`'s checks, against servers that answer wrongly.
#[test]
fn call_server_checks_catch_a_wrong_server() {
    use fuzz_gate::call_server_target::{Told, Wrong, server_seeds, server_told, server_with};
    common::on_big_stack(|| {
        let seeds = server_seeds();
        // Whether a wrong server fails some seed. The right one passes all.
        let caught = |wrong: Wrong<'_>| {
            let mut all = seeds.iter();
            all.any(|(_, d)| panics(|| server_with(d, wrong)))
        };
        assert!(!caught(&|_, _| {}));
        // One that doesn't hear that nobody got an answer keeps the badges in
        // it, and one that takes it for an answer it didn't keep ends them, or
        // none, whatever a retry finds.
        for told in [Told::Nothing, Told::NotKept] {
            let fails = |name: &str| {
                let (_, d) = seeds.iter().find(|s| s.0 == name).unwrap();
                panics(|| server_told(d, told))
            };
            for name in ["lost-then-closed", "mint-lost", "mint-lost-by-a-dup"] {
                assert!(fails(name), "{name}, {told:?}");
            }
            let unkept = fails("lost-badges");
            assert!(unkept, "{told:?}");
        }
        // A method runs twice, or a refused one runs.
        assert!(caught(&|_, ran| *ran *= 2));
        assert!(caught(&|a, ran| *ran |= u32::from(a[1] == 3)));
        // An answer to another method, a replay that says it isn't one, a
        // refusal that says it ran, and another "retry".
        assert!(caught(&|a, _| a[5] ^= 1));
        assert!(caught(&|a, _| a[2] &= !1));
        let error = |a: &mut Vec<u8>, at: usize, v: u8| {
            if a[1] == 3 {
                a[at] = v;
            }
        };
        assert!(caught(&|a, _| error(a, 8, 2)));
        assert!(caught(&|a, _| error(a, 9, 1)));
        // A reply whose results are another call's.
        assert!(caught(&|a, _| {
            if a[1] == 2 && a.len() > 12 {
                a[11] ^= 1;
            }
        }));
        // A method outside what the session's bind was given runs: error 13
        // of `aspis.rpc`, in the envelope from octet 8 on.
        assert!(caught(&|a, ran| {
            if a[1] == 3 && a[42..46] == [0, 1, 0, 13] {
                a.truncate(8);
                a[1] = 2;
                a.extend([0, 0, 0, 1, 0, 0, 0, 0, 0]);
                *ran = 1;
            }
        }));
        // A full cache asks for half the wait: `retry_after`, the last
        // field, whose tag is 8.
        assert!(caught(&|a, _| {
            if let Some((rest, last)) = a.split_last_chunk_mut::<8>()
                && rest[1] == 3
                && rest.ends_with(&[0, 8, 0, 0, 0, 8])
            {
                *last = (u64::from_be_bytes(*last) / 2).to_be_bytes();
            }
        }));
    });
}

/// `call-client`'s checks, against runtimes that say or send the wrong
/// thing.
#[test]
fn call_client_checks_catch_a_wrong_runtime() {
    use aspis_call::testing::port::Cap;
    use fuzz_gate::call_client_target::{
        STUBS, Seen, Send, Stub, Value, client_seeds, client_with,
    };
    use idl_rt::error::Outcome;
    // The channel's own session: the first capability there is.
    const OWN: Cap = Cap(1);
    const CLOSE: u16 = 0xFF04;
    common::on_big_stack(|| {
        let seeds = client_seeds();
        // It is wrong about a call.
        let caught = |wrong: &dyn Fn(&mut Vec<Send>, &mut Seen)| {
            let wrong = |sends: &mut Vec<Send>, seen: Option<&mut Seen>| {
                if let Some(seen) = seen {
                    wrong(sends, seen);
                }
            };
            let mut all = seeds.iter();
            all.any(|(_, d)| panics(|| client_with(d, &wrong)))
        };
        // It leaves something undone, in the scripts that call a stub.
        let caught_at_the_end = |stub: Stub, wrong: &dyn Fn(&mut Vec<Send>)| {
            let wrong = |sends: &mut Vec<Send>, seen: Option<&mut Seen>| {
                if seen.is_none() {
                    wrong(sends);
                }
            };
            let place = STUBS.iter().position(|s| *s == stub).unwrap();
            let mut all = seeds.iter().filter(|(_, d)| usize::from(d[0]) == place);
            all.any(|(_, d)| panics(|| client_with(d, &wrong)))
        };
        assert!(!caught(&|_, _| {}));
        // "Nothing ran", when it may have; an answer that never came; a
        // retry of an ID that an answer came for, and none where there is
        // one; and a retry that doesn't know that it may have run.
        assert!(caught(&|_, seen| {
            if seen.outcome == Outcome::Indeterminate {
                seen.outcome = Outcome::Unreachable;
            }
        }));
        assert!(caught(&|_, seen| seen.ok = true));
        assert!(caught(&|_, seen| seen.sent = None));
        assert!(caught(&|_, seen| {
            if let Some(s) = &mut seen.sent {
                s.may_have_run = false;
            }
        }));
        // A resend with other octets, too soon, once too often, without
        // the kernel's deadline, and one that never came.
        let second = |sends: &mut Vec<Send>, f: fn(&mut Send)| {
            sends.get_mut(1).into_iter().for_each(f);
        };
        assert!(caught(&|s, _| second(s, |s| s.octets[31] ^= 1)));
        assert!(caught(&|s, _| second(s, |s| s.at -= 1)));
        assert!(caught(&|s, _| second(s, |s| s.limit = None)));
        assert!(caught(&|s, _| s.extend(s.last().cloned())));
        assert!(caught(&|s, _| s.truncate(1)));
        // A long request whose body isn't what the caller gave, and one that
        // is put into another object, or changes in its own, when it is sent
        // again, by the runtime or by hand.
        let flip = |s: &mut Send| {
            let first = s.long.iter_mut().flat_map(|b| b.first_mut());
            first.for_each(|o| *o ^= 1);
        };
        let moves = |s: &mut Send| {
            if s.long.is_some() {
                s.caps[0].0 = Cap(9_999);
            }
        };
        // By hand, every send of this try is the same, and only the first
        // try's was another.
        let by_hand = |s: &mut Vec<Send>, f: fn(&mut Send)| {
            let again = |s: &Send| s.deadline == 0 && s.limit.is_some();
            if s.first().is_some_and(again) {
                s.iter_mut().for_each(f);
            }
        };
        assert!(caught(&|s, _| s.iter_mut().for_each(flip)));
        assert!(caught(&|s, _| second(s, flip)));
        assert!(caught(&|s, _| second(s, moves)));
        assert!(caught(&|s, _| by_hand(s, flip)));
        assert!(caught(&|s, _| by_hand(s, moves)));

        // A request that is too long, or that there is no memory for: it says
        // that it was sent, that it may have run, that there is a retry, or
        // the other reason. And one that is as long as may be is refused.
        for why in ["too_large", "no_memory"] {
            let refused = |seen: &Seen| seen.name == Some(why);
            assert!(caught(&|_, seen| seen.ok |= refused(seen)));
            assert!(caught(&|_, seen| {
                if refused(seen) {
                    seen.outcome = Outcome::Indeterminate;
                }
            }));
            assert!(caught(&|_, seen| {
                if refused(seen) {
                    seen.name = Some("internal");
                }
            }));
        }
        let too_large = |len: usize| {
            move |s: &mut Vec<Send>, seen: &mut Seen| {
                let long = |s: &Send| s.long.as_ref().is_some_and(|b| b.len() == len);
                if s.iter().any(long) || s.iter().any(|s| s.octets.len() == len) {
                    s.clear();
                    seen.ok = false;
                    (seen.outcome, seen.name, seen.sent) =
                        (Outcome::Refused, Some("too_large"), None);
                }
            }
        };
        assert!(caught(&too_large(8_192)));
        assert!(caught(&too_large(960)));

        // A reply in memory that it calls unusable, or reads as empty, and
        // capabilities that it hands out in the wrong order.
        let unusable = |seen: &mut Seen| {
            seen.ok = false;
            seen.value = Value::Nothing;
            seen.outcome = Outcome::Indeterminate;
            seen.name = Some("malformed");
        };
        assert!(caught(&|s, seen| {
            if seen.ok && s.last().is_some_and(|s| s.spilled) {
                unusable(seen);
            }
        }));
        assert!(caught(&|_, seen| {
            if let Value::Told(_, _, filling) = &mut seen.value {
                *filling = 0;
            }
        }));
        assert!(caught(&|_, seen| {
            if let Value::Told(_, caps, _) = &mut seen.value {
                caps.reverse();
            }
        }));
        // An eventcount that can't be read, a dup that is asked of the
        // channel's own session, and a pull after another position.
        assert!(caught(&|s, seen| {
            if !seen.ok && s.last().is_some_and(|s| s.method == 0xFF03) {
                seen.ok = true;
            }
        }));
        assert!(caught(&|s, _| {
            for s in s.iter_mut().filter(|s| s.method == 0xFF08) {
                s.on = OWN;
            }
        }));
        assert!(caught(&|s, _| {
            for s in s.iter_mut().filter(|s| s.method == 0xFF01) {
                s.octets[32 + 4 + 7] += 1;
            }
        }));
        // The deadline of the request that it serves is ignored, or is not
        // the most that the caller's own may be.
        for (from, to) in [(31_000, None), (31_000, Some(101_000))] {
            assert!(caught(&|s, _| {
                for s in s.iter_mut().filter(|s| s.limit == Some(from)) {
                    (s.deadline, s.limit) = (to.unwrap_or(0), to);
                    s.octets[8..16].copy_from_slice(&s.deadline.to_be_bytes());
                }
            }));
        }
        // A retry by hand that finds its capabilities gone.
        assert!(caught(&|s, seen| {
            // Only a resend has the kernel's own deadline.
            if s.first()
                .is_some_and(|s| s.deadline == 0 && s.limit.is_some())
            {
                let sent = seen.sent;
                s.clear();
                unusable(seen);
                seen.name = Some("internal");
                seen.sent = sent;
            }
        }));
        // A dup that no call took, and a session that nobody could use,
        // are deleted and not closed; and a close that failed is taken for
        // done.
        let closes = |sends: &mut Vec<Send>| {
            sends.retain(|s| s.method != CLOSE || s.on == OWN);
        };
        assert!(caught_at_the_end(Stub::Take, &closes));
        assert!(caught_at_the_end(Stub::Give, &closes));
        assert!(caught_at_the_end(Stub::Close, &|sends| {
            let first = sends.iter().position(|s| s.method == CLOSE);
            let mut i = 0..;
            sends.retain(|s| s.method != CLOSE || i.next() == Some(0) || first.is_none());
        }));
        // Each close has a second of its own, whatever others there are, or
        // the kernel isn't told of its time.
        let is_close = |s: &&mut Send| [CLOSE, 0xFF02].contains(&s.method);
        assert!(caught_at_the_end(Stub::Give, &|sends| {
            for s in sends.iter_mut().filter(is_close) {
                (s.deadline, s.limit) = (s.at + 1_000, Some(s.at + 1_000));
            }
        }));
        assert!(caught_at_the_end(Stub::StreamClose, &|sends| {
            sends
                .iter_mut()
                .filter(is_close)
                .for_each(|s| s.limit = None);
        }));
        // It closes what isn't its own to close.
        assert!(caught_at_the_end(Stub::Run, &|sends| {
            let mut close = sends[0].clone();
            close.method = CLOSE;
            sends.push(close);
        }));
    });
}

/// `call-reader`'s checks, against readers that break the order that no
/// wakeup is lost by, or a rule of the batches'.
#[test]
fn call_reader_checks_catch_a_wrong_reader() {
    use aspis_call::{
        limits::Timing,
        stream::{EndReason, StreamBatch, StreamEnd},
        streams::{Broken, Next, Reader},
    };
    use fuzz_gate::call_reader_target::{Reads, reader_seeds, reader_with};

    /// What is wrong about it.
    const TWICE: u8 = 1;
    const CREDIT: u8 = 2;
    const COUNT_AFTER: u8 = 3;
    const READY_TWICE: u8 = 4;
    const TOO_LONG: u8 = 5;
    const GOES_ON: u8 = 6;
    const NO_ITEMS: u8 = 7;

    /// The reader, with what it says changed.
    struct Wrong<const W: u8> {
        r: Reader,
        /// It says this instead.
        says: Option<Next>,
    }

    impl<const W: u8> Reads for Wrong<W> {
        fn opened(start: u64, credit: u32, t: &Timing) -> Self {
            Wrong {
                r: Reader::opened(start, credit, t),
                says: None,
            }
        }
        fn next(&self) -> Next {
            match self.says.unwrap_or(self.r.next()) {
                Next::WaitPast { count, at_most } if W == TOO_LONG => Next::WaitPast {
                    count,
                    at_most: 2 * at_most,
                },
                Next::Pull { after, .. } if W == NO_ITEMS => Next::Pull {
                    after,
                    max_items: 0,
                },
                n => n,
            }
        }
        fn after(&self) -> u64 {
            self.r.after()
        }
        fn on_batch(&mut self, b: &StreamBatch<'_>) -> Result<(), Broken> {
            self.says = None;
            let first = b.iter().next().map(|e| e.position());
            let was = self.r.clone();
            let got = self.r.on_batch(b);
            let lets = match got {
                Err(Broken::Position) => W == TWICE && first == Some(was.after()),
                Err(Broken::Credit) => W == CREDIT,
                Ok(()) => false,
            };
            if lets {
                let Next::Pull { max_items, .. } = was.next() else {
                    panic!("a batch and no pull");
                };
                let last = b.last_position().expect("it has some");
                self.r = Reader::opened(last, max_items, &fuzz_timing());
                return Ok(());
            }
            if let Next::WaitPast { .. } = self.r.next() {
                self.says = match W {
                    COUNT_AFTER => Some(Next::Count),
                    READY_TWICE => Some(Next::Ready),
                    _ => None,
                };
            }
            got
        }
        fn on_ready(&mut self) {
            self.says = None;
            self.r.on_ready();
        }
        fn on_count(&mut self, v: u64) {
            self.says = None;
            self.r.on_count(v);
        }
        fn woke(&mut self) {
            self.says = None;
            self.r.woke();
        }
        fn on_end(&mut self, e: &StreamEnd<'_>) {
            if W != GOES_ON || e.reason != EndReason::EXPIRED {
                self.r.on_end(e);
            }
        }
        fn closed(&mut self) {
            self.says = None;
            self.r.closed();
        }
    }

    fn fuzz_timing() -> Timing {
        aspis_call::testing::net::T
    }

    fn caught<R: Reads>() -> bool {
        let mut all = reader_seeds().into_iter();
        all.any(|(_, d)| panics(|| reader_with::<R>(&d)))
    }
    assert!(!caught::<Reader>());
    assert!(!caught::<Wrong<0>>());
    // It accepts a position twice, more entries than the credit, waits past
    // a count that it reads after the pull, and asks for the eventcount
    // again.
    assert!(caught::<Wrong<TWICE>>());
    assert!(caught::<Wrong<CREDIT>>());
    assert!(caught::<Wrong<COUNT_AFTER>>());
    assert!(caught::<Wrong<READY_TWICE>>());
    // It waits until the server has ended the stream, asks for more after
    // an end, and asks for nothing at all.
    assert!(caught::<Wrong<TOO_LONG>>());
    assert!(caught::<Wrong<GOES_ON>>());
    assert!(caught::<Wrong<NO_ITEMS>>());
}

/// `call-envelope`'s checks, against bindings that read an error wrongly.
#[test]
fn call_envelope_checks_catch_a_wrong_binding() {
    use fuzz_gate::call_core_targets::{Kind, Read, TABLES, Table, envelope_seeds, envelope_with};
    use idl_rt::error::Outcome;
    fn real(env: &[u8], minor: u16) -> Read {
        (TABLES[1].read)(env, minor)
    }
    common::on_big_stack(|| {
        let seeds: Vec<_> = envelope_seeds()
            .into_iter()
            .map(|(_, d)| d)
            // Every seed's envelope, through one binding.
            .filter(|d| d.len() > 3)
            .collect();
        let caught = |read: fn(&[u8], u16) -> Read| {
            let t = Table { read, ..TABLES[1] };
            let mut all = seeds.iter();
            all.any(|d| panics(|| drop(envelope_with(&t, 0, &d[3..]))))
        };
        assert!(!caught(real));
        // It calls what ran safe to send again.
        assert!(caught(|e, m| Read {
            again: true,
            ..real(e, m)
        }));
        // It drops the envelope, or reads an unreadable one as a refusal.
        assert!(caught(|e, m| Read {
            raw: false,
            ..real(e, m)
        }));
        assert!(caught(|e, m| {
            let r = real(e, m);
            let outcome = if r.raw { r.outcome } else { Outcome::Refused };
            Read { outcome, ..r }
        }));
        // It names an error by its code alone, whosever it is; and it
        // loses a detail.
        assert!(caught(|e, m| {
            let r = real(e, m);
            match r.kind {
                Kind::Rpc(t) => Read {
                    kind: Kind::App(t),
                    ..r
                },
                kind => Read { kind, ..r },
            }
        }));
        assert!(caught(|e, m| {
            let mut r = real(e, m);
            if let Kind::Rpc(t) = &mut r.kind {
                t.json = Some("{}".into());
            }
            r
        }));
    });
}

/// `call-text`'s checks, against texts that show a sensitive value or
/// leave their grammar, and a writer that takes too little room.
#[test]
fn call_text_checks_catch_a_wrong_text() {
    use fuzz_gate::call_core_targets::{METHODS, Method, text_seeds, text_with};
    use idl_rt::json::Overflow;
    fn change(
        (a, buf): (&fuzz_gate::call_core_targets::Asked<'_>, &mut [u8]),
        from: &str,
        to: &str,
    ) -> Option<Result<usize, Overflow>> {
        let n = match (METHODS[0].call)(a, buf)? {
            Ok(n) => n,
            e => return Some(e),
        };
        let t = String::from_utf8(buf[..n].to_vec()).unwrap();
        let t = t.replace(from, to);
        let Some(room) = buf.get_mut(..t.len()) else {
            return Some(Err(Overflow));
        };
        room.copy_from_slice(t.as_bytes());
        Some(Ok(t.len()))
    }
    common::on_big_stack(|| {
        let seeds: Vec<_> = text_seeds()
            .into_iter()
            .map(|(_, d)| d)
            .filter(|d| d[0] == 0 && d.len() > 4 && d[1] & 3 == 0)
            .collect();
        let caught = |call| {
            let m = Method { call, ..METHODS[0] };
            let mut all = seeds.iter();
            all.any(|d| panics(|| drop(text_with(&m, d[1], 0, &d[4..]))))
        };
        assert!(!caught(METHODS[0].call));
        assert!(caught(|a, b| change(
            (a, b),
            "\"credentials\":null",
            "\"credentials\":\"token\""
        )));
        assert!(caught(|a, b| change(
            (a, b),
            "aspis.bind/1",
            "aspis.bind/01"
        )));
        assert!(caught(|a, b| change((a, b), " {", "  {")));
        // A cut text, called whole.
        assert!(caught(|a, b| match (METHODS[0].call)(a, b)? {
            Err(Overflow) => Some(Ok(b.len())),
            r => Some(r),
        }));
    });
}

/// `idl-bind`'s checks, against wrong decisions: the runtime disagrees
/// with each.
#[test]
fn idl_bind_checks_catch_a_wrong_decision() {
    use fuzz_gate::call_core_targets::{Decide, bind_seeds, bind_with, decide};
    common::on_big_stack(|| {
        let seeds = bind_seeds();
        let caught = |wrong: Decide| {
            let mut all = seeds.iter();
            all.any(|(_, d)| panics(|| drop(bind_with(d, wrong))))
        };
        assert!(!caught(decide));
        // Credentials, the grant's object, its groups and the smallest
        // minor, each ignored.
        assert!(caught(|n, g, a, q| {
            let mut q = q.clone();
            q.credentials = None;
            decide(n, g, a, &q)
        }));
        assert!(caught(|n, _, a, q| decide(n, None, a, q)));
        assert!(caught(|n, g, a, q| {
            let whole: Vec<_> = a.iter().map(|(m, _)| (*m, None)).collect();
            decide(n, g, &whole, q)
        }));
        assert!(caught(|n, g, a, q| {
            let mut q = q.clone();
            q.minimum_minor = 0;
            decide(n, g, a, &q)
        }));
        // One refusal in place of another, and a method too many.
        assert!(caught(|n, g, a, q| decide(n, g, a, q).map_err(|e| {
            if e == "bind_refused" {
                "no_such_object"
            } else {
                e
            }
        })));
        assert!(caught(|n, g, a, q| decide(n, g, a, q).map(
            |(x, y, mut m)| {
                m.push(12);
                (x, y, m)
            }
        )));
    });
}

/// `gpt-read`'s second reader, against readers that never take the backup,
/// take the first of two partitions, look for another type, give an error
/// where there is an answer, or overlook a table behind another system's
/// sector 0.
#[test]
fn the_second_table_reader_catches_a_wrong_one() {
    use aspis_gpt::{Error, Guid, find};
    use fuzz_gate::gpt_targets::{Reader, check, gpt_read_seeds};
    let cases: &[(&str, Reader)] = &[
        ("signature", |disk, scratch, kind| {
            match find(disk, scratch, kind)? {
                f if f.fell_back.is_some() => Err(Error::Signature),
                f => Ok(f),
            }
        }),
        ("ambiguous", |disk, scratch, kind| {
            find(disk, scratch, kind).map_err(|_| Error::NotFound)
        }),
        ("sound-1", |disk, scratch, _| {
            find(disk, scratch, Guid::EFI_SYSTEM)
        }),
        ("not-found", |disk, scratch, kind| {
            find(disk, scratch, kind).map_err(|_| Error::Range)
        }),
        ("mbr-hybrid", |disk, scratch, kind| {
            find(disk, scratch, kind).map_err(|_| Error::ProtectiveMbr)
        }),
        ("mbr-no-store", |disk, scratch, kind| {
            find(disk, scratch, kind).map_err(|_| Error::Unprotected)
        }),
        ("sound-0", |disk, scratch, kind| {
            let mut found = find(disk, scratch, kind)?;
            found.partition.attributes ^= 1;
            Ok(found)
        }),
    ];
    for (name, broken) in cases {
        let seed = call_seed(gpt_read_seeds(), name);
        check(&seed, find);
        assert!(panics(|| drop(check(&seed, *broken))), "{name}");
    }
}

/// `boot-manifest`'s own count of what the root server relies on, against
/// checks that each let one reason by, and one that counts pages wrong.
#[test]
fn a_manifest_let_by_is_caught() {
    use aspis_boot::check::{Flavor, Inputs, Reason, Refusal, Sums, check, reserved_pages};
    use aspis_boot::manifest::types::Manifest;
    use fuzz_gate::boot_targets::{Checker, boot_manifest_seeds, run};
    use kmem::untyped::JOB_BITS;
    fn let_by(m: &Manifest<'_>, i: &Inputs<'_>, by: fn(Reason) -> bool) -> Result<Sums, Refusal> {
        check(m, i).or_else(|r| match by(r.reason) {
            true => Ok(Sums {
                bank: m
                    .entries
                    .iter()
                    .map(|e| (1u64 << e.jobs.service_piece_bits) + (1 << JOB_BITS))
                    .sum(),
                pages: u64::from(m.store_headroom_pages)
                    + m.entries.iter().map(|e| reserved_pages(&e)).sum::<u64>(),
            }),
            false => Err(r),
        })
    }
    macro_rules! without {
        ($($seed:literal: $reason:pat),+ $(,)?) => {
            [$(($seed, |m, i| let_by(m, i, |r| matches!(r, $reason)))),+]
        };
    }
    let cases: &[(&str, Checker)] = &without! {
        "bad-name": Reason::BadName,
        "duplicate-name": Reason::DuplicateName,
        "bad-environment": Reason::BadEnvironment(_),
        "unknown-entry": Reason::UnknownEntry,
        "unknown-condition": Reason::UnknownCondition,
        "not-earlier": Reason::NotEarlier,
        "cycle": Reason::Cycle,
        "bad-priority": Reason::BadPriority,
        "served-too-low": Reason::ServedTooLow,
        "serves-root-too-low": Reason::ServesRootTooLow,
        "unknown-endpoint": Reason::UnknownEndpoint,
        "core-full": Reason::CoreFull { .. },
        "core-full-on-one": Reason::CoreFull { .. },
        "short-budget": Reason::ShortBudget,
        "bad-period": Reason::BadPeriod,
        "too-many-pages": Reason::TooManyPages,
        "short-headroom": Reason::ShortHeadroom,
        "bank-full": Reason::BankFull,
        "too-many-given": Reason::TooManyGiven,
        "too-many-offers": Reason::TooManyOffers,
        "offer-mismatch": Reason::OfferMismatch,
        "too-many-grants": Reason::TooManyGrants,
        "bad-route": Reason::BadRoute,
        "data-of-another-resource": Reason::BadRoute,
        "no-data": Reason::NoData,
        "data-twice": Reason::DataTwice,
        "reads-image": Reason::ReadsImage,
        "stops-after": Reason::StopsAfter,
        "too-many-root-holders": Reason::TooManyRootHolders,
        "power-key-too-many": Reason::TooManyRootHolders,
        "power-key-stops": Reason::PowerKeyStops,
        "power-key-waits": Reason::PowerKeyWaits,
        "long-phase": Reason::LongPhase,
        "short-phase": Reason::ShortPhase,
        "stops-too-long": Reason::StopsTooLong,
        "secrets-not-cleared": Reason::SecretsNotCleared,
        "last-cleared": Reason::LastCleared,
        "too-much-to-clear": Reason::TooMuchToClear,
        "routes-lifecycle": Reason::GivesLifecycle,
        "grants-lifecycle": Reason::GivesLifecycle,
        "bad-prefix": Reason::BadPrefix,
        "duplicate-prefix": Reason::DuplicatePrefix,
        "unknown-grant": Reason::UnknownGrant,
        "systype-alone": Reason::SystypeAlone,
        "wrong-root": Reason::WrongRoot,
        "wrong-node-root": Reason::WrongRoot,
        "pool-not-reboot": Reason::PoolNotReboot,
        "pool-serves-nothing": Reason::UnknownEndpoint,
        "pool-served-too-low": Reason::ServedTooLow,
        "cache-before-memory-server": Reason::CacheBeforeMemoryServer,
        "low-watermark": Reason::LowWatermark,
        "headroom-under-watermark": Reason::HeadroomUnderWatermark,
        "pool-watches": Reason::OfferMismatch,
        "restore-without-service": Reason::RestoreWithoutService,
        "second-restore": Reason::SecondRestore,
        "passive-by-main": Reason::PassiveByMain,
        "passive-too-high": Reason::PassiveTooHigh,
        "no-spare-share": Reason::NoSpareShare { .. },
        "no-spare-share-on-two": Reason::NoSpareShare { .. },
        "short-liveness": Reason::ShortLiveness,
        "liveness-not-asked": Reason::LivenessNotAsked,
        "needs-an-uncritical-manager": Reason::NeedsUncritical,
        "needs-an-uncritical-condition": Reason::NeedsUncritical,
        "restart-with-class": Reason::RestartWithClass,
        "bad-restart-bound": Reason::BadRestartBound,
        "long-restart-waits": Reason::LongRestartWaits,
        "manager-of-once": Reason::ManagerOfOnce,
        "no-watchdog-time": Reason::NoTime,
        "unknown-watchdog": Reason::UnknownEntry,
        "watchdog-not-critical": Reason::WatchdogNotCritical,
        "short-watchdog": Reason::ShortWatchdog,
        "second-disk-key": Reason::SecondDiskKey,
        "disk-key-not-storage": Reason::DiskKeyNotStorage,
        "disk-key-debugged": Reason::DiskKeyDebugged,
        "disk-key-phase": Reason::DiskKeyPhase,
        "storage-without-disk-key": Reason::StorageWithoutDiskKey,
        "second-slot-key": Reason::SecondSlotKey,
        "slot-key-not-keys": Reason::SlotKeyNotKeys,
        "slot-key-debugged": Reason::SlotKeyDebugged,
        "slot-key-without-store": Reason::SlotKeyWithoutStore,
        "keys-without-slot-key": Reason::KeysWithoutSlotKey,
        "log-reader-debugged": Reason::LogReaderDebugged,
        "log-read-twice": Reason::LogReadTwice,
        "reads-log": Reason::ReadsLog,
        "too-many-log-readers": Reason::TooManyLogReaders,
        "second-status": Reason::SecondStatus,
        "never-given-up": Reason::NeverGivenUp,
        "start-without-restart": Reason::StartWithoutRestart,
        "outlasts-watchdog": Reason::OutlastsWatchdog,
        "not-process-manager": Reason::NotProcessManager,
        "programs-limit-under-pages": Reason::ProgramsLimitUnderPages,
        "bad-programs-piece": Reason::BadProgramsPiece,
        "programs-debugged": Reason::ProgramsDebugged,
        "programs-without-control": Reason::ProgramsCantRun,
        "programs-without-a-share": Reason::ProgramsCantRun,
        "programs-on-trusted-core": Reason::ProgramsOnTrustedCore,
        "programs-past-a-core": Reason::CoreFull { .. },
        "programs-past-the-piece": Reason::ServicePieceTooSmall,
        "programs-too-much-to-clear": Reason::TooMuchToClear,
        "programs-name-taken": Reason::DuplicateCapabilityName,
        "second-programs": Reason::SecondPrograms,
        "programs-without-prefixes": Reason::ProgramsWithoutPrefixes,
    };
    for (name, broken) in cases {
        let seed = call_seed(boot_manifest_seeds(), name);
        assert_ne!(run(&seed, check), ["passes"], "{name}");
        assert!(panics(|| drop(run(&seed, *broken))), "{name}");
    }
    for name in [
        "four-root-holders",
        "power-key-first",
        "both-roots",
        "passive",
        "storage",
        "keys",
        "log-reader",
        "servers",
        "restart-with",
        "start-without",
        "clears-in-time",
        "restart-bound",
        "process-manager",
        "two-log-readers",
        "status",
        "clears-more-than-production",
    ] {
        let holders = call_seed(boot_manifest_seeds(), name);
        assert_eq!(run(&holders, check), ["passes"], "{name}");
    }
    for name in [
        "with-programs",
        "with-programs-in-production",
        "programs-of-a-test",
    ] {
        let seed = call_seed(boot_manifest_seeds(), name);
        assert_eq!(run(&seed, check), ["passes-with-programs"], "{name}");
    }
    let good = call_seed(boot_manifest_seeds(), "good");
    assert_eq!(run(&good, check), ["passes"]);
    let off_by_one: Checker = |m, i| {
        let mut sums = check(m, i)?;
        sums.pages += 1;
        Ok(sums)
    };
    assert!(panics(|| drop(run(&good, off_by_one))));
    // Production's own bound isn't a test build's.
    let as_a_test: Checker = |m, i| {
        check(
            m,
            &Inputs {
                flavor: Flavor::Test,
                ..*i
            },
        )
    };
    let more = call_seed(boot_manifest_seeds(), "clears-more-than-production");
    assert!(panics(|| drop(run(&more, as_a_test))));
}

/// `names-resolve`'s two checks: of a name's forms against the grammar, and
/// of what a path led to against the slow resolver.
#[test]
fn the_slow_resolver_and_the_grammar_catch_a_wrong_name() {
    use aspis_names::{
        name::{BadTarget, check_variant_target},
        resolve::{End, Error, On},
        testing::{Outcome, World},
    };
    use fuzz_gate::names_target::{FORMS, Forms, check_names, names_resolve_seeds};
    let uuid = b"0123abcd-0123-0123-0123-0123456789ab";
    let forms: &[(&[u8], Forms)] = &[
        (
            b"..",
            Forms {
                entry: |n| !n.is_empty() && !n.contains(&b'/'),
                ..FORMS
            },
        ),
        (
            b"a//b",
            Forms {
                walk: |p| !p.contains(&0),
                ..FORMS
            },
        ),
        (
            b"$(HOME)",
            Forms {
                variant: |t| match check_variant_target(t) {
                    Err(BadTarget::Variable) => Ok(()),
                    r => r,
                },
                ..FORMS
            },
        ),
        (
            uuid,
            Forms {
                node: |n| n.len() < 64,
                ..FORMS
            },
        ),
    ];
    for (text, broken) in forms {
        check_names(text, FORMS);
        assert!(panics(|| drop(check_names(text, *broken))), "{text:?}");
    }

    let world = |name| World::read(&call_seed(names_resolve_seeds(), name));
    let led = |end, number, path: &str| -> Outcome { Ok((end, number, path.into())) };
    let cases: &[(&str, Outcome)] = &[
        // Another directory, another path to it, and a refusal of what is
        // there.
        ("directory", led(End::Directory, Some(1), "/a/b")),
        ("directory", led(End::Directory, Some(2), "/b")),
        ("directory", Err(Error::NoSuchName)),
        // `..` before the link, and a prefix read at the start alone.
        ("link-up", led(End::Directory, Some(1), "/a")),
        ("into-a-prefix", Err(Error::NoSuchName)),
        // A prefix's name inside another, and one link too many.
        ("not-in-a-prefix", led(End::Directory, Some(4), "/tmpx")),
        ("forty-one-links", led(End::Directory, Some(0), "/")),
        // Bounds that this path doesn't reach.
        ("directory", Err(Error::TooLong)),
        ("directory", Err(Error::TooManyCalls)),
        ("escapes", led(End::Directory, Some(0), "/")),
    ];
    for (name, wrong) in cases {
        let (w, path) = world(name);
        let (fast, calls) = w.check(&path);
        assert_ne!(fast, *wrong, "{name}");
        let calls = if calls.is_empty() {
            vec![(On::Start, Vec::new(), true)]
        } else {
            calls
        };
        assert!(
            panics(|| w.compare(&path, wrong, &calls)),
            "{name}: {wrong:?}"
        );
    }
}

/// `names-stored`'s two checks: of the pages that a tree would write against
/// those that it read, and of what a store has against what the tree has.
#[test]
fn the_stored_pages_and_the_tree_catch_a_wrong_directory() {
    use aspis_names::{
        testing::stored::{
            Dump, Little, Memory, Script, agrees, directory, dump, read_again, same,
        },
        tree::Refused,
    };
    use fuzz_gate::stored_target::names_stored_seeds;
    let script = |name| Script::read(&call_seed(names_stored_seeds(), name));
    let store = script("sound").memory();
    let tree: Box<Little> = read_again(&store, 40);
    assert!(!same(&tree, &store), "nothing is left out");

    // The store has another octet than what was read: in a header, in an
    // entry, in a slot that is free.
    for (n, page, at) in [(0, 0, 20), (0, 0, 30), (0, 1, 5), (1, 1, 30), (0, 2, 2048)] {
        let mut other = Memory::new();
        for d in 0..3 {
            let mut pages = store.get(&directory(d)).unwrap();
            if d == n {
                pages[page][at] ^= 1;
            }
            other.set(directory(d), pages);
        }
        let caught = panics(|| assert!(!same(&tree, &other)));
        assert!(caught, "octet {at} of page {page} of {n}");
    }
    // A tombstone that is left out is said to be.
    let low = script("gone-below-the-floor").memory();
    assert!(same(&read_again::<24, 6, 4, 16>(&low, 40), &low));

    let wrote = dump(&tree);
    agrees(&wrote, &wrote).unwrap();
    type Spoil = fn(&mut Dump);
    let spoils: [(&str, Spoil); 8] = [
        ("an entry is lost", |d| {
            let l = d.get_mut(&b""[..]).unwrap().as_mut().unwrap();
            l.members.remove(&b"a"[..]);
        }),
        ("a tombstone is lost", |d| {
            let l = d.get_mut(&b""[..]).unwrap().as_mut().unwrap();
            l.members.remove(&b"x.y"[..]);
        }),
        ("an entry has another position", |d| {
            let l = d.get_mut(&b"dd"[..]).unwrap().as_mut().unwrap();
            l.members.get_mut(&b"a"[..]).unwrap().position += 1;
        }),
        ("a link leads elsewhere", |d| {
            let l = d.get_mut(&b""[..]).unwrap().as_mut().unwrap();
            l.members.get_mut(&b"b"[..]).unwrap().target.push(b'x');
        }),
        ("the floor went up", |d| {
            d.get_mut(&b""[..]).unwrap().as_mut().unwrap().floor += 1;
        }),
        ("the last position went back", |d| {
            d.get_mut(&b"dd"[..]).unwrap().as_mut().unwrap().last -= 1;
        }),
        ("a directory is damaged", |d| {
            d.insert(b"dd".to_vec(), Err(Refused::Damaged));
        }),
        ("there is one more", |d| {
            d.insert(b"q".to_vec(), Err(Refused::Damaged));
        }),
    ];
    for (what, spoil) in spoils {
        let mut read = wrote.clone();
        spoil(&mut read);
        assert!(agrees(&wrote, &read).is_err(), "{what}");
    }
}

/// `store-format`'s checks of a node in its place, against a check of the
/// node alone: it takes one of another place, with other bounds, or of a
/// volume too small for its pointers.
#[test]
fn a_nodes_place_catches_a_check_of_the_node_alone() {
    use aspis_store::format::node::NodeRef;
    use fuzz_gate::store_targets::{check_placed, store_format_seeds};
    let seed = |name| call_seed(store_format_seeds(), name);
    assert_eq!(
        check_placed(&seed("placed-leaf"), |o, _, _| NodeRef::check(o)),
        Ok(())
    );
    for name in [
        "placed-address",
        "placed-birth",
        "placed-level",
        "placed-low",
        "placed-high",
        "placed-small",
    ] {
        let broken = || assert!(check_placed(&seed(name), |o, _, _| NodeRef::check(o)).is_ok());
        assert!(panics(broken), "{name}");
    }
}

/// `store-mount`'s comparison of a volume whose store was only restarted
/// with what it held before somebody changed its disk. A page may be lost,
/// and says so. Nothing else may differ.
#[test]
fn a_volume_that_isnt_what_it_was_is_caught() {
    use aspis_store::{Error, Stat, testing::samples};
    use fuzz_gate::store_targets::{Held, still_holds};
    let stat = Stat {
        size: 5000,
        manager: 9,
        commits: 3,
        changed: false,
    };
    let object = |id| (id, stat, vec![Ok(1), Ok(2)], vec![None, Some(vec![7])]);
    let before: Held = vec![object(samples::a()), object(samples::b())];
    let with = |change: fn(&mut Held)| {
        let mut now = before.clone();
        change(&mut now);
        still_holds(&now, &before)
    };
    assert!(with(|_| {}));
    assert!(with(|now| now[1].2[0] = Err(Error::Checksum)));
    let wrong: [fn(&mut Held); 7] = [
        |now| now[1].2[0] = Ok(3),
        |now| now[0].2.truncate(1),
        |now| now[0].1.size = 4999,
        |now| now[0].1.commits = 2,
        |now| now[0].3[1] = Some(vec![8]),
        |now| now[0].3[1] = None,
        |now| now.truncate(1),
    ];
    for (n, change) in wrong.into_iter().enumerate() {
        assert!(!with(change), "{n}");
    }
}

/// `store-mount`'s comparison of what was committed with what the last
/// mount gives, against disks that a broken store could leave: one without
/// the newer root record, which had the last commits, and one with every
/// page and node damaged.
#[test]
fn a_volume_that_lost_a_commit_is_caught() {
    use aspis_store::{
        BLOCK_SIZE,
        format::root::SLOTS,
        testing::{SimDisk, plant},
    };
    use fuzz_gate::store_targets::{check_mount, store_mount_seeds};
    fn without_the_newer(disk: &mut SimDisk) {
        let mut image = disk.image().clone();
        let of = |slot| plant::read(disk.image(), slot).fields().generation;
        image.set_block(SLOTS[usize::from(of(1) > of(0))], &[0; BLOCK_SIZE]);
        *disk = SimDisk::from_image(image);
    }
    fn damaged(disk: &mut SimDisk) {
        let mut image = disk.image().clone();
        let blocks: Vec<u64> = image.written().filter(|b| *b >= 128).collect();
        for block in blocks {
            image.flip(block, 4000, 1);
        }
        *disk = SimDisk::from_image(image);
    }
    let seed = call_seed(store_mount_seeds(), "calls-commit");
    check_mount(&seed, |_| {});
    for (name, meddle) in [
        (
            "the newer root record",
            without_the_newer as fn(&mut SimDisk),
        ),
        ("damage", damaged),
    ] {
        assert!(panics(|| drop(check_mount(&seed, meddle))), "{name}");
    }
}

/// A `tree-` seed's octets after its first `skip`.
fn tree_seed(seeds: Vec<(String, Vec<u8>)>, name: &str, skip: usize) -> Vec<u8> {
    let (_, input) = seeds.into_iter().find(|(n, _)| n == name).expect(name);
    input[skip..].to_vec()
}

/// `tree-proof`'s checks (C27) fail on a wrong path, decoder, verifier,
/// writer or stored node, and pass the real ones.
#[test]
fn tree_proof_checks_catch_wrong_codecs() {
    use aspis_tree::{Answer, Hash, Key, Path, Proof, ProofError};
    use fuzz_gate::tree_targets::{
        FIXED, Read, check_node, check_path, check_proof, check_proof_form, proof_seeds,
    };
    common::on_big_stack(|| {
        // Paths. The catalog's keys aren't defined, tree 16 isn't one, and
        // the realm's record has one key.
        let real = |p: &[u8; 33]| {
            let path = Path::from_octets(*p);
            (path, path.as_ref().and_then(Key::parse))
        };
        let mut realm = [0; 33];
        realm[1] = 1;
        for p in [realm, [5; 33], [16; 33]] {
            let (path, key) = real(&p);
            assert!(!panics(|| check_path(&p, path, key)));
        }
        let (path, key) = real(&realm);
        assert!(panics(|| check_path(&realm, None, None)));
        assert!(panics(|| check_path(&realm, path, None)));
        assert!(panics(|| check_path(&[5; 33], real(&[5; 33]).0, key)));
        assert!(panics(|| check_path(&[16; 33], path, None)));
        let (other, other_key) = real(&[2; 33]);
        assert!(panics(|| check_path(&realm, other, key)));
        assert!(panics(|| check_path(&realm, path, other_key)));

        // The proof that marker `0180` isn't over a path beside it, and the
        // same with a bit set after the prefix's end.
        let cut = &FIXED[2];
        let place: [u8; 33] = std::array::from_fn(|i| i as u8 + 1);
        let proof = cut.model.proof(&place);
        let form = |p: &[u8]| Proof::decode(p).map(|q| q.encode());
        assert!(!panics(|| check_proof_form(&proof, form(&proof))));
        let mut padded = proof.clone();
        padded[5 + 2] |= 1;
        assert_eq!(form(&padded), Err(ProofError::Padding));
        assert!(!panics(|| check_proof_form(&padded, form(&padded))));
        // A decoder that takes it, or gives another reason; one that finds
        // it where it isn't; one that is lenient or strict elsewhere; and an
        // encoder that loses an octet.
        assert!(panics(|| check_proof_form(&padded, Ok(padded.clone()))));
        assert!(panics(|| check_proof_form(&padded, Err(ProofError::Bits))));
        assert!(panics(|| check_proof_form(
            &proof,
            Err(ProofError::Padding)
        )));
        assert!(panics(|| check_proof_form(&proof, Err(ProofError::Epoch))));
        let long = [&proof[..], &[0]].concat();
        assert!(panics(|| check_proof_form(&long, Ok(long.clone()))));
        assert!(panics(|| check_proof_form(&proof, Ok(proof[1..].to_vec()))));

        // The verifier, over the golden realm's tree: a path that is there,
        // one that is revoked, and one that isn't there.
        let realm = &FIXED[5];
        let root = Hash::from_octets(realm.model.root());
        for (words, _) in fuzz_gate::tree_targets::golden("proof") {
            if words[0] != "realm" {
                continue;
            }
            let octet = |i| u8::from_str_radix(&words[1][2 * i..2 * i + 2], 16).unwrap();
            let place: [u8; 33] = std::array::from_fn(octet);
            let path = Path::from_octets(place).unwrap();
            let fits = realm.prove(&path);
            let answer = Proof::decode(&fits).unwrap().check(&root, &path);
            let check = |octets: &[u8], got, written: &[u8]| {
                panics(|| check_proof(&realm.model, &place, octets, got, written))
            };
            assert!(!check(&fits, answer, &fits));
            // One that refuses it, or gives a fault of form.
            assert!(check(&fits, Err(ProofError::Root), &fits));
            assert!(check(&long, Err(ProofError::Epoch), &fits));
            // One that takes another proof.
            let mut second = fits.clone();
            *second.last_mut().unwrap() ^= 1;
            assert!(!check(&second, Err(ProofError::Root), &fits));
            assert!(check(&second, answer, &fits));
            // One that says something else.
            let wrong = match answer.unwrap() {
                Answer::Absent => Answer::Present(root),
                Answer::Present(_) | Answer::Revoked { .. } => Answer::Absent,
            };
            assert!(check(&fits, Ok(wrong), &fits));
            if let Ok(Answer::Revoked { prefix, epoch }) = answer {
                let epoch = epoch + 1;
                let later = Ok(Answer::Revoked { prefix, epoch });
                assert!(check(&fits, later, &fits));
            }
            // A writer of another proof.
            assert!(check(&fits, answer, &second));
        }

        // Stored nodes, through a decoder that ignores an unused octet, one
        // that refuses a good node, an encoder and a hash that are wrong,
        // and a table that lets anything be marked.
        let read = |n: &[u8; 128]| {
            let node = aspis_tree::Node::decode(n).ok()?;
            let may_mark = match &node {
                aspis_tree::Node::Marker { prefix, .. } => {
                    Some(aspis_tree::key::Unit::parse(prefix).is_some())
                }
                _ => None,
            };
            Some(Read {
                again: node.encode().unwrap(),
                hash: node.hash().unwrap(),
                may_mark,
            })
        };
        for name in ["leaf", "branch-9", "marker-2-9", "marker-2-25"] {
            let node = tree_seed(proof_seeds(), &format!("node-{name}"), 1);
            let node: [u8; 128] = node.try_into().unwrap();
            let good = read(&node).unwrap();
            assert!(!panics(|| check_node(&node, Some(good))), "{name}");
            assert!(panics(|| check_node(&node, None)), "{name}");
            let mut unused = node;
            unused[44] = 1;
            assert!(!panics(|| check_node(&unused, None)), "{name}");
            let again = unused;
            assert!(
                panics(|| check_node(&unused, Some(Read { again, ..good }))),
                "{name}"
            );
            assert!(
                panics(|| check_node(&node, Some(Read { again, ..good }))),
                "{name}"
            );
            let hash = root;
            assert!(
                panics(|| check_node(&node, Some(Read { hash, ..good }))),
                "{name}"
            );
            let may_mark = Some(good.may_mark != Some(true));
            assert!(
                panics(|| check_node(&node, Some(Read { may_mark, ..good }))),
                "{name}"
            );
        }
    });
}

/// `tree-root`'s checks fail on a wrong decoder, a signature that shouldn't
/// verify, and a follower that takes roots in another order.
#[test]
fn tree_root_checks_catch_a_wrong_verifier() {
    use aspis_object_id::ObjectId;
    use aspis_tree::{
        Hash,
        root::{Follower, Refusal, RootBody, RootError, SignedRoot, Step},
    };
    use fuzz_gate::{
        tree_model::{self as model, Order},
        tree_targets::{
            KNOWN, REALM, check_body, check_follower, check_root_form, check_verified, root_seeds,
        },
    };
    common::on_big_stack(|| {
        let known = &KNOWN[0];
        let body = known.body.octets();
        let hash = Hash::from_octets(model::body_hash(&body));
        // A body.
        let read = RootBody::decode(&body).map(|b| (b.octets(), b.hash()));
        assert!(!panics(|| check_body(&body, read)));
        assert!(panics(|| check_body(&body, Err(RootError::Date))));
        assert!(panics(|| check_body(&body, Ok((body[1..].to_vec(), hash)))));
        let other = Hash::from_octets([0; 32]);
        assert!(panics(|| check_body(&body, Ok((body.clone(), other)))));
        // Epoch 1 with a previous hash.
        let mut linked = body.clone();
        linked[127] = 1;
        assert!(!panics(|| check_body(&linked, Err(RootError::Previous))));
        assert!(panics(|| check_body(&linked, Err(RootError::Signing))));
        let taken = (linked.clone(), Hash::from_octets(model::body_hash(&linked)));
        assert!(panics(|| check_body(&linked, Ok(taken))));

        // A signed root's form, and a hint's that is malformed.
        let root = &known.octets;
        let form = |r: &[u8]| SignedRoot::decode(r).map(|s| s.encode());
        assert!(!panics(|| check_root_form(root, form(root))));
        assert!(panics(|| check_root_form(root, Ok(root[1..].to_vec()))));
        for e in [RootError::Signature, RootError::Trailing] {
            assert!(panics(|| check_root_form(root, Err(e))), "{e:?}");
        }
        let hint = tree_seed(root_seeds(), "hint-count", 2);
        assert!(!panics(|| check_root_form(&hint, form(&hint))));
        assert!(panics(|| check_root_form(&hint, Ok(hint.clone()))));
        assert!(panics(|| check_root_form(&hint, Err(RootError::Date))));
        let short = &root[..root.len() - 1];
        assert!(!panics(|| check_root_form(short, form(short))));
        assert!(panics(|| check_root_form(short, Ok(short.to_vec()))));
        assert!(panics(|| check_root_form(short, Err(RootError::Key))));

        // A verifier that takes a changed body, or refuses a known root; one
        // that skips the realm or the key; and one that gives another hash.
        let signer = (1, known.body.key_id);
        assert!(!panics(|| check_verified(root, signer, Ok(hash))));
        assert!(panics(|| check_verified(root, signer, Ok(other))));
        for e in [RootError::Signature, RootError::Key, RootError::Realm] {
            assert!(panics(|| check_verified(root, signer, Err(e))), "{e:?}");
        }
        let changed = tree_seed(root_seeds(), "changed-tree", 2);
        let own = Hash::from_octets(model::body_hash(&changed[..body.len()]));
        let refused = Err(RootError::Signature);
        assert!(!panics(|| check_verified(&changed, signer, refused)));
        assert!(panics(|| check_verified(&changed, signer, Ok(own))));
        // One that skips a half of the signature: the body is a known one.
        for part in ["changed-challenge", "changed-rsa"] {
            let half = tree_seed(root_seeds(), part, 2);
            assert!(!panics(|| check_verified(&half, signer, refused)));
            assert!(panics(|| check_verified(&half, signer, Ok(hash))));
        }
        let elsewhere = KNOWN.iter().find(|k| k.name == "other-realm").unwrap();
        let elsewhere = &elsewhere.octets;
        let realm = Err(RootError::Realm);
        assert!(!panics(|| check_verified(elsewhere, signer, realm)));
        assert!(panics(|| check_verified(elsewhere, signer, Ok(hash))));
        let key = Err(RootError::Key);
        assert!(!panics(|| check_verified(root, (2, signer.1), key)));
        assert!(panics(|| check_verified(root, (2, signer.1), Ok(hash))));

        // Followers: one that takes a fork, and one that gives each of the
        // other answers to a first root.
        let new = || {
            let model = model::Follower::new(REALM);
            (Follower::new(ObjectId::from_octets(REALM)), model)
        };
        let (follower, mut model) = new();
        let want = model.accept(&known.body);
        assert_eq!(want, Order::First);
        // It says that it took the root, and keeps nothing.
        assert!(panics(|| check_follower(
            want,
            &model,
            Ok(Step::First),
            &follower
        )));
        let (follower, model) = new();
        for (got, order) in [
            (Ok(Step::First), Order::First),
            (Ok(Step::Newer), Order::Newer),
            (Ok(Step::Same), Order::Same),
            (Err(Refusal::Realm), Order::Realm),
            (Err(Refusal::OldKey), Order::OldKey),
            (Err(Refusal::Older), Order::Older),
            (Err(Refusal::Fork), Order::Fork),
            (Err(Refusal::Forked), Order::Forked),
        ] {
            for want in [Order::First, Order::Same, Order::Older, Order::Fork] {
                let failed = panics(|| check_follower(want, &model, got, &follower));
                assert_eq!(failed, want != order, "{want:?}, {got:?}");
            }
        }
        // It forgets the fork.
        let forked = model::Follower {
            forked: true,
            ..model
        };
        assert!(panics(|| check_follower(
            Order::Fork,
            &forked,
            Err(Refusal::Fork),
            &follower
        )));
    });
}

/// `tree-record`'s checks fail on a wrong decoder, an encoder that loses
/// what it doesn't know, and a check that misses or makes up a fault.
#[test]
fn tree_record_checks_catch_a_wrong_reader() {
    use aspis_tree::{
        Path,
        record::{RecordError, check, decode, encode},
    };
    use fuzz_gate::{
        tree_model::own_path,
        tree_targets::{check_record, check_record_form, record_error, record_seeds},
    };
    common::on_big_stack(|| {
        let seed = |name: &str| tree_seed(record_seeds(), name, 34);
        let form = |r: &[u8]| decode(r).map(|e| encode(&e).unwrap());
        // An encoder that drops the later fields, a decoder that refuses
        // them, and one that takes a record that is cut or too long.
        let later = seed("realm-later-fields");
        assert!(!panics(|| check_record_form(&later, form(&later))));
        assert!(panics(|| check_record_form(&later, form(&seed("realm")))));
        let malformed = Err(RecordError::Malformed);
        assert!(panics(|| check_record_form(&later, malformed.clone())));
        let cut = &later[..later.len() - 1];
        assert!(!panics(|| check_record_form(cut, malformed.clone())));
        assert!(panics(|| check_record_form(cut, Ok(cut.to_vec()))));
        assert!(panics(|| check_record_form(cut, Err(RecordError::Place))));
        let over = seed("later-arm-over");
        assert!(!panics(|| check_record_form(&over, form(&over))));
        assert!(panics(|| check_record_form(&over, Ok(over.clone()))));
        assert!(panics(|| check_record_form(&over, malformed.clone())));

        // Every seed that can be read, and the wrong answers to it: a fault
        // that it doesn't have, and none if it has one.
        let mut faults = std::collections::BTreeSet::new();
        for (name, input) in record_seeds() {
            if input.len() < 34 {
                continue;
            }
            let mut place: [u8; 33] = input[1..34].try_into().unwrap();
            let record = &input[34..];
            if decode(record).is_err() {
                continue;
            }
            if input[0] % 2 == 1 {
                place = own_path(record, &place).unwrap_or(place);
            }
            let got = check(&Path::from_octets(place).unwrap(), record).map(|_| ());
            assert!(!panics(|| check_record(&place, record, got)), "{name}");
            let form = Err(RecordError::Malformed);
            assert!(panics(|| check_record(&place, record, form)), "{name}");
            if let Err(e) = got {
                assert!(panics(|| check_record(&place, record, Ok(()))), "{name}");
                faults.insert(record_error(e));
            }
        }
        // Every refusal but the two of form was missed once.
        assert_eq!(faults.len(), 24, "{faults:?}");
    });
}

/// `authzen-answer`'s model catches a reader that is wrong either way: one
/// that refuses good answers, gives another reason, or reads a permit as a
/// denial (`fuzz_gate::authzen_targets`).
#[test]
fn authzen_model_catches_a_broken_reader() {
    use aspis_authzen::Refused;
    use fuzz_gate::authzen_targets::{answer_seeds, frame, judge_broken};
    let seeds = answer_seeds();
    let seed = |name: &str| seeds.iter().find(|(n, _)| n == name).unwrap().1.clone();
    let permit = seed("same-epoch");
    let unknown = seed("refused-unknown");
    let twice = seed("refused-json");

    // The library's own verdicts pass.
    judge_broken(&unknown, Some(Refused::Unknown));
    judge_broken(&twice, Some(Refused::Json));
    judge_broken(&frame(0, 0, r#"{"decision":false}"#), None);

    let caught: [(&[u8], Option<Refused>); 7] = [
        // A permit read as a denial, and a permit with a condition the
        // reader missed.
        (&permit, None),
        (&unknown, None),
        // A duplicate name, taken.
        (&twice, None),
        // Good answers refused.
        (&permit, Some(Refused::Json)),
        (&permit, Some(Refused::Epoch)),
        // The wrong reason.
        (&unknown, Some(Refused::Shape)),
        (&twice, Some(Refused::Shape)),
    ];
    for (i, (input, refused)) in caught.into_iter().enumerate() {
        let r = std::panic::catch_unwind(|| judge_broken(input, refused));
        assert!(r.is_err(), "case {i}: {refused:?} passed the model");
    }
}

/// `authzen-request`'s model catches a reader that is wrong either way: one
/// that passes over what it must refuse, misreads a part of a request, or
/// refuses a good one or gives another reason (`fuzz_gate::request_target`).
#[test]
fn authzen_request_model_catches_a_broken_reader() {
    use aspis_policy::request::Fault;
    use fuzz_gate::request_target::{How, frame, judge_broken, request_seeds};
    let seeds = request_seeds();
    let seed = |name: &str| &*seeds.iter().find(|(n, _)| n == name).unwrap().1;
    let good = seed("reversed");
    let whole = seed("written-evaluate-whole");
    let text = core::str::from_utf8(&whole[1..]).unwrap();
    let with = |from: &str, to: &str| {
        assert!(text.contains(from), "{from}");
        frame(How::Evaluate, &text.replacen(from, to, 1))
    };

    // The reader's own verdicts pass.
    judge_broken(whole, Ok(whole));
    judge_broken(seed("name-twice"), Err(Fault::Syntax));
    judge_broken(seed("refused-page"), Err(Fault::Shape));
    judge_broken(seed("parents-past"), Err(Fault::Limit));

    // Another request than the one that was asked.
    let batch = seed("batch-unsaid");
    for (from, to) in [
        // A part passed over: the token, its level, the oldest tree and the
        // node.
        (r#""token":"#, r#""epoch":"#),
        (r#""acr":"x","#, ""),
        (r#""min_epoch":"#, r#""epoch":"#),
        // Another object, action, parent, attribute's name or value.
        (r#""type":"aspis.file""#, r#""type":"aspis.node""#),
        ("/1/read", "/1/write"),
        (
            "aspis.principal\",\"id\":\"abab",
            "aspis.principal\",\"id\":\"bbab",
        ),
        (r#""a0":true"#, r#""a0":false"#),
        (r#""a0":true"#, r#""b0":true"#),
    ] {
        let other = with(from, to);
        caught(from, || judge_broken(whole, Ok(&other)));
    }
    let ends_early = seed("batch-deny-on-first-deny");
    caught("a semantic", || judge_broken(ends_early, Ok(batch)));
    caught("a batch", || judge_broken(batch, Ok(good)));

    // What has to be refused, taken.
    for (name, of) in [
        ("refused-options", good),
        ("refused-page", good),
        ("refused-context", good),
        ("refused-unknown", good),
        ("refused-attribute", good),
        ("refused-own-subject", batch),
        ("name-twice", good),
        ("nul", good),
        ("number-past", good),
        ("parents-past", good),
        ("batch-past", batch),
        ("levels-past", good),
        ("string-past", good),
        ("values-past", good),
        ("page-past", good),
    ] {
        caught(name, || judge_broken(seed(name), Ok(of)));
    }

    // Good requests refused, and the wrong reason.
    for fault in [Fault::Syntax, Fault::Shape, Fault::Limit] {
        caught("a good one", || judge_broken(good, Err(fault)));
    }
    for (name, fault) in [
        ("name-twice", Fault::Shape),
        ("refused-page", Fault::Syntax),
        ("refused-page", Fault::Limit),
        ("parents-past", Fault::Shape),
        ("nul", Fault::Limit),
    ] {
        caught(name, || judge_broken(seed(name), Err(fault)));
    }

    fn caught(what: &str, judge: impl FnOnce()) {
        let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(judge));
        assert!(r.is_err(), "{what} passed the model");
    }
}

/// The grammar of a request sets no limit on an attribute's levels, so the
/// reference matcher may run out of depth where the reader has long said no.
/// Only so many levels explain that.
#[test]
fn authzen_request_nests_deeper_than_the_grammar_is_matched() {
    use aspis_policy::limits::ATTRIBUTE_LEVELS;
    use fuzz_gate::request_target::{How, frame, request_kinds, request_seeds};
    let seeds = request_seeds();
    let whole = |name: &str| {
        let seed = &seeds.iter().find(|(n, _)| n == name).unwrap().1;
        core::str::from_utf8(&seed[1..]).unwrap().to_string()
    };
    let nested = |levels: usize| {
        let lists = format!("{}{}", "[".repeat(levels), "]".repeat(levels));
        let text = whole("written-evaluate-whole");
        assert!(text.contains(r#""a0":true"#));
        text.replacen(r#""a0":true"#, &format!(r#""a0":{lists}"#), 1)
    };
    let verdict =
        |text: &str| oracle::names_grammar_accepts("authzen", "authzen-evaluate", text.as_bytes());
    let deepest = (1..200)
        .take_while(|n| verdict(&nested(*n)).is_some())
        .count();
    println!("the matcher has a verdict on {deepest} levels");
    // The properties, the resource and the request are three more.
    assert!(deepest >= oracle::NESTED_DEEP, "{deepest}");
    for levels in [1, ATTRIBUTE_LEVELS, oracle::NESTED_DEEP] {
        assert_eq!(verdict(&nested(levels)), Some(true), "{levels}");
    }
    let kinds = request_kinds(&frame(How::Evaluate, &nested(ATTRIBUTE_LEVELS)));
    assert!(!kinds.contains(&"limit"), "{kinds:?}");
    for levels in [ATTRIBUTE_LEVELS + 1, oracle::NESTED_DEEP, deepest + 1, 300] {
        let kinds = request_kinds(&frame(How::Evaluate, &nested(levels)));
        // The JSON check has a limit too, which comes first.
        assert!(
            matches!(kinds[..], ["limit" | "syntax"]),
            "{levels}: {kinds:?}"
        );
    }
    let ran_out = |text: &str, budget| {
        common::on_big_stack({
            let text = text.to_string();
            move || {
                assert!(panics(|| {
                    oracle::names_verdict(
                        "authzen",
                        "authzen-evaluate",
                        text.as_bytes(),
                        Err(budget),
                    );
                }));
            }
        });
    };
    // Few levels don't explain it, nor brackets in a string, nor many levels
    // another budget.
    ran_out(&nested(8), abnf::Exhausted::Depth);
    let quoted = nested(1).replacen("[]", &format!("{:?}", "[".repeat(300)), 1);
    ran_out(&quoted, abnf::Exhausted::Depth);
    ran_out(&nested(300), abnf::Exhausted::Memory);
}

/// `authzen-request`'s seeds at a limit are taken, and those one past it are
/// refused. So is each that has what ASPIS can't honor.
#[test]
fn authzen_request_knows_each_limit() {
    use fuzz_gate::request_target::{request_kinds, request_seeds};
    let seeds = request_seeds();
    let mut limits = 0;
    for (name, seed) in &seeds {
        let kinds = request_kinds(seed);
        let taken = !["syntax", "shape", "limit", "unwritten", "not-utf8"]
            .iter()
            .any(|k| kinds.contains(k));
        if name.ends_with("-at") {
            limits += 1;
            assert!(taken, "{name}: {kinds:?}");
        } else if let Some(limit) = name.strip_suffix("-past") {
            // The I-JSON check has one on an object's members, and no number
            // is more than Cedar has one for.
            let fault = match limit {
                "attributes" => "syntax",
                "number" => "shape",
                _ => "limit",
            };
            assert_eq!(kinds, [fault], "{name}");
        } else if name.starts_with("refused-") {
            assert_eq!(kinds, ["shape"], "{name}");
        } else if name.starts_with("written-") {
            assert!(taken, "{name}: {kinds:?}");
        } else if name.starts_with("write-") {
            let refused = ["write-scopes-65", "write-long-string", "write-name-twice"];
            let want = !refused.contains(&name.as_str());
            assert_eq!(kinds.contains(&"written"), want, "{name}: {kinds:?}");
        }
    }
    assert_eq!(limits, 10);
}

/// `net-dhcp`'s second reader (C75) catches a codec that is wrong in any
/// value or reason, and passes the real one.
#[test]
fn net_dhcp_catches_a_wrong_reader() {
    use aspis_net::{
        dhcp::{
            Ignored,
            message::{Answer, Exchange, ServerId, Status, read},
        },
        testing::dhcp::{SERVER_2, answer, bad_answers, exchanges, good_answers, number, status},
    };
    use fuzz_gate::net_targets::judge_dhcp;
    let caught = |open: Option<&Exchange>, octets: &[u8], got, what: &str| {
        let judged = std::panic::catch_unwind(|| judge_dhcp(open, octets, got));
        assert!(judged.is_err(), "{what} passed");
    };
    let bad = bad_answers();
    for (name, open, octets, why) in &bad {
        let open = open.as_ref();
        assert_eq!(judge_dhcp(open, octets, Err(*why)), [why.name()], "{name}");
        for other in Ignored::ALL.iter().filter(|other| *other != why) {
            caught(open, octets, Err(*other), name);
        }
        let taken = good_answers().swap_remove(0).answer;
        caught(open, octets, Ok(taken), name);
    }
    for good in good_answers() {
        let (open, right) = (Some(&good.exchange), good.answer);
        let real = read(open, &good.octets);
        assert!(!judge_dhcp(open, &good.octets, real).is_empty());
        caught(open, &good.octets, Err(Ignored::Unexpected), good.name);
        // One value that is wrong, each in turn.
        let mut group = right.group;
        let grant = group.as_mut().and_then(|g| g.grants[0].as_mut());
        let grant = grant.map(|a| a.valid ^= 1).map(|()| group);
        let mut names = right.name_servers;
        names[7] = names[7].is_none().then_some(std::net::Ipv6Addr::LOCALHOST);
        let wrong = [
            Some(Answer {
                server: ServerId::new(&SERVER_2[..17]).unwrap(),
                ..right
            }),
            Some(Answer {
                status: Status(right.status.0 ^ 1),
                ..right
            }),
            Some(Answer {
                preference: right.preference ^ 1,
                ..right
            }),
            grant.map(|group| Answer { group, ..right }),
            right.group.map(|_| Answer {
                group: None,
                ..right
            }),
            Some(Answer {
                name_servers: names,
                ..right
            }),
            Some(Answer {
                refresh: Some(77),
                ..right
            }),
            Some(Answer {
                solicit_wait: Some(77),
                ..right
            }),
            Some(Answer {
                information_wait: Some(77),
                ..right
            }),
        ];
        for (i, wrong) in wrong.into_iter().enumerate() {
            if let Some(wrong) = wrong {
                caught(open, &good.octets, Ok(wrong), &format!("{} {i}", good.name));
            }
        }
    }
    // A refusal that loses the longest wait.
    let open = &exchanges()[0];
    let octets = answer(open, &SERVER_2, &[status(2, ""), number(82, 7200)]);
    let right = read(Some(open), &octets).unwrap();
    assert_eq!(right.solicit_wait, Some(7200));
    let lost = Answer {
        solicit_wait: None,
        ..right
    };
    caught(Some(open), &octets, Ok(lost), "a lost wait");
}

/// `public-cert`'s oracle (C34c) passes the verifier's own answers, and
/// catches one that takes a chain it mustn't: with a changed signature or
/// content, under another root, for another name, with a certificate that
/// breaks a rule but is signed, too long, or with another span.
#[test]
fn public_cert_checks_catch_a_wrong_verifier() {
    use fuzz_gate::public_cert_targets::{Question, check_octets, questions};
    let all = questions();
    let find = |name: &str| all.iter().find(|(n, _)| n == name).unwrap().1.clone();
    let good = find("shape-mbix");
    let answer = good.ask();
    let span = *answer.as_ref().unwrap();

    let mut accepted = 0;
    let mut caught = Vec::new();
    for (name, q) in &all {
        let real = q.ask();
        check_octets(q, &real);
        assert_eq!(Question::read(&q.write()[1..]), *q, "{name}");
        // The same chain, as a verifier without rules would take it.
        if real.is_ok() {
            accepted += 1;
        } else {
            assert!(panics(|| check_octets(q, &Ok(span))), "{name}");
            caught.push(name);
        }
    }
    // The last is the count of the test chains and real ones.
    assert_eq!((accepted, caught.len()), (13, 51), "{caught:?}");

    let wrong = |change: &dyn Fn(&mut Question)| {
        let mut q = good.clone();
        change(&mut q);
        assert!(q.ask().is_err());
        panics(|| check_octets(&q, &answer))
    };
    assert!(wrong(&|q| q.root = 4));
    assert!(wrong(&|q| q.name = "other.example.test".into()));
    assert!(wrong(&|q| *q.chain[0].last_mut().unwrap() ^= 1));
    assert!(wrong(&|q| q.chain.truncate(1)));
    assert!(wrong(&|q| q.chain.resize(6, vec![0])));
    let other = *find("five-certificates").ask().as_ref().unwrap();
    let real = *find("real-any.time.nl").ask().as_ref().unwrap();
    assert!(other == span || panics(|| check_octets(&good, &Ok(other))));
    assert!(panics(|| check_octets(&good, &Ok(real))));
}

/// Any certificates of the seeds, in any order of up to three, under each
/// root: the oracle knows every one that can be accepted, so a fuzzer that
/// puts seeds together finds no false alarm.
#[test]
fn public_cert_seeds_can_be_mixed() {
    use fuzz_gate::public_cert_targets::{Question, check_octets, questions, roots};
    let mut names: Vec<String> = Vec::new();
    let mut servers: Vec<Vec<u8>> = Vec::new();
    let mut above: Vec<Vec<u8>> = roots().iter().map(|r| r.certificate().into()).collect();
    for (_, q) in questions() {
        names.push(q.name);
        let mut chain = q.chain.into_iter();
        servers.extend(chain.next());
        above.extend(chain);
    }
    for list in [&mut servers, &mut above] {
        list.sort();
        list.dedup();
    }
    // Names that certificates have, and by which no seed asks for them.
    names.extend(["meta.com", "other.example.test", "example.test"].map(String::from));
    names.sort();
    names.dedup();
    let mut accepted = 0;
    let mut ask = |q: &Question| {
        let answer = q.ask();
        check_octets(q, &answer);
        accepted += u32::from(answer.is_ok());
        // Nothing above helps, unless the chain just ended too soon.
        answer == Err(aspis_public_cert::Error::NoRoot)
    };
    for root in 0..roots().len() {
        for server in &servers {
            for name in &names {
                let mut q = Question {
                    root,
                    name: name.clone(),
                    chain: vec![server.clone()],
                };
                if !ask(&q) {
                    continue;
                }
                for a in &above {
                    q.chain.truncate(1);
                    q.chain.push(a.clone());
                    if !ask(&q) {
                        continue;
                    }
                    for b in &above {
                        q.chain.truncate(2);
                        q.chain.push(b.clone());
                        ask(&q);
                    }
                }
            }
        }
    }
    // The good chains of up to three, and what may follow them.
    assert!(accepted >= 12, "{accepted}");
}

/// `net-settings`' two oracles (C75) catch a parser that takes too much, too
/// little or something else, or that gives the wrong reason, and pass the
/// real one on every seed.
#[test]
fn net_settings_catches_a_wrong_parser() {
    use aspis_net::{
        Prefix,
        settings::{Setting, SettingError},
    };
    use fuzz_gate::net_settings_target::{judge_settings, settings_seeds};
    common::on_big_stack(|| {
        for (name, input) in settings_seeds() {
            let at = input.iter().position(|b| *b == b'=');
            let (key, value) = match at {
                Some(at) => (&input[..at], &input[at + 1..]),
                None => (&input[..], &b""[..]),
            };
            let Ok(key) = str::from_utf8(key) else {
                continue;
            };
            let real = Setting::parse(key, value);
            assert!(!judge_settings(&input, real).is_empty());
            let taken = Setting::Gateway(std::net::Ipv6Addr::from_bits(7));
            for wrong in [
                None,
                Some(Err(SettingError::Form)),
                Some(Err(SettingError::Address)),
                Some(Ok(taken)),
            ] {
                let caught = panics(|| {
                    judge_settings(&input, wrong);
                });
                assert_eq!(caught, wrong != real, "{name}: {wrong:?}");
            }
        }
        // One value that is wrong, of a setting that is well taken.
        let ip = "2001:db8::7".parse().unwrap();
        for (input, ip, length) in [
            (&b"address=[2001:db8::7]/64"[..], ip, 65),
            (b"address=[2001:db8::8]/64", ip, 64),
            (b"gateway=[2001:db8::7]", ip, 64),
        ] {
            let prefix = Prefix::new(ip, length).unwrap();
            assert!(panics(|| {
                judge_settings(input, Some(Ok(Setting::Address { ip, prefix })));
            }));
        }
        // Name servers in another order, or one too few.
        let [a, b] = [1, 2].map(|n| Some(std::net::Ipv6Addr::from_bits(0xfe80 << 112 | n)));
        let input = b"dns=[fe80::1],[fe80::2]";
        for (names, wrong) in [
            ([a, b, None], false),
            ([b, a, None], true),
            ([a, None, None], true),
            ([a, None, b], true),
        ] {
            let caught = panics(|| {
                judge_settings(input, Some(Ok(Setting::Dns(names))));
            });
            assert_eq!(caught, wrong, "{names:?}");
        }
    });
}

/// `key-record`'s checks (C25) fail on a wrong reader, a writer that loses
/// something, a key that isn't the slot's, and a row that opens where it
/// mustn't, and pass the real ones.
#[test]
fn key_record_checks_catch_a_wrong_reader() {
    use aspis_keys::{RowError, Slot, SlotError, Unknown};
    use fuzz_gate::key_targets::{
        SLOT_KEY, check_open, check_page, check_pair, check_slot, golden, record_seeds, slot_error,
        slot_key, slot_octets,
    };
    common::on_big_stack(|| {
        // Every slot of the seeds, with the right answer, with another
        // refusal, and with the answer of one that is read.
        let mut refusals = std::collections::BTreeSet::new();
        let damaged = SlotError::Malformed;
        for (name, input) in record_seeds() {
            let Some(octets) = slot_octets(&input) else {
                continue;
            };
            let octets = &octets[..];
            let read = Slot::decode(octets, slot_key());
            let again = |s: &Slot| s.encode(slot_key()).unwrap().octets().to_vec();
            let got = read.as_ref().map(again).map_err(|e| *e);
            assert!(!panics(|| check_slot(octets, got.clone())), "{name}");
            match got {
                Ok(mut again) => {
                    assert!(panics(|| check_slot(octets, Err(damaged))), "{name}");
                    again[2_700] ^= 1;
                    assert!(panics(|| check_slot(octets, Ok(again))), "{name}");
                }
                Err(e) => {
                    let whole = octets.to_vec();
                    assert!(panics(|| check_slot(octets, Ok(whole))), "{name}");
                    let other = match e {
                        SlotError::Length => SlotError::Malformed,
                        _ => SlotError::Length,
                    };
                    assert!(panics(|| check_slot(octets, Err(other))), "{name}");
                    refusals.insert(slot_error(e));
                }
            }
        }
        // All but the pair's, and the two of a row alone.
        assert_eq!(refusals.len(), 7, "{refusals:?}");

        // The emergency key: which of the seeds' slots are slots.
        let slot = |name: String| {
            let (_, input) = record_seeds().into_iter().find(|s| s.0 == name).unwrap();
            Slot::decode(&slot_octets(&input).unwrap(), slot_key())
        };
        let emergency =
            |name: &str| slot(format!("emergency{name}")).map(|slot| slot.emergency.is_some());
        for name in ["", "-first", "-last", "-seed", "-x25519"] {
            assert_eq!(emergency(name), Ok(true), "{name}");
        }
        for name in [
            "-no-key",
            "-no-realm",
            "-realm",
            "-first-over",
            "-last-over",
            "-short",
        ] {
            assert_eq!(emergency(name), Err(damaged), "{name}");
        }
        // And the next key's row.
        for (name, want) in [
            ("", Ok(Some(2))),
            ("-0", Ok(Some(0))),
            ("-7", Ok(Some(7))),
            ("-8", Err(damaged)),
            ("-255", Err(damaged)),
            ("-cut", Err(damaged)),
        ] {
            let next = slot(format!("next{name}")).map(|slot| slot.next);
            assert_eq!(next, want, "{name}");
        }

        // The pair of keys.
        let slot = fuzz_gate::key_model::open_slot(&golden("slot-full"), &SLOT_KEY).unwrap();
        let (private, public) = (&slot[24..440], &slot[444..2_794]);
        assert!(!panics(|| check_pair(private, public, Some(private))));
        assert!(panics(|| check_pair(private, public, None)));
        assert!(panics(|| check_pair(private, public, Some(&[1; 416]))));
        assert!(!panics(|| check_pair(&[1; 416], public, None)));
        assert!(panics(|| check_pair(&[1; 416], public, Some(&[1; 416]))));

        // A page, and a row that opens nowhere else.
        let row = golden("row-tree");
        let mut page = [&(row.len() as u32).to_be_bytes()[..], &row].concat();
        page.resize(4_096, 0);
        let lost = RowError::Damaged;
        assert!(!panics(|| check_page(&page, true, Ok("key"), Some(&page))));
        assert!(!panics(|| check_page(&page, false, Ok("destroyed"), None)));
        assert!(panics(|| check_page(&page, false, Ok("key"), Some(&page))));
        assert!(panics(|| check_page(&page, false, Err(lost), None)));
        assert!(panics(|| check_page(&page, true, Ok("empty"), None)));
        assert!(panics(|| check_page(&page, true, Ok("key"), Some(&row))));
        let mut later = page.clone();
        later[5] = 2;
        let unknown = Err(RowError::Unknown(Unknown::Format(2)));
        for has_key in [true, false] {
            assert!(!panics(|| check_page(&later, has_key, unknown, None)));
            assert!(panics(|| check_page(&later, has_key, Err(lost), None)));
            assert!(panics(|| check_page(
                &later,
                has_key,
                Ok("destroyed"),
                None
            )));
        }
        assert!(!panics(|| check_open(&row, 3, false, true)));
        assert!(panics(|| check_open(&row, 3, false, false)));
        assert!(!panics(|| check_open(&row, 2, false, false)));
        assert!(panics(|| check_open(&row, 2, false, true)));
        let mut changed = row.clone();
        changed[5] = 2;
        assert!(panics(|| check_open(&changed, 3, false, true)));
        assert!(!panics(|| check_open(&changed, 3, true, true)));
        changed[60] ^= 1;
        assert!(panics(|| check_open(&changed, 3, true, true)));
    });
}

/// The same for a root key's file (C35): a wrong reader, a writer that loses
/// something, and a file that opens where it mustn't, or as another key.
#[test]
fn key_record_checks_catch_a_wrong_file() {
    use aspis_keys::{FileError, RootFile, Unknown};
    use fuzz_gate::key_targets::{
        EMERGENCY_SECRET, check_file, check_file_open, file_error, golden, record_seeds,
    };
    common::on_big_stack(|| {
        let mut refusals = std::collections::BTreeSet::new();
        let mut read_ones = 0;
        for (name, input) in record_seeds() {
            let [5, _, octets @ ..] = &input[..] else {
                continue;
            };
            let got = RootFile::read(octets).map(|f| f.octets().unwrap().octets().to_vec());
            assert!(!panics(|| check_file(octets, got.clone())), "{name}");
            match got {
                Ok(mut again) => {
                    let lost = Err(FileError::Damaged);
                    assert!(panics(|| check_file(octets, lost)), "{name}");
                    again[2_700] ^= 1;
                    assert!(panics(|| check_file(octets, Ok(again))), "{name}");
                    read_ones += 1;
                }
                Err(e) => {
                    let whole = octets.to_vec();
                    assert!(panics(|| check_file(octets, Ok(whole))), "{name}");
                    let other = match e {
                        FileError::Damaged => FileError::Unknown(Unknown::Format(2)),
                        _ => FileError::Damaged,
                    };
                    assert!(panics(|| check_file(octets, Err(other))), "{name}");
                    refusals.insert(file_error(e));
                }
            }
        }
        // The three that a later version may have written, and damage.
        assert_eq!(refusals.len(), 4, "{refusals:?}");
        assert!(read_ones > 10, "{read_ones}");

        let file = golden("root-file");
        let private = aspis_keys::PrivateKey::copied(&[1; 416]).unwrap();
        let other: &[u8] = private.octets();
        let recovery: [u8; 32] = std::array::from_fn(|i| 0xc0 + i as u8);
        let recovery = aspis_keys::RecoveryKey::new(&recovery).unwrap();
        let own = RootFile::read(&file).unwrap().open(&recovery).unwrap();
        let (own, emergency) = (&own.private_key.octets()[..], &EMERGENCY_SECRET[..]);
        let (other, zeros) = ((other, emergency), &[0; 32][..]);
        let (own, own_and_another) = ((own, emergency), (own, zeros));
        assert!(!panics(|| check_file_open(&file, 0, None, Some(own))));
        assert!(panics(|| check_file_open(&file, 0, None, None)));
        assert!(panics(|| check_file_open(&file, 0, None, Some(other))));
        assert!(panics(|| check_file_open(
            &file,
            0,
            None,
            Some(own_and_another)
        )));
        assert!(!panics(|| check_file_open(&file, 1, None, None)));
        assert!(panics(|| check_file_open(&file, 1, None, Some(own))));
        let mut changed = file.clone();
        changed[8] = 2;
        assert!(panics(|| check_file_open(&changed, 0, None, Some(own))));
        let sealed = Some(emergency);
        assert!(!panics(|| check_file_open(&changed, 0, sealed, Some(own))));
        assert!(panics(|| check_file_open(
            &changed,
            0,
            Some(&[7; 32]),
            Some(own)
        )));
        // Nobody made an emergency secret of zeros.
        let zeros = Some(zeros);
        assert!(!panics(|| check_file_open(&changed, 0, zeros, None)));
        assert!(panics(|| check_file_open(
            &changed,
            0,
            zeros,
            Some(own_and_another)
        )));
        changed[60] ^= 1;
        assert!(panics(|| check_file_open(&changed, 0, sealed, Some(own))));
    });
}

/// `ca-request`'s checks (C36) pass what aspis-registry and
/// aspis-node-identity say to each seed, and fail on another refusal, on a
/// good one that is refused, on a bad one that is taken, and on a result that
/// says something else.
#[test]
fn ca_request_checks_catch_a_wrong_judge() {
    use aspis_node_identity::answer::Bad;
    use aspis_registry::request::{Proven, Refusal};
    use fuzz_gate::ca_targets::{
        Case, ca_kinds, ca_seeds, check_answer, check_request, check_statement,
    };
    let refusals = [
        Refusal::NoDate,
        Refusal::Malformed,
        Refusal::Genesis,
        Refusal::SigningRequest,
        Refusal::OtherCa,
        Refusal::Statement,
    ];
    let bads = [
        Bad::OtherRealm,
        Bad::OldKeyNumber,
        Bad::Ended,
        Bad::Dates,
        Bad::Wrong,
    ];
    common::on_big_stack(move || {
        // What each description's first kind is.
        let first = |name: &str| {
            let (_, seed) = ca_seeds().into_iter().find(|s| s.0 == name).expect(name);
            ca_kinds(&seed)[0]
        };
        for (names, kind) in [
            (
                "ask-good ask-earlier ask-former-node ask-other-realm ask-founder \
                 ask-second-key ask-addresses ask-unknown-field ask-elsewhere-good \
                 request",
                "request",
            ),
            ("ask-no-date", "no-date"),
            (
                "ask-no-port ask-too-long ask-addresses-five request-cut",
                "malformed",
            ),
            (
                "ask-late ask-early ask-wrong-realm ask-genesis-signer ask-genesis-key",
                "genesis",
            ),
            ("ask-other-key ask-not-its-own", "signing-request"),
            (
                "ask-asking-signer ask-asking-another ask-asking-context ask-asking-node \
                 ask-elsewhere",
                "other-ca",
            ),
            (
                "ask-said-present ask-said-key ask-said-realm ask-said-shown ask-said-context",
                "statement-refused",
            ),
            (
                "answer answer-good answer-emergency answer-repaired answer-server-unasked \
                 answer-again answer-next-root answer-next-key answer-raised-repaired \
                 answer-crl-newer answer-proofs-turned answer-proofs-repeated answer-padded \
                 answer-forked-repaired",
                "answer",
            ),
            (
                "answer-fingerprint answer-domain answer-root-other",
                "other-realm",
            ),
            (
                "answer-raised answer-old-key answer-tree-newer answer-tree-older",
                "old-key-number",
            ),
            (
                "answer-ended answer-ended-member answer-ended-old-key",
                "ended",
            ),
            (
                "answer-early answer-all-ended answer-early-other-node",
                "dates",
            ),
            (
                "answer-suspended answer-server-gone answer-older-root answer-other-history \
                 answer-forked answer-other-node answer-other-key answer-no-number \
                 answer-leaf-server answer-leaf-none \
                 answer-ca-other answer-crl-older answer-signed-other answer-proofs-newer \
                 answer-proofs-less answer-proofs-eight answer-too-long",
                "wrong",
            ),
            ("statement", "statement"),
            (
                "statement-long statement-version empty",
                "no-statement malformed",
            ),
        ] {
            for name in names.split_whitespace() {
                assert!(
                    kind.split(' ').any(|k| k == first(name)),
                    "{name}: {}",
                    first(name)
                );
            }
        }

        let mut good: [usize; 3] = [0; 3];
        for (name, seed) in ca_seeds() {
            match Case::read(&seed) {
                Case::Request(octets, desk) => {
                    let check = |got: Result<Proven, Refusal>| {
                        panics(|| check_request(&octets, desk, &got))
                    };
                    let got = desk.read(&octets);
                    let caught = refusals.map(|refusal| check(Err(refusal)));
                    let taken = got.is_ok();
                    assert!(!check(got), "{name}");
                    let Ok(mut said) = desk.read(&octets) else {
                        // One refusal, or two if the order of the checks
                        // doesn't say which.
                        let passes = caught.iter().filter(|caught| !**caught).count();
                        assert!((1..=2).contains(&passes), "{name}");
                        continue;
                    };
                    assert!(taken && caught == [true; 6], "{name}");
                    good[0] += 1;
                    said.boots += 1;
                    assert!(check(Ok(said)), "{name}");
                    let mut said = desk.read(&octets).unwrap();
                    said.node = aspis_object_id::Uuid::from_octets([9; 16]);
                    assert!(check(Ok(said)), "{name}");
                    let mut said = desk.read(&octets).unwrap();
                    said.key = said.genesis_key.clone();
                    assert!(check(Ok(said)), "{name}");
                    let mut said = desk.read(&octets).unwrap();
                    said.earlier = match said.earlier {
                        Some(_) => None,
                        None => Some(aspis_registry::request::Earlier {
                            node: said.node,
                            key: [0; 32],
                        }),
                    };
                    assert!(check(Ok(said)), "{name}");
                }
                Case::Statement(octets) => {
                    let is_one = !panics(|| check_statement(&octets, Some(&octets)));
                    assert_eq!(is_one, panics(|| check_statement(&octets, None)), "{name}");
                    if is_one {
                        good[1] += 1;
                        let mut other = octets.clone();
                        other[40] ^= 1;
                        assert!(panics(|| check_statement(&octets, Some(&other))));
                    }
                }
                Case::Answer(octets, asker) => {
                    let check = |got| panics(|| check_answer(&octets, &asker, &got));
                    let got = asker.check(&octets);
                    assert!(!check(got.clone()), "{name}");
                    let caught = bads.map(|bad| check(Err(bad)));
                    let Ok(said) = got else {
                        let passes = caught.iter().filter(|caught| !**caught).count();
                        // One seed has three things wrong at once.
                        let most = if name == "answer-ended-old-key" { 3 } else { 2 };
                        assert!((1..=most).contains(&passes), "{name}");
                        continue;
                    };
                    assert_eq!(caught, [true; 5], "{name}");
                    good[2] += 1;
                    let mut other = said.clone();
                    other.realm.key_number += 1;
                    assert!(check(Ok(other)), "{name}");
                    let mut other = said.clone();
                    other.realm.crl_number = 0;
                    assert!(check(Ok(other)), "{name}");
                    let mut other = said.clone();
                    other.realm.root = None;
                    assert!(check(Ok(other)), "{name}");
                    let mut other = said;
                    other.certificate = other.ca_certificate.clone();
                    assert!(check(Ok(other)), "{name}");
                }
            }
        }
        assert_eq!(good, [10, 1, 14]);

        // A judge that takes what it must refuse: the good result of the seed
        // `good` for the octets of `bad`.
        let case = |name: &str| {
            let (_, seed) = ca_seeds().into_iter().find(|s| s.0 == name).expect(name);
            Case::read(&seed)
        };
        for name in [
            "ask-late",
            "ask-wrong-realm",
            "ask-not-its-own",
            "ask-elsewhere",
            "ask-said-context",
        ] {
            let Case::Request(good, desk) = case("ask-good") else {
                unreachable!()
            };
            let Case::Request(octets, under) = case(name) else {
                unreachable!()
            };
            let taken = desk.read(&good);
            assert!(panics(|| check_request(&octets, under, &taken)), "{name}");
        }
        for name in [
            "suspended",
            "server-gone",
            "older-root",
            "ended",
            "other-key",
        ] {
            let Case::Answer(good, asker) = case("answer-good") else {
                unreachable!()
            };
            let Case::Answer(octets, of) = case(&format!("answer-{name}")) else {
                unreachable!()
            };
            let taken = asker.check(&good);
            assert!(panics(|| check_answer(&octets, &of, &taken)), "{name}");
        }
    });
}

/// `key-record`'s model takes no code from any ASPIS crate.
#[test]
fn the_key_model_stands_alone() {
    let text = std::fs::read_to_string(common::root().join("fuzz/gate/src/key_model.rs")).unwrap();
    let code = text.lines().filter(|l| !l.trim_start().starts_with("//"));
    for line in code {
        for name in ["aspis_", "crate::", "super::"] {
            assert!(!line.contains(name), "{line}");
        }
    }
}

/// `authz-state`'s checks (C30a) fail on a reader that takes what it mustn't,
/// refuses what is right, names another fault, or loses something.
#[test]
fn authz_state_checks_catch_a_wrong_reader() {
    use aspis_authz::{
        log::{Entry, Link, LogError},
        state::{Header, StateError},
    };
    use fuzz_gate::{
        authz_model,
        authz_targets::{check_follows, check_hashes, check_header, check_log, golden},
    };
    common::on_big_stack(|| {
        // Headers.
        let whole = |name| -> [u8; authz_model::HEADER] { golden(name).try_into().unwrap() };
        let lost = StateError::Damaged("");
        for (name, kind, wrong) in [
            ("header-none", "no-realm", "restored"),
            ("header-realm", "realm", "restored"),
            ("header-restored", "restored", "realm"),
        ] {
            let good = whole(name);
            assert_eq!(Header::decode(&good).unwrap().encode(), good);
            assert!(!panics(|| check_header(&good, Ok((kind, good)))));
            assert!(panics(|| check_header(&good, Ok((wrong, good)))));
            assert!(panics(|| check_header(&good, Err(lost))));
            assert!(panics(|| check_header(&good, Err(StateError::Format(1)))));
            let mut other = good;
            other[20] ^= 1;
            assert!(panics(|| check_header(&good, Ok((kind, other)))));
            // Damaged, and of another format.
            assert!(!panics(|| check_header(&other, Err(lost))));
            assert!(panics(|| check_header(&other, Ok((kind, other)))));
            other[9] = 2;
            let later = |n| Err(StateError::Format(n));
            assert!(!panics(|| check_header(&other, later(2))));
            assert!(panics(|| check_header(&other, later(3))));
            assert!(panics(|| check_header(&other, Err(lost))));
        }

        // A link: what is wrong with it, and what it follows.
        let good: [u8; 128] = golden("link-2").try_into().unwrap();
        let faults = authz_model::link_faults(&good);
        assert!(faults.is_empty());
        assert!(!panics(|| check_log(&good, &faults, Ok(&good))));
        assert!(panics(|| check_log(&good, &faults, Ok(&good[1..]))));
        assert!(panics(|| check_log(&good, &faults, Err(LogError::Field))));
        let mut bad = good;
        bad[12] = 1;
        let faults = authz_model::link_faults(&bad);
        assert!(panics(|| check_log(&bad, &faults, Ok(&bad))));
        assert!(panics(|| check_log(&bad, &faults, Err(LogError::Kind))));
        assert!(!panics(|| check_log(&bad, &faults, Err(LogError::Field))));
        let before = golden("link-1")[96..].try_into().unwrap();
        assert!(!panics(|| check_follows(&good, &before, true)));
        assert!(panics(|| check_follows(&good, &before, false)));
        assert!(panics(|| check_follows(&good, &[0; 32], true)));

        // An entry's hashes are its link's, and each part has its own.
        let entry = golden("entry-2");
        let link = Link::decode(&good).unwrap();
        let read = Entry::decode(&entry).unwrap();
        assert_eq!((read.what_hash(), read.who_hash()), (link.what, link.who));
        let (what, who) = (link.what.octets(), link.who.octets());
        assert!(!panics(|| check_hashes(&entry, &what, &who)));
        assert!(panics(|| check_hashes(&entry, &who, &what)));
        assert!(panics(|| check_hashes(&entry, &what, &[0; 32])));
    });
}

/// `authz-state`'s model takes no code from any ASPIS crate, and from the
/// gate only the tree's model.
#[test]
fn the_authz_model_stands_alone() {
    for file in ["authz_model", "tree_model"] {
        let path = common::root().join(format!("fuzz/gate/src/{file}.rs"));
        let text = std::fs::read_to_string(path).unwrap();
        let code = text.lines().filter(|l| !l.trim_start().starts_with("//"));
        for line in code {
            let own = line.starts_with("use crate::tree_model::");
            for name in ["aspis_", "crate::", "super::"] {
                assert!(own || !line.contains(name), "{line}");
            }
        }
    }
}

/// `crash-copy`'s checks (C85) fail on a reader, an opener or a choice of a
/// place that is wrong, and its seeds end as their names say.
#[test]
fn crash_copy_checks_catch_a_wrong_reader() {
    use aspis_crash_copy::{
        OpenError, Room,
        page::PageError,
        places::{Places, Stored},
    };
    use fuzz_gate::{
        crash_model::{self as model, Front, Place},
        crash_targets::*,
    };
    fn fails<T>(check: impl FnOnce() -> T) -> bool {
        panics(|| {
            check();
        })
    }
    common::on_big_stack(|| {
        // A head: another field, another page, other octets under the tags, a
        // refusal; and what isn't one.
        let page: [u8; 4_096] = golden("both", "page").try_into().unwrap();
        let good = read(&page).unwrap().unwrap();
        let ok = |read: &Read| check_head(&page, Ok(Some(read.clone())));
        assert_eq!(ok(&good), "head");
        assert_eq!(good.covered, golden("both", "associated_data"));
        let mut other = good.clone();
        other.head.holes += 1;
        assert!(fails(|| ok(&other)));
        let mut other = good.clone();
        other.again[4_095] ^= 1;
        assert!(fails(|| ok(&other)));
        let mut other = good.clone();
        other.covered.pop();
        assert!(fails(|| ok(&other)));
        assert!(fails(|| check_head(&page, Err(PageError::Damaged))));
        assert!(fails(|| check_head(&page, Ok(None))));
        let mut bad = page;
        bad[100] ^= 1;
        assert!(fails(|| check_head(&bad, Ok(Some(good.clone())))));
        assert!(!fails(|| check_head(&bad, Err(PageError::Damaged))));
        let later = model::page(&[0, 2, 1]);
        for (e, wrong) in [
            (PageError::Format(2), false),
            (PageError::Format(3), true),
            (PageError::Method(1), true),
            (PageError::Damaged, true),
        ] {
            assert_eq!(fails(|| check_head(&later, Err(e))), wrong, "{e:?}");
        }

        // An opener: a file of other octets, or a part of it, that passes for
        // the whole; a wrong reason; a wrong piece; octets of a piece that
        // was changed.
        let copy = &FIXED[2];
        let core = &copy.core;
        let whole = core.len() as u32;
        let open = |want: Result<(), (&'static str, usize)>, got, out: &[u8]| {
            let want = want.map(|()| core.clone());
            fails(|| check_open(core, want, got, out))
        };
        assert!(!open(Ok(()), Ok(whole), core));
        assert!(open(Ok(()), Ok(whole - 1), core));
        assert!(open(Ok(()), Ok(whole), &core[..core.len() - 1]));
        assert!(open(Ok(()), Err(OpenError::Refused), &[]));
        let mut wrong = core.clone();
        wrong[70_000] ^= 1;
        assert!(open(Ok(()), Ok(whole), &wrong));
        let second = Err(("piece", 1));
        assert!(!open(second, Err(OpenError::Piece(1)), &core[..65_536]));
        assert!(open(second, Err(OpenError::Piece(2)), &core[..65_536]));
        assert!(open(second, Err(OpenError::Piece(1)), &core[..65_537]));
        assert!(open(second, Ok(whole), core));
        assert!(!open(Err(("refused", 0)), Err(OpenError::Refused), &[]));
        assert!(open(Err(("refused", 0)), Err(OpenError::NoSuchKey), &[]));

        // The model works on its own: the copy's key opens what the library
        // sealed, and the pieces are three.
        assert_eq!(copy.head.pieces, 3);

        // A choice: another place, and other finds.
        let one = |order, seconds| Place::Copy {
            order,
            sequence: 9 - order,
            server: b"a".to_vec(),
            seconds,
            mark: [order as u8; 16],
        };
        let mut places = vec![Place::Empty; 16];
        let mut disk = Disk::default();
        let mut room = Box::new(Room::new());
        let found = Places::read(&mut partition(&mut disk, 16), &mut room).unwrap();
        let choice = |want: &[Place], place| fails(|| check_choice(want, &found, b"a", place));
        assert!(!choice(&places, 0));
        assert!(choice(&places, 1));
        places[3] = one(5, None);
        assert!(choice(&places, 0));
        // The rules, one after another.
        places[4] = one(4, Some(9));
        assert_eq!(model::choose(&places, b"a"), (4, "own"));
        assert_eq!(model::choose(&places, b"b"), (0, "free"));
        assert_eq!(model::next_sequence(&places), 6);
        assert_eq!(model::by_age(&places), [4, 5]);
        assert_eq!(model::next_order(&places), 6);
        assert_eq!(model::next_order(&[one(0, None)]), 1);
        let ordered = |order: u64| Place::Copy {
            order,
            sequence: 1,
            server: b"a".to_vec(),
            seconds: None,
            mark: [1; 16],
        };
        // Around the end, and with two gaps of one width.
        let ends = [0, u64::MAX, 1, u64::MAX].map(ordered);
        assert_eq!(model::by_age(&ends), [u64::MAX, 0, 1]);
        assert_eq!(model::choose(&ends, b"a"), (1, "own"));
        let half = 1 << 63;
        assert_eq!(model::by_age(&[half, 0].map(ordered)), [0, half]);
        let day = 86_400;
        let month = Front {
            days: 30,
            ..Front::none()
        };
        let gone = |places: &[Place], front: &Front, now| {
            let (gone, noted) = model::expired(places, front, now);
            assert_eq!(noted, None);
            gone
        };
        assert!(gone(&places, &month, 9 + 30 * day - 1).is_empty());
        assert_eq!(gone(&places, &month, 9 + 30 * day), [4]);
        assert!(gone(&places, &Front::none(), i64::MAX).is_empty());
        places[7] = Place::Damaged;
        assert_eq!(gone(&places, &month, 0), [7]);

        // The storage server's, with no day of its own: it is noted, and goes
        // 30 days after that.
        let year = Front {
            days: 365,
            number: u64::MAX,
            ..Front::none()
        };
        let storage = |seconds| Place::Copy {
            order: 1,
            sequence: 1,
            server: b"storage".to_vec(),
            seconds,
            mark: [5; 16],
        };
        let (none, noted) = model::expired(&[storage(None)], &year, day);
        let noted = noted.unwrap();
        assert!(none.is_empty());
        assert_eq!((noted.number, noted.days), (0, 365));
        assert_eq!(noted.notes[0], ([5; 16], day));
        assert!(gone(&[storage(None)], &noted, 31 * day - 1).is_empty());
        assert_eq!(gone(&[storage(None)], &noted, 31 * day), [0]);
        assert_eq!(gone(&[storage(Some(0))], &year, 30 * day), [0]);
        // A page of the front is read back, and of two the newer counts.
        assert_eq!(model::front(&noted.page()), Some(noted.clone()));
        let zeros = [0; 4_096];
        assert_eq!(model::front(&zeros), None);
        let newest = |pages| model::newest(&pages).0;
        assert_eq!(newest([year.page(), noted.page()]), 1);
        assert_eq!(newest([noted.page(), year.page()]), 0);
        assert_eq!(newest([zeros, year.page()]), 1);
        assert_eq!(newest([zeros; 2]), 1);
        // The check of a reader that has another field, or takes what isn't one.
        let page = noted.page();
        let good = read_front(&page).unwrap();
        assert_eq!(check_front(&page, Some(good.clone())), "front");
        assert!(fails(|| check_front(&page, None)));
        assert!(fails(|| check_front(&zeros, Some(good.clone()))));
        let mut other = good.clone();
        other.0.notes[63].1 = 1;
        assert!(fails(|| check_front(&page, Some(other))));
        let mut other = good;
        other.1[9] ^= 1;
        assert!(fails(|| check_front(&page, Some(other))));
        places[0] = Place::Damaged;
        assert_eq!(model::choose(&places, b"b"), (0, "free"));

        // The disk afterwards: a copy that isn't where the answer says, or
        // not wholly there, and one that is only half erased.
        let empty = vec![Place::Empty; 16];
        let after = |octets: &[u8]| {
            use aspis_crash_copy::Medium;
            let mut disk = Disk::default();
            disk.write(place_at(0), octets).unwrap();
            disk
        };
        let copy: [u8; 4_096] = FIXED[0].place[..4_096].try_into().unwrap();
        let with = |order| {
            let page = model::numbered(&copy, order);
            [&page[..], &FIXED[0].place[4_096..]].concat()
        };
        // Each on an empty disk, whose first number is 1.
        let small = &with(1);
        let stored = |after: &Disk, got| fails(|| check_stored(&empty, &disk, after, got));
        assert!(!stored(&after(small), Stored::At(0)));
        assert!(stored(&after(&with(0)), Stored::At(0)));
        assert!(stored(&after(&with(2)), Stored::At(0)));
        assert!(stored(&after(small), Stored::At(1)));
        assert!(stored(&after(small), Stored::Nothing));
        assert!(stored(&after(small), Stored::Already(0)));
        assert!(stored(&after(&small[..4_096]), Stored::At(0)));
        // The same on a partition that says 30 days, where the copy is as old.
        let with_days = |mut disk: Disk, at: usize, front: &Front| {
            use aspis_crash_copy::Medium;
            disk.write(model::FRONT_AT[at], &front.page()).unwrap();
            disk
        };
        // Both pages, the second with the next number.
        let with_both = |disk: Disk, first: u64, days| {
            [0, 1].into_iter().fold(disk, |disk, at| {
                let front = Front {
                    days,
                    number: first + at as u64,
                    ..Front::none()
                };
                with_days(disk, at, &front)
            })
        };
        let before = with_both(after(small), 0, 30);
        let now = 1_800_000_000 + 30 * day;
        let expired = |after: Disk, erased| {
            let after = with_both(after, 0, 30);
            fails(|| check_expired(16, now, &before, &after, erased))
        };
        assert!(!expired(Disk::default(), 1));
        assert!(expired(Disk::default(), 0));
        assert!(expired(after(&[&[0; 4_096], &small[4_096..]].concat()), 1));
        assert!(expired(after(small), 1));
        assert!(fails(|| check_expired(
            16,
            now,
            &before,
            &Disk::default(),
            1
        )));

        // Nothing goes by days that one page alone has.
        let one = with_days(before.clone(), 1, &Front::none());
        assert!(!fails(|| check_expired(16, now, &one, &one, 0)));

        // The days: put down in both pages, each with the next number, first
        // in the one that didn't count.
        let next = Front {
            days: 7,
            number: 2,
            ..Front::none()
        };
        let told = |days, after: &Disk, took| fails(|| check_told(days, &before, after, took));
        let good = with_both(before.clone(), 2, 7);
        assert!(!told(7, &good, true));
        assert!(told(7, &good, false));
        assert!(told(8, &good, true));
        assert!(told(7, &before, true));
        assert!(told(7, &with_days(before.clone(), 0, &next), true));
        assert!(told(7, &with_both(before.clone(), 1, 7), true));
        assert!(!told(30, &before, true));
        assert!(!told(6, &before, false));
        assert!(told(6, &before, true));

        // The seeds that change a copy, or fill a disk, do what they say.
        let seeds = crash_seeds();
        for (name, ends) in [
            ("copy-administrator", "opened"),
            ("copy-emergency", "opened"),
            ("copy-both-emergency", "opened"),
            ("copy-other-key", "refused"),
            ("copy-no-emergency-key", "no-such-key"),
            ("copy-body", "body"),
            ("copy-first-piece", "piece"),
            ("copy-last-piece", "piece"),
            ("copy-piece-doubled", "piece"),
            ("copy-pieces-changed-over", "piece"),
            ("copy-piece-dropped", "piece"),
            ("copy-run", "opened"),
            ("copy-run-tag", "refused"),
            ("copy-page-hash", "damaged"),
            ("copy-other-wrapped", "opened"),
            ("copy-own-wrapped", "refused"),
            ("copy-zero-point", "refused"),
            ("copy-longer-than-it-is", "damaged"),
            ("copy-last-read-fails", "medium"),
            ("copy-no-head", "empty"),
            ("disk-own", "own"),
            ("disk-own-same-number", "own"),
            ("disk-empty", "free"),
            ("disk-damaged", "free"),
            ("disk-damaged-undated", "expired"),
            ("disk-around", "own"),
            ("disk-two-gaps", "own"),
            ("disk-full", "oldest"),
            ("disk-full-doubled", "doubled"),
            ("disk-later", "all-later"),
            ("disk-day-30", "expired"),
            ("disk-day-29", "kept"),
            ("disk-long-ago", "expired"),
            ("disk-before-1970", "kept"),
            ("disk-both-ends-turned", "kept"),
            ("disk-already", "already"),
            ("disk-large-full", "oldest"),
            ("disk-large-last", "own"),
            ("disk-large-later", "all-later"),
            ("disk-large-storage", "noted"),
            ("front", "front"),
            ("front-partition", "front"),
            ("front-partition-least", "front"),
            ("front-hash", "no-front"),
            ("front-name", "no-front"),
            ("front-format", "no-front"),
            ("front-behind", "no-front"),
            ("front-days-0", "front"),
            ("front-days-6", "no-front"),
            ("front-days-7", "front"),
            ("front-days-3650", "front"),
            ("front-days-3651", "no-front"),
            ("front-note", "front"),
            ("front-note-of-nothing", "no-front"),
            ("fronts-none", "told"),
            ("fronts-none-storage", "expired"),
            ("fronts-second", "apart"),
            ("fronts-first", "apart"),
            ("fronts-around", "told"),
            ("fronts-far-apart", "apart"),
            ("fronts-cut", "apart"),
            ("fronts-later", "apart"),
            ("fronts-both-damaged", "told"),
            ("fronts-days-out", "not-told"),
            ("fronts-days-again", "told-again"),
            ("fronts-undated", "noted"),
            ("fronts-future", "noted"),
            ("fronts-noted-29", "kept"),
            ("fronts-noted-30", "expired"),
            ("fronts-noted-another", "noted"),
            ("fronts-noted-later", "noted"),
            ("fronts-noted-dated", "expired"),
            ("page-behind", "damaged"),
            ("page-numbered-1", "head"),
            ("page-numbered-most", "head"),
            ("page-longest", "damaged"),
            ("head-later", "later-format"),
            ("head-lengths-longest", "head"),
            ("head-lengths-a-piece-short", "damaged"),
        ] {
            let kinds = crash_kinds(&call_seed(seeds.clone(), name));
            assert!(kinds.contains(&ends), "{name}: {kinds:?}");
        }
    });
}

/// `crash-copy`'s model takes no code from any ASPIS crate or from the gate.
#[test]
fn the_crash_model_stands_alone() {
    let path = common::root().join("fuzz/gate/src/crash_model.rs");
    let text = std::fs::read_to_string(path).unwrap();
    let code = text.lines().filter(|l| !l.trim_start().starts_with("//"));
    for line in code {
        for name in ["aspis_", "crate::", "super::"] {
            assert!(!line.contains(name), "{line}");
        }
    }
}

/// `log-ring`'s checks (C74a) fail on a reader of a ring or of a counter
/// that is wrong, and on a line or a new run that does something else, and
/// its seeds end as their names say.
#[test]
fn log_ring_checks_catch_a_wrong_reader() {
    use aspis_log::{Reader, counters};
    use fuzz_gate::{
        log_model::{self as model, Place},
        log_target::*,
    };
    use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
    fn fails<T>(check: impl FnOnce() -> T) -> bool {
        panics(|| {
            check();
        })
    }
    common::on_big_stack(|| {
        // A ring of two slots, whose third line is over the first, and whose
        // reader has none yet: the model reads what the crate reads.
        let mut words = vec![0; 2 * model::SLOT];
        for n in 1..=3 {
            assert!(model::line(&mut words, n, &RIGHT[n as usize % 5]));
        }
        let shared: Vec<_> = words.iter().copied().map(AtomicU64::new).collect();
        let want = model::Reader::after(0).round(&words, 9, &mut is_record);
        let got = round(&mut Reader::default(), &shared[..], 9);
        let kinds = check_round([0; 4], &want, &got);
        assert_eq!(kinds.into_iter().collect::<Vec<_>>(), ["missed", "read"]);
        assert_eq!((want.counts, want.next), ([2, 1, 0, 0], 4));
        // Each part of an answer, wrong.
        for wrong in 0..9 {
            let mut other = got.clone();
            match wrong {
                0 => other.records[0].0 += 1,
                1 => other.records[0].1 = 0,
                2 => other.records[1].2[14] ^= 1,
                3 => drop(other.records.pop()),
                4 => other.more = !other.more,
                5 => other.counts[1] = 0,
                6 => other.counts[3] = 1,
                7 => other.next += 1,
                _ => other.records.reverse(),
            }
            assert!(fails(|| check_round([0; 4], &want, &other)), "{wrong}");
        }
        // A reader that takes octets that are no record, by the grammar.
        let none = &RIGHT[0][..RIGHT[0].len() - 1];
        assert!(!is_record(none) && RIGHT.iter().all(|r| is_record(r)));

        // A line that goes over a newer one, and a new run that leaves a
        // claim or begins with a number that was there.
        let mut after = words.clone();
        assert!(!model::line(&mut after, 2, &RIGHT[0]));
        assert_eq!(after, words);
        let mut over = words.clone();
        over[1] += 1;
        let line = |got: (bool, &[u64])| fails(|| check_ring((false, &after), got, "a line"));
        assert!(!line((false, &words)));
        assert!(line((true, &words)) && line((false, &over)));
        let mut dead = words.clone();
        dead[0] = 2 * 4 + 1;
        let mut again = dead.clone();
        assert_eq!(model::new_run(&mut again), Some(5));
        assert_eq!(again[..2], [8, u64::MAX]);
        let run = |got: (u64, &[u64])| fails(|| check_ring((5, &again), got, "a new run"));
        assert!(!run((5, &again)));
        assert!(run((4, &again)) && run((5, &dead)));

        // A ring that changes: too many records, too many looks, and numbers
        // that go back.
        let changing =
            |got: &model::Round, looks, anew| fails(|| check_changing(2, 2, looks, anew, got));
        assert!(!changing(&got, most_looks(2, 2), false));
        assert!(changing(&got, most_looks(2, 2) + 1, false));
        assert!(fails(|| check_changing(2, 1, 9, false, &got)));
        let mut back = got.clone();
        back.records.reverse();
        assert!(changing(&back, 9, false) && !changing(&back, 9, true));
        let mut other = got.clone();
        other.records[0].2.pop();
        assert!(changing(&other, 9, false));

        // A counter: another name, kind or value, and none.
        let page: Vec<_> = (0..512).map(|_| AtomicU64::new(0)).collect();
        page[0].store(u64::from_le_bytes(*b"served\0\0"), Relaxed);
        page[3].store(1 << 56, Relaxed);
        page[4].store(7, Relaxed);
        let read = counters::read(&page[..], 0);
        let is = |name: &str, sum, value| Place::Counter(name.to_owned(), sum, value);
        assert_eq!(check_place(&is("served", true, 7), read), "counter");
        for wrong in [
            is("serve", true, 7),
            is("served", false, 7),
            is("served", true, 8),
            Place::Empty,
            Place::Damaged,
        ] {
            assert!(fails(|| check_place(&wrong, read)), "{wrong:?}");
        }

        let seeds = log_seeds();
        for (name, ends) in [
            ("empty", "nothing"),
            ("one-line", "read"),
            ("in-parts", "more"),
            ("around", "missed"),
            ("around-a-reader", "missed"),
            ("gap", "waits"),
            ("claimed", "missed"),
            ("new-runs", "new-run"),
            ("a-claimed-slot", "line-dropped"),
            ("an-older-line", "line-dropped"),
            ("wild-number", "read"),
            ("only-wild", "anew"),
            ("highest", "line-dropped"),
            ("goes-back", "anew"),
            ("starts-over", "anew"),
            ("jump", "missed"),
            ("too-far", "anew"),
            ("no-record", "missed"),
            ("too-long", "damaged"),
            ("cut-short", "damaged"),
            ("longer", "damaged"),
            ("no-text", "damaged"),
            ("any-octets", "damaged"),
            ("line-too-long", "line-dropped"),
            ("longest", "read"),
            ("no-ring", "no-ring"),
            ("part-of-a-slot", "no-ring"),
            ("page-own", "counter"),
            ("page-damaged", "place-damaged"),
            ("page-text", "place-damaged"),
            ("changes-state", "changed"),
            ("changes-record", "changed"),
            ("changes-always", "changed"),
            ("changes-one-slot", "changed"),
        ] {
            let kinds = log_kinds(&call_seed(seeds.clone(), name));
            assert!(kinds.contains(&ends), "{name}: {kinds:?}");
        }
    });
}

/// `log-kept`'s checks (C74a) fail on a reader of the log service's object
/// that is wrong, and its seeds end as their names say.
#[test]
fn log_kept_checks_catch_a_wrong_reader() {
    use aspis_log_service::{
        boots::{Anchor, Boot, Boots},
        crash::{Kind, Record, report_check},
        form::{Layout, PAGE, Stretches},
        names::{Names, Was, WasAt},
        view::Ends,
        who::Reader,
    };
    use fuzz_gate::{
        log_kept_model::{self as model, Half, Line},
        log_kept_target::*,
    };
    fn fails<T>(check: impl FnOnce() -> T) -> bool {
        panics(|| {
            check();
        })
    }
    common::on_big_stack(|| {
        // A half of eight pages, of which the first two were written again.
        let mut pages = vec![vec![0; PAGE]; COUNT];
        for number in 8..18 {
            let i = number as usize % COUNT;
            pages[i] = vec![0; PAGE];
            pages[i][..40].copy_from_slice(&model::head(i as u32, number, 1));
        }
        let half = |pages: &[Vec<u8>]| {
            let stretch = None;
            let first = 0;
            Half {
                first,
                pages,
                stretch,
            }
            .ends()
        };
        assert_eq!(half(&pages[..]), Some((10, 17)));
        let ends = |oldest, newest| Ends { oldest, newest };
        let want = Some((10, 17));
        assert_eq!(check_ends(want, ends(10, 17), 9), "ends");
        assert!(fails(|| check_ends(want, ends(10, 17), 99)));
        assert!(fails(|| check_ends(want, ends(10, 16), 9)));
        assert!(fails(|| check_ends(want, ends(9, 17), 9)));
        assert!(fails(|| check_ends(want, ends(0, 0), 9)));
        // The newest is damaged, and then all are.
        pages[1][9] ^= 1;
        assert_eq!(half(&pages[..]), Some((9, 16)));
        for page in &mut pages {
            page[0] = 1;
        }
        assert_eq!(half(&pages[..]), Some((0, 0)));
        // A half that the log service doesn't leave: any ends that fit.
        pages[3] = vec![0; PAGE];
        pages[4][..40].copy_from_slice(&model::head(4, 12, 1));
        assert_eq!(half(&pages[..]), None);
        assert!(!fails(|| check_ends(None, ends(8, 12), 9)));
        for wrong in [ends(0, 12), ends(13, 12), ends(8, 16), ends(1, 7)] {
            assert!(fails(|| check_ends(None, wrong, 9)), "{wrong:?}");
        }
        assert!(fails(|| check_call(3, 2, 1, 1)) && fails(|| check_call(1, 2, 2, 1)));
        assert!(!fails(|| check_call(2, 2, 1, 1)));

        // The stretches.
        let mut stretches = Stretches::new();
        stretches.put(0, 3);
        stretches.put(1, 1);
        assert!(!fails(|| check_stretches(
            &[Some(3), Some(1), None],
            &stretches
        )));
        for wrong in [[Some(3), None, None], [Some(3), Some(2), None]] {
            assert!(fails(|| check_stretches(&wrong, &stretches)));
        }
        assert!(fails(|| check_stretches(
            &[Some(3), Some(1), Some(0)],
            &stretches
        )));
        assert_eq!(check_days(Some((1, 42)), ends(1, 42), 9), "ends");
        assert!(fails(|| check_days(Some((1, 42)), ends(1, 41), 9)));
        assert!(fails(|| check_days(Some((1, 42)), ends(1, 42), 99)));
        assert!(fails(|| check_days(None, ends(43, 42), 9)));
        // A stretch's pages, of which one is from former days.
        let mut pages = vec![vec![0; PAGE]; 10];
        for (i, number, day) in [(0, 40, 30), (1, 41, 39), (2, 12, 1)] {
            pages[i][..40].copy_from_slice(&model::head(i as u32, number, day));
        }
        let third = |pages: &[Vec<u8>]| {
            let half = Half {
                first: 0,
                pages,
                stretch: Some(3),
            };
            model::days_ends(&[half])
        };
        assert_eq!(third(&pages), Some((1, 41)));
        // Of a day that isn't in it.
        pages[1][..40].copy_from_slice(&model::head(1, 41, 40));
        assert_eq!(third(&pages), Some((1, 40)));

        // Lines.
        let line = |n: u64| Line {
            key: (1, n, 100 * n),
            last: (1, n, 100 * n),
            lost: 0,
            repeated: 0,
            written: vec![n as u8],
        };
        let want = [line(1), line(2), line(3)];
        assert!(!fails(|| check_lines(&want, &want)));
        assert!(fails(|| check_lines(&want, &want[..2])));
        assert!(fails(|| check_lines(&want, &want[1..])));
        for wrong in 0..5 {
            let mut other = want.clone();
            match wrong {
                0 => other[1].key.2 += 1,
                1 => other[1].last.1 += 1,
                2 => other[1].lost = 1,
                3 => other[1].repeated = 1,
                _ => other[2].written.push(0),
            }
            assert!(fails(|| check_lines(&want, &other)), "{wrong}");
        }

        // The first page, and the boots.
        let small = Some((false, 3));
        let three = Layout::SMALL.with(3);
        assert_eq!(check_form(small, Some(three)), "form-small");
        assert!(fails(|| check_form(Some((true, 3)), Some(three))));
        assert!(fails(|| check_form(Some((false, 2)), Some(three))));
        assert!(fails(|| check_form(None, Some(three))));
        assert!(fails(|| check_form(small, None)));
        let boot = Boot {
            number: 3,
            start: 10,
            last: 5_000,
            frequency: 1_000,
            ran_before: 4,
            anchor: Some(Anchor {
                at: 1_000,
                seconds: 1_800_000_000,
            }),
        };
        let boots = |boot| {
            let mut boots = Boots::new();
            boots.push(boot);
            boots
        };
        let mut page = [0; PAGE];
        boots(boot).write(&mut page);
        let want = model::boots(&page);
        assert!(check_boots(&want, &boots(boot)).contains("anchor"));
        for wrong in 0..7 {
            let mut other = boot;
            match wrong {
                0 => other.number = 4,
                1 => other.start += 1,
                2 => other.last += 1,
                3 => other.frequency += 1,
                4 => other.ran_before = 0,
                5 => other.anchor = None,
                _ => other.anchor.as_mut().unwrap().seconds += 1,
            }
            assert!(fails(|| check_boots(&want, &boots(other))), "{wrong}");
        }
        assert!(fails(|| check_boots(&want, &Boots::new())));
        // Dates round down, before the anchor too.
        assert_eq!(model::date(&want[0], 2_999), Some(1_800_000_001));
        assert_eq!(model::date(&want[0], 999), Some(1_799_999_999));

        // The names.
        let mut names = Names::new();
        names.set(2, "time");
        names.bound.below = 4;
        let mut page = [0; PAGE];
        names.write(&mut page);
        let want = model::names(&page);
        assert!(check_names(&want, &names).contains("bound"));
        let mut other = names.clone();
        other.set(3, "names");
        assert!(fails(|| check_names(&want, &other)));
        other = names.clone();
        other.bound.before = Some(0);
        assert!(fails(|| check_names(&want, &other)));
        names.days = Some(365);
        names.was = Some(Was {
            stretch: 2,
            stale: true,
            writers: [WasAt::default(); 38],
        });
        names.write(&mut page);
        let want = model::names(&page);
        let kinds = check_names(&want, &names);
        assert!(kinds.contains("days") && kinds.contains("was"));
        for wrong in 0..5 {
            let mut other = names.clone();
            let was = other.was.as_mut().unwrap();
            match wrong {
                0 => was.stretch = 3,
                1 => was.stale = false,
                2 => was.writers[37].page = 1,
                3 => was.writers[0].last = (0, 1),
                _ => other.days = None,
            }
            assert!(fails(|| check_names(&want, &other)), "{wrong}");
        }

        // A crash record: whatever the model says otherwise must be caught.
        let report = b"the kernel panics".repeat(300);
        let record = Record {
            number: 7,
            kind: Kind::Boot,
            name: "",
            run: 0,
            boot: 3,
            observed: 9,
            sequence: 0,
            summary: "lost its power",
            copied: "",
            report: report.len() as u32,
            report_check: report_check(&report),
        };
        let pages: Vec<Vec<u8>> = (0..4)
            .map(|n| {
                let mut page = [0; PAGE];
                if n == 0 {
                    record.write(&mut page, 0);
                }
                aspis_log_service::crash::put_report(&mut page, n, &report);
                page.to_vec()
            })
            .collect();
        let first = Layout::SMALL.record(0);
        let want = model::record(&pages.concat(), 0).unwrap();
        assert!(want.whole && want.report == report);
        let check = |want: Option<&model::Record>| {
            check_record(want, &mut Kept::new(first, pages.clone()), 0)
        };
        assert!(check(Some(&want)).contains("report"));
        assert!(fails(|| check(None)));
        for wrong in 0..7 {
            let mut other = want.clone();
            match wrong {
                0 => other.number += 1,
                1 => other.is_boot = false,
                2 => other.boot += 1,
                3 => other.summary.push('!'),
                4 => other.copied.push('!'),
                5 => other.report[4_000] ^= 1,
                _ => other.whole = false,
            }
            assert!(fails(|| check(Some(&other))), "{wrong}");
        }

        // Who read.
        let reader = Reader {
            label: "operator",
            day: 1,
            boot: 2,
            first: 3,
            bound: 4,
            refused: 5,
        };
        let want = ("operator".to_owned(), 1, 2, 3, 4, 5);
        assert_eq!(check_reader(Some(&want), Some(reader)), "who");
        assert!(fails(|| check_reader(None, Some(reader))));
        assert!(fails(|| check_reader(Some(&want), None)));
        let other = Reader {
            refused: 4,
            ..reader
        };
        assert!(fails(|| check_reader(Some(&want), Some(other))));

        let seeds = kept_seeds();
        for (name, ends) in [
            ("empty", "nothing"),
            ("one-line", "read"),
            ("both-halves", "over-both-halves"),
            ("many-pages", "in-parts"),
            ("around", "ends"),
            ("repeated", "repeated"),
            ("long-lines", "line-dropped"),
            ("damaged-head", "page-wrong"),
            ("newest-damaged", "ends"),
            ("all-damaged", "ends-none"),
            ("first-damaged", "ends"),
            ("blank-between", "ends-any"),
            ("wild-head", "ends-any"),
            ("last-number", "ends-any"),
            ("form-small", "form-small"),
            ("form-large", "form-large"),
            ("form-odd", "no-form"),
            ("form-too-many", "no-form"),
            ("form-none", "no-form"),
            ("stretches", "in-parts"),
            ("stretch-full", "ends"),
            ("stretch-again", "stretch-again"),
            ("stretch-quiet", "ends"),
            ("stretch-damaged", "stretch-lost"),
            ("stretch-damaged-again", "stretch-lost"),
            ("names-days", "was"),
            ("form-unsealed", "no-form"),
            ("boots-page", "anchor"),
            ("boots-none", "no-boots"),
            ("names-page", "former"),
            ("names-odd", "no-names"),
            ("names-days-odd", "no-names"),
            ("record-boot", "report"),
            ("record-end", "copied"),
            ("record-damaged", "report-damaged"),
            ("record-kind", "no-record"),
            ("record-text", "no-record"),
            ("record-none", "no-record"),
            ("who", "who"),
            ("who-odd", "nobody"),
        ] {
            let kinds = kept_kinds(&call_seed(seeds.clone(), name));
            assert!(kinds.contains(&ends), "{name}: {kinds:?}");
        }
        // Nobody is read whose label no wire can carry.
        let odd = kept_kinds(&call_seed(seeds.clone(), "who-odd"));
        assert!(!odd.contains(&"who"));
    });
}

/// `log-ring`'s and `log-kept`'s models take no code from any ASPIS crate or
/// from the gate.
#[test]
fn the_log_models_stand_alone() {
    for file in ["log_model", "log_kept_model"] {
        let path = common::root().join(format!("fuzz/gate/src/{file}.rs"));
        let text = std::fs::read_to_string(path).unwrap();
        let code = text.lines().filter(|l| !l.trim_start().starts_with("//"));
        for line in code {
            for name in ["aspis_", "crate::", "super::"] {
                assert!(!line.contains(name), "{line}");
            }
        }
    }
}

/// `nts-wire`'s checks (C34c) pass the crate's own answers, and catch
/// addresses, cookies and times that aren't in what came, a wrong reason,
/// and a time that is taken without its tag.
#[test]
fn nts_wire_checks_catch_a_wrong_reader() {
    use aspis_nts::dns::Addresses;
    use aspis_nts::ke::{Aead, Reader};
    use aspis_nts::ntp::{Kiss, NotUsed, Told, Unfit};
    use fuzz_gate::nts_targets::{hold_dns, hold_keys, hold_time, wire_seeds};
    let seed = |name: &str| {
        let mut all = wire_seeds().into_iter();
        all.find(|(n, _)| n == name).unwrap().1
    };
    let dns = &seed("dns-one")[1..];
    let address = |text: &str| Addresses::one(text.parse().unwrap());
    assert_eq!(hold_dns(dns, Ok(address("2001:db8::"))), "dns-addresses");
    assert!(panics(|| {
        hold_dns(dns, Ok(address("2001:db8::7")));
    }));
    assert!(panics(|| {
        hold_dns(dns, Ok(Addresses::NONE));
    }));

    let keys = &seed("keys-good")[2..];
    let good = Reader::new().push(keys).unwrap().unwrap();
    assert_eq!(hold_keys(keys, Ok(Some(good.clone()))), "keys-answer");
    let mut other = good.clone();
    other.cookies[3][5] ^= 1;
    assert!(panics(|| {
        hold_keys(keys, Ok(Some(other)));
    }));
    let mut none = good;
    none.cookies.clear();
    assert!(panics(|| {
        hold_keys(keys, Ok(Some(none)));
    }));

    let aead = Aead::Siv256;
    let (time, bad) = (&seed("time-good-0")[2..], &seed("time-bad-0")[2..]);
    let told = Told {
        transmit: u64::from_be_bytes(time[40..48].try_into().unwrap()),
        // (0x400 / 2 + 0x600) / 65,536 of a second.
        distance: 31_250_000,
    };
    assert_eq!(hold_time(aead, time, Ok(told)), "time-told");
    for (packet, got) in [
        (bad, Ok(told)),
        (time, Err(NotUsed::Unfit(Unfit::Far))),
        (time, Err(NotUsed::Unfit(Unfit::Certificate))),
        (time, Err(NotUsed::Unfit(Unfit::Kiss(Kiss::Deny)))),
        (
            time,
            Ok(Told {
                distance: 0,
                ..told
            }),
        ),
        (
            time,
            Ok(Told {
                transmit: 9,
                ..told
            }),
        ),
    ] {
        assert!(
            panics(|| {
                hold_time(aead, packet, got);
            }),
            "{got:?}"
        );
    }
}

/// `tcp-client`'s script catches a client that gives octets on twice or in
/// the wrong order, that acknowledges what it didn't take, and that sends
/// what isn't its own.
#[test]
fn tcp_client_checks_catch_a_wrong_client() {
    use aspis_nts::tcp::Tcp;
    use fuzz_gate::nts_targets::{script, tcp_seeds};
    let seed = |name: &str| {
        let mut all = tcp_seeds().into_iter();
        all.find(|(n, _)| n == name).unwrap().1[1..].to_vec()
    };
    let right = |tcp: &mut Tcp, s: &[u8]| tcp.receive(s).to_vec();
    let octets = seed("octets");
    let sends = seed("sends");
    script(&octets, right, Tcp::poll);
    script(&sends, right, Tcp::poll);
    let twice = |tcp: &mut Tcp, s: &[u8]| tcp.receive(s).repeat(2);
    let lost = |tcp: &mut Tcp, s: &[u8]| tcp.receive(s).get(1..).unwrap_or_default().to_vec();
    let nothing = |tcp: &mut Tcp, s: &[u8]| {
        tcp.receive(s);
        Vec::new()
    };
    assert!(panics(|| {
        script(&octets, twice, Tcp::poll);
    }));
    assert!(panics(|| {
        script(&octets, lost, Tcp::poll);
    }));
    assert!(panics(|| {
        script(&octets, nothing, Tcp::poll);
    }));
    assert!(panics(|| {
        script(&sends, right, |tcp, now, out| {
            let len = tcp.poll(now, out)?;
            out[len - 1] ^= 1;
            Some(len)
        });
    }));
}

/// `policy-text`'s seeds at a limit are accepted, and those past it are
/// refused for it. Policies that call Cedar's extensions are judged too.
#[test]
fn policy_text_knows_each_limit() {
    use fuzz_gate::policy_targets::{text_kinds, text_seeds};
    let seeds = text_seeds();
    let kind = |name: &str| {
        let seed = seeds.iter().find(|(n, _)| n == name);
        text_kinds(&seed.unwrap_or_else(|| panic!("no seed {name}")).1)[0]
    };
    let mut names: Vec<_> = seeds.iter().map(|(n, _)| n.as_str()).collect();
    for (limit, past) in [
        ("octets", "too-long"),
        ("words", "too-many-words"),
        ("parts", "many-parts"),
        ("doubled", "many-parts"),
        ("pattern", "long-patterns"),
        ("string", "long-string"),
        ("listed", "many-listed"),
        ("depth", "unreadable"),
        ("context-octets", "context-too-long"),
        ("context-values", "too-many-values"),
        ("context-levels", "too-deep"),
        ("context-text", "context-long-string"),
        ("context-name", "context-long-string"),
    ] {
        let of = |end| format!("{limit}-{end}");
        let good = if limit.starts_with("context") {
            "context"
        } else {
            assert_eq!(kind(&format!("new-{}", of("past"))), past, "{limit}");
            "policy"
        };
        assert_eq!(
            (kind(&of("at")), kind(&of("past"))),
            (good, past),
            "{limit}"
        );
        names.retain(|n| *n != of("at") && *n != of("past") && *n != format!("new-{limit}-past"));
    }
    // Far past it, not one.
    names.retain(|n| *n != "brackets-past");
    let ends = |n: &&&str| n.ends_with("-at") || n.ends_with("-past");
    assert_eq!(names.iter().find(ends), None, "a limit that isn't above");
    for name in [
        "ip",
        "decimal",
        "datetime",
        "duration",
        "extension-of-a-list",
        "constants",
        "conditions",
        "is-in",
    ] {
        assert_eq!(kind(name), "policy", "{name}");
    }
}

/// `schema-text`'s seeds reach what they are named for, so each promise that
/// the target holds a policy to is held at least once.
#[test]
fn schema_text_knows_each_form() {
    use fuzz_gate::schema_targets::{SCHEMA_KINDS, schema_kinds, schema_seeds};
    let seeds = schema_seeds();
    let kinds = |name: &str| {
        let seed = seeds.iter().find(|(n, _)| n == name);
        schema_kinds(&seed.unwrap_or_else(|| panic!("no seed {name}")).1)
    };
    for (name, _) in &seeds {
        let bare = name.trim_start_matches("policy-");
        if let Some(kind) = SCHEMA_KINDS.iter().find(|k| **k == bare) {
            assert!(kinds(name).contains(kind), "{name}: {:?}", kinds(name));
        }
    }
    for name in [
        "shelf",
        "pile",
        "pdp",
        "least",
        "nothing",
        "octets",
        "words",
        "levels",
        "enum",
        "applies-to",
        "string-in-a-comment",
    ] {
        assert_eq!(kinds(name), ["joined"], "{name}");
    }
    for (name, want) in [
        ("lost-value", &["lost-attribute"][..]),
        ("changed-value", &["changed-attribute"]),
        ("new-value", &["other-growth"]),
        ("new-attribute", &["changed-attribute"]),
        ("optional", &["changed-attribute"]),
        ("context-of-another", &["changed-attribute"]),
        ("policy-all", &["sound", "harmless", "open"]),
        ("policy-none", &["sound", "could-stop"]),
        ("policy-way", &["sound", "harmless"]),
        ("policy-late-way", &["sound", "could-stop"]),
        ("policy-ceiling", &["sound", "could-stop"]),
        ("policy-ask", &["sound", "harmless"]),
        ("policy-one", &["sound", "harmless"]),
        ("policy-in-a-box", &["sound", "harmless"]),
        ("policy-owner", &["sound", "harmless"]),
        ("policy-next", &["sound", "harmless"]),
        ("policy-next-size", &["sound", "harmless"]),
        ("policy-node", &["sound", "harmless"]),
        ("policy-shade", &["sound", "harmless"]),
        ("policy-marks", &["sound", "harmless"]),
        ("policy-drop", &["sound", "harmless"]),
        ("policy-next-in", &["unknown-above", "harmless"]),
        ("policy-next-has", &["unknown-above", "harmless"]),
        ("policy-either", &["unknown-above", "harmless"]),
        ("policy-number", &["no-such-value", "harmless"]),
        ("policy-value-in-a-record", &["value-form", "harmless"]),
        ("policy-tag", &["unknown-form", "harmless"]),
        ("template-grant", &["sound", "alike"]),
        ("template-grant-of-one", &["sound", "alike"]),
        ("template-group-alone", &["sound", "unlike"]),
        ("template-any-action", &["sound", "no-grant"]),
        ("template-forbids", &["sound", "no-grant"]),
        ("template-misused", &["no-such-value", "alike"]),
    ] {
        assert_eq!(kinds(name), want, "{name}");
    }
}

/// `token-read`'s model and grammar (C37) catch a reader of tokens that
/// refuses a good one, takes a bad one, says another reason, or misreads a
/// value.
#[test]
fn token_read_checks_catch_a_wrong_reader() {
    use aspis_token::Reason;
    use fuzz_gate::token_read_target::{Got, judge_broken, read_seeds};
    let seeds = read_seeds();
    let seed = |name: &str| &*seeds.iter().find(|(n, _)| n == name).unwrap().1;
    let caught = |name: &str, alter: &dyn Fn(Got) -> Got| {
        let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            judge_broken(seed(name), alter);
        }));
        assert!(r.is_err(), "{name} passed the checks");
    };
    let good = |name: &str| {
        let mut said = None;
        judge_broken(seed(name), |got| {
            said = got.as_ref().ok().cloned();
            got
        });
        said.unwrap_or_else(|| panic!("{name} isn't good"))
    };
    for name in ["ours-access", "ours-workload", "ours-proof", "ours-alone"] {
        let whole = format!("whole-{name}");
        for reason in [Reason::Form, Reason::Type, Reason::TooLong] {
            caught(&whole, &|_| Err(reason));
        }
        // Each value read wrong, passed over, and two exchanged.
        let said = good(&whole);
        for i in 0..said.len() {
            caught(&whole, &|_| {
                let mut said = said.clone();
                said[i].1.push('0');
                Ok(said)
            });
            caught(&whole, &|_| {
                let mut said = said.clone();
                said.remove(i);
                Ok(said)
            });
            if i > 0 && said[i].1 != said[i - 1].1 {
                caught(&whole, &|_| {
                    let mut said = said.clone();
                    let other = said[i - 1].1.clone();
                    said[i - 1].1 = std::mem::replace(&mut said[i].1, other);
                    Ok(said)
                });
            }
        }
    }
    let access = good("whole-ours-access");
    for name in [
        "whole-padding",
        "whole-typ-jwt",
        "plain-an-unknown-claim",
        "plain-exp-twice",
        "plain-claims-in-another-order",
        "plain-whitespace",
        "at-jwt-past",
    ] {
        caught(name, &|_| Ok(access.clone()));
        caught(name, &|_| Err(Reason::Algorithm));
    }
    // The reasons of a wrong header aren't each other's.
    caught("plain-typ-jwt", &|_| Err(Reason::Form));
    caught("plain-alg-of-ml-dsa-65-alone", &|_| Err(Reason::Form));
    caught("plain-crit", &|_| Err(Reason::Type));
}

/// `token-check`'s model (C37) catches a checker that takes what it must
/// refuse, refuses a good token, gives another reason, or says that another
/// token of the three is wrong.
#[test]
fn token_check_model_catches_a_wrong_checker() {
    use aspis_token::{Kind, Reason};
    use fuzz_gate::token_check_target::{check_kinds, check_seeds, judge_broken};
    type Said = Result<(), (Kind, Reason)>;
    let seeds = check_seeds();
    let seed = |name: &str| &*seeds.iter().find(|(n, _)| n == name).unwrap().1;
    let caught = |name: &str, alter: &dyn Fn(Said) -> Said| {
        let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            judge_broken(seed(name), alter);
        }));
        assert!(r.is_err(), "{name} passed the model");
    };
    // The library's own verdicts pass.
    judge_broken(seed("good"), &|said| said);

    // Each reason that a seed reaches, taken for none and for another.
    let mut met = std::collections::BTreeSet::new();
    for (name, bytes) in &seeds {
        let refusals = std::cell::RefCell::new(Vec::new());
        judge_broken(bytes, &|said| {
            refusals.borrow_mut().extend(said.err());
            said
        });
        for (kind, reason) in refusals.into_inner() {
            if !met.insert(format!("{kind:?} {reason:?}")) {
                continue;
            }
            let this = |said: &Said| *said == Err((kind, reason));
            caught(name, &|said| if this(&said) { Ok(()) } else { said });
            let other = match reason {
                Reason::Form => Reason::Signature,
                _ => Reason::Form,
            };
            caught(name, &|said| match this(&said) {
                true => Err((kind, other)),
                false => said,
            });
            let next = match kind {
                Kind::Access => Kind::Workload,
                Kind::Workload => Kind::Proof,
                Kind::Proof => Kind::Access,
            };
            caught(name, &|said| match this(&said) {
                true => Err((next, reason)),
                false => said,
            });
        }
    }
    // Each reason that the library has for each of the three.
    let of = |kind: &str| met.iter().filter(|m| m.starts_with(kind)).count();
    let counts = [of("Access"), of("Workload"), of("Proof")];
    assert_eq!(counts, [13, 14, 13], "{met:?}");

    // A good token refused.
    for name in ["good", "alone", "later-1"] {
        for reason in [Reason::Signature, Reason::Expired] {
            caught(name, &|said| said.and(Err((Kind::Access, reason))));
        }
    }
    assert!(check_kinds(seed("good")).contains(&"proof"));
}

mod fonts {
    //! `font-file`'s judge, with readers of fonts that have one thing wrong
    //! each, over the seeds.

    use aspis_fonts::{
        Checked, Refused,
        info::{BLOCK, Block, Piece, Place, Writer},
    };
    use fuzz_gate::font_target::{HEAD, LIBRARY, Reader, font_seeds, judge};

    /// Whether the judge finds something wrong with this reader in this seed.
    fn caught(reader: Reader, seed: &str) -> bool {
        let all = font_seeds();
        let (_, data) = all.iter().find(|(name, _)| name == seed).expect(seed);
        let _ = judge(LIBRARY, data);
        std::panic::catch_unwind(|| judge(reader, data)).is_err()
    }

    /// The library's block with each letter changed by `change`.
    fn changed(
        octets: Option<Box<[u8]>>,
        about: &aspis_fonts::info::About,
        change: fn(&mut u16, &mut Vec<Piece>),
    ) -> Option<Box<[u8]>> {
        let block = Block::open(octets?, about).ok()?;
        let mut writer = Writer::default();
        for at in 0..BLOCK as usize {
            let Some(letter) = block.letter(at) else {
                writer.missing();
                continue;
            };
            let (mut advance, mut pieces) = (letter.advance, letter.pieces().collect());
            change(&mut advance, &mut pieces);
            writer.letter(advance, &pieces);
        }
        writer.done()
    }

    fn check(file: &[u8], go: u32) -> Option<Result<Checked, Refused>> {
        (LIBRARY.check)(file, go)
    }

    #[test]
    fn a_wrong_reader_is_caught() {
        type Wrong = (&'static str, &'static str, Reader);
        let wrong: [Wrong; 7] = [
            // What it says depends on how often it is asked.
            ("the steps", "plain", {
                let check = |file: &[u8], go: u32| match go {
                    16 => Some(Err(Refused::TooDear)),
                    _ => check(file, go),
                };
                Reader { check, ..LIBRARY }
            }),
            ("an em of nothing", "plain", {
                let check = |file: &[u8], go: u32| {
                    let mut checked = check(file, go)?;
                    if let Ok(checked) = &mut checked {
                        checked.about.units = 0;
                    }
                    Some(checked)
                };
                Reader { check, ..LIBRARY }
            }),
            ("no block", "plain", {
                Reader {
                    block: |_, _, _| None,
                    ..LIBRARY
                }
            }),
            ("a block cut off", "plain", {
                let block = |files: &aspis_fonts::Catalog<&[u8]>, serial, block| {
                    let octets = (LIBRARY.block)(files, serial, block)?;
                    Some(octets[..octets.len() - 1].into())
                };
                Reader { block, ..LIBRARY }
            }),
            ("a letter's width", "few", {
                let block = |files: &aspis_fonts::Catalog<&[u8]>, serial, block| {
                    let octets = (LIBRARY.block)(files, serial, block);
                    let about = files.fonts().list[0].about;
                    changed(octets, &about, |advance, _| *advance += 1)
                };
                Reader { block, ..LIBRARY }
            }),
            ("a letter's outline", "parts", {
                let block = |files: &aspis_fonts::Catalog<&[u8]>, serial, block| {
                    let octets = (LIBRARY.block)(files, serial, block);
                    let about = files.fonts().list[0].about;
                    changed(octets, &about, |_, pieces| {
                        if !pieces.is_empty() {
                            pieces.push(Piece::Line(Place { x: 1, y: 1 }));
                        }
                    })
                };
                Reader { block, ..LIBRARY }
            }),
            ("another block", "parts", {
                let block = |files: &aspis_fonts::Catalog<&[u8]>, serial, block| {
                    (LIBRARY.block)(files, serial, block ^ 1)
                };
                Reader { block, ..LIBRARY }
            }),
        ];
        for (what, seed, reader) in wrong {
            assert!(caught(reader, seed), "{what}");
        }
        assert!(font_seeds().iter().all(|(_, data)| {
            data.len() <= fuzz_gate::font_target::FONT_MAX && (data.is_empty() || data.len() > HEAD)
        }));
    }

    /// Each kind that the target can reach is reached by a seed.
    #[test]
    fn the_seeds_reach_what_there_is() {
        let mut seen = std::collections::BTreeSet::new();
        for (_, data) in font_seeds() {
            seen.extend(judge(LIBRARY, &data));
        }
        let missing: Vec<_> = fuzz_gate::font_target::FONT_KINDS
            .iter()
            .filter(|kind| !seen.contains(*kind))
            .collect();
        assert!(missing.is_empty(), "{missing:?}");
    }
}

mod font_calls {
    //! `font-calls`' judge, with a service and a client that have one thing wrong
    //! each, over the seeds.

    use aspis_text::fetch::{Heard, News};
    use fuzz_gate::font_calls_target::{
        CALLS_KINDS, CALLS_MAX, LIBRARY, Sides, calls_seeds, judge,
    };

    /// Whether the judge finds something wrong with these sides in this seed.
    fn caught(sides: Sides, seed: &str) -> bool {
        let all = calls_seeds();
        let (_, data) = all.iter().find(|(name, _)| name == seed).expect(seed);
        let _ = judge(LIBRARY, data);
        std::panic::catch_unwind(|| judge(sides, data)).is_err()
    }

    /// The last octet but some of a method's answer is another one.
    fn other(is: u16, method: u16, answer: &mut [u8], back: usize) {
        if is == method
            && let Some(octet) = answer.iter_mut().rev().nth(back)
        {
            *octet ^= 1;
        }
    }

    #[test]
    fn wrong_sides_are_caught() {
        type Change = fn(u16, &mut Vec<u8>);
        let answers: [(&str, Change); 4] = [
            ("a digest", |is, answer| other(is, 2, answer, 100)),
            ("a width", |is, answer| other(is, 4, answer, 0)),
            ("an outline", |is, answer| other(is, 5, answer, 40)),
            ("no answer that can be read", |_, answer| answer.clear()),
        ];
        for (what, answer) in answers {
            let sides = Sides { answer, ..LIBRARY };
            assert!(caught(sides, "client-asks"), "{what}");
        }
        let sides = Sides {
            hear: |text, news| match news {
                News::Answer(..) => Heard::default(),
                news => text.hear(news),
            },
            ..LIBRARY
        };
        assert!(caught(sides, "service-well"), "letters that are lost");
    }

    /// Each kind that the target can reach is reached by a seed.
    #[test]
    fn the_seeds_reach_what_there_is() {
        let mut seen = std::collections::BTreeSet::new();
        for (name, data) in calls_seeds() {
            assert!(data.len() <= CALLS_MAX, "{name}");
            let kinds = judge(LIBRARY, &data);
            println!("{name}: {kinds:?}");
            seen.extend(kinds);
        }
        let missing = CALLS_KINDS.iter().filter(|kind| !seen.contains(*kind));
        assert_eq!(
            missing.collect::<Vec<_>>(),
            [""; 0].iter().collect::<Vec<_>>()
        );
    }
}

mod raster {
    //! `raster-path`'s judge, with renderers that have one thing wrong each.

    use aspis_raster::{
        Canvas, Color, Error, FillRule, Mask, Paint, Path, PixelRect, Raster, Renderer, Transform,
    };
    use fuzz_gate::raster_target::{Counted, judge, raster_kinds, raster_seeds};

    /// What a renderer has wrong.
    #[derive(Clone, Copy, Debug, PartialEq)]
    enum Wrong {
        Nothing,
        /// The other fill rule.
        Rule,
        /// A path is a pixel's 1/256 too far right.
        Place,
        /// Every pixel that a path touches is covered whole.
        NoEdges,
        /// The last drawing's place is still in the next.
        Rest,
        /// Bands of less than 256 rows leave out the last row.
        Bands,
        /// A path isn't cut on the left.
        Clip,
        /// Whole pixels aren't cut.
        RectClip,
        /// The bounds are a pixel short on the right.
        Bounds,
        /// More steps than were said.
        Steps,
        /// A cost that grows with the square of the pieces.
        Cost,
        /// A cost that starts again from 0 past the numbers' end.
        Wraps,
        /// A mask is drawn as if it were opaque.
        Mask,
        /// A path with a clear color is refused.
        Refuses,
    }

    struct Bad {
        with: Raster,
        rows: u32,
        wrong: Wrong,
        drawn: i32,
        extra: u64,
    }

    impl Bad {
        fn path(&self, t: &Transform) -> Transform {
            let mut t = *t;
            let by = match self.wrong {
                Wrong::Place => 16,
                Wrong::Rest => self.drawn * 16,
                _ => 0,
            };
            t.e = aspis_raster::Num::from_raw(t.e.raw().saturating_add(by));
            t
        }
    }

    impl Counted for Bad {
        fn steps(&self) -> u64 {
            self.with.steps() + self.extra
        }
    }

    impl Renderer for Bad {
        fn fill_path(
            &mut self,
            canvas: &mut Canvas<'_>,
            path: &Path,
            transform: &Transform,
            rule: FillRule,
            paint: &Paint,
        ) -> Result<(), Error> {
            let t = self.path(transform);
            self.drawn += 1;
            let rule = match (self.wrong, rule) {
                (Wrong::Rule, FillRule::NonZero) => FillRule::EvenOdd,
                (Wrong::Rule, FillRule::EvenOdd) => FillRule::NonZero,
                _ => rule,
            };
            let clip = canvas.clip();
            match self.wrong {
                Wrong::Refuses if paint.color().a == 0 => return Err(Error::Unsupported),
                Wrong::Steps => self.extra += self.with.cost(path, transform, clip),
                Wrong::Clip => {
                    canvas.set_clip(PixelRect::new(clip.x0 - 1, clip.y0, clip.x1, clip.y1));
                }
                Wrong::Bands if self.rows < 256 && !clip.is_empty() => {
                    canvas.set_clip(PixelRect::new(clip.x0, clip.y0, clip.x1, clip.y1 - 1));
                }
                Wrong::NoEdges => {
                    let mut cover = vec![0; clip.area() as usize];
                    self.with.cover_path(path, &t, rule, clip, &mut cover)?;
                    cover.iter_mut().filter(|c| **c != 0).for_each(|c| *c = 255);
                    let mask = Mask::new(&cover, clip.width(), clip.height())?;
                    self.with.draw_mask(canvas, &mask, clip.x0, clip.y0, paint);
                    return Ok(());
                }
                _ => {}
            }
            self.with.fill_path(canvas, path, &t, rule, paint)
        }

        fn cover_path(
            &mut self,
            path: &Path,
            transform: &Transform,
            rule: FillRule,
            area: PixelRect,
            out: &mut [u8],
        ) -> Result<(), Error> {
            let t = self.path(transform);
            self.with.cover_path(path, &t, rule, area, out)
        }

        fn fill_rect(&mut self, canvas: &mut Canvas<'_>, rect: PixelRect, paint: &Paint) {
            if self.wrong == Wrong::RectClip {
                canvas.set_clip(canvas.area());
            }
            self.with.fill_rect(canvas, rect, paint);
        }

        fn draw_mask(
            &mut self,
            canvas: &mut Canvas<'_>,
            mask: &Mask<'_>,
            x: i32,
            y: i32,
            paint: &Paint,
        ) {
            let c = paint.color();
            let opaque = Paint::new(Color::rgb(c.r, c.g, c.b));
            let paint = if self.wrong == Wrong::Mask {
                &opaque
            } else {
                paint
            };
            self.with.draw_mask(canvas, mask, x, y, paint);
        }

        fn bounds(&self, path: &Path, transform: &Transform) -> PixelRect {
            let mut b = self.with.bounds(path, transform);
            if self.wrong == Wrong::Bounds && !b.is_empty() {
                b.x1 -= 1;
            }
            b
        }

        fn cost(&self, path: &Path, transform: &Transform, clip: PixelRect) -> u64 {
            let more = if self.wrong == Wrong::Cost {
                path.len() as u64 * path.len() as u64 * 256
            } else {
                0
            };
            let cost = self.with.cost(path, transform, clip) + more;
            if self.wrong == Wrong::Wraps && cost == u64::MAX {
                return 0;
            }
            cost
        }
    }

    fn holds(wrong: Wrong, seed: &str) -> bool {
        let seeds = raster_seeds();
        let (_, data) = seeds.iter().find(|(n, _)| n == seed).expect("a seed");
        let make = |rows| Bad {
            with: Raster::with_rows(rows).expect("room"),
            rows,
            wrong,
            drawn: 0,
            extra: 0,
        };
        !super::panics(|| {
            judge(make, data);
        })
    }

    #[test]
    fn each_wrong_picture_is_seen() {
        for (wrong, seed) in [
            (Wrong::Rule, "star"),
            (Wrong::Place, "curves"),
            (Wrong::NoEdges, "curves"),
            (Wrong::Rest, "curves"),
            (Wrong::Bands, "curves"),
            (Wrong::Clip, "curves-clipped"),
            (Wrong::RectClip, "curves-clipped"),
            (Wrong::Bounds, "rect"),
            (Wrong::Steps, "rect"),
            (Wrong::Cost, "thousands-of-pieces"),
            (Wrong::Wraps, "all-the-pixels"),
            (Wrong::Mask, "rect"),
            (Wrong::Refuses, "clear"),
        ] {
            assert!(holds(Wrong::Nothing, seed), "{seed}");
            assert!(!holds(wrong, seed), "{wrong:?} isn't seen in {seed}");
        }
    }

    /// The seeds reach what they are named for.
    #[test]
    fn seeds_reach_their_kinds() {
        let seeds = raster_seeds();
        for (name, want) in [
            ("empty", "nothing"),
            ("curves", "modeled"),
            ("curves-clipped", "clipped"),
            ("clip-beside", "nothing"),
            ("no-width", "nothing"),
            ("clear", "nothing"),
            ("short-buffer", "shape"),
            ("close-rows", "shape"),
            ("long-side", "shape"),
            ("rect-below-zero", "negative"),
            ("rect-past-the-numbers", "overflow"),
            ("frame", "painted"),
            ("frame-with-oval-corners", "unsupported"),
            ("bar", "painted"),
            ("slanted-bar", "unsupported"),
            ("line-without-a-start", "no-start"),
            ("close-without-a-start", "no-start"),
            ("thousands-of-pieces", "painted"),
            ("too-many-pieces", "too-many-pieces"),
            ("too-dear", "too-dear"),
            ("all-the-pixels", "painted"),
            ("leaning-too-far", "overflow"),
            ("transforms-past-the-numbers", "overflow"),
            ("half-way-through-far-points", "painted"),
            ("far-canvas", "modeled"),
            ("far-canvas", "painted"),
            ("mirrored", "painted"),
            ("canvas-past-the-numbers", "overflow"),
        ] {
            let (_, data) = seeds.iter().find(|(n, _)| n == name).expect(name);
            let kinds = raster_kinds(data);
            assert!(kinds.contains(&want), "{name}: {kinds:?}");
        }
    }
}

mod svg {
    //! `svg-operations`' judge, with documents that have one thing wrong each.

    use aspis_raster::{Canvas, PixelRect, Point};
    use aspis_svg::{
        Document, Hit, Letters, Painted, Placed, Price, Problem, ROOT, Refused, Scroll, Size,
        Surfaces, Tools, work,
    };
    use fuzz_gate::svg_target::{Font, Subject, judge, svg_kinds, svg_seeds};

    /// A document with one thing wrong, by its number.
    struct Bad<const WRONG: usize> {
        with: Document,
        extra: u32,
    }

    const NOTHING: usize = 0;
    /// A batch that is taken back is kept.
    const KEEPS: usize = 1;
    /// One that is to be kept isn't.
    const LOSES: usize = 2;
    /// An octet more than the document takes.
    const OCTETS: usize = 3;
    /// A unit less than the document's work.
    const WORK: usize = 4;
    /// A refusal is an octet too far on.
    const PLACE: usize = 5;
    /// A loop is another problem.
    const PROBLEM: usize = 6;
    /// A batch has more room than was said.
    const ROOM: usize = 7;
    /// There is never enough room.
    const NO_ROOM: usize = 8;
    /// A pad's document shows surfaces.
    const SHOWS: usize = 9;
    /// The size stays.
    const SIZE: usize = 10;
    /// Nothing is drawn again when it is asked for.
    const ASKED: usize = 11;
    /// The first call says that all is done.
    const DONE: usize = 12;
    /// Each call begins again.
    const AGAIN: usize = 13;
    /// All is drawn whatever the budget is.
    const BUDGET: usize = 14;
    /// A call takes less than it says.
    const LAZY: usize = 15;
    /// A piece is as large as the largest that there is, and one more.
    const PIECE: usize = 16;
    /// The pixels that were drawn aren't said.
    const DRAWN: usize = 17;
    /// A pixel changes that isn't said.
    const OUTSIDE: usize = 18;
    /// The canvas's last column is left as it was.
    const COLUMN: usize = 19;
    /// What a surface shows isn't drawn.
    const SURFACE: usize = 20;
    /// Below a place is always the root.
    const PARENT: usize = 21;
    /// A place is a pixel off.
    const BESIDE: usize = 22;
    /// A place in a surface is the place on the screen.
    const INSIDE: usize = 23;
    /// The surfaces are the other way around.
    const ORDER: usize = 24;
    /// What only moved is taken from a row too far down.
    const ROW: usize = 25;
    /// Nobody hears of other letters.
    const FONTS: usize = 26;

    impl<const WRONG: usize> Subject for Bad<WRONG> {
        fn new(size: Size, shows: bool) -> Self {
            Self {
                with: Document::new(size, shows || WRONG == SHOWS),
                extra: 0,
            }
        }

        fn document(&self) -> &Document {
            &self.with
        }

        fn change(
            &mut self,
            batch: &[u8],
            room: usize,
            keep: bool,
            letters: &dyn Letters,
        ) -> Result<Price, Refused> {
            let room = match WRONG {
                ROOM => usize::MAX,
                NO_ROOM => 0,
                _ => room,
            };
            let keep = match WRONG {
                KEEPS => true,
                LOSES => false,
                _ => keep,
            };
            let done = Subject::change(&mut self.with, batch, room, keep, letters);
            match (WRONG, done) {
                (OCTETS, Ok(mut price)) => {
                    price.octets += 1;
                    Ok(price)
                }
                (WORK, Ok(mut price)) => {
                    price.work -= 1;
                    Ok(price)
                }
                (PLACE, Err(mut refused)) => {
                    if let Refused::Bad { at, .. } | Refused::Over { at, .. } = &mut refused {
                        *at += 1;
                    }
                    Err(refused)
                }
                (PROBLEM, Err(Refused::Bad { at, element, .. })) => Err(Refused::Bad {
                    problem: Problem::NotAllowed,
                    at,
                    element,
                }),
                (_, done) => done,
            }
        }

        fn resize(&mut self, size: Size, letters: &dyn Letters) {
            if WRONG != SIZE {
                self.with.resize(size, letters);
            }
        }

        fn refresh(&mut self, letters: &dyn Letters) -> bool {
            WRONG != FONTS && self.with.refresh(letters)
        }

        fn redraw(&mut self, pixels: PixelRect) {
            if WRONG != ASKED {
                self.with.redraw(pixels);
            }
        }

        fn drop_paint(&mut self) {
            self.with.drop_paint();
        }

        fn begin(&mut self) -> Option<Scroll> {
            let mut scroll = self.with.begin()?;
            if WRONG == ROW {
                scroll.to.y1 -= 1;
                scroll.by.1 -= 1;
            }
            Some(scroll)
        }

        fn paint(
            &mut self,
            tools: &mut Tools<Font>,
            surfaces: &mut dyn Surfaces,
            canvas: &mut Canvas<'_>,
            budget: u32,
        ) -> Painted {
            if WRONG == AGAIN {
                self.with.drop_paint();
            }
            let budget = match WRONG {
                BUDGET => u32::MAX,
                LAZY => budget / 2,
                _ => budget,
            };
            let all = canvas.area();
            let column = PixelRect::new(all.x1 - 1, all.y0, all.x1, all.y1);
            let rows = all.y0..all.y1;
            let had: Vec<_> = rows
                .clone()
                .map(|y| canvas.row(y, column.x0, column.x1).to_vec())
                .collect();
            let surfaces = if WRONG == SURFACE { &mut () } else { surfaces };
            let mut painted = self.with.paint(tools, surfaces, canvas, budget);
            match WRONG {
                DONE => painted.done = true,
                PIECE => painted.work += budget + work::LARGEST as u32 + 1,
                DRAWN => {
                    let size = Size {
                        width: 0,
                        height: 0,
                    };
                    painted.drawn = *Document::new(size, false).damage();
                }
                OUTSIDE if painted.done => {
                    let one = PixelRect::new(all.x0, all.y0, all.x0 + 1, all.y0 + 1);
                    let said = painted.drawn.rects().iter().any(|r| r.contains(&one));
                    if !said {
                        self.extra += 1;
                        for pixel in canvas.row(one.y0, one.x0, one.x1) {
                            *pixel = [1, 2, 3, 4];
                        }
                    }
                }
                COLUMN => {
                    for (y, had) in rows.zip(&had) {
                        canvas.row(y, column.x0, column.x1).copy_from_slice(had);
                    }
                }
                _ => {}
            }
            painted
        }

        fn hit(&self, tools: &mut Tools<Font>, at: Point) -> Option<Hit> {
            let mut at = at;
            if WRONG == BESIDE {
                at.x = aspis_raster::Num::from_raw(at.x.raw() + 4096);
            }
            let mut hit = self.with.hit(tools, at)?;
            match (WRONG, &mut hit.shows) {
                (PARENT, _) => hit.element = ROOT,
                (INSIDE, Some(inside)) => inside.at = at,
                _ => {}
            }
            Some(hit)
        }

        fn shown(&self) -> Vec<Placed> {
            let mut shown = Subject::shown(&self.with);
            if WRONG == ORDER {
                shown.reverse();
            }
            shown
        }
    }

    fn holds<const WRONG: usize>(seed: &str) -> bool {
        let seeds = svg_seeds();
        let (_, data) = seeds.iter().find(|(n, _)| n == seed).expect("a seed");
        !super::panics(|| {
            judge::<Bad<WRONG>>(data);
        })
    }

    #[test]
    fn each_wrong_document_is_seen() {
        type Holds = fn(&str) -> bool;
        let all: [(&str, Holds, &str); 26] = [
            ("keeps", holds::<KEEPS>, "overtaken"),
            ("loses", holds::<LOSES>, "windows"),
            ("octets", holds::<OCTETS>, "windows"),
            ("work", holds::<WORK>, "windows"),
            ("place", holds::<PLACE>, "bad-value"),
            ("problem", holds::<PROBLEM>, "a-loop"),
            ("room", holds::<ROOM>, "no-room"),
            ("no room", holds::<NO_ROOM>, "windows"),
            ("shows", holds::<SHOWS>, "no-surface-in-a-pad"),
            ("size", holds::<SIZE>, "other-sizes"),
            ("asked", holds::<ASKED>, "asked"),
            ("done", holds::<DONE>, "shapes"),
            ("again", holds::<AGAIN>, "shapes"),
            ("budget", holds::<BUDGET>, "panes"),
            ("lazy", holds::<LAZY>, "panes"),
            ("piece", holds::<PIECE>, "windows"),
            ("drawn", holds::<DRAWN>, "windows"),
            ("outside", holds::<OUTSIDE>, "windows"),
            ("column", holds::<COLUMN>, "windows"),
            ("surface", holds::<SURFACE>, "surfaces"),
            ("parent", holds::<PARENT>, "windows"),
            ("beside", holds::<BESIDE>, "windows"),
            ("inside", holds::<INSIDE>, "surfaces"),
            ("order", holds::<ORDER>, "surfaces"),
            ("row", holds::<ROW>, "scrolls-by-its-group"),
            ("fonts", holds::<FONTS>, "fonts"),
        ];
        for (wrong, holds_with, seed) in all {
            assert!(holds::<NOTHING>(seed), "{seed}");
            assert!(!holds_with(seed), "{wrong} isn't seen in {seed}");
        }
    }

    /// The seeds reach what they are named for.
    #[test]
    fn seeds_reach_their_kinds() {
        let seeds = svg_seeds();
        for (name, want) in [
            ("windows", "a-part"),
            ("scrolls-by-its-group", "moved"),
            ("scrolls-by-its-texts", "moved"),
            ("shapes", "stopped"),
            ("panes", "stopped"),
            ("windows-uneven", "hit"),
            ("overtaken", "overtaken"),
            ("overtaken", "dropped"),
            ("overtaken", "taken-back"),
            ("overtaken", "asked"),
            ("other-sizes", "resized"),
            ("many-parts", "several-parts"),
            ("surfaces", "hit-surface"),
            ("surfaces", "surface"),
            ("no-surface-in-a-pad", "not-allowed"),
            ("shapes", "modeled"),
            ("no-such-element", "no-such-element"),
            ("element-exists", "element-exists"),
            ("not-allowed", "not-allowed"),
            ("bad-value", "bad-value"),
            ("a-loop", "loop"),
            ("a-stroke-that-is-not-there-yet", "unsupported"),
            ("past-the-numbers", "too-large"),
            ("too-deep", "over-levels"),
            ("most-classes", "kept"),
            ("longest-text", "kept"),
            ("most-rules", "kept"),
            ("too-much-work", "over-work"),
            ("too-dear-to-draw", "too-dear"),
            ("fonts", "other-letters"),
            ("fonts", "overtaken"),
            ("too-many-faces", "over-faces"),
            ("malformed", "malformed"),
            ("no-room", "no-room"),
            ("no-room", "kept"),
        ] {
            let (_, data) = seeds.iter().find(|(n, _)| n == name).expect(name);
            let kinds = svg_kinds(data);
            assert!(kinds.contains(&want), "{name}: {kinds:?}");
        }
    }
}

/// `surface-batch`'s checks (C45a) pass the crate on every seed, and catch what
/// a reader of events would be told wrongly.
#[test]
fn surface_batch_catches_a_wrong_server() {
    use fuzz_gate::surface_target::{Lie, Told, judge, surface_seeds};
    let seeds = surface_seeds();
    let caught = |lie: Option<Lie>| {
        seeds.iter().any(|(_, script)| {
            panics(|| {
                judge(script, lie);
            })
        })
    };
    assert!(!caught(None));
    let lies: [(&str, Lie); 13] = [
        ("an up is kept back", |all| {
            all.retain(|(_, t)| !matches!(t, Told::Up(..)));
        }),
        ("a key has another's text", |all| {
            for (_, t) in all {
                if let Told::Down(_, _, text) = t {
                    text.push('x');
                }
            }
        }),
        ("a repeat is a second press", |all| {
            for (_, t) in all {
                if let Told::Repeat(usage, held, text) = t {
                    *t = Told::Down(*usage, *held, text.clone());
                }
            }
        }),
        ("a reserved key's modifiers", |all| {
            for (_, t) in all {
                if let Told::Reserved(_, held, _) = t {
                    *held ^= 1;
                }
            }
        }),
        ("one more was lost", |all| {
            for (_, t) in all {
                if let Told::Lost(n) = t {
                    *n += 1;
                }
            }
        }),
        ("nobody hears of a loss", |all| {
            all.retain(|(_, t)| !matches!(t, Told::Lost(_)));
        }),
        ("the focus is the other way round", |all| {
            for (_, t) in all {
                if let Told::Focus(held) = t {
                    *held = !*held;
                }
            }
        }),
        ("a hidden window counts as visible", |all| {
            for (_, t) in all {
                if let Told::Visible(visible) = t {
                    *visible = true;
                }
            }
        }),
        ("a click is one off", |all| {
            for (_, t) in all {
                if let Told::Pointer(_, at, ..) = t {
                    at[0] ^= 1;
                }
            }
        }),
        ("another surface ended", |all| {
            for (_, t) in all {
                if let Told::Ended(surface) = t {
                    *surface += 1;
                }
            }
        }),
        ("another window was clicked", |all| {
            for (_, t) in all {
                if let Told::Clicked(surface) = t {
                    *surface += 1;
                }
            }
        }),
        ("nobody hears of a press", |all| {
            all.retain(|(_, t)| !matches!(t, Told::Attention(_)));
        }),
        ("positions go down", |all| {
            let last = all.last().map_or(0, |(n, _)| *n);
            for (n, _) in all {
                *n = last - *n + 1;
            }
        }),
    ];
    for (what, lie) in lies {
        assert!(caught(Some(lie)), "{what}");
    }
}

/// `input-events`' checks (C86) pass the crate, and catch each promise broken:
/// a doubled batch that counts, a gap that nobody sees, a key that stays down,
/// a late session that counts, a key of the system's that a program sees, wrong text, a second repeat, a
/// rate that is too kind or too strict, and wrong lights.
#[test]
fn input_events_catches_a_wrong_server() {
    use aspis_input::input::Input;
    use aspis_interfaces::aspis::input::source::v1::methods::{describe, lost, submit};
    use fuzz_gate::input_target::{
        Server, Side, events_seeds, judge,
        model::{Answer, Out},
    };

    /// A lie about what came out, and one about what the driver is answered.
    type Outputs = fn(&mut Vec<Out>);
    type Answers = fn(Answer) -> Answer;

    /// How the numbers of one driver get to the crate.
    #[derive(Clone, Copy, PartialEq)]
    enum Numbers {
        AsTheyAre,
        OldOnesCount,
        GapsAreHidden,
    }

    struct Wrong {
        server: Server,
        numbers: Numbers,
        /// The sessions, as the crate is told of them.
        sessions: fn(u64) -> u64,
        /// The largest one that came, and the last that the crate was given.
        came: u64,
        given: u64,
        out: Outputs,
        answer: Answers,
    }

    impl Wrong {
        fn number(&mut self, came: u64) -> u64 {
            let new = came > self.came;
            if self.numbers == Numbers::AsTheyAre || !new && self.numbers != Numbers::OldOnesCount {
                return came;
            }
            self.came = self.came.max(came);
            self.given = match self.numbers {
                Numbers::OldOnesCount if new => came,
                _ => self.given + 1,
            };
            self.given
        }
    }

    impl Side for Wrong {
        fn describe(
            &mut self,
            driver: usize,
            now: u64,
            session: u64,
            request: &describe::Request<'_>,
            out: &mut Vec<Out>,
        ) -> Answer {
            let session = (self.sessions)(session);
            let answer = self.server.describe(driver, now, session, request, out);
            (self.out)(out);
            (self.answer)(answer)
        }

        fn submit(
            &mut self,
            driver: usize,
            now: u64,
            session: u64,
            request: &submit::Request<'_>,
            out: &mut Vec<Out>,
        ) -> Answer {
            let mut request = request.clone();
            request.sequence = self.number(request.sequence);
            let session = (self.sessions)(session);
            let answer = self.server.submit(driver, now, session, &request, out);
            (self.out)(out);
            (self.answer)(answer)
        }

        fn lost(
            &mut self,
            driver: usize,
            now: u64,
            session: u64,
            request: &lost::Request<'_>,
            out: &mut Vec<Out>,
        ) -> Answer {
            let mut request = request.clone();
            request.sequence = self.number(request.sequence);
            let session = (self.sessions)(session);
            let answer = self.server.lost(driver, now, session, &request, out);
            (self.out)(out);
            (self.answer)(answer)
        }

        fn end(&mut self, driver: usize, now: u64, session: u64, out: &mut Vec<Out>) {
            let session = (self.sessions)(session);
            self.server.end(driver, now, session, out);
            (self.out)(out);
        }

        fn due(&mut self, now: u64, out: &mut Vec<Out>) {
            self.server.due(now, out);
            (self.out)(out);
        }

        fn input(&mut self) -> &mut Input {
            self.server.input()
        }
    }

    let right = || Wrong {
        server: Server::default(),
        numbers: Numbers::AsTheyAre,
        sessions: |session| session,
        came: 0,
        given: 0,
        out: |_| {},
        answer: |answer| answer,
    };
    let seeds = events_seeds();
    let caught = |seed: &str, side: &mut Wrong| {
        let (_, script) = seeds.iter().find(|(name, _)| name == seed).unwrap();
        panics(|| {
            judge(script, side);
        })
    };
    for (seed, _) in &seeds {
        assert!(!caught(seed, &mut right()), "{seed}");
    }

    let numbers = |numbers| Wrong { numbers, ..right() };
    assert!(caught("old-numbers", &mut numbers(Numbers::OldOnesCount)));
    assert!(caught("gaps", &mut numbers(Numbers::GapsAreHidden)));

    // A server that takes every session for the same one: a late call or end
    // of an old one counts, and a new one can't begin.
    let sessions = Wrong {
        sessions: |_| 1,
        ..right()
    };
    assert!(caught("sessions-in-disorder", &mut { sessions }));

    let outputs: [(&str, &str, Outputs); 14] = [
        ("nobody hears that a driver is back", "sessions", |out| {
            out.retain(|one| *one != Out::Lost);
        }),
        (
            "the host's repeat types after a loss",
            "chords-after-a-loss",
            |out| {
                if *out == [Out::Lost] {
                    out.push(Out::Down((7, 4), 0, "a".into(), false));
                }
            },
        ),
        ("an up is kept back", "sessions", |out| {
            out.retain(|one| !matches!(one, Out::Up(..)));
        }),
        ("an up of a silent source is kept back", "silence", |out| {
            out.retain(|one| !matches!(one, Out::Up(..)));
        }),
        ("nobody hears of a loss", "gaps", |out| {
            out.retain(|one| *one != Out::Lost);
        }),
        ("a program sees F12", "attention", |out| {
            for one in out {
                if *one == Out::Attention {
                    *one = Out::Down((7, 0x45), 0, String::new(), false);
                }
            }
        }),
        ("a program sees F1", "attention", |out| {
            for one in out {
                if let Out::Down((7, 0x3a), .., dm) = one {
                    *dm = false;
                }
            }
        }),
        ("attention comes before the ups", "attention", |out| {
            out.sort_by_key(|one| *one != Out::Attention);
        }),
        ("Shift is forgotten", "typing", |out| {
            for one in out {
                if let Out::Down(_, _, text, _) = one {
                    text.make_ascii_lowercase();
                }
            }
        }),
        ("an accent gets lost", "accents", |out| {
            for one in out {
                if let Out::Down(_, _, text, _) = one {
                    text.retain(|c| c.is_ascii());
                }
            }
        }),
        ("a second repeat", "repeats", |out| {
            if let [one @ Out::Repeat(..)] = &out[..] {
                let again = one.clone();
                out.push(again);
            }
        }),
        ("the pointer is one off", "virtio-tablet", |out| {
            for one in out {
                if let Out::Moved(x, _) = one {
                    *x -= 1;
                }
            }
        }),
        ("the wheel turns the other way", "mouse", |out| {
            for one in out {
                if let Out::Wheel(steps) = one {
                    *steps = -*steps;
                }
            }
        }),
        ("a button stays down", "mouse", |out| {
            out.retain(|one| !matches!(one, Out::Button(_, false, _)));
        }),
    ];
    for (what, seed, out) in outputs {
        assert!(caught(seed, &mut Wrong { out, ..right() }), "{what}");
    }

    let answers: [(&str, &str, Answers); 4] = [
        (
            "a millisecond more to wait",
            "flood",
            |answer| match answer {
                Answer::Wait(ms) => Answer::Wait(ms + 1),
                other => other,
            },
        ),
        ("no limit", "flood", |answer| match answer {
            Answer::Wait(_) => Answer::Lights(0),
            other => other,
        }),
        (
            "a light that isn't there",
            "typing",
            |answer| match answer {
                Answer::Lights(lights) => Answer::Lights(lights ^ 4),
                other => other,
            },
        ),
        ("another reason", "no-devices", |answer| match answer {
            Answer::No(3) => Answer::No(4),
            other => other,
        }),
    ];
    for (what, seed, answer) in answers {
        assert!(caught(seed, &mut Wrong { answer, ..right() }), "{what}");
    }
}

/// The model of `input-events` (C86) takes no code from any ASPIS crate.
#[test]
fn the_input_model_stands_alone() {
    let path = common::root().join("crates/input/tests/common/model.rs");
    let text = std::fs::read_to_string(path).unwrap();
    let code = text.lines().filter(|l| !l.trim_start().starts_with("//"));
    for line in code {
        for name in ["aspis_", "crate::", "super::"] {
            assert!(!line.contains(name), "{line}");
        }
    }
}

/// `pad-content`'s seeds reach what they are named for.
#[test]
fn pad_content_reaches_each_kind() {
    use fuzz_gate::pad_target::{PAD_KINDS, PAD_MAX, pad_kinds, pad_seeds};
    let seeds = pad_seeds();
    for kind in PAD_KINDS {
        let seed = seeds.iter().find(|(name, _)| name == kind);
        let (_, seed) = seed.unwrap_or_else(|| panic!("no seed {kind}"));
        assert!(seed.len() <= PAD_MAX);
        assert!(pad_kinds(seed).contains(kind), "{kind}");
    }
}

/// The table of `pad-content`'s seeds, to be put into `gate/src/pad_target.rs`
/// when the crate's seeded runs have changed.
#[test]
#[ignore = "prints a table: run it by name, with --nocapture"]
fn pad_content_finds_its_seeds() {
    for (kind, seed, steps) in fuzz_gate::pad_target::first_runs() {
        println!("    ({kind:?}, {seed}, {steps}),");
    }
}

/// `words-line`'s seeds take every example line, and together they reach every
/// kind.
#[test]
fn words_line_reaches_each_kind() {
    use fuzz_gate::words_target::{CHAINS, WORDS_KINDS, WORDS_MAX, words_kinds, words_seeds};
    let mut reached = std::collections::HashSet::new();
    let seeds = words_seeds();
    for (name, seed) in &seeds {
        assert!(seed.len() <= WORDS_MAX, "{name}");
        reached.extend(words_kinds(seed));
    }
    for kind in WORDS_KINDS {
        assert!(reached.contains(kind), "{kind}");
    }
    assert!(seeds.len() > 150 + 2 * CHAINS.len(), "{}", seeds.len());

    // A seed's name says what it is for.
    let kinds = |name: &str| {
        let seed = seeds.iter().find(|(seed, _)| seed == name);
        words_kinds(&seed.unwrap_or_else(|| panic!("no seed {name}")).1)
    };
    for (name, want) in [
        ("too-long", "too-long"),
        ("many-words", "not-read"),
        ("escape", "mended"),
        ("enough", "enough-found"),
        ("own-filters", "own-filters"),
        ("several", "several-names"),
        ("put-in", "name-put-in"),
        ("gap", "gap-in-quotes"),
        ("message", "text-in-quotes"),
        ("wide", "wide"),
        ("row-too-long", "row-too-long"),
    ] {
        assert!(kinds(name).contains(&want), "{name}: {:?}", kinds(name));
    }
}

/// `virtio-gpu-answers`' seeds reach every kind, and what they are named for.
#[test]
fn virtio_gpu_answers_reaches_each_kind() {
    use fuzz_gate::virtio_gpu_target::{GPU_KINDS, GPU_MAX, virtio_gpu_kinds, virtio_gpu_seeds};
    let mut reached = std::collections::HashSet::new();
    for (name, seed) in virtio_gpu_seeds() {
        assert!(seed.len() <= GPU_MAX, "{name}");
        let kinds = virtio_gpu_kinds(&seed);
        let wanted = match name.as_str() {
            "revoked-0-0" | "revoked-8-0" => Some("lost"),
            "pointer" => Some("moved"),
            "edid" => Some("frame"),
            _ => None,
        };
        if let Some(kind) = wanted {
            assert!(kinds.contains(&kind), "{name}: {kinds:?}");
        }
        reached.extend(kinds);
    }
    for kind in GPU_KINDS {
        assert!(reached.contains(kind), "{kind}");
    }
}

/// `sdcard-answers`' checks (C63) pass the crate, and catch each promise broken:
/// a size, an identity or a protection that the card didn't give, a card that is
/// there and is said not to be, a sector left out, out of order or changed, a read
/// or a write that went well only by its word, a write that nobody asked for, one
/// in another place, and a call that takes too long.
#[test]
fn sdcard_answers_catches_a_wrong_reader() {
    use aspis_sdcard::{Card, Facts, Failed, REQUEST_US};
    use fuzz_gate::sdcard_target::{
        Side, answers, answers_seeds,
        model::{Model, Sector},
        run,
    };

    #[derive(Clone, Copy, Debug, PartialEq)]
    enum Bug {
        Size,
        Identity,
        Protection,
        NoCard,
        LeavesOut,
        OutOfOrder,
        Changes,
        ReadWentWell,
        WriteWentWell,
        Writes,
        Elsewhere,
        TooLong,
    }

    struct Wrong(Card<Model>, Bug);

    impl Side for Wrong {
        fn start(&mut self) -> Result<Facts, Failed> {
            let mut facts = self.0.start().map_err(|e| match self.1 {
                Bug::NoCard => Failed::NoCard,
                _ => e,
            })?;
            match self.1 {
                Bug::Size => facts.sectors -= 1024,
                Bug::Identity => facts.identity[14] ^= 1,
                Bug::Protection => facts.read_only = false,
                _ => {}
            }
            Ok(facts)
        }

        fn read(
            &mut self,
            sector: u64,
            count: u32,
            give: &mut dyn FnMut(usize, &Sector),
        ) -> Result<(), Failed> {
            if self.1 == Bug::Writes {
                self.0.write(sector, count, |_, _| {})?;
            }
            let done = self.0.read(sector, count, |n, block| match self.1 {
                Bug::LeavesOut if n == 0 => {}
                Bug::LeavesOut => give(n - 1, block),
                Bug::OutOfOrder => give(n ^ 1, block),
                Bug::Changes => give(n, &block.map(|o| o ^ 1)),
                _ => give(n, block),
            });
            match self.1 {
                Bug::ReadWentWell => Ok(()),
                _ => done,
            }
        }

        fn write(
            &mut self,
            sector: u64,
            count: u32,
            take: &mut dyn FnMut(usize, &mut Sector),
        ) -> Result<(), Failed> {
            let sector = match self.1 {
                Bug::Elsewhere => sector - 1,
                _ => sector,
            };
            match self.1 {
                Bug::WriteWentWell => self.0.write(sector, count, take).or(Ok(())),
                _ => self.0.write(sector, count, take),
            }
        }

        fn check(&mut self) -> Result<(), Failed> {
            if self.1 == Bug::TooLong {
                self.0.host().now += 2 * REQUEST_US * 1_000;
            }
            self.0.check()
        }

        fn model(&mut self) -> &mut Model {
            self.0.host()
        }
    }

    for (bug, name) in [
        (Bug::Size, "other-size"),
        (Bug::Identity, "other-identity"),
        (Bug::Protection, "protected"),
        (Bug::NoCard, "select-no-answer"),
        (Bug::LeavesOut, "honest"),
        (Bug::OutOfOrder, "honest"),
        (Bug::Changes, "reads-other"),
        (Bug::ReadWentWell, "reads-crc"),
        (Bug::ReadWentWell, "reads-end-error"),
        (Bug::WriteWentWell, "writes-not-kept"),
        (Bug::WriteWentWell, "writes-end-error"),
        (Bug::Writes, "honest"),
        (Bug::Elsewhere, "honest"),
        (Bug::TooLong, "honest"),
    ] {
        let seed = call_seed(answers_seeds(), name);
        answers(&seed);
        let caught = panics(|| drop(run(&seed, |m| Wrong(Card::new(m), bug))));
        assert!(caught, "{bug:?}");
    }
}

/// `sdcard-answers`' seeds are within its limit, and reach what they are named for.
#[test]
fn sdcard_answers_seeds_do_what_they_say() {
    use fuzz_gate::sdcard_target::{INPUT_MAX, answers_kinds, answers_seeds};
    let seeds = answers_seeds();
    for (name, seed) in &seeds {
        assert!(seed.len() <= INPUT_MAX, "{name}");
    }
    for (name, wants) in [
        ("honest", &["at-rest", "read", "started", "written"][..]),
        ("absent", &["no-card"]),
        ("old", &["size"]),
        ("small", &["size"]),
        ("stays-slow", &["slow", "started"]),
        ("ready-late", &["started"]),
        ("never-ready", &["never-ready"]),
        ("other-voltage", &["started", "voltage"]),
        ("says-small", &["size", "started"]),
        ("other-layout", &["size", "started"]),
        ("says-protected", &["read-only", "started"]),
        ("no-high-speed", &["slow", "started"]),
        ("switch-refused", &["slow", "started"]),
        ("holds-at-each", &["late"]),
        (
            "gone-and-back",
            &["no-answer", "no-card", "read", "started"],
        ),
        ("far", &["out-of-range", "started"]),
        ("reads-crc", &["controller", "started"]),
        ("reads-no-end", &["late", "started"]),
        ("reads-late", &["read", "started"]),
        ("reads-too-late", &["late", "started"]),
        ("reads-other", &["read", "started"]),
        ("reads-end-error", &["card", "started"]),
        ("writes-not-kept", &["card", "started"]),
        ("writes-end-error", &["card", "started"]),
        ("busy", &["started", "written"]),
        ("busy-for-good", &["late", "started"]),
        ("select-no-answer", &["no-answer", "started"]),
        ("about-holds", &["started"]),
    ] {
        assert_eq!(
            answers_kinds(&call_seed(seeds.clone(), name)),
            wants,
            "{name}"
        );
    }
}
