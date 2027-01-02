// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! How commands end, and what the pad says of it, to the letter. **What nobody
//! knows is never lost,** whatever else happens and in whatever order.

mod common;

use aspis_words::{
    check::check,
    ending::{Changed, Ending, Failure, Report, Severity, Whole, Why, Work, fault},
    filter::Stop,
    help::ERRORS,
    letters::is_seen,
    parse::parse,
    pipe::Unfit,
    screen::{Kind, Line},
    shell::SHELL,
    table::Command,
};
use common::{Rng, node::text, octets, runs};
use idl_rt::error::{CallError, ErrorKey, ErrorKind, Outcome, RawError, RpcError};
use idl_rt::rpc::v1::errors::detail;

fn command(name: &str) -> &'static Command {
    let mut commands = SHELL.commands.iter();
    commands.find(|command| command.name == name).unwrap()
}

fn key(name: &str) -> ErrorKey {
    let mut errors = ERRORS.iter();
    errors.find(|error| error.name == name).unwrap().key
}

fn failed(outcome: Outcome, name: &str) -> Why {
    Why::Failed(Failure {
        outcome,
        key: key(name),
    })
}

fn said(report: &Report) -> String {
    let lines = report.lines.as_ref().unwrap();
    let lines: Vec<String> = lines.iter().map(text).collect();
    lines.join("\n")
}

fn is(report: &Report, severity: Severity, changed: Changed, says: &str) {
    let ending = report.ending;
    assert_eq!((ending.severity, ending.changed), (severity, changed));
    assert_eq!(said(report), says);
}

/// Each outcome of one call that would change something.
#[test]
fn outcomes_of_a_change() {
    use Outcome::*;
    let names: [&[u8]; 1] = [b"lab/x"];
    let sent = |why| {
        let mut work = Work::new(command("crd"), &names);
        work.sends();
        work.ends(why)
    };
    is(
        &sent(failed(Refused, "entry_exists")),
        Severity::Error,
        Changed::No,
        "? (crd) \"lab/x\" - The directory has an entry of this name. Nothing is ever\n  \
         replaced. (aspis.directory)\n  nothing happened",
    );
    is(
        &sent(failed(Unreachable, "unreachable")),
        Severity::Error,
        Changed::No,
        "? (crd) \"lab/x\" - The server can't be reached. (aspis.rpc)\n  nothing happened",
    );
    is(
        &sent(failed(Failed, "storage_failed")),
        Severity::Error,
        Changed::Unknown,
        "? (crd) \"lab/x\" - The storage of a directory on the path failed.\n  \
         (aspis.directory)\n  \
         it may have changed something. Look with: ld lab",
    );
    is(
        &sent(failed(Indeterminate, "deadline_passed")),
        Severity::Unknown,
        Changed::Unknown,
        "?? (crd) \"lab/x\" - No answer came in time. (aspis.rpc)\n   \
         it may or may not have happened. Look with: ld lab",
    );
    is(
        &sent(Why::Stopped),
        Severity::Unknown,
        Changed::Unknown,
        "?? (crd) \"lab/x\" - You stopped it.\n   \
         it may or may not have happened. Look with: ld lab",
    );
    is(
        &sent(Why::Said(Severity::Error, "The session is gone.")),
        Severity::Unknown,
        Changed::Unknown,
        "?? (crd) \"lab/x\" - The session is gone.\n   \
         it may or may not have happened. Look with: ld lab",
    );
    is(
        &sent(Why::Done),
        Severity::InternalFatal,
        Changed::Unknown,
        "?? (crd) \"lab/x\" - It ended without waiting.\n   \
         it may or may not have happened. Look with: ld lab",
    );

    let mut work = Work::new(command("crd"), &names);
    work.sends();
    work.did();
    is(&work.ends(Why::Done), Severity::Ok, Changed::Yes, "");
}

/// A change that was refused is out no more, and the command goes on: it asks a
/// person, and may send the change once more.
#[test]
fn a_change_that_was_refused_first() {
    let work = || {
        let mut work = Work::new(command("calendar"), &[]);
        work.sends();
        work.refused();
        assert!(!work.is_sent());
        work
    };
    is(
        &work().ends(Why::Said(Severity::Warning, "You didn't say yes.")),
        Severity::Warning,
        Changed::No,
        "? (calendar) - You didn't say yes.\n  nothing happened",
    );
    let mut again = work();
    again.sends();
    assert!(again.is_sent());
    is(
        &again.clone().ends(Why::Stopped),
        Severity::Unknown,
        Changed::Unknown,
        "?? (calendar) - You stopped it.\n   it may or may not have happened. Look with: date -a",
    );
    again.did();
    is(&again.ends(Why::Done), Severity::Ok, Changed::Yes, "");
}

/// The same before anything was sent, as when a path is looked up first.
#[test]
fn outcomes_before_a_change() {
    let names: [&[u8]; 1] = [b"a b"];
    let work = || Work::new(command("dll"), &names);
    is(
        &work().ends(failed(Outcome::Refused, "no_such_entry")),
        Severity::Error,
        Changed::No,
        "? (dll) \"a b\" - One of the path's names isn't there. (aspis.directory)\n  \
         nothing happened",
    );
    // Nobody answered a look, and that is no reason to look again.
    is(
        &work().ends(failed(Outcome::Indeterminate, "deadline_passed")),
        Severity::Error,
        Changed::No,
        "? (dll) \"a b\" - No answer came in time. (aspis.rpc)\n  nothing happened",
    );
    is(
        &work().ends(Why::Stopped),
        Severity::Warning,
        Changed::No,
        "? (dll) - You stopped it.\n  nothing happened\n  not tried: \"a b\"",
    );
    is(
        &work().ends(Why::Done),
        Severity::InternalFatal,
        Changed::No,
        "? (dll) \"a b\" - It ended too early.\n  nothing happened",
    );
}

#[test]
fn commands_that_only_read() {
    let ends = |name, why| Work::new(command(name), &[]).ends(why);
    is(&ends("pst", Why::Done), Severity::Ok, Changed::No, "");
    is(
        &ends("pst", failed(Outcome::Failed, "internal")),
        Severity::Error,
        Changed::No,
        "? (pst) - Something went wrong in the server. (aspis.rpc)",
    );
    is(
        &ends("logs", failed(Outcome::Indeterminate, "deadline_passed")),
        Severity::Error,
        Changed::No,
        "? (logs) - No answer came in time. (aspis.rpc)",
    );
    is(
        &ends(
            "date",
            Why::Said(Severity::Error, "The node has no date yet."),
        ),
        Severity::Error,
        Changed::No,
        "? (date) - The node has no date yet.",
    );
    is(
        &ends("logs", Why::Stopped),
        Severity::Warning,
        Changed::No,
        "? (logs) - You stopped it.",
    );
    // An error of an interface that came after this command was built.
    let new = ErrorKey {
        interface: [7; 32],
        major: 1,
        code: 99,
    };
    let why = Why::Failed(Failure {
        outcome: Outcome::Refused,
        key: new,
    });
    let says = said(&ends("pst", why));
    let begins = "? (pst) - An error that this command doesn't know: 99\n  (";
    assert!(
        says.starts_with(begins) && says.len() > begins.len() + 30,
        "{says}"
    );

    // One name that is there, and one that isn't. What it found stands above.
    let names: [&[u8]; 3] = [b"/", b"/x", b"/y"];
    let mut work = Work::new(command("obty"), &names);
    work.did();
    is(
        &work.ends(failed(Outcome::Refused, "no_such_entry")),
        Severity::Error,
        Changed::No,
        "? (obty) \"/x\" - One of the path's names isn't there. (aspis.directory)",
    );
}

#[test]
fn several_names() {
    let names: [&[u8]; 4] = [b"a", b"lab/b\n", b"c", b"d"];
    let begun = || {
        let mut work = Work::new(command("dlt"), &names);
        work.sends();
        work.did();
        work
    };
    is(
        &begun().ends(failed(Outcome::Refused, "not_empty")),
        Severity::Error,
        Changed::Yes,
        "? (dlt) \"lab/b@:0a\" - The directory still has entries. (aspis.directory)\n  \
         nothing more happened\n  done: \"a\"\n  not tried: \"c\" \"d\"",
    );
    let mut work = begun();
    work.sends();
    is(
        &work.ends(failed(Outcome::Indeterminate, "indeterminate")),
        Severity::Unknown,
        Changed::Unknown,
        "?? (dlt) \"lab/b@:0a\" - No answer came. (aspis.rpc)\n   \
         it may or may not have happened. Look with: ld lab\n   \
         done: \"a\"\n   not tried: \"c\" \"d\"",
    );
    is(
        &begun().ends(Why::Stopped),
        Severity::Warning,
        Changed::Yes,
        "? (dlt) - You stopped it.\n  nothing more happened\n  \
         done: \"a\"\n  not tried: \"lab/b@:0a\" \"c\" \"d\"",
    );
}

#[test]
fn filters_and_lines() {
    let filter = |name, stop| Work::new(command(name), &[]).ends(Why::Filter(stop));
    is(&filter("srf", Stop::Done), Severity::Ok, Changed::No, "");
    is(
        &filter("flen", Stop::InputCut),
        Severity::OutputInvalid,
        Changed::No,
        "? (flen) - What it got was cut, so it shows nothing.",
    );
    is(
        &filter("srf", Stop::Much),
        Severity::Error,
        Changed::No,
        "? (srf) - It sorts 1 MiB and 65536 lines at most, so it shows nothing.",
    );
    is(
        &filter("fpat", Stop::Unfit(Unfit::NoMemory)),
        Severity::Error,
        Changed::No,
        "? (fpat) - There is no memory for it.",
    );
    is(
        &filter("fpat", Stop::Unfit(Unfit::Column("kind"))),
        Severity::InternalFatal,
        Changed::No,
        "? (fpat) - A column has what it can't have. That is a mistake in ASPIS.",
    );

    let of = |line: &str| {
        let no = match parse(line) {
            Err(no) => no,
            Ok(line) => check(&line, &SHELL).unwrap_err(),
        };
        let lines: Vec<String> = fault("shell", &no).unwrap().iter().map(text).collect();
        lines.join("\n")
    };
    for line in ["crd lab | flen", "dll", "ld >x", "srt", "ld \x1b[2J"] {
        let says = of(line);
        let lines: Vec<&str> = says.lines().collect();
        let [first, more @ .., last] = &lines[..] else {
            panic!("{says}");
        };
        assert!(first.starts_with("? (shell) - "), "{says}");
        assert!(more.iter().all(|line| line.starts_with("  ")), "{says}");
        assert_eq!(*last, "  nothing happened");
        assert!(says.chars().all(|c| c == '\n' || is_seen(c)), "{says:?}");
    }
}

/// Where a person is sent to look. What is offered can be run.
#[test]
fn where_to_look() {
    for (name, about, look) in [
        ("crd", &b"x"[..], Some("ld")),
        ("crd", b"x/", Some("ld")),
        ("crd", b"/x", Some("ld /")),
        // Two slashes are the root above all nodes, and three are the node's.
        ("crd", b"//x", Some("ld //")),
        ("crd", b"//x//", Some("ld //")),
        ("crd", b"//x/y", Some("ld //x")),
        ("crd", b"///x", Some("ld /")),
        ("crd", b"////x", Some("ld /")),
        ("crd", b"//", None),
        ("crd", b"a/b/c", Some("ld a/b")),
        ("crd", b"a//b", Some("ld a")),
        ("crd", b"my lab/x", Some("ld 'my lab'")),
        ("crd", b"\n/x", Some("ld \"@:0a\"")),
        ("crd", b"-a/x", Some("ld '-a'")),
        ("crd", b"/", None),
        ("crd", b"a/..", None),
        ("crd", b"..", None),
        ("crd", b"a/./", None),
        ("crl", b"lab/link", Some("ld lab")),
        ("chn", b"lab/old", Some("ld lab")),
        ("calendar", b"2026-12-24 14:00:00", Some("date -a")),
        ("shut", b"", None),
    ] {
        let names = [about];
        let mut work = Work::new(command(name), if about.is_empty() { &[] } else { &names });
        work.sends();
        let lines = work.ends(Why::Stopped).lines.unwrap();
        let last = lines[1].last().unwrap();
        let offered = (last.kind == Kind::Command).then(|| last.names.as_deref().unwrap());
        assert_eq!(offered, look, "{name} {about:?}");
        if let Some(line) = look {
            assert_eq!(last.text, line);
            assert!(check(&parse(line).unwrap(), &SHELL).is_ok(), "{line}");
        }
    }
}

/// Everything in a message can be seen, and there is one line for each part,
/// whatever the names are. Each name can be typed back.
#[test]
fn names_forge_nothing() {
    for seed in 0..runs(10_000) {
        let rng = &mut Rng(seed);
        let three = [octets(rng, 6), octets(rng, 6), octets(rng, 6)];
        let names: Vec<&[u8]> = three.iter().map(Vec::as_slice).collect();
        let mut work = Work::new(command("dll"), &names);
        work.sends();
        work.did();
        work.sends();
        let lines = work.ends(Why::Stopped).lines.unwrap();
        assert_eq!(lines.len(), 4);
        let of = |line: &Line| -> Vec<Vec<u8>> {
            let named = line.iter().filter(|span| span.kind == Kind::Path);
            let typed = named.flat_map(|span| [&span.text, span.names.as_ref().unwrap()]);
            let read = typed.map(|typed| {
                let line = parse(&format!("dll {typed}")).unwrap();
                assert_eq!(line.commands[0].words.len(), 2, "{typed}");
                line.commands[0].words[1].text.clone()
            });
            read.collect()
        };
        for (line, name) in [(0, 1), (2, 0), (3, 2)] {
            assert!(text(&lines[line]).chars().all(is_seen));
            assert_eq!(of(&lines[line]), [&three[name][..]; 2], "seed {seed}");
        }
    }
}

/// Any order of what can happen, against the plain rule: if a change is out that
/// nobody has answered, somebody has to look, and only then.
#[test]
fn what_nobody_knows_is_never_lost() {
    use Outcome::*;
    let names: [&[u8]; 3] = [b"a", b"b", b"c"];
    let mut endings: Vec<Ending> = Vec::new();
    for sent in 0..=3 {
        for out in [false, true] {
            if sent == 3 && out {
                continue;
            }
            let mut whys = vec![Why::Done, Why::Stopped, Why::Unfit(Unfit::NoMemory)];
            for outcome in [Refused, Failed, Unreachable, Indeterminate] {
                whys.push(failed(outcome, "internal"));
            }
            for severity in [Severity::Warning, Severity::Error, Severity::InternalFatal] {
                whys.push(Why::Said(severity, "It is so."));
            }
            for why in whys {
                let mut work = Work::new(command("dll"), &names);
                for _ in 0..sent {
                    work.sends();
                    work.did();
                }
                if out {
                    work.sends();
                }
                assert_eq!(work.is_sent(), out);
                let report = work.ends(why);
                let ending = report.ending;

                // The server has said that it didn't happen, or how it is.
                let answered = matches!(why, Why::Failed(f) if f.outcome != Indeterminate);
                let nobody_knows = out && !answered;
                assert_eq!(ending.is_unknown(), nobody_knows, "{sent} {out} {why:?}");
                let says = said(&report);
                assert_eq!(says.starts_with("?? "), nobody_knows, "{says}");
                assert_eq!(ending.in_short().starts_with("?? "), nobody_knows);
                let ran = matches!(why, Why::Failed(f) if f.outcome == Failed);
                let changed = if out && (!answered || ran) {
                    Changed::Unknown
                } else if sent > 0 {
                    Changed::Yes
                } else {
                    Changed::No
                };
                assert_eq!(ending.changed, changed, "{sent} {out} {why:?}");
                let ok = why == Why::Done && !out && sent == 3;
                assert_eq!(ending.severity == Severity::Ok, ok);
                assert_eq!(says.is_empty(), ok);
                endings.push(ending);
            }
        }
    }

    // Of two endings, the worse one counts in each respect.
    for one in &endings {
        for two in &endings {
            let whole = Whole::of([one, two]);
            assert_eq!(whole, Whole::of([two, one]));
            assert_eq!(whole.severity, one.severity.max(two.severity));
            let unknown = [one, two].iter().any(|e| e.changed == Changed::Unknown);
            assert_eq!(whole.changed == Changed::Unknown, unknown);
        }
    }
    assert_eq!(Whole::of([]).severity, Severity::Ok);
}

/// The key is that of the error itself, whoever made it.
#[test]
fn a_call_that_failed() {
    let system = || {
        RpcError::DeadlinePassed(detail::DeadlinePassed {
            unknown_: Default::default(),
        })
    };
    let mut error: CallError<'_, RpcError<'_>> = CallError::local(Outcome::Indeterminate, system());
    let is = |name| Failure {
        outcome: Outcome::Indeterminate,
        key: key(name),
    };
    assert_eq!(Failure::of(&error), is("deadline_passed"));
    error.kind = ErrorKind::App(RpcError::Canceled(detail::Canceled {
        unknown_: Default::default(),
    }));
    assert_eq!(Failure::of(&error), is("canceled"));
    error.kind = ErrorKind::Foreign(RawError {
        octets: &[],
        outcome: Outcome::Refused,
        disposition: Default::default(),
        key: key("not_empty"),
        detail: &[],
        cause: None,
        retry_after: None,
        unknown: Default::default(),
    });
    // The outcome is the call's, and not its cause's.
    assert_eq!(Failure::of(&error), is("not_empty"));
}

#[test]
fn severities() {
    use Severity::*;
    let all = [
        Ok,
        True,
        False,
        Warning,
        Error,
        OutputInvalid,
        Unknown,
        InternalFatal,
    ];
    assert!(all.is_sorted());
    let words: Vec<&str> = all.iter().map(|severity| severity.word()).collect();
    assert_eq!(
        words.join(", "),
        "ok, true, false, warning, error, output invalid, unknown, internal fatal"
    );
    let told: Vec<bool> = all.iter().map(|severity| severity.is_told()).collect();
    assert_eq!(told, [false, false, false, true, true, true, true, true]);
}
