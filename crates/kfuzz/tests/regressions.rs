// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The source of the committed regressions that were written by hand rather
//! than shrunk from a run (`fuzz/regressions/kernel/`), since their octets
//! say nothing to a reader. `cargo xtask test` boots them.
//!
//! With `KFUZZ_WRITE_REGRESSIONS` set, the test writes the files. Without
//! it, each file must hold the program built here.

mod common;

use aspis_kfuzz::pool::Seed;
use aspis_kfuzz::program::{Choice, Fill, Header, Mode, OPERANDS, Op, Operand, Program, Record};
use aspis_kfuzz::sandbox::SOON_US;
use aspis_kfuzz::table::{MethodId, kind};
use common::encoded;
use std::path::Path;

const fn of(choice: Choice, pick: u8, raw: u64) -> Operand {
    Operand { choice, pick, raw }
}

const fn seed(s: Seed) -> Operand {
    of(Choice::Seed, s as u8, 0)
}

const NEVER: Operand = of(Choice::Never, 0, 0);

const fn soon(us: u64) -> Operand {
    of(Choice::Soon, 0, us)
}

/// The endpoint that record 0 of [`marked`] makes.
const MARKED: Operand = of(Choice::Made, 0, 0);

/// Executor `actor`'s call of `interface/name` on `target`, its other
/// operands by name.
fn call(actor: u8, interface: &str, name: &str, on: Operand, with: &[(&str, Operand)]) -> Record {
    let m = MethodId::named(interface, name).expect("a method");
    let mut r = Record::new(m);
    r.actor = actor;
    r.fill = Fill::Typed;
    r.operands[0] = on;
    for &(operand, v) in with {
        // The capability called is an operand too, named "target", which is
        // also what an eventcount's wait calls its count.
        let named = |&i: &usize| m.get().operand(i).is_some_and(|(n, _)| n == operand);
        let i = (1..OPERANDS).find(named).expect("an operand");
        r.operands[i] = v;
    }
    r
}

/// A program of `records`, numbered in order.
fn program(executors: u8, records: &[Record]) -> Program {
    let mut p = Program::new();
    p.set_header(Header {
        executors,
        ..Header::default()
    });
    for (i, r) in records.iter().enumerate() {
        assert!(p.push(Record { id: i as u8, ..*r }));
    }
    p
}

/// Makes an endpoint and marks it calls-only.
fn marked() -> [Record; 2] {
    let retype = [
        ("type", Operand::raw(u64::from(kind::ENDPOINT))),
        ("root", of(Choice::PoolCnode, 0, 0)),
        ("offset", MARKED),
        ("count", Operand::raw(1)),
    ];
    [
        call(1, "untyped", "retype", seed(Seed::Untyped), &retype),
        call(1, "endpoint", "set_calls_only", MARKED, &[]),
    ]
}

fn receive() -> Record {
    let with = [("reply", seed(Seed::Reply)), ("deadline", NEVER)];
    call(1, "endpoint", "recv", MARKED, &with)
}

/// A wait for `us` microseconds, for a count that never comes.
fn pause(actor: u8, us: u64) -> Record {
    let with = [("target", Operand::raw(1 << 40)), ("deadline", soon(us))];
    call(actor, "eventcount", "wait", seed(Seed::Eventcount), &with)
}

/// The receive gives up the executor's own scheduling context, nobody
/// calls, and the supervisor cancels the wait: the executor is ready with
/// no context to run on, until the supervisor binds its own to it again.
fn canceled_receive() -> Program {
    let [a, b] = marked();
    let last = call(1, "endpoint", "calls_only", MARKED, &[]);
    program(1, &[a, b, receive(), last])
}

/// The first executor marks its endpoint and says so. The second then
/// calls it again and again, since a call that came before the mark would
/// have it refused. The first receives a few times, each receive followed
/// by `then`: the supervisor may cancel one before a call comes, or a call
/// may be about to end when it is received.
fn served(then: Record) -> Program {
    let count = seed(Seed::Eventcount);
    let told = [("target", Operand::raw(1)), ("deadline", soon(SOON_US))];
    let told = call(2, "eventcount", "wait", count, &told);
    let ask = [("deadline", soon(SOON_US))];
    let ask = call(2, "endpoint", "call", MARKED, &ask);
    let mut records = marked().to_vec();
    records.push(call(1, "eventcount", "advance", count, &[]));
    records.extend([pause(1, SOON_US); 2]);
    records.extend([[receive(), then]; 4].as_flattened());
    records.push(call(1, "endpoint", "calls_only", MARKED, &[]));
    records.extend([told; 8]);
    records.extend([ask; 10]);
    program(2, &records)
}

/// The first executor runs on its caller's context, and the caller leaves
/// at its deadline while the first waits for something else, until a later
/// deadline: a wait that the supervisor doesn't cancel.
fn caller_that_leaves() -> Program {
    served(pause(1, SOON_US))
}

/// The first executor answers its caller, whose context goes back with the
/// reply. The reply returns to a thread that has none.
fn answer_without_a_context() -> Program {
    served(call(1, "reply", "reply", seed(Seed::Reply), &[]))
}

/// Every hand-written regression is the committed file.
#[test]
fn hand_written_regressions_are_these() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fuzz/regressions/kernel");
    let write = std::env::var_os("KFUZZ_WRITE_REGRESSIONS").is_some();
    for (name, p) in [
        ("calls-only-receive-canceled", canceled_receive()),
        ("calls-only-caller-leaves", caller_that_leaves()),
        ("calls-only-answer", answer_without_a_context()),
    ] {
        // The supervisor binds a context again only in such a program.
        assert!(p.may_mark_calls_only(), "{name}");
        let octets = encoded(&p);
        assert_eq!(Program::read_exact(&octets), Ok(p), "{name}");
        let at = dir.join(name);
        if write {
            std::fs::create_dir_all(&dir).expect("the regressions' directory");
            std::fs::write(&at, &octets).expect("write a regression");
        }
        let kept = std::fs::read(&at).unwrap_or_default();
        assert!(
            kept == octets,
            "{name} isn't the program built here: set KFUZZ_WRITE_REGRESSIONS to write it"
        );
    }
}

/// Only a mark, or a victim that makes random calls, can leave an executor
/// without its context. In every other program a lost one stays a finding.
#[test]
fn only_some_programs_may_mark() {
    let plain = program(1, &[pause(1, 100)]);
    assert!(!plain.may_mark_calls_only());
    let mut calls = plain;
    calls.set_header(Header {
        modes: [Mode::Calls; 3],
        ..*plain.header()
    });
    assert!(calls.may_mark_calls_only());
    assert!(program(1, &marked()).may_mark_calls_only());
    let query = call(1, "endpoint", "calls_only", MARKED, &[]);
    assert!(matches!(query.op, Op::Call(_)));
    assert!(!program(1, &[query]).may_mark_calls_only());
}
