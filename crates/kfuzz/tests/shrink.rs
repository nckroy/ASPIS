// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The shrinker ends, never grows a program, and finds the records that
//! matter.

mod common;

use aspis_kfuzz::generate::generate;
use aspis_kfuzz::program::{Choice, Flags, Header, Mode, Op, Operand, Program, Record, SUPERVISOR};
use aspis_kfuzz::rng::Rng;
use aspis_kfuzz::shrink::{Shrinker, size};
use aspis_kfuzz::table::MethodId;
use common::encoded;

/// Shrinks `p` for as long as `fails` says so: the result, and how many
/// programs it took.
fn shrink(p: Program, mut fails: impl FnMut(&Program) -> bool) -> (Program, usize) {
    let mut s = Shrinker::new(p);
    let mut tries = 0;
    while let Some(c) = s.propose() {
        tries += 1;
        assert!(tries < 100_000, "it doesn't end");
        assert!(size(&c) < size(s.best()), "a proposal grew");
        assert!(c.records().len() <= s.best().records().len());
        assert_eq!(Program::read_exact(&encoded(&c)), Ok(c));
        if fails(&c) {
            s.keep();
            assert_eq!(*s.best(), c);
        }
    }
    (*s.best(), tries)
}

fn program(seed: u64, i: u64) -> Program {
    let mut p = Program::new();
    generate(seed, i, &mut p);
    p
}

fn calls(r: &Record, interface: &str, name: &str) -> bool {
    r.method()
        .is_some_and(|m| m.interface_name == interface && m.name == name)
}

/// It ends whatever fails: nothing, everything, or anything.
#[test]
fn it_ends() {
    let mut rng = Rng::new(12);
    for i in 0..60 {
        let p = program(12, i);
        let (q, tries) = shrink(p, |_| false);
        assert_eq!(p, q, "nothing smaller failed");
        assert!(tries <= 12 + 128 + 26 * p.records().len(), "{tries}");
        let (q, _) = shrink(p, |_| true);
        assert!(q.records().is_empty());
        assert_eq!(*q.header(), Header::default(), "{q}");
        let odds = 1 + i % 5;
        shrink(p, |_| rng.chance(1, odds));
    }
}

/// A failure that needs two calls on one slot shrinks to those two, still
/// on that slot: the first keeps its number, and so its slots.
#[test]
fn it_finds_the_records_that_matter() {
    let pair = |p: &Program| {
        p.records().iter().enumerate().any(|(i, a)| {
            calls(a, "untyped", "retype")
                && p.records()[i + 1..].iter().any(|b| {
                    let o = b.operands[0];
                    calls(b, "eventcount", "advance") && o.choice == Choice::Made && o.pick == a.id
                })
        })
    };
    let mut found = 0;
    for p in (0..400).map(|i| program(13, i)).filter(pair) {
        let (q, tries) = shrink(p, pair);
        let [a, b] = q.records() else {
            panic!("not two records:\n{q}");
        };
        assert_eq!(
            (b.operands[0].choice, b.operands[0].pick),
            (Choice::Made, a.id)
        );
        let plain = |r: &Record| r.operands[1..].iter().all(|o| *o == Operand::ZERO);
        assert!(plain(a) && plain(b), "{q}");
        assert_eq!(*q.header(), Header::default(), "{q}");
        assert!(tries < 600, "{tries} programs");
        found += 1;
    }
    assert!(found > 10, "{found}");
}

/// A record that matters only until something else goes is taken out on the
/// next round: here, the failure needs two records while a flag is set.
#[test]
fn what_a_pass_frees_the_next_round_takes() {
    let fails = |p: &Program| p.header().flags == Flags(0) || p.records().len() >= 2;
    let flagged = |p: &Program| p.header().flags != Flags(0) && p.records().len() > 2;
    let p = (0..100).map(|i| program(16, i)).find(flagged).unwrap();
    assert_eq!(shrink(p, fails).0, Program::new());
}

/// It keeps what a failure needs: two executors, a victim's mode, a flag,
/// the supervisor's interrupt.
#[test]
fn it_keeps_what_is_needed() {
    let needs = |p: &Program| {
        let h = p.header();
        let on = |n| p.records().iter().any(|r| r.actor == n);
        on(1)
            && on(2)
            && h.modes[..h.victims as usize].contains(&Mode::Serve)
            && h.flags.has(Flags::GLOBALS)
            && p.records().iter().any(|r| r.op == Op::RaiseMsi)
    };
    let mut found = 0;
    for p in (0..3000).map(|i| program(14, i)).filter(needs).take(20) {
        let (q, _) = shrink(p, needs);
        assert!(needs(&q));
        assert_eq!(q.records().len(), 3, "{q}");
        let h = q.header();
        assert_eq!((h.executors, h.flags), (2, Flags(Flags::GLOBALS)));
        assert_eq!(
            h.modes.iter().filter(|m| **m != Mode::Compute).count(),
            1,
            "{q}"
        );
        assert!(q.records().iter().any(|r| r.actor == SUPERVISOR));
        found += 1;
    }
    assert_eq!(found, 20);
}

/// Many proposals share a boot: a copy of the shrinker gives them ahead,
/// and the shrinker itself moves on to the one that failed.
#[test]
fn proposals_come_in_batches() {
    let slow = |p: &Program| p.records().iter().any(|r| calls(r, "thread", "cancel"));
    let p = (0..100).map(|i| program(15, i)).find(slow).unwrap();
    let mut s = Shrinker::new(p);
    let mut boots = 0;
    loop {
        boots += 1;
        assert!(boots < 200, "it doesn't end");
        let mut ahead = s.clone();
        let batch: Vec<_> = core::iter::from_fn(|| ahead.propose()).take(32).collect();
        match batch.iter().position(slow) {
            Some(n) => {
                for c in &batch[..=n] {
                    assert_eq!(s.propose().as_ref(), Some(c));
                }
                s.keep();
            }
            None if batch.is_empty() => break,
            None => s = ahead,
        }
    }
    assert_eq!(*s.best(), shrink(p, slow).0);
    assert_eq!(s.best().records().len(), 1);
}

/// A program nothing can be taken from has no proposals.
#[test]
fn the_smallest_has_no_proposals() {
    assert_eq!(Shrinker::new(Program::new()).propose(), None);
    let mut p = Program::new();
    p.push(Record::new(MethodId::named("thread", "yield").unwrap()));
    let (q, tries) = shrink(p, |q| !q.records().is_empty());
    assert_eq!((q, tries), (p, 1));
}
