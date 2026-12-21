// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The loop that makes a program's calls: which it makes, through
//! `aspis-rt`'s raw call and its host backend in the kernel's place, which
//! it has audited, and what it calls a finding. Then the formats that the
//! supervisor, the workers and the host share.

use std::cell::RefCell;
use std::rc::Rc;

use aspis_kfuzz::area::{self, Main, PARTS};
use aspis_kfuzz::exec::{Audit, Count, Finding, MAX_OUTS, Machine, Tally, Why, run};
use aspis_kfuzz::generate::generate;
use aspis_kfuzz::plan::{self, Bad, HEADER_BYTES, Plan, Shrinking, Source};
use aspis_kfuzz::pool::Window;
use aspis_kfuzz::program::{Choice, Env, Op, Operand, Program, Record};
use aspis_kfuzz::reports;
use aspis_kfuzz::shrink::Shrinker;
use aspis_kfuzz::table::{MAX_WORDS, METHODS, Method, MethodId, Type};
use aspis_kil_format::word::{Error, rpc};
use aspis_rt::host::{clear_backend, set_backend};
use aspis_rt::{buffer, raw};

const FREQUENCY: u64 = 62_500_000;

struct Here;

impl Env for Here {
    fn page(&self, w: Window, offset: u64) -> u64 {
        area::window(w, offset, area::area(0), 0x40_0000)
    }

    fn deadline(&self, us: u64) -> u64 {
        1_000_000 + us
    }
}

/// What the loop did, in order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Did {
    Audit(bool),
    Begin(usize),
    Call(u16, u16, u64, [u64; MAX_WORDS]),
    Raise(Op),
}

type Log = Rc<RefCell<Vec<Did>>>;

/// A caller whose calls go through the runtime to the thread's backend, as
/// an executor's go to the library.
struct Caller {
    log: Log,
    now: u64,
}

impl Machine for Caller {
    fn call(
        &mut self,
        m: &'static Method,
        target: u64,
        words: &[u64; MAX_WORDS],
        outs: &mut [u64; MAX_OUTS],
    ) -> Option<u64> {
        // SAFETY: the call goes to this thread's backend, which is this
        // file's own and writes only the result's words.
        unsafe { raw::call(m.interface, m.major, m.index, target, words, outs) }.ok()
    }

    fn put(&mut self, offset: usize, word: u64) {
        if let Some(p) = buffer::Page::current() {
            p.write_word(offset, word);
        }
    }

    fn audit(&mut self, on: bool) {
        self.log.borrow_mut().push(Did::Audit(on));
    }

    fn begin(&mut self, place: usize) {
        self.log.borrow_mut().push(Did::Begin(place));
    }

    fn count(&mut self) -> u64 {
        self.now += 10;
        self.now
    }

    fn frequency(&mut self) -> u64 {
        FREQUENCY
    }

    fn raise(&mut self, op: Op) {
        self.log.borrow_mut().push(Did::Raise(op));
    }
}

/// Runs `actor`'s part of `p` with `answer` in the library's place, which
/// gets each method and its result's words.
fn run_with(
    p: &Program,
    actor: u8,
    audit: Audit,
    mut answer: impl FnMut(&Method, &[u64], &mut [u64]) -> u64 + 'static,
) -> (Result<(), Finding>, Vec<Did>, Tally) {
    let log: Log = Rc::default();
    let calls = log.clone();
    set_backend(move |c| {
        let m = MethodId::find(c.interface, c.major, c.method)
            .unwrap()
            .get();
        let words = std::array::from_fn(|i| c.input.get(i).copied().unwrap_or(0));
        let call = Did::Call(c.interface, c.method, c.target, words);
        calls.borrow_mut().push(call);
        answer(m, c.input, c.output)
    });
    let mut tally = Tally::default();
    let mut caller = Caller {
        log: log.clone(),
        now: 1_000,
    };
    let r = run(p, actor, audit, &Here, &mut caller, &mut tally);
    clear_backend();
    let log = log.borrow().clone();
    (r, log, tally)
}

const NONE: Audit = Audit {
    spacing: 0,
    offset: 0,
};

/// A refusal the method declares, or `ok` for one that declares none.
fn refusal(m: &Method) -> u64 {
    match m.errors.trailing_zeros() {
        64 => 0,
        c => Error::own(c as u16).word(),
    }
}

/// Each actor makes its own records' calls and no others, in order, with
/// the words the records say, through the runtime the workers use.
#[test]
fn every_record_is_the_call_it_says() {
    #[repr(align(4096))]
    struct Buffer([u8; 4096]);
    let page: &'static mut Buffer = Box::leak(Box::new(Buffer([0; 4096])));
    // SAFETY: the page is this thread's alone, and never freed.
    unsafe { buffer::install_buffer(page.0.as_mut_ptr()) };
    let mut p = Program::new();
    let mut made = 0;
    for index in 0..200 {
        generate(7, index, &mut p);
        for actor in 0..=p.header().executors {
            // A method with no error to declare returns ok, with results
            // the checks may not like. Those have tests of their own.
            let (_, log, tally) = run_with(&p, actor, NONE, |m, _, _| refusal(m));
            let mine = p.records().iter().enumerate();
            let want: Vec<Did> = mine
                .filter(|(_, r)| r.actor == actor)
                .flat_map(|(place, r)| {
                    let Some(m) = r.method() else {
                        return [Did::Begin(place), Did::Raise(r.op)];
                    };
                    let mut words = r.words(&Here);
                    for w in &mut words[m.words.len()..] {
                        *w = 0;
                    }
                    let call = Did::Call(m.interface, m.index, r.target(&Here), words);
                    [Did::Begin(place), call]
                })
                .collect();
            assert_eq!(&want[..log.len()], &log[..], "program {index}");
            let calls = log.iter().filter(|d| matches!(d, Did::Call(..))).count();
            let counted: usize = tally.methods.iter().map(|c| usize::from(c.made)).sum();
            assert_eq!(counted, calls);
            // Every refusal is counted by its code too, here each method's
            // lowest.
            let mut codes = [0u32; aspis_kfuzz::exec::ERROR_CODES];
            for (place, c) in tally.methods.iter().enumerate() {
                let code = METHODS[place].errors.trailing_zeros() as usize;
                if let Some(n) = codes.get_mut(code) {
                    *n += u32::from(c.refused);
                }
            }
            assert_eq!(tally.errors, codes, "program {index}");
            made += calls;
        }
    }
    assert!(made > 1_000, "{made} calls");
}

/// A program of `n` calls of `interface/name` by the first executor.
fn calls(interface: &str, name: &str, n: u8, operands: &[(usize, u64)]) -> Program {
    let mut p = Program::new();
    for id in 0..n {
        let mut r = Record::new(MethodId::named(interface, name).unwrap());
        r.id = id;
        for &(i, raw) in operands {
            r.operands[i] = Operand {
                choice: Choice::Raw,
                pick: 0,
                raw,
            };
        }
        assert!(p.push(r));
    }
    p
}

/// The audit flag goes on before every `spacing`th call and off after it,
/// from where the program's offset puts it. With a spacing of 1 it stays on.
#[test]
fn the_audited_calls() {
    let p = calls("eventcount", "advance", 20, &[]);
    let audited = |spacing, offset| {
        let (r, log, _) = run_with(&p, 1, Audit { spacing, offset }, |_, _, _| 0);
        r.unwrap();
        let mut on = false;
        let mut place = 0;
        let mut audited = Vec::new();
        for d in log {
            match d {
                Did::Audit(a) => {
                    assert_ne!(a, on);
                    on = a;
                }
                Did::Begin(n) => place = n,
                Did::Call(..) if on => audited.push(place),
                Did::Call(..) | Did::Raise(_) => {}
            }
        }
        assert!(!on);
        audited
    };
    assert_eq!(audited(8, 0), [7, 15]);
    assert_eq!(audited(8, 3), [4, 12]);
    assert_eq!(audited(8, 11), [4, 12]);
    assert_eq!(audited(1, 5), (0..20).collect::<Vec<_>>());
    assert_eq!(audited(0, 5), []);
}

/// What one call of `interface/name` that returns `word` and `outs` is.
fn verdict(
    (interface, name): (&str, &str),
    operands: &[(usize, u64)],
    word: u64,
    outs: &[u64],
) -> Option<Why> {
    let outs = outs.to_vec();
    let p = calls(interface, name, 1, operands);
    let (r, _, tally) = run_with(&p, 1, NONE, move |_, _, out| {
        for (to, v) in out.iter_mut().zip(&outs) {
            *to = *v;
        }
        word
    });
    let place = MethodId::named(interface, name).unwrap().place();
    assert_eq!(tally.methods[place].made, 1);
    match r {
        Ok(()) => None,
        Err(f) => {
            assert_eq!(f.place, 0);
            Some(f.why)
        }
    }
}

/// The errors that are findings, and those that aren't.
#[test]
fn the_verdict_on_an_error() {
    let advance = ("eventcount", "advance");
    let wait = ("eventcount", "wait");
    let send = ("endpoint", "nb_send");
    let declared = MethodId::named(advance.0, advance.1).unwrap().get().errors;
    for code in 1..64 {
        let want = (declared >> code & 1 == 0).then_some(Why::Undeclared);
        assert_eq!(verdict(advance, &[], Error::own(code).word(), &[]), want);
    }
    for (m, e, want) in [
        (advance, rpc::INTERNAL, Some(Why::Internal)),
        (advance, rpc::NO_SUCH_METHOD, Some(Why::Undeclared)),
        // Only a call with a deadline can end as a wait does, and only a
        // send can find its session gone.
        (advance, rpc::CANCELED, Some(Why::Undeclared)),
        (advance, rpc::DEADLINE_PASSED, Some(Why::Undeclared)),
        (wait, rpc::CANCELED, None),
        (wait, rpc::DEADLINE_PASSED, None),
        (wait, rpc::SESSION_ENDED, Some(Why::Undeclared)),
        (send, rpc::SESSION_ENDED, None),
    ] {
        assert_eq!(
            verdict(m, &[], Error::rpc(e).word(), &[]),
            want,
            "{m:?} {e}"
        );
    }
    assert_eq!(verdict(advance, &[], 1 << 63, &[]), Some(Why::BadWord));
}

/// A result that its type can't hold is a finding, for every method with
/// such a type.
#[test]
fn the_verdict_on_a_result_of_the_wrong_type() {
    let mut seen = 0;
    for m in METHODS {
        for (i, o) in m.outs.iter().enumerate() {
            let narrow = match o.ty {
                Type::Uint(max) => max < u64::MAX,
                Type::Bool | Type::Enum(_) | Type::Flags(_) => true,
                _ => false,
            };
            if !narrow {
                continue;
            }
            let mut outs = [0; MAX_OUTS];
            outs[i] = u64::MAX;
            let v = verdict((m.interface_name, m.name), &[], 0, &outs);
            assert_eq!(v, Some(Why::Misfit), "{}/{}", m.interface_name, m.name);
            seen += 1;
        }
    }
    assert!(seen > 10, "{seen}");
}

/// The clock's results are checked against the count around the call, and
/// against its rate.
#[test]
fn the_clocks_results() {
    let v = |name, x, out| verdict(("clock", name), &[(1, x)], 0, &[out]);
    let wrong = Some(Why::Wrong);
    // The count reads 1010 before the call, and 1020 after it.
    for (out, want) in [(1009, wrong), (1010, None), (1020, None), (1021, wrong)] {
        assert_eq!(v("now", 0, out), want);
    }
    assert_eq!(v("frequency", 0, FREQUENCY), None);
    assert_eq!(v("frequency", 0, FREQUENCY + 1), wrong);
    // A count is 16 ns: one way rounds up, the other down.
    for (x, out, want) in [(0, 0, None), (16, 1, None), (17, 2, None), (17, 1, wrong)] {
        assert_eq!(v("to_counts", x, out), want);
    }
    assert_eq!(v("to_nanos", 3, 48), None);
    assert_eq!(v("to_nanos", u64::MAX, u64::MAX), None);
    assert_eq!(v("to_nanos", u64::MAX, 0), wrong);
    assert_eq!(v("deadline_after", 17, 1015), None);
    assert_eq!(v("deadline_after", 17, 1011), wrong);
    assert_eq!(v("deadline_after", u64::MAX, 0), wrong);
}

/// `copy_table` copies and skips at most as many slots as it may, names a
/// skipped slot only if there is one, and skips none when told to refuse.
#[test]
fn the_tables_copy() {
    let m = MethodId::named("cnode", "copy_table").unwrap().get();
    let limit = m.operand_of("limit").unwrap();
    let mode = m.operand_of("mode").unwrap();
    let v = |skip, outs: [u64; 3]| {
        verdict(
            ("cnode", "copy_table"),
            &[(limit, 8), (mode, skip)],
            0,
            &outs,
        )
    };
    let wrong = Some(Why::Wrong);
    assert_eq!(v(1, [5, 3, 9]), None);
    assert_eq!(v(1, [5, 3, 0]), None);
    assert_eq!(v(1, [6, 3, 9]), wrong);
    assert_eq!(v(1, [5, 0, 9]), wrong);
    assert_eq!(v(0, [5, 0, 0]), None);
    assert_eq!(v(0, [5, 1, 9]), wrong);
}

/// The library's own clock, through the same checks, is right for every
/// argument: the checks raise no false alarm.
#[test]
fn the_librarys_clock_passes() {
    use kinterface::clock;
    for x in [
        0,
        1,
        15,
        16,
        17,
        999_999_999,
        1 << 32,
        u64::MAX - 1,
        u64::MAX,
    ] {
        for (name, out) in [
            ("to_counts", clock::to_counts(x, FREQUENCY)),
            ("to_nanos", clock::to_nanos(x, FREQUENCY)),
            ("deadline_after", clock::deadline_after(1015, x, FREQUENCY)),
        ] {
            assert_eq!(verdict(("clock", name), &[(1, x)], 0, &[out]), None);
        }
    }
}

/// A record that raises an interrupt is no call: it is raised in its place
/// among the supervisor's records.
#[test]
fn an_interrupt_is_no_call() {
    let mut p = Program::new();
    let mut r = Record::new(MethodId::wrap(0));
    (r.op, r.actor) = (Op::RaiseSpi, 0);
    assert!(p.push(r));
    r.op = Op::RaiseMsi;
    assert!(p.push(r));
    let (r, log, t) = run_with(&p, 0, NONE, |_, _, _| 0);
    let want = vec![
        Did::Begin(0),
        Did::Raise(Op::RaiseSpi),
        Did::Begin(1),
        Did::Raise(Op::RaiseMsi),
    ];
    assert_eq!((r, log), (Ok(()), want));
    assert_eq!(t, Tally::default(), "no call is counted");
}

/// The formats that pass between the supervisor, a worker and the host.
#[test]
fn the_shared_formats() {
    let c = Count {
        made: 64,
        ok: 40,
        refused: 23,
    };
    assert_eq!(Count::from_word(c.word()), c);
    let m = Main {
        entry: 0x40_1234,
        code: 0x40_1000,
    };
    assert_eq!(Main::decode(&m.encode()), Some(m));
    assert_eq!(Main::decode(&m.encode()[..15]), None);

    let mut p = Program::new();
    generate(5, 1, &mut p);
    let mut listed = vec![0; 2 * (4 + p.encoded_len())];
    let at = plan::list(&mut listed, 0, &p).unwrap();
    assert_eq!(
        plan::list(&mut listed, at, &Program::new()),
        Some(at + 4 + 16)
    );
    listed.truncate(at + 4 + 16);
    let kept = [3u32, 0, 7].map(u32::to_le_bytes).concat();
    let plan = Plan {
        seed: 9,
        first: 4,
        programs: 2,
        seconds: 1,
        spacing: 16,
        full_every: 3,
        checks: true,
        shrink: false,
        kept: &kept,
        listed: &listed,
    };
    let octets = |p: &Plan<'_>| [&p.header()[..], p.kept, p.listed].concat();
    let b = octets(&plan);
    assert_eq!(Plan::decode(&b), Ok(plan));
    assert_eq!(plan.source(), Source::Listed);
    assert_eq!(plan.listed_count(), 2);
    assert_eq!(plan.listed(0).map(Program::decode), Some(p));
    let mut empty = [0; 16];
    assert_eq!(Program::new().encode(&mut empty), Some(16));
    assert_eq!(plan.listed(1), Some(&empty[..]));
    assert_eq!(plan.listed(2), None);
    assert_eq!(plan.kept().collect::<Vec<_>>(), [3, 0, 7]);
    assert_eq!(Plan::decode(&b[..HEADER_BYTES - 1]), Err(Bad::Format));
    // A listed program cut short, and one listed program too many.
    assert_eq!(Plan::decode(&b[..b.len() - 1]), Err(Bad::Format));
    let mut more = b.clone();
    more.extend_from_slice(&0u32.to_le_bytes());
    assert_eq!(Plan::decode(&more), Err(Bad::Format));
    // A shrink lists exactly one program.
    assert_eq!(
        Plan::decode(&octets(&Plan {
            shrink: true,
            ..plan
        })),
        Err(Bad::Format)
    );
    let one = &listed[..at];
    let shrink = Plan {
        shrink: true,
        listed: one,
        ..plan
    };
    assert_eq!(
        Plan::decode(&octets(&shrink)).map(|p| p.source()),
        Ok(Source::Shrink)
    );
    assert_eq!(
        Plan::decode(&Plan::default().header()),
        Err(Bad::Endless),
        "a plan with no limit"
    );
    let mut b = b;
    b[0] ^= 1;
    assert_eq!(Plan::decode(&b), Err(Bad::Format));
}

/// The guest's shrink and the host's agree: a shrinker moved through a
/// history gives the proposals the first shrinker gave after it kept them.
#[test]
fn a_shrink_is_named_by_its_history() {
    let mut p = Program::new();
    generate(3, 2, &mut p);
    let mut s = Shrinker::new(p);
    let mut kept = Vec::new();
    // Keep every third proposal, five times.
    for _ in 0..5 {
        for n in 0..3 {
            assert!(s.propose().is_some());
            if n == 2 {
                s.keep();
                kept.push(2);
            }
        }
    }
    let mut again = Shrinking::new(p, kept.into_iter());
    assert_eq!(again.shrinker.best(), s.best());
    assert!(again.pass_over(4));
    for _ in 0..4 {
        s.propose();
    }
    assert_eq!(again.shrinker.propose(), s.propose());
}

/// An area's parts don't touch, in memory or in the object, and the windows
/// of the victims' space don't either.
#[test]
fn the_areas_parts_are_apart() {
    for w in PARTS.windows(2) {
        assert_eq!(w[1].page, w[0].page + w[0].pages);
        assert!(w[1].at > w[0].end());
    }
    let at = |w| Here.page(w, 0);
    let mut starts = [at(Window::Data), at(Window::Paged), at(Window::Hole)];
    starts.sort_unstable();
    let len = aspis_kfuzz::pool::WINDOW_BYTES;
    assert!(starts.windows(2).all(|s| s[1] - s[0] > len));
    assert!(starts[0] > area::area(16));
}

/// The kernel includes `reports.rs` itself: every word there is another.
#[test]
fn the_reports_differ() {
    use reports::*;
    let mut all = [
        SEED,
        SPACING,
        BEGIN,
        EXECUTOR,
        FORCE_PREEMPT,
        EXECUTORS_DONE,
        AUDIT,
        END,
        TEXT,
        PRINT,
        FINDING,
        BROKEN,
        DONE,
        AUDIT_ON,
        AUDIT_OFF,
    ];
    all.sort_unstable();
    assert!(all.windows(2).all(|w| w[0] != w[1]));
}
