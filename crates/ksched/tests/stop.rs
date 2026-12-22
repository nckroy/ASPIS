// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Every order in which a panic and a take-down of the machine can meet, on 1
//! to 8 cores (C72; ADR 0081, rule 2).
//!
//! The model runs the kernel's own decisions ([`TakeDown::step`], [`leave`]
//! and [`Stop`]) and explores every interleaving of their steps, each look
//! for a panic a step of its own. The other cores are alike, so a state holds
//! them sorted. The number of states is bounded, and a run past it fails.

use ksched::smp::stop::{End, Leave, Machine, Say, State, Stop, TakeDown, leave};
use std::collections::HashSet;

/// The turns each wait of the model lasts.
const WAIT: u64 = 2;
/// The most the model's clock can show: it moves at each turn of a wait and
/// at each wait's start, and by a whole wait for each of at most three lines
/// that a stuck UART doesn't take.
const CLOCK: u64 = 2 * (WAIT + 2) + 3 * WAIT;
/// The most steps a take-down has: the claim, the send, and a look and an act
/// for each turn of the waits and for each of the other four.
const STEPS: usize = 2 + 2 * (2 * (WAIT as usize + 1) + 4);
/// The most states one setup may have.
const STATES: usize = 200_000;

/// Another core.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
enum Core {
    /// At EL0, idle or spinning in the kernel: it stops when told, and may
    /// panic.
    Runs,
    /// Stuck with its exceptions masked: it never stops, but may panic.
    Stuck,
    /// Counted as stopped, and about to decide how to leave.
    Counted,
    Halted,
    Off,
    /// Panicking: it has said so, and prints its report.
    Reports,
    /// It has set the stop's state, and sends the interrupt next.
    Sets,
    /// It has done both.
    Panicked,
}

/// The machine between two steps.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct World {
    take_down: TakeDown,
    end: Option<End>,
    cores: Vec<Core>,
    state: State,
    sent: bool,
    /// How many steps the take-down has taken since a core began to panic.
    since_panic: Option<u8>,
    clock: u64,
    called: bool,
    said: Vec<Say>,
}

/// What stays the same through a run.
#[derive(Clone, Copy, Debug)]
struct Setup {
    others: usize,
    stuck: usize,
    psci: bool,
    uart_stuck: bool,
}

impl World {
    fn new(s: Setup) -> World {
        let mut cores = vec![Core::Runs; s.others - s.stuck];
        cores.resize(s.others, Core::Stuck);
        World {
            take_down: TakeDown::new(s.others, s.psci, WAIT),
            end: None,
            cores,
            state: State::None,
            sent: false,
            since_panic: None,
            clock: 0,
            called: false,
            said: Vec::new(),
        }
    }

    fn panicked(&self) -> bool {
        self.since_panic.is_some() || self.state == State::Panic
    }

    fn stopped(&self) -> usize {
        let is = |c: &&Core| matches!(c, Core::Counted | Core::Halted | Core::Off);
        self.cores.iter().filter(is).count()
    }

    /// The real stop word, in this world's state.
    fn stop(&self) -> Stop {
        let s = Stop::new();
        match self.state {
            State::None => {}
            State::Panic => s.panic(),
            State::Power => assert!(s.claim_power()),
        }
        s
    }
}

/// The world as the take-down's core works on it.
struct On<'a>(&'a mut World, Setup);

impl Machine for On<'_> {
    fn claim(&mut self) -> bool {
        let s = self.0.stop();
        let claimed = s.claim_power();
        self.0.state = s.state();
        claimed
    }
    fn send_stop(&mut self) {
        // The state first: a core that is told must find out why.
        assert_ne!(self.0.state, State::None);
        self.0.sent = true;
    }
    fn panicked(&mut self) -> bool {
        self.0.panicked()
    }
    fn stopped(&mut self) -> usize {
        self.0.stopped()
    }
    fn now(&mut self) -> u64 {
        self.0.clock += 1;
        self.0.clock
    }
    fn uart_busy(&mut self) -> bool {
        self.1.uart_stuck
    }
    fn say(&mut self, what: Say) {
        self.no_look_could_have_seen("logs");
        // As `kernel/src/power.rs` has it, and tests in QEMU: a line waits
        // for the UART once, and no longer than the other waits.
        if self.1.uart_stuck {
            self.0.clock += WAIT;
        }
        self.0.said.push(what);
    }
    fn firmware(&mut self) {
        assert!(self.1.psci, "a call to firmware that has no PSCI");
        self.no_look_could_have_seen("calls the firmware");
        // Every core that is counted has stopped for good.
        assert!(self.0.since_panic.is_none() || self.0.stopped() < self.1.others);
        self.0.called = true;
    }
}

impl On<'_> {
    /// A panic may begin between the last look and this act, and no earlier:
    /// had it begun a step before, a look in that step's place would have
    /// seen it.
    fn no_look_could_have_seen(&self, what: &str) {
        let since = self.0.since_panic;
        assert!(
            since.is_none_or(|steps| steps == 0),
            "the take-down {what} {since:?} steps after a panic began: {:?}",
            self.0
        );
    }
}

/// The take-down's next step.
fn take_down_step(w: &World, s: Setup) -> World {
    let mut n = w.clone();
    let mut t = n.take_down;
    n.end = t.step(&mut On(&mut n, s));
    n.take_down = t;
    n.since_panic = n.since_panic.map(|k| k.saturating_add(1).min(2));
    n
}

/// Every step that core `i` can take next.
fn core_steps(w: &World, i: usize, s: Setup) -> Vec<World> {
    let mut out = Vec::new();
    let mut to = |core: Core, change: &dyn Fn(&mut World)| {
        let mut n = w.clone();
        n.cores[i] = core;
        n.cores.sort_unstable();
        change(&mut n);
        out.push(n);
    };
    let core = w.cores[i];
    match core {
        Core::Runs | Core::Stuck => {
            if core == Core::Runs && (w.sent || w.state != State::None) {
                to(Core::Counted, &|_| {});
            }
            match w.since_panic {
                None => to(Core::Reports, &|n| n.since_panic = Some(0)),
                // Another core has the report: this one stops, counted.
                Some(_) => to(Core::Counted, &|_| {}),
            }
        }
        Core::Counted => match leave(w.panicked(), w.state, s.psci) {
            Leave::Halt => to(Core::Halted, &|_| {}),
            Leave::CpuOff => {
                assert!(!w.panicked() && s.psci);
                to(Core::Off, &|_| {});
            }
        },
        Core::Reports => to(Core::Sets, &|n| {
            let stop = n.stop();
            stop.panic();
            n.state = stop.state();
        }),
        Core::Sets => to(Core::Panicked, &|n| n.sent = true),
        Core::Halted | Core::Off | Core::Panicked => {}
    }
    out
}

/// What holds in every state.
fn check(w: &World, s: Setup) {
    assert!(w.clock <= CLOCK, "a wait goes on for too long: {w:?}");
    let going = w.said.iter().filter(|l| **l == Say::Going).count();
    assert!(going <= 1 && (!w.called || going == 1), "{w:?}");
    match w.end {
        None => {}
        Some(End::Panicked) => assert!(w.panicked(), "{w:?}"),
        Some(End::Halt) => {
            let last = if s.psci { Say::Returned } else { Say::NoPsci };
            assert_eq!((w.called, w.said.last()), (s.psci, Some(&last)));
        }
    }
    if w.end.is_none() {
        // Whatever the others do from here on, its own steps end it.
        let mut n = w.clone();
        let mut steps = 0;
        while n.end.is_none() {
            n = take_down_step(&n, s);
            steps += 1;
            assert!(steps <= STEPS, "it doesn't end: {w:?}");
        }
    }
}

/// Explores every state of a setup, and returns how many there are.
fn explore(s: Setup) -> usize {
    let first = World::new(s);
    let mut seen = HashSet::from([first.clone()]);
    let mut left = vec![first];
    while let Some(w) = left.pop() {
        check(&w, s);
        let mut next = Vec::new();
        if w.end.is_none() {
            next.push(take_down_step(&w, s));
        }
        for i in 0..w.cores.len() {
            // Cores in the same state do the same.
            if i == 0 || w.cores[i] != w.cores[i - 1] {
                next.extend(core_steps(&w, i, s));
            }
        }
        for n in next {
            if seen.insert(n.clone()) {
                assert!(seen.len() <= STATES, "more than {STATES} states: {s:?}");
                left.push(n);
            }
        }
    }
    // The panic that the test is about did happen, wherever it can.
    assert_eq!(seen.iter().any(World::panicked), s.others > 0);
    assert_eq!(seen.iter().any(|w| w.called), s.psci);
    seen.len()
}

#[test]
fn every_order_of_a_panic_and_a_take_down() {
    let mut total = 0;
    for others in 0..8 {
        let mut stuck = vec![0, 1, others];
        stuck.retain(|&n| n <= others);
        stuck.dedup();
        for stuck in stuck {
            for (psci, uart_stuck) in [(true, false), (true, true), (false, false)] {
                total += explore(Setup {
                    others,
                    stuck,
                    psci,
                    uart_stuck,
                });
            }
        }
    }
    println!("{total} states");
}

/// Without a panic: what is logged, and that each wait costs its limit and no
/// more. The cores here stop as soon as they are told.
#[test]
fn a_take_down_alone() {
    for others in 0..8 {
        for stuck in 0..=others {
            for (psci, uart_stuck) in [(true, false), (true, true), (false, true)] {
                let s = Setup {
                    others,
                    stuck,
                    psci,
                    uart_stuck,
                };
                let mut w = World::new(s);
                for _ in 0..STEPS {
                    if w.end.is_some() {
                        break;
                    }
                    w = take_down_step(&w, s);
                    while let Some(i) = w.cores.iter().position(|&c| {
                        c == Core::Counted || c == Core::Runs && w.state != State::None
                    }) {
                        w = core_steps(&w, i, s).swap_remove(0);
                    }
                }
                assert_eq!(w.end, Some(End::Halt));
                let mut said = vec![];
                if stuck > 0 {
                    let stopped = others - stuck;
                    said.push(Say::Missed { stopped, others });
                }
                said.push(Say::Going);
                said.push(if psci { Say::Returned } else { Say::NoPsci });
                assert_eq!(w.said, said);
                // Each wait's start, and its turns if it has to wait; and the
                // lines, on a UART that takes none.
                let lines = if uart_stuck { said.len() as u64 } else { 0 };
                let waits = u64::from(stuck > 0) + u64::from(uart_stuck) + lines;
                assert_eq!(w.clock, 2 + waits * WAIT);
                let left = if psci { Core::Off } else { Core::Halted };
                assert_eq!(
                    w.cores.iter().filter(|&&c| c == left).count(),
                    others - stuck
                );
            }
        }
    }
}

#[test]
fn a_panic_overrides_a_take_down_and_is_never_overridden() {
    let s = Stop::new();
    assert_eq!(s.state(), State::None);
    assert!(s.claim_power());
    assert_eq!(s.state(), State::Power);
    assert!(!s.claim_power(), "one take-down is enough");
    s.panic();
    assert_eq!(s.state(), State::Panic);
    assert!(!s.claim_power());
    assert_eq!(s.state(), State::Panic);
}

/// However the two race, the panic's state is the one that stays.
#[test]
fn a_race_ends_with_the_panic() {
    for _ in 0..200 {
        let stop = Stop::new();
        std::thread::scope(|t| {
            t.spawn(|| stop.panic());
            t.spawn(|| stop.claim_power());
        });
        assert_eq!(stop.state(), State::Panic);
    }
}

#[test]
fn how_a_stopped_core_leaves() {
    for state in [State::None, State::Panic, State::Power] {
        for panicked in [false, true] {
            for psci in [false, true] {
                let off = state == State::Power && !panicked && psci;
                let want = if off { Leave::CpuOff } else { Leave::Halt };
                assert_eq!(leave(panicked, state, psci), want);
            }
        }
    }
}
