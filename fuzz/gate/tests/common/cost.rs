// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What a run costs, as the same figure on a fast machine and on a slow
//! one, for `bounds.rs` and `linear.rs`.
//!
//! - **Processor time, not the clock on the wall.** The process's own time
//!   ([`cpu_secs`]) leaves out what other programs take of its cores. It
//!   counts every thread, so work that a run hands to another one counts
//!   too, and so would another test's: a test that measures runs alone. It
//!   doesn't count a run that sleeps or waits, which looks the same as one
//!   on a busy machine. `fuzz replay`, under the timeout itself, bounds
//!   that.
//! - **Against a reference.** Processor time still follows the core's
//!   clock and kind: one input took from 156 ms to over 1 s of it on one
//!   laptop. So [`cost`] times fixed work ([`reference`]) on the same
//!   thread right before and right after each run, and takes the ratio,
//!   which a slow core leaves nearly alone. The reference calls nothing of
//!   ASPIS's and allocates nothing, so a slower parser or a slower
//!   allocator (`fuzz_alloc`) raises the ratio by all of its slowdown. The
//!   ratio is given in seconds of the laptop that the timeouts were set
//!   on, at its full clock ([`REFERENCE_SECS`]).
//! - **A fixed number of rounds, and their median.** A clock that changes
//!   within a round makes its ratio too high or too low, so neither the
//!   least nor the first below the limit is taken.
//! - **Each run by itself.** The median drops work done only the first time
//!   an input runs, or only on some runs, but the timeout is for every run.
//!   So no single run may cost over [`ONCE`] times the limit, the first
//!   included.
//! - **Again before it fails.** On a busy machine at background priority
//!   even a median has come out 1.6 times too high. So an input over its
//!   limit counts when most of a few fresh processes find it over too
//!   ([`over`]).
//! - **A loop that never ends** gives no figure, so [`Watch`] ends the
//!   process after [`HANG`].

use std::{
    hint::black_box,
    io::Write as _,
    process::Command,
    sync::mpsc::{RecvTimeoutError, Sender, channel},
    time::Duration,
};

use fuzz_gate::Target;

/// What [`reference`] takes on the laptop (an M5 Max) at its full clock,
/// in seconds. Nine costly seeds, timed by the clock in a quiet quarter of
/// an hour and each divided by its ratio to the reference, give 5.9 to 6.8
/// ms. A new toolchain can change the reference's code: if every cost that
/// `bounds.rs` prints moves by one factor, measure this again.
const REFERENCE_SECS: f64 = 6.5e-3;

/// The share of its timeout that a seed may take in the fuzz build on the
/// laptop. CI's runners replay the same seeds 2 to 3 times as slowly, so
/// a seed at this limit still ends within the timeout there.
pub const SEED: f64 = 1.0 / 3.0;

/// The same for the longest inputs that `linear.rs` builds, which no
/// runner replays.
pub const LONGEST: f64 = 1.0 / 2.0;

/// How many times its limit a single run may cost. With [`SEED`] that is
/// half the timeout in the fuzz build.
const ONCE: f64 = 1.5;

/// How many fresh processes measure an input that is over its limit again.
const FRESH: usize = 3;

/// The variable that tells a fresh process it is one.
const FRESH_VAR: &str = "ASPIS_FUZZ_FRESH";

/// The rounds [`cost`] and [`growth`] take the median of.
const ROUNDS: usize = 5;

/// The processor time that one run and its references may use before they
/// count as a hang, in seconds. The limits on the cost are what bounds an
/// input, so this is far over what the slowest core needs: the costliest
/// run here takes about 3 s of the laptop's time. It isn't time on the
/// clock, since a process that is stopped, or starved by other load, isn't
/// hanging.
const HANG: f64 = 300.0;

/// How many times longer the fuzz build takes than this test build:
/// measured about 2 on `idl-front-end`'s `dense-minors`, or the factor
/// measured on the target's costliest seed where that is larger: on a
/// laptop, 3.5 for `abnf-generated`'s `every-input-runs-out`, 2.8 for
/// `abnf-vectors`' long `kernel-args` lines, 2.9 for
/// `crypto-differential`'s composite signing (2.6 for `crypto-decode`'s
/// composite verification), 2.6 for `initfs-parse`'s `max-entries` (64 to
/// 66 ms here, 163 to 168 ms in the fuzz binary; `grammar-max` took 40 ms
/// and 84 to 89 ms), and 6.2 for `elf-load-plan`'s `most-relocations`
/// (1.3 ms here, 8 ms there, its 40,960 relocations read several times
/// over), and 5 for `store-mount`'s `max-len` (3 ms here, 15 ms there).
fn fuzz_build(target: &str) -> f64 {
    match target {
        "abnf-generated" => 3.5,
        "abnf-vectors" => 2.8,
        "initfs-parse" => 2.6,
        "elf-load-plan" => 6.2,
        "store-mount" => 5.0,
        t if t.starts_with("crypto-") => 2.9,
        _ => 2.0,
    }
}

/// The most an input of the target may cost in this build, for the fuzz
/// build to take `share` of the timeout ([`SEED`] or [`LONGEST`]).
pub fn limit(t: &Target, share: f64) -> f64 {
    f64::from(t.timeout_s) * share / fuzz_build(t.name)
}

/// The processor time this process has used, in seconds. The standard
/// library doesn't give it, so this asks the C library, which it links on
/// both systems the tests run on.
fn cpu_secs() -> f64 {
    /// `struct timespec`, on 64-bit macOS and Linux.
    #[repr(C)]
    struct Timespec {
        secs: i64,
        nanos: i64,
    }
    unsafe extern "C" {
        fn clock_gettime(clock: i32, time: *mut Timespec) -> i32;
    }
    const {
        assert!(cfg!(all(
            any(target_os = "macos", target_os = "linux"),
            target_pointer_width = "64"
        )));
    }
    /// `CLOCK_PROCESS_CPUTIME_ID`.
    const PROCESS: i32 = if cfg!(target_os = "macos") { 12 } else { 2 };
    let mut t = Timespec { secs: 0, nanos: 0 };
    // SAFETY: `t` is a `struct timespec` that the call may write, and it
    // keeps no pointer to it.
    let r = unsafe { clock_gettime(PROCESS, &mut t) };
    assert_eq!(r, 0, "clock_gettime");
    t.secs as f64 + t.nanos as f64 * 1e-9
}

/// The processor time of one run of `f`, in seconds.
fn cpu_of(f: impl FnOnce()) -> f64 {
    let start = cpu_secs();
    f();
    cpu_secs() - start
}

/// Fixed work of a parser's kind: it reads octets, branches on them, keeps
/// a stack and copies short slices. It keeps everything in arrays, so the
/// allocator, which is part of what is measured, has no part in it. Each
/// pass has a new text, half of its octets like the one before, as text
/// has runs. With one text for every pass the processor learned its
/// branches, more of them at some times than at others, and the reference
/// took from 3 to 5 ms in a quiet hour.
fn reference() {
    let mut x = 88_172_645_463_325_252u64;
    let mut text = [0u8; 1 << 16];
    for _ in 0..16 {
        let mut last = 0;
        for b in &mut text {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            if (x >> 40) & 1 == 1 {
                last = (x >> 32) as u8;
            }
            *b = last;
        }
        // The text pushes three times for every two it pops, so about
        // 8,000 entries are left at its end.
        let mut stack = [(0u32, 0u8); 1 << 14];
        let mut depth = 0;
        let mut kept = [0u8; 1 << 16];
        let (mut start, mut end) = (0, 0);
        for (i, &b) in black_box(&text).iter().enumerate() {
            match b & 7 {
                0..=2 => {
                    stack[depth] = (i as u32, b);
                    depth += 1;
                }
                3 | 4 => {
                    if depth > 0 {
                        depth -= 1;
                        let (at, c) = stack[depth];
                        if c > b {
                            let at = at as usize;
                            let slice = &text[at..(at + 24).min(i)];
                            start = if end + 24 > kept.len() { 0 } else { end };
                            end = start + slice.len();
                            kept[start..end].copy_from_slice(slice);
                        }
                    }
                }
                5 => stack[..depth].iter().rev().take(4).for_each(|s| {
                    black_box(s);
                }),
                _ => {
                    black_box(kept[start..end].iter().map(|&v| u32::from(v)).sum::<u32>());
                }
            }
        }
        black_box((&stack, &kept));
    }
}

/// The processor time of the reference now, in seconds.
fn reference_secs() -> f64 {
    cpu_of(reference)
}

/// The middle one of an odd number of figures.
fn median(figures: impl IntoIterator<Item = f64>) -> f64 {
    let mut all: Vec<f64> = figures.into_iter().collect();
    all.sort_by(f64::total_cmp);
    all[all.len() / 2]
}

/// One run's processor time, and that of the references before and after.
#[derive(Clone, Copy)]
struct Timed {
    run: f64,
    before: f64,
    after: f64,
}

impl Timed {
    fn of(f: impl FnOnce()) -> Self {
        let before = reference_secs();
        let run = cpu_of(f);
        let after = reference_secs();
        Timed { run, before, after }
    }

    /// The cost against the mean of the two references.
    fn mean(&self) -> f64 {
        self.run / ((self.before + self.after) / 2.0) * REFERENCE_SECS
    }

    /// The cost against the faster one: the most it may have been.
    fn most(&self) -> f64 {
        self.run / self.before.min(self.after) * REFERENCE_SECS
    }

    /// The cost against the slower one: the least it may have been.
    fn least(&self) -> f64 {
        self.run / self.before.max(self.after) * REFERENCE_SECS
    }
}

/// What an input costs, in seconds of the laptop.
#[derive(Clone, Copy)]
pub struct Cost {
    /// The median of [`ROUNDS`] rounds.
    pub secs: f64,
    /// The costliest single run, each against the slower of its two
    /// references.
    pub once: f64,
}

/// What `f` costs: [`ROUNDS`] rounds, each a run between two of the
/// reference. The rounds are told to `watch` as `what`.
pub fn cost(watch: &Watch, what: &str, mut f: impl FnMut()) -> Cost {
    let rounds = [(); ROUNDS].map(|()| {
        watch.at(what);
        Timed::of(&mut f)
    });
    Cost {
        secs: median(rounds.iter().map(Timed::mean)),
        once: rounds.iter().map(Timed::least).fold(0.0, f64::max),
    }
}

/// What a single run of `f` costs, against the slower of two references.
pub fn once(f: impl FnOnce()) -> f64 {
    Timed::of(f).least()
}

/// The costliest of a set of inputs, by [`costliest`].
pub struct Costliest {
    /// Its number.
    pub input: usize,
    /// What it costs, with the costliest single run of any input.
    pub cost: Cost,
    /// The number of the input that single run was of.
    pub once: usize,
    /// Every input's first figure and number, the slowest first.
    pub first: Vec<(f64, usize)>,
    /// How many inputs were measured with care.
    pub careful: usize,
    /// The fastest reference around the first runs.
    pub reference: f64,
}

/// Finds the costliest of `names`' inputs, each run by `run` with its
/// number. [`cost`] on every input would take minutes, so each runs once
/// first, with a reference after every [`EVERY`] seconds of them. The
/// inputs whose first figure, against the faster reference beside it, is
/// over half of `limit`, and the slowest whatever it took, are the ones
/// [`cost`] measures. A run would have to be measured at under half its
/// cost to be missed.
pub fn costliest(names: &[&str], limit: f64, mut run: impl FnMut(usize)) -> Costliest {
    /// The processor time of runs between two references.
    const EVERY: f64 = 0.05;
    let watch = Watch::new("the first input");
    let mut timed: Vec<Timed> = Vec::with_capacity(names.len());
    let mut before = reference_secs();
    let mut reference = before;
    let (mut since, mut settled) = (0.0, 0);
    for (i, name) in names.iter().enumerate() {
        watch.at(name);
        let run = cpu_of(|| run(i));
        timed.push(Timed {
            run,
            before,
            after: before,
        });
        since += run;
        if since > EVERY || i + 1 == names.len() {
            let after = reference_secs();
            timed[settled..].iter_mut().for_each(|t| t.after = after);
            settled = timed.len();
            (before, since) = (after, 0.0);
            reference = reference.min(after);
        }
    }
    let by_cost = |a: &(f64, usize), b: &(f64, usize)| a.0.total_cmp(&b.0);
    let mut once = timed
        .iter()
        .enumerate()
        .map(|(i, t)| (t.least(), i))
        .max_by(by_cost)
        .expect("there are inputs");
    let mut first: Vec<(f64, usize)> = timed
        .iter()
        .enumerate()
        .map(|(i, t)| (t.most(), i))
        .collect();
    first.sort_by(|a, b| by_cost(b, a));
    let near = first.iter().filter(|(secs, _)| *secs > limit / 2.0).count();
    let careful = near.max(1);
    let mut costliest = (0.0, first[0].1);
    for &(_, i) in &first[..careful] {
        let c = cost(&watch, names[i], || run(i));
        if c.secs > costliest.0 {
            costliest = (c.secs, i);
        }
        if c.once > once.0 {
            once = (c.once, i);
        }
    }
    Costliest {
        input: costliest.1,
        cost: Cost {
            secs: costliest.0,
            once: once.0,
        },
        once: once.1,
        first,
        careful,
        reference,
    }
}

/// Whether an input is over its limit: `c.secs` over `limit`, or `c.once`
/// over [`ONCE`] times it, here and again in most of [`FRESH`] fresh
/// processes that run the whole test. A core that changes its speed can
/// make a figure too high once, but not in most of them, and work done once
/// a process, or on every so many calls, comes back in each. An input right
/// at its limit can go either way.
pub fn over(c: Cost, limit: f64, test: &str) -> bool {
    let over = c.secs >= limit || c.once >= limit * ONCE;
    if !over || std::env::var_os(FRESH_VAR).is_some() {
        return over;
    }
    eprintln!(
        "    {:.1} of {:.1} ms, and {:.1} of {:.1} ms in one run: again in fresh processes",
        c.secs * 1e3,
        limit * 1e3,
        c.once * 1e3,
        limit * ONCE * 1e3
    );
    let again = (0..FRESH)
        .filter(|_| {
            !Command::new(std::env::current_exe().expect("this test's program"))
                .args([test, "--exact", "--nocapture"])
                .env(FRESH_VAR, "1")
                .status()
                .expect("this test's program runs")
                .success()
        })
        .count();
    eprintln!("    over again in {again} of {FRESH}");
    again > FRESH / 2
}

/// How many times as much processor time `large` takes as `small`: the
/// median of [`ROUNDS`] rounds. Each round runs `small` 16 times for each
/// `large`, one right after the other, so for work that grows with its
/// input the two take as long as each other and are each other's
/// reference. Short ones are repeated until each takes about 2 ms.
pub fn growth(small: impl Fn(), large: impl Fn()) -> f64 {
    let times = |n: u32, f: &dyn Fn()| cpu_of(|| (0..n).for_each(|_| f())) / f64::from(n);
    let mut reps = 1;
    while times(16 * reps, &small) * f64::from(16 * reps) < 2e-3 {
        reps *= 2;
    }
    median([(); ROUNDS].map(|()| times(reps, &large) / times(16 * reps, &small)))
}

/// Ends the process if what it was last told of has used more than
/// [`HANG`].
pub struct Watch(Sender<String>);

impl Watch {
    pub fn new(what: &str) -> Self {
        let (tell, told) = channel::<String>();
        let mut now = what.to_string();
        let mut start = cpu_secs();
        std::thread::spawn(move || {
            loop {
                match told.recv_timeout(Duration::from_secs(1)) {
                    Ok(next) => (now, start) = (next, cpu_secs()),
                    Err(RecvTimeoutError::Disconnected) => return,
                    Err(RecvTimeoutError::Timeout) if cpu_secs() - start < HANG => {}
                    Err(RecvTimeoutError::Timeout) => {
                        // Straight to stderr: the test's captured output
                        // is lost when the process ends here.
                        let _ = writeln!(
                            std::io::stderr(),
                            "{now}: still running after {HANG} s of processor time: a hang"
                        );
                        std::process::exit(101);
                    }
                }
            }
        });
        Watch(tell)
    }

    /// The next run, by its input's name.
    pub fn at(&self, what: &str) {
        let _ = self.0.send(what.to_string());
    }
}
