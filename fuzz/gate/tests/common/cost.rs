// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What a run costs, as the same figure on a fast machine and on a slow
//! one, for `bounds.rs` and `linear.rs`.
//!
//! - **Processor time, not the clock on the wall.** A thread's own time
//!   ([`cpu_secs`]) leaves out what other programs take of its core.
//! - **Against a reference.** Processor time still follows the core's
//!   clock and kind: one input took from 156 ms to over 1 s of it on one
//!   laptop. So [`cost`] times fixed work ([`reference`]) on the same
//!   thread right before and right after each run, and takes the ratio,
//!   which a slow core leaves nearly alone. It gives the ratio in seconds
//!   of the laptop that the timeouts were set on, at its full clock
//!   ([`REFERENCE_SECS`]).
//! - **A fixed number of rounds, and their median.** A clock that changes
//!   within a round makes its ratio too high or too low, so neither the
//!   least nor the first below the limit is taken.
//! - **A hang** never gives a figure, so [`Watch`] ends the process after
//!   [`HANG`] on the clock.

use std::{
    hint::black_box,
    io::Write as _,
    sync::mpsc::{RecvTimeoutError, Sender, channel},
    time::Duration,
};

use fuzz_gate::Target;

/// What [`reference`] takes on the laptop (an M5 Max) at its full clock,
/// in seconds. The seeds' times in "The harness" and in the logs of quiet
/// hours, each divided by the seed's ratio to the reference, give 5.2 to
/// 7 ms. A new toolchain can change the reference's code: if every cost
/// that `bounds.rs` prints moves by one factor, measure this again.
const REFERENCE_SECS: f64 = 6.25e-3;

/// The share of its timeout that a seed may take in the fuzz build on the
/// laptop. CI's runners replay the same seeds 2 to 3 times as slowly, so
/// a seed at this limit still ends within the timeout there.
pub const SEED: f64 = 1.0 / 3.0;

/// The same for the longest inputs that `linear.rs` builds, which no
/// runner replays.
pub const LONGEST: f64 = 1.0 / 2.0;

/// The rounds [`cost`] and [`growth`] take the median of.
const ROUNDS: usize = 5;

/// How long the runs of one input may take on the clock before they count
/// as a hang. The limits on the cost are what bounds an input, so this is
/// far over what a slow and busy machine needs.
const HANG: Duration = Duration::from_secs(600);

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

/// The processor time this thread has used, in seconds. The standard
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
    /// `CLOCK_THREAD_CPUTIME_ID`.
    const THREAD: i32 = if cfg!(target_os = "macos") { 16 } else { 3 };
    let mut t = Timespec { secs: 0, nanos: 0 };
    // SAFETY: `t` is a `struct timespec` that the call may write, and it
    // keeps no pointer to it.
    let r = unsafe { clock_gettime(THREAD, &mut t) };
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
/// a stack and copies short slices to the heap. A plain loop of arithmetic
/// follows the parsers' time less closely from one kind of core to
/// another. It calls nothing of ASPIS's, so no change to a parser moves
/// it.
fn reference() {
    let mut x = 88_172_645_463_325_252u64;
    let text: Vec<u8> = (0..1 << 16)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            (x >> 32) as u8
        })
        .collect();
    for _ in 0..12 {
        let mut stack: Vec<(usize, u8)> = Vec::new();
        let mut kept: Vec<Vec<u8>> = Vec::new();
        for (i, &b) in black_box(&text).iter().enumerate() {
            match b & 7 {
                0..=2 => stack.push((i, b)),
                3 | 4 => {
                    if let Some((at, c)) = stack.pop()
                        && c > b
                    {
                        kept.push(text[at..(at + 24).min(i)].to_vec());
                    }
                }
                5 => stack.iter().rev().take(4).for_each(|s| {
                    black_box(s);
                }),
                _ => {
                    black_box(
                        kept.last()
                            .map(|k| k.iter().map(|&v| u32::from(v)).sum::<u32>()),
                    );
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

/// The middle one of [`ROUNDS`] figures.
fn median(mut round: impl FnMut() -> f64) -> f64 {
    let mut all: Vec<f64> = (0..ROUNDS).map(|_| round()).collect();
    all.sort_by(f64::total_cmp);
    all[ROUNDS / 2]
}

/// What one run of `f` costs, in seconds of the laptop: the median of
/// [`ROUNDS`] rounds, each a run between two of the reference.
pub fn cost(mut f: impl FnMut()) -> f64 {
    median(|| {
        let before = reference_secs();
        let run = cpu_of(&mut f);
        let after = reference_secs();
        run / ((before + after) / 2.0) * REFERENCE_SECS
    })
}

/// The costliest of a set of inputs, by [`costliest`].
pub struct Costliest {
    /// Its number, and what it costs.
    pub input: usize,
    pub secs: f64,
    /// Every input's first figure and number, the slowest first.
    pub first: Vec<(f64, usize)>,
    /// How many inputs were measured with care.
    pub careful: usize,
    /// The fastest reference around the first runs.
    pub reference: f64,
}

/// Finds the costliest of `names`' inputs, each run by `run` with its
/// number. [`cost`] on every input would take minutes, so each runs once
/// first, against the faster of a reference before them all and one after.
/// Other load only makes that figure higher, and a core has to become
/// twice as fast between the two references to halve it. So the inputs
/// whose first figure is over half of `limit`, and the slowest whatever
/// it took, are the ones [`cost`] measures.
pub fn costliest(names: &[&str], limit: f64, mut run: impl FnMut(usize)) -> Costliest {
    let watch = Watch::new("the first input");
    let before = reference_secs();
    let mut first: Vec<(f64, usize)> = names
        .iter()
        .enumerate()
        .map(|(i, name)| {
            watch.at(name);
            (cpu_of(|| run(i)), i)
        })
        .collect();
    let reference = before.min(reference_secs());
    for (secs, _) in &mut first {
        *secs *= REFERENCE_SECS / reference;
    }
    first.sort_by(|a, b| b.0.total_cmp(&a.0));
    let near = first.iter().filter(|(secs, _)| *secs > limit / 2.0).count();
    let careful = near.max(1);
    let (secs, input) = first[..careful]
        .iter()
        .map(|&(_, i)| {
            watch.at(names[i]);
            (cost(|| run(i)), i)
        })
        .max_by(|a, b| a.0.total_cmp(&b.0))
        .expect("there are inputs");
    Costliest {
        input,
        secs,
        first,
        careful,
        reference,
    }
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
    median(|| times(reps, &large) / times(16 * reps, &small))
}

/// Ends the process if the input it was last told of is still running
/// after [`HANG`].
pub struct Watch(Sender<String>);

impl Watch {
    pub fn new(what: &str) -> Self {
        let (tell, told) = channel::<String>();
        let mut now = what.to_string();
        std::thread::spawn(move || {
            loop {
                match told.recv_timeout(HANG) {
                    Ok(next) => now = next,
                    Err(RecvTimeoutError::Disconnected) => return,
                    Err(RecvTimeoutError::Timeout) => {
                        // Straight to stderr: the test's captured output
                        // is lost when the process ends here.
                        let _ = writeln!(
                            std::io::stderr(),
                            "{now}: still running after {} s: a hang",
                            HANG.as_secs()
                        );
                        std::process::exit(101);
                    }
                }
            }
        });
        Watch(tell)
    }

    /// The next input, by name.
    pub fn at(&self, what: &str) {
        let _ = self.0.send(what.to_string());
    }
}
