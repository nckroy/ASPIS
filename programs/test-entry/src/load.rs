// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The entropy service under load (C21): eight entries that all ask it at
//! once, 200 times each, on 5 ms in 100 ms of their own.
//!
//! The service serves on its caller's time. A budget that ends in a request
//! cuts it, and the service's guardian has to lend the server a context of
//! its own to finish it: a rescue. So does a deadline that passes there.
//!
//! `LOAD` says which one an entry is:
//!
//! - `usual` asks for octets of mixed lengths, and now and then for a child's
//!   seed. Each request is answered within [`LATE_US`].
//! - `keys` does the same, and asks for octets for a long-lived key too. That
//!   may be refused for want of physical entropy, and at once.
//! - `hasty` gives each request about as little time as cuts it in the
//!   service. It counts what became of them. The others get their answers
//!   within [`LATE_US`] all the same.
//! - `first` is as `usual`, and the last to start. While all others wait, it
//!   takes the time of 32 requests alone, and of some more that are only told.
//!   Then it says that the machine was restored, so there is no output until
//!   the next full reseed. The end of that pause is what all eight wait for,
//!   and they begin with it.
//!
//! What they say at the end is judged together by `xtask/src/boot_test.rs`,
//! with the count of rescues that the service says when the node shuts down.
//! Each says the first octets of every answer that it got ([`Tags`]), so that
//! an answer which two of them got is found.

use core::fmt;

use aspis_session::{Kernel, Until};
use idl_rt::error::Outcome;

use crate::randomness::{Client, No, Waits};
use crate::{Process, sleep_ms, stay, until_ms};

/// The requests of each entry.
const REQUESTS: u32 = 200;
/// The longest that a request may take, in microseconds, with all that comes
/// before it in the service, and however often it is cut and sent again.
const LATE_US: u64 = 2_000_000;
/// The requests that `first` makes alone, and the rest after each: a whole
/// period, so that none of them finds a budget that is partly used.
const ALONE: usize = 32;
/// The same of short requests, and of those for a key. Nothing judges their
/// times.
const FEW: usize = 8;
const PERIOD_MS: u64 = 100;
/// How long the others may take to start, and the pause to end.
const START_MS: u64 = 150_000;

/// How many octets each request asks for, one after the other.
const LENGTHS: [usize; 7] = [32, 512, 8, 256, 64, 400, 16];
const LONGEST: usize = 512;
const SEED: usize = 48;
/// Of eight requests, the one for a child's seed, and that for a key.
const CHILD: u32 = 3;
const KEY: u32 = 6;

fn us(p: &Process<'_, '_>, counts: u64) -> u64 {
    counts.saturating_mul(1_000_000) / p.caller.timing.hz
}

fn now_us(p: &Process<'_, '_>) -> u64 {
    us(p, p.caller.kernel.now())
}

/// The request number `n`, and the first eight octets of its answer. None if
/// there is no physical entropy for a key yet.
fn ask(c: &mut Client<'_>, n: u32, keys: bool) -> Option<u64> {
    let mut all = [0; LONGEST];
    let length = match n % 8 {
        CHILD => SEED,
        _ => LENGTHS[n as usize % LENGTHS.len()],
    };
    let out = &mut all[..length];
    let is_key = keys && n % 8 == KEY;
    let got = match n % 8 {
        CHILD => c.child(out).map(drop),
        _ if is_key => c.generate_pr(length as u32, out),
        _ => c.generate(length as u32, out),
    };
    match got {
        Ok(()) => all.first_chunk().map(|w| u64::from_le_bytes(*w)),
        Err(No::NotYet(Waits::PHYSICAL)) if is_key => None,
        Err(e) => panic!("the request {n}: {e:?}"),
    }
}

/// Takes the time of `N` requests for `length` octets, or for a key's, while
/// nobody else makes any, and gives them in counts, the shortest first. A
/// refusal, and the wait after it, isn't counted.
fn alone<const N: usize>(c: &mut Client<'_>, length: usize, keys: bool) -> [u64; N] {
    let mut out = [0; LONGEST];
    let out = &mut out[..length];
    let mut all = [0; N];
    for took in &mut all {
        sleep_ms(PERIOD_MS);
        c.until_answered(|c| {
            let from = c.kernel.now();
            let got = match keys {
                true => c.generate_pr(length as u32, out),
                false => c.generate(length as u32, out),
            };
            *took = c.kernel.now() - from;
            got
        });
    }
    all.sort_unstable();
    all
}

/// `all` are times in counts, the shortest first.
fn say_times(p: &Process<'_, '_>, what: &str, all: &[u64]) {
    let n = all.len();
    let [half, longest] = [n / 2, n - 1].map(|i| us(p, all[i]));
    say!(
        p,
        "alone, the longest of {n} {what} took {longest} us, and half of them {half} us"
    );
}

/// The first six octets of some answers, in hexadecimal. Of the 1,600 answers
/// of a boot, two that have nothing to do with each other are the same in these
/// once in 200 million boots.
struct Tags<'a>(&'a [u64]);

impl fmt::Display for Tags<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let tag = |w: &u64| w & 0xffff_ffff_ffff;
        self.0.iter().try_for_each(|w| write!(f, "{:012x}", tag(w)))
    }
}

/// How many of them go into one line, which holds 512 octets.
const IN_A_LINE: usize = 35;

/// Says what the answers were, before the line that says that all is done.
fn say_answers(p: &Process<'_, '_>, words: &[u64]) {
    for some in words.chunks(IN_A_LINE) {
        say!(p, "answers {}", Tags(some));
    }
}

/// Makes its requests, each of which must be answered in time, and no two of
/// them with the same octets.
fn usual(p: &Process<'_, '_>, c: &mut Client<'_>, keys: bool) {
    let mut words = [0; REQUESTS as usize];
    let (mut answered, mut longest) = (0, 0);
    let from = now_us(p);
    for n in 0..REQUESTS {
        let before = now_us(p);
        if let Some(word) = ask(c, n, keys) {
            words[answered] = word;
            answered += 1;
        }
        let took = now_us(p) - before;
        assert!(took <= LATE_US, "the request {n} took {took} us");
        longest = longest.max(took);
    }
    let to = now_us(p);
    let words = &mut words[..answered];
    words.sort_unstable();
    let twice = words.windows(2).any(|w| w[0] == w[1]);
    assert!(!twice, "the same octets twice");
    say_answers(p, words);
    say!(
        p,
        "{REQUESTS} requests, {} without an answer, the longest {longest} us, \
         from {from} to {to} on the clock",
        REQUESTS as usize - answered
    );
}

/// Makes requests whose time is over before they can be done. `takes` is how
/// long one takes at least while nobody else asks.
///
/// With the others there, most of a request's time goes by before the service
/// has it, and a deadline that passes then cuts nothing. How long that is
/// depends on the machine. So each request that never got there gives the next
/// one a quarter more time, and each that was answered a quarter less.
fn hasty(p: &Process<'_, '_>, c: &mut Client<'_>, takes: u64) {
    let mut words = [0; REQUESTS as usize];
    let (mut answered, mut before, mut within) = (0, 0, 0);
    let from = now_us(p);
    let mut gives = takes / 2;
    for _ in 0..REQUESTS {
        let by = p.caller.kernel.now() + gives;
        match c.generate_by(LONGEST as u32, by) {
            Ok(word) => {
                words[answered] = word;
                answered += 1;
                gives -= gives / 4;
            }
            Err(Outcome::Unreachable | Outcome::Refused) => {
                before += 1;
                gives = (gives + gives / 4).min(p.caller.timing.hz);
            }
            Err(Outcome::Indeterminate) => within += 1,
            Err(o) => panic!("a request with a short deadline: {o:?}"),
        }
    }
    let to = now_us(p);
    say_answers(p, &words[..answered]);
    say!(
        p,
        "{REQUESTS} requests, {within} cut in the service, {before} before it, \
         {answered} answered, from {from} to {to} on the clock"
    );
}

pub fn run(p: &mut Process<'_, '_>) -> ! {
    p.name = p.text("NAME");
    let load = p.text("LOAD");
    let mut c = Client::new(p);
    // One of each kind, so that none of the measured ones is the first.
    for n in [0, CHILD, KEY] {
        ask(&mut c, n, load == "keys");
    }
    let takes = match load {
        "hasty" => alone::<FEW>(&mut c, LONGEST, false)[0],
        _ => 0,
    };
    // `first` starts after this, so what follows can't come before it.
    let begins = c.points.reseeded;
    let seen = c.count(begins);
    p.ready();
    if load == "first" {
        let all = alone::<ALONE>(&mut c, LONGEST, false);
        say_times(p, "requests", &all);
        let all = alone::<FEW>(&mut c, LENGTHS[2], false);
        say_times(p, "short requests", &all);
        let all = alone::<FEW>(&mut c, LONGEST, true);
        say_times(p, "requests for a key", &all);
        let restore = p.named("restore");
        assert!(p.caller.kernel.advance(restore), "no restore");
    }
    let Until::At(by) = until_ms(START_MS) else {
        panic!("a limit without a count");
    };
    if let Err(e) = p.caller.kernel.wait_count(begins, seen + 1, Some(by)) {
        panic!("nobody began: {e:?}");
    }
    match load {
        "usual" | "first" => usual(p, &mut c, false),
        "keys" => usual(p, &mut c, true),
        "hasty" => hasty(p, &mut c, takes),
        _ => panic!("LOAD is {load}"),
    }
    stay()
}
