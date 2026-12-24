// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What a test build does that `BEHAVIOR` in its environment asks for, with a
//! key that everybody knows. Without that variable it is the service, with a
//! real key. The entries that say so are in
//! `tools/boot-manifest/src/test_entries.rs`, and the runs in
//! `xtask/src/boot_test.rs`.

use aspis_rt::interfaces::log_ring::v1::{Calls as _, types::Level};
use aspis_rt::kernel::LogRing;
use aspis_rt::start::Start;
use idl_rt::kernel::Slot;
use std::time::{Duration, Instant};

use crate::{COUNTED, ends, entropy, limits, server, times};

/// What one piece of a question may take in `times`, and the validation of one
/// template.
const PIECE: Duration = Duration::from_secs(20);
const TEXT: Duration = Duration::from_secs(120);

/// In every program that can have the key that everybody knows.
/// `check-production` refuses an image that holds it.
static MARKER: [u8; 19] = *b"ASPIS-PDP-FIXED-KEY";

pub fn main(start: &mut Start<'_>) -> u64 {
    core::hint::black_box(&MARKER);
    let Some(behavior) = variable(start.environment(), b"BEHAVIOR") else {
        return entropy::run(start, server::run);
    };
    // Before anything else has made a map.
    if behavior == b"early-map" {
        ends::early_map();
    }
    let ring = LogRing::from(Slot(start.cap("log").expect("no log")));
    let say = |line: &str| log(&ring, line);
    aspis_std_glue::set_hash_key([1, 2]).expect("the first key");
    match behavior {
        b"trial" => trial(&say),
        b"std" => ends::std(start, &say),
        b"panic" => ends::panic(),
        b"exit" => ends::exit(),
        b"abort" => ends::abort(),
        b"full-heap" => ends::full_heap(),
        b"deep-stack" => ends::deep_stack(),
        b"limits" => limits::run(&say),
        b"times" => times(&say),
        other => panic!("no behavior {:?}", str::from_utf8(other)),
    }
    0
}

/// The value of `name` in the environment, whose entries are `NAME=value`,
/// each with an octet 0 behind it.
pub fn variable(environment: &'static [u8], name: &[u8]) -> Option<&'static [u8]> {
    let mut each = environment.split(|&octet| octet == 0);
    each.find_map(|entry| entry.strip_prefix(name)?.strip_prefix(b"="))
}

/// How long the slowest questions take. It has the keys that sign their trees.
fn times(say: &dyn Fn(&str)) {
    core::hint::black_box(&aspis_test_tree::MARKER);
    times::run(&times::Meter {
        say,
        start: || COUNTED.inner().start(),
        most: || COUNTED.inner().most(),
        piece: PIECE,
        text: TEXT,
    });
    say("within every bound");
}

fn trial(say: &dyn Fn(&str)) {
    let began = Instant::now();
    for line in aspis_pdp::trial().unwrap_or_else(|e| panic!("the trial: {e}")) {
        say(&line);
    }
    let all = began.elapsed().as_micros();
    measure(say, all);
}

/// Says how long it took and how much of the heap, for information. The
/// other threads of the machine are in these times, so that of one
/// decision is the shortest of many, each of them after all that a
/// decision needs was made once.
fn measure(say: &dyn Fn(&str), all: u128) {
    const TIMES: u32 = 50;
    let most = COUNTED.inner().most();
    let engine = aspis_pdp::Engine::fixed().expect("the fixed policies");
    let shortest = (0..TIMES).map(|_| {
        let began = Instant::now();
        assert!(engine.decide("ada", "read", "plans").permit);
        began.elapsed()
    });
    let shortest = shortest.min().unwrap_or_default().as_micros();
    say(&format!(
        "all of it took {all} us; one decision {shortest} us, the shortest of {TIMES}"
    ));
    say(&format!("at most {most} octets of the heap in use"));
}

/// The ring takes few lines at once from one writer, so this waits when
/// it is refused, for a second at most.
fn log(ring: &LogRing, line: &str) {
    let line = format!("pdp: {line}");
    for _ in 0..50 {
        if ring.write(Level::INFO, &line).is_ok() {
            return;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    panic!("the log takes nothing");
}
