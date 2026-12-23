// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The policy decision point's program (C26a). With the feature `fixed-key`,
//! which a test build alone has, it runs the trial and logs its three
//! answers. Without it, it ends at once: its hash maps have no secret key
//! until the entropy service gives one.

#![no_main]
#![forbid(unsafe_code)]

use aspis_rt::start::Start;

#[cfg(all(feature = "fixed-key", not(aspis_test_build)))]
compile_error!("the fixed hash key is for test builds: `cargo xtask std-programs --test-build`");

#[cfg(not(feature = "fixed-key"))]
aspis_std_glue::entry!(main, heap = HEAP);
#[cfg(feature = "fixed-key")]
aspis_std_glue::entry!(main, heap = HEAP, counted = COUNTED);

/// Octets of the heap. No policies within the limits of `aspis-policy-load`
/// need more, with one request or one load: `policy-load/tests/worst.rs`.
const HEAP: usize = 24 << 20;

/// The status of a program that has no secret key for its hash maps.
#[cfg(not(feature = "fixed-key"))]
const NO_KEY: u64 = 3;

#[cfg(not(feature = "fixed-key"))]
fn main(_: &mut Start<'_>) -> u64 {
    NO_KEY
}

#[cfg(feature = "fixed-key")]
fn main(start: &mut Start<'_>) -> u64 {
    fixed::main(start)
}

#[cfg(feature = "fixed-key")]
mod fixed {
    use aspis_rt::interfaces::log_ring::v1::{Calls as _, types::Level};
    use aspis_rt::kernel::LogRing;
    use aspis_rt::start::Start;
    use idl_rt::kernel::Slot;
    use std::time::{Duration, Instant};

    /// In every program whose hash maps have the key that everybody knows.
    /// `check-production` refuses an image that holds it.
    static MARKER: [u8; 19] = *b"ASPIS-PDP-FIXED-KEY";

    pub fn main(start: &mut Start<'_>) -> u64 {
        core::hint::black_box(&MARKER);
        aspis_std_glue::set_hash_key([1, 2]).expect("the first key");
        let ring = LogRing::from(Slot(start.cap("log").expect("no log")));
        let began = Instant::now();
        for line in aspis_pdp::trial().unwrap_or_else(|e| panic!("the trial: {e}")) {
            log(&ring, &line);
        }
        let all = began.elapsed().as_micros();
        measure(&ring, all);
        0
    }

    /// Says how long it took and how much of the heap, for information. The
    /// other threads of the machine are in these times, so that of one
    /// decision is the shortest of many, each of them after all that a
    /// decision needs was made once.
    fn measure(ring: &LogRing, all: u128) {
        const TIMES: u32 = 50;
        let most = super::COUNTED.inner().most();
        let engine = aspis_pdp::Engine::fixed().expect("the fixed policies");
        let shortest = (0..TIMES).map(|_| {
            let began = Instant::now();
            assert!(engine.decide("ada", "read", "plans").permit);
            began.elapsed()
        });
        let shortest = shortest.min().unwrap_or_default().as_micros();
        log(
            ring,
            &format!(
                "all of it took {all} us; one decision {shortest} us, the shortest of {TIMES}"
            ),
        );
        log(ring, &format!("at most {most} octets of the heap in use"));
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
}
