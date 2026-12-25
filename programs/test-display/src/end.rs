// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The last client. It fills the screen with [`TEST_COLOR`], and then does
//! what the variable `with` says, which the kernel's argument
//! `root.end.with=` sets (ADR 0073, rule 10):
//!
//! - `pass`: ends, and the boot is complete;
//! - `panic`: has the kernel panic while the driver copies. The report is
//!   then on the whole screen (ADR 0042, rule 6);
//! - `retire`: retires the framebuffer, as a hardware driver does before it
//!   changes what is scanned out (ADR 0080, rule 6), finds that the driver
//!   has no output any more, and then has the kernel panic, which draws
//!   nothing.
//!
//! What the screen shows after a panic, `cargo xtask boot-test` looks at,
//! from outside.

use core::sync::atomic::{AtomicU64, Ordering};

use aspis_driver::{Process, now_ms, say, sleep_ms, stay};
use aspis_rt::interfaces::boot_framebuffer::v1 as boot_framebuffer;
use aspis_rt::kernel::BootFramebuffer;
use aspis_rt::testing::panic_kernel;
use aspis_session::Binder;
use boot_framebuffer::types::State;
use idl_rt::kernel::Slot;

use crate::display::{Display, Why};
use crate::screen::{Canvas, Glass, TEST_COLOR, pixel};
use crate::thread::{self, Share};

/// How long the first thread has presented when the kernel panics, and the
/// most that it goes on: the other thread must get its turn.
const AFTER_MS: u64 = 100;
const MOST_MS: u64 = 30_000;
/// One row of so many is looked at a second time.
const LATE: usize = 16;

/// The second thread's.
const SHARE: Share = Share {
    core: 2,
    budget_us: 1_000,
    period_us: 40_000,
};

/// 1 once the first thread presents.
static PRESENTS: AtomicU64 = AtomicU64::new(0);

extern "C" fn panics(_: u64) -> ! {
    assert!(thread::comes(&PRESENTS, 1, MOST_MS), "nobody presents");
    sleep_ms(AFTER_MS);
    panic_kernel();
    stay()
}

/// Takes the output from the driver.
fn retire(p: &Process<'_, '_>) {
    let object = BootFramebuffer::from(Slot(p.named("boot_framebuffer").address));
    if let Err(e) = boot_framebuffer::Calls::retire(&object) {
        panic!("retire: {e:?}");
    }
    match boot_framebuffer::Calls::state(&object) {
        Ok(State::RETIRED) => {}
        other => panic!("after a retire: {other:?}"),
    }
}

pub fn run(p: &mut Process<'_, '_>) -> u64 {
    let glass = Glass::open(p);
    let size = glass.size;
    let mut binder = Binder::new(p.caller, p.named("display"));
    let mut display = Display::open(&mut binder);
    assert_eq!(display.claim(), Ok(None));
    let color = pixel(size.format, TEST_COLOR);
    let canvas = Canvas::make(p, size);
    canvas.draw(size.height, |_, _| color);
    let buffer = canvas.import(&mut display, &canvas.memory);
    let mut present = || display.present(buffer, &[size.whole()]);
    if let Err(e) = present() {
        panic!("the last frame: {e:?}");
    }
    glass.shows("the last frame", 1, |_, _| color);
    // The client before this one lost its last frame during the copy. Nothing
    // of it comes later. What came would be a band of rows.
    sleep_ms(AFTER_MS);
    glass.shows("a while after", LATE, |_, _| color);
    match p.text("with") {
        "pass" => {}
        "panic" => {
            say!(p, "panics while the driver copies");
            thread::start(p, SHARE, panics);
            let until = now_ms() + MOST_MS;
            PRESENTS.store(1, Ordering::Release);
            while now_ms() < until {
                if let Err(e) = present() {
                    panic!("a frame before the panic: {e:?}");
                }
            }
            panic!("the kernel didn't panic");
        }
        "retire" => {
            retire(p);
            assert_eq!(present(), Err(Why::OutputGone));
            assert_eq!(display.claim(), Err(Why::OutputGone));
            // The claim is gone too, and nobody gets another.
            let after = display.present(buffer, &[]);
            assert_eq!(after, Err(Why::NotClaimed));
            glass.shows("the retired screen", 1, |_, _| color);
            say!(
                p,
                "the framebuffer is retired, and the driver has no output"
            );
            panic_kernel();
            panic!("the kernel didn't panic");
        }
        other => panic!("doesn't know how to end with {other}"),
    }
    assert!(display.close());
    say!(p, "display: passed");
    0
}
