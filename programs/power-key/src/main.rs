// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The power key's driver (ADR 0075): it logs each press, and tells the root
//! server of it, which shuts the node down (ADR 0081, rule 3).
//!
//! The key is on a pin of a PL061, a controller of general-purpose I/O
//! pins, which is the driver's alone: `mmio0` is its registers, and `irq0`
//! its interrupt. `power` is its session of `aspis.root`, with the group
//! `power_key` alone.
//!
//! **It tells each press once, and decides nothing.** The root server knows
//! which press begins a shutdown, and which one turns the power off at once.
//! That one gets no answer. A press whose call fails isn't told again: the
//! person at the key sees that nothing happens, and presses it again.
//!
//! **No edge is lost while a call is out.** The interrupt was acknowledged
//! before the call, so the next edge advances the eventcount, and the
//! controller keeps the edge until [`Key::look`] forgets it. So the driver's
//! next wait returns at once. An edge that came like that counts as a bounce
//! all the same, if the driver hadn't seen the key let go before the call: it
//! can't tell when the edge came. The root server's thread for the power is
//! above every entry, so an answer takes milliseconds, and nobody lets go of a
//! key and presses it again in that time.

#![no_std]
#![no_main]
#![forbid(unsafe_code)]

use aspis_devices::tree::POWER_PIN;
use aspis_driver::irq::Irq;
use aspis_driver::pl061::{Key, LET_GO_MS};
use aspis_driver::{Process, now_ms, say, sleep_ms, with};
use aspis_interfaces::aspis::root::v1::{self as root, methods::pressed, types::Press};
use aspis_rt::start::Start;
use aspis_rt::time::{self, Deadline};
use aspis_session::{Rt, Session, Until};
use idl_rt::channel::CallOptions;
use idl_rt::view::Unknown;

/// The controller's registers take a page.
const REGISTER_BITS: u8 = 12;
/// How long the driver waits at its start to see the key up, in
/// milliseconds. Somebody may be holding it.
const UP_WITHIN_MS: u64 = 1_000;
/// How long the root server has to answer a press.
const ANSWER_NS: u64 = 5_000_000_000;

/// Tells the root server that the key was pressed when the clock's count was
/// `at`, and logs what came of it. The press that turns the power off at once
/// has no answer, and this doesn't return then.
fn tell(p: &Process<'_, '_>, power: &mut root::Client<Session<'_, Rt>>, at: u64) {
    let until = match Deadline::after(ANSWER_NS) {
        Ok(d) => Until::At(d.counts()),
        Err(e) => panic!("no clock: {e:?}"),
    };
    let unknown_ = Unknown::default();
    let opts = CallOptions::new(until.deadline());
    match power.pressed(&opts, pressed::Request { at, unknown_ }) {
        Ok(r) => match r.result {
            Press::BEGUN => say!(p, "the node shuts down, and its power goes off"),
            Press::SAME => say!(p, "that is the same press as the one before"),
            Press::NOTED => say!(p, "a shutdown runs already: one more press turns it off"),
            Press(other) => say!(p, "the root server answers the press with {other}"),
        },
        Err(e) => say!(p, "the root server doesn't take the press: {e:?}"),
    }
}

fn run(p: &mut Process<'_, '_>) -> u64 {
    let registers = p.registers("mmio0", REGISTER_BITS);
    let mut irq = Irq::named(p, "irq0");
    let mut key = Key::new(registers, POWER_PIN, now_ms);
    // From "ready" on a press counts, unless the key is held.
    let until = now_ms() + UP_WITHIN_MS;
    while !key.is_up() && now_ms() < until {
        sleep_ms(LET_GO_MS);
        key.look(now_ms);
    }
    let channel: Session<'_, Rt> = Session::borrowed(p.caller, p.named("power"), root::MINOR);
    let mut power = root::Client { channel };
    p.ready();
    say!(p, "ready: the key is on the pin {POWER_PIN}");
    loop {
        let came = match key.look_in(now_ms()) {
            Some(ms) => irq.wait_for(ms),
            None => {
                irq.wait();
                true
            }
        };
        // When the key was pressed, as near as the driver can tell. The root
        // server tells a second press from the first by it, so it isn't the
        // time of the call.
        let at = match time::now() {
            Ok(n) => n,
            Err(e) => panic!("no clock: {e:?}"),
        };
        let pressed = key.look(now_ms);
        if came {
            irq.done();
        }
        if pressed {
            say!(p, "the power key was pressed");
            tell(p, &mut power, at);
        }
    }
}

fn main(start: &mut Start<'_>) -> u64 {
    with(start, "power-key", run)
}

aspis_rt::entry!(main);
