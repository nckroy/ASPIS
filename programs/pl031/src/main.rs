// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The driver of Arm's PL031 real-time clock (ADR 0088). Every 10 s it hands
//! the time service one reading (`aspis.time.control`, `submit`), and it
//! serves nobody. How a reading is taken is `aspis_time::pl031`'s.
//!
//! It judges nothing. What kind of clock it is follows from its grant, and
//! whether anybody trusts that clock is the service's to know. It writes no
//! register, so a restart costs nothing.
//!
//! **When the service goes,** the next call fails. The driver then binds
//! again, for as long as it takes: after 200 ms, and after twice as long each
//! time, up to 5 s. Only a reading that the service took makes the wait short
//! again, so no error makes this a hot loop.
//!
//! **When there is no clock to read,** since the device is another part or
//! stands still, the driver says so once, reports that it failed, and stays.
//! At its start it waits for the clock's next second, so it never says that
//! it is ready then. A clock that stops later is noticed at the next reading,
//! which isn't handed in.

#![no_std]
#![no_main]
#![forbid(unsafe_code)]

use aspis_driver::{Process, limit, say, sleep_ms, stay, with};
use aspis_interfaces::aspis::{manager::v1::types::Status, time::control::v1 as control};
use aspis_rt::start::Start;
use aspis_rt::time;
use aspis_rt::window::Mmio;
use aspis_session::{Binder, Rt, Session, Until, Want};
use aspis_time::pl031::{self, FIRST_WAIT, LONGEST_WAIT, NotAClock, Pl031, READ_EVERY, Reading};
use idl_rt::channel::CallOptions;
use idl_rt::error::RpcError;
use idl_rt::view::Str;

/// The registers take a page.
const REGISTER_BITS: u8 = 12;
/// The group of the interface that a clock has.
const GROUP: &str = "source";
/// The time limit of a submission, in nanoseconds. The service takes no
/// reading that is over 10 s old.
const SUBMIT: u64 = 5_000_000_000;
const MS: u64 = 1_000_000;

/// The clock's registers, with the node's count beside them.
struct Clock(Mmio);

impl pl031::Device for Clock {
    fn read(&mut self, offset: usize) -> u32 {
        self.0.read32(offset as u64)
    }

    fn count(&mut self) -> u64 {
        // The read before this is done, and the one after hasn't begun.
        self.0.settle();
        let count = match time::now() {
            Ok(count) => count,
            Err(e) => panic!("no clock: {e:?}"),
        };
        self.0.settle();
        count
    }
}

/// What became of one reading.
enum Handed {
    Taken,
    /// It is dropped, and the next one is taken in its turn.
    Dropped,
    /// The grant doesn't say that this is a clock.
    NotAClock,
    /// The session is of no more use.
    Gone,
}

fn submit(client: &mut control::Client<Session<'_, Rt>>, reading: &Reading) -> Handed {
    use control::errors::Error;
    let until = match time::Deadline::after(SUBMIT) {
        Ok(d) => Until::At(d.counts()),
        Err(e) => panic!("no clock: {e:?}"),
    };
    let opts = CallOptions::new(until.deadline());
    match client.submit(&opts, reading.request()) {
        Ok(_) => Handed::Taken,
        Err(e) => match (e.app(), e.rpc()) {
            (Some(Error::NotAClock(_)), _) => Handed::NotAClock,
            (Some(_), _) | (_, Some(RpcError::DeadlinePassed(_))) => Handed::Dropped,
            _ => Handed::Gone,
        },
    }
}

/// At least so many nanoseconds, in whole milliseconds.
fn sleep(nanos: u64) {
    sleep_ms(nanos.div_ceil(MS));
}

/// There is no clock to read, or none any more.
fn no_clock(p: &Process<'_, '_>, why: NotAClock) -> ! {
    say!(p, "no clock to read: {why:x?}");
    failed(p)
}

/// Reports that the driver can't do its work, and does nothing more.
fn failed(p: &Process<'_, '_>) -> ! {
    if let Err(e) = p.manager().report(Status::FAILED, 0, None, limit()) {
        say!(p, "the root server wasn't told: {e:?}");
    }
    stay()
}

/// Hands in readings until the session is of no more use. Whether the
/// service took one.
fn serve(
    p: &Process<'_, '_>,
    clock: &mut Pl031<Clock>,
    client: &mut control::Client<Session<'_, Rt>>,
) -> bool {
    let (mut taken, mut dropped) = (false, false);
    loop {
        let handed = match clock.read(&p.caller.timing, sleep) {
            Ok(Some(reading)) => submit(client, &reading),
            Ok(None) => Handed::Dropped,
            Err(why) => no_clock(p, why),
        };
        match handed {
            Handed::Taken => {
                if !taken {
                    say!(p, "the time service takes the clock's readings");
                }
                taken = true;
            }
            Handed::Dropped => {
                if !dropped {
                    say!(p, "a reading was too slow, and is dropped");
                }
                dropped = true;
            }
            Handed::NotAClock => {
                say!(p, "the grant doesn't say that this is a clock");
                failed(p);
            }
            Handed::Gone => return taken,
        }
        sleep(READ_EVERY);
    }
}

fn run(p: &mut Process<'_, '_>) -> u64 {
    let registers = Clock(p.registers("mmio0", REGISTER_BITS));
    let mut clock = match Pl031::new(registers, sleep) {
        Ok(clock) => clock,
        Err(why) => no_clock(p, why),
    };
    p.ready();
    say!(
        p,
        "ready: a PL031, read every {} s",
        READ_EVERY / MS / 1_000
    );

    let mut binder = Binder::new(p.caller, p.named(GROUP));
    let groups = [Str::Borrowed(GROUP)];
    let want = Want {
        groups: Some(&groups),
        ..Want::all(&control::META, p.name)
    };
    let mut wait = FIRST_WAIT;
    loop {
        // A bind that fails is tried again as a session that ended is.
        let session = binder.bind(&want, limit()).ok();
        if let Some(channel) = session {
            let mut client = control::Client { channel };
            if serve(p, &mut clock, &mut client) {
                say!(p, "the time service is gone");
                wait = FIRST_WAIT;
            }
        }
        sleep(wait);
        wait = (wait * 2).min(LONGEST_WAIT);
    }
}

fn main(start: &mut Start<'_>) -> u64 {
    with(start, "pl031", run)
}

aspis_rt::entry!(main);
