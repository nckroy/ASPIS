// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The watchdog's client. It arms the watchdog for 2 s, waits for the first
//! stage to run out, pets it, and disarms it. Then it arms it again and waits
//! for the driver to be started again: the new run must find the watchdog
//! armed. QEMU runs with `-action watchdog=none`, so a slow machine that
//! misses the second stage isn't reset. What the test says is then wrong,
//! and fails it.

use aspis_driver::{Process, limit, now_ms, opts, say, sleep_ms, stay};
use aspis_interfaces::aspis::watchdog::v1 as watchdog;
use aspis_session::{Binder, NotBound, Rt, Session, Want};
use idl_rt::error::{CallError, RpcError};
use idl_rt::view::Unknown;

use watchdog::errors::Error;
use watchdog::methods::{arm, disarm, pet, start_from, state};
use watchdog::types::Origin;

const TIMEOUT_MS: u32 = 2_000;
/// Longer than the driver can take to be started again.
const LONG_MS: u32 = 120_000;
/// How often it looks, and how long it waits for what must come.
const EVERY_MS: u64 = 50;
const WAIT_MS: u64 = 60_000;

/// The driver, through the grant.
pub struct Watchdog<'c>(watchdog::Client<Session<'c, Rt>>);

impl<'c> Watchdog<'c> {
    pub fn bind<'b>(b: &'b mut Binder<'c, Rt>) -> Result<Watchdog<'c>, NotBound<'b>> {
        // Its grant names the groups, so the bind does too.
        let groups = ["read".into(), "control".into()];
        let want = Want {
            groups: Some(&groups),
            ..Want::all(&watchdog::META, "t-watchdog")
        };
        let channel = b.bind(&want, limit())?;
        Ok(Watchdog(watchdog::Client { channel }))
    }

    pub fn arm(&mut self, timeout_ms: u32) -> Result<u32, CallError<'_, Error<'_>>> {
        let unknown_ = Unknown::default();
        let req = arm::Request {
            timeout_ms,
            unknown_,
        };
        Ok(self.0.arm(&opts(), req)?.actual_ms)
    }

    pub fn pet(&mut self) -> Result<(), CallError<'_, Error<'_>>> {
        let unknown_ = Unknown::default();
        self.0.pet(&opts(), pet::Request { unknown_ }).map(drop)
    }

    fn disarm(&mut self) {
        let unknown_ = Unknown::default();
        if let Err(e) = self.0.disarm(&opts(), disarm::Request { unknown_ }) {
            panic!("disarm: {e:?}");
        }
    }

    fn start_from(&mut self, origin: Origin) -> Result<(), CallError<'_, Error<'_>>> {
        let unknown_ = Unknown::default();
        let req = start_from::Request { origin, unknown_ };
        self.0.start_from(&opts(), req).map(drop)
    }

    /// Whether it is armed, and whether it has warned.
    pub fn state(&mut self) -> Result<(bool, bool), CallError<'_, Error<'_>>> {
        let unknown_ = Unknown::default();
        let s = self.0.state(&opts(), state::Request { unknown_ })?;
        Ok((s.armed, s.warned))
    }

    fn is(&mut self, armed: bool, warned: bool) {
        match self.state() {
            Ok(s) => assert_eq!(s, (armed, warned), "armed, and warned"),
            Err(e) => panic!("state: {e:?}"),
        }
    }
}

/// Runs `f` every [`EVERY_MS`] until it gives something.
fn until<T>(what: &str, mut f: impl FnMut() -> Option<T>) -> T {
    let start = now_ms();
    loop {
        if let Some(t) = f() {
            return t;
        }
        assert!(now_ms() - start < WAIT_MS, "waited in vain for {what}");
        sleep_ms(EVERY_MS);
    }
}

pub fn run(p: &mut Process<'_, '_>) -> u64 {
    p.ready();
    let mut b = Binder::new(p.caller, p.named("watchdog"));
    let mut w = match Watchdog::bind(&mut b) {
        Ok(w) => w,
        Err(e) => panic!("bind: {e:?}"),
    };
    w.is(false, false);
    match w.pet() {
        Err(e) if matches!(e.app(), Some(Error::NotArmed(_))) => {}
        r => panic!("a pet of one that isn't armed: {r:?}"),
    }
    match w.arm(0) {
        Err(e) if matches!(e.app(), Some(Error::OutOfRange(_))) => {}
        r => panic!("an arm for no time: {r:?}"),
    }

    let before = now_ms();
    match w.arm(TIMEOUT_MS) {
        Ok(ms) => assert_eq!(ms, TIMEOUT_MS),
        Err(e) => panic!("arm: {e:?}"),
    }
    let after = now_ms();
    until("the warning", || match w.state() {
        Ok((true, warned)) => warned.then_some(()),
        s => panic!("while it is armed: {s:?}"),
    });
    let warned = now_ms();
    // No earlier than the timeout: the device counts at the same rate as the
    // clock. How much later is the machine's.
    let least = warned - before;
    assert!(least >= u64::from(TIMEOUT_MS), "it warned after {least} ms");
    if let Err(e) = w.pet() {
        panic!("pet: {e:?}");
    }
    w.is(true, false);
    w.disarm();
    w.is(false, false);
    // Only the Raspberry Pi 4's driver knows how.
    match w.start_from(Origin::COMPUTER) {
        Err(e) if matches!(e.app(), Some(Error::Unsupported(_))) => {}
        r => panic!("a start from a computer: {r:?}"),
    }
    say!(
        p,
        "it warned {} ms after it was armed, and was petted and disarmed",
        warned - after
    );

    if let Err(e) = w.arm(LONG_MS) {
        panic!("arm again: {e:?}");
    }
    say!(p, "the watchdog is armed, and its driver may end");
    until("the session's end", || match w.state() {
        Ok(s) => {
            assert_eq!(s, (true, false), "before the driver ends");
            None
        }
        // A call that the old run took, or one that waits for the new one,
        // says something else. The next one tells.
        Err(e) => matches!(e.rpc(), Some(RpcError::SessionEnded(_))).then_some(()),
    });
    // The grant works once the root server has minted it again.
    let mut w = until("a new session", || Watchdog::bind(&mut b).ok());
    w.is(true, false);
    w.disarm();
    w.is(false, false);
    say!(p, "the new run found it armed, and disarmed it");
    stay()
}
