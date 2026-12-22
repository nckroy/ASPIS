// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The device manager's client, in the PCIe driver's place: it makes that
//! driver's report (`aspis_devices::report`), of functions that no machine
//! has. After the first function it goes no further until the device manager
//! has been started again. The report must then start anew, and go through
//! whole.
//!
//! It disturbs no driver: the functions match no role, and it never says that
//! its run is new.

use aspis_devices::Bus;
use aspis_devices::report::{CallError, Found, Manager, report};
use aspis_driver::{Process, limit, now_ms, opts, say, sleep_ms, stay};
use aspis_interfaces::aspis::devices::v1 as devices;
use aspis_session::{Binder, Rt, Session, Want};
use idl_rt::view::Unknown;

use devices::methods::{bridge, function, scanned};

/// The vendor 0xffff is nobody's.
const VENDOR: u16 = 0xffff;
const FUNCTIONS: u8 = 3;

/// How often it looks whether the device manager is gone, and how often at
/// most.
const EVERY_MS: u64 = 250;
const LOOKS: u32 = 240;

type Client<'c> = devices::Client<Session<'c, Rt>>;

struct Devices<'c, 'p, 's> {
    p: &'c Process<'p, 's>,
    binder: Binder<'c, Rt>,
    client: Option<Client<'c>>,
    /// Functions that a device manager took, of all reports.
    taken: u32,
}

/// What a report makes of a call's error.
fn of(e: &idl_rt::error::CallError<'_, devices::errors::Error<'_>>) -> CallError {
    match e.app() {
        Some(_) => CallError::Refused,
        None => CallError::Gone,
    }
}

impl<'c> Devices<'c, '_, '_> {
    fn client(&mut self) -> Result<&mut Client<'c>, CallError> {
        self.client.as_mut().ok_or(CallError::Gone)
    }

    fn give(&mut self, requester: u32, f: &Found) -> Result<Option<u32>, CallError> {
        let function = devices::types::Function {
            requester,
            vendor: f.vendor,
            device: f.device,
            subsystem_vendor: f.subsystem_vendor,
            subsystem: f.subsystem,
            class: f.class,
            revision: f.revision,
            unknown_: Unknown::default(),
        };
        let unknown_ = Unknown::default();
        let req = function::Request { function, unknown_ };
        let r = self.client()?.function(&opts(), req);
        r.map(|r| r.role).map_err(|e| of(&e))
    }
}

impl Manager for Devices<'_, '_, '_> {
    fn bind(&mut self) -> Result<(), CallError> {
        // The old one goes first.
        self.client = None;
        let want = Want::all(&devices::META, "t-report");
        let channel = self.binder.bind(&want, limit());
        let channel = channel.map_err(|_| CallError::Gone)?;
        self.client = Some(devices::Client { channel });
        Ok(())
    }

    fn bridge(&mut self) -> Result<Bus, CallError> {
        let unknown_ = Unknown::default();
        let r = self.client()?.bridge(&opts(), bridge::Request { unknown_ });
        let b = r.map_err(|e| of(&e))?;
        Ok(Bus {
            first_requester: b.first_requester,
            bus: b.bus,
            window_cpu: b.window_cpu,
            window_bus: b.window_bus,
            window_size: b.window_size,
        })
    }

    fn function(&mut self, requester: u32, found: &Found) -> Result<Option<u32>, CallError> {
        let role = self.give(requester, found)?;
        self.taken += 1;
        if self.taken > 1 {
            return Ok(role);
        }
        say!(self.p, "stops after the first function");
        // The same one again is answered as before, so it changes nothing.
        for _ in 0..LOOKS {
            sleep_ms(EVERY_MS);
            self.give(requester, found)?;
        }
        panic!("the device manager was never started again");
    }

    fn scanned(&mut self, first: bool) -> Result<(), CallError> {
        let unknown_ = Unknown::default();
        let req = scanned::Request { first, unknown_ };
        let r = self.client()?.scanned(&opts(), req);
        r.map(drop).map_err(|e| of(&e))
    }

    fn now_ms(&mut self) -> u64 {
        now_ms()
    }

    fn sleep_ms(&mut self, ms: u64) {
        sleep_ms(ms);
    }
}

pub fn run(p: &mut Process<'_, '_>) -> u64 {
    p.ready();
    let p = &*p;
    let mut manager = Devices {
        p,
        binder: Binder::new(p.caller, p.named("devices")),
        client: None,
        taken: 0,
    };
    let mut found = [Found::default(); FUNCTIONS as usize];
    for (n, f) in (0..).zip(&mut found) {
        *f = Found {
            // Device n, function 0.
            place: n << 3,
            vendor: VENDOR,
            device: u16::from(n),
            ..Found::default()
        };
    }
    let a = match report(&mut manager, &found, false) {
        Ok(a) => a,
        Err(e) => panic!("the report: {e:?}"),
    };
    assert!(a.tries > 1, "the report wasn't repeated");
    assert_eq!(a.roles.iter().flatten().count(), 0, "a role was given");
    // One before the device manager's end, and every one after it.
    assert_eq!(manager.taken, 1 + u32::from(FUNCTIONS), "functions taken");
    say!(p, "the repeated report went through whole");
    stay()
}
