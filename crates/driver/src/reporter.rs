// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The PCIe driver's session with the device manager: what the report of
//! `aspis_devices::report` is made through.

use aspis_devices::Bus;
use aspis_devices::report::{CallError, Found, Manager};
use aspis_interfaces::aspis::devices::v1 as devices;
use aspis_session::{Binder, Rt, Session, Want};
use idl_rt::view::Unknown;

use devices::methods::{bridge, function, scanned};

use crate::{Process, limit, now_ms, opts, sleep_ms};

type Client<'c> = devices::Client<Session<'c, Rt>>;

/// A client of `aspis.devices`, which can bind again.
pub struct Reporter<'c> {
    binder: Binder<'c, Rt>,
    client: Option<Client<'c>>,
    /// The process's name, for the device manager.
    label: &'static str,
}

/// What a report makes of a call's error.
fn of(e: &idl_rt::error::CallError<'_, devices::errors::Error<'_>>) -> CallError {
    match e.app() {
        Some(_) => CallError::Refused,
        None => CallError::Gone,
    }
}

impl<'c> Reporter<'c> {
    /// By the grant that CAPS names `name`.
    pub fn new(p: &Process<'c, '_>, name: &str) -> Reporter<'c> {
        Reporter {
            binder: Binder::new(p.caller, p.named(name)),
            client: None,
            label: p.name,
        }
    }

    fn client(&mut self) -> Result<&mut Client<'c>, CallError> {
        self.client.as_mut().ok_or(CallError::Gone)
    }
}

impl Manager for Reporter<'_> {
    fn bind(&mut self) -> Result<(), CallError> {
        // The old one goes first.
        self.client = None;
        let want = Want::all(&devices::META, self.label);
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

    fn function(&mut self, requester: u32, f: &Found) -> Result<Option<u32>, CallError> {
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
