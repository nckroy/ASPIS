// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The driver of a virtio keyboard, mouse or tablet (ADR 0075, rule 6; ADR
//! 0100; C86). It hands in what happened there to the server of
//! `aspis.input.source`, and serves nobody. One run has one device.
//!
//! What it does is `aspis_driver::input`'s, which the host tests. Here are
//! the session with the server and the lines of the log.
//!
//! **What was typed may be a passphrase.** This program logs fixed words only,
//! its entry is `never_debug`, and each message that events were in is
//! overwritten once its call is over, and so is the stack that the call used.
//!
//! **It is ready before it has a server:** the server may start later, or
//! anew. Until then the driver throws away what is typed.

#![no_std]
#![no_main]
#![forbid(unsafe_code)]

use aspis_crypto::stack;
use aspis_driver::input::{CALL_MS, Input, Lights, News, No, Reason, SHAPE, Server};
use aspis_driver::pci::Function;
use aspis_driver::virtio::Virtio;
use aspis_driver::{Log, Process, stay, with};
use aspis_interfaces::aspis::input::source::v1 as source;
use aspis_log::fixed;
use aspis_rt::start::Start;
use aspis_rt::time;
use aspis_session::{Binder, Rt, Session, Until, Want};
use idl_rt::channel::CallOptions;
use idl_rt::error::{CallError, RpcError};
use idl_rt::view::{Seq, Unknown};

use source::errors::Error;
use source::methods::{describe, lost, submit};
use source::types::Event;

/// How much of the stack is overwritten after a call: the encoder, the session
/// and the decoder leave copies of a message there. `wiped` can't tell that it
/// clears too little, but the boot test `input-memory` finds what is left. The
/// thread's stack has 256 KiB.
const WIPED: usize = 48 << 10;

/// The server, and the session with it.
struct Link<'c> {
    binder: Binder<'c, Rt>,
    client: Option<source::Client<Session<'c, Rt>>>,
    /// What the session says of whose it is.
    label: &'static str,
    log: Log,
}

/// The time limit of a call that begins now.
fn until() -> Until {
    match time::Deadline::after(CALL_MS * 1_000_000) {
        Ok(d) => Until::At(d.counts()),
        Err(e) => panic!("no clock: {e:?}"),
    }
}

/// Why the call failed.
fn no(e: &CallError<'_, Error<'_>>) -> No {
    match (e.app(), e.rpc()) {
        (Some(Error::TooFast(why)), _) => No::TooFast(why.retry_after_ms),
        (Some(Error::BadDevice(_) | Error::TooManyDevices(_)), _) => No::Unfit,
        (_, Some(RpcError::DeadlinePassed(_) | RpcError::Indeterminate(_))) => No::Late,
        _ => No::Over,
    }
}

impl<'c> Link<'c> {
    /// Makes a call, and overwrites its messages.
    fn call(
        &mut self,
        f: impl FnOnce(&mut source::Client<Session<'c, Rt>>, &CallOptions) -> Result<Lights, No>,
    ) -> Result<Lights, No> {
        let client = self.client.as_mut().ok_or(No::Over)?;
        let options = CallOptions::new(until().deadline());
        let r = stack::wiped::<WIPED, _>(|| f(client, &options));
        client.channel.clear_messages();
        r
    }
}

impl Server for Link<'_> {
    fn count(&self) -> u64 {
        match time::now() {
            Ok(count) => count,
            Err(e) => panic!("no clock: {e:?}"),
        }
    }

    fn connect(&mut self) -> bool {
        // The old session ends first: a grant has room for few.
        self.client = None;
        let want = Want::all(&source::META, self.label);
        let bound = self.binder.bind(&want, until()).ok();
        self.client = bound.map(|mut channel| {
            // The driver has its own rule for when it calls again, and serves
            // the device meanwhile.
            channel.set_auto_retries(0);
            source::Client { channel }
        });
        self.client.is_some()
    }

    fn describe(&mut self, what: &describe::Request<'_>) -> Result<Lights, No> {
        let what = what.clone();
        self.call(|client, opts| {
            let r = client.describe(opts, what);
            r.map(|r| r.lights).map_err(|e| no(&e))
        })
    }

    fn submit(&mut self, sequence: u64, at: u64, events: &[Event]) -> Result<Lights, No> {
        let request = submit::Request {
            sequence,
            at,
            events: Seq::Slice(events),
            unknown_: Unknown::default(),
        };
        self.call(|client, opts| {
            let r = client.submit(opts, request);
            r.map(|r| r.lights).map_err(|e| no(&e))
        })
    }

    fn lost(&mut self, sequence: u64, reason: Reason) -> Result<Lights, No> {
        let request = lost::Request {
            sequence,
            reason,
            unknown_: Unknown::default(),
        };
        self.call(|client, opts| {
            let r = client.lost(opts, request);
            r.map(|r| r.lights).map_err(|e| no(&e))
        })
    }

    fn tell(&mut self, news: News) {
        match news {
            News::Taken => fixed!(self.log, INFO, "the input server has the device"),
            News::Gone => fixed!(self.log, WARNING, "the input server is gone"),
            News::Refused => fixed!(self.log, WARNING, "the input server refused the device"),
            News::NoMore => fixed!(self.log, WARNING, "no more lines about the input server"),
        }
    }
}

fn run(p: &mut Process<'_, '_>) -> u64 {
    let function = Function::bind(p, "pci");
    let link = Link {
        binder: Binder::new(p.caller, p.named("source")),
        client: None,
        label: p.name,
        log: p.log(),
    };
    let device = Virtio::open(p, function, SHAPE, None);
    let mut input = match Input::start(device, link) {
        Ok(input) => input,
        Err(why) if why.is_final() => {
            p.ready();
            fixed!(p.log(), WARNING, "ready: no device for this driver");
            stay();
        }
        Err(why) => panic!("{why}"),
    };
    p.ready();
    let what = input.what();
    match (what.keyboard, what.pointer) {
        (true, false) => fixed!(p.log(), INFO, "ready: a keyboard"),
        (false, true) => fixed!(p.log(), INFO, "ready: a pointer"),
        _ => fixed!(p.log(), INFO, "ready: a keyboard with a pointer"),
    }
    let why = input.run();
    // The panic's words are fixed too, and nothing typed is left.
    drop(input);
    panic!("{why}");
}

fn main(start: &mut Start<'_>) -> u64 {
    with(start, "virtio-input", run)
}

aspis_rt::entry!(main);
