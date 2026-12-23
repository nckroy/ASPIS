// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The driver of a virtio random number generator (ADR 0075, rule 6). It is
//! a source of the entropy service, and serves nobody (ADR 0076, rules 3 to
//! 5; `aspis.entropy.source`).
//!
//! It waits until the service wants entropy, has the device fill one buffer,
//! hands in what came, exactly as it came, and clears both copies. It judges
//! nothing, and says nothing of the quality: the service tests the samples,
//! and knows from the grant what kind of source this is.
//!
//! **When the service goes,** the wait or the call fails. The driver then
//! binds again until the new service answers, and leaves its device as it
//! is.
//!
//! **When the service answers `stopped`,** this source has failed its tests
//! for good. The driver submits no more in this boot, and stays.

#![no_std]
#![no_main]
#![forbid(unsafe_code)]

use aspis_driver::pci::Function;
use aspis_driver::rng::{OCTETS, Rng};
use aspis_driver::{Device as _, Process, limit, opts, say, sleep_ms, stay, with};
use aspis_interfaces::aspis::entropy::source::v1 as source;
use aspis_rt::interfaces::eventcount::v1 as eventcount;
use aspis_rt::kernel::Eventcount;
use aspis_rt::slots::CSlot;
use aspis_rt::start::Start;
use aspis_session::{Binder, Rt, Session, Want};
use idl_rt::channel::WithCaps;
use idl_rt::kernel::Slot;
use idl_rt::view::{Bytes, Unknown};
use zeroize::Zeroize;

use source::errors::Error;
use source::methods::{demand, submit};

const _: () = assert!(OCTETS == source::consts::MAX_SAMPLES as usize);

/// How often the driver looks for a service that is gone, and how often at
/// most: for 30 s, and then it ends.
const RETRY_MS: u64 = 200;
const RETRIES: u32 = 150;

/// The entropy service: the session, its demand, and how much of that the
/// driver has seen.
struct Service<'c> {
    client: source::Client<Session<'c, Rt>>,
    /// The slot of the eventcount that the service advances.
    wanted: CSlot,
    seen: u64,
}

/// The service is gone.
struct Gone;

/// What the service said to a submission.
enum Said {
    /// It took the samples, or didn't want them.
    Heard,
    /// It takes no more from this source in this boot.
    Stopped,
}

impl<'c> Service<'c> {
    /// `None` when there is none now.
    fn bind(p: &Process<'c, '_>, binder: &mut Binder<'c, Rt>) -> Option<Service<'c>> {
        let want = Want::all(&source::META, p.name);
        let channel = binder.bind(&want, limit()).ok()?;
        let mut client = source::Client { channel };
        let unknown_ = Unknown::default();
        let WithCaps { reply, mut caps } =
            client.demand(&opts(), demand::Request { unknown_ }).ok()?;
        let wanted = caps.take(reply.wanted)?;
        // A demand from before the bind is still a demand.
        let seen = 0;
        Some(Service {
            client,
            wanted,
            seen,
        })
    }

    /// In place of one that is gone, binds to the next, for as long as
    /// [`RETRIES`] allows.
    fn again(self, p: &Process<'c, '_>, binder: &mut Binder<'c, Rt>) -> Service<'c> {
        say!(p, "the entropy service is gone");
        p.caller.space.discard(&p.caller.kernel, self.wanted);
        drop(self.client);
        Service::find(p, binder)
    }

    fn find(p: &Process<'c, '_>, binder: &mut Binder<'c, Rt>) -> Service<'c> {
        for _ in 0..RETRIES {
            if let Some(s) = Service::bind(p, binder) {
                return s;
            }
            sleep_ms(RETRY_MS);
        }
        panic!("no entropy service");
    }

    /// Waits until the service wants entropy, for as long as it takes.
    fn wait(&mut self) -> Result<(), Gone> {
        let wanted = Eventcount::from(Slot(self.wanted.address));
        let r = eventcount::Calls::wait(&wanted, self.seen + 1, None);
        self.seen = r.map_err(|_| Gone)?;
        Ok(())
    }

    fn submit(&mut self, samples: &[u8]) -> Result<Said, Gone> {
        let request = submit::Request {
            samples: Bytes::Borrowed(samples),
            unknown_: Unknown::default(),
        };
        match self.client.submit(&opts(), request) {
            Ok(_) => Ok(Said::Heard),
            Err(e) => match e.app() {
                // An earlier demand was met meanwhile. The samples are gone.
                Some(Error::NotWanted(_)) => Ok(Said::Heard),
                Some(Error::Stopped(_)) => Ok(Said::Stopped),
                _ => Err(Gone),
            },
        }
    }
}

fn run(p: &mut Process<'_, '_>) -> u64 {
    let mut function = Function::bind(p, "pci");
    let requester = function.info().requester;
    let mut rng = Rng::open(p, function);
    rng.start_or_end();
    let mut binder = Binder::new(p.caller, p.named("source"));
    let mut service = Service::find(p, &mut binder);
    p.ready();
    say!(
        p,
        "ready: the device {requester:#06x} is {}",
        if rng.device.translated() {
            "behind an IOMMU"
        } else {
            "not behind an IOMMU"
        }
    );
    let mut samples = [0; OCTETS];
    let mut given = 0u64;
    loop {
        if service.wait().is_err() {
            service = service.again(p, &mut binder);
            continue;
        }
        let n = rng.read_or_end(&mut samples);
        let sent = service.submit(samples.get(..n).unwrap_or(&[]));
        samples.zeroize();
        given += 1;
        // At most 64 such lines in a run.
        if given.is_power_of_two() {
            let interrupts = rng.interrupts();
            say!(
                p,
                "gave samples {given} times, with {interrupts} interrupts"
            );
        }
        match sent {
            Ok(Said::Heard) => {}
            Ok(Said::Stopped) => {
                say!(p, "the entropy service takes no more from this device");
                stay();
            }
            Err(Gone) => service = service.again(p, &mut binder),
        }
    }
}

fn main(start: &mut Start<'_>) -> u64 {
    with(start, "virtio-rng", run)
}

aspis_rt::entry!(main);
