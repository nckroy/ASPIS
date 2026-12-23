// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The driver of a virtio random number generator (ADR 0075, rule 6). It is
//! a source of the entropy service, and serves nobody (ADR 0076, rules 3 to
//! 5; `aspis.entropy.source`).
//!
//! It has the device fill one buffer after the other for as long as the
//! service wants more, hands in what came, exactly as it came, and clears
//! both copies. When the service wants no more, it waits until it does again.
//! How often it submits, and how long it waits, is the loop that every source
//! has (`aspis_entropy::Feeder`). It judges nothing, and says nothing of the
//! quality: the service tests the samples, and knows from the grant what kind
//! of source this is.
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
use aspis_driver::virtio::Virtio;
use aspis_driver::{Device as _, Process, limit, opts, say, sleep_ms, stay, with};
use aspis_entropy::{Answer, Feeder, Next};
use aspis_interfaces::aspis::entropy::source::v1 as source;
use aspis_rt::slots::CSlot;
use aspis_rt::start::Start;
use aspis_rt::time;
use aspis_session::kernel::WaitError;
use aspis_session::{Binder, Kernel, Rt, Session, Until, Want};
use idl_rt::channel::{CallOptions, WithCaps};
use idl_rt::error::RpcError;
use idl_rt::view::{Bytes, Unknown};
use zeroize::Zeroize;

use source::errors::Error;
use source::methods::{demand, submit};

const _: () = assert!(OCTETS == source::consts::MAX_SAMPLES as usize);

/// How often the driver looks for a service that is gone, and how often at
/// most: for 30 s, and then it ends.
const RETRY_MS: u64 = 200;
const RETRIES: u32 = 150;

/// The time limit of a submission. The service keeps its answer for a second
/// longer, for a call that is sent again.
const SUBMIT_MS: u64 = 2_000;

/// The entropy service: the session, its demand, and that demand's count
/// before the last round.
struct Service<'c> {
    client: source::Client<Session<'c, Rt>>,
    /// The slot of the eventcount that the service advances.
    wanted: CSlot,
    seen: u64,
}

/// The service is gone.
struct Gone;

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
        Some(Service {
            client,
            wanted,
            seen: 0,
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

    /// Reads the demand's count. A round begins with it.
    fn look(&mut self, kernel: &Rt) -> Result<(), Gone> {
        self.seen = kernel.count(self.wanted).ok_or(Gone)?;
        Ok(())
    }

    /// Waits until the service begins to want entropy after the last
    /// [`look`](Service::look), and for no longer than this.
    fn wait(&self, kernel: &Rt, at_most_ms: Option<u32>) -> Result<(), Gone> {
        let deadline = at_most_ms.map(|ms| until(ms.into()));
        match kernel.wait_count(self.wanted, self.seen + 1, deadline) {
            Ok(_) | Err(WaitError::TimedOut) => Ok(()),
            Err(_) => Err(Gone),
        }
    }

    fn submit(&mut self, samples: &[u8]) -> Result<Answer, Gone> {
        let request = submit::Request {
            samples: Bytes::Borrowed(samples),
            unknown_: Unknown::default(),
        };
        let opts = CallOptions::new(Until::At(until(SUBMIT_MS)).deadline());
        match self.client.submit(&opts, request) {
            Ok(r) => Ok(Answer::Taken { more: r.more }),
            Err(e) => match (e.app(), e.rpc()) {
                (Some(Error::NotWanted(_)), _) => Ok(Answer::NotWanted),
                (Some(Error::Stopped(_)), _) => Ok(Answer::Stopped),
                // Whether the service took them isn't known. They are
                // dropped, and never handed in again.
                (_, Some(RpcError::DeadlinePassed(_) | RpcError::Indeterminate(_))) => {
                    Ok(Answer::Lost)
                }
                _ => Err(Gone),
            },
        }
    }
}

/// The clock's count, `ms` milliseconds from now.
fn until(ms: u64) -> u64 {
    match time::Deadline::after(ms.saturating_mul(1_000_000)) {
        Ok(d) => d.counts(),
        Err(e) => panic!("no clock: {e:?}"),
    }
}

/// The device, and what the driver says of it.
struct Source<'c> {
    rng: Rng<Virtio<'c, 1>>,
    feeder: Feeder,
    samples: [u8; OCTETS],
    given: u64,
}

impl Source<'_> {
    /// Submits for as long as the service wants more, and for one round at
    /// most. Then it waits. False once the service has stopped this source.
    fn round(&mut self, p: &Process<'_, '_>, service: &mut Service<'_>) -> Result<bool, Gone> {
        service.look(&p.caller.kernel)?;
        self.feeder.begin();
        loop {
            let n = self.rng.read_or_end(&mut self.samples);
            let answer = service.submit(self.samples.get(..n).unwrap_or(&[]));
            self.samples.zeroize();
            self.count(p);
            match self.feeder.answered(answer?) {
                Next::Submit => {}
                Next::Wait { at_most_ms } => {
                    return service.wait(&p.caller.kernel, at_most_ms).map(|()| true);
                }
                Next::Stop => return Ok(false),
            }
        }
    }

    /// Logs how often it gave samples, at most 64 times in a run.
    fn count(&mut self, p: &Process<'_, '_>) {
        self.given += 1;
        if self.given.is_power_of_two() {
            let (given, interrupts) = (self.given, self.rng.interrupts());
            say!(
                p,
                "gave samples {given} times, with {interrupts} interrupts"
            );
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
    let mut source = Source {
        rng,
        feeder: Feeder::default(),
        samples: [0; OCTETS],
        given: 0,
    };
    loop {
        match source.round(p, &mut service) {
            Ok(true) => {}
            Ok(false) => {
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
