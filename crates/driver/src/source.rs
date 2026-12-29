// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-FileCopyrightText: 2026 Timothy Middelkoop
// SPDX-License-Identifier: MPL-2.0

//! The driver of a random number generator, as a source of the entropy
//! service (ADR 0076, rules 3 to 5; `aspis.entropy.source`). It serves nobody.
//!
//! It has the device fill one buffer after the other for as long as the
//! service wants more, hands in what came, exactly as it came, and clears
//! its copy. When the service wants no more, it waits until it does again.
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

use aspis_entropy::{Answer, Feeder, Next};
use aspis_interfaces::aspis::entropy::source::v1 as source;
use aspis_rt::slots::CSlot;
use aspis_rt::time;
use aspis_session::kernel::WaitError;
use aspis_session::{Binder, Kernel, Rt, Session, Until, Want};
use idl_rt::channel::{CallOptions, WithCaps};
use idl_rt::error::RpcError;
use idl_rt::view::{Bytes, Unknown};
use zeroize::Zeroize;

use source::errors::Error;
use source::methods::{demand, submit};

use crate::{Process, limit, opts, sleep_ms, stay};

/// The octets of one submission, at most.
pub const OCTETS: usize = source::consts::MAX_SAMPLES as usize;

/// How often the driver looks for a service that is gone, and how often at
/// most: for 30 s, and then it ends.
const RETRY_MS: u64 = 200;
const RETRIES: u32 = 150;

/// The time limit of a submission. The service keeps its answer for a second
/// longer, for a call that is sent again.
const SUBMIT_MS: u64 = 2_000;

/// A random number generator.
pub trait Generator {
    /// Fills the start of `out`, and gives how many octets came. One that
    /// can't go on ends the driver.
    fn read_or_end(&mut self, out: &mut [u8; OCTETS]) -> usize;

    /// Logs that it gave samples so many times: at most 64 times in a run.
    fn gave(&self, p: &Process<'_, '_>, times: u64);
}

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
        crate::say!(p, "the entropy service is gone");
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

/// A source with its service.
pub struct Source<'c> {
    binder: Binder<'c, Rt>,
    service: Service<'c>,
    feeder: Feeder,
    samples: [u8; OCTETS],
    given: u64,
}

impl<'c> Source<'c> {
    /// Binds to the entropy service, by the grant that CAPS names `source`.
    /// Without one for 30 s, it ends the driver.
    pub fn find(p: &Process<'c, '_>) -> Self {
        let mut binder = Binder::new(p.caller, p.named("source"));
        let service = Service::find(p, &mut binder);
        Source {
            binder,
            service,
            feeder: Feeder::default(),
            samples: [0; OCTETS],
            given: 0,
        }
    }

    /// Hands in what the device gives, for as long as the driver runs.
    pub fn feed(mut self, p: &Process<'c, '_>, device: &mut impl Generator) -> ! {
        loop {
            match self.round(p, device) {
                Ok(true) => {}
                Ok(false) => {
                    crate::say!(p, "the entropy service takes no more from this device");
                    stay();
                }
                Err(Gone) => self.service = self.service.again(p, &mut self.binder),
            }
        }
    }

    /// Submits for as long as the service wants more, and for one round at
    /// most. Then it waits. False once the service has stopped this source.
    fn round(&mut self, p: &Process<'_, '_>, device: &mut impl Generator) -> Result<bool, Gone> {
        self.service.look(&p.caller.kernel)?;
        self.feeder.begin();
        loop {
            let n = device.read_or_end(&mut self.samples);
            let answer = self.service.submit(self.samples.get(..n).unwrap_or(&[]));
            self.samples.zeroize();
            self.given += 1;
            if self.given.is_power_of_two() {
                device.gave(p, self.given);
            }
            match self.feeder.answered(answer?) {
                Next::Submit => {}
                Next::Wait { at_most_ms } => {
                    let waited = self.service.wait(&p.caller.kernel, at_most_ms);
                    return waited.map(|()| true);
                }
                Next::Stop => return Ok(false),
            }
        }
    }
}
