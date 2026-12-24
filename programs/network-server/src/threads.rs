// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Makes the threads. Each has a share of the entry's core, slots of its own
//! and a stack whose every page is there before it runs.

use aspis_call::limits::Timing;
use aspis_driver::worker::{Said, core_of};
use aspis_driver::{Calls, Process, limit};
use aspis_interfaces::aspis::manager::v1::errors::Error;
use aspis_network_server::serving::{CORE, Share};
use aspis_rt::exit::exit;
use aspis_rt::handoff::Handoff;
use aspis_rt::id;
use aspis_rt::interfaces::thread::v1 as thread;
use aspis_rt::slots::{CSlot, Slots};
use aspis_rt::thread::{Builder, Tls};
use aspis_session::manager::Configure;
use aspis_session::{Caller, Rt, Space};
use idl_rt::kernel::Slot;

pub const PAGE: u64 = 4096;

/// The process's exit code if a thread can't start.
const NOT_STARTED: u64 = 3;

/// A thread to make.
pub struct Kind {
    /// What a panic calls it.
    pub what: &'static str,
    pub stack: u64,
    pub slots: u64,
    pub share: Share,
    pub entry: extern "C" fn(u64) -> !,
}

/// What a thread starts with: what every one has, and its own.
pub struct Given<T> {
    slots: Slots,
    timing: Timing,
    own: T,
}

/// Where it finds that.
pub type Place<T> = Handoff<Given<T>>;

pub struct Threads {
    /// The entry's core on this machine, once the first thread has a share.
    core: Option<u16>,
    pub started: u64,
}

/// So many milliseconds, in counts.
pub fn counts(p: &Process<'_, '_>, ms: u64) -> u64 {
    p.caller.timing.counts(ms * 1_000_000)
}

impl Threads {
    pub fn new() -> Threads {
        Threads {
            core: None,
            started: 0,
        }
    }

    /// Gives a context its share.
    fn share(&mut self, p: &Process<'_, '_>, context: CSlot, share: Share) {
        let on = |core| Configure {
            core,
            budget: share.budget_us.into(),
            period: share.period_us.into(),
            extra_refills: 0,
            badge: 0,
        };
        let ask = |core| match p.manager().configure(&context, on(core), limit()) {
            Ok(()) => Said::Given,
            Err(e) => match e.app() {
                Some(Error::InvalidArgument(_)) => Said::Invalid,
                Some(Error::OverShare(_)) => Said::TooMuch,
                _ => panic!("no share {share:?}: {e:?}"),
            },
        };
        match self.core {
            Some(core) => assert_eq!(ask(core), Said::Given, "the share {share:?}"),
            None => match core_of(CORE, ask) {
                Some(core) => self.core = Some(core),
                None => panic!("no share {share:?} on core {CORE}"),
            },
        }
    }

    /// Makes a thread, gives it `own` through `place`, and lets it run with
    /// this argument. `bell` is bound to it.
    pub fn start<T>(
        &mut self,
        p: &mut Process<'_, '_>,
        kind: &Kind,
        argument: u64,
        bell: Option<CSlot>,
        place: &Place<T>,
        own: T,
    ) {
        let what = kind.what;
        let block = &p.start.block;
        let builder = Builder::new(block.self_, 0)
            .stack(kind.stack)
            .resident()
            .priority(kind.share.priority, kind.share.priority)
            .tls(Tls::of(&block.main_thread));
        let pages = match builder.span() {
            Ok(n) => n.div_ceil(PAGE),
            Err(e) => panic!("the addresses of the thread {what}: {e:?}"),
        };
        let area = p.addresses(pages);
        let (pool, space) = (&mut *p.start.untyped, p.caller.space);
        let made = space.with(|s| builder.make_in(area, pool, s, kind.entry, argument));
        let made = match made {
            Ok(m) => m,
            Err(e) => panic!("can't make the thread {what}: {e:?}"),
        };
        let Some(context) = p.start.slot(made.sc.address()) else {
            panic!("the context of the thread {what} is in no slot");
        };
        self.share(p, context, kind.share);
        #[cfg(feature = "test-identity")]
        crate::measure::made(self.started, context, made.stack, kind.stack);
        if let Some(bell) = bell
            && let Err(e) = thread::Calls::bind_eventcount(&made.thread, Slot(bell.address))
        {
            panic!("the thread {what} takes no eventcount: {e:?}");
        }
        let Some(slots) = space.with(|s| s.split_off(kind.slots)) else {
            panic!("no {} slots, of {}", kind.slots, space.available());
        };
        let given = Given {
            slots,
            timing: p.caller.timing,
            own,
        };
        assert!(place.put(given).is_ok(), "a second thread {what}");
        if let Err(e) = made.bind_and_resume() {
            panic!("can't start the thread {what}: {e:?}");
        }
        self.started += 1;
    }
}

/// A new thread's first step: it takes what was left for it at `place`, and
/// does `work`.
pub fn begin<T>(place: &Place<T>, work: impl FnOnce(&Calls<'_>, T)) -> ! {
    let (Some(given), Some(kernel)) = (place.take(), Rt::new()) else {
        exit(NOT_STARTED);
    };
    let Given {
        mut slots,
        timing,
        own,
    } = given;
    let space = Space::new(&mut slots);
    let caller = Caller {
        kernel,
        space: &space,
        prefix: id::request_prefix,
        timing,
    };
    work(&caller, own);
    panic!("a thread has ended");
}
