// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The thread that answers. It never checks a file, and never waits for another
//! server: it takes what the other thread hands over, and hands over what somebody
//! asked for.

use alloc::boxed::Box;
use alloc::vec::Vec;

use aspis_boot::check::KEEP_MEMORY;
use aspis_call::MAX_INLINE;
use aspis_driver::Process;
use aspis_driver::process::{Log, now_ms};
use aspis_driver::server::{announced, offer_lifecycle};
use aspis_fonts::info::Name;
use aspis_fonts::library::{File, Job, News};
use aspis_fonts::service::{ENDPOINT, FontService, LIMITS, Outside, SERVED, Tables};
use aspis_fonts::{Catalog, shipped};
use aspis_rt::handoff::{self, Ring};
use aspis_rt::interfaces::memory::v1 as memory;
use aspis_rt::kernel::Memory;
use aspis_rt::slots::CSlot;
use aspis_rt::untyped::Object;
use aspis_rt::window::{Ro, Rw};
use aspis_session::{Kernel, Rt, Turn};
use idl_rt::cap::Rights;
use idl_rt::kernel::Slot;

use crate::checks::{self, SLOTS};
use crate::{ANSWERS_ARENA, HEAP, drive, store};

/// What the other thread has to say of a few files. It waits while there is no
/// room.
const ON_THEIR_WAY: usize = 8;
static NEWS: Ring<News, ON_THEIR_WAY> = Ring::new();

pub type Sender = handoff::Sender<'static, News, ON_THEIR_WAY>;

/// What it is to do: one task and one look at the font disk, at the most.
const ASKED: usize = 4;
static JOBS: Ring<Job, ASKED> = Ring::new();

pub type Receiver = handoff::Receiver<'static, Job, ASKED>;

struct Around {
    kernel: Rt,
    /// The eventcount that clients look at.
    changed: CSlot,
    jobs: handoff::Sender<'static, Job, ASKED>,
    /// The other thread's, for when there is a job.
    work: CSlot,
}

impl Outside for Around {
    fn changed(&mut self) {
        let advanced = self.kernel.advance(self.changed);
        assert!(advanced, "the kernel refused an eventcount");
    }

    fn now(&self) -> u64 {
        now_ms().saturating_mul(1_000_000)
    }

    fn ask(&mut self, job: Job) -> bool {
        self.jobs.send(job).is_ok() && self.kernel.advance(self.work)
    }
}

type Service = FontService<File, Around>;

fn name(text: &str) -> Name {
    match Name::new(text) {
        Some(name) => name,
        None => panic!("no name of a family: {text}"),
    }
}

/// The whole initial image, as pages.
fn image(p: &mut Process<'_, '_>) -> &'static [u8] {
    let object = Memory::from(Slot(p.named("image").address));
    let pages = match memory::Calls::info(&object) {
        Ok(info) => info.pages,
        Err(e) => panic!("the initial image: {e:?}"),
    };
    match Ro::map_in(p.addresses(pages), object, 0) {
        Ok(window) => window.keep(),
        Err((_, e)) => panic!("can't map the initial image: {e:?}"),
    }
}

/// The page that outlives the runs.
fn page(p: &mut Process<'_, '_>) -> Rw {
    let object = Memory::from(Slot(p.named(KEEP_MEMORY).address));
    match Rw::map_in(p.addresses(1), object, 0) {
        Ok(window) => window,
        Err((_, e)) => panic!("can't map the page of the last run: {e:?}"),
    }
}

/// Starts to serve. The stack that the tables need on their way to the heap is
/// free again when it returns.
#[inline(never)]
fn sessions<'s>(p: &mut Process<'s, '_>) -> Box<Tables<'s, Rt>> {
    let mut server: Box<Tables<'s, Rt>> = Box::new(announced(p, ENDPOINT, &SERVED, LIMITS));
    offer_lifecycle(p, &mut server, &SERVED);
    server
}

/// The worker's work, for good.
pub fn run(p: &mut Process<'_, '_>, bell: CSlot) -> ! {
    assert!(HEAP.inner().claim(ANSWERS_ARENA), "no heap to answer with");
    let log = p.log();
    let kernel = p.caller.kernel;
    let changed = p.make(Object::Eventcount);
    let to_read = p.slot();
    if let Err(e) = kernel.copy(changed, to_read, Rights::READ) {
        panic!("no eventcount to read: {e:?}");
    }
    let work = p.make(Object::Eventcount);
    let (Some((sender, mut news)), Some((jobs, asked))) = (NEWS.split(), JOBS.split()) else {
        panic!("another thread has the rings");
    };
    let fallbacks: Vec<Name> = shipped::FALLBACKS.map(name).into();
    let catalog = Catalog::new(name(shipped::MONO), name(shipped::SANS), fallbacks);
    let around = Around {
        kernel,
        changed,
        jobs,
        work,
    };
    let mut service = FontService::new(catalog, p.run, to_read, around);
    let mut server = sessions(p);
    p.ready();

    let (image, page) = (image(p), page(p));
    let (store, disk) = (store::Parts::new(p), drive::Parts::new(p));
    let Some(slots) = p.caller.space.with(|slots| slots.split_off(SLOTS)) else {
        panic!("no {SLOTS} slots, of {}", p.caller.space.available());
    };
    checks::begin(checks::Given {
        image,
        page,
        log,
        news: sender,
        bell,
        jobs: asked,
        work,
        slots,
        timing: p.caller.timing,
        store,
        disk,
        #[cfg(aspis_test_build)]
        ends_in: p.text("ends-in"),
        #[cfg(aspis_test_build)]
        lacks_all: p.text("lacks") == "all",
    });
    // How long a test has everybody wait for each answer.
    #[cfg(aspis_test_build)]
    let slow_ns = 1_000_000 * p.text("slow-ms").parse().unwrap_or(0u64);
    let mut buf = [0; MAX_INLINE];
    loop {
        #[cfg(aspis_test_build)]
        if slow_ns > 0 {
            let _ = aspis_rt::time::sleep(slow_ns);
        }
        match server.turn(&mut service, &mut buf) {
            Turn::Message | Turn::TimedOut => {}
            Turn::Advance(_) => hear(&mut service, &mut news, &log),
            Turn::Stop(why) => panic!("the server stopped: {why:?}"),
        }
    }
}

fn hear(
    service: &mut Service,
    news: &mut handoff::Receiver<'static, News, ON_THEIR_WAY>,
    log: &Log,
) {
    while let Some(news) = news.receive() {
        let is_done = matches!(news, News::Done);
        if let Err(why) = service.hear(news) {
            log.say(format_args!("a font isn't taken: {why:?}"));
        }
        if is_done {
            let count = service.catalog().fonts().list.len();
            log.say(format_args!(
                "all files are checked, and {count} fonts are there"
            ));
        }
    }
}
