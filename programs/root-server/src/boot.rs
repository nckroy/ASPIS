// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! B: the start-up of the root server, and then the boot's plan.
//!
//! The start-up goes in this order, and each part says why it is there:
//!
//! 1. the memory for its own objects, and B's own share of the boot core,
//!    which nobody else can have until B is cut down to it;
//! 2. the log;
//! 3. the slots, and the threads S, K, D, P and W;
//! 4. the kernel arguments, and what the last boot left in the panic region;
//! 5. the initial image and the boot manifest, with its digest and its
//!    checks;
//! 6. the store's pages, the hardware's tables, the restore eventcount and that of
//!    a node that works;
//! 7. every entry's service job;
//! 8. the plan (`aspis_boot::plan`).
//!
//! **A failure in 1 to 7 says why, and stops the node:** there is nothing
//! to run without them. From 8 on, no entry's failure does.

use core::cell::Cell;

use aspis_boot::ENTRIES;
use aspis_boot::badge::Run;
use aspis_boot::cells::Work;
use aspis_boot::check::{
    Cores as Online, Flavor, Inputs, ROOT_SHARES, Sums, UNLOCK_PROGRAM, check,
};
#[cfg(aspis_test_build)]
use aspis_boot::command::Part;
use aspis_boot::env::{DEADLINE_SCALE, RootKey, deadline_scale, root_key};
use aspis_boot::manifest::types::{Manifest, Resource};
use aspis_boot::plan::{Action, Level, Line, Plan};
use aspis_boot::reboots::{self, Due, Reboots};
use aspis_boot::settled::Settling;
use aspis_boot::shutdown::{Kind, Reason};
use aspis_boot::supervise::Supervisor;
use aspis_boot::works::Works;
use aspis_rt::interfaces::memory::v1 as memory_object;
use aspis_rt::kernel::{
    Endpoint, Job, Memory as Object, Power, SchedContext, SchedControl, Thread,
};
use aspis_rt::slots::CSlot;
use aspis_rt::start::Start;
use aspis_rt::time;
use aspis_rt::window::Ro;
use aspis_spawn::{Config, Library, Spawner};
use bootinfo::BootInfo;
use idl_rt::kernel::Slot;

#[cfg(aspis_test_build)]
use crate::ask;
use crate::cores::{Controls, Cores};
use crate::devices::Devices;
use crate::entry::{PROCESSES, Starts};
use crate::last_boot::{self, Region};
use crate::lending::{self, Lender};
use crate::memory::{self, Memory, root_and_lent};
#[cfg(aspis_test_build)]
use crate::monitor;
use crate::routes::{self, Boot};
use crate::slots::Slots;
use crate::threads::{self, Maker};
use crate::watch::Watch;
use crate::{cells, devices, entropy, jobs, log, manager, shutdown, supervise, watch, works};

const PAGE: u64 = 4096;

/// The root server the manifest is checked for.
const FLAVOR: Flavor = if cfg!(aspis_test_build) {
    Flavor::Test
} else {
    Flavor::Production
};

/// A count of the clock.
pub fn now() -> u64 {
    match time::now() {
        Ok(n) => n,
        Err(e) => panic!("no clock: {e:?}"),
    }
}

/// The clock's count `ms` milliseconds from now.
pub fn after_ms(ms: u64) -> u64 {
    match time::to_counts(ms.saturating_mul(1_000_000)) {
        Ok(n) => now().saturating_add(n),
        Err(e) => panic!("no clock: {e:?}"),
    }
}

/// The microseconds since the clock had this count.
pub fn since_us(began: u64) -> u64 {
    time::to_nanos(now().saturating_sub(began)).map_or(0, |ns| ns / 1_000)
}

/// The time now in milliseconds, which the plan goes by.
pub fn now_ms() -> u64 {
    match time::to_nanos(now()) {
        Ok(ns) => ns / 1_000_000,
        Err(e) => panic!("no clock: {e:?}"),
    }
}

/// A capability that the boot gives under `name`.
fn given(start: &Start<'_>, name: &str) -> Slot<0> {
    match start.cap(name) {
        Some(a) => Slot(a),
        None => panic!("the boot gave no {name}"),
    }
}

/// The addresses the spawn engine maps what it loads and writes at: 1 GiB,
/// so that the longest executable and its pages fit.
const WINDOW_PAGES: u64 = 1 << 18;

/// B's work, for good.
pub fn run(start: &mut Start<'_>) -> ! {
    // 1.
    let self_ = start.block.self_;
    let cores = Cores::of(start);
    threads::cut_own(&self_, cores.boot(), ROOT_SHARES[0]);
    let mut memory = Memory::take(start);

    // 2. A panic before this has no line, and the kernel's report alone.
    let Some(ring) = start.slots.alloc() else {
        panic!("no slot for the log");
    };
    log::open(start, &ring);
    log!(INFO, "the root server starts: {} cores online", cores.len());

    // 3.
    let mut slots = Slots::make(&self_, &mut start.slots, &mut memory.own);
    let Some(area) = start.area() else {
        panic!("the root server has no free addresses");
    };
    let mut maker = Maker::new(self_, cores.boot(), area);
    let root = Job::from(Slot(given(start, "root_job").0));
    let controls = cores.controls();
    let power = shutdown::Given {
        boot: Thread::from(Slot(self_.main_thread)),
        boot_context: SchedContext::from(Slot(self_.main_sc)),
        control: SchedControl::from(cores.boot().control.slot()),
        power: Power::from(Slot(given(start, "power").0)),
        rows: slots.rows.clone(),
    };
    let kernel = start_threads(&mut maker, &mut slots, &mut memory, root, controls, power);
    #[cfg(aspis_test_build)]
    if let Some(s) = slots.monitor.take() {
        let ring = given(start, "log_ring").0;
        slots
            .own
            .with(|own| monitor::start(&mut maker, s, ring, own, &mut memory.own));
    }

    // 4.
    let arguments = arguments(start, &mut maker);
    let scale = deadline_scale(arguments).unwrap_or_else(|| {
        log!(
            WARNING,
            "{DEADLINE_SCALE} isn't a whole number from 1; ignored"
        );
        1
    });
    // From here on this boot is one that failed, until it settles or somebody
    // has the node shut down.
    let last = last_boot::look(start, &mut maker, &slots.own, scale);
    #[cfg(aspis_test_build)]
    supervise::arguments(arguments);

    // 5.
    let image = image(start, &mut maker);
    let library = library(start, &mut maker);
    let (m, sums) = manifest(&image, cores.len());
    unknown_arguments(arguments, &m);

    // 6.
    let free = memory.fill_store(&root, sums.pages);
    let control = given(start, "irq_control").0;
    let its = memory.its;
    slots
        .own
        .with(|own| devices::setup_its(control, its, &mut memory.own, own));
    let (smmu, devices) = (memory.smmu, start.cap("device_control"));
    slots
        .own
        .with(|own| devices::setup_smmu(devices, smmu, &mut memory.own, own));
    let Some(halves) = slots.halves.take() else {
        panic!("the slots of the device memory are gone");
    };
    let devices = Devices::take(start, control, halves);
    let restore = slots
        .own
        .with(|own| entropy::make_restore(own, &mut memory.own));
    let works = slots.own.with(|own| works::make(&m, own, &mut memory.own));

    // 7.
    jobs::make_service_jobs(&m, &root, &mut memory, &slots.rows, &cores);
    #[cfg(aspis_test_build)]
    if let Some(n) = jobs::pool_originals(&m) {
        memory.keep_largest(n);
    }
    let (originals, rest) = memory.rest();
    log!(
        INFO,
        "{free} pages are free, {} of them promised; {} KiB of {} KiB are the entries' jobs'; \
         the pool has {rest} pages in {originals} pieces",
        sums.pages,
        sums.bank >> 10,
        jobs::half_of(&memory) >> 10,
    );

    // 8. The threads learn the entries before the first one starts.
    manager::know(&m);
    devices::know(&m);
    watch::know(&m);
    let key = start.object("disk_key");
    let mut page = |slot: Option<CSlot>| slot.map(|slot| (slot, maker.addresses(1)));
    let (disk, slot) = (page(key), page(routes::slot_key(start)));
    // The boot hands over an empty page if the unlock service is to fill it. Then
    // nobody knows yet whether there is a store.
    let keyed = key.is_some() && !m.entries.iter().any(|e| *e.executable == *UNLOCK_PROGRAM);
    shutdown::know(&m, scale, keyed, disk, slot);
    supervise::know(&m, scale);
    #[cfg(aspis_test_build)]
    monitor::know(&m);
    let lender = Lender::of(&m, scale);
    let pool_memory = lender.is_one().then(|| pool_memory(&root, &slots));
    #[cfg(aspis_test_build)]
    let original = Cell::new(jobs::take_original(&m, &mut memory));
    let start = &*start;
    let Some(rest) = memory.take_pool(start) else {
        panic!("the pool was given before the first entry");
    };
    let controls = cores.controls();
    let spawner = Spawner::new(Config {
        // None of its own: each entry's group takes their place, whenever
        // the engine makes or deletes anything.
        slots: slots.own.with(|own| {
            let all = own.take();
            core::mem::replace(own, all)
        }),
        window: maker.addresses(WINDOW_PAGES),
        blocks: maker.addresses(ENTRIES as u64),
        sched_control: controls.list(),
        fault_endpoint: Endpoint::from(Slot(kernel)),
        library,
        cpu_features: start.cpu_features(),
    });
    let (Some(processes), Some(caches)) = (PROCESSES.take(), jobs::CACHES.take()) else {
        panic!("the boot's work is done twice");
    };
    let mut starts = Starts {
        m: &m,
        image,
        object: Object::from(Slot(given(start, "initial_image").0)),
        arguments,
        root,
        me: Thread::from(Slot(self_.main_thread)),
        cores: &cores,
        slots,
        boot: Boot::of(start, restore, works),
        spawner,
        kernel,
        log_ring: given(start, "log_ring").0,
        devices,
        pages: [None; ENTRIES],
        processes,
        kept: [const { Cell::new(None) }; ENTRIES],
        caches,
        pool: None,
        lender,
        pool_memory,
        rest,
        page: Cell::new(Some(maker.addresses(1))),
        supply: entropy::Supply::NEW,
        #[cfg(aspis_test_build)]
        original,
    };
    // After the engine's own first use of the root job's pages.
    starts.pool = match root_and_lent(&root, || jobs::borrowers(&starts)) {
        Ok(n) => Some(n),
        Err((sum, all)) => {
            log!(ERROR, "at the start {sum} pages are to lend, of {all}");
            None
        }
    };
    let supervision = Supervision {
        reboots: last.0,
        region: last.1,
        limited: false,
        keyed,
        power: Power::from(Slot(given(start, "power").0)),
        scale,
    };
    boot(&mut starts, supervision)
}

/// The root job's job memory, for the memory server's route.
fn pool_memory(root: &Job, slots: &Slots) -> CSlot {
    let Some(to) = slots.own.alloc() else {
        panic!("no slot for the root job's memory");
    };
    if let Err(n) = memory::derive(root, &to) {
        panic!("no job memory of the root job: error {n}");
    }
    to
}

/// Makes B's bell and the other threads, and hears from each once. Returns
/// the address of K's endpoint.
fn start_threads(
    maker: &mut Maker,
    slots: &mut Slots,
    memory: &mut Memory<'_>,
    root: Job,
    controls: Controls,
    power: shutdown::Given,
) -> u64 {
    let from = &mut memory.own;
    let (Some(s), Some(k)) = (slots.serve.take(), slots.kernel.take()) else {
        panic!("the threads' slots are gone");
    };
    let seat = maker.seat(k, from);
    let kernel = seat.endpoint.address;
    let rows = slots.rows.clone();
    let serve = manager::Start {
        seat: maker.seat(s, from),
        rows: rows.clone(),
        controls,
    };
    let put =
        manager::START.put(serve).is_ok() && watch::WATCH.put(Watch { seat, rows, root }).is_ok();
    if !put {
        panic!("a thread was started twice");
    }
    slots.own.with(|own| {
        cells::hang_news(maker.bell(own, from).address);
        for (spec, desk) in [
            (&manager::SPEC, &cells::SERVE),
            (&watch::SPEC, &cells::KERNEL),
        ] {
            let bell = maker.bell(own, from);
            maker.start(spec, Some((desk, bell)), own, from);
        }
        if let Some(s) = slots.devices.take() {
            devices::start_server(maker, s, own, from);
        }
        if let Some(s) = slots.shutdown.take() {
            shutdown::start_server(maker, power, s, own, from);
        }
    });

    // S and K serve before anything depends on them. Ending a run that never
    // was changes nothing.
    let nobody = Run { entry: 0, run: 0 };
    if !cells::end_sessions(None, nobody) || !cells::KERNEL.ask(Work::Drop, nobody) {
        panic!("the root server's threads don't answer");
    }
    kernel
}

/// The kernel interface library, as the engine maps it into each process:
/// its read-only data first, and then its code, as its header says.
fn library(start: &Start<'_>, maker: &mut Maker) -> Library {
    let octets = map(start, maker, "library");
    let header = match aspis_kil_format::header(octets) {
        Ok(h) => h,
        Err(e) => panic!("the library's header: {e:?}"),
    };
    let code = header.code_end.saturating_sub(header.code_start);
    Library {
        object: Object::from(Slot(given(start, "library").0)),
        data_pages: u64::from(header.code_start) / PAGE,
        code_pages: u64::from(code).div_ceil(PAGE),
    }
}

/// Maps one of the boot's memory objects, for good. No entry can take the
/// mapping away: a copy that one gets is a child of the capability here.
fn map(start: &Start<'_>, maker: &mut Maker, name: &str) -> &'static [u8] {
    let object = Object::from(Slot(given(start, name).0));
    let pages = match memory_object::Calls::info(&object) {
        Ok(i) => i.pages,
        Err(e) => panic!("{name}: {e:?}"),
    };
    match Ro::map_in(maker.addresses(pages), object, 0) {
        Ok(view) => view.keep(),
        Err((_, e)) => panic!("can't map {name}: {e:?}"),
    }
}

/// The kernel arguments.
fn arguments(start: &Start<'_>, maker: &mut Maker) -> &'static [u8] {
    match BootInfo::parse(map(start, maker, "boot_info")) {
        Ok(i) => i.command_line(),
        Err(e) => panic!("the boot information: {e:?}"),
    }
}

/// Says which of the kernel arguments are for the root server and mean
/// nothing to it. The kernel has said which don't parse.
fn unknown_arguments(line: &[u8], m: &Manifest<'_>) {
    for arg in kargs::parse(line).map_while(Result::ok) {
        let known = match root_key(arg.key) {
            None => true,
            #[cfg(aspis_test_build)]
            Some(RootKey::Own(_)) if supervise::ARGUMENTS.contains(&arg.key) => true,
            Some(RootKey::Own(_)) => arg.key == DEADLINE_SCALE,
            Some(RootKey::Entry { entry, .. }) => m.entries.iter().any(|e| *e.name == *entry),
        };
        if !known {
            log!(WARNING, "unknown argument {}; ignored", arg.key);
        }
    }
}

/// The initial image.
fn image(start: &Start<'_>, maker: &mut Maker) -> initfs::Image<'static> {
    let octets = map(start, maker, "initial_image");
    // The object is whole pages. The image is as long as its header says.
    let parsed = match initfs::Image::parse(octets) {
        Err(initfs::Error::LengthMismatch { declared, .. }) => {
            let len = usize::try_from(declared).unwrap_or(usize::MAX);
            initfs::Image::parse(octets.get(..len).unwrap_or(octets))
        }
        r => r,
    };
    match parsed {
        Ok(i) => i,
        Err(e) => panic!("the initial image: {e:?}"),
    }
}

/// The boot manifest, once its digest is right and it passes every check for
/// this machine's cores; and what it takes.
fn manifest(image: &initfs::Image<'static>, cores: usize) -> (Manifest<'static>, Sums) {
    let entry = image.manifest();
    if !entry.verify() {
        panic!("the boot manifest's digest doesn't match");
    }
    let m = match aspis_boot::decode(entry.data) {
        Ok(m) => m,
        Err(e) => panic!("the boot manifest doesn't decode: {e:?}"),
    };
    let inputs = Inputs {
        executable: &|name| {
            let e = image.entry(name);
            e.is_some_and(|e| e.kind == initfs::Kind::Executable)
        },
        cores: Online::Online(cores),
        flavor: FLAVOR,
        spawn: None,
    };
    match check(&m, &inputs) {
        Ok(sums) => (m, sums),
        Err(r) => match r.entry.and_then(|i| m.entries.iter().nth(i)) {
            Some(e) => panic!("the boot manifest: the entry {} {}", &*e.name, r.reason),
            None => panic!("the boot manifest {}", r.reason),
        },
    }
}

/// Whether this boot may restart the node, and what B needs for that.
struct Supervision {
    reboots: Reboots,
    region: Option<Region>,
    /// The log and the plan know that it may not.
    limited: bool,
    /// The boot stub handed over the page with the disk's key, and it is in there.
    keyed: bool,
    /// The one capability, which P and W name too.
    power: Power,
    scale: u32,
}

/// Whether the entry at `entry` says that the power key was pressed.
fn has_key(m: &Manifest<'_>, entry: usize) -> bool {
    let e = m.entries.iter().nth(entry);
    e.is_some_and(|e| e.routes.iter().any(|r| r.resource == Resource::PowerKey))
}

impl Supervision {
    /// Tells the plan and the log whether the boot is limited, if that has
    /// changed.
    fn look(&mut self, plan: &mut Plan) {
        let limit = self.reboots.limit();
        if core::mem::replace(&mut self.limited, limit.is_some()) == limit.is_some() {
            return;
        }
        plan.may_arm(limit.is_none(), now_ms());
        match limit {
            Some(why) => log!(
                ERROR,
                "{why}, so this node won't restart by itself, and its watchdog stays off"
            ),
            None => log!(INFO, "this node may restart by itself again"),
        }
    }

    /// The boot goes well.
    fn settled(&mut self) {
        log!(INFO, "the boot has settled");
        self.reboots.settled(self.region.as_mut());
    }

    /// Does what is due.
    fn turn(&mut self, plan: &Plan, m: &Manifest<'_>) {
        while let Some(due) = self.reboots.due(now_ms(), self.region.as_mut()) {
            match due {
                Due::Day => log!(INFO, "the node has been up for a day"),
                Due::Waits => self.waits(plan, m),
            }
        }
    }

    fn waits(&self, plan: &Plan, m: &Manifest<'_>) {
        if let Some(why) = plan.cause(m) {
            log!(ERROR, "this node would reboot: {why}");
        }
        says_that_it_stays(plan, m);
    }

    /// The plan wants a reboot. It returns if this boot may not do that.
    #[inline(never)]
    fn reboot(&mut self, plan: &Plan, m: &Manifest<'_>) {
        if self.reboots.reboot(now_ms()).is_some() {
            return self.waits(plan, m);
        }
        let Some(why) = plan.cause(m) else {
            panic!("a reboot without a cause");
        };
        if let Some(r) = &mut self.region {
            reboots::why(r, format_args!("rebooting: {why}"));
        }
        log!(ERROR, "rebooting: {why}");
        log!(ERROR, "{}", self.reboots.row());
        shutdown::request(Kind::Reset, Reason::FAILURE);
        // The power's thread suspends this one before the shutdown begins.
        let ms = ANSWER_MS.saturating_mul(self.scale.into());
        let _ = time::sleep(ms.saturating_mul(1_000_000));
        log!(
            ERROR,
            "the power's thread hasn't begun the shutdown for {ms} ms: resetting the node at once"
        );
        shutdown::go(&self.power, Kind::Reset, Reason::FAILURE)
    }
}

/// What a node says that stays as it is. It names only what works now: a power
/// cut always does, and the power key while its driver is up. Only a test image
/// has commands on its console.
fn says_that_it_stays(plan: &Plan, m: &Manifest<'_>) {
    let is_up = |i: usize| plan.view(i).is_some_and(|v| v.up);
    let key = match (0..m.entries.len()).any(|i| has_key(m, i) && is_up(i)) {
        true => "press its power key, or ",
        false => "",
    };
    log!(
        ERROR,
        "the node stays as it is and waits for a person: once the cause is gone, {key}cut its \
         power, and then start it again"
    );
}

// The policy goes by the status that a program ends with.
const _: () = assert!(aspis_boot::supervise::RESTORED == aspis_rt::exit::RESTORED);

/// How long the power's thread has to begin the shutdown that B asks for,
/// before the deadline scale.
const ANSWER_MS: u64 = 5_000;

/// Runs the plan: starts the entries, and deals with their ends, for good.
fn boot(starts: &mut Starts<'_>, mut supervision: Supervision) -> ! {
    let (m, scale) = (starts.m, supervision.scale);
    // It stays where it was made, since a second copy would be a tenth of the
    // stack more.
    let mut made = Plan::new(m, scale, Supervisor::new(m, scale));
    let Some(plan) = &mut made else {
        panic!("the boot manifest names what isn't there");
    };
    if !supervision.keyed {
        plan.without_disk_key();
    }
    plan.on_cores(starts.cores.len());
    let mut settling = Settling::new(m, scale, now_ms());
    let mut works = Works::new(m, scale);
    if supervision.reboots.limit().is_none() {
        plan.may_arm(true, now_ms());
    }
    loop {
        // The count first, then the cells: see `cells::seen`. The cells are
        // read before every step, so an end cuts a start short.
        let seen = cells::seen();
        supervision.look(plan);
        plan.read(now_ms(), &cells::TABLE);
        lending::look(starts);
        let refill = entropy::look(starts, plan.gate());
        #[cfg(aspis_test_build)]
        ask::check_own();
        // After the read, so that the restore that a run ended of is counted
        // when its end is news, and before the step that may spawn the next.
        plan.restored(entropy::restores(&starts.boot));
        let action = plan.next(now_ms());
        #[cfg(aspis_test_build)]
        {
            monitor::serve(plan, starts);
            monitor::hang_here(Part::Boot);
        }
        match action {
            Action::Step(step) => {
                let outcome = starts.step(step);
                plan.done(now_ms(), outcome);
            }
            Action::Log(line) => {
                settling.line(now_ms(), &line);
                let fails = works.as_mut().is_some_and(|w| w.line(now_ms(), m, &line));
                // How long a server takes to answer is for the tests, unless
                // it is long.
                if matches!(line, Line::Answered { slow: false, .. }) && !cfg!(aspis_test_build) {
                    continue;
                }
                let level = match line.level() {
                    Level::Info => log::Level::INFO,
                    Level::Warning => log::Level::WARNING,
                    Level::Error => log::Level::ERROR,
                };
                log::line(level, format_args!("{}", line.text(m)));
                if fails {
                    log!(WARNING, "so this start doesn't count as one that works");
                }
                match line {
                    Line::Halted { .. } => {
                        supervision.reboot(plan, m);
                        // It didn't. What the power key needs may still start.
                        plan.stays(now_ms());
                    }
                    // The key works from here on.
                    Line::Ready { run } if supervision.reboots.waits() && has_key(m, run.entry) => {
                        says_that_it_stays(plan, m);
                    }
                    _ => {}
                }
            }
            Action::Wait { until } => {
                settling.tries(plan.tries_since());
                if settling.settles(now_ms()) {
                    supervision.settled();
                }
                if works.as_mut().is_some_and(|w| w.works(now_ms(), plan)) {
                    works::tell(&starts.boot);
                }
                supervision.turn(plan, m);
                // That may have changed what the plan does next.
                if supervision.reboots.limit().is_some() != supervision.limited {
                    continue;
                }
                // The stock of prefixes may be tried again before that, the
                // boot may settle, the node may work, and one that waits for a person
                // says so.
                let others = refill.into_iter().chain(settling.at());
                let others = others.chain(works.and_then(|w| w.at(now_ms())));
                let others = others.chain(supervision.reboots.at());
                let until = until.into_iter().chain(others).min();
                let until = until.map(|ms| after_ms(ms.saturating_sub(now_ms())));
                cells::wait(seen, until);
            }
        }
    }
}
