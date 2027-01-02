// SPDX-FileCopyrightText: 2026-2027 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The first thread: it sets everything up, and then hands on what it hears, one
//! turn of the machine's after another.

use aspis_boot::programs::{PROGRAMS_IMAGE, PROGRAMS_LIBRARY, PROGRAMS_LOG};
use aspis_call::MAX_INLINE;
use aspis_driver::server::{announced, offer_lifecycle};
use aspis_driver::{Process, now_ms, waker};
use aspis_log::fixed;
use aspis_process_manager::limits::{PROGRAMS, ROOM_CORE, ROOMS};
use aspis_process_manager::machine::Machine;
use aspis_process_manager::serve::Runs;
use aspis_process_manager::shares::{self, DM, ENDPOINT, ENTROPY, SHELL};
use aspis_process_manager::status::Page;
use aspis_random::DRAW;
use aspis_rt::handoff::InPlace;
use aspis_rt::interfaces::memory::v1 as memory;
use aspis_rt::kernel::{Endpoint, Memory, SchedControl, Thread};
use aspis_rt::slots::CSlot;
use aspis_rt::untyped::Object;
use aspis_rt::window::Ro;
use aspis_session::Turn;
use aspis_spawn::{Config, Library, Spawner};
use idl_rt::kernel::Slot;

use crate::dm::Dm;
use crate::jobs::{Making, Places};
use crate::outside::{Given, Kept, Out, World};
use crate::service::{self, Desk, LIMITS, SERVED, Tables};
use crate::{faults, second};

const PAGE: u64 = 4096;
/// The thread's stack, of which a page has memory only once it is used.
pub const STACK: u64 = 512 << 10;
/// The addresses for what the spawn engine loads and writes: 64 MiB.
const WINDOW_PAGES: u64 = 1 << 14;
/// The engine's slots: ten for each program, and those of one start.
const ENGINE_SLOTS: u64 = 256;
/// How long this process waits to be ended with dm before it ends by itself.
const LAST_MS: u64 = 3_000;
/// The status that it ends with then.
const NO_DM: u64 = 3;

/// The engine's list of the cores that it may use.
static CONTROLS: InPlace<Option<SchedControl>> = InPlace::new(None);

/// Maps one of the objects that came with the programs' job, for good.
fn map(p: &mut Process<'_, '_>, name: &str) -> (Memory, &'static [u8]) {
    let object = || Memory::from(Slot(p.named(name).address));
    let (keep, object) = (object(), object());
    let pages = match memory::Calls::info(&object) {
        Ok(info) => info.pages,
        Err(e) => panic!("the size of {name}: {e:?}"),
    };
    match Ro::map_in(p.addresses(pages), object, 0) {
        Ok(view) => (keep, view.keep()),
        Err((_, e)) => panic!("can't map {name}: {e:?}"),
    }
}

fn library(p: &mut Process<'_, '_>) -> Library {
    let (object, octets) = map(p, PROGRAMS_LIBRARY);
    let header = match aspis_kil_format::header(octets) {
        Ok(header) => header,
        Err(e) => panic!("the library's header: {e:?}"),
    };
    let code = header.code_end.saturating_sub(header.code_start);
    Library {
        object,
        data_pages: u64::from(header.code_start) / PAGE,
        code_pages: u64::from(code).div_ceil(PAGE),
    }
}

/// The image, and where the shell is in it, if its digest is right.
///
/// **The digest is checked here once,** and not before each start as the root
/// server does: nobody can change the image, and a check takes longer than all else
/// of a start.
fn shell(p: &mut Process<'_, '_>) -> (Memory, Option<(u64, u64)>) {
    let (object, octets) = map(p, PROGRAMS_IMAGE);
    // The object is whole pages. The image is as long as its header says.
    let parsed = match initfs::Image::parse(octets) {
        Err(initfs::Error::LengthMismatch { declared, .. }) => {
            let len = usize::try_from(declared).unwrap_or(usize::MAX);
            initfs::Image::parse(octets.get(..len).unwrap_or(octets))
        }
        parsed => parsed,
    };
    let image = match parsed {
        Ok(image) => image,
        Err(e) => panic!("the initial image: {e:?}"),
    };
    let Some(file) = image.entry(SHELL) else {
        panic!("the initial image has no shell");
    };
    let is_right = file.kind == initfs::Kind::Executable && file.verify();
    let place = (file.offset, file.data.len() as u64);
    (object, is_right.then_some(place))
}

fn in_slot(p: &Process<'_, '_>, address: u64) -> CSlot {
    match p.start.slot(address) {
        Some(slot) => slot,
        None => panic!("a capability is in no slot"),
    }
}

/// How many programs may run at once.
fn most(p: &Process<'_, '_>) -> usize {
    match p.text(shares::PROGRAMS).parse() {
        Ok(n) if (1..=PROGRAMS).contains(&n) => n,
        _ => panic!("no number of programs"),
    }
}

/// The rooms, with an account for each at the server.
fn rooms(p: &mut Process<'_, '_>, server: &mut Tables<'_>) -> [Kept; ROOMS] {
    [(); ROOMS].map(|()| {
        let (core, _) = server.split();
        let Some(payer) = core.open_account() else {
            panic!("no account for a program's session");
        };
        Kept::new(payer, p.make(Object::Endpoint), p.slot())
    })
}

pub fn run(p: &mut Process<'_, '_>, bell: CSlot) -> ! {
    let log = p.log();
    let (image, shell) = shell(p);
    let library = library(p);
    let places = Places::make(p);
    #[cfg(aspis_test_build)]
    crate::held::begin(p);
    let fault_endpoint = faults::start(p, bell);
    let second = second::start(p, places, bell);

    // Whose highest priority bounds the programs', as this thread's does.
    let me = Thread::from(Slot(p.start.block.self_.main_thread));
    let control = SchedControl::from(Slot(p.named(CONTROL).address));
    let Some(controls) = CONTROLS.take() else {
        panic!("a second spawn engine");
    };
    let caller = p.caller;
    let Some(slots) = caller.space.with(|s| s.split_off(ENGINE_SLOTS)) else {
        panic!("no {ENGINE_SLOTS} slots, of {}", caller.space.available());
    };
    let spawner = Spawner::new(Config {
        slots,
        window: p.addresses(WINDOW_PAGES),
        blocks: p.addresses(ROOMS as u64),
        sched_control: core::slice::from_ref(controls.insert(control)),
        fault_endpoint: Endpoint::from(Slot(fault_endpoint.address)),
        library,
        cpu_features: p.start.cpu_features(),
    });

    let mut server: Tables<'_> = announced(p, ENDPOINT, &SERVED, LIMITS);
    offer_lifecycle(p, &mut server, &SERVED);
    let mut desk = Desk {
        world: World {
            caller,
            log,
            given: Given {
                image,
                shell,
                log: p.named(PROGRAMS_LOG),
                me,
            },
            dm: Dm::new(caller, p.named(DM), most(p)),
            wakes: waker::begin,
            bell,
            places,
            making: Making::default(),
            second,
            spawner,
            random: aspis_random::Service::new(
                caller,
                p.named(ENTROPY),
                DRAW,
                "process-manager",
                (),
            ),
            rooms: rooms(p, &mut server),
            over_at: None,
            began: [(0, 0); ROOMS],
        },
        machine: Machine::new(),
        runs: Runs::new(),
        control,
        stops: false,
        page: Page::empty(),
    };
    let main = in_slot(p, p.start.block.self_.main_thread);
    p.ready();
    fixed!(log, INFO, "ready");

    let mut buf = [0; MAX_INLINE];
    let mut over_since = None;
    loop {
        let due = turn(&mut desk, &mut server);
        let is_over = desk.machine.is_over() && desk.machine.is_cleared();
        // At a shutdown it waits to be ended.
        if is_over && !desk.stops {
            let since = *over_since.get_or_insert_with(now_ms);
            if now_ms() >= since + LAST_MS {
                fixed!(log, NOTICE, "dm is gone, so this process ends");
                waker::end(main, NO_DM);
            }
        }
        let due = match over_since {
            Some(since) => Some(since + LAST_MS),
            None => due,
        };
        let until = due.map(|ms| caller.timing.counts(ms.saturating_mul(1_000_000)));
        match server.turn_until(&mut desk, &mut buf, until) {
            Turn::Message | Turn::TimedOut | Turn::Advance(_) => {}
            Turn::Stop(why) => panic!("the server stopped: {why:?}"),
        }
    }
}

/// Hands on what was heard, and has the machine do its turn. Returns when the next
/// is due, in milliseconds.
fn turn<'a>(desk: &mut Desk<'a>, server: &mut Tables<'a>) -> Option<u64> {
    let Desk {
        world,
        machine,
        runs,
        stops,
        ..
    } = desk;
    let had_some = !machine.is_cleared();
    let mut out = Out {
        world,
        server: Some((server, runs)),
    };
    if out.world.dm.has_news() {
        machine.is_told();
    }
    while let Some(work) = out.world.second.is_back() {
        out.world.is_back(work);
        machine.is_back(&mut out, work);
    }
    faults::settle(|fault| {
        if let Some(status) = out.world.status(fault) {
            machine.has_ended(&mut out, fault.room, fault.run, status);
        }
    });
    if *stops && !machine.is_over() {
        machine.stop(&mut out);
    }
    let due = machine.turn(&mut out);
    out.end_sessions();
    if had_some && machine.is_cleared() {
        measured(world, server);
    }
    due
}

/// What this process has free once no program is there. It is the same after every
/// login, or something of one is left.
fn measured(world: &mut World<'_>, server: &mut Tables<'_>) {
    let own = world.caller.space.available();
    let engine = world.spawner.slots().available();
    let (core, _) = server.split();
    let of = |k: &&Kept| core.registry().has_session(k.payer, service::MANAGER);
    let sessions = world.rooms.iter().filter(of).count();
    fixed!(
        world.log,
        INFO,
        "measured: without programs: {} and {} slots free, {} of their sessions open",
        own,
        engine,
        sessions as u64
    );
    if let Some(since) = world.over_at.take() {
        let ms = now_ms().saturating_sub(since);
        fixed!(
            world.log,
            INFO,
            "measured: cleared {} ms after the login",
            ms
        );
    }
}

/// The control of the programs' core, as the boot manifest's row names it.
const CONTROL: &str = "control_1";
const _: () = assert!(ROOM_CORE == 1);
