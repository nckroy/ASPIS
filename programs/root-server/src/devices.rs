// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The hardware (ADR 0073, rules 4 to 6): the tables that the kernel's
//! interrupt controller and the SMMUv3 (Arm's memory management unit for
//! devices) keep in the root server's memory, and what a driver's entry
//! gets of its device.
//!
//! **D** is the thread that serves `aspis.device_authority` to the device
//! manager. It only checks a request and writes it down
//! (`aspis_boot::devices` has the rules), and then asks B to start the
//! entry. **B makes the capabilities, at each start of the entry**
//! ([`give`]), so they are new for each run, and a restart needs nothing
//! from the device manager:
//!
//! | The process's name | What it is | Made from |
//! |---|---|---|
//! | `mmio0` to `mmio3` | a device piece of the instance job, untyped memory of exactly the region | the region's *holder*, which B keeps for the boot |
//! | `irq0` to `irq3` | the interrupt's handler | interrupt control |
//! | the route's name | device control, narrowed to the requesters | device control |
//!
//! All of a run's end with its job, or with B's own slot of them
//! ([`ended`]). So a driver that is gone has left nothing that acts on the
//! device.

use core::sync::atomic::{AtomicU64, Ordering::Acquire, Ordering::Release};

use aspis_boot::badge::Run;
use aspis_boot::cells::{Asker, Want, Work};
use aspis_boot::check::DEVICES_SHARE;
use aspis_boot::devices::{
    Drivers, Interrupt, MOST, NotHeld, Pieces, Records, Refused, Region, Requesters, Resources,
    routed,
};
use aspis_boot::manifest::types::{Entry, Manifest, Resource};
use aspis_boot::plan::Outcome;
use aspis_call::accounts::Payer;
use aspis_call::authorize::Objects;
use aspis_call::grants::Groups;
use aspis_call::limits::{Bound, Limits, Served, Table};
use aspis_call::port::Port;
use aspis_call::server::{Host, Issue, Service};
use aspis_call::session::Object;
use aspis_call::stream::BatchWriter;
use aspis_call::streams::{Pulled, Source};
use aspis_interfaces::aspis::device_authority::v1::{
    self as device_authority,
    errors::{Error as AskError, detail},
    methods,
};
use aspis_rt::handoff::{Handoff, InPlace};
use aspis_rt::interfaces::cnode::v1::types::Rights;
use aspis_rt::interfaces::device::v1::{self as device, errors::Error as DeviceError};
use aspis_rt::interfaces::interrupt_control::v1::{self as interrupt_control, errors::Error};
use aspis_rt::interfaces::job::v1 as job;
use aspis_rt::kernel::{Device, InterruptControl, Job};
use aspis_rt::slots::{CSlot, Slots};
use aspis_rt::start::Start;
use aspis_rt::time;
use aspis_rt::untyped::{Object as Kind, Piece, Pool, placed, retype};
use aspis_session::Space;
use idl_rt::channel::{Ctx, Fail, Request, Responder};
use idl_rt::error::CallError;
use idl_rt::kernel::Slot;
use idl_rt::view::Unknown;

use crate::cells::{self, DEVICES, TABLE};
use crate::entry::{Starts, text};
use crate::jobs;
use crate::log::{self, Level};
use crate::routes::{Answer, Boot};
use crate::serve::{self, Desked, Tables};
use crate::slots::{ALL, delete, revoke};
use crate::threads::{HIGH, Maker, Seat, Spec};

/// How often, and how long apart, the interrupt controller's tables are
/// tried while the kernel is busy with it: for a second. It is, until every
/// core has started or been given up on.
const ITS_TRIES: u32 = 100;
const ITS_WAIT_NS: u64 = 10_000_000;

/// What came of the interrupt controller's tables.
enum Its {
    Done,
    /// The machine has no such tables.
    None,
    /// The piece is too small. They need this many bits.
    Needs(u8),
    Refused,
}

/// Gives the interrupt controller `piece` for its tables.
fn try_its(control: &InterruptControl, piece: &Piece) -> Its {
    for _ in 0..ITS_TRIES {
        let Err(e) = interrupt_control::Calls::its_setup(control, Slot(piece.slot)) else {
            return Its::Done;
        };
        match e.app() {
            Some(Error::Busy(_)) => {
                let _ = time::sleep(ITS_WAIT_NS);
            }
            Some(Error::Unavailable(_)) => return Its::None,
            Some(Error::InvalidArgument(d)) => match d.need_bits {
                Some(bits) if bits > piece.bits => return Its::Needs(bits),
                _ => {
                    log!(ERROR, "the interrupt controller's tables: {e:?}");
                    return Its::Refused;
                }
            },
            _ => {
                log!(ERROR, "the interrupt controller's tables: {e:?}");
                return Its::Refused;
            }
        }
    }
    log!(ERROR, "the interrupt controller is still busy");
    Its::Refused
}

/// Gives the kernel memory for the tables that message-signaled interrupts
/// need, once a boot. A machine without such tables, or one that refuses
/// them, goes on without: its drivers find no such interrupts.
pub fn setup_its(control: u64, piece: Piece, more: &mut Pool<1>, slots: &mut Slots) {
    let control = InterruptControl::from(Slot(control));
    let mut end = try_its(&control, &piece);
    // The first piece is lost then: nothing gives it back to the half.
    if let Its::Needs(bits) = end {
        let slot = slots.alloc();
        end = match slot.map(|s| more.carve(bits, &s)) {
            Some(Ok(larger)) => try_its(&control, &larger),
            _ => Its::Needs(bits),
        };
    }
    match end {
        Its::Done => log!(INFO, "the interrupt controller has its tables"),
        Its::None => log!(INFO, "the interrupt controller needs no tables"),
        Its::Needs(bits) => log!(
            ERROR,
            "the interrupt controller needs 2^{bits} octets for its tables"
        ),
        Its::Refused => {}
    }
}

/// Gives the SMMUv3 `piece` for its shared tables, through device control's
/// `setup`, once a boot. The piece is the kernel's from then on: nothing
/// else is ever made from it, whatever the answer is. A machine without an
/// SMMUv3, or one whose tables can't be made, goes on: the kernel then makes
/// no device that it would have to translate for.
pub fn setup_smmu(control: Option<u64>, piece: Piece, more: &mut Pool<1>, slots: &mut Slots) {
    let Some(control) = control else {
        log!(ERROR, "the boot gave no device control, so no SMMUv3");
        return;
    };
    let control = Device::from(Slot(control));
    let mut done = device::Calls::setup(&control, Slot(piece.slot));
    let needs = match done.as_ref().map_err(CallError::app) {
        Err(Some(DeviceError::InvalidArgument(d))) => d.need_bits,
        _ => None,
    };
    if let Some(bits) = needs.filter(|bits| *bits > piece.bits) {
        let Some(Ok(larger)) = slots.alloc().map(|s| more.carve(bits, &s)) else {
            log!(ERROR, "the SMMUv3 needs 2^{bits} octets for its tables");
            return;
        };
        done = device::Calls::setup(&control, Slot(larger.slot));
    }
    match done.as_ref().map_err(CallError::app) {
        Ok(()) => log!(INFO, "the SMMUv3 has its tables"),
        // It isn't tried again: it has its tables from before.
        Err(Some(DeviceError::Busy(_))) => log!(INFO, "the SMMUv3 is set up already"),
        Err(Some(DeviceError::Unavailable(_))) => log!(INFO, "the machine has no SMMUv3"),
        Err(why) => log!(ERROR, "the SMMUv3's tables: {why:?}"),
    }
}

/// What D wrote down for each entry, and B reads.
static RECORDS: Records = Records::new();

/// The names that a driver's process finds its devices under.
const MMIO: [&str; MOST] = ["mmio0", "mmio1", "mmio2", "mmio3"];
const IRQ: [&str; MOST] = ["irq0", "irq1", "irq2", "irq3"];

/// The capabilities that B has out at once, for the runs of all drivers. A
/// driver of M3 has three at most.
const MADE: usize = 64;

/// A capability that B made for a run of the entry.
#[derive(Clone, Copy)]
struct Made {
    entry: usize,
    /// The process's name for it. None for device control, which its route
    /// names.
    name: Option<&'static str>,
    slot: CSlot,
}

/// The device memory for B, and what it was halved into; and the boot's
/// pieces of it for D, which never change. With [`OUT`], they stay in their
/// places, since B's stack isn't large.
static PIECES: InPlace<Pieces> = InPlace::new(Pieces::new());
static BOOTS: InPlace<Pieces> = InPlace::new(Pieces::new());
/// What B has out.
static OUT: InPlace<[Option<Made>; MADE]> = InPlace::new([None; MADE]);

/// What B makes the drivers' capabilities from.
pub struct Devices {
    interrupts: InterruptControl,
    control: Option<Device>,
    pieces: &'static mut Pieces,
    /// The slots of the halves.
    halves: [Slots; 2],
    made: &'static mut [Option<Made>; MADE],
}

/// What of a driver's can't be made, and the number of the kernel's error,
/// or 0.
type Why = (&'static str, u32);

/// The number of the kernel's error in a [`Why`].
fn number(code: Option<u16>) -> u32 {
    code.map_or(0, u32::from)
}

impl Devices {
    /// Takes the boot's device memory, and `halves` for the slots of what it
    /// is halved into, and tells D of the memory. `interrupts` is interrupt
    /// control.
    pub fn take(start: &Start<'_>, interrupts: u64, halves: [Slots; 2]) -> Devices {
        let (Some(pieces), Some(boots), Some(made)) = (PIECES.take(), BOOTS.take(), OUT.take())
        else {
            panic!("the devices are taken twice");
        };
        let mut left = 0;
        for (address, piece, base) in placed(start).filter(|(_, p, _)| p.device) {
            let bits = piece.bits;
            let taken = pieces.add(Region { base, bits }, address);
            if !(taken && boots.add(Region { base, bits }, address)) {
                left += 1;
            }
        }
        if MEMORY.put(boots).is_err() {
            panic!("the device manager's thread was told of the memory twice");
        }
        if left > 0 {
            log!(WARNING, "no driver can use {left} pieces of device memory");
        }
        Devices {
            interrupts: InterruptControl::from(Slot(interrupts)),
            control: start.cap("device_control").map(|a| Device::from(Slot(a))),
            pieces,
            halves,
            made,
        }
    }

    /// The region's holder: untyped memory of exactly it, for the boot.
    fn holder(&mut self, region: Region) -> Result<u64, Why> {
        let halves = &mut self.halves;
        let held = self.pieces.hold(region, |from, bits| {
            let mut two = halves.iter_mut().filter_map(|h| {
                let low = h.alloc_run(2)?;
                Some((low, h.slot(low.offset + 1)?))
            });
            // `Pieces` counts them, so there are two.
            let (low, high) = two.next().ok_or(0u32)?;
            retype(from, Kind::Untyped(bits), 2, &low)
                .map_err(|e| number(e.app().map(|a| a.code())))?;
            Ok([low.address, high.address])
        });
        held.map_err(|e| match e {
            NotHeld::Nowhere => ("its region is in no whole device memory", 0),
            NotHeld::Full => ("no slots are left for its region", 0),
            NotHeld::Kernel(n) => ("its region can't be cut out", n),
        })
    }

    /// A slot of B's for a capability that is made for the entry. It is
    /// noted first, so [`Devices::end`] empties it whatever comes.
    fn slot(
        &mut self,
        own: &Space,
        entry: usize,
        name: Option<&'static str>,
    ) -> Result<CSlot, Why> {
        let free = self.made.iter_mut().find(|m| m.is_none());
        let (Some(place), Some(slot)) = (free, own.alloc()) else {
            return Err(("no slots are left for its devices", 0));
        };
        *place = Some(Made { entry, name, slot });
        Ok(slot)
    }

    /// Makes what `r` says for a run of the entry, whose instance job is
    /// `job`. Its interrupts go to the core with the kernel's number `core`.
    fn make(
        &mut self,
        own: &Space,
        entry: usize,
        job: &Job,
        core: u64,
        r: &Resources,
    ) -> Result<(), Why> {
        for (region, name) in r.regions().zip(MMIO) {
            let holder = self.holder(region)?;
            let copy = self.slot(own, entry, Some(name))?;
            let fresh = own.alloc().ok_or(("no slot is left for its region", 0))?;
            // The kernel gives only what nothing was ever made from, and a
            // region that was given once isn't that any more. So each run
            // gets a child of the holder, which has no other by then.
            let given = retype(holder, Kind::Untyped(region.bits), 1, &fresh)
                .map_err(|e| {
                    (
                        "its region can't be made",
                        number(e.app().map(|a| a.code())),
                    )
                })
                .and_then(|()| {
                    job::Calls::give_device(job, Slot(fresh.address), copy.address).map_err(|e| {
                        delete(&fresh);
                        (
                            "its region can't be given",
                            number(e.app().map(|a| a.code())),
                        )
                    })
                });
            // The job has it now, so the slot is empty again.
            own.free(fresh);
            given?;
        }
        for (i, name) in r.interrupts().zip(IRQ) {
            let to = self.slot(own, entry, Some(name))?;
            let mode = u64::from(i.edge) | core << 8;
            interrupt_control::Calls::get(&self.interrupts, i.intid, mode, to.address)
                .map_err(|e| ("its interrupt", number(e.app().map(|a| a.code()))))?;
        }
        if let Some(q) = r.requesters {
            let control = self.control.ok_or(("there is no device control", 0))?;
            let to = self.slot(own, entry, None)?;
            device::Calls::narrow(&control, q.first, q.last, to.address)
                .map_err(|e| ("its device control", number(e.app().map(|a| a.code()))))?;
        }
        Ok(())
    }

    /// Takes back what a run of the entry had, once its job is gone.
    fn end(&mut self, own: &Space, entry: usize) {
        for m in self.made.iter_mut() {
            if let Some(gone) = m.take_if(|m| m.entry == entry) {
                // What a driver made from it went with the driver's job.
                revoke(&gone.slot);
                delete(&gone.slot);
                own.free(gone.slot);
            }
        }
    }

    fn of(&self, entry: usize) -> impl Iterator<Item = &Made> {
        self.made.iter().flatten().filter(move |m| m.entry == entry)
    }

    /// Each capability that the entry's run has by a name of its own, with
    /// its address.
    pub fn named(&self, entry: usize) -> impl Iterator<Item = (&'static str, u64)> {
        self.of(entry)
            .filter_map(|m| Some((m.name?, m.slot.address)))
    }
}

/// B: makes what the run's entry is to have of its device, once the run's
/// job is there. An entry that nobody asked for has nothing: the boot
/// monitor can start one. It isn't started if its route needs a request.
pub fn give(on: &mut Starts<'_>, e: &Entry<'_>, run: Run) -> Outcome {
    let name = &*e.name;
    let Some(r) = RECORDS.get(run.entry) else {
        if !routed(e, Resource::DeviceControl) {
            return Outcome::Done;
        }
        log!(ERROR, "{name}: nobody has said yet for which device");
        return Outcome::Failed(0);
    };
    let place = usize::from(e.thread.core) % on.cores.len();
    let Some((_, core)) = on.cores.iter().nth(place) else {
        return Outcome::Failed(0);
    };
    let job = jobs::instance(&on.slots.rows, run.entry);
    let (_, before) = on.devices.pieces.counts();
    let made = on
        .devices
        .make(&on.slots.own, run.entry, &job, core.number, &r);
    let done = match made {
        Ok(()) => Outcome::Done,
        Err((what, error)) => {
            log!(ERROR, "{name}: {what}: error {error}");
            Outcome::Failed(error)
        }
    };
    let (pieces, halves) = on.devices.pieces.counts();
    if halves > before {
        log!(
            INFO,
            "{name}'s registers are cut out: {halves} halves of {pieces} pieces of device memory \
             so far"
        );
    }
    done
}

/// B: the run's job is gone, and with it all that it had, or it never came
/// to be. What B made for it is taken back.
pub fn ended(on: &mut Starts<'_>, run: Run) {
    on.devices.end(&on.slots.own, run.entry);
}

/// The device tree's route, to read. A machine that boots with ACPI tables
/// alone has it [`Answer::Absent`].
pub fn device_tree(boot: &Boot) -> Answer {
    Answer::of(boot.device_tree, Rights::READ)
}

/// The device control of the entry's run, narrowed to its requesters.
/// [`give`] made it, or refused the start.
pub fn control(on: &Starts<'_>, run: Run) -> Answer {
    match on.devices.of(run.entry).find(|m| m.name.is_none()) {
        Some(m) => Answer::Given {
            address: m.slot.address,
            rights: ALL,
            badge: 0,
        },
        None => Answer::NotYet,
    }
}

/// The device manager's session of `aspis.device_authority`, which D made
/// for its run.
pub fn authority() -> Answer {
    match SESSION.load(Acquire) {
        0 => Answer::NotYet,
        address => Answer::Given {
            address,
            rights: ALL,
            badge: 0,
        },
    }
}

/// The address of the one session there is, in a slot of D's, or 0.
static SESSION: AtomicU64 = AtomicU64::new(0);

/// What D starts with.
static SEAT: Handoff<Seat> = Handoff::new();

/// What D has to know of the machine and of the manifest.
struct Known {
    drivers: Drivers<'static>,
    memory: &'static Pieces,
}

static DRIVERS: Handoff<Drivers<'static>> = Handoff::new();
static MEMORY: Handoff<&'static Pieces> = Handoff::new();

/// D.
const SPEC: Spec = Spec {
    name: "devices",
    stack: serve::STACK,
    priority: HIGH,
    share: match DEVICES_SHARE {
        Some(share) => share,
        None => panic!("the device manager's thread has no share"),
    },
    entry,
};

static SERVED: [Served; 1] = [Served {
    meta: &device_authority::META,
    highest_minor: device_authority::MINOR,
}];

/// One session, the device manager's, and one duplicate of it.
const LIMITS: Limits = Limits {
    slots: crate::slots::DEVICES_SLOTS as u16,
    runtime_slots: 32,
    grants: 0,
    issued: 1,
    badges: Bound { floor: 1, max: 2 },
    held: Bound { floor: 0, max: 0 },
    streams: Bound { floor: 0, max: 0 },
    cells: Table {
        total: 128,
        floor: 2,
        max: 8,
    },
    marks: Table {
        total: 0,
        floor: 0,
        max: 0,
    },
    badges_per_session: 2,
    cells_per_badge: 8,
    marks_per_badge: 0,
    streams_per_session: 0,
    spilled_per_account: 0,
    spare_replies: 0,
    expiry_per_message: 4,
};

/// B: starts D: on an endpoint of its own, in `slots`, with the desk
/// [`DEVICES`]. `own` are B's slots, for the thread's capabilities, and
/// `memory` what its objects are made from.
pub fn start_server(maker: &mut Maker, slots: Slots, own: &mut Slots, memory: &mut Pool<1>) {
    debug_assert_eq!(slots.remaining(), crate::slots::DEVICES_SLOTS);
    if SEAT.put(maker.seat(slots, memory)).is_err() {
        panic!("the device manager's thread was started twice");
    }
    let bell = maker.bell(own, memory);
    maker.start(&SPEC, Some((&DEVICES, bell)), own, memory);
}

/// B: tells D of the entries, before the first one starts.
pub fn know(m: &Manifest<'static>) {
    if DRIVERS.put(Drivers::of(m, |e| text(e.name))).is_err() {
        panic!("the device manager's thread was told the manifest twice");
    }
}

extern "C" fn entry(_: u64) -> ! {
    let Some(seat) = SEAT.take() else {
        panic!("the device manager's thread starts with nothing");
    };
    let service = Authority {
        known: None,
        payer: None,
        run: None,
        session: None,
        lines: log::Few::new(LINES),
    };
    serve::run(seat, &SERVED, LIMITS, service, &DEVICES)
}

/// The lines about one run's requests that D logs ([`log::Few`]).
const LINES: u8 = 32;

/// The service.
struct Authority {
    known: Option<Known>,
    /// Whose account pays for the session: one for all runs.
    payer: Option<Payer>,
    /// The device manager's run that has the session.
    run: Option<Run>,
    session: Option<CSlot>,
    lines: log::Few,
}

impl Authority {
    fn known(&mut self) -> Option<&Known> {
        if self.known.is_none() {
            let (drivers, memory) = (DRIVERS.take()?, MEMORY.take()?);
            self.known = Some(Known { drivers, memory });
        }
        self.known.as_ref()
    }

    /// Makes the run's session.
    fn issue(&mut self, server: &mut Tables<'_>, run: Run) -> bool {
        let (core, port) = server.split();
        let Some(payer) = self.payer.or_else(|| core.open_account()) else {
            log!(ERROR, "no account for the device manager's session");
            return false;
        };
        self.payer = Some(payer);
        let issue = Issue {
            served: 0,
            groups: Groups::All,
            object: Object::Unnamed,
            label: "the device manager",
        };
        match core.issue(payer, issue, port) {
            Ok(s) => {
                SESSION.store(s.cap.address, Release);
                (self.run, self.session) = (Some(run), Some(s.cap));
                self.lines = log::Few::new(LINES);
                true
            }
            Err(e) => {
                log!(ERROR, "no session for the device manager: {e:?}");
                false
            }
        }
    }

    /// Ends the run's session, if it has one.
    fn end(&mut self, server: &mut Tables<'_>, run: Run) {
        if self.run != Some(run) {
            return;
        }
        self.run = None;
        SESSION.store(0, Release);
        let (core, port) = server.split();
        if let Some(payer) = self.payer {
            core.end_sessions_of(payer, self, port);
        }
        // The end emptied its slot, which is still D's to give back.
        if let Some(s) = self.session.take() {
            port.delete(s);
        }
    }
}

impl Desked for Authority {
    fn work(&mut self, server: &mut Tables<'_>, work: Work, run: Run) -> bool {
        match work {
            Work::Issue => self.issue(server, run),
            // There is nothing to end for a run that has no session here,
            // and that is no failure.
            Work::End => {
                self.end(server, run);
                true
            }
            // K's.
            Work::Adopt | Work::Drop => false,
        }
    }
}

impl Objects for Authority {
    fn resolve(&self, _: Option<&[u8; 32]>) -> Option<Object> {
        // No grant is ever made, so nothing binds.
        None
    }
}

impl Source for Authority {
    fn pull(&mut self, _: u64, _: u64, _: &mut BatchWriter<'_>) -> Pulled {
        Pulled::Batch
    }

    fn ended(&mut self, _: u64) {}
}

impl Service<CSlot> for Authority {
    fn objects(&self) -> &dyn Objects {
        self
    }

    fn dispatch(
        &mut self,
        _: &mut dyn Host<CSlot>,
        _: u8,
        req: Request<'_, CSlot>,
        resp: &mut dyn Responder<Cap = CSlot>,
    ) {
        device_authority::dispatch(self, req, resp);
    }
}

/// What a request asks for.
fn resources(req: &methods::start::Request<'_>) -> Resources {
    let mut r = Resources::default();
    for (to, from) in r.regions.iter_mut().zip(req.memory.iter()) {
        let (base, bits) = (from.base, from.bits);
        *to = Some(Region { base, bits });
    }
    for (to, from) in r.interrupts.iter_mut().zip(req.interrupts.iter()) {
        let (intid, edge) = (from.intid, from.edge);
        *to = Some(Interrupt { intid, edge });
    }
    r.requesters = req.requesters.as_ref().map(|q| Requesters {
        first: q.first,
        last: q.last,
    });
    r
}

/// A refusal, as the interface has it.
fn refusal<'a>(why: Refused) -> AskError<'a> {
    let unknown_ = Unknown::default();
    match why {
        Refused::NoSuchEntry => AskError::NoSuchEntry(detail::NoSuchEntry { unknown_ }),
        Refused::BadRegion => AskError::BadRegion(detail::BadRegion { unknown_ }),
        Refused::BadInterrupt => AskError::BadInterrupt(detail::BadInterrupt { unknown_ }),
        Refused::Different => AskError::Different(detail::Different { unknown_ }),
        Refused::BadRequesters => AskError::BadRequesters(detail::BadRequesters { unknown_ }),
    }
}

impl device_authority::Server for Authority {
    type Cap = CSlot;

    fn start<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        req: methods::start::Request<'a>,
    ) -> Result<methods::start::Reply<'a>, Fail<'a, AskError<'a>>> {
        let (name, again) = (&*req.entry, req.again);
        let r = resources(&req);
        // B told D before the device manager's run began.
        let known = self.known();
        let asked = known.map_or(Err(Refused::NoSuchEntry), |k| {
            RECORDS.ask(&k.drivers, k.memory, name, &r)
        });
        let run = self.run.map_or(0, |r| r.run);
        let mut say = |level, text: core::fmt::Arguments<'_>| {
            let who = ("device-manager", run);
            self.lines.line(level, who, "the device thread's", text);
        };
        let entry = match asked {
            Ok(entry) => entry,
            Err(why) => {
                say(
                    Level::WARNING,
                    format_args!("the device manager asks for {name}: refused, {why:?}"),
                );
                return Err(Fail::app(refusal(why)));
            }
        };
        let (memory, interrupts) = (r.regions().count(), r.interrupts().count());
        say(
            Level::INFO,
            format_args!(
                "the device manager asks for {name}{}: {memory} regions, {interrupts} interrupts",
                if again { " again" } else { "" }
            ),
        );
        let want = if again { Want::Restart } else { Want::Start };
        if let Some(row) = TABLE.row(entry) {
            row.ask(Asker::Devices, want);
            cells::news();
        }
        let unknown_ = Unknown::default();
        Ok(methods::start::Reply { unknown_ })
    }
}
