// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What the supervisor has for the whole run: its memory, the spawn engine
//! and the worker's executable, made once before the first program.
//!
//! Its capability space is `programs/test-root`'s, whose module docs
//! explain the addresses, with a second CNode of 128 slots in the
//! next root slot. The spawn engine has the first CNode. The second holds the
//! [`Bank`] and what the supervisor keeps of one program's world.

use aspis_kfuzz::area;
use aspis_kfuzz::coverage::FAULT_KINDS;
use aspis_kfuzz::exec::Tally;
use aspis_kfuzz::hostile::Own;
use aspis_kfuzz::plan::{self, MAX_PLAN};
use aspis_kfuzz::table::MethodId;
use aspis_rt::interfaces::{
    address_space::v1 as address_space, boot_framebuffer::v1 as boot_framebuffer,
    cnode::v1 as cnode, device::v1 as device, interrupt_control::v1 as interrupt_control,
    job::v1 as job, job_memory::v1 as job_memory, memory::v1 as memory, untyped::v1 as untyped,
};
use aspis_rt::kernel::{
    AddressSpace, BootFramebuffer, CNode, Device, Endpoint, InterruptControl, Job, JobMemory,
    Memory, SchedControl, Thread, Untyped,
};
use aspis_rt::slots::{CSlot, Slots};
use aspis_rt::start::Start;
use aspis_rt::testing::{count, frequency};
use aspis_rt::untyped::{Object, Piece, Pool};
use aspis_rt::window::{Area, NO_PAGER_TIMEOUT, Ro};
use aspis_spawn::{Config, Executable, Library, Spawner};
use aspis_startup_block::root_server;
use cnode::types::Kind;
use idl_rt::kernel::Slot;

use crate::print;

/// Root slots the kernel's root build fills (kernel specification, "What
/// the root server receives").
const SCHED_CONTROL: u64 = 4;
/// The radix of the root CNode, of the scheduling controls' and of the two
/// the supervisor makes.
const RADIX: u8 = 7;

/// Ranges of the supervisor's own space that nothing else uses.
const IMAGE_VIEW: u64 = 0x0000_5000_0000_0000;
const WINDOW: u64 = 0x0000_6000_0000_0000;
const WINDOW_PAGES: u64 = 1024;
const BLOCKS: u64 = 0x0000_6100_0000_0000;
/// The spawn engine loses a startup block's page when a random call has
/// ended the process's job, which unmaps it. These are addresses only, and
/// enough for more programs than a run has.
const BLOCK_PAGES: u64 = 1 << 24;
const AREA_VIEW: u64 = 0x0000_6200_0000_0000;
/// Where the global calls map their page of device memory, which nothing
/// touches (`crate::world`).
pub const DEVICE_VIEW: u64 = 0x0000_6300_0000_0000;

const PAGE: u64 = 4096;
/// The root job's own store, at least: what it carves into the jobs of one
/// program, and lends.
const STORE_BITS: u8 = 25;
/// The second original the store takes, at least ([`give_used`]): half of
/// it is reset, many pages.
const USED_BITS: u8 = 20;
/// The ITS's tables: QEMU's need 2^20 octets (`kernel/src/irq/its_tests.rs`).
const ITS_BITS: u8 = 20;
/// The SMMU's shared tables: QEMU's need 2^23 octets (kernel specification,
/// K85).
const SMMU_BITS: u8 = 23;
/// How many times, 10 ms apart, `its_setup` and `device/setup` are tried
/// while they are busy.
const BUSY_TRIES: u32 = 100;
/// The pool's device: enough behind an SMMU for 14 table pages (`kvm::dma`),
/// three of which the MSI doorbell's page takes. Every address the calls name
/// needs six more at most.
pub const DEVICE_BITS: u8 = 16;
/// The size of the piece the victims' data is made from: its object
/// record and page index, whose pages come from its job's free pages.
const DATA_BITS: u8 = 14;
/// An ITS device's table, of one program's MSI.
pub const MSI_TABLE_BITS: u8 = 19;

/// The pages the supervisor supplies a page request from: its own, resident
/// from the start, since their contents are in the image (`World`'s pager;
/// `aspis.kernel.pager_object`'s `supply`).
pub const SOURCE_PAGES: u64 = 4;
#[repr(C, align(4096))]
struct Source([u8; SOURCE_PAGES as usize * 4096]);
static SOURCE: Source = Source([0x5a; SOURCE_PAGES as usize * 4096]);

/// Counts one call of the supervisor's own, of `interface/name`, as an
/// executor counts its calls: made, and ok or refused. The run's totals add
/// these, so a night's coverage sees the global methods too.
pub fn note<T, E>(tally: &mut Tally, (interface, name): (&str, &str), r: &Result<T, E>) {
    let Some(m) = MethodId::named(interface, name) else {
        panic!("no method {interface}/{name}");
    };
    if let Some(c) = tally.methods.get_mut(m.place()) {
        c.made = c.made.saturating_add(1);
        if r.is_ok() {
            c.ok = c.ok.saturating_add(1);
        } else {
            c.refused = c.refused.saturating_add(1);
        }
    }
}

/// How the machine's MSIs reach a handler, as the setup found.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Msi {
    /// Through the GICv3 ITS, which `its_setup` set up: each device needs a
    /// table.
    Its,
    /// Through GICv2m, or none at all: `msi_alloc` says which.
    Other,
}

/// Memory that one program after another uses. Each piece is whole again
/// once the world made from it is gone.
#[derive(Clone, Copy)]
pub struct Bank {
    /// The supervisor's objects for a program: the job records, the
    /// executors' CNodes and the threads' areas. Of the root job.
    pub own: Piece,
    /// The executors' process, then its threads and contexts.
    pub worker: Piece,
    pub executors: Piece,
    /// The victims'.
    pub victims: Piece,
    pub victim_threads: Piece,
    /// Everything else in the pool.
    pub arena: Piece,
    /// An ITS device's table, for the pool's MSI handler.
    pub msi: Piece,
    /// The pool's device's object, with its translation tables.
    pub dma: Piece,
    /// The victims' data, a memory object of the victims' job's, or of a
    /// starved job's (`crate::world`).
    pub data: Piece,
}

/// The supervisor's own things (module docs).
pub struct Lab<'a> {
    /// The root CNode, through the bridge.
    pub root: CNode,
    pub spawner: Spawner<'a>,
    /// The processes spawned so far: the number in the last one's
    /// request-ID prefix (K91).
    pub spawned: u32,
    pub slots: Slots,
    pub job: Job,
    /// The first thread, the authority for every priority.
    pub me: Thread,
    /// Where everything comes to (`crate::badge`).
    pub endpoint: Endpoint,
    pub log_ring: u64,
    /// The boot framebuffer, retired by the setup. A machine may have none.
    pub boot_framebuffer: Option<u64>,
    pub interrupt_control: u64,
    /// Device control over every requester.
    pub device_control: u64,
    /// Each core's scheduling control, and the slot it is in.
    pub control: &'a [SchedControl],
    pub worker: Executable,
    pub bank: Bank,
    /// What the hostile global calls name (`aspis_kfuzz::hostile`).
    pub broken_with: [u64; Own::ALL.len()],
    /// Its own space, where it maps the shared parts of the areas.
    pub space: AddressSpace,
    pub times: Times,
    /// The supervisor's own calls: the global methods, legal and hostile,
    /// lends and answers (`note`).
    pub tally: Tally,
    /// The faults that reached it, by kind
    /// (`aspis_kfuzz::coverage::FAULT_KINDS`).
    pub faults: [u64; FAULT_KINDS.len()],
    pub msi: Msi,
    /// Device untyped memory that the global calls retype from, one page at
    /// a time, and give to a job or map where nothing touches it. Its
    /// watermark only grows, since no call resets device memory.
    pub device: Option<Piece>,
    /// [`SOURCE`]'s address.
    pub source: u64,
    /// The root job's job-memory capability, which lends as the root job
    /// does (`aspis.kernel.job_memory`).
    pub root_memory: u64,
}

/// Where a program's time goes, in counts, for the line at the end of a run.
#[derive(Default)]
pub struct Times {
    pub jobs: u64,
    pub spawn: u64,
    pub pool: u64,
    pub calls: u64,
    pub teardown: u64,
}

impl Times {
    /// Adds the time since `from` to `to`, and returns the time now.
    pub fn add(to: &mut u64, from: u64) -> u64 {
        let now = count();
        *to += now - from;
        now
    }

    pub fn print(&self, programs: u64) {
        let us = |c: u64| c.saturating_mul(1_000_000) / frequency() / programs.max(1);
        print!(
            "fuzz: us a program: jobs {}, spawn {}, pool {}, calls {}, teardown {}",
            us(self.jobs),
            us(self.spawn),
            us(self.pool),
            us(self.calls),
            us(self.teardown),
        );
    }
}

impl Lab<'_> {
    /// Where the supervisor sees area `n`'s shared part.
    pub fn area_view(&self, n: u64) -> Area {
        let at = AREA_VIEW + n * (1 << 24);
        // SAFETY: the range is the supervisor's own, below no other of the
        // ranges above, and one area's view is gone before the next is made
        // there (`World::tear_down`).
        match unsafe { Area::new(self.space, at, area::BUFFER.page + area::BUFFER.pages) } {
            Some(a) => a,
            None => panic!("a bad range for an area's view"),
        }
    }
}

/// The scheduling controls the kernel gives: one for each core that is up.
pub fn controls(start: &Start<'_>) -> Controls {
    let root = CNode::from(Slot(start.block.self_.root_cnode));
    let mut c = Controls {
        list: [SchedControl::from(Slot(0)); 8],
        len: 0,
    };
    for (i, to) in (0..).zip(&mut c.list) {
        let at = SCHED_CONTROL << RADIX | i;
        match cnode::Calls::identify(&root, at, 64) {
            Ok(r) if r.kind == Kind::SCHED_CONTROL => {
                *to = SchedControl::from(Slot(at));
                c.len += 1;
            }
            _ => break,
        }
    }
    c
}

/// [`controls`]' answer.
pub struct Controls {
    list: [SchedControl; 8],
    len: usize,
}

impl core::ops::Deref for Controls {
    type Target = [SchedControl];
    fn deref(&self) -> &[SchedControl] {
        self.list.get(..self.len).unwrap_or(&[])
    }
}

/// A capability the kernel names in the startup block.
fn boot_cap(start: &Start<'_>, name: &str) -> u64 {
    match start.cap(name) {
        Some(a) => a,
        None => panic!("the startup block names no {name}"),
    }
}

/// Claims the boot framebuffer twice and retires it twice, as a display
/// driver that started again would. No program's call may do either
/// (`aspis_kfuzz::hostile`), so from here on its state can't change.
fn retire_screen(tally: &mut Tally, fb: &BootFramebuffer) {
    use boot_framebuffer::Calls;
    let first = Calls::claim(fb);
    note(tally, ("boot_framebuffer", "claim"), &first);
    let second = Calls::claim(fb);
    note(tally, ("boot_framebuffer", "claim"), &second);
    match (first, second) {
        (Ok(a), Ok(b)) => {
            let again = boot_framebuffer::plain::Console {
                on_screen: false,
                ..a
            };
            if b != again {
                panic!("the second claim's state isn't the first's: {a:?}, then {b:?}");
            }
        }
        (a, b) => panic!("can't claim the boot framebuffer twice: {a:?}, then {b:?}"),
    }
    for _ in 0..2 {
        let r = Calls::retire(fb);
        note(tally, ("boot_framebuffer", "retire"), &r);
        if let Err(e) = r {
            panic!("can't retire the boot framebuffer: {e:?}");
        }
    }
}

/// A CNode of [`RADIX`] in the next root slot, and its slots.
fn second_level(start: &mut Start<'_>, pool: &mut Pool<256>) -> Slots {
    let Some(at) = start.slots.alloc() else {
        panic!("no free root slot");
    };
    if let Err(e) = pool.retype(Object::CNode(RADIX), 1, &at) {
        panic!("can't make a CNode: {e:?}");
    }
    match Slots::over(&start.block.self_, at.address, RADIX) {
        Ok(s) => s,
        Err(e) => panic!("the CNode doesn't fit: {e:?}"),
    }
}

/// A free slot of `slots`.
pub fn slot(slots: &mut Slots) -> CSlot {
    match slots.alloc() {
        Some(s) => s,
        None => panic!("no free slot"),
    }
}

/// Gives the store the RAM original at address `at`, of `2^bits` octets,
/// through the root job's `memory`, as the memory server does, after using
/// it: half of it made into untyped memory in the empty slot `half`, and
/// revoked. So the kernel resets that half first (ADR 0074, rules 1 and 3).
fn give_used(
    tally: &mut Tally,
    root: &CNode,
    memory: &JobMemory,
    (at, bits): (u64, u8),
    half: &CSlot,
) {
    let o = Object::Untyped(bits - 1);
    let r = untyped::Calls::retype(
        &Untyped::from(Slot(at)),
        o.kind(),
        o.size_arg(),
        Slot(half.root),
        half.node_index,
        half.node_depth,
        half.offset,
        1,
    );
    if let Err(e) = r {
        panic!("can't use the second original: {e:?}");
    }
    if let Err(e) = cnode::Calls::revoke(root, at, 64) {
        panic!("can't revoke the second original: {e:?}");
    }
    let given = job_memory::Calls::give_root(memory, Slot(at));
    note(tally, ("job_memory", "give_root"), &given);
    if let Err(e) = given {
        panic!("the root job's store took no used piece: {e:?}");
    }
}

/// Sets the run up (module docs), and copies the plan into `octets`.
/// Returns its length too.
pub fn lab<'a>(
    start: &mut Start<'_>,
    control: &'a Controls,
    octets: &mut [u8; MAX_PLAN],
) -> (Lab<'a>, usize) {
    let self_ = start.block.self_;
    let space = AddressSpace::from(Slot(self_.address_space));
    let job_ = Job::from(Slot(boot_cap(start, "root_job")));

    // The smallest RAM piece that is large enough goes into the root job's
    // store, the rest into the pool.
    let Some(untyped) = start.block.untyped else {
        panic!("no untyped memory");
    };
    let large = untyped
        .iter()
        .filter(|(_, p)| !p.device && p.bits >= STORE_BITS)
        .min_by_key(|(_, p)| p.bits);
    let Some((store, _)) = large else {
        panic!("no RAM piece of 2^{STORE_BITS} octets");
    };
    let mut tally = Tally::default();
    let given = job::Calls::give_root(&job_, Slot(store));
    note(&mut tally, ("job", "give_root"), &given);
    if let Err(e) = given {
        panic!("the root job's store took no piece: {e:?}");
    }
    // The next one that is large enough waits for the root job's memory.
    let used = untyped
        .iter()
        .filter(|(a, p)| !p.device && p.bits >= USED_BITS && *a != store)
        .min_by_key(|(_, p)| p.bits);
    let Some((used, used_piece)) = used else {
        panic!("no second RAM piece of 2^{USED_BITS} octets");
    };
    let mut pool: Pool<256> = Pool::new();
    for (address, piece) in untyped.iter() {
        if !piece.device && address != store && address != used {
            pool.add(address, piece.bits, false);
        }
    }

    let mut engine = second_level(start, &mut pool);
    let mut slots = second_level(start, &mut pool);
    let endpoint = slot(&mut engine);
    if let Err(e) = pool.retype(Object::Endpoint, 1, &endpoint) {
        panic!("can't make the endpoint: {e:?}");
    }
    let mut piece = |bits: u8| {
        let s = slot(&mut slots);
        match pool.carve(bits, &s) {
            Ok(p) => p,
            Err(e) => panic!("can't make a piece of 2^{bits} octets: {e:?}"),
        }
    };
    let bank = Bank {
        own: piece(18),
        worker: piece(20),
        executors: piece(15),
        victims: piece(20),
        victim_threads: piece(15),
        arena: piece(20),
        msi: piece(MSI_TABLE_BITS),
        dma: piece(DEVICE_BITS),
        data: piece(DATA_BITS),
    };
    // The ITS, once a boot: a GICv2 machine has none, and refuses.
    let irq = InterruptControl::from(Slot(boot_cap(start, "irq_control")));
    // "Busy" until every core has started or been given up on (K38).
    let tables = piece(ITS_BITS);
    let mut its = interrupt_control::Calls::its_setup(&irq, Slot(tables.slot));
    for _ in 0..BUSY_TRIES {
        let busy = its
            .as_ref()
            .is_err_and(|e| matches!(e.app(), Some(interrupt_control::errors::Error::Busy(_))));
        if !busy {
            break;
        }
        crate::sleep_ms(10);
        its = interrupt_control::Calls::its_setup(&irq, Slot(tables.slot));
    }
    note(&mut tally, ("interrupt_control", "its_setup"), &its);
    let msi = if its.is_ok() { Msi::Its } else { Msi::Other };
    // The SMMU, the same way: a machine without one refuses, and its devices
    // use bus addresses.
    let device_control = boot_cap(start, "device_control");
    let tables = piece(SMMU_BITS);
    let devices = Device::from(Slot(device_control));
    let mut smmu = device::Calls::setup(&devices, Slot(tables.slot));
    for _ in 0..BUSY_TRIES {
        let busy = smmu
            .as_ref()
            .is_err_and(|e| matches!(e.app(), Some(device::errors::Error::Busy(_))));
        if !busy {
            break;
        }
        crate::sleep_ms(10);
        smmu = device::Calls::setup(&devices, Slot(tables.slot));
    }
    note(&mut tally, ("device", "setup"), &smmu);
    let boot_framebuffer = start.cap("boot_framebuffer");
    if let Some(a) = boot_framebuffer {
        retire_screen(&mut tally, &BootFramebuffer::from(Slot(a)));
    }
    // The largest device piece, which the global calls retype from.
    let device_piece = untyped
        .iter()
        .filter(|(_, p)| p.device && p.bits >= 12)
        .max_by_key(|(_, p)| p.bits)
        .map(|(slot, p)| Piece { slot, bits: p.bits });

    let ram = piece(12);
    let record = piece(12);
    let eventcount = slot(&mut slots);
    if let Err(e) = pool.retype(Object::Eventcount, 1, &eventcount) {
        panic!("can't make an eventcount: {e:?}");
    }
    let child = slot(&mut slots);
    if let Err(e) = job::Calls::make_child(&job_, Slot(record.slot), child.address, 0) {
        panic!("can't make a job for the hostile calls: {e:?}");
    }
    let root_memory = slot(&mut slots);
    if let Err(e) = job::Calls::derive_memory(&job_, root_memory.address) {
        panic!("can't derive the root job's memory: {e:?}");
    }
    let half = slot(&mut slots);
    let root = CNode::from(Slot(self_.root_cnode));
    let memory = JobMemory::from(Slot(root_memory.address));
    give_used(&mut tally, &root, &memory, (used, used_piece.bits), &half);
    let broken_with = Own::ALL.map(|o| match o {
        Own::Eventcount => eventcount.address,
        Own::Ram => ram.slot,
        Own::Job => child.address,
    });

    // The initial image, for the worker and the plan.
    let image = Memory::from(Slot(boot_cap(start, "initial_image")));
    let pages = match memory::Calls::info(&image) {
        Ok(i) => i.pages,
        Err(e) => panic!("memory/info on the initial image: {e:?}"),
    };
    // SAFETY: the range is the supervisor's own, and nothing else maps
    // there.
    let Some(view) = (unsafe { Area::new(space, IMAGE_VIEW, pages) }) else {
        panic!("the image view's range is bad");
    };
    let view = match Ro::map_in(view, image, 0) {
        Ok(v) => v,
        Err((_, e)) => panic!("can't map the initial image: {e:?}"),
    };
    // The translation tables for [`DEVICE_VIEW`], made now, before the
    // leak check's baseline, by a page mapped there and taken away: an
    // unmap leaves its tables, so the global calls' first map would look
    // like a leak.
    let read = memory::types::MapRights::READ;
    let r = memory::Calls::map(
        &image,
        space.slot(),
        DEVICE_VIEW,
        0,
        1,
        read,
        NO_PAGER_TIMEOUT,
    );
    if let Err(e) = r {
        panic!("can't make the device view's tables: {e:?}");
    }
    if let Err(e) = address_space::Calls::unmap(&space, DEVICE_VIEW, 1) {
        panic!("can't unmap the device view: {e:?}");
    }
    let bytes = view.bytes();
    // The object is whole pages; the image, the length its header declares.
    let parsed = match initfs::Image::parse(bytes) {
        Err(initfs::Error::LengthMismatch { declared, .. }) => {
            initfs::Image::parse(bytes.get(..declared as usize).unwrap_or(bytes))
        }
        r => r,
    };
    let parsed = match parsed {
        Ok(i) => i,
        Err(e) => panic!("the initial image doesn't parse: {e:?}"),
    };
    let entry = |name: &str| match parsed.entry(name) {
        Some(e) => e,
        None => panic!("the initial image has no {name}"),
    };
    let worker = entry("fuzz-worker");
    let worker = Executable {
        object: image,
        offset: worker.offset,
        len: worker.data.len() as u64,
    };
    let data = entry(plan::ENTRY).data;
    let Some(to) = octets.get_mut(..data.len()) else {
        panic!("a fuzz-plan entry of {} octets", data.len());
    };
    to.copy_from_slice(data);
    let len = data.len();

    // The library, where the startup block says it is mapped.
    let lib = start.block.library;
    // SAFETY: the kernel's root build mapped the library there, read-only,
    // for the process's life.
    let bytes = unsafe {
        core::slice::from_raw_parts(
            core::ptr::with_exposed_provenance::<u8>(lib.base as usize),
            lib.size as usize,
        )
    };
    let h = match aspis_kil_format::header(bytes) {
        Ok(h) => h,
        Err(e) => panic!("the library's header: {e:?}"),
    };
    let library = Library {
        object: Memory::from(Slot(boot_cap(start, "library"))),
        data_pages: u64::from(h.code_start) / PAGE,
        code_pages: u64::from(h.code_end - h.code_start).div_ceil(PAGE),
    };
    // SAFETY: both ranges are the supervisor's own, nothing else maps
    // there, and the engine holds them for good.
    let (window, blocks) = unsafe {
        (
            Area::new(space, WINDOW, WINDOW_PAGES),
            Area::new(space, BLOCKS, BLOCK_PAGES),
        )
    };
    let (Some(window), Some(blocks)) = (window, blocks) else {
        panic!("the engine's ranges are bad");
    };
    let endpoint = Endpoint::from(Slot(endpoint.address));
    let lab = Lab {
        root: CNode::from(Slot(self_.root_cnode)),
        spawner: Spawner::new(Config {
            slots: engine,
            window,
            blocks,
            sched_control: control,
            fault_endpoint: endpoint,
            library,
            cpu_features: start.cpu_features(),
        }),
        spawned: 0,
        slots,
        job: job_,
        me: Thread::from(Slot(self_.main_thread)),
        endpoint,
        log_ring: boot_cap(start, "log_ring"),
        boot_framebuffer,
        interrupt_control: boot_cap(start, "irq_control"),
        device_control,
        control,
        worker,
        bank,
        broken_with,
        space,
        times: Times::default(),
        tally,
        faults: [0; FAULT_KINDS.len()],
        msi,
        device: device_piece,
        source: core::ptr::addr_of!(SOURCE) as u64,
        root_memory: root_memory.address,
    };
    // `root_server::bridged` names the root CNode's slots for CNode calls
    // at depth 64, which `World::build` relies on for the log ring.
    debug_assert_eq!(lab.root.address(), root_server::bridged(1));
    (lab, len)
}
