// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! R32 to R39: a device's DMA and its MSIs, end to end (C20a; ADR 0075,
//! rules 2 to 4; kernel specification K85 to K88). The program is the
//! driver of QEMU's virtio-rng, which writes random octets wherever its
//! queue says, so each step can see where the device's writes land.
//!
//! R32 finds the device in the PCIe configuration space, maps its registers
//! and sets the SMMU up. Each step after it has a request of the device's
//! outstanding, or makes one, and reads the memory it names:
//!
//! | Step | The request's memory | What must happen |
//! |---|---|---|
//! | R33 | Nothing is mapped | Nothing lands, and `faults` says where the device tried |
//! | R34 | Mapped read-write | Random octets land |
//! | R35 | Mapped read-only | Nothing lands: a permission fault |
//! | R36 | Mapped for another requester's device alone | Nothing lands: a translation fault |
//! | R37 | Unmapped, its device revoked, or its device deleted, after a request that landed | Nothing lands once the call has returned |
//! | R38 | Its untyped memory revoked, and its frame made another object's | The new object stays zero while the device is still told to write there |
//! | R39 | Mapped read-write, with an MSI-X vector | The device's interrupt advances an eventcount |
//!
//! **With no IOMMU** (`cargo xtask test --no-iommu`) R34 and R39 run through
//! the same code, with the bus addresses `map` and `msi_alloc` return.
//! Nothing keeps such a device from any memory, so the other steps don't
//! apply. The program reports them as [`SKIPPED`], and the kernel's test
//! holds it to what the machine has.
//!
//! **How a refused write ends.** QEMU's virtio devices call a queue they
//! can't read broken: the device sets DEVICE_NEEDS_RESET (0x40) in its
//! status and takes no request until it is reset. A write to a buffer that
//! the SMMU refuses may instead be dropped, with the request completed. So
//! a step waits until the device has faulted, asks to be reset, or has used
//! the buffer, whichever comes first, then looks at the memory; and every
//! step starts with a reset ([`Rng::start`]). A page-long write refused for
//! want of permission raises an event for every 8 octets, more than the
//! kernel's event queue holds, which QEMU reports as the SMMU's error 0x4:
//! the kernel logs that once and goes on, so `faults` is a lower bound.
//!
//! **Where the registers lie.** The program asks the test trap
//! (`aspis_rt::testing::physical`), as it does for a page's frame in R38. A
//! driver's manager reads it from the startup block's RANGES record (C19a).
//! The configuration space's address is QEMU `virt`'s.

use aspis_rt::interfaces::{
    cnode::v1 as cnode, device::v1 as device, device_memory::v1 as device_memory,
    eventcount::v1 as eventcount, interrupt_control::v1 as interrupt_control,
    interrupt_handler::v1 as interrupt_handler, memory::v1 as memory, untyped::v1 as untyped,
};
use aspis_rt::kernel::{
    Device, DeviceMemory, Eventcount, InterruptControl, InterruptHandler, Memory, Untyped,
};
use aspis_rt::slots::CSlot;
use aspis_rt::start::Start;
use aspis_rt::testing::{self, physical};
use aspis_rt::untyped::{Object as Obj, Piece};
use aspis_rt::window::NO_PAGER_TIMEOUT;
use cnode::types::Kind;
use device::types::{Access, FaultReason};
use idl_rt::kernel::Slot;

use crate::debugging::sleep_ms;
use crate::{Lab, PAGE, RW, WAIT_MS, after_ms, boot_cap, passed};

/// Reports that a step doesn't apply, as [`passed`] reports one that does
/// (`kernel/src/root_tests.rs` holds the same value).
const SKIPPED: u64 = 0x5300;

/// Root slots 6 and 35 (`crate`'s list).
const IRQ_CONTROL: u64 = 6;
const DEVICE_CONTROL: u64 = 35;

/// QEMU `virt`'s PCIe configuration space for bus 0: 32 devices of 8
/// functions of 4 KiB each, in its high window, which its device tree gives.
const ECAM: u64 = 0x40_1000_0000;
const BUS_BITS: u8 = 20;

/// The device's IDs: Red Hat's vendor ID, and a modern virtio device of
/// type 4, an entropy source.
const VIRTIO_RNG: u32 = 0x1044_1af4;

/// Where the program maps what it reads and writes: a range of its own
/// space that nothing else uses.
const VIEW: u64 = 0x0000_6300_0000_0000;
const CONFIG_VIEW: u64 = VIEW;
const BAR_VIEW: u64 = VIEW + 0x1000_0000;
const RINGS_VIEW: u64 = VIEW + 0x3000_0000;
const BUFFER_VIEW: u64 = VIEW + 0x3100_0000;
const OTHER_VIEW: u64 = VIEW + 0x3200_0000;

/// The I/O addresses it maps the queue and the buffer at, above the first
/// megabyte, which the kernel keeps.
const RINGS_IO: u64 = 0x10_0000;
const BUFFER_IO: u64 = 0x20_3000;

/// The device's object, enough for its tables; the ITS's own tables and one
/// device's (kernel specification K37); and the SMMU's (K85).
const DEVICE_BITS: u8 = 15;
const ITS_BITS: u8 = 20;
const ITS_TABLE_BITS: u8 = 19;
const SMMU_BITS: u8 = 23;

/// A requester with no hardware behind it: device 31 of bus 0.
const NO_HARDWARE: u32 = 31 << 3;

/// A device's access to memory it may read and write.
const READ_WRITE: Access = Access(Access::READ.0 | Access::WRITE.0);

/// How long the program looks on after the device has stopped, in
/// milliseconds, for a write that comes late.
const SETTLE_MS: u64 = 10;
/// How many pages R38's new objects have between them, at most, before one
/// of them has the frame that was freed.
const HUNT_PAGES: u64 = 256;
/// What a buffer holds before a request.
const PATTERN: u8 = 0xa5;

/// Reads the register or the memory word at `at`.
///
/// # Safety
///
/// `at` is aligned, in one of this module's views, and mapped.
unsafe fn get<T: Copy>(at: u64) -> T {
    // SAFETY: the caller's promise. Every access to a view is volatile and
    // through a raw pointer, so none is a Rust object that the device's
    // writes could change under a reference.
    unsafe { core::ptr::with_exposed_provenance::<T>(at as usize).read_volatile() }
}

/// Writes the register or the memory word at `at`.
///
/// # Safety
///
/// As [`get`], in a view mapped read-write.
unsafe fn put<T: Copy>(at: u64, v: T) {
    // SAFETY: as for `get`.
    unsafe { core::ptr::with_exposed_provenance_mut::<T>(at as usize).write_volatile(v) }
}

/// Orders the memory accesses before it, of either kind, before those after
/// it, as the device sees them too.
fn barrier() {
    // SAFETY: a barrier; it reads and writes no memory.
    unsafe { core::arch::asm!("dsb sy", options(nostack, preserves_flags)) };
}

/// Waits until `done`, sleeping between looks, for at most `ms`
/// milliseconds. Returns whether it was.
fn wait_until(ms: u64, mut done: impl FnMut() -> bool) -> bool {
    let end = testing::count() + testing::frequency() / 1000 * ms;
    loop {
        if done() {
            return true;
        }
        if testing::count() > end {
            return false;
        }
        sleep_ms(1);
    }
}

/// A range of device memory the program wants, of `2^bits` octets at the
/// physical address `at`, and its slot once [`Lab::split`] has cut it.
struct Want {
    at: u64,
    bits: u8,
    slot: Option<CSlot>,
}

/// An anonymous page, mapped read-write in the program's space at `view`,
/// and the piece its object is made from.
struct Page {
    piece: Piece,
    slot: CSlot,
    view: u64,
}

impl Page {
    fn fill(&self, v: u8) {
        for i in 0..PAGE {
            // SAFETY: an octet of the page, mapped read-write.
            unsafe { put(self.view + i, v) };
        }
        barrier();
    }

    /// Whether every octet is `v`.
    fn is(&self, v: u8) -> bool {
        barrier();
        // SAFETY: as for `fill`.
        (0..PAGE).all(|i| unsafe { get::<u8>(self.view + i) } == v)
    }
}

impl Lab<'_> {
    /// Cuts the untyped memory in `slot`, of `2^bits` octets at `base`, down
    /// to every one of `wants` that lies in it, and gives each its slot. The
    /// rest isn't kept: its capabilities are deleted.
    fn split(&mut self, slot: CSlot, base: u64, bits: u8, wants: &mut [Want]) {
        if let Some(w) = wants.iter_mut().find(|w| (w.at, w.bits) == (base, bits)) {
            w.slot = Some(slot);
            return;
        }
        let inside = |w: &Want| base <= w.at && w.at - base < 1 << bits && w.bits < bits;
        if wants.iter().any(inside) {
            // Both halves first, which lie one after the other in it.
            let halves = [0u64, 1].map(|i| {
                let half = self.slot();
                self.cut(slot.address, bits - 1, &half);
                (half, base + (i << (bits - 1)))
            });
            for (half, at) in halves {
                assert_eq!(physical(half.address, 0), Some(at), "a half lies elsewhere");
                self.split(half, at, bits - 1, wants);
            }
        }
        self.remove(slot);
    }

    /// Retypes the next `2^bits` octets of the device untyped memory at
    /// `from` as untyped memory, into `to`.
    fn cut(&mut self, from: u64, bits: u8, to: &CSlot) {
        let o = Obj::Untyped(bits);
        let r = untyped::Calls::retype(
            &Untyped::from(Slot(from)),
            o.kind(),
            o.size_arg(),
            Slot(to.root),
            to.node_index,
            to.node_depth,
            to.offset,
            1,
        );
        if let Err(e) = r {
            panic!("can't cut 2^{bits} octets of device memory: {e:?}");
        }
    }

    /// Finds the boot's device piece that covers `wants`, and cuts them out
    /// of it. Returns the piece's address: revoking it gives everything
    /// back.
    fn device_memory(&mut self, start: &Start<'_>, wants: &mut [Want]) -> u64 {
        let covers = |base: u64, bits: u8| {
            wants
                .iter()
                .all(|w| base <= w.at && w.at - base < 1 << bits && w.bits < bits)
        };
        let found = start.block.untyped.and_then(|u| {
            u.iter().find_map(|(address, p)| {
                if !p.device || self.kind(address) != Kind::UNTYPED {
                    return None;
                }
                let base = physical(address, 0)?;
                covers(base, p.bits).then_some((address, base, p.bits))
            })
        });
        let Some((piece, base, bits)) = found else {
            panic!("no one device piece covers {:#x}", wants[0].at);
        };
        // Whatever an earlier test cut from it is gone; its start is free.
        self.revoke(piece);
        // The first cut is the piece's lower or upper half, whichever holds
        // the ranges, or both, when they lie in both.
        let halves = [0u64, 1].map(|i| {
            let half = self.slot();
            self.cut(piece, bits - 1, &half);
            (half, base + (i << (bits - 1)))
        });
        for (half, at) in halves {
            self.split(half, at, bits - 1, wants);
        }
        piece
    }

    /// Deletes everything derived from what the depth-64 address `at`
    /// names.
    pub fn revoke(&mut self, at: u64) {
        if let Err(e) = cnode::Calls::revoke(&self.root, at, 64) {
            panic!("can't revoke {at:#x}: {e:?}");
        }
    }

    /// Maps the device memory `w` at `view`, read-write.
    fn map_registers(&mut self, w: &Want, view: u64) {
        let Some(from) = w.slot else {
            panic!("the registers at {:#x} weren't cut", w.at);
        };
        let o = self.slot();
        let u = Untyped::from(Slot(from.address));
        if let Err(e) = untyped::Calls::make_device_memory(&u, w.bits, o.address) {
            panic!("can't make device memory at {:#x}: {e:?}", w.at);
        }
        let r = device_memory::Calls::map(
            &DeviceMemory::from(Slot(o.address)),
            self.own_space.slot(),
            view,
            0,
            1 << (w.bits - 12),
            device_memory::types::MapRights(RW as u8),
            NO_PAGER_TIMEOUT,
        );
        if let Err(e) = r {
            panic!("can't map the registers at {:#x}: {e:?}", w.at);
        }
    }

    /// A memory object of `pages` pages from a piece of its own, mapped at
    /// `view`.
    fn pages(&mut self, pages: u64, view: u64) -> Page {
        let piece = self.memory(16);
        let slot = self.slot();
        let u = Untyped::from(Slot(piece.slot));
        if let Err(e) = untyped::Calls::make_memory(&u, pages, slot.address) {
            panic!("can't make {pages} pages: {e:?}");
        }
        let r = memory::Calls::map(
            &Memory::from(Slot(slot.address)),
            self.own_space.slot(),
            view,
            0,
            pages,
            memory::types::MapRights(RW as u8),
            NO_PAGER_TIMEOUT,
        );
        if let Err(e) = r {
            panic!("can't map {pages} pages: {e:?}");
        }
        Page { piece, slot, view }
    }

    /// Takes a memory object, its mappings and its piece back.
    fn give_back(&mut self, p: Page) {
        self.revoke(p.piece.slot);
        self.spawner.slots().free(&p.slot);
        self.spare(p.piece);
    }

    /// The device of `requester`, from a piece of its own.
    fn device(&mut self, control: Device, requester: u32) -> (Piece, CSlot) {
        let piece = self.memory(DEVICE_BITS);
        let slot = self.slot();
        if let Err(e) = device::Calls::make_device(
            &control,
            requester,
            Slot(piece.slot),
            DEVICE_BITS,
            slot.address,
        ) {
            panic!("can't make a device of {requester:#x}: {e:?}");
        }
        (piece, slot)
    }

    /// Ends the device in `d`, by revoking its memory.
    fn end_device(&mut self, d: (Piece, CSlot)) {
        self.revoke(d.0.slot);
        self.spawner.slots().free(&d.1);
        self.spare(d.0);
    }
}

/// Maps `p`'s first page for the device `d` at `io`. Returns the address
/// the device must use.
fn map_for(d: &CSlot, p: &Page, io: u64, access: Access) -> u64 {
    let d = Device::from(Slot(d.address));
    match device::Calls::map(&d, Slot(p.slot.address), io, 0, 1, access) {
        Ok(r) => {
            assert!(r.contiguous >= PAGE, "a page in pieces");
            r.device_address
        }
        Err(e) => panic!("can't map a page for the device at {io:#x}: {e:?}"),
    }
}

/// The device's faults since the last look: how many, and the last one's
/// address, reason and whether it was a write.
fn faults(d: &CSlot) -> (u64, u64, FaultReason, bool) {
    match device::Calls::faults(&Device::from(Slot(d.address))) {
        Ok(f) => (f.count, f.address, f.reason, f.write),
        Err(e) => panic!("device/faults: {e:?}"),
    }
}

/// Offsets in virtio's common configuration (virtio 1.3, 4.1.4.3), and the
/// device status bits (2.1).
mod reg {
    pub const DEVICE_FEATURE_SELECT: u64 = 0x00;
    pub const DEVICE_FEATURE: u64 = 0x04;
    pub const DRIVER_FEATURE_SELECT: u64 = 0x08;
    pub const DRIVER_FEATURE: u64 = 0x0c;
    pub const CONFIG_VECTOR: u64 = 0x10;
    pub const STATUS: u64 = 0x14;
    pub const QUEUE_SELECT: u64 = 0x16;
    pub const QUEUE_SIZE: u64 = 0x18;
    pub const QUEUE_VECTOR: u64 = 0x1a;
    pub const QUEUE_ENABLE: u64 = 0x1c;
    pub const QUEUE_NOTIFY_OFF: u64 = 0x1e;
    pub const QUEUE_DESC: u64 = 0x20;
    pub const QUEUE_DRIVER: u64 = 0x28;
    pub const QUEUE_DEVICE: u64 = 0x30;

    pub const ACKNOWLEDGE: u8 = 1;
    pub const DRIVER: u8 = 2;
    pub const DRIVER_OK: u8 = 4;
    pub const FEATURES_OK: u8 = 8;
    pub const NEEDS_RESET: u8 = 0x40;
}

/// VIRTIO_F_VERSION_1 (32) and VIRTIO_F_ACCESS_PLATFORM (33), as bits of
/// the second feature word: a device of the current standard, whose DMA
/// goes where the platform's other devices' does.
const FEATURES: u32 = 0b11;
/// No MSI-X vector.
const NO_VECTOR: u16 = 0xffff;

/// The queue: 4 entries, with its three parts in one page.
const QUEUE: u16 = 4;
const AVAIL: u64 = 0x100;
const USED: u64 = 0x200;

/// The device, once found: where its registers are in the program's views.
struct Rng {
    requester: u32,
    config: u64,
    common: u64,
    notify: u64,
    /// The notify offset's unit.
    multiplier: u32,
    /// The MSI-X capability's offset in the configuration space, and the
    /// vector table's address.
    msix: u64,
    table: u64,
    /// The queue's page.
    rings: Page,
    /// How many requests the queue has been given since its reset.
    given: u16,
}

impl Rng {
    /// The device's status.
    fn status(&self) -> u8 {
        // SAFETY: a register of the common configuration.
        unsafe { get(self.common + reg::STATUS) }
    }

    fn set_status(&self, v: u8) {
        // SAFETY: as for `status`.
        unsafe { put(self.common + reg::STATUS, v) };
    }

    /// Resets the device and starts its queue again, with its page at
    /// `rings` as the device finds it, and MSI-X vector `vector`.
    fn start(&mut self, rings: u64, vector: u16) {
        self.set_status(0);
        assert!(
            wait_until(WAIT_MS, || self.status() == 0),
            "the device didn't reset: status {:#x}",
            self.status()
        );
        self.rings.fill(0);
        self.given = 0;
        let c = self.common;
        let mut status = reg::ACKNOWLEDGE | reg::DRIVER;
        self.set_status(status);
        // SAFETY: registers of the common configuration, each written at its
        // own size, but the queue's addresses, which are written as two
        // halves (virtio 1.3, 4.1.3.1).
        unsafe {
            put(c + reg::DEVICE_FEATURE_SELECT, 1u32);
            let offered: u32 = get(c + reg::DEVICE_FEATURE);
            assert_eq!(offered & FEATURES, FEATURES, "features {offered:#x}");
            for (word, v) in [(0u32, 0u32), (1, FEATURES)] {
                put(c + reg::DRIVER_FEATURE_SELECT, word);
                put(c + reg::DRIVER_FEATURE, v);
            }
            status |= reg::FEATURES_OK;
            self.set_status(status);
            assert_eq!(self.status(), status, "the features were refused");
            put(c + reg::CONFIG_VECTOR, NO_VECTOR);
            put(c + reg::QUEUE_SELECT, 0u16);
            let most: u16 = get(c + reg::QUEUE_SIZE);
            assert!(most >= QUEUE, "a queue of {most}");
            put(c + reg::QUEUE_SIZE, QUEUE);
            put(c + reg::QUEUE_VECTOR, vector);
            assert_eq!(get::<u16>(c + reg::QUEUE_VECTOR), vector, "no vector");
            for (r, part) in [
                (reg::QUEUE_DESC, 0),
                (reg::QUEUE_DRIVER, AVAIL),
                (reg::QUEUE_DEVICE, USED),
            ] {
                put(c + r, (rings + part) as u32);
                put(c + r + 4, ((rings + part) >> 32) as u32);
            }
            put(c + reg::QUEUE_ENABLE, 1u16);
        }
        self.set_status(status | reg::DRIVER_OK);
    }

    /// Asks the device for a page of random octets at `buffer`, as the
    /// device finds it.
    fn ask(&mut self, buffer: u64) {
        let r = self.rings.view;
        let slot = self.given % QUEUE;
        let entry = r + 16 * u64::from(slot);
        // SAFETY: words of the queue's page (virtio 1.3, 2.7), which is
        // mapped read-write, and the notify register of queue 0.
        unsafe {
            put(entry, buffer);
            put(entry + 8, PAGE as u32);
            // The device writes it; no other entry follows.
            put(entry + 12, 2u16);
            put(entry + 14, 0u16);
            put(r + AVAIL + 4 + 2 * u64::from(slot), slot);
            barrier();
            self.given = self.given.wrapping_add(1);
            put(r + AVAIL + 2, self.given);
            barrier();
            let off: u16 = get(self.common + reg::QUEUE_NOTIFY_OFF);
            let at = self.notify + u64::from(off) * u64::from(self.multiplier);
            put(at, 0u16);
        }
    }

    /// Whether the device has used every buffer it was given.
    fn used(&self) -> bool {
        barrier();
        // SAFETY: the used ring's index, in the queue's page.
        unsafe { get::<u16>(self.rings.view + USED + 2) == self.given }
    }

    fn broken(&self) -> bool {
        self.status() & reg::NEEDS_RESET != 0
    }

    /// Asks for a page at `buffer`, which the program sees as `page`, and
    /// waits until random octets have landed there: the page is neither the
    /// pattern nor zero throughout, which a page of random octets never is.
    fn lands(&mut self, what: &str, buffer: u64, page: &Page) {
        page.fill(PATTERN);
        self.ask(buffer);
        assert!(
            wait_until(WAIT_MS, || self.used()),
            "{what}: the device didn't answer: status {:#x}",
            self.status()
        );
        assert!(!page.is(PATTERN), "{what}: nothing landed");
        assert!(!page.is(0), "{what}: zeros landed");
    }

    /// Asks for a page at `buffer`, waits until the device has done what it
    /// will (module docs), and checks that `page` still holds `v` in every
    /// octet. `faulted` says whether the device's faults show it tried.
    fn keeps_out(
        &mut self,
        what: &str,
        buffer: u64,
        page: &Page,
        v: u8,
        mut faulted: impl FnMut() -> bool,
    ) {
        self.ask(buffer);
        let mut seen = false;
        let done = wait_until(WAIT_MS, || {
            seen = faulted();
            seen || self.broken() || self.used()
        });
        assert!(
            done,
            "{what}: no sign that the device tried: status {:#x}",
            self.status()
        );
        sleep_ms(SETTLE_MS);
        // The device may have faulted and finished after the last look for a
        // fault, and before the look at the device.
        if !seen {
            faulted();
        }
        assert!(page.is(v), "{what}: the device wrote");
    }
}

/// Finds the virtio-rng in bus 0's configuration space, which is mapped at
/// [`CONFIG_VIEW`]: its device number.
fn find() -> u32 {
    // SAFETY: the vendor and device ID of function 0 of each device of bus
    // 0, all in the view.
    let id = |d: u32| unsafe { get::<u32>(CONFIG_VIEW + (u64::from(d) << 15)) };
    match (0..32).find(|&d| id(d) == VIRTIO_RNG) {
        Some(d) => d,
        None => panic!("bus 0 has no virtio-rng: its first device is {:#x}", id(0)),
    }
}

/// The physical address and size, as a power of two, of BAR `i` of the
/// function whose configuration space is at `c`: a memory BAR, which the
/// firmware assigned. Its size is found as PCI's rule says, by writing ones
/// to it, with the function's memory decoding off.
fn bar(c: u64, i: u64) -> (u64, u8) {
    let at = c + 0x10 + 4 * i;
    // SAFETY: BARs and the command register of a function in the view.
    unsafe {
        let low: u32 = get(at);
        assert_eq!(low & 1, 0, "BAR {i} is an I/O BAR");
        let wide = low & 0b110 == 0b100;
        let high: u32 = if wide { get(at + 4) } else { 0 };
        let command: u16 = get(c + 4);
        put(c + 4, command & !0b111);
        put(at, u32::MAX);
        let mask: u32 = get(at);
        put(at, low);
        put(c + 4, command);
        let base = u64::from(high) << 32 | u64::from(low & !0xf);
        assert!(base != 0, "the firmware gave BAR {i} no address");
        (base, (mask & !0xf).trailing_zeros() as u8)
    }
}

/// The device at `number` of bus 0, with its BARs mapped. Returns it, and
/// the device pieces its registers were cut from, none of them `ecam`.
fn open(start: &Start<'_>, l: &mut Lab<'_>, number: u32, ecam: u64) -> (Rng, [u64; 2]) {
    let config = CONFIG_VIEW + (u64::from(number) << 15);
    // Virtio's own capabilities (4.1.4): 1 the common configuration, 2 the
    // notify registers. And MSI-X's (PCIe, 7.7.2).
    let (mut common, mut notify, mut msix) = (None, None, None);
    // SAFETY: the function's configuration space, in the view: the
    // capability list, at most 48 of them, starts at 0x34.
    unsafe {
        let mut at = u64::from(get::<u8>(config + 0x34) & !3);
        for _ in 0..48 {
            if at == 0 {
                break;
            }
            let c = config + at;
            let place = |c: u64| (u64::from(get::<u8>(c + 4)), u64::from(get::<u32>(c + 8)));
            match (get::<u8>(c), get::<u8>(c + 3)) {
                (0x09, 1) => common = common.or(Some(place(c))),
                (0x09, 2) => notify = notify.or(Some((place(c), get::<u32>(c + 16)))),
                (0x11, _) => {
                    let t: u32 = get(c + 4);
                    msix = Some((at, (u64::from(t & 7), u64::from(t & !7))));
                }
                _ => {}
            }
            at = u64::from(get::<u8>(c + 1) & !3);
        }
    }
    let (Some(common), Some((notify, multiplier)), Some((msix, table))) = (common, notify, msix)
    else {
        panic!("the device lacks a capability: {common:?}, {notify:?}, {msix:?}");
    };
    assert_eq!(common.0, notify.0, "two BARs for virtio's registers");
    assert_ne!(common.0, table.0, "MSI-X's table shares virtio's BAR");

    let mut wants = [common.0, table.0].map(|i| {
        let (at, bits) = bar(config, i);
        let bits = bits.max(12);
        Want {
            at,
            bits,
            slot: None,
        }
    });
    let pieces = if wants[0].at >> 38 == wants[1].at >> 38 {
        [l.device_memory(start, &mut wants); 2]
    } else {
        // The firmware puts a 64-bit BAR above 4 GiB, in another piece than
        // a 32-bit one's.
        let [a, b] = &mut wants;
        let first = l.device_memory(start, core::slice::from_mut(a));
        let second = l.device_memory(start, core::slice::from_mut(b));
        assert_ne!(first, second, "one piece for two far BARs");
        [first, second]
    };
    assert!(!pieces.contains(&ecam), "the ECAM's piece holds a BAR");
    let table_view = BAR_VIEW + (1 << 24);
    for (w, view) in wants.iter().zip([BAR_VIEW, table_view]) {
        l.map_registers(w, view);
    }
    // Memory decoding and bus mastering on, and no interrupt pin.
    // SAFETY: the function's command register.
    unsafe {
        let command: u16 = get(config + 4);
        put(config + 4, command | 0x406);
    }
    let rings = l.pages(1, RINGS_VIEW);
    let rng = Rng {
        requester: number << 3,
        config,
        common: BAR_VIEW + common.1,
        notify: BAR_VIEW + notify.1,
        multiplier,
        msix,
        table: table_view + table.1,
        rings,
        given: 0,
    };
    (rng, pieces)
}

/// Sets the SMMU up, if no one has. Returns whether the machine has one.
fn smmu(l: &mut Lab<'_>, control: Device) -> bool {
    let tables = l.memory(SMMU_BITS);
    let r = device::Calls::setup(&control, Slot(tables.slot));
    match r.as_ref().map_err(|e| e.app()) {
        Ok(_) => true,
        // An earlier test did.
        Err(Some(device::errors::Error::Busy(_))) => {
            l.spare(tables);
            true
        }
        Err(Some(device::errors::Error::Unavailable(_))) => {
            l.spare(tables);
            false
        }
        Err(_) => panic!("device/setup: {r:?}"),
    }
}

/// Whether the machine's MSIs go through an ITS, which it sets up if no one
/// has.
fn its(l: &mut Lab<'_>, control: InterruptControl) -> bool {
    let tables = l.memory(ITS_BITS);
    let r = interrupt_control::Calls::its_setup(&control, Slot(tables.slot));
    match r.as_ref().map_err(|e| e.app()) {
        Ok(_) => true,
        Err(Some(interrupt_control::errors::Error::Busy(_))) => {
            l.spare(tables);
            true
        }
        Err(Some(interrupt_control::errors::Error::Unavailable(_))) => {
            l.spare(tables);
            false
        }
        Err(_) => panic!("interrupt_control/its_setup: {r:?}"),
    }
}

/// Runs R32 to R39 (module docs).
pub fn run(start: &Start<'_>, l: &mut Lab<'_>) {
    let control = Device::from(Slot(boot_cap(start, "device_control", DEVICE_CONTROL)));
    let irq = InterruptControl::from(Slot(boot_cap(start, "irq_control", IRQ_CONTROL)));

    // R32.
    let isolated = smmu(l, control);
    let mut ecam = [Want {
        at: ECAM,
        bits: BUS_BITS,
        slot: None,
    }];
    let ecam_piece = l.device_memory(start, &mut ecam);
    l.map_registers(&ecam[0], CONFIG_VIEW);
    let (mut rng, bars) = open(start, l, find(), ecam_piece);
    let requester = rng.requester;
    let buffer = l.pages(1, BUFFER_VIEW);
    let mut dev = l.device(control, requester);
    match device::Calls::info(&Device::from(Slot(dev.1.address))) {
        Ok(i) => assert_eq!(
            (i.control, i.first, i.last, i.translated),
            (false, requester, requester, isolated),
            "R32: device/info"
        ),
        Err(e) => panic!("R32: device/info: {e:?}"),
    }
    passed(32);

    let step = |n: u64, f: &mut dyn FnMut()| {
        if isolated {
            f();
            passed(n);
        } else {
            testing::report(SKIPPED | n);
        }
    };

    // R33: the device can't read its queue, let alone write the buffer.
    step(33, &mut || {
        buffer.fill(PATTERN);
        rng.start(RINGS_IO, NO_VECTOR);
        let mut last = (0, 0, FaultReason::NONE, false);
        rng.keeps_out("R33", BUFFER_IO, &buffer, PATTERN, || {
            last = faults(&dev.1);
            last.0 > 0
        });
        let (count, address, reason, _) = last;
        assert!(count > 0, "R33: the device broke with no fault counted");
        assert_eq!(
            (address & !(PAGE - 1), reason),
            (RINGS_IO, FaultReason::TRANSLATION),
            "R33: the fault"
        );
        let _ = faults(&dev.1);
    });

    // R34.
    let rings_at = map_for(&dev.1, &rng.rings, RINGS_IO, READ_WRITE);
    let buffer_at = map_for(&dev.1, &buffer, BUFFER_IO, READ_WRITE);
    if isolated {
        assert_eq!((rings_at, buffer_at), (RINGS_IO, BUFFER_IO));
    } else {
        assert_eq!(Some(buffer_at), physical(buffer.slot.address, 0));
    }
    rng.start(rings_at, NO_VECTOR);
    for _ in 0..3 {
        rng.lands("R34", buffer_at, &buffer);
    }
    assert_eq!(faults(&dev.1).0, 0, "R34: faults");
    passed(34);

    let unmap = |d: &CSlot, io: u64| {
        if let Err(e) = device::Calls::unmap(&Device::from(Slot(d.address)), io) {
            panic!("device/unmap at {io:#x}: {e:?}");
        }
    };
    // What the device's last fault must have been: a write to the buffer.
    let refused = |what: &str, f: (u64, u64, FaultReason, bool), reason: FaultReason| {
        assert!(f.0 > 0, "{what}: no fault");
        assert_eq!(
            (f.1 & !(PAGE - 1), f.2, f.3),
            (BUFFER_IO, reason, true),
            "{what}: the fault"
        );
    };

    // R35.
    step(35, &mut || {
        unmap(&dev.1, BUFFER_IO);
        map_for(&dev.1, &buffer, BUFFER_IO, Access::READ);
        buffer.fill(PATTERN);
        rng.start(RINGS_IO, NO_VECTOR);
        let mut last = (0, 0, FaultReason::NONE, false);
        rng.keeps_out("R35", BUFFER_IO, &buffer, PATTERN, || {
            last = faults(&dev.1);
            last.0 > 0
        });
        refused("R35", last, FaultReason::PERMISSION);
        unmap(&dev.1, BUFFER_IO);
    });

    // R36.
    step(36, &mut || {
        let other = l.device(control, NO_HARDWARE);
        map_for(&other.1, &buffer, BUFFER_IO, READ_WRITE);
        let _ = faults(&dev.1);
        rng.start(RINGS_IO, NO_VECTOR);
        let mut last = (0, 0, FaultReason::NONE, false);
        rng.keeps_out("R36", BUFFER_IO, &buffer, PATTERN, || {
            last = faults(&dev.1);
            last.0 > 0
        });
        refused("R36", last, FaultReason::TRANSLATION);
        assert_eq!(faults(&other.1).0, 0, "R36: the other device faulted");
        l.end_device(other);
    });

    // R37: three ways to take the buffer away, each after a request that
    // landed there.
    step(37, &mut || {
        let _ = faults(&dev.1);
        map_for(&dev.1, &buffer, BUFFER_IO, READ_WRITE);
        rng.start(RINGS_IO, NO_VECTOR);
        rng.lands("R37, before the unmap", BUFFER_IO, &buffer);
        unmap(&dev.1, BUFFER_IO);
        buffer.fill(PATTERN);
        let mut last = (0, 0, FaultReason::NONE, false);
        rng.keeps_out("R37, unmapped", BUFFER_IO, &buffer, PATTERN, || {
            last = faults(&dev.1);
            last.0 > 0
        });
        refused("R37, unmapped", last, FaultReason::TRANSLATION);

        // Revoking the device ends its mappings, the queue's too; the
        // device itself stays.
        map_for(&dev.1, &buffer, BUFFER_IO, READ_WRITE);
        rng.start(RINGS_IO, NO_VECTOR);
        rng.lands("R37, before the revoke", BUFFER_IO, &buffer);
        l.revoke(dev.1.address);
        buffer.fill(PATTERN);
        rng.keeps_out("R37, revoked", BUFFER_IO, &buffer, PATTERN, || {
            faults(&dev.1).0 > 0
        });
        assert_eq!(l.kind(dev.1.address), Kind::DEVICE, "R37: the device went");

        map_for(&dev.1, &rng.rings, RINGS_IO, READ_WRITE);
        map_for(&dev.1, &buffer, BUFFER_IO, READ_WRITE);
        rng.start(RINGS_IO, NO_VECTOR);
        rng.lands("R37, before the delete", BUFFER_IO, &buffer);
        if let Err(e) = cnode::Calls::delete(&l.root, dev.1.index, dev.1.depth) {
            panic!("R37: can't delete the device: {e:?}");
        }
        buffer.fill(PATTERN);
        rng.keeps_out("R37, deleted", BUFFER_IO, &buffer, PATTERN, || false);
        l.end_device(dev);
        dev = l.device(control, requester);
        map_for(&dev.1, &rng.rings, RINGS_IO, READ_WRITE);
    });

    // R38: the memory itself is taken back, and made another object's.
    step(38, &mut || {
        let lost = l.pages(1, OTHER_VIEW);
        map_for(&dev.1, &lost, BUFFER_IO, READ_WRITE);
        rng.start(RINGS_IO, NO_VECTOR);
        rng.lands("R38, before the revoke", BUFFER_IO, &lost);
        let frame = physical(lost.slot.address, 0);
        assert!(frame.is_some(), "R38: the page has no frame");
        l.give_back(lost);
        // The queue still names the address, and the device is told to use
        // it while the frame is given out again.
        rng.ask(BUFFER_IO);
        let next = l.pages(HUNT_PAGES, OTHER_VIEW);
        let mut found = None;
        for p in 0..HUNT_PAGES {
            // SAFETY: the first octet of a page of the new object, mapped.
            let _ = unsafe { get::<u8>(OTHER_VIEW + p * PAGE) };
            if physical(next.slot.address, p) == frame {
                found = Some(p);
                break;
            }
        }
        let Some(p) = found else {
            panic!("R38: {HUNT_PAGES} new pages, and none has the freed frame");
        };
        let seen = Page {
            piece: next.piece,
            slot: next.slot,
            view: OTHER_VIEW + p * PAGE,
        };
        for _ in 0..4 {
            let _ = faults(&dev.1);
            rng.start(RINGS_IO, NO_VECTOR);
            rng.keeps_out("R38", BUFFER_IO, &seen, 0, || faults(&dev.1).0 > 0);
        }
        l.give_back(next);
        map_for(&dev.1, &buffer, BUFFER_IO, READ_WRITE);
        let _ = faults(&dev.1);
    });

    // R39: one vector, on core 0, through the doorbell's I/O address or, with
    // no IOMMU, its physical one.
    let through_its = its(l, irq);
    let table = through_its.then(|| l.memory(ITS_TABLE_BITS));
    // Through the ITS the device's ITS object goes first. Two slots, one
    // after the other in the CNode.
    let Some(run) = l.spawner.slots().alloc_run(2) else {
        panic!("no two free slots");
    };
    let d = Device::from(Slot(dev.1.address));
    let v =
        match device::Calls::msi_alloc(&d, 1 | 1 << 32, table.map(|t| Slot(t.slot)), run.address) {
            Ok(v) => v,
            Err(e) => panic!("R39: device/msi_alloc: {e:?}"),
        };
    assert_eq!(v.handlers, 1, "R39: the handlers");
    if isolated {
        assert!(
            (0x1_0000..0x1_1000).contains(&v.doorbell),
            "R39: the doorbell at {:#x}",
            v.doorbell
        );
    } else {
        assert!(v.doorbell >= 0x1_1000, "R39: the doorbell isn't physical");
    }
    let handler = InterruptHandler::from(Slot(run.address + u64::from(through_its)));
    let ec = l.make(Obj::Eventcount);
    let count = Eventcount::from(Slot(ec.address));
    if let Err(e) = interrupt_handler::Calls::set_eventcount(&handler, Slot(ec.address)) {
        panic!("R39: set_eventcount: {e:?}");
    }
    // SAFETY: vector 0's entry in the device's MSI-X table, and its MSI-X
    // capability's control word: enabled, with no vector masked.
    unsafe {
        put(rng.table, v.doorbell as u32);
        put(rng.table + 4, (v.doorbell >> 32) as u32);
        put(rng.table + 8, v.data as u32);
        put(rng.table + 12, 0u32);
        let c: u16 = get(rng.config + rng.msix + 2);
        put(rng.config + rng.msix + 2, (c | 1 << 15) & !(1 << 14));
    }
    barrier();
    rng.start(rings_at, 0);
    for n in 1..=3 {
        rng.lands("R39", buffer_at, &buffer);
        match eventcount::Calls::wait(&count, n, after_ms(WAIT_MS)) {
            Ok(c) => assert_eq!(c, n, "R39: the count after {n} interrupts"),
            Err(e) => panic!("R39: interrupt {n} never came: {e:?}"),
        }
        if let Err(e) = interrupt_handler::Calls::ack(&handler) {
            panic!("R39: ack: {e:?}");
        }
    }
    assert_eq!(faults(&dev.1).0, 0, "R39: faults");
    passed(39);

    // The device stops, then its vector and its memory go.
    // SAFETY: as above, and the command register: no bus mastering.
    unsafe {
        let c: u16 = get(rng.config + rng.msix + 2);
        put(rng.config + rng.msix + 2, c & !(1 << 15));
        rng.set_status(0);
        let command: u16 = get(rng.config + 4);
        put(rng.config + 4, command & !4);
    }
    for i in 0..=u64::from(through_its) {
        let at = run.address + u64::from(through_its) - i;
        let index = run.index + u64::from(through_its) - i;
        if let Err(e) = cnode::Calls::delete(&l.root, index, run.depth) {
            panic!("can't delete the vector's slot {at:#x}: {e:?}");
        }
    }
    l.remove(ec);
    l.end_device(dev);
    l.give_back(buffer);
    l.give_back(rng.rings);
    for piece in [ecam_piece, bars[0], bars[1]] {
        l.revoke(piece);
    }
}
