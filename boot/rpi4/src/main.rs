// SPDX-FileCopyrightText: 2026 Timothy Middelkoop
// SPDX-License-Identifier: MPL-2.0

//! The Raspberry Pi 4's loader: what the UEFI stub does (`boot/stub`), on a board without UEFI.
//!
//! The Pi's firmware puts it at 0x80000 as if it were Linux, and Trusted Firmware-A enters it at EL2
//! with the device tree's address in `x0` and the serial port set up. The firmware has put the
//! initial image into RAM too, and the device tree says where.
//!
//! It works out the memory map, checks the initial image against the digest it carries (ADR 0040),
//! looks whether there is an SD card and leaves an empty page for its key (`board.rs`), places and
//! relocates the root server from the image and the kernel that it carries itself, writes the boot
//! information (ADR 0041) and a device tree the kernel can read ([`aspis_rpi4::tree`]), reads both back as
//! the kernel will, and enters the kernel at EL1.
//!
//! It runs on one core. It starts with the MMU and the caches off, when all memory is device memory:
//! unaligned accesses fault, and so do atomics. Before it reads the image it turns them on
//! ([`aspis_rpi4::paging`]), and the hand-off turns them off.
//!
//! What goes wrong is said on the serial port, and stays there until somebody presses Enter. Then the
//! board starts again. **A start that was asked for one time waits for nobody:** the board starts again at once,
//! with the system that is the normal one (ADR 0111).

#![no_std]
#![no_main]

use core::arch::{asm, global_asm};
use core::fmt::{self, Write as _};

use core::sync::atomic::{AtomicBool, Ordering};

use aspis_sdcard::Host;

use aspis_rpi4::{
    DISK_KEY_AT, FIRMWARE, INFO_AT, INFO_LEN, KERNEL_AT, LOADER_AT, PANIC_AT, PANIC_LEN, ROOT_AT,
    ROOT_MAX, TREE_AT, TREE_LEN,
    mailbox::{self, Message},
    memmap::{self, MAX_RANGES},
    paging::{self, Tables},
    tree::{self, Found},
};
use bootinfo::{
    BootInfo, BootKeys, Framebuffer, InitialImage, KernelPlacement, MemoryRange, MemoryType,
    PAGE_SIZE, PanicRegion, RootServerImage, StartedSystem, Stub, Writer, initfs_check, kind,
    start,
};
use fdt::Fdt;
use sha2::{Digest, Sha512};

// The stub's own, unchanged: placing the kernel, and leaving EL2 for it.
#[path = "../../stub/src/elf.rs"]
mod elf;
// The loader has no secret, so nothing to forget.
#[allow(dead_code)]
#[path = "../../stub/src/handoff.rs"]
mod handoff;

const VERSION: u32 = 2; // 0.2
/// The kernel's virtual base, as the stub has it (ADR 0035, rule 4).
const KERNEL_VIRTUAL_BASE: u64 = 0xffff_8000_0000_0000;

/// The kernel's ELF, embedded by the build.
static KERNEL: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/kernel.elf"));
/// The initial image's SHA-512, embedded by the build (ADR 0040, rule 1).
static INITFS_DIGEST: [u8; 64] = *include_bytes!(concat!(env!("OUT_DIR"), "/initfs.sha512"));
/// The kernel arguments (ADR 0041, rule 5), which the build may give, and which are none otherwise. What
/// signs the loader covers them. A test build's initial image needs `test.boot`.
const COMMAND_LINE: &str = match option_env!("ASPIS_COMMAND_LINE") {
    Some(line) => line,
    None => "",
};
const _: () = assert!(
    COMMAND_LINE.is_ascii() && COMMAND_LINE.len() <= 4096,
    "ASPIS_COMMAND_LINE isn't what ADR 0041 allows"
);

global_asm!(
    ".section .text.start, \"ax\"",
    ".global _start",
    "_start:",
    "    msr daifset, #0xf",
    // EL2, or nothing below works. There is no way to say so.
    "    mrs x1, CurrentEL",
    "    cmp x1, #(2 << 2)",
    "    b.ne 9f",
    "    mov x19, x0",
    // Rust code may use FP and SIMD: CPTR_EL2's RES1 bits alone, so no trap.
    "    mov x1, #0x33ff",
    "    msr cptr_el2, x1",
    "    adrp x1, el2_vectors",
    "    add x1, x1, :lo12:el2_vectors",
    "    msr vbar_el2, x1",
    "    isb",
    "    adrp x1, __bss_start",
    "    add x1, x1, :lo12:__bss_start",
    "    adrp x2, __bss_end",
    "    add x2, x2, :lo12:__bss_end",
    "1:  cmp x1, x2",
    "    b.hs 2f",
    "    str xzr, [x1], #8",
    "    b 1b",
    "2:  adrp x1, __stack_top",
    "    add x1, x1, :lo12:__stack_top",
    "    mov sp, x1",
    "    mov x0, x19",
    // Where it runs, which `loader_main` checks.
    "    adr x1, _start",
    "    bl loader_main",
    "9:  wfe",
    "    b 9b",
    "",
    // Every exception at EL2 is a bug of the loader's: say which, on a new stack.
    ".balign 2048",
    "el2_vectors:",
    ".rept 16",
    "    .balign 128",
    "    adrp x0, __stack_top",
    "    add x0, x0, :lo12:__stack_top",
    "    mov sp, x0",
    "    mrs x0, esr_el2",
    "    mrs x1, elr_el2",
    "    mrs x2, far_el2",
    "    b loader_exception",
    ".endr",
);

/// The PL011 on GPIO 14 and 15, which Trusted Firmware-A set to 115200.
struct Uart;

impl Uart {
    const DR: *mut u32 = 0xfe20_1000 as *mut u32;
    const FR: *const u32 = 0xfe20_1018 as *const u32;
    const TX_FULL: u32 = 1 << 5;
    const RX_EMPTY: u32 = 1 << 4;
    const BUSY: u32 = 1 << 3;
    /// DR: the octet came with an error, or is none but a break.
    const DAMAGED: u32 = 0xf << 8;

    fn has(flag: u32) -> bool {
        // SAFETY: the board's PL011; reading its flags changes nothing.
        unsafe { Self::FR.read_volatile() & flag != 0 }
    }

    fn wait(flag: u32) {
        while Self::has(flag) {}
    }

    fn put(octet: u8) {
        Self::wait(Self::TX_FULL);
        // SAFETY: as above, and it has room for an octet.
        unsafe { Self::DR.write_volatile(octet.into()) };
    }

    /// What was typed next, if anything was, and `Some(None)` for what came damaged.
    fn typed() -> Option<Option<u8>> {
        if Self::has(Self::RX_EMPTY) {
            return None;
        }
        // SAFETY: as above, and it has an octet, which this takes.
        let got = unsafe { Self::DR.read_volatile() };
        Some((got & Self::DAMAGED == 0).then_some(got as u8))
    }
}

impl fmt::Write for Uart {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        for b in s.bytes() {
            if b == b'\n' {
                Self::put(b'\r');
            }
            Self::put(b);
        }
        Ok(())
    }
}

macro_rules! say {
    ($($t:tt)*) => {{
        let _ = writeln!($crate::Uart, $($t)*);
    }};
}

// The stub's own too, placing the root server. After `say!`, which it uses, as it does `pages` and
// `MT_ROOT_IMAGE` below. What it says begins with "aspis stub".
#[path = "../../stub/src/root.rs"]
mod root;

mod board;

/// The memory type `root` asks [`pages`] for.
const MT_ROOT_IMAGE: u32 = MemoryType::RootServerImage as u32;

/// Zeroed pages for the root server, once: the loader's stand-in for the stub's allocator.
fn pages(memory_type: u32, bytes: usize, align: usize) -> Result<&'static mut [u8], &'static str> {
    static TAKEN: AtomicBool = AtomicBool::new(false);
    if memory_type != MT_ROOT_IMAGE
        || bytes as u64 > ROOT_MAX
        || !ROOT_AT.is_multiple_of(align as u64)
        || TAKEN.load(Ordering::Relaxed)
    {
        return Err("no place for the root server");
    }
    TAKEN.store(true, Ordering::Relaxed);
    // SAFETY: `run` checked that all of it is free RAM before it called `root::place`, and this is
    // the one time it is taken.
    Ok(unsafe { take(ROOT_AT, bytes as u64) })
}

fn stop() -> ! {
    loop {
        // SAFETY: waits for an event.
        unsafe { asm!("wfe", options(nomem, nostack)) };
    }
}

#[panic_handler]
fn panic(p: &core::panic::PanicInfo<'_>) -> ! {
    say!("aspis loader: {p}");
    crash()
}

#[unsafe(no_mangle)]
extern "C" fn loader_exception(esr: u64, elr: u64, far: u64) -> ! {
    say!("aspis loader: exception at {elr:#x}, ESR {esr:#x}, FAR {far:#x}");
    crash()
}

/// Starts the board again once somebody has pressed Enter. A crash in here does so at once.
fn crash() -> ! {
    static BEFORE: AtomicBool = AtomicBool::new(false);
    if !BEFORE.load(Ordering::Relaxed) {
        BEFORE.store(true, Ordering::Relaxed);
        give_up();
    }
    reset()
}

/// This start was asked for one time, as far as is known by now.
static ONCE: AtomicBool = AtomicBool::new(false);

/// Starts the board again, once somebody has read why. After a start for one time that is at once: the bootloader
/// has cleared its flag, so the next one is of the normal system.
fn give_up() -> ! {
    if ONCE.load(Ordering::Relaxed) {
        say!("aspis loader: this system was started for one time. The normal one starts again.");
    } else {
        board::stay();
    }
    reset()
}

fn reset() -> ! {
    Uart::wait(Uart::BUSY);
    // SAFETY: PSCI's SYSTEM_RESET, which Trusted Firmware-A answers and doesn't return from.
    unsafe { asm!("smc #0", in("x0") 0x8400_0009_u64, options(nomem, nostack)) };
    stop()
}

#[unsafe(no_mangle)]
extern "C" fn loader_main(tree: u64, here: u64) -> ! {
    say!(
        "aspis loader {}.{} at EL{}, {here:#x}; the firmware's device tree at {tree:#x}",
        VERSION >> 16,
        VERSION & 0xffff,
        handoff::current_el()
    );
    board::starts_as_usual_next();
    let why = if here != LOADER_AT {
        "it doesn't run where it was linked"
    } else {
        // SAFETY: Trusted Firmware-A enters the loader once, on one core.
        match unsafe { run(tree) } {
            Ok(never) => match never {},
            Err(why) => why,
        }
    };
    say!("aspis loader: {why}. Not entering the kernel.");
    give_up()
}

/// The SD card's controller, which nothing else uses before the kernel runs.
struct Slot;

impl Slot {
    const AT: u64 = 0xfe34_0000;
}

impl Host for Slot {
    fn read(&mut self, at: u32) -> u32 {
        // SAFETY: a register of the controller's, in the serial port's block of the tables.
        unsafe { ((Self::AT + u64::from(at)) as *const u32).read_volatile() }
    }

    fn write(&mut self, at: u32, value: u32) {
        // SAFETY: as above. `aspis_sdcard` never tells the controller to reach memory by itself.
        unsafe { ((Self::AT + u64::from(at)) as *mut u32).write_volatile(value) };
    }

    fn now_us(&mut self) -> u64 {
        let (count, freq) = counter();
        count / (freq / 1_000_000).max(1)
    }

    /// No interrupt comes here, so it is looked often.
    fn wait(&mut self, us: u64) {
        let start = self.now_us();
        while self.now_us() - start < us.min(50) {}
    }
}

/// Asks the VideoCore's firmware something, and returns the message with its answer.
///
/// It is an error if the firmware doesn't answer: it could still write its answer later, when the kernel has
/// given that memory to somebody else.
///
/// # Safety
///
/// The caches are off, since the VideoCore looks past them. `message` is memory for good that nobody else
/// uses meanwhile.
unsafe fn ask<const N: usize>(message: *mut Message<N>) -> Result<Message<N>, &'static str> {
    const READ: *const u32 = 0xfe00_b880 as *const u32;
    const READ_STATUS: *const u32 = 0xfe00_b898 as *const u32;
    const WRITE: *mut u32 = 0xfe00_b8a0 as *mut u32;
    const WRITE_STATUS: *const u32 = 0xfe00_b8b8 as *const u32;
    const FULL: u32 = 1 << 31;
    const EMPTY: u32 = 1 << 30;
    const SILENT: &str = "the firmware doesn't answer";
    const WITHIN_MS: u64 = 2_000;

    let letter = mailbox::letter(message as u64).ok_or("the firmware can't reach its memory")?;
    let start = now_ms();
    let wait = |status: *const u32, flag| {
        // SAFETY: a status register of the mailbox's; reading it changes nothing.
        while unsafe { status.read_volatile() } & flag != 0 {
            if now_ms() - start > WITHIN_MS {
                return Err(SILENT);
            }
        }
        Ok(())
    };
    wait(WRITE_STATUS, FULL)?;
    // SAFETY: the mailbox has room, and the message is in memory before its address goes in.
    unsafe {
        asm!("dsb sy", options(nostack));
        WRITE.write_volatile(letter);
    }
    loop {
        wait(READ_STATUS, EMPTY)?;
        // SAFETY: it has a letter, which this takes. Any other is an answer to nobody here.
        if unsafe { READ.read_volatile() } == letter {
            break;
        }
        if now_ms() - start > WITHIN_MS {
            return Err(SILENT);
        }
    }
    // SAFETY: the firmware is done with the message, and this is the only other user.
    Ok(unsafe {
        asm!("dsb sy", options(nostack));
        message.read_volatile()
    })
}

/// Has the firmware turn the USB-C port's controller on, and says whether it did.
///
/// # Safety
///
/// Call it once, with the caches off.
unsafe fn usb_power() -> Result<bool, &'static str> {
    static mut MESSAGE: Message<8> = Message::USB_POWER;
    // SAFETY: the caller's contract, and nobody else has the message.
    unsafe { ask(&raw mut MESSAGE) }.map(|answer| answer.has_power())
}

/// Has the firmware make a picture as large as the screen shows, if there is one.
///
/// # Safety
///
/// Call it once, with the caches off.
unsafe fn screen() -> Result<Option<Framebuffer>, &'static str> {
    static mut SIZE: Message<8> = Message::SIZE;
    static mut PICTURE: Message<32> = Message::picture(0, 0);
    // SAFETY: the caller's contract, and nobody else has the messages.
    unsafe {
        let Some((width, height)) = ask(&raw mut SIZE)?.size() else {
            return Ok(None);
        };
        let picture = &raw mut PICTURE;
        picture.write_volatile(Message::picture(width, height));
        ask(picture).map(|answer| answer.framebuffer())
    }
}

/// Up to `N` ranges, as `(base, size)`.
struct Ranges<const N: usize> {
    all: [(u64, u64); N],
    len: usize,
}

impl<const N: usize> Ranges<N> {
    const fn new() -> Self {
        Self {
            all: [(0, 0); N],
            len: 0,
        }
    }

    fn push(&mut self, base: u64, size: u64) -> Result<(), &'static str> {
        if size > 0 {
            *self.all.get_mut(self.len).ok_or("too many memory ranges")? = (base, size);
            self.len += 1;
        }
        Ok(())
    }

    fn get(&self) -> &[(u64, u64)] {
        &self.all[..self.len]
    }
}

/// The machine's counter, and how much it counts in a second.
fn counter() -> (u64, u64) {
    let (count, freq): (u64, u64);
    // SAFETY: reading the counter and its frequency has no side effects.
    unsafe {
        asm!("isb", "mrs {c}, cntpct_el0", "mrs {f}, cntfrq_el0", c = out(reg) count, f = out(reg) freq,
            options(nomem, nostack))
    };
    (count, freq)
}

/// Milliseconds since the machine's counter started.
fn now_ms() -> u64 {
    let (count, freq) = counter();
    count / (freq / 1000).max(1)
}

/// Where the loader's own memory ends: code, data and stack.
fn own_end() -> u64 {
    unsafe extern "C" {
        static __stack_top: u8;
    }
    &raw const __stack_top as u64
}

/// Writes all of the loader's own memory out of the caches.
fn clean_own_memory() {
    handoff::clean_invalidate(LOADER_AT as usize, (own_end() - LOADER_AT) as usize);
}

/// Turns the MMU and the caches on, with every address its own, for the RAM in `ram`. Returns the
/// tables, to ask what they cover.
///
/// # Safety
///
/// Call it once, at EL2, with the MMU off. After it only memory that the tables cover, and the devices that
/// they map, may be touched.
unsafe fn caches_on(ram: &[(u64, u64)]) -> Result<&'static Tables, &'static str> {
    static mut TABLES: Tables = Tables::new();
    let at = &raw mut TABLES;
    // SAFETY: called once, so this is the only reference.
    let tables = unsafe { &mut *at };
    tables.fill(at as u64, ram);
    if !tables.covers(LOADER_AT, own_end() - LOADER_AT) {
        return Err("its own memory isn't RAM");
    }
    // Everything of the loader's was written past the caches: leave no older line of it in them.
    clean_own_memory();
    // SAFETY: the tables map the loader's code, data and stack, and the serial port, where they are.
    unsafe {
        asm!(
            "msr mair_el2, {mair}",
            "msr tcr_el2, {tcr}",
            "msr ttbr0_el2, {tables}",
            "dsb ish",
            "isb",
            "tlbi alle2",
            "ic iallu",
            "dsb nsh",
            "isb",
            "mrs {t}, sctlr_el2",
            "orr {t}, {t}, #1",      // M: the MMU
            "orr {t}, {t}, #4",      // C: the data cache
            "orr {t}, {t}, #0x1000", // I: the instruction cache
            "msr sctlr_el2, {t}",
            "isb",
            mair = in(reg) paging::MAIR,
            tcr = in(reg) paging::TCR,
            tables = in(reg) at as u64,
            t = out(reg) _,
            options(nostack)
        )
    };
    Ok(tables)
}

/// The memory at `[at, at + len)`, zeroed, with nothing older of it in a cache.
///
/// # Safety
///
/// It must be RAM that nothing else uses, and taken once.
unsafe fn take(at: u64, len: u64) -> &'static mut [u8] {
    handoff::clean_invalidate(at as usize, len as usize);
    // SAFETY: the caller's contract.
    let mem = unsafe { core::slice::from_raw_parts_mut(at as *mut u8, len as usize) };
    mem.fill(0);
    mem
}

/// Everything, up to the kernel's first instruction. Returns only if it can't be entered.
///
/// # Safety
///
/// `tree` is what the firmware gave, and this runs once.
unsafe fn run(tree: u64) -> Result<core::convert::Infallible, &'static str> {
    // SAFETY: the firmware's device tree. `from_ptr` checks its magic number before it takes its
    // length from it.
    let firmware =
        unsafe { Fdt::from_ptr(tree as *const u8) }.map_err(|_| "there is no device tree")?;
    // Before all that can go wrong.
    let bootloader = firmware.find_node("/chosen/bootloader");
    let cell = |name| bootloader.and_then(|n| n.property(name)).map(|p| p.value);
    let system = aspis_rpi4::started(cell("partition"), cell("tryboot"));
    if let Some(StartedSystem { partition, once }) = system {
        ONCE.store(once, Ordering::Relaxed);
        let once = if once { ", for one time" } else { "" };
        say!("aspis loader: started from partition {partition}{once}");
    }
    let root = firmware.find_node("/").ok_or("the device tree is empty")?;
    if let Some(model) = root.property("model").and_then(|p| p.as_str()) {
        say!("aspis loader: {model}");
    }

    if !COMMAND_LINE.is_empty() {
        say!("aspis loader: kernel arguments: {COMMAND_LINE}");
    }

    // RAM, and what of it is taken.
    let mut ram = Ranges::<16>::new();
    let is_memory = |n: &fdt::node::FdtNode<'_, '_>| {
        n.property("device_type").and_then(|p| p.as_str()) == Some("memory")
    };
    for node in root.children().filter(is_memory) {
        for r in node.reg().ok_or("a memory node has no reg")? {
            let (base, size) = (r.starting_address as u64, r.size.unwrap_or(0) as u64);
            say!("aspis loader: RAM {base:#x}, {} KiB", size >> 10);
            ram.push(base, size)?;
        }
    }
    let mut reserved = Ranges::<32>::new();
    reserved.push(FIRMWARE.0, FIRMWARE.1)?;
    for r in firmware.memory_reservations() {
        reserved.push(r.address() as u64, r.size() as u64)?;
    }
    if let Some(node) = firmware.find_node("/reserved-memory") {
        for child in node.children() {
            for r in child.reg().into_iter().flatten() {
                reserved.push(r.starting_address as u64, r.size.unwrap_or(0) as u64)?;
            }
        }
    }
    // SAFETY: the caches are still off, and the firmware's tree says that this is there.
    unsafe { board::keep_settings(&firmware) };
    for (base, size) in reserved.get() {
        say!("aspis loader: reserved {base:#x}, {size:#x} bytes");
    }

    let chosen = firmware
        .find_node("/chosen")
        .ok_or("there is no initial image")?;
    let prop = |name| chosen.property(name).map(|p| p.value);
    let (image_at, image_len) = prop("linux,initrd-start")
        .zip(prop("linux,initrd-end"))
        .and_then(|(start, end)| aspis_rpi4::initrd(start, end))
        .ok_or("there is no initial image")?;
    say!("aspis loader: initial image at {image_at:#x}, {image_len} bytes");
    let image_span = image_len
        .checked_next_multiple_of(PAGE_SIZE)
        .ok_or("the initial image has no end")?;

    let kernel = elf::Kernel::parse(KERNEL).map_err(|e| {
        say!("aspis loader: kernel ELF: {e:?}");
        "the kernel it carries is not a valid ELF"
    })?;
    // `build` refuses places that aren't free RAM, or that overlap, so it comes before anything is
    // written to them: first with all the room the root server may take. The loader itself is
    // among them for that, and is free RAM again for the kernel.
    let own_len = own_end().next_multiple_of(PAGE_SIZE) - LOADER_AT;
    let own = |root_len, keys: &BootKeys| {
        // Free RAM, if there is no such page.
        let key_kind = match keys.disk {
            Some(_) => MemoryType::BootKeys,
            None => MemoryType::Usable,
        };
        [
            (LOADER_AT, own_len, MemoryType::Usable),
            (KERNEL_AT, kernel.span, MemoryType::KernelImage),
            (INFO_AT, INFO_LEN, MemoryType::BootInformation),
            (TREE_AT, TREE_LEN, MemoryType::BootInformation),
            (DISK_KEY_AT, PAGE_SIZE, key_kind),
            (ROOT_AT, root_len, MemoryType::RootServerImage),
            (image_at, image_span, MemoryType::InitialImage),
            (PANIC_AT, PANIC_LEN, MemoryType::PanicRegion),
        ]
    };
    const OWN: usize = 8;
    // And the picture's memory, which is none of the loader's.
    let placed = |root_len, keys: &BootKeys, picture: Option<Framebuffer>| {
        let mut all = [(0, 0, MemoryType::Framebuffer); OWN + 1];
        all[..OWN].copy_from_slice(&own(root_len, keys));
        if let Some(p) = picture {
            (all[OWN].0, all[OWN].1) = (p.base, p.size);
        }
        (all, OWN + usize::from(picture.is_some()))
    };
    let mut map = [MemoryRange {
        base: 0,
        pages: 0,
        kind: 0,
        uefi_type: 0,
        uefi_attributes: 0,
    }; MAX_RANGES];
    let mut build = |root_len, keys: &BootKeys, picture: Option<Framebuffer>| {
        let (placed, n) = placed(root_len, keys, picture);
        memmap::build(ram.get(), reserved.get(), &placed[..n], &mut map).map_err(|e| {
            say!("aspis loader: memory map: {e:?}");
            "there is no memory map"
        })
    };
    let no_keys = BootKeys::default();
    build(ROOT_MAX, &no_keys, None)?;

    // SAFETY: once, and the caches are off.
    let usb = unsafe { usb_power() }?;
    if !usb {
        say!("aspis loader: the USB-C port's controller gets no power");
    }
    // SAFETY: as above.
    let mut picture = unsafe { screen() }?;
    match &picture {
        Some(p) => say!(
            "aspis loader: a picture of {} x {} at {:#x}, {} bytes",
            p.width,
            p.height,
            p.base,
            p.size
        ),
        None => say!("aspis loader: no screen"),
    }
    // One that isn't in the VideoCore's memory isn't the kernel's to draw in.
    if picture.is_some() && build(ROOT_MAX, &no_keys, picture).is_err() {
        picture = None;
    }

    // From here on the firmware's device tree isn't read.
    // SAFETY: once, at EL2, and what is touched after it is checked against the tables.
    let tables = unsafe { caches_on(ram.get()) }?;
    if own(ROOT_MAX, &no_keys)
        .iter()
        .any(|&(at, len, _)| !tables.covers(at, len))
    {
        return Err("some of its places aren't mapped");
    }

    // The initial image: the firmware wrote it past the caches. What follows it in its last page
    // goes to the root server with it, so it is cleared.
    handoff::clean_invalidate(image_at as usize, image_span as usize);
    // SAFETY: free RAM, as `build` checked, which the firmware filled and nobody else has.
    let image_mem =
        unsafe { core::slice::from_raw_parts_mut(image_at as *mut u8, image_span as usize) };
    let (image, rest) = image_mem.split_at_mut(image_len as usize);
    rest.fill(0);
    let started = now_ms();
    let digest: [u8; 64] = Sha512::digest(&*image).into();
    say!(
        "aspis loader: hashed it in {} ms: {:02x}{:02x}{:02x}{:02x}...",
        now_ms() - started,
        digest[0],
        digest[1],
        digest[2],
        digest[3]
    );
    // ADR 0040, rule 2. No build of the loader waives it.
    if digest != INITFS_DIGEST {
        return Err("the initial image doesn't match the digest it carries");
    }
    let root = root::place(image)?.ok_or("the initial image has no root server")?;

    let card = board::card()?;
    // SAFETY: once, with the caches on, and `build` checked its place.
    let keys = unsafe { board::key_page(image) }?;
    let ranges = build(root.span.len() as u64, &keys, picture)?;

    // SAFETY: free RAM, as `build` checked, and nobody else's.
    let (kernel_mem, info_mem, tree_mem) = unsafe {
        (
            take(KERNEL_AT, kernel.span),
            take(INFO_AT, INFO_LEN),
            take(TREE_AT, TREE_LEN),
        )
    };
    kernel.load(kernel_mem, KERNEL_VIRTUAL_BASE).map_err(|e| {
        say!("aspis loader: kernel ELF: {e:?}");
        "couldn't load and relocate the kernel"
    })?;
    let entry = KERNEL_AT + (kernel.entry - kernel.link_base);
    let found = Found { card, usb };
    let tree_len =
        tree::write(tree_mem, found).map_err(|_| "the kernel's device tree doesn't fit")?;
    let placement = KernelPlacement {
        physical_base: KERNEL_AT,
        virtual_base: KERNEL_VIRTUAL_BASE,
        slide: KERNEL_VIRTUAL_BASE.wrapping_sub(kernel.link_base),
        size: kernel.span,
    };
    let image = InitialImage {
        base: image_at,
        size: image_len,
        digest,
        check: initfs_check::MATCHED,
    };
    let info_len = write_info(
        info_mem,
        &map[..ranges],
        &placement,
        tree_len as u64,
        &image,
        &root.record,
        &keys,
        picture,
        system,
    )
    .map_err(|_| "the boot information doesn't fit")?;

    // As the kernel reads them. It has no way to say what is wrong with either.
    let info = BootInfo::parse(&info_mem[..info_len]).map_err(|e| {
        say!("aspis loader: boot information: {e:?}");
        "the boot information is wrong"
    })?;
    if info.device_tree() != Some((TREE_AT, tree_len as u64))
        || info.command_line() != COMMAND_LINE.as_bytes()
        || info.kernel_placement() != placement
        || info.memory_map().len() != ranges
        || info.initial_image() != Some(image)
        || info.root_server_image() != Some(Ok(root.record))
        || info.boot_keys() != keys
        || info.panic_region() != Some(PANIC)
        || info.framebuffer() != picture
        || info.started_system() != system
        || Fdt::new(&tree_mem[..tree_len]).is_err()
    {
        return Err("the boot information doesn't read back as written");
    }
    for r in info.memory_map().iter() {
        say!(
            "aspis loader: {:#010x}..{:#011x} {:?}",
            r.base,
            r.end().unwrap_or(0),
            r.memory_type()
        );
    }
    say!(
        "aspis loader: kernel at {KERNEL_AT:#x}, {} KiB; entering it at {entry:#x}",
        kernel.span >> 10
    );

    // Nothing here touches the panic region.
    for (at, len, _) in own(root.span.len() as u64, &keys)
        .iter()
        .filter(|p| p.0 != PANIC_AT)
    {
        handoff::clean_invalidate(*at as usize, *len as usize);
    }
    Uart::wait(Uart::BUSY);
    board::watch();
    // SAFETY: the kernel is loaded and relocated, and the boot information complete; they, the root
    // server, the initial image and the pages with keys are in memory and not in a cache.
    unsafe { handoff::enter_kernel(entry, INFO_AT) }
}

const PANIC: PanicRegion = PanicRegion {
    address: PANIC_AT,
    size: PANIC_LEN,
};

#[allow(clippy::too_many_arguments)] // a record each
fn write_info(
    mem: &mut [u8],
    map: &[MemoryRange],
    placement: &KernelPlacement,
    tree_len: u64,
    image: &InitialImage,
    root: &RootServerImage,
    keys: &BootKeys,
    picture: Option<Framebuffer>,
    system: Option<StartedSystem>,
) -> Result<usize, bootinfo::Full> {
    let mut w = Writer::new(mem)?;
    w.record(kind::COMMAND_LINE, &[COMMAND_LINE.as_bytes()])?;
    w.record(kind::KERNEL_PLACEMENT, &[&placement.to_bytes()])?;
    w.record(
        kind::DEVICE_TREE,
        &[&TREE_AT.to_le_bytes(), &tree_len.to_le_bytes()],
    )?;
    w.record(kind::INITIAL_IMAGE, &[&image.to_bytes()])?;
    let mut payload = [0; RootServerImage::MAX_LEN];
    let n = root.write(&mut payload);
    w.record(kind::ROOT_SERVER_IMAGE, &[&payload[..n]])?;
    w.record(kind::PANIC_REGION, &[&PANIC.to_bytes()])?;
    if let Some(p) = picture {
        w.record(kind::FRAMEBUFFER, &[&p.to_bytes()])?;
    }
    if *keys != BootKeys::default() {
        w.record(kind::BOOT_KEYS, &[&keys.to_bytes()])?;
    }
    if let Some(s) = system {
        w.record(kind::STARTED_SYSTEM, &[&s.to_bytes()])?;
    }
    let mut vendor = [0; 64];
    let name = b"Trusted Firmware-A on a Raspberry Pi 4";
    vendor[..name.len()].copy_from_slice(name);
    let stub = Stub {
        version: VERSION,
        start: start::NO_UEFI,
        entered_el: handoff::current_el(),
        firmware_revision: 0,
        firmware_vendor: vendor,
    };
    w.record(kind::STUB, &[&stub.to_bytes()])?;
    let slot = w.memory_map_slot(map.len())?;
    for (out, r) in w.slot(slot).as_chunks_mut().0.iter_mut().zip(map) {
        r.write(out);
    }
    Ok(w.finish())
}
