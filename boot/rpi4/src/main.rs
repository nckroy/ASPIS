// SPDX-FileCopyrightText: 2026 Timothy Middelkoop
// SPDX-License-Identifier: MPL-2.0

//! The Raspberry Pi 4's loader: what the UEFI stub does (`boot/stub`), on a board without UEFI.
//!
//! The Pi's firmware puts it at 0x80000 as if it were Linux, and Trusted Firmware-A enters it at EL2
//! with the device tree's address in `x0` and the serial port set up. It works out the memory map,
//! places and relocates the kernel it carries, writes the boot information (ADR 0041) and a device
//! tree the kernel can read ([`aspis_rpi4::tree`]), reads both back as the kernel will, and enters
//! the kernel at EL1.
//!
//! It runs on one core with the MMU and the caches off, so all memory is device memory to it:
//! unaligned accesses fault, and it uses no atomics. It hands over no initial image yet.
//!
//! What goes wrong is said on the serial port, and then it stops.

#![no_std]
#![no_main]

use core::arch::{asm, global_asm};
use core::fmt::{self, Write as _};

use aspis_rpi4::{
    FIRMWARE, INFO_AT, INFO_LEN, KERNEL_AT, TREE_AT, TREE_LEN,
    memmap::{self, MAX_RANGES},
    tree,
};
use bootinfo::{BootInfo, KernelPlacement, MemoryRange, MemoryType, Stub, Writer, kind};
use fdt::Fdt;

// The stub's own, unchanged: placing the kernel, and leaving EL2 for it.
#[path = "../../stub/src/elf.rs"]
mod elf;
#[path = "../../stub/src/handoff.rs"]
mod handoff;

const VERSION: u32 = 1; // 0.1
/// The kernel's virtual base, as the stub has it (ADR 0035, rule 4).
const KERNEL_VIRTUAL_BASE: u64 = 0xffff_8000_0000_0000;

/// The kernel's ELF, embedded by the build.
static KERNEL: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/kernel.elf"));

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
    // Where it runs, for a check that it is where it was linked.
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
    const BUSY: u32 = 1 << 3;

    fn wait(flag: u32) {
        // SAFETY: the board's PL011; reading its flags changes nothing.
        while unsafe { Self::FR.read_volatile() } & flag != 0 {}
    }
}

impl fmt::Write for Uart {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        for b in s.bytes() {
            if b == b'\n' {
                self.write_str("\r")?;
            }
            Self::wait(Self::TX_FULL);
            // SAFETY: as above, and it has room for an octet.
            unsafe { Self::DR.write_volatile(b.into()) };
        }
        Ok(())
    }
}

macro_rules! say {
    ($($t:tt)*) => {{
        let _ = writeln!(Uart, $($t)*);
    }};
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
    stop()
}

#[unsafe(no_mangle)]
extern "C" fn loader_exception(esr: u64, elr: u64, far: u64) -> ! {
    say!("aspis loader: exception at {elr:#x}, ESR {esr:#x}, FAR {far:#x}");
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
    // SAFETY: Trusted Firmware-A enters the loader once, on one core.
    let why = match unsafe { run(tree) } {
        Ok(never) => match never {},
        Err(why) => why,
    };
    say!("aspis loader: {why}. Not entering the kernel.");
    stop()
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

/// The memory at `[at, at + len)`, zeroed, with nothing of it in a cache: the loader writes past
/// the caches, so a line left there from before could come back over what it wrote.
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
    let root = firmware.find_node("/").ok_or("the device tree is empty")?;
    if let Some(model) = root.property("model").and_then(|p| p.as_str()) {
        say!("aspis loader: {model}");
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
    for (base, size) in reserved.get() {
        say!("aspis loader: reserved {base:#x}, {size:#x} bytes");
    }

    let kernel = elf::Kernel::parse(KERNEL).map_err(|e| {
        say!("aspis loader: kernel ELF: {e:?}");
        "the kernel it carries is not a valid ELF"
    })?;
    // `build` refuses places that aren't free RAM, so it comes before anything is written to them.
    let placed = [
        (KERNEL_AT, kernel.span, MemoryType::KernelImage),
        (INFO_AT, INFO_LEN, MemoryType::BootInformation),
        (TREE_AT, TREE_LEN, MemoryType::BootInformation),
    ];
    let mut map = [MemoryRange {
        base: 0,
        pages: 0,
        kind: 0,
        uefi_type: 0,
        uefi_attributes: 0,
    }; MAX_RANGES];
    let ranges = memmap::build(ram.get(), reserved.get(), &placed, &mut map).map_err(|e| {
        say!("aspis loader: memory map: {e:?}");
        "there is no memory map"
    })?;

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
    let tree_len = tree::write(tree_mem).map_err(|_| "the kernel's device tree doesn't fit")?;
    let placement = KernelPlacement {
        physical_base: KERNEL_AT,
        virtual_base: KERNEL_VIRTUAL_BASE,
        slide: KERNEL_VIRTUAL_BASE.wrapping_sub(kernel.link_base),
        size: kernel.span,
    };
    let info_len = write_info(info_mem, &map[..ranges], &placement, tree_len as u64)
        .map_err(|_| "the boot information doesn't fit")?;

    // As the kernel reads them. It has no way to say what is wrong with either.
    let info = BootInfo::parse(&info_mem[..info_len]).map_err(|e| {
        say!("aspis loader: boot information: {e:?}");
        "the boot information is wrong"
    })?;
    if info.device_tree() != Some((TREE_AT, tree_len as u64))
        || info.kernel_placement() != placement
        || info.memory_map().len() != ranges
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

    for (at, len, _) in placed {
        handoff::clean_invalidate(at as usize, len as usize);
    }
    Uart::wait(Uart::BUSY);
    // SAFETY: the kernel is loaded and relocated, and the boot information complete; both are in
    // memory and not in a cache.
    unsafe { handoff::enter_kernel(entry, INFO_AT) }
}

fn write_info(
    mem: &mut [u8],
    map: &[MemoryRange],
    placement: &KernelPlacement,
    tree_len: u64,
) -> Result<usize, bootinfo::Full> {
    let mut w = Writer::new(mem)?;
    w.record(kind::KERNEL_PLACEMENT, &[&placement.to_bytes()])?;
    w.record(
        kind::DEVICE_TREE,
        &[&TREE_AT.to_le_bytes(), &tree_len.to_le_bytes()],
    )?;
    let mut vendor = [0; 64];
    let name = b"Trusted Firmware-A on a Raspberry Pi 4";
    vendor[..name.len()].copy_from_slice(name);
    let stub = Stub {
        version: VERSION,
        start: 0, // none of the ways the format knows, which are all UEFI's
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
