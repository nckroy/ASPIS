// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The ASPIS kernel. From milestone M1 ("first light") it boots, turns on
//! the MMU, finds the UART in the device tree, draws its console as text on
//! the boot framebuffer from the first message, keeps a log ring, and
//! reports a panic on both (ADRs 0009, 0041 and 0042). From M2's chunk C10
//! it runs on its own page tables, W^X from the first instruction, divides
//! memory into what it keeps and untyped memory for the root server, and
//! makes user address spaces from untyped memory, reaching user memory only
//! by a software walk (ADR 0048). From C11 it names every object by a
//! capability, in capability spaces with seL4's derivation tree, and gives
//! all of untyped memory to the boot capability space (ADR 0049). From C13a
//! it drives the interrupt controller, GICv2 or GICv3, takes its own
//! software-generated interrupts, keeps its clock on the virtual count, arms
//! the virtual timer only for a deadline, and stops the other cores when it
//! panics (ADRs 0007, 0051, 0052 and 0055). From C12 it has threads, which
//! run at EL0 on MCS scheduling contexts with fixed priorities, makes the
//! root server's first thread, and brings the other cores up through PSCI,
//! each running its own threads under one kernel lock (ADRs 0047, 0051,
//! 0052 and 0061).
//!
//! The root server, and everything that runs on top of the kernel, come in
//! later chunks of M2, and in M3.

#![no_std]
#![no_main]

// C12 to C17a build on it.
mod cap;
mod console;
// C70's debugging support: the panic symbol table and the backtrace.
mod debug;
mod entry;
mod exceptions;
// C24's boot framebuffer object: who draws on the screen.
mod framebuffer;
#[cfg(aspis_test_build)]
mod framebuffer_tests;
// C14's IPC, which C17a's system calls reach (`syscall`); a few of its
// helpers only the in-QEMU tests use.
#[cfg_attr(not(aspis_test_build), allow(dead_code))]
mod ipc;

// C13b's calls reach it through C17a's system calls (`syscall`); some of
// it only the in-QEMU tests use.
#[cfg_attr(not(aspis_test_build), allow(dead_code))]
mod irq;
// C16's jobs, which C17a's system calls reach (`syscall`).
mod job;
// The kernel interface library's image (C17a).
mod library;
mod log;
// The log ring object, read through a capability (C17a).
mod log_ring;
mod mm;
mod mmio;
mod panic_region;
// C72's power control: turning the machine off, and resetting it.
mod power;
// The root server's boot build (C17b): its image object, start area,
// address space, mappings, startup block and first thread.
mod root;
#[cfg(aspis_test_build)]
mod root_fault_tests;
#[cfg(aspis_test_build)]
mod root_tests;
// C12's threads and scheduling, which the boot and C17a's thread and
// scheduling calls reach (`syscall`).
mod sched;
mod settings;
mod smp;
// C20a's SMMUv3: off, with every stream aborting, from the boot until the
// root server sets it up; and its devices.
mod smmu;
// C17a's system-call dispatch table.
mod syscall;
#[cfg(aspis_test_build)]
mod testing;
// The scheduler arms the timer for its deadlines (C12); some of the rest
// only the in-QEMU tests use.
#[cfg_attr(not(aspis_test_build), allow(dead_code))]
mod timer;
mod uart;
// C15's memory objects, mappings and faults, which the fault path, the
// boot and C17a's system calls reach (`syscall`); a few of its helpers
// only the in-QEMU tests use.
#[cfg_attr(not(aspis_test_build), allow(dead_code))]
mod vm;

use aspis_version::NAME;
use bootinfo::{BootInfo, MemoryType, initfs_check, start};
use console::Console;
use core::cell::UnsafeCell;
use core::fmt::Write as _;
use core::panic::PanicInfo;
use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use ksched::smp::stop::State;

struct ConsoleSlot(UnsafeCell<Option<Console>>);
// SAFETY: the kernel lock guards it: every log record is written under the
// lock (`log`), with exceptions masked. The panic path draws without the
// lock, after it has stopped the other cores or waited a bounded time.
unsafe impl Sync for ConsoleSlot {}
static CONSOLE: ConsoleSlot = ConsoleSlot(UnsafeCell::new(None));

/// Runs `f` on the framebuffer console, if there is one and the kernel
/// still draws on it (ADR 0009, rule 4; ADR 0042, rule 6).
pub fn with_console(f: impl FnOnce(&mut Console)) {
    if framebuffer::state() != framebuffer::State::Kernel {
        return;
    }
    // SAFETY: under the kernel lock (see `ConsoleSlot`), and no reentry
    // except from the panic path, which doesn't come back.
    if let Some(c) = unsafe { (*CONSOLE.0.get()).as_mut() } {
        f(c);
    }
}

/// Set when `test.panic` asked for a panic, so the panic path halts and
/// leaves the report on screen instead of ending the run.
static FORCED_PANIC: AtomicBool = AtomicBool::new(false);

/// `test.panic=fault`'s data abort at EL1, so the forced panic comes
/// through the exception path, whose report starts its backtrace at the
/// interrupted frame and names `elr` and `lr` (ADR 0061, rule 2; kernel
/// specification K68). Not inlined, so `elr` is in this function and `lr`
/// in `kernel_main`.
#[cfg(aspis_test_build)]
#[inline(never)]
fn forced_fault() -> u64 {
    // SAFETY: the address is in the user half's first page, which no table
    // maps, so the load takes a translation fault at EL1 and reads no
    // memory; the kernel reports the exception and panics
    // (`exceptions::aspis_exception`), so this never returns.
    unsafe { core::ptr::read_volatile(core::ptr::without_provenance::<u64>(0x8)) }
}

pub fn halt() -> ! {
    loop {
        // SAFETY: waiting for an event, with exceptions masked.
        unsafe { core::arch::asm!("wfe", options(nomem, nostack)) };
    }
}

/// The boot information at `addr`, and its length.
///
/// # Safety
///
/// `addr` must be where the stub put the boot information, as the current
/// tables map it: through the boot window, then the direct map.
unsafe fn boot_info(addr: u64) -> Option<(BootInfo<'static>, u64)> {
    if addr == 0 {
        return None;
    }
    // SAFETY: the header's first 32 bytes are readable; its total length
    // says how many more are.
    let header = unsafe { core::slice::from_raw_parts(addr as *const u8, bootinfo::HEADER_LEN) };
    let total = u32::from_le_bytes(header[16..20].try_into().ok()?) as usize;
    if !(bootinfo::HEADER_LEN..=1 << 20).contains(&total) {
        return None;
    }
    // SAFETY: as above.
    let all = unsafe { core::slice::from_raw_parts(addr as *const u8, total) };
    Some((BootInfo::parse(all).ok()?, total as u64))
}

/// The device tree at `addr`, `len` bytes, as the current tables map it.
/// Only those bytes are read, whatever the tree's header says.
///
/// # Safety
///
/// `addr` must be where the stub copied the device tree, and `len` its
/// length, from the boot information.
unsafe fn device_tree(addr: u64, len: u64) -> Option<fdt::Fdt<'static>> {
    // SAFETY: as the caller promises; the stub copied it into memory it
    // reserved, which the kernel keeps.
    let bytes = unsafe { core::slice::from_raw_parts(addr as *const u8, len as usize) };
    fdt::Fdt::new(bytes).ok()
}

/// Maps the boot information at physical address `pa` in the boot window,
/// and reads it: its header first, for its length.
fn map_boot_info(pa: u64) -> Option<(BootInfo<'static>, u64)> {
    use mm::boot_window::map_ro;
    if pa == 0 {
        return None;
    }
    let head = map_ro(pa, bootinfo::HEADER_LEN as u64)?;
    // SAFETY: the header's bytes, which the boot window maps.
    let header = unsafe { core::slice::from_raw_parts(head as *const u8, bootinfo::HEADER_LEN) };
    let total = u32::from_le_bytes(header[16..20].try_into().ok()?) as u64;
    if !(bootinfo::HEADER_LEN as u64..=1 << 20).contains(&total) {
        return None;
    }
    let va = map_ro(pa, total)?;
    // SAFETY: the whole boot information, which the boot window maps.
    unsafe { boot_info(va) }
}

#[unsafe(no_mangle)]
pub extern "C" fn kernel_main(boot_info_phys: u64) -> ! {
    exceptions::install();
    // The bootstrap tables map only the kernel's image: the boot
    // information, the device tree and the UART are reached through the
    // boot window until the kernel's own tables exist.
    let Some((info, info_len)) = map_boot_info(boot_info_phys) else {
        // Nowhere to report it yet: no UART is known without the boot
        // information's device tree.
        halt()
    };

    // The device tree, and the UART it names, in the boot window.
    let fdt = info.device_tree().and_then(|(pa, len)| {
        let va = mm::boot_window::map_ro(pa, len)?;
        // SAFETY: the device tree's address and length, from the boot
        // information, which the boot window now maps.
        unsafe { device_tree(va, len) }
    });
    if let Some(f) = &fdt {
        uart::init(f, mm::boot_window::map_device);
    }

    // The kernel's own tables (ADR 0048). After this the boot window is
    // gone: the boot information and the device tree are read again from
    // the direct map, and the old bindings are shadowed, so no pointer into
    // the window survives.
    let moved = mm::init(
        (boot_info_phys, boot_info_phys + info_len),
        &info,
        fdt.as_ref(),
    );
    // SAFETY: `mm::init` returns the boot information's direct-map address.
    let Some((info, _)) = (unsafe { boot_info(moved.boot_info) }) else {
        panic!("the boot information isn't in the direct map");
    };
    // SAFETY: and the device tree's.
    let fdt = moved
        .device_tree
        .zip(info.device_tree())
        .and_then(|(va, (_, len))| unsafe { device_tree(va, len) });
    // Later chunks make their boot objects here, before the seal.
    mm::seal();

    // The kernel arguments (ADR 0041, rule 5).
    let mut notes: [Option<settings::Note<'static>>; 16] = [None; 16];
    let mut n_notes = 0;
    #[cfg_attr(not(aspis_test_build), allow(unused_mut))]
    let mut s = settings::read(info.command_line(), |note| {
        if n_notes < notes.len() {
            notes[n_notes] = Some(note);
            n_notes += 1;
        }
    });
    log::configure(s.log_size, s.log_level, s.console_uart, s.console_fb);
    // Once a panic has left its report, `test.panic=reset` boots on (C73).
    #[cfg(aspis_test_build)]
    if s.test_panic_reset {
        s.test_panic = panic_region::testing::asked();
        testing::keeps::check(s.test_panic);
    }
    #[cfg(aspis_test_build)]
    if s.test_on_panic_halt {
        testing::set_on_panic_halt();
    }
    if s.test_panic {
        FORCED_PANIC.store(true, Ordering::Relaxed);
    }
    #[cfg(aspis_test_build)]
    if let Some(Some(kargs::Value::Bare(only))) =
        kargs::lookup(info.command_line(), "test.only").value
    {
        testing::set_only(only);
    }
    #[cfg(aspis_test_build)]
    if let Some(Some(kargs::Value::Bare(id))) =
        kargs::lookup(info.command_line(), "test.build-id").value
    {
        testing::set_build_id(id);
    }
    #[cfg(aspis_test_build)]
    if kargs::lookup(info.command_line(), "test.keep-core").count > 0 {
        testing::set_keep_core();
    }
    #[cfg(aspis_test_build)]
    if kargs::lookup(info.command_line(), "test.disk-key").count > 0 {
        testing::set_disk_key();
    }
    #[cfg(aspis_test_build)]
    if kargs::lookup(info.command_line(), "test.slot-key").count > 0 {
        testing::set_slot_key();
    }

    // The console, from the first message (ADR 0009, rule 1).
    // There is a console whenever there is a framebuffer, so a panic can
    // reach it even with `console=uart` (ADR 0042, rule 7). The kernel
    // draws its log there only if `console` includes `fb`.
    if let (Some(fb), Some(base)) = (info.framebuffer(), moved.framebuffer) {
        // The framebuffer is in the device window now.
        let fb = bootinfo::Framebuffer { base, ..fb };
        // SAFETY: at boot, before the other cores start; nothing else holds
        // the slot yet.
        unsafe { *CONSOLE.0.get() = Console::new(fb, s.cell) };
    }
    if s.console_fb {
        with_console(|c| {
            c.clear();
            c.title(NAME, "first light");
            c.logo();
        });
    }

    klog!(Notice, "kernel", "{NAME}: first light");
    report_boot(&info, &s, fdt.is_some());
    // Whether an earlier boot left its panic's report (C73; ADR 0082, rule
    // 8).
    panic_region::log(moved.panic_region);
    // The panic symbol table the stub carried, checked once the direct map
    // exists and published before the other cores start (C70; K68).
    debug::symbols::init(&info);
    for note in notes.iter().flatten() {
        match *note {
            settings::Note::Error { offset } => klog!(
                Warning,
                "args",
                "the kernel arguments have an error at byte {offset}; only those before it count"
            ),
            settings::Note::Repeated(k) => klog!(
                Notice,
                "args",
                "{k} appears more than once; the last one counts"
            ),
            settings::Note::BadValue(k) => klog!(
                Warning,
                "args",
                "{k} has a value the kernel doesn't accept; ignored"
            ),
            settings::Note::ForRootServer(k) => klog!(Info, "args", "{k} is for the root server"),
            settings::Note::Ignored(k) => klog!(Notice, "args", "unknown argument {k}, ignored"),
        }
    }

    // The interrupt controller and the timer (C13a). Interrupts stay
    // masked, except in the kernel's windows, and the timer is armed only
    // for a deadline.
    irq::init(fdt.as_ref(), info.stub().map(|stub| stub.entered_el));
    smmu::init(fdt.as_ref());
    timer::init(fdt.as_ref());
    // The scheduler on the boot core, and the first thread (C12). From here
    // the boot core holds the kernel lock whenever it runs kernel code.
    sched::init(fdt.as_ref(), s.sched_scale);
    // The root server's first thread: its spaces, IPC buffer and registers
    // (C17b). It stays suspended until every core is up.
    root::start_thread();
    // The firmware's PSCI, for the other cores (K21).
    smp::init(fdt.as_ref());

    // The tests of one core run before the others start: they use the
    // other cores' interfaces, and send them SGIs, while those are off.
    #[cfg(aspis_test_build)]
    if s.test_panic {
        // Calls for the forced panic's report to show (C71).
        testing::ring::before_forced_panic();
    } else if !testing::fuzz::note(info.kernel_placement().virtual_base, info.command_line())
        && !testing::boot::note(info.command_line())
    {
        testing::run(testing::Phase::BootCore);
    }

    // The other cores, through PSCI (ADR 0052, rule 1). Each idles until a
    // thread is ready on its run queue.
    smp::start_secondaries();
    notice();

    // With every core up, and each waiting for the kernel lock, which the
    // boot core holds: so the stop must reach cores that spin for it.
    if s.test_panic {
        #[cfg(aspis_test_build)]
        if let Some(to) = s.test_panic_screen {
            framebuffer::before_forced_panic(to);
        }
        #[cfg(aspis_test_build)]
        if s.test_panic_fault {
            let _ = forced_fault();
        }
        panic!("forced by test.panic, to show the panic path");
    }
    // A power-off or a reset, with nothing above the kernel (C72).
    #[cfg(aspis_test_build)]
    if let Some(test) = s.test_power {
        power::testing::run(test);
    }
    // Whether the machine shows what is written into the framebuffer.
    #[cfg(aspis_test_build)]
    if testing::pictures::noted() {
        testing::pictures::run();
    }

    #[cfg(aspis_test_build)]
    if !testing::boot::noted() {
        testing::run(testing::Phase::AllCores);
        testing::exit(0);
    }

    // The root server (C19), last: its startup block is complete once no
    // other core will come online.
    root::resume_thread();
    // The boot core's scheduler, on its entry stack, as every core's: it
    // runs the first thread, and idles when no thread is ready.
    sched::run::enter()
}

/// Writes the version's name, the copyright line and the rights legend (ADR
/// 0023, rule 5; ADR 0101, rule 4): after the lines of the kernel's own
/// start, which would scroll it off a small screen, and before any server
/// runs. Each line is a record, as all the console's text is
/// (`klog::screen::replay`).
fn notice() {
    let mut columns = aspis_version::WIDTH;
    with_console(|c| columns = columns.min(c.grid().0 as usize));
    for line in aspis_version::lines(columns) {
        klog!(Notice, "kernel", "{line}");
    }
}

fn report_boot(info: &BootInfo<'_>, s: &settings::Settings, have_dt: bool) {
    if let Some(stub) = info.stub() {
        let how = match stub.start {
            start::GRUB_LINUX => "GRUB linux",
            start::CHAINLOADER_OR_DIRECT => "chainloader or direct boot",
            start::NO_UEFI => "firmware without UEFI",
            _ => "unknown",
        };
        klog!(
            Info,
            "boot",
            "stub {}.{}, started by {how}, entered at EL{}; firmware {} {:#x}",
            stub.version >> 16,
            stub.version & 0xffff,
            stub.entered_el,
            stub.vendor(),
            stub.firmware_revision
        );
    }
    let k = info.kernel_placement();
    klog!(
        Info,
        "boot",
        "kernel at physical {:#x}, virtual {:#x}, {} KiB",
        k.physical_base,
        k.virtual_base,
        k.size / 1024
    );
    let (mut usable, mut ranges) = (0u64, 0usize);
    for r in info.memory_map().iter() {
        ranges += 1;
        if r.memory_type() == Some(MemoryType::Usable) {
            usable += r.pages * bootinfo::PAGE_SIZE;
        }
    }
    klog!(
        Info,
        "boot",
        "memory map: {ranges} ranges, {} MiB usable",
        usable >> 20
    );
    let m = mm::report();
    klog!(
        Info,
        "memory",
        "{} MiB untyped in {} pieces, {} device pieces; {} KiB of boot pages; direct map {} MiB; {}-bit ASIDs; {}",
        m.untyped_bytes >> 20,
        m.ram_pieces,
        m.device_pieces,
        m.boot_pages_bytes >> 10,
        m.direct_map_bytes >> 20,
        m.asid_bits,
        if m.pan {
            "PAN on"
        } else {
            "PAN not implemented"
        }
    );
    klog!(
        Info,
        "memory",
        "boot capability space: {} untyped capabilities; {} boot piece in the root job's store",
        m.untyped_caps,
        m.store_boot_pieces
    );
    if m.dropped_pieces > 0 {
        klog!(
            Warning,
            "memory",
            "{} untyped pieces ({} MiB) didn't fit the boot capability space and go unused",
            m.dropped_pieces,
            m.dropped_bytes >> 20
        );
    }
    if m.ranges_left_out > 0 {
        klog!(
            Notice,
            "memory",
            "{} memory ranges don't fit the root server's startup block, so it can't tell where the untyped pieces in them lie",
            m.ranges_left_out
        );
    }
    if m.above_direct_limit > 0 {
        klog!(
            Warning,
            "memory",
            "{} MiB of RAM lie beyond the direct map's reach and go unused",
            m.above_direct_limit >> 20
        );
    }
    match info.initial_image() {
        Some(i) => klog!(
            Info,
            "boot",
            "initial image: {} KiB at {:#x}, SHA-512 {:02x}{:02x}{:02x}{:02x}..., {}",
            i.size / 1024,
            i.base,
            i.digest[0],
            i.digest[1],
            i.digest[2],
            i.digest[3],
            match i.check {
                initfs_check::MATCHED => "matches aspis.efi",
                initfs_check::WAIVED => "check waived by a test build",
                _ => "unknown check result",
            }
        ),
        None => klog!(Warning, "boot", "no initial image"),
    }
    match info.seed() {
        // ADR 0041, rule 4: the kernel never reads the seed's page.
        Some(seed) => klog!(
            Info,
            "boot",
            "seed: {} bytes from the firmware at {:#x}, not read; held for the entropy service",
            seed.length,
            seed.address
        ),
        None => klog!(Notice, "boot", "no seed from the firmware"),
    }
    if info.boot_keys().disk.is_some() {
        // Nor does it read this page, or say where it is.
        klog!(
            Info,
            "boot",
            "disk key: one page from the stub, not read; held for the storage server"
        );
    }
    if info.boot_keys().slot.is_some() {
        klog!(
            Info,
            "boot",
            "slot key: one page from the stub, not read; held for the key service"
        );
    }
    klog!(
        Info,
        "boot",
        "device tree: {}; ACPI: {}",
        if have_dt { "yes" } else { "no" },
        if info.acpi_rsdp().is_some() {
            "yes"
        } else {
            "no"
        }
    );
    match info.framebuffer() {
        Some(fb) => {
            let mut cell = (0, 0);
            let mut grid = (0, 0);
            with_console(|c| {
                cell = c.cell();
                grid = c.grid();
            });
            klog!(
                Info,
                "console",
                "framebuffer {}x{}, cells {}x{}, {}x{} characters",
                fb.width,
                fb.height,
                cell.0,
                cell.1,
                grid.0,
                grid.1
            );
        }
        None => klog!(
            Notice,
            "console",
            "no linear framebuffer: the console uses the UART only"
        ),
    }
    klog!(
        Info,
        "log",
        "log ring of {} KiB; console threshold {:?}",
        log::size() / 1024,
        s.log_level
    );
}

/// The core that is panicking, plus one; 0 while none is.
static PANICKING: AtomicUsize = AtomicUsize::new(0);

/// Whether a core is panicking, or has panicked. [`PANICKING`] says so from
/// the panic path's first steps, before it prints anything, and the stop's
/// state only once its report is out. A take-down of the machine asks this
/// (`power`), as does every core that stops (`irq::stop_this_core`).
pub fn panicked() -> bool {
    PANICKING.load(Ordering::Acquire) != 0 || smp::remote::stop_state() == State::Panic
}

/// The panic path (ADR 0009, rule 5; ADR 0042, rule 7): always the UART,
/// the framebuffer unless it is retired, and the ring. It takes no lock.
/// Once a display driver has claimed the framebuffer the report takes the
/// whole screen, over what the driver drew (`framebuffer`).
/// After the message come the kernel's build ID and a backtrace, as
/// offsets named with the panic symbol table (ADR 0061, rule 2; K68;
/// `debug::backtrace`). Once the report is on the UART, it also goes to the
/// panic region, which the next boot finds (ADR 0082, rule 8; C73;
/// `panic_region`). Then the panic path stops every
/// other core with the stop SGI (ADR 0052, rule 4), one precomputed
/// write, and gives them a bounded time to stop. After that it makes sure
/// of the report in the region. Last of all, with the report everywhere, it
/// makes the steps that a display driver left, which have the device show the
/// framebuffer (`framebuffer::tell_the_device`; C48). A test build then prints each core's
/// recent system calls on the UART (C71; `testing::ring`), and first
/// returns to a test that expects this panic (`testing::catch`).
#[panic_handler]
fn panic(p: &PanicInfo<'_>) -> ! {
    // SAFETY: masking exceptions.
    unsafe { core::arch::asm!("msr daifset, #0xf", options(nomem, nostack)) };
    #[cfg(aspis_test_build)]
    testing::catch::caught(p);
    let me = sched::percore::index() + 1;
    match PANICKING.compare_exchange(0, me, Ordering::AcqRel, Ordering::Acquire) {
        Ok(_) => {}
        // A panic inside this core's panic path, the backtrace's walk
        // among it: the other cores stop too, so none keeps running a
        // kernel that has panicked. Neither call takes a lock: a flag, and
        // one precomputed write (K68).
        Err(p) if p == me => {
            uart::write("\npanic while panicking\n");
            smp::remote::stop();
            irq::send_stop_to_others();
            halt()
        }
        // Another core is panicking: this one stops, counted, and writes
        // nothing over that core's report.
        Err(_) => irq::stop_this_core(),
    }
    // The handler's frame pointer: where the backtrace's walk starts,
    // unless the panic came from a kernel exception (`debug::backtrace`).
    let fp: u64;
    // SAFETY: reads `x29`, the frame pointer, which the kernel's frame
    // pointers keep (ADR 0061, rule 2; K68).
    unsafe {
        core::arch::asm!("mov {}, x29", out(reg) fp, options(nomem, nostack, preserves_flags))
    };
    let report = debug::backtrace::collect(fp, panic as *const () as u64);
    let mut line = log::Line::new();
    let _ = write!(line, "{}", p.message());
    if let Some(loc) = p.location() {
        let _ = write!(line, " ({}:{})", loc.file(), loc.line());
    }
    #[cfg(aspis_test_build)]
    // SAFETY: the boot core's test runner writes it, under the kernel lock,
    // before each test; a stale name only misnames a failure.
    if let Some(t) = unsafe { testing::CURRENT } {
        uart::write("test ");
        uart::write(t);
        uart::write(" ... FAILED\n");
    }
    uart::write("\nKERNEL PANIC: ");
    uart::write(line.as_str());
    uart::write("\n");
    // The build ID and the backtrace right after it, on the UART, before
    // the stop: they read only this core's stack, and the stop count stays
    // the report's last line, but for a test build's recent calls.
    report.lines(|l| {
        uart::write(l);
        uart::write("\n");
    });
    // The same report for the next boot, before the stop too: once it is
    // there, a reset may come at any time (C73; ADR 0082, rule 8).
    let written = panic_region::write(line.as_str(), |f| report.lines(|l| f(l)));
    // The UART lines first, then the stop: the report is out whatever the
    // stop does. The flag first, so a core that spins for the kernel lock,
    // or idles, stops too (kernel specification, "Cross-core signals and
    // TLB maintenance", the stop flag); then the SGI. Before
    // `irq::init` has finished, no SGI is sent.
    smp::remote::stop();
    irq::send_stop_to_others();
    stop_report();
    // Until they stopped, the root server may have been clearing the last
    // boot's report on one of them, and so this one.
    if let Some(w) = written {
        w.once_more();
    }
    // The calls' ring, which the other cores no longer write (C71).
    #[cfg(aspis_test_build)]
    testing::ring::lines(|l| {
        uart::write(l);
        uart::write("\n");
    });
    // The others have stopped, or had a bounded time to: the ring's writer
    // is alone.
    log::push(log::Level::Panic, "panic", line.as_str());
    report.lines(|l| {
        log::push(log::Level::Panic, "panic", l);
    });

    // Read after the stop: a display driver on another core may have moved
    // it since the panic began.
    let screen = framebuffer::state();
    let mut drawn = false;
    #[cfg(aspis_test_build)]
    let mut said = "panic: there is no screen\n";
    if screen == framebuffer::State::Retired {
        #[cfg(aspis_test_build)]
        {
            said = "panic: the screen is retired\n";
        }
    } else {
        // SAFETY: the panic path doesn't return, so this is the only user.
        if let Some(c) = unsafe { (*CONSOLE.0.get()).as_mut() } {
            c.clear_for_panic(console::PANIC_BG, screen == framebuffer::State::Claimed);
            c.fg = console::TEXT;
            c.write_str("KERNEL PANIC\n\n");
            c.write_str(line.as_str());
            c.write_str("\n\n");
            // The lines that fit, with room for the last line.
            report.lines(|l| {
                if c.rows_left() > 3 {
                    c.write_str(l);
                    c.write_str("\n");
                }
            });
            c.write_str("\nThe node has stopped. The report is also on the serial console.");
            drawn = true;
            #[cfg(aspis_test_build)]
            {
                said = "panic: on the screen\n";
            }
        }
    }
    // For `cargo xtask test`, which then looks at the picture.
    #[cfg(aspis_test_build)]
    uart::write(said);
    // Nothing comes after this that a panic needs: a device that hangs the bus,
    // or a fault, which ends in `panic while panicking`, loses nothing.
    let told = if drawn {
        framebuffer::tell_the_device()
    } else {
        None
    };
    #[cfg(aspis_test_build)]
    uart::write(match told {
        None => "panic: no driver left steps for its device\n",
        Some(Ok(())) => "panic: the display's device was told to show it\n",
        Some(Err(_)) => "panic: the display's device didn't answer in time\n",
    });
    #[cfg(not(aspis_test_build))]
    let _ = told;

    #[cfg(aspis_test_build)]
    panic_region::testing::reset_if_asked();
    #[cfg(aspis_test_build)]
    if !FORCED_PANIC.load(Ordering::Relaxed) && !testing::on_panic_halt() {
        testing::exit(101);
    }
    halt()
}

/// Waits at most 100 ms of the count for the other online cores to stop,
/// then reports how many did on the UART (ADR 0052, rule 4). A core that
/// had stopped before this stop was sent counts too: a take-down that the
/// panic met stopped it (`power`), or it saw the panic by itself.
fn stop_report() {
    let me = sched::percore::index();
    let others = smp::online_count() - usize::from(smp::is_online(me));
    let stopped = || irq::STOPPED.load(Ordering::Relaxed) as usize;
    let freq = timer::frequency();
    let start = timer::now();
    while stopped() < others && timer::now() - start < freq / 10 {
        core::hint::spin_loop();
    }
    let mut line = log::Line::new();
    let _ = writeln!(line, "stopped {} of {others} other cores", stopped());
    uart::write(line.as_str());
}

#[cfg(aspis_test_build)]
mod tests {
    use super::*;

    crate::kernel_test!(framebuffer_states_only_go_forward, {
        // The real state stays Kernel: test the rule on the transitions
        // without disturbing it, by checking that going back is refused.
        use framebuffer::State;
        assert_eq!(framebuffer::state(), State::Kernel);
        assert_eq!(framebuffer::advance(State::Kernel), Err(State::Kernel));
    });

    crate::kernel_test!(arguments_after_an_error_are_ignored, {
        let s = settings::read(b"log.level=debug Bad=1 log.level=error", |_| {});
        assert_eq!(s.log_level, log::Level::Debug);
        let s = settings::read(b"console=uart console.cell=24 log.size=64K", |_| {});
        assert!(s.console_uart && !s.console_fb);
        assert_eq!((s.cell, s.log_size), (Some(24), 64 * 1024));
    });

    crate::kernel_test!(sched_scale_only_raises, {
        // ADR 0051, rule 1: the argument multiplies the platform's budget
        // minimums by a whole number from 1; anything else is refused, and
        // leaves them as they are.
        assert_eq!(settings::read(b"log.level=debug", |_| {}).sched_scale, 1);
        assert_eq!(settings::read(b"sched.scale=4", |_| {}).sched_scale, 4);
        for bad in [
            &b"sched.scale=0"[..],
            b"sched.scale=-1",
            b"sched.scale=0.5",
            b"sched.scale=99999999999999999999",
        ] {
            let mut refused = 0;
            let s = settings::read(bad, |n| {
                refused += usize::from(matches!(n, settings::Note::BadValue("sched.scale")));
            });
            assert_eq!((s.sched_scale, refused), (1, 1));
        }
    });
}
