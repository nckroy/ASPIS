// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! In-QEMU tests, compiled only into test builds (ADR 0036, rules 5 and 6).
//!
//! Tests register themselves in the `.aspis_tests` linker section, which
//! works on stable Rust. The runner reports each result on the UART, one
//! line each, and ends QEMU through semihosting with an exit status. The
//! host-side runner (`cargo xtask test`) reads the lines and the status.
//!
//! From C12, tests run EL0 threads through [`driver::run_until`], which
//! switches from the boot stack into the scheduler and back. Their programs
//! ([`user`]) reach the kernel through the test trap ([`trap`]), and report
//! values into [`report`]'s log.
//!
//! After each test the runner audits every live object of the kernel
//! ([`audit`]; C71), so a test also fails if it left a record broken.
//!
//! With `test.fuzz` on the command line no test runs: the kernel fuzzes
//! itself instead ([`fuzz`]; C71). With `test.boot`, none runs either, and
//! the boot goes on as in production ([`boot`]; C19).

pub mod audit;
pub mod audit_tests;
pub mod boot;
pub mod catch;
pub mod driver;
pub mod dtb;
pub mod fuzz;
pub mod keeps;
pub mod plant;
pub mod post;
pub mod report;
pub mod ring;
pub mod status;
pub mod timing;
pub mod trap;
pub mod uart_read;
pub mod user;

use crate::uart;

pub struct TestCase {
    pub name: &'static str,
    pub run: fn(),
    pub phase: Phase,
}

/// When a test runs (C12): with the boot core alone, before the other cores
/// start, or with every core up. The boot core runs both, and holds the
/// kernel lock throughout, as it does for any kernel code; its scheduler
/// releases it while threads run or the core idles.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Phase {
    BootCore,
    AllCores,
}

/// Marks a test build; CI checks that production images never contain it
/// (ADR 0036, rule 8).
#[used]
#[unsafe(link_section = ".aspis_test_marker")]
static TEST_BUILD_MARKER: [u8; 16] = *b"ASPIS-TEST-BUILD";

#[macro_export]
macro_rules! kernel_test {
    ($name:ident, $body:block) => {
        #[allow(non_upper_case_globals)]
        const _: () = {
            fn $name() $body
            #[used]
            #[unsafe(link_section = ".aspis_tests")]
            static CASE: $crate::testing::TestCase = $crate::testing::TestCase {
                name: stringify!($name),
                run: $name,
                phase: $crate::testing::Phase::BootCore,
            };
        };
    };
}

/// A test that runs once every core is up (C12).
#[macro_export]
macro_rules! kernel_smp_test {
    ($name:ident, $body:block) => {
        #[allow(non_upper_case_globals)]
        const _: () = {
            fn $name() $body
            #[used]
            #[unsafe(link_section = ".aspis_tests")]
            static CASE: $crate::testing::TestCase = $crate::testing::TestCase {
                name: stringify!($name),
                run: $name,
                phase: $crate::testing::Phase::AllCores,
            };
        };
    };
}

unsafe extern "C" {
    // Linker symbols; only their addresses matter.
    static __tests_start: u8;
    static __tests_end: u8;
}

fn cases() -> &'static [TestCase] {
    // SAFETY: the linker script gathers every `TestCase` between the two
    // symbols, contiguously.
    unsafe {
        let start = (&raw const __tests_start).cast::<TestCase>();
        let end = (&raw const __tests_end).cast::<TestCase>();
        let n = (end as usize - start as usize) / core::mem::size_of::<TestCase>();
        core::slice::from_raw_parts(start, n)
    }
}

/// The name of the test running now, for the panic path.
pub static mut CURRENT: Option<&'static str> = None;

/// `test.on-panic=halt`: the panic path halts, as in a production image,
/// where a test build would end QEMU (C73).
static ON_PANIC_HALT: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// Records `test.on-panic=halt`.
pub fn set_on_panic_halt() {
    ON_PANIC_HALT.store(true, core::sync::atomic::Ordering::Relaxed);
}

/// Whether a panic halts the node, and says so for `cargo xtask boot-test`.
pub fn on_panic_halt() -> bool {
    let halts = ON_PANIC_HALT.load(core::sync::atomic::Ordering::Relaxed);
    if halts {
        crate::uart::write("panic: halting, as test.on-panic=halt asks\n");
    }
    halts
}

/// `test.only=TEXT`: run only the tests whose names contain TEXT, for
/// quicker runs while developing. Unset runs them all.
static ONLY: core::sync::atomic::AtomicPtr<u8> =
    core::sync::atomic::AtomicPtr::new(core::ptr::null_mut());
static ONLY_LEN: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);

/// Records `test.only`'s value, from the kernel's command line.
pub fn set_only(text: &'static str) {
    use core::sync::atomic::Ordering::Relaxed;
    ONLY_LEN.store(text.len(), Relaxed);
    ONLY.store(text.as_ptr().cast_mut(), Relaxed);
}

fn only() -> Option<&'static str> {
    use core::sync::atomic::Ordering::Relaxed;
    let p = ONLY.load(Relaxed);
    if p.is_null() {
        return None;
    }
    // SAFETY: `set_only` stored a `&'static str`'s pointer and length.
    Some(unsafe {
        core::str::from_utf8_unchecked(core::slice::from_raw_parts(p, ONLY_LEN.load(Relaxed)))
    })
}

/// `test.build-id=HEX`: the build ID `cargo xtask build` wrote for this
/// kernel (`build/test/kernel.build-id`), which `cargo xtask test` passes
/// so a test can compare it with the one the stub's record carries (C70;
/// K68). Unset when the kernel runs without it.
static BUILD_ID: core::sync::atomic::AtomicPtr<u8> =
    core::sync::atomic::AtomicPtr::new(core::ptr::null_mut());
static BUILD_ID_LEN: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);

/// Records `test.build-id`'s value, from the kernel's command line.
pub fn set_build_id(text: &'static str) {
    use core::sync::atomic::Ordering::Relaxed;
    BUILD_ID_LEN.store(text.len(), Relaxed);
    BUILD_ID.store(text.as_ptr().cast_mut(), Relaxed);
}

/// `test.build-id`'s value, if the command line had one.
pub fn build_id() -> Option<&'static str> {
    use core::sync::atomic::Ordering::Relaxed;
    let p = BUILD_ID.load(Relaxed);
    if p.is_null() {
        return None;
    }
    // SAFETY: `set_build_id` stored a `&'static str`'s pointer and length.
    Some(unsafe {
        core::str::from_utf8_unchecked(core::slice::from_raw_parts(p, BUILD_ID_LEN.load(Relaxed)))
    })
}

/// Set by `test.keep-core`: the `root_server` test prints the test root
/// program's crash dump, for `cargo xtask test --keep-core`.
static KEEP_CORE: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// Records `test.keep-core`, from the kernel's command line.
pub fn set_keep_core() {
    KEEP_CORE.store(true, core::sync::atomic::Ordering::Relaxed);
}

/// Whether the command line had `test.keep-core`.
pub fn keep_core() -> bool {
    KEEP_CORE.load(core::sync::atomic::Ordering::Relaxed)
}

/// Set by `test.disk-key`: the run's initial image has a storage server, so
/// the stub gave a page for the disk's key (C22).
static DISK_KEY: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// Records `test.disk-key`, from the kernel's command line.
pub fn set_disk_key() {
    DISK_KEY.store(true, core::sync::atomic::Ordering::Relaxed);
}

/// Whether the command line had `test.disk-key`: whoever runs the tests says
/// so, and the tests check that the boot agrees.
pub fn disk_key() -> bool {
    DISK_KEY.load(core::sync::atomic::Ordering::Relaxed)
}

/// Set by `test.slot-key`: the run's initial image has a key service too, so
/// the stub gave a page for the key of the genesis slot (C25).
static SLOT_KEY: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// Records `test.slot-key`, from the kernel's command line.
pub fn set_slot_key() {
    SLOT_KEY.store(true, core::sync::atomic::Ordering::Relaxed);
}

/// Whether the command line had `test.slot-key`, as [`disk_key`] for the
/// other page.
pub fn slot_key() -> bool {
    SLOT_KEY.load(core::sync::atomic::Ordering::Relaxed)
}

/// The runner's last test, after every other in both phases: no system
/// call returned a status that no method of the call declares (kernel
/// specification K30; [`status`]).
const LAST: TestCase = TestCase {
    name: "every_returned_status_is_declared",
    run: status::final_check,
    phase: Phase::AllCores,
};

/// The root server's test (C17b; `crate::root_tests`): it resumes the
/// test root program, which the boot built from the test image's
/// `root-server` entry, and checks what it reports. It runs once, after
/// every registered test, just before [`LAST`], since earlier tests change
/// the boot capability space it starts from; `test.only` chooses it by its
/// name, as any other.
const ROOT_SERVER: TestCase = TestCase {
    name: "root_server",
    run: crate::root_tests::root_server,
    phase: Phase::AllCores,
};

/// What the test build checks of thread `t` on its way back to EL0, last
/// before the return (`crate::sched::run::exit`): the test driver's step;
/// a system call that has ended has its status in x0 now (K30;
/// [`status`]); K23-a's test of an IRQ taken at a marked `svc` ([`trap`]);
/// then the audit the kernel-call fuzzer asked for (C71; [`fuzz`]).
pub fn returning(t: crate::sched::object::Tcb) {
    driver::returning(t);
    status::returning(t);
    trap::returning(t);
    fuzz::leaving();
}

/// Runs every test of `phase`. A failing test panics; the panic path
/// reports it and exits with a failure status. The phases share one count:
/// the first prints "running", the last the result. The last test is
/// always [`LAST`], whatever `test.only` chooses, after [`ROOT_SERVER`]
/// when it is chosen.
pub fn run(phase: Phase) {
    // With `test.fuzz`, the kernel fuzzes itself once every core is up, in
    // place of its tests.
    if phase == Phase::AllCores && fuzz::noted() {
        fuzz::run();
    }
    let cases = cases();
    let chosen = |c: &&TestCase| only().is_none_or(|o| c.name.contains(o));
    let root = Some(&ROOT_SERVER).filter(chosen);
    let count = cases.iter().filter(chosen).count() + usize::from(root.is_some()) + 1;
    if phase == Phase::BootCore {
        let mut line = crate::log::Line::new();
        let _ = core::fmt::write(&mut line, format_args!("running {count} tests\n"));
        uart::write(line.as_str());
    }
    let last = (phase == Phase::AllCores).then_some(&LAST);
    let root = root.filter(|_| phase == Phase::AllCores);
    for case in cases
        .iter()
        .filter(chosen)
        .filter(|c| c.phase == phase)
        .chain(root)
        .chain(last)
    {
        // SAFETY: the boot core's runner is its only writer, under the
        // kernel lock; the panic path only reads it.
        unsafe { CURRENT = Some(case.name) };
        (case.run)();
        // While CURRENT still names the test, which a failure is laid to.
        let is_last = last.is_some_and(|l| l.name == case.name);
        audit::after_test(is_last);
        if is_last {
            audit::report(count);
            timing::report();
        }
        uart::write("test ");
        uart::write(case.name);
        uart::write(" ... ok\n");
    }
    // SAFETY: as above.
    unsafe { CURRENT = None };
    if phase == Phase::AllCores {
        let mut line = crate::log::Line::new();
        let _ = core::fmt::write(
            &mut line,
            format_args!("test result: ok. {count} passed; 0 failed\n"),
        );
        uart::write(line.as_str());
    }
}

/// Ends QEMU with `code` as its exit status, through semihosting
/// `SYS_EXIT` (TCG only). Test builds only.
pub fn exit(code: u32) -> ! {
    let block: [u64; 2] = [0x2_0026, code as u64]; // ADP_Stopped_ApplicationExit
    // SAFETY: a semihosting call; QEMU ends the run.
    unsafe {
        core::arch::asm!("hlt #0xf000", in("w0") 0x18u32, in("x1") &block, options(nostack));
    }
    crate::halt()
}
