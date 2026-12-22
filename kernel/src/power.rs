// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Turning the machine off, and resetting it (C72; ADR 0081, rules 1 and 2;
//! kernel specification, "Reset and power-off", K21).
//!
//! Whoever holds the power capability, which the boot gives the root server
//! alone (`crate::cap::boot`), makes one of two calls ([`system_off`] and
//! [`system_reset`]). Every check comes before anything changes. Then
//! [`take_down`] stops the other cores, logs the reason and calls PSCI, and
//! never returns.
//!
//! It runs under the kernel lock, so no other core is inside the kernel's
//! critical part. It allocates nothing, and each of its two waits lasts at
//! most 100 ms of the count. So does each line it logs: the UART may have
//! stopped sending, and what it hasn't taken by then is dropped
//! ([`log::log_until`]). The order of its steps, and when it gives way
//! to a panic, are `ksched::smp::stop`'s, tested on the host; this module is
//! that logic's [`Machine`].

use crate::ipc::syscall::lookup;
use crate::log::{self, Level};
use crate::sched::object::Tcb;
use crate::syscall::status;
use crate::{irq, smp, timer, uart};
use core::sync::atomic::Ordering;
use kcap::cap::Cap;
use kipc::msg::Status;
use ksched::smp::psci::{SYSTEM_OFF, SYSTEM_RESET};
use ksched::smp::stop::{End, Machine, Say, TakeDown};

/// What the firmware is asked for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Off,
    Reset,
}

impl Kind {
    /// Its name in the log.
    const fn name(self) -> &'static str {
        match self {
            Kind::Off => "off",
            Kind::Reset => "reset",
        }
    }

    /// Its PSCI function.
    const fn function(self) -> u32 {
        match self {
            Kind::Off => SYSTEM_OFF,
            Kind::Reset => SYSTEM_RESET,
        }
    }
}

/// `system_off`: turns the machine off, through the power capability at `a`.
/// Returns only if it is refused.
pub fn system_off(t: Tcb, a: u64, reason: u64) {
    call(t, Kind::Off, a, reason);
}

/// `system_reset`: as [`system_off`], for a cold reset.
pub fn system_reset(t: Tcb, a: u64, reason: u64) {
    call(t, Kind::Reset, a, reason);
}

fn call(t: Tcb, kind: Kind, a: u64, reason: u64) {
    match check(t, a, reason) {
        Ok(reason) => take_down(kind, reason),
        Err(e) => status(t, Err(e)),
    }
}

/// The calls' checks: the capability, its kind, then the reason, which is
/// never cut down to its 32 bits.
fn check(t: Tcb, a: u64, reason: u64) -> Result<u32, Status> {
    let (_, c) = lookup(t, a)?;
    if c != Cap::Power {
        return Err(Status::WrongKind);
    }
    u32::try_from(reason).map_err(|_| Status::InvalidArgument)
}

/// The kernel, as a take-down works on it.
struct Kernel {
    kind: Kind,
    reason: u32,
    /// The longest that the UART may hold a line up, by the count.
    wait: u64,
    /// What the firmware's call returned.
    returned: u64,
}

impl Machine for Kernel {
    fn claim(&mut self) -> bool {
        smp::remote::claim_power()
    }

    fn send_stop(&mut self) {
        irq::send_stop_to_others();
    }

    fn panicked(&mut self) -> bool {
        crate::panicked()
    }

    fn stopped(&mut self) -> usize {
        irq::STOPPED.load(Ordering::Relaxed) as usize
    }

    fn now(&mut self) -> u64 {
        timer::now()
    }

    fn uart_busy(&mut self) -> bool {
        uart::busy()
    }

    fn say(&mut self, what: Say) {
        #[cfg(aspis_test_build)]
        testing::panics_before(what);
        let until = timer::now().saturating_add(self.wait);
        let log = |level, args| log::log_until(level, "power", until, args);
        match what {
            Say::Missed { stopped, others } => log(
                Level::Warning,
                format_args!("only {stopped} of {others} other cores stopped in 100 ms"),
            ),
            Say::Going => log(
                Level::Notice,
                format_args!("{}, reason {}", self.kind.name(), self.reason),
            ),
            Say::NoPsci => log(Level::Error, format_args!("no PSCI, halted")),
            // PSCI's errors are negative numbers of 32 bits.
            Say::Returned => log(
                Level::Error,
                format_args!("the firmware returned {}, halted", self.returned as i32),
            ),
        }
    }

    fn firmware(&mut self) {
        #[cfg(aspis_test_build)]
        if testing::firmware_returns() {
            self.returned = testing::NOT_SUPPORTED;
            return;
        }
        if let Some(p) = smp::psci() {
            self.returned = smp::psci::call(p.conduit, self.kind.function(), 0, 0, 0);
        }
    }
}

/// Takes the machine down (module docs), with the caller's `reason` in the
/// log. If a core panics first, this one stops as every other does for a
/// panic, so the report isn't cut short. If the firmware can't do it, the
/// machine halts. The caller holds the kernel lock.
pub fn take_down(kind: Kind, reason: u32) -> ! {
    // SAFETY: masking every exception, for good.
    unsafe {
        core::arch::asm!(
            "msr daifset, #0xf",
            options(nomem, nostack, preserves_flags)
        )
    };
    // 100 ms of the count, as the panic path's wait.
    let wait = timer::frequency() / 10;
    let mut kernel = Kernel {
        kind,
        reason,
        wait,
        returned: 0,
    };
    let me = crate::sched::percore::index();
    let others = smp::online_count() - usize::from(smp::is_online(me));
    let mut steps = TakeDown::new(others, smp::psci().is_some(), wait);
    let end = loop {
        if let Some(end) = steps.step(&mut kernel) {
            break end;
        }
        core::hint::spin_loop();
    };
    match end {
        End::Panicked => irq::stop_this_core(),
        End::Halt => {
            // A test never hangs on a firmware that can't.
            #[cfg(aspis_test_build)]
            crate::testing::exit(testing::HALTED);
            #[cfg(not(aspis_test_build))]
            crate::halt()
        }
    }
}

/// The kernel argument `test.power` (test builds only), and the tests of the
/// capability and of the calls' refusals. A call that isn't refused ends the
/// run, so `cargo xtask boot-test`'s rows `kernel-off`, `kernel-reset`,
/// `kernel-returns` and `kernel-panics` test those, each in a boot of its
/// own.
#[cfg(aspis_test_build)]
pub mod testing {
    use super::*;
    use crate::cap::{self, boot};
    use crate::ipc::testkit::scratch;
    use crate::sched::percore;
    use crate::sched::testkit::finish;
    use crate::syscall::testkit::{Proc, abi, own};
    use crate::testing::driver::run_until;
    use core::sync::atomic::AtomicBool;
    use kabi::iface;
    use kcap::rights::Rights;

    /// The status a test build ends with once it has halted.
    pub const HALTED: u32 = 103;

    /// What `test.power=returns` has the firmware return: PSCI's
    /// `NOT_SUPPORTED`, -1 in 32 bits.
    pub const NOT_SUPPORTED: u64 = 0xffff_ffff;

    /// The reason that `test.power` gives.
    const REASON: u32 = 0xc72;

    /// `cargo xtask check-production` looks for these octets, which only a
    /// kernel that takes `test.power` holds.
    #[used]
    static MARKER: [u8; 16] = *b"ASPIS-TEST-POWER";

    /// `test.power=returns`: the firmware isn't called, as if it had
    /// returned [`NOT_SUPPORTED`].
    static RETURNS: AtomicBool = AtomicBool::new(false);

    pub fn firmware_returns() -> bool {
        RETURNS.load(Ordering::Relaxed)
    }

    /// `test.power=panics`: the core that takes the machine down panics
    /// once every other core has stopped.
    static PANICS: AtomicBool = AtomicBool::new(false);

    pub fn panics_before(what: Say) {
        if what == Say::Going && PANICS.load(Ordering::Relaxed) {
            panic!("test.power: a panic after the others stopped");
        }
    }

    /// What `test.power` asks for.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum Test {
        Off,
        Reset,
        Returns,
        Panics,
    }

    impl Test {
        pub fn from_name(name: &str) -> Option<Test> {
            Some(match name {
                "off" => Test::Off,
                "reset" => Test::Reset,
                "returns" => Test::Returns,
                "panics" => Test::Panics,
                _ => return None,
            })
        }
    }

    /// Whether every other core has idled, so each waits for an interrupt.
    fn others_idle() -> bool {
        (1..smp::online_count()).all(|k| percore::core(k).stats.idles > 0)
    }

    /// Does what `test.power` asks for, once every core is up. The boot core
    /// has held the kernel lock since before the others started, so each
    /// spins for it, and sees the stop's state there. For a power-off the
    /// lock is let go first, until each of them idles: there only the stop
    /// interrupt reaches it.
    pub fn run(test: Test) -> ! {
        if test == Test::Off {
            assert!(
                run_until(others_idle, timer::frequency()),
                "the other cores didn't idle within a second"
            );
        }
        RETURNS.store(test == Test::Returns, Ordering::Relaxed);
        PANICS.store(test == Test::Panics, Ordering::Relaxed);
        take_down(
            if test == Test::Reset {
                Kind::Reset
            } else {
                Kind::Off
            },
            REASON,
        )
    }

    crate::kernel_test!(the_power_calls_refuse_what_they_must, {
        // Each check, alone and in its order: an empty slot, another kind of
        // capability, then the power capability itself with a reason past
        // 32 bits. If one is missing, this ends the run, which then lacks
        // its last line.
        let mut sc = scratch(20);
        let empty = sc.take();
        let other = sc.make(kmem::untyped::ObjectType::Eventcount);
        let power = sc.take();
        cap::move_cap(boot::root_slot(boot::POWER), power).unwrap();
        let (empty_a, other_a, power_a) = (sc.addr_of(empty), sc.addr_of(other), sc.addr_of(power));
        let mut p = Proc::new(&mut sc);
        let mut calls = [(0, Status::InvalidCapability); 10];
        let mut n = 0;
        for method in [
            abi::power_v1::system_off::INDEX,
            abi::power_v1::system_reset::INDEX,
        ] {
            for (target, reason, want) in [
                (empty_a, 0, Status::InvalidCapability),
                (empty_a, 1 << 32, Status::InvalidCapability),
                (other_a, 1 << 32, Status::WrongKind),
                (power_a, 1 << 32, Status::InvalidArgument),
                (power_a, u64::MAX, Status::InvalidArgument),
            ] {
                let mut input = [0; 16];
                input[0] = reason;
                calls[n] = (p.push(iface::POWER, method, target, &input), want);
                n += 1;
            }
        }
        p.run(&mut sc);
        cap::move_cap(power, boot::root_slot(boot::POWER)).unwrap();
        for (i, want) in calls {
            assert_eq!(p.ret(i), own(want as u16), "call {i}");
        }
        // And nothing stopped.
        assert!(!smp::remote::stopping());
        finish(sc);
    });

    crate::kernel_test!(a_stuck_uart_holds_no_take_down_up, {
        // The line that comes before the firmware's call, on a UART that has
        // stopped sending, for example since the console's cable was pulled.
        // Without a limit this never ends, and the run with it.
        let wait = timer::frequency() / 100;
        let mut kernel = Kernel {
            kind: Kind::Reset,
            reason: REASON,
            wait,
            returned: 0,
        };
        let start = timer::now();
        let (busy, sent) = uart::with_stuck(|| {
            kernel.say(Say::Going);
            kernel.uart_busy()
        });
        let took = timer::now() - start;
        assert!(busy && !sent);
        // It waited, but once for the whole line. The rest is for the
        // framebuffer, and for a slow host.
        assert!(took >= wait, "it gave the UART no time");
        assert!(took < 2 * timer::frequency(), "it took {took} of the count");
        // The ring has all of it.
        let mut last = false;
        log::for_each(|r| last = r.tag == "power" && r.text == "reset, reason 3186");
        assert!(last, "the last record isn't the take-down's");
    });

    crate::kernel_test!(the_power_capability_cant_be_copied, {
        // It is a root of the tree, in root slot 36. It moves, and is
        // deleted, but gives no second one: neither a copy, nor one with
        // fewer rights, since it has none.
        let mut sc = scratch(16);
        let home = boot::root_slot(boot::POWER);
        assert_eq!(cap::cap(home), Cap::Power);
        assert_eq!(cap::cap(home).rights(), Rights::NONE);
        let (a, b) = (sc.take(), sc.take());
        assert_eq!(cap::copy(home, a), Err(kcap::ops::Error::NotDerivable));
        assert_eq!(
            cap::mint(home, a, Rights::NONE, kcap::ops::MintData::None),
            Err(kcap::ops::Error::NotDerivable)
        );
        assert!(cap::cap(a).is_null());
        cap::move_cap(home, a).unwrap();
        assert!(cap::cap(home).is_null());
        cap::revoke(a);
        assert_eq!(cap::cap(a), Cap::Power, "a revoke took the root itself");
        cap::move_cap(a, b).unwrap();
        cap::delete(b);
        assert!(cap::cap(b).is_null());
        // The tests after this one find it where the boot put it.
        boot::place_power();
        assert_eq!(cap::cap(home), Cap::Power);
        finish(sc);
    });
}
