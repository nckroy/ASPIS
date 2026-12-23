// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A driver that misbehaves, of a second random number generator. Each of
//! its runs does another thing. The boot monitor starts the next one, and
//! the root server the one after the third:
//!
//! 1. it asks for registers before it opened the function, and then for the
//!    BAR (base address register) with the table of interrupts;
//! 2. it ends its device's mapping of the data, and then has the device
//!    write there. The access is refused, and the device works again after
//!    its reset;
//! 3. it maps a page at addresses so far apart that each needs tables of its
//!    own, until its device has no memory for more, and ends;
//! 4. it does what a driver should, which the run before it hasn't made
//!    harder.

use aspis_boot::check::KEEP_MEMORY;
use aspis_driver::pci::Function;
use aspis_driver::rng::{DATA_PART, Failed, OCTETS, Rng};
use aspis_driver::virtio::Virtio;
use aspis_driver::{Device as _, Process, opts, say, stay};
use aspis_interfaces::aspis::pci::v1 as pci;
use aspis_rt::interfaces::device::v1 as device;
use aspis_rt::kernel::Device;
use idl_rt::kernel::Slot;
use idl_rt::view::Unknown;

use device::errors::Error as Refused;
use device::types::{Access, FaultReason};
use pci::errors::Error;

/// The addresses that one entry of a device's first table covers are this
/// far apart, and there are this many below 2^48.
const FAR: u64 = 1 << 39;
const ENTRIES: u64 = 1 << 9;

pub fn run(p: &mut Process<'_, '_>) -> u64 {
    p.ready();
    let mut function = Function::bind(p, "pci");
    match p.run {
        1 => {
            table(p, &mut function);
            let mut rng = Rng::open(p, function);
            rng.start_or_end();
            works(p, &mut rng);
        }
        2 => {
            let mut rng = Rng::open(p, function);
            rng.start_or_end();
            works(p, &mut rng);
            lose(p, &mut rng);
            works(p, &mut rng);
        }
        3 => {
            scatter(p, &mut function);
            return 0;
        }
        _ => {
            let mut rng = Rng::open(p, function);
            rng.start_or_end();
            works(p, &mut rng);
        }
    }
    say!(p, "run {} is done", p.run);
    stay()
}

/// How often it waits 100 ms for the interrupt of an answer it has.
const INTERRUPT_LOOKS: u32 = 100;

/// The device gives random octets, and an interrupt with them.
fn works(p: &Process<'_, '_>, rng: &mut Rng<Virtio<'_, 1>>) {
    let mut out = [0; OCTETS];
    let before = rng.interrupts();
    match rng.read(&mut out) {
        Ok(n) => {
            let zeros = out[..n].iter().filter(|&&o| o == 0).count();
            assert!(n < 64 || zeros < n / 4, "{zeros} zeros of {n}");
            // The answer may have been seen before its interrupt.
            let came = |rng: &Rng<Virtio<'_, 1>>| rng.interrupts() > before;
            for _ in 0..INTERRUPT_LOOKS {
                if came(rng) {
                    break;
                }
                let [irq] = &mut rng.device.irqs;
                irq.wait_for(100);
            }
            assert!(came(rng), "no interrupt for an answer");
            say!(p, "run {}: the device gave {n} octets", p.run);
        }
        Err(e) => {
            rng.device.failed(&e);
            panic!("no random octets: {e}");
        }
    }
}

/// The BAR with the function's MSI-X table, from its capabilities.
fn table_bar(function: &mut Function<'_>) -> u8 {
    let mut read = |at: u32| match function.configuration(at as u16) {
        Some(v) => v,
        None => panic!("no configuration space at {at:#x}"),
    };
    let mut at = read(0x34) & 0xfc;
    for _ in 0..48 {
        let head = read(at);
        if head & 0xff == 0x11 {
            return (read(at + 4) & 7) as u8;
        }
        at = head >> 8 & 0xfc;
    }
    panic!("the function has no MSI-X");
}

fn table(p: &Process<'_, '_>, function: &mut Function<'_>) {
    let index = table_bar(function);
    let request = || pci::methods::bar::Request {
        index,
        unknown_: Unknown::default(),
    };
    let early = function.client.bar(&opts(), request());
    let early = early.expect_err("registers without an open");
    assert!(matches!(early.app(), Some(Error::NotOpen(_))), "{early:?}");
    function.open();
    let table = function.client.bar(&opts(), request());
    let table = table.expect_err("the table of interrupts");
    assert!(matches!(table.app(), Some(Error::NoBar(_))), "{table:?}");
    say!(p, "run 1: BAR {index} has the table, and stays with pcie");
}

fn lose(p: &Process<'_, '_>, rng: &mut Rng<Virtio<'_, 1>>) {
    let before = rng.device.faults().count;
    assert_eq!(before, 0, "faults of a device that works");
    if !rng.device.translated() {
        say!(p, "run 2: no IOMMU, so nothing refuses the device");
        return;
    }
    rng.device.unmap(DATA_PART);
    let mut out = [0; OCTETS];
    let e = match rng.read(&mut out) {
        Ok(n) => panic!("{n} octets came to memory that isn't mapped"),
        Err(e) => e,
    };
    // It says that all is well. Only the kernel and the memory know better.
    assert_eq!(e, Failed::Unwritten(OCTETS));
    let f = rng.device.faults();
    let from = rng.device.io_address(DATA_PART);
    let inside = (from..from + OCTETS as u64).contains(&f.address);
    assert!(f.count > 0 && inside && f.write, "{e}: {f:?}");
    assert_eq!(f.reason, FaultReason::TRANSLATION);
    say!(
        p,
        "run 2: the device lost its memory: {e}, {} faults",
        f.count
    );
    rng.device.map(DATA_PART);
    rng.start_or_end();
}

fn scatter(p: &Process<'_, '_>, function: &mut Function<'_>) {
    let opened = function.open();
    let device = Device::from(Slot(opened.device.address));
    let memory = Slot(p.named(KEEP_MEMORY).address);
    for n in 1..ENTRIES {
        let e = match device::Calls::map(&device, memory, n * FAR, 0, 1, Access::READ) {
            Ok(_) => continue,
            Err(e) => e,
        };
        assert!(matches!(e.app(), Some(Refused::AtLimit(_))), "{e:?}");
        say!(p, "run 3: the device has room for {} such maps", n - 1);
        return;
    }
    panic!("the device's tables never fill");
}
