// SPDX-FileCopyrightText: 2026 Timothy Middelkoop
// SPDX-License-Identifier: MPL-2.0

//! Puts the loader's device tree and memory map through what the kernel reads them with.

use aspis_rpi4::{
    FIRMWARE, INFO_AT, INFO_LEN, IO_AT, KERNEL_AT, TREE_AT, TREE_LEN,
    memmap::{self, Error},
    tree,
};
use bootinfo::{MemoryRange, MemoryType, PAGE_SIZE};
use fdt::Fdt;
use kirq::dt;
use kmem::memmap::{Classified, Region, RegionKind};
use ksched::smp::psci;

/// A Raspberry Pi 400's RAM, as its firmware gave it on 2026-12-28. The VideoCore has the 77 MiB below
/// 1 GiB.
const RAM: [(u64, u64); 2] = [(0, 0x3b30_0000), (0x4000_0000, 0xbc00_0000)];
/// What the same tree reserves: Trusted Firmware-A's memory, which the loader reserves by itself too,
/// and two pieces of the bootloader's, in the VideoCore's memory.
const RESERVED: [(u64, u64); 4] = [
    FIRMWARE,
    FIRMWARE,
    (0x3ee7_3700, 0x61),
    (0x3ee7_37a0, 0x200),
];
const KERNEL_LEN: u64 = 0x26_9000;
const PLACED: [(u64, u64, MemoryType); 3] = [
    (KERNEL_AT, KERNEL_LEN, MemoryType::KernelImage),
    (INFO_AT, INFO_LEN, MemoryType::BootInformation),
    (TREE_AT, TREE_LEN, MemoryType::BootInformation),
];
const NONE: MemoryRange = MemoryRange {
    base: 0,
    pages: 0,
    kind: 0,
    uefi_type: 0,
    uefi_attributes: 0,
};

fn map(
    ram: &[(u64, u64)],
    reserved: &[(u64, u64)],
    placed: &[(u64, u64, MemoryType)],
) -> Result<Vec<(u64, u64, MemoryType)>, Error> {
    let mut out = [NONE; memmap::MAX_RANGES];
    let n = memmap::build(ram, reserved, placed, &mut out)?;
    Ok(out[..n]
        .iter()
        .map(|r| (r.base, r.end().unwrap(), r.memory_type().unwrap()))
        .collect())
}

#[test]
fn map_of_a_raspberry_pi_400() {
    use MemoryType::*;
    assert_eq!(
        map(&RAM, &RESERVED, &PLACED).unwrap(),
        [
            (0, 0x8_0000, FirmwareReserved),
            (0x8_0000, KERNEL_AT, Usable),
            (KERNEL_AT, KERNEL_AT + KERNEL_LEN, KernelImage),
            (KERNEL_AT + KERNEL_LEN, INFO_AT, Usable),
            (INFO_AT, TREE_AT + TREE_LEN, BootInformation),
            (TREE_AT + TREE_LEN, 0x3b30_0000, Usable),
            (0x3b30_0000, 0x4000_0000, FirmwareReserved),
            (0x4000_0000, IO_AT, Usable),
        ]
    );
}

/// What the kernel makes of the map: no RAM of the firmware's or the VideoCore's is usable, and none
/// of it is a device's.
#[test]
fn the_kernel_gives_no_reserved_memory_away() {
    let regions: Vec<Region> = map(&RAM, &RESERVED, &PLACED)
        .unwrap()
        .into_iter()
        .map(|(s, e, kind)| Region {
            base: s,
            pages: (e - s) / PAGE_SIZE,
            kind: match kind {
                MemoryType::Usable => RegionKind::Usable,
                MemoryType::KernelImage => RegionKind::KernelImage,
                MemoryType::BootInformation => RegionKind::BootInformation,
                _ => RegionKind::Excluded,
            },
        })
        .collect();
    let mut c = Box::new(Classified::new());
    c.classify(regions, &[(0xfe20_1000, 0x200)], 44).unwrap();
    for (s, e) in [FIRMWARE, (0x3b30_0000, 0x4000_0000)] {
        assert!(!c.usable.overlaps(s, e) && !c.device.overlaps(s, e));
        assert!(c.excluded.contains(s, e));
    }
    assert!(c.kept.contains(KERNEL_AT, KERNEL_AT + KERNEL_LEN));
    assert!(!c.device.overlaps(0, IO_AT));
    assert!(!c.device.contains(0xfe20_1000, 0xfe20_2000));
    assert!(c.device.contains(0xfe20_0000, 0xfe20_1000));
}

#[test]
fn ranges_are_rounded_and_reserved_memory_wins() {
    use MemoryType::*;
    assert_eq!(
        map(&[(0x800, 0x1_0000)], &[(0x2800, 0x10), (0x9000, 0)], &[]).unwrap(),
        [
            (0, 0x1000, FirmwareReserved),
            (0x1000, 0x2000, Usable),
            (0x2000, 0x3000, FirmwareReserved),
            (0x3000, 0x1_0000, Usable),
            (0x1_0000, IO_AT, FirmwareReserved),
        ]
    );
}

#[test]
fn a_map_that_cannot_be_true_is_refused() {
    let k = |b, l| [(b, l, MemoryType::KernelImage)];
    let two = [
        (0x10_0000, 0x2000, MemoryType::KernelImage),
        (0x10_1000, 0x1000, MemoryType::BootInformation),
    ];
    type Ranges<'a> = &'a [(u64, u64)];
    type Placed<'a> = &'a [(u64, u64, MemoryType)];
    let cases: [(Ranges, Ranges, Placed, Error); 12] = [
        (&RAM, &[], &k(0x3b2f_f000, 0x2000), Error::NotRam),
        (&RAM, &[], &k(0x3c00_0000, 0x1000), Error::NotRam),
        (&[], &[], &k(0x10_0000, 0x1000), Error::NotRam),
        (&RAM, &[FIRMWARE], &k(0x7_f000, 0x2000), Error::Reserved),
        (&RAM, &[], &k(0x10_0800, 0x1000), Error::Unaligned),
        (&RAM, &[], &k(0x10_0000, 0), Error::Unaligned),
        (&RAM, &[], &k(u64::MAX - 0xfff, 0x1000), Error::Overflow),
        (&RAM, &[], &two, Error::Overlap),
        (&[(0, 0xff00_0000)], &[], &[], Error::RamOverDevices),
        (&[(u64::MAX, 2)], &[], &[], Error::Overflow),
        (&RAM, &[(u64::MAX - 1, 1)], &[], Error::Overflow),
        (&[(0, 0x1000); 65], &[], &[], Error::TooMany),
    ];
    for (ram, reserved, placed, want) in cases {
        assert_eq!(map(ram, reserved, placed), Err(want));
    }
    let mut small = [NONE; 2];
    assert_eq!(
        memmap::build(&RAM, &[], &[], &mut small),
        Err(Error::TooMany)
    );
}

fn with_tree(f: impl FnOnce(&Fdt<'_>)) {
    let mut buf = [0xa5; TREE_LEN as usize];
    let n = tree::write(&mut buf).unwrap();
    f(&Fdt::new(&buf[..n]).unwrap());
}

/// The kernel takes devices that are children of `/` alone, at the addresses in `reg`.
#[test]
fn the_kernels_devices() {
    with_tree(|t| {
        let children: Vec<_> = t
            .find_node("/")
            .unwrap()
            .children()
            .map(|c| c.name)
            .collect();
        let stdout = t.find_node("/chosen").unwrap().property("stdout-path");
        let uart = t.find_node(dt::stdout_path(stdout.unwrap().value).unwrap());
        let uart = uart.unwrap();
        assert!(children.contains(&uart.name));
        assert!(uart.compatible().unwrap().all().any(|c| c == "arm,pl011"));
        assert!(dt::is_enabled(uart.property("status").map(|p| p.value)));
        let reg = uart.reg().unwrap().next().unwrap();
        assert_eq!(reg.starting_address as u64, 0xfe20_1000);
        assert_eq!(reg.size, Some(0x200));
        let spi = dt::spi_of(uart.property("interrupts").unwrap().value, 3);
        assert_eq!(spi.unwrap().0, 32 + 121);

        let gic = t.find_compatible(&["arm,gic-400"]).unwrap();
        assert!(children.contains(&gic.name));
        let kind = kirq::layout::GicKind::from_compatible("arm,gic-400").unwrap();
        let regs: Vec<_> = gic
            .reg()
            .unwrap()
            .map(|r| (r.starting_address as u64, r.size.unwrap() as u64))
            .collect();
        let layout = kirq::layout::GicLayout::new(kind, &regs, None, None).unwrap();
        assert_eq!(layout.dist.base, 0xff84_1000);
        assert_eq!(layout.cpu.unwrap().base, 0xff84_2000);
    });
}

#[test]
fn the_timer_the_cores_and_psci() {
    with_tree(|t| {
        let parent = t.find_node("/").unwrap().property("interrupt-parent");
        let gic = t.find_phandle(dt::be_u32(parent.unwrap().value).unwrap());
        let gic = gic.unwrap();
        assert_eq!(gic.name, "interrupt-controller@ff841000");
        let cells = dt::be_u32(gic.property("#interrupt-cells").unwrap().value).unwrap();
        let timer = t.find_compatible(kirq::timer::COMPATIBLE).unwrap();
        let irq = kirq::timer::virtual_intid(timer.property("interrupts").unwrap().value, cells);
        assert_eq!(irq.unwrap().0, 16 + 11);

        let cpus = t.find_node("/cpus").unwrap();
        let cells = dt::be_u32(cpus.property("#address-cells").unwrap().value).unwrap();
        let cores: Vec<_> = cpus
            .children()
            .map(|c| {
                assert_eq!(c.property("device_type").unwrap().as_str(), Some("cpu"));
                let method = c.property("enable-method").map(|p| p.value);
                assert!(psci::enabled_by_psci(method));
                let a = dt::cpu_affinity(c.property("reg").unwrap().value, cells);
                a.unwrap().mpidr()
            })
            .collect();
        assert_eq!(cores, [0, 1, 2, 3]);

        let p = t.find_compatible(&["arm,psci-1.0"]).unwrap();
        let prop = |n| p.property(n).map(|p| p.value);
        let conduit = psci::conduit(prop("method"), prop("compatible"));
        assert_eq!(conduit, Ok(psci::Conduit::Smc));
    });
}

#[test]
fn a_tree_that_does_not_fit_is_refused() {
    let mut buf = [0; TREE_LEN as usize];
    let n = tree::write(&mut buf).unwrap();
    for len in 0..n {
        assert_eq!(tree::write(&mut buf[..len]), Err(tree::Full), "{len}");
    }
    assert_eq!(tree::write(&mut buf[..n]), Ok(n));
}
