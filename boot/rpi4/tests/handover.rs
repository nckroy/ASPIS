// SPDX-FileCopyrightText: 2026 Timothy Middelkoop
// SPDX-License-Identifier: MPL-2.0

//! Puts the loader's device tree and memory map through what the kernel reads them with, and the tree
//! through what the device manager does.

use aspis_rpi4::{
    DISK_KEY_AT, FIRMWARE, HEAP_AT, HEAP_LEN, INFO_AT, INFO_LEN, IO_AT, IO_END, KERNEL_AT,
    LOADER_AT, ROOT_AT, ROOT_MAX, SLOT_KEY_AT, TREE_AT, TREE_LEN, initrd,
    memmap::{self, Error},
    paging::Tables,
    tree, watchdog,
};
use bootinfo::{MemoryRange, MemoryType, PAGE_SIZE};
use fdt::Fdt;
use kirq::dt;
use kmem::memmap::{Classified, Region, RegionKind};
use ksched::smp::psci;
use std::cell::Cell;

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
const ROOT_LEN: u64 = 0xc_4000;
/// Where `config.txt` has the firmware put the initial image, and a production build's, in whole
/// pages.
const IMAGE: (u64, u64) = (0x800_0000, 0x46f_c000);
/// The loader's code, data and stack, in whole pages.
const LOADER_LEN: u64 = 0x1f_4000;
/// With a key for the storage server, and none for a key service.
const PLACED: [(u64, u64, MemoryType); 9] = [
    (LOADER_AT, LOADER_LEN, MemoryType::Usable),
    (KERNEL_AT, KERNEL_LEN, MemoryType::KernelImage),
    (INFO_AT, INFO_LEN, MemoryType::BootInformation),
    (TREE_AT, TREE_LEN, MemoryType::BootInformation),
    (DISK_KEY_AT, PAGE_SIZE, MemoryType::BootKeys),
    (SLOT_KEY_AT, PAGE_SIZE, MemoryType::Usable),
    (ROOT_AT, ROOT_LEN, MemoryType::RootServerImage),
    (IMAGE.0, IMAGE.1, MemoryType::InitialImage),
    (HEAP_AT, HEAP_LEN, MemoryType::Usable),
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
            (DISK_KEY_AT, SLOT_KEY_AT, BootKeys),
            (SLOT_KEY_AT, ROOT_AT, Usable),
            (ROOT_AT, ROOT_AT + ROOT_LEN, RootServerImage),
            (ROOT_AT + ROOT_LEN, IMAGE.0, Usable),
            (IMAGE.0, IMAGE.0 + IMAGE.1, InitialImage),
            (IMAGE.0 + IMAGE.1, 0x3b30_0000, Usable),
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
                MemoryType::InitialImage => RegionKind::InitialImage,
                MemoryType::RootServerImage => RegionKind::RootServerImage,
                MemoryType::BootKeys => RegionKind::BootKeys,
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
    assert!(c.kept.contains(IMAGE.0, IMAGE.0 + IMAGE.1));
    // The root server's pages are the one thing placed that the kernel may write to.
    assert!(c.kept_writable.contains(ROOT_AT, ROOT_AT + ROOT_LEN));
    // The key's page is neither free nor kept with the rest, which the kernel maps.
    assert!(c.boot_keys.contains(DISK_KEY_AT, SLOT_KEY_AT));
    assert!(!c.usable.overlaps(DISK_KEY_AT, SLOT_KEY_AT));
    assert!(!c.kept.overlaps(DISK_KEY_AT, SLOT_KEY_AT));
    assert!(c.usable.contains(HEAP_AT, HEAP_AT + HEAP_LEN));
    assert!(!c.device.overlaps(0, IO_AT));
    assert!(!c.device.contains(0xfe20_1000, 0xfe20_2000));
    assert!(c.device.contains(0xfe20_0000, 0xfe20_1000));
    // The random number generator's page.
    assert!(c.device.contains(0xfe10_4000, 0xfe10_5000));
    // The SD card's.
    assert!(c.device.contains(0xfe34_0000, 0xfe34_1000));
}

/// The loader's tables: all it touches with the caches on, and nothing of the VideoCore's.
#[test]
fn the_loaders_own_page_tables() {
    let mut t = Box::new(Tables::new());
    t.fill(0x9_0000, &RAM);
    assert!(t.covers(LOADER_AT, KERNEL_AT - LOADER_AT));
    for (at, len, _) in PLACED {
        assert!(t.covers(at, len));
    }
    assert!(t.covers(ROOT_AT, ROOT_MAX));
    // The last block of RAM that is whole, and the one that the VideoCore's memory shares.
    assert!(t.covers(0x3b00_0000, 0x20_0000));
    assert!(!t.covers(0x3b00_0000, 0x20_0001));
    assert!(!t.covers(0x3b20_0000, 0x1000));
    assert!(t.covers(0x4000_0000, IO_AT - 0x4000_0000));
    // The serial port is there, but not as RAM.
    assert!(!t.covers(0xfe20_1000, 0x1000));
    assert!(!t.covers(IO_AT, 1));
    assert!(!t.covers(IO_END - 1, 2));
    assert!(!t.covers(u64::MAX, 2));

    // As the processor reads them: tables, then blocks of 2 MiB.
    // SAFETY: five tables of 512 words, and nothing else.
    let words: &[[u64; 512]; 5] = unsafe { &*(&raw const *t).cast() };
    let first: Vec<u64> = words[0].iter().copied().filter(|&e| e != 0).collect();
    assert_eq!(first, [0x9_1003, 0x9_2003, 0x9_3003, 0x9_4003]);
    let entry = |at: usize| words[1 + (at >> 30)][(at >> 21) & 511];
    assert_eq!(entry(0), 0x745);
    assert_eq!(entry(0x200_0000), 0x0040_0000_0200_0745);
    // The devices, never executed and never cached.
    assert_eq!(entry(0xfe00_0000), 0x0040_0000_fe00_0441);
    assert_eq!(entry(0xfe20_0000), 0x0040_0000_fe20_0441);
    let mapped = words[1..].iter().flatten().filter(|&&e| e != 0).count();
    assert_eq!(
        mapped,
        0x3b20_0000 / 0x20_0000 + 0xbc00_0000 / 0x20_0000 + 2
    );
}

#[test]
fn where_the_initial_image_is() {
    let (s, e) = (0x800_0000u32.to_be_bytes(), 0xc6f_b0d8u32.to_be_bytes());
    assert_eq!(initrd(&s, &e), Some((0x800_0000, 0x46f_b0d8)));
    let wide = 0x1_0000_0000u64.to_be_bytes();
    assert_eq!(initrd(&s, &wide), Some((0x800_0000, 0xf800_0000)));
    for (start, end) in [
        (&e[..], &s[..]),
        (&s, &s),
        (&s, &[]),
        (&[0; 3], &e),
        (&s, &[0; 12]),
    ] {
        assert_eq!(initrd(start, end), None);
    }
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
    // An initial image that is small enough to lie below the kernel, over the loader's stack.
    let over_the_stack = PLACED.map(|p| match p.2 {
        MemoryType::InitialImage => (LOADER_AT + LOADER_LEN - 0x1000, 0x80_0000, p.2),
        _ => p,
    });
    type Ranges<'a> = &'a [(u64, u64)];
    type Placed<'a> = &'a [(u64, u64, MemoryType)];
    let cases: [(Ranges, Ranges, Placed, Error); 13] = [
        (&RAM, &RESERVED, &over_the_stack, Error::Overlap),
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

/// A Raspberry Pi 4 Model B's, as its firmware's tree has them.
const NAMES: &[u8] = b"raspberrypi,4-model-b\0brcm,bcm2711\0";

/// The kernel finds the board's row of timings by its name, and a tree that names it in another way, or not at
/// all, still has the chip's.
#[test]
fn the_boards_name() {
    with_tree(|t| {
        let names = t.find_node("/").unwrap().property("compatible");
        let row = ksched::time::pick(names.map(|p| p.value)).unwrap();
        assert_eq!(row.compatible, "raspberrypi,4-model-b");
    });
    let pi_400 = &b"raspberrypi,400\0brcm,bcm2711\0"[..];
    for good in [NAMES, pi_400, b"brcm,bcm2711\0"] {
        assert_eq!(tree::board(Some(good)), good);
    }
    let long = [&[b'a'; tree::NAMES_MAX][..], b"\0brcm,bcm2711\0"].concat();
    for bad in [
        &b""[..],
        b"raspberrypi,4-model-b\0",
        b"raspberrypi,4-model-b\0brcm,bcm2711",
        b"\0brcm,bcm2711\0",
        b"a b\0brcm,bcm2711\0",
        b"\xff\0brcm,bcm2711\0",
        &long,
    ] {
        assert_eq!(tree::board(Some(bad)), b"brcm,bcm2711\0");
    }
    assert_eq!(tree::board(None), b"brcm,bcm2711\0");
}

fn with_tree(f: impl FnOnce(&Fdt<'_>)) {
    let mut buf = [0xa5; TREE_LEN as usize];
    let n = tree::write(&mut buf, NAMES, true).unwrap();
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

/// The device manager finds the random number generator, and the SD card if the loader did. Each driver
/// gets its registers' page, which the kernel gives to user space, and the card's its interrupt.
#[test]
fn the_device_managers_devices() {
    for card in [false, true] {
        let mut buf = [0xa5; TREE_LEN as usize];
        let n = tree::write(&mut buf, NAMES, card).unwrap();
        let t = aspis_devices::tree::read(&buf[..n]).unwrap();
        assert_eq!((t.skipped(), t.bridge()), (&[][..], None));
        let asks: Vec<_> = t
            .asks()
            .map(|a| {
                let r = &a.resources;
                let pages: Vec<_> = r
                    .memory
                    .as_slice()
                    .iter()
                    .map(|m| (m.base, m.bits))
                    .collect();
                let interrupts = r.interrupts.as_slice().iter();
                (
                    a.entry,
                    pages,
                    interrupts.map(|i| (i.intid, i.edge)).collect(),
                )
            })
            .collect();
        let rng = (
            aspis_devices::entries::RNG200,
            vec![(0xfe10_4000, 12)],
            vec![],
        );
        let sd = (
            aspis_devices::entries::EMMC2,
            vec![(0xfe34_0000, 12)],
            vec![(158, false)],
        );
        let all = if card { vec![rng, sd] } else { vec![rng] };
        assert_eq!(asks, all);
    }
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
    let n = tree::write(&mut buf, NAMES, true).unwrap();
    for len in 0..n {
        assert_eq!(
            tree::write(&mut buf[..len], NAMES, true),
            Err(tree::Full),
            "{len}"
        );
    }
    assert_eq!(tree::write(&mut buf[..n], NAMES, true), Ok(n));
}

/// However the loader left the watchdog, and whatever else is in its register, it is off when the kernel is
/// entered.
#[test]
fn the_kernel_is_entered_with_the_watchdog_off() {
    struct Model(Cell<u32>);
    impl watchdog::Control for Model {
        fn read(&self) -> u32 {
            self.0.get()
        }
        fn write(&self, value: u32) {
            assert_eq!(
                value >> 24,
                0x5a,
                "without the password a write does nothing"
            );
            self.0.set(value & 0xff_ffff);
        }
    }
    // As the firmware leaves it with `kernel_watchdog_timeout`, and without.
    for (left, bits) in [(0x122, 0x102), (0x112, 0x102), (0x102, 0x102)] {
        let model = Model(Cell::new(left));
        let entered = watchdog::off_and(&model, || model.0.get());
        assert_eq!(entered, bits, "{left:#x}");
    }
}

/// The loader enters the kernel in one place, and there with the watchdog off, whatever it found before. If that
/// were at the prompt alone, a board without a card, which asks nothing, would be reset again and again.
#[test]
fn there_is_one_way_into_the_kernel() {
    let main = include_str!("../src/main.rs").lines();
    let code: String = main
        .filter(|l| !l.trim_start().starts_with("//"))
        .flat_map(str::split_whitespace)
        .collect();
    assert_eq!(code.matches("enter_kernel(").count(), 1);
    assert!(
        code.contains("watchdog::off_and(&disk::Power,||{unsafe{handoff::enter_kernel("),
        "the kernel is entered without a look at the watchdog"
    );
}
