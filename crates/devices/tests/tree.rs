// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The device tree's reader on QEMU's own trees, on small trees built here,
//! and on cut and changed ones.
//!
//! The trees in `tests/data/` are what QEMU 11.1.3 makes for `cargo xtask`'s
//! two configurations, with and without `-device sbsa-gwdt`. `REUSE.toml`
//! says how they were made. `/chosen`, with the seeds that QEMU draws, was
//! taken out of them.
//!
//! The seeded test makes 20,000 cases per change, times
//! `KSCHED_RUNS_SCALE` nightly. A failure prints its seed.

mod common;

use aspis_devices::tree::{self, *};
use aspis_devices::{Ask, Interrupt, Region, Requesters};
use common::{Rng, runs};

const A72_V2: &[u8] = include_bytes!("data/a72-v2.dtb");
const A72_V2_GWDT: &[u8] = include_bytes!("data/a72-v2-gwdt.dtb");
const MAX_V3: &[u8] = include_bytes!("data/max-v3.dtb");
const MAX_V3_GWDT: &[u8] = include_bytes!("data/max-v3-gwdt.dtb");

fn region(base: u64, bits: u8) -> Region {
    Region { base, bits }
}

fn spi(n: u32, edge: bool) -> Interrupt {
    Interrupt {
        intid: 32 + n,
        edge,
    }
}

/// Checks an ask's words.
fn asks_for(ask: &Ask, entry: &str, memory: &[Region], irq: &[Interrupt], bus: Option<(u32, u32)>) {
    assert_eq!(ask.entry, entry);
    assert_eq!(ask.resources.memory.as_slice(), memory);
    assert_eq!(ask.resources.interrupts.as_slice(), irq);
    let bus = bus.map(|(first, last)| Requesters { first, last });
    assert_eq!(ask.resources.requesters, bus);
    assert!(!ask.again, "the tree's entries are never started anew");
}

#[test]
fn qemus_trees() {
    for (tree, watchdog) in [
        (A72_V2, false),
        (A72_V2_GWDT, true),
        (MAX_V3, false),
        (MAX_V3_GWDT, true),
    ] {
        let t = tree::read(tree).unwrap();
        assert_eq!(t.skipped(), []);
        let bus = t.bridge().unwrap().bus;
        assert_eq!((bus.first_requester, bus.bus), (0, 0));
        assert_eq!(bus.window_cpu, 0x1000_0000);
        assert_eq!(bus.window_bus, 0x1000_0000);
        assert_eq!(bus.window_size, 16 << 20);
        let asks: Vec<Ask> = t.asks().collect();
        assert_eq!(asks.len(), 3 + usize::from(watchdog));
        // The configuration space of bus 0, and the window.
        let memory = [region(0x40_1000_0000, 20), region(0x1000_0000, 24)];
        asks_for(&asks[0], "pcie", &memory, &[], Some((0, 0xff)));
        let pl061 = [region(0x0903_0000, 12)];
        asks_for(&asks[1], "power-key", &pl061, &[spi(7, false)], None);
        if watchdog {
            // Control, then refresh.
            let frames = [region(0x0f00_1000, 12), region(0x0f00_0000, 12)];
            asks_for(&asks[2], "watchdog", &frames, &[spi(10, false)], None);
        }
        // The clock comes last, and its alarm isn't asked for.
        let pl031 = [region(0x0901_0000, 12)];
        asks_for(asks.last().unwrap(), "pl031", &pl031, &[], None);
        // QEMU pads its tree to 1 MiB.
        let mut padded = tree.to_vec();
        padded.resize(1 << 20, 0);
        assert_eq!(tree::read(&padded), Ok(t));
    }
}

/// Neither the fixtures nor what a reader returns hold the firmware's
/// randomness.
#[test]
fn the_fixtures_hold_no_seeds() {
    for tree in [A72_V2, A72_V2_GWDT, MAX_V3, MAX_V3_GWDT] {
        for name in [&b"seed"[..], b"chosen"] {
            assert!(!tree.windows(name.len()).any(|w| w == name));
        }
    }
}

// ---- Trees built here ---------------------------------------------------

/// Builds a tree.
#[derive(Default)]
struct Builder {
    structure: Vec<u8>,
    strings: Vec<u8>,
}

fn cells(values: &[u32]) -> Vec<u8> {
    values.iter().flat_map(|v| v.to_be_bytes()).collect()
}

impl Builder {
    fn token(&mut self, t: u32) {
        self.structure.extend(t.to_be_bytes());
    }

    fn pad(&mut self) {
        let len = self.structure.len().next_multiple_of(4);
        self.structure.resize(len, 0);
    }

    fn prop(&mut self, name: &str, value: &[u8]) -> &mut Self {
        self.token(3);
        self.token(value.len() as u32);
        self.token(self.strings.len() as u32);
        self.strings.extend(name.as_bytes());
        self.strings.push(0);
        self.structure.extend(value);
        self.pad();
        self
    }

    fn cells(&mut self, name: &str, values: &[u32]) -> &mut Self {
        self.prop(name, &cells(values))
    }

    fn node(&mut self, name: &str, inside: impl FnOnce(&mut Self)) -> &mut Self {
        self.token(1);
        self.structure.extend(name.as_bytes());
        self.structure.push(0);
        self.pad();
        inside(self);
        self.token(2);
        self
    }

    fn finish(mut self) -> Vec<u8> {
        self.token(9);
        let (at, size) = (40u32, self.structure.len() as u32);
        let strings = self.strings.len() as u32;
        let header = [
            0xd00d_feed,
            at + size + strings,
            at,
            at + size,
            at,
            17,
            16,
            0,
            strings,
            size,
        ];
        let mut out = cells(&header);
        out.extend(self.structure);
        out.extend(self.strings);
        out
    }
}

/// A tree whose root has the usual cells and a GIC, and `inside`.
fn tree(inside: impl FnOnce(&mut Builder)) -> Vec<u8> {
    tree_of("a,board", inside)
}

/// The same of this machine.
fn tree_of(machine: &str, inside: impl FnOnce(&mut Builder)) -> Vec<u8> {
    let mut b = Builder::default();
    b.node("", |b| {
        b.prop("compatible", &[machine.as_bytes(), &[0]].concat());
        b.cells("#address-cells", &[2]).cells("#size-cells", &[2]);
        b.cells("interrupt-parent", &[1]);
        b.node("intc", |b| {
            b.cells("phandle", &[1]).cells("#interrupt-cells", &[3]);
        });
        inside(b);
    });
    b.finish()
}

/// A host bridge with these ranges, and what `more` adds before them.
fn bridge(b: &mut Builder, ranges: &[u32], more: impl FnOnce(&mut Builder)) {
    b.node("pcie@0", |b| {
        b.prop("compatible", b"pci-host-ecam-generic\0");
        b.cells("#address-cells", &[3]).cells("#size-cells", &[2]);
        more(b);
        b.cells("reg", &[0x40, 0x1000_0000, 0, 0x1000_0000]);
        b.cells("ranges", ranges);
    });
}

const IO: [u32; 7] = [0x0100_0000, 0, 0, 0, 0x3eff_0000, 0, 0x1_0000];
const MEM: [u32; 7] = [0x0200_0000, 0, 0x1000_0000, 0, 0x1000_0000, 0, 0x2eff_0000];

fn skipped(octets: &[u8]) -> Vec<(Kind, Why)> {
    tree::read(octets).unwrap().skipped().to_vec()
}

#[test]
fn a_bridge_of_another_segment_and_bus() {
    let ranges = [IO, MEM].concat();
    let t = tree(|b| {
        bridge(b, &ranges, |b| {
            b.cells("linux,pci-domain", &[2]);
            b.cells("bus-range", &[0x20, 0x2f]);
        });
    });
    let t = tree::read(&t).unwrap();
    let b = t.bridge().unwrap();
    assert_eq!((b.bus.first_requester, b.bus.bus), (0x2_2000, 0x20));
    let r = b.resources.requesters.as_ref().unwrap();
    assert_eq!((r.first, r.last), (0x2_2000, 0x2_20ff));
}

#[test]
fn windows() {
    let window = |ranges: &[u32]| {
        let t = tree::read(&tree(|b| bridge(b, ranges, |_| {}))).unwrap();
        t.bridge()
            .map(|b| (b.bus.window_cpu, b.bus.window_bus, b.bus.window_size))
            .ok_or_else(|| t.skipped().to_vec())
    };
    let none = Err(vec![(Kind::Bridge, Why::Window)]);
    let mem = |bus: u32, cpu: [u32; 2], size: [u32; 2]| {
        [0x0200_0000, 0, bus, cpu[0], cpu[1], size[0], size[1]]
    };
    // Another address on the bus than for the processor.
    assert_eq!(
        window(&mem(0xf800_0000, [6, 0], [0, 0x0400_0000])),
        Ok((0x6_0000_0000, 0xf800_0000, 16 << 20))
    );
    // Smaller than 16 MiB, and one whose alignment allows less.
    assert_eq!(
        window(&mem(0x1000_0000, [0, 0x1000_0000], [0, 0x30_0000])),
        Ok((0x1000_0000, 0x1000_0000, 2 << 20))
    );
    assert_eq!(
        window(&mem(0x1010_0000, [0, 0x1000_0000], [0, 0x0400_0000])),
        Ok((0x1000_0000, 0x1010_0000, 1 << 20))
    );
    // The second of two, when the first can't be used: it starts at 0 on
    // the bus.
    let zero = mem(0, [0, 0x2000_0000], [0, 0x0100_0000]);
    assert_eq!(window(&[zero, MEM].concat()).unwrap().1, 0x1000_0000);
    assert_eq!(window(&zero), none);
    // On the bridge's own registers, of its first bus and of its last:
    // passed over for the next, and none where there is no next. Right
    // before and right after them is fine.
    let on = [
        mem(0x1000_0000, [0x40, 0x1000_0000], [0, 0x0100_0000]),
        mem(0x1000_0000, [0x40, 0x1f00_0000], [0, 0x0100_0000]),
    ];
    for on in on {
        assert_eq!(window(&on), none);
        let next = [on, MEM].concat();
        assert_eq!(window(&next).unwrap().0, 0x1000_0000);
    }
    for cpu in [0x0f00_0000, 0x2000_0000] {
        let beside = mem(0x1000_0000, [0x40, cpu], [0, 0x0100_0000]);
        assert_eq!(window(&beside).unwrap().0, 0x40_0000_0000 + u64::from(cpu));
    }
    // No 32-bit memory; none at all; less than a page; past 4 GiB on the
    // bus; not a whole entry.
    assert_eq!(window(&IO), none);
    assert_eq!(window(&[]), none);
    assert_eq!(window(&mem(0x1000_0000, [0, 0], [0, 0x800])), none);
    let mut wide = MEM;
    wide[1] = 1;
    assert_eq!(window(&wide), none);
    assert_eq!(window(&MEM[..6]), none);
}

#[test]
fn what_is_left_out_is_named() {
    let bridge_with = |name: &'static str, value: &'static [u32]| {
        skipped(&tree(|b| {
            bridge(b, &MEM, |b| {
                b.cells(name, value);
            })
        }))
    };
    // The first of two properties counts, so this one's `reg` does.
    let registers = vec![(Kind::Bridge, Why::Registers)];
    assert_eq!(
        bridge_with("reg", &[0x40, 0x1000_0000, 0, 0x8_0000]),
        registers
    );
    assert_eq!(
        bridge_with("reg", &[0x40, 0x1000_1000, 0, 0x10_0000]),
        registers
    );
    assert_eq!(bridge_with("reg", &[0x40]), registers);
    let buses = vec![(Kind::Bridge, Why::Buses)];
    assert_eq!(bridge_with("bus-range", &[1, 0]), buses);
    assert_eq!(bridge_with("bus-range", &[0, 0x100]), buses);
    assert_eq!(bridge_with("bus-range", &[0]), buses);
    assert_eq!(bridge_with("linux,pci-domain", &[0x1_0000]), buses);
    // A second bridge.
    let two = tree(|b| {
        bridge(b, &MEM, |_| {});
        bridge(b, &MEM, |_| {});
    });
    assert_eq!(skipped(&two), [(Kind::Bridge, Why::Second)]);
    assert!(tree::read(&two).unwrap().bridge().is_some());

    let watchdog = |reg: &'static [u32], interrupts: &'static [u32]| {
        skipped(&tree(|b| {
            b.node("watchdog", |b| {
                b.prop("compatible", b"arm,sbsa-gwdt\0");
                b.cells("reg", reg).cells("interrupts", interrupts);
            });
        }))
    };
    const FRAMES: &[u32] = &[0, 0x1000, 0, 0x1000, 0, 0x2000, 0, 0x1000];
    assert_eq!(watchdog(FRAMES, &[0, 1, 4]), []);
    let registers = vec![(Kind::Watchdog, Why::Registers)];
    // One frame; an odd size; a size under a page; no multiple of its size.
    assert_eq!(watchdog(&FRAMES[..4], &[0, 1, 4]), registers);
    assert_eq!(
        watchdog(&[0, 0, 0, 0x3000, 0, 0, 0, 0x1000], &[0, 1, 4]),
        registers
    );
    assert_eq!(
        watchdog(&[0, 0, 0, 0x800, 0, 0, 0, 0x1000], &[0, 1, 4]),
        registers
    );
    assert_eq!(
        watchdog(&[0, 0x1000, 0, 0x2000, 0, 0, 0, 0x1000], &[0, 1, 4]),
        registers
    );
    let interrupt = vec![(Kind::Watchdog, Why::Interrupt)];
    // A private one, a falling edge, one out of range, half of one.
    assert_eq!(watchdog(FRAMES, &[1, 1, 4]), interrupt);
    assert_eq!(watchdog(FRAMES, &[0, 1, 2]), interrupt);
    assert_eq!(watchdog(FRAMES, &[0, 988, 4]), interrupt);
    assert_eq!(watchdog(FRAMES, &[0, 1]), interrupt);
}

#[test]
fn the_power_key() {
    let keys = |code: u32, gpios: &'static [u32], status: &'static [u8]| {
        tree(|b| {
            b.node("gpio-keys", |b| {
                b.prop("compatible", b"gpio-keys\0");
                b.node("other", |b| {
                    b.cells("linux,code", &[1]).cells("gpios", &[2, 1, 0]);
                });
                b.node("poweroff", |b| {
                    b.cells("linux,code", &[code]).cells("gpios", gpios);
                });
            });
            b.node("pl061", |b| {
                b.prop("compatible", b"arm,pl061\0arm,primecell\0");
                b.cells("phandle", &[2]).prop("status", status);
                b.cells("reg", &[0, 0x1000, 0, 0x1000]);
                b.cells("interrupts", &[0, 7, 1]);
            });
        })
    };
    let good = tree::read(&keys(116, &[2, 3, 0], b"okay\0")).unwrap();
    assert_eq!(good.devices()[0].kind, Kind::PowerKey);
    let irq = good.devices()[0].resources.interrupts.as_slice();
    assert_eq!(irq, [spi(7, true)]);
    let bad = [(Kind::PowerKey, Why::Key)];
    // Another pin; no such controller; its controller is off; no flags.
    assert_eq!(skipped(&keys(116, &[2, 4, 0], b"okay\0")), bad);
    assert_eq!(skipped(&keys(116, &[1, 3, 0], b"okay\0")), bad);
    assert_eq!(skipped(&keys(116, &[2, 3, 0], b"disabled\0")), bad);
    assert_eq!(skipped(&keys(116, &[2, 3], b"okay\0")), bad);
    // No key of that code is no device at all.
    let none = tree::read(&keys(117, &[2, 3, 0], b"okay\0")).unwrap();
    assert_eq!((none.devices(), none.skipped()), (&[][..], &[][..]));
}

#[test]
fn the_clock() {
    let clock_of = |machine: &str, inside: &dyn Fn(&mut Builder)| {
        let t = tree_of(machine, |b| {
            b.node("pl031", |b| {
                b.prop("compatible", b"arm,pl031\0arm,primecell\0");
                inside(b);
            });
        });
        tree::read(&t).unwrap()
    };
    let clock = |inside: &dyn Fn(&mut Builder)| clock_of("a,board", inside);
    let reg = |cells: &'static [u32]| {
        clock(&move |b| {
            b.cells("reg", cells);
        })
    };
    const PAGE: &[u32] = &[0, 0x1000, 0, 0x1000];
    let good = reg(PAGE);
    assert_eq!(good.skipped(), []);
    let asks: Vec<Ask> = good.asks().collect();
    assert_eq!(asks.len(), 1);
    asks_for(&asks[0], "pl031", &[region(0x1000, 12)], &[], None);
    // An alarm that makes no sense harms nothing.
    let alarm = clock(&|b| {
        b.cells("reg", PAGE).cells("interrupts", &[0, 2]);
    });
    assert_eq!(alarm, good);

    // No registers; half of an entry; less than a page; an odd size; no
    // multiple of its size.
    let bad = [(Kind::Clock, Why::Registers)];
    let none = clock(&|_| {});
    let others = [
        reg(&PAGE[..2]),
        reg(&[0, 0x1000, 0, 0x800]),
        reg(&[0, 0, 0, 0x3000]),
        reg(&[0, 0x1000, 0, 0x2000]),
    ];
    for t in others.iter().chain([&none]) {
        assert_eq!((t.skipped(), t.asks().count()), (&bad[..], 0));
    }
    // One that is off, and a tree without one, are no device at all. QEMU's
    // firmware says of a good one that it is off.
    let status = |machine: &str, status: &[u8]| {
        clock_of(machine, &|b| {
            b.cells("reg", PAGE).prop("status", status);
        })
    };
    const QEMU: &str = "linux,dummy-virt";
    assert_eq!(status(QEMU, b"disabled\0"), good);
    for t in [
        status("a,board", b"disabled\0"),
        status("linux,dummy-virt-2", b"disabled\0"),
        status(QEMU, b"fail\0"),
        tree::read(&tree(|_| {})).unwrap(),
    ] {
        assert_eq!((t.skipped(), t.asks().count()), (&[][..], 0));
    }
    // No other device is taken for on when it is off.
    let watchdog = tree_of(QEMU, |b| {
        b.node("watchdog", |b| {
            b.prop("compatible", b"arm,sbsa-gwdt\0");
            b.cells("reg", &[0, 0x1000, 0, 0x1000, 0, 0x2000, 0, 0x1000]);
            b.cells("interrupts", &[0, 1, 4]);
            b.prop("status", b"disabled\0");
        });
    });
    assert_eq!(tree::read(&watchdog).unwrap().asks().count(), 0);
}

/// The Raspberry Pi 4's random number generator: its driver gets the page that
/// its 40 octets of registers are in.
#[test]
fn the_raspberry_pis_generator() {
    let rng = |reg: &'static [u32], status: &'static [u8]| {
        let t = tree(|b| {
            b.node("rng", |b| {
                b.prop("compatible", b"brcm,bcm2711-rng200\0");
                b.cells("reg", reg).prop("status", status);
            });
        });
        tree::read(&t).unwrap()
    };
    // At the start of a page, in it, at its end, and all of it.
    for reg in [
        &[0, 0xfe10_4000, 0, 0x28],
        &[0, 0xfe10_4100, 0, 0x28],
        &[0, 0xfe10_4fd8, 0, 0x28],
        &[0, 0xfe10_4000, 0, 0x1000],
    ] {
        let t = rng(reg, b"okay\0");
        assert_eq!(t.skipped(), []);
        let asks: Vec<Ask> = t.asks().collect();
        assert_eq!(asks.len(), 1);
        asks_for(&asks[0], "rng200", &[region(0xfe10_4000, 12)], &[], None);
    }
    // None; half of an entry; no octets; past the page's end, by one word or
    // by all there is.
    for reg in [
        &[][..],
        &[0, 0xfe10_4000],
        &[0, 0xfe10_4000, 0, 0],
        &[0, 0xfe10_4fdc, 0, 0x28],
        &[0, 0xfe10_4000, 0, 0x1004],
        &[u32::MAX, 0xffff_fffc, u32::MAX, u32::MAX],
    ] {
        let t = rng(reg, b"okay\0");
        let bad = [(Kind::Rng, Why::Registers)];
        assert_eq!((t.skipped(), t.asks().count()), (&bad[..], 0), "{reg:x?}");
    }
    let off = rng(&[0, 0xfe10_4000, 0, 0x28], b"disabled\0");
    assert_eq!((off.skipped(), off.asks().count()), (&[][..], 0));
}

/// The Raspberry Pi 4's SD card: its driver gets the page that its registers are
/// in, and its interrupt. Without either there is no driver.
#[test]
fn the_raspberry_pis_card() {
    let card = |reg: &'static [u32], interrupts: &'static [u32], status: &'static [u8]| {
        let t = tree(|b| {
            b.node("mmc", |b| {
                b.prop("compatible", b"brcm,bcm2711-emmc2\0");
                b.cells("reg", reg).cells("interrupts", interrupts);
                b.prop("status", status);
            });
        });
        tree::read(&t).unwrap()
    };
    let (reg, irq) = (&[0, 0xfe34_0000, 0, 0x100], &[0, 126, 4]);
    let t = card(reg, irq, b"okay\0");
    assert_eq!(t.skipped(), []);
    let asks: Vec<Ask> = t.asks().collect();
    assert_eq!(asks.len(), 1);
    assert_eq!(asks[0].entry, "emmc2");
    assert_eq!(
        asks[0].resources.memory.as_slice(),
        [region(0xfe34_0000, 12)]
    );
    let [i] = asks[0].resources.interrupts.as_slice() else {
        panic!("one interrupt");
    };
    assert_eq!((i.intid, i.edge), (158, false));

    let skipped = |t: tree::Tree, why| {
        assert_eq!(
            (t.skipped(), t.asks().count()),
            (&[(Kind::Card, why)][..], 0)
        );
    };
    skipped(card(&[], irq, b"okay\0"), Why::Registers);
    skipped(
        card(&[0, 0xfe34_0f80, 0, 0x100], irq, b"okay\0"),
        Why::Registers,
    );
    // None, one of a core's own, and a falling edge.
    skipped(card(reg, &[], b"okay\0"), Why::Interrupt);
    skipped(card(reg, &[1, 14, 4], b"okay\0"), Why::Interrupt);
    skipped(card(reg, &[0, 126, 2], b"okay\0"), Why::Interrupt);
    assert_eq!(card(reg, irq, b"disabled\0").asks().count(), 0);
}

/// The controller of the Raspberry Pi 4's USB-C port: its driver gets the
/// registers, 64 KiB with the FIFOs in them, and the interrupt.
#[test]
fn the_raspberry_pis_usb_port() {
    let usb = |reg: &'static [u32], interrupts: &'static [u32]| {
        let t = tree(|b| {
            b.node("usb", |b| {
                b.prop("compatible", b"brcm,bcm2708-usb\0");
                b.cells("reg", reg).cells("interrupts", interrupts);
                b.prop("status", b"okay\0");
            });
        });
        tree::read(&t).unwrap()
    };
    let (reg, irq) = (&[0, 0xfe98_0000, 0, 0x1_0000], &[0, 73, 4]);
    let t = usb(reg, irq);
    assert_eq!(t.skipped(), []);
    let asks: Vec<Ask> = t.asks().collect();
    assert_eq!(asks.len(), 1);
    assert_eq!(asks[0].entry, "usb-console");
    assert_eq!(
        asks[0].resources.memory.as_slice(),
        [region(0xfe98_0000, 16)]
    );
    let [i] = asks[0].resources.interrupts.as_slice() else {
        panic!("one interrupt");
    };
    assert_eq!((i.intid, i.edge), (105, false));

    let off = usb(&[0, 0xfe98_0000, 0, 0x1_0200], irq);
    assert_eq!(off.skipped(), [(Kind::Usb, Why::Registers)]);
    let off = usb(reg, &[]);
    assert_eq!(off.skipped(), [(Kind::Usb, Why::Interrupt)]);
}

#[test]
fn the_raspberry_pis_watchdog() {
    let watchdog = |reg: &'static [u32]| {
        let t = tree(|b| {
            b.node("watchdog", |b| {
                b.prop("compatible", b"brcm,bcm2711-pm\0brcm,bcm2835-pm-wdt\0");
                b.cells("reg", reg);
            });
        });
        tree::read(&t).unwrap()
    };
    let t = watchdog(&[0, 0xfe10_0000, 0, 0x114]);
    assert_eq!(t.skipped(), []);
    let asks: Vec<Ask> = t.asks().collect();
    assert_eq!((asks.len(), asks[0].entry), (1, "watchdog"));
    // One frame, by which the driver knows it from the generic one.
    let memory = asks[0].resources.memory.as_slice();
    assert_eq!(memory, [region(0xfe10_0000, 12)]);
    assert_eq!(asks[0].resources.interrupts.as_slice().len(), 0);
    let off = watchdog(&[0, 0xfe10_0000, 0, 0x1001]);
    assert_eq!(off.skipped(), [(Kind::Watchdog, Why::Registers)]);
}

/// A disabled node, a node below the first level, and `/chosen` count for
/// nothing.
#[test]
fn what_is_not_looked_at() {
    let watchdog = |b: &mut Builder| {
        b.prop("compatible", b"arm,sbsa-gwdt\0");
        b.cells("reg", &[0, 0x1000, 0, 0x1000, 0, 0x2000, 0, 0x1000]);
        b.cells("interrupts", &[0, 1, 4]);
    };
    let count = |name: &str, status: &[u8], deep: bool| {
        let t = tree(|b| {
            let node = |b: &mut Builder| {
                b.node(name, |b| {
                    watchdog(b);
                    b.prop("status", status);
                });
            };
            if deep {
                b.node("soc", node);
            } else {
                node(b);
            }
        });
        let t = tree::read(&t).unwrap();
        assert_eq!(t.skipped(), []);
        t.devices().len()
    };
    assert_eq!(count("watchdog", b"okay\0", false), 1);
    assert_eq!(count("watchdog", b"disabled\0", false), 0);
    assert_eq!(count("watchdog", b"\0", false), 0);
    assert_eq!(count("watchdog", b"okay\0", true), 0);
    assert_eq!(count("chosen", b"okay\0", false), 0);
}

#[test]
fn each_limit_is_named() {
    // The nodes: the root, the GIC, and the rest.
    let with_nodes = |n: usize| {
        tree(|b| {
            for _ in 0..n - 2 {
                b.node("n", |_| {});
            }
        })
    };
    assert!(tree::read(&with_nodes(MAX_NODES)).is_ok());
    let e = tree::read(&with_nodes(MAX_NODES + 1)).unwrap_err();
    assert_eq!(e, TreeError::Limit(Limit::Nodes));
    assert_eq!(e.to_string(), "a device tree of more than 4096 nodes");

    fn nest(b: &mut Builder, n: usize) {
        if n > 0 {
            b.node("n", |b| nest(b, n - 1));
        }
    }
    assert!(tree::read(&tree(|b| nest(b, MAX_DEPTH - 1))).is_ok());
    let e = tree::read(&tree(|b| nest(b, MAX_DEPTH))).unwrap_err();
    assert_eq!(e, TreeError::Limit(Limit::Depth));
    assert_eq!(e.to_string(), "a device tree of more than 8 levels");

    let with_ranges = |n: usize| tree(|b| bridge(b, &MEM.repeat(n), |_| {}));
    assert!(tree::read(&with_ranges(MAX_RANGES)).is_ok());
    let e = tree::read(&with_ranges(MAX_RANGES + 1)).unwrap_err();
    assert_eq!(e, TreeError::Limit(Limit::Ranges));
    assert_eq!(
        e.to_string(),
        "a device tree of more than 8 ranges of a PCIe bridge"
    );

    let with_devices = |n: usize, good: bool| {
        tree(|b| {
            for i in 0..n as u32 {
                b.node("watchdog", |b| {
                    b.prop("compatible", b"arm,sbsa-gwdt\0");
                    let at = 0x2000 * i;
                    b.cells("reg", &[0, at, 0, 0x1000, 0, at + 0x1000, 0, 0x1000]);
                    b.cells("interrupts", &[u32::from(!good), 1, 4]);
                });
            }
        })
    };
    for good in [true, false] {
        let t = tree::read(&with_devices(MAX_DEVICES, good)).unwrap();
        assert_eq!(t.devices().len() + t.skipped().len(), MAX_DEVICES);
        // One entry drives the first.
        assert_eq!(t.asks().count(), usize::from(good));
        let e = tree::read(&with_devices(MAX_DEVICES + 1, good)).unwrap_err();
        assert_eq!(e, TreeError::Limit(Limit::Devices));
        assert_eq!(e.to_string(), "a device tree of more than 32 devices");
    }
}

/// What the `fdt` crate would panic on or skip is refused before it sees it.
#[test]
fn broken_structures() {
    let good = tree(|_| {});
    assert!(tree::read(&good).is_ok());
    let with = |structure: &[u32], strings: &[u8]| {
        tree::read(
            &Builder {
                structure: cells(structure),
                strings: strings.to_vec(),
            }
            .finish(),
        )
        .map(|_| ())
    };
    let bad = Err(TreeError::Structure);
    const NAME: u32 = u32::from_be_bytes(*b"n\0\0\0");
    // A root alone.
    assert_eq!(with(&[1, 0, 2], b""), Ok(()));
    // Nothing; an end too many; one too few; two roots; a root with a name.
    assert_eq!(with(&[], b""), bad);
    assert_eq!(with(&[1, 0, 2, 2], b""), bad);
    assert_eq!(with(&[1, 0], b""), bad);
    assert_eq!(with(&[1, 0, 2, 1, 0, 2], b""), bad);
    assert_eq!(with(&[1, NAME, 2], b""), bad);
    // A property outside a node, after a child, past the block, and with a
    // name that isn't there, has no end or isn't text.
    assert_eq!(with(&[3, 0, 0], b"p\0"), bad);
    assert_eq!(with(&[1, 0, 1, NAME, 2, 3, 0, 0, 2], b"p\0"), bad);
    assert_eq!(with(&[1, 0, 3, 64, 0, 2], b"p\0"), bad);
    assert_eq!(with(&[1, 0, 3, u32::MAX, 0, 2], b"p\0"), bad);
    assert_eq!(with(&[1, 0, 3, 0, 9, 2], b"p\0"), bad);
    assert_eq!(with(&[1, 0, 3, 0, 0, 2], b"p"), bad);
    assert_eq!(with(&[1, 0, 3, 0, 0, 2], b"\xff\0"), bad);
    assert_eq!(with(&[1, 0, 3, 0, 0, 2], b"p\0"), Ok(()));
    // A name of 64 octets, and of 65.
    let long = |n: usize| [vec![b'p'; n], vec![0]].concat();
    assert_eq!(with(&[1, 0, 3, 0, 0, 2], &long(MAX_NAME)), Ok(()));
    assert_eq!(with(&[1, 0, 3, 0, 0, 2], &long(MAX_NAME + 1)), bad);
    // Cell counts that aren't one cell.
    assert_eq!(with(&[1, 0, 3, 0, 0, 2], b"#size-cells\0"), bad);
    assert_eq!(with(&[1, 0, 3, 8, 0, 1, 1, 2], b"#address-cells\0"), bad);
    // NOPs, anywhere, and a token that isn't one.
    assert_eq!(with(&[4, 1, 0, 2], b""), Err(TreeError::Nop));
    assert_eq!(with(&[1, 0, 4, 2], b""), Err(TreeError::Nop));
    assert_eq!(with(&[1, 0, 5, 2], b""), bad);
    // The header.
    for (at, value) in [(0, 0), (1, 1 << 30), (2, u32::MAX), (3, u32::MAX)]
        .into_iter()
        .chain([(5, 16), (6, 18), (8, u32::MAX), (9, u32::MAX)])
    {
        let mut t = good.clone();
        t[4 * at..4 * at + 4].copy_from_slice(&u32::to_be_bytes(value));
        assert_eq!(tree::read(&t), Err(TreeError::Header), "word {at}");
    }
}

/// What must hold of every tree that is read.
fn holds(t: &Tree) {
    let regions = |r: &aspis_devices::Resources| {
        for m in r.memory.as_slice() {
            assert!((12..=26).contains(&m.bits));
            assert_eq!(m.base % (1 << m.bits), 0);
            assert!(m.base.checked_add(1 << m.bits).is_some());
        }
        for i in r.interrupts.as_slice() {
            assert!((32..1020).contains(&i.intid));
        }
    };
    if let Some(b) = t.bridge() {
        assert_eq!(b.resources.memory.as_slice().len(), 2);
        let (size, bus) = (b.bus.window_size, b.bus.window_bus);
        assert!(size.is_power_of_two() && size <= 16 << 20);
        assert!(bus != 0 && bus % size == 0 && bus + size <= 1 << 32);
        let [config, window] = b.resources.memory.as_slice() else {
            unreachable!()
        };
        assert_eq!(b.bus.window_cpu, window.base);
        let end = |r: &Region| r.base + (1 << r.bits);
        assert!(end(config) <= window.base || end(window) <= config.base);
        regions(&b.resources);
    }
    for d in t.devices() {
        regions(&d.resources);
    }
    let mut names: Vec<_> = t.asks().map(|a| a.entry).collect();
    let n = names.len();
    names.sort_unstable();
    names.dedup();
    assert_eq!(names.len(), n, "an entry is asked for twice");
}

/// Cut and changed trees: they are read or refused, and never panic.
#[test]
fn changed_trees() {
    let mut read = 0u64;
    let runs = runs(20_000);
    for seed in 0..runs {
        let case = std::panic::catch_unwind(|| {
            let mut rng = Rng::new(seed);
            let mut t = [A72_V2, A72_V2_GWDT, MAX_V3, MAX_V3_GWDT][rng.below(4) as usize].to_vec();
            // Most changes go where the known devices are, or anywhere.
            for _ in 0..1 + rng.below(6) {
                let words = t.len() as u64 / 4;
                let at = 4 * rng.below(words) as usize;
                let value = match rng.below(6) {
                    // Another token or a small number.
                    0 | 1 => rng.below(10) as u32,
                    2 => 1 << rng.below(32),
                    3 => u32::MAX - rng.below(4) as u32,
                    // Another word of the tree.
                    4 => {
                        let from = 4 * rng.below(words) as usize;
                        u32::from_be_bytes(t[from..from + 4].try_into().unwrap())
                    }
                    // One bit.
                    _ => {
                        let old = u32::from_be_bytes(t[at..at + 4].try_into().unwrap());
                        old ^ 1 << rng.below(32)
                    }
                };
                t[at..at + 4].copy_from_slice(&value.to_be_bytes());
            }
            if rng.below(8) == 0 {
                t.truncate(rng.below(t.len() as u64) as usize);
            }
            match tree::read(&t) {
                Ok(t) => {
                    holds(&t);
                    true
                }
                Err(_) => false,
            }
        });
        match case {
            Ok(ok) => read += u64::from(ok),
            Err(e) => {
                eprintln!("seed {seed}");
                std::panic::resume_unwind(e);
            }
        }
    }
    // Neither all are refused nor all are read.
    assert!(
        read > runs / 10 && read < runs * 9 / 10,
        "{read} of {runs} read"
    );
}
