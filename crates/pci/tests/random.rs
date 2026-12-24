// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Seeded runs: honest buses with random BARs, whose places the kernel's own
//! untyped memory must agree with, and hostile ones through the fuzz
//! target's entry function. A failure prints its seed.
//!
//! 2,000 to 20,000 cases per change each, times `KSCHED_RUNS_SCALE` nightly.

mod common;

use aspis_pci::fuzz::{self, CHANGES, FIXED, FUNCTIONS, NO_BAR, QEMU, QEMU_BARS, SPACE};
use aspis_pci::place::next;
use aspis_pci::{Fault, UNITS, Units, Window, scan};
use common::{Bus, Model, Rng, WINDOW_BUS, runs};
use kmem::untyped::{ObjectType, Untyped};

/// Runs `case` for each seed, and names the seed that fails.
fn each(n: u64, case: impl Fn(&mut Rng) + std::panic::RefUnwindSafe) {
    for seed in 0..runs(n) {
        let run = std::panic::catch_unwind(|| case(&mut Rng::new(seed)));
        if let Err(e) = run {
            eprintln!("seed {seed}");
            std::panic::resume_unwind(e);
        }
    }
}

#[test]
fn honest_buses() {
    each(4_000, |rng| {
        let n = 1 + rng.below(UNITS as u64) as u8;
        let functions = (0..n).map(|n| {
            let entries = 1 + rng.below(100) as u32;
            let mut m = Model::with_msix(0, entries);
            let mut i = 0;
            while i < 6 {
                let wide = i < 5 && rng.below(3) == 0;
                let size = 16 << rng.below(17);
                match rng.below(4) {
                    0 if i > 0 => {}
                    1 if i > 0 => m.registers[4 + i] = 1,
                    // The first holds the table.
                    _ => m.bar(
                        i,
                        size.max(if i == 0 { 4096 } else { 16 }),
                        4 * u32::from(wide),
                    ),
                }
                i += 1 + usize::from(wide);
            }
            let looks = rng.below(5) as u32;
            let m = if rng.below(2) == 0 {
                m.with_reset(looks)
            } else {
                m.settle()
            };
            (n << 3, m)
        });
        let mut bus = Bus::new(functions);
        let s = scan(&mut bus, false);
        let mut units = Units::new();
        for (i, f) in s.functions().enumerate() {
            assert_eq!(f.fault(), None);
            units.add(i as u32, *f).unwrap();
        }
        let size = 4096 << rng.below(13);
        let plan = units.place(Window::new(WINDOW_BUS.into(), size).unwrap());
        // This holds each place to the kernel's.
        bus.make_objects(&units, &plan, size);
        for owner in 1..=2 {
            for role in 0..u32::from(n) {
                let u = units.by_role(role).unwrap();
                let fits = u.function().fault() != Some(Fault::NoRoom);
                assert_eq!(u.open(&mut bus, owner).is_ok(), fits);
                if fits {
                    u.bus_master(&mut bus, owner, rng.below(2) == 0).unwrap();
                    let i = u.index();
                    bus.copies[i] = true;
                }
            }
        }
        assert_eq!(units.stop(&mut bus), 0);
        assert!(bus.everything_is_off());
    });
}

/// The rule itself, against the kernel's, for sizes in any order: largest
/// first, as the driver places them, nothing ever needs rounding.
#[test]
fn the_kernels_rule() {
    each(4_000, |rng| {
        let base = 1 << 32;
        let mut window = Untyped::new(base, 24, true).unwrap();
        let mut watermark = 0;
        for _ in 0..50 {
            let bits = 12 + rng.below(9) as u8;
            let theirs = window.retype(ObjectType::DeviceMemory(bits), 1).ok();
            let ours = next(watermark, bits).filter(|p| p.1 <= 1 << 24);
            assert_eq!(theirs, ours.map(|p| base + p.0));
            watermark = ours.map_or(watermark, |p| p.1);
        }
    });
}

/// A bus for the fuzz entry: some of QEMU's functions, changed, or noise.
fn hostile(rng: &mut Rng) -> Vec<u8> {
    let mut data = vec![0xffu8; FIXED];
    for f in 0..FUNCTIONS {
        let n = match rng.below(6) {
            0 => continue,
            n => n as usize % 4,
        };
        let mut registers = QEMU[n];
        if rng.below(6) == 0 {
            // A reset, at the head of the list.
            registers[0xb0 / 4] = 0x10 | registers[13] << 8;
            registers[0xb4 / 4] = 1 << 28;
            registers[13] = 0xb0;
        }
        // The devices have eight functions each.
        registers[3] |= 1 << 23;
        let bars = if n == 0 { [NO_BAR; 6] } else { QEMU_BARS };
        fuzz::write_function(&mut data, f, &registers, bars);
    }
    data[FIXED - 3] = rng.next() as u8;
    data[FIXED - 2] = [0, 1, 50, 255][rng.below(4) as usize];
    data[FIXED - 1] = [0, 0, 0, 0, 0, 0, 1, 2, 4, 8, 16][rng.below(11) as usize];
    // A few octets of it change, most of them where something is.
    for _ in 0..rng.below(8) {
        let f = rng.below(FUNCTIONS as u64) as usize;
        let at = match rng.below(3) {
            0 => SPACE + rng.below(96) as usize,
            1 => 256 * f + 0x34,
            _ => 256 * f + rng.below(256) as usize,
        };
        data[at] = [rng.next() as u8, 0x11, 0x98, 0x05][rng.below(4) as usize];
    }
    for _ in 0..rng.below(CHANGES as u64) {
        let value = match rng.below(3) {
            0 => 0,
            1 => u32::MAX,
            _ => rng.next() as u32,
        };
        data.push(rng.next() as u8);
        data.push(rng.below(16) as u8);
        data.push([rng.below(64), 1, 0, 4 + rng.below(6), 0x98 / 4][rng.below(5) as usize] as u8);
        data.push(0);
        data.extend(value.to_le_bytes());
    }
    data
}

#[test]
fn hostile_buses() {
    use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
    let (opened, failed, faults) = (AtomicU64::new(0), AtomicU64::new(0), AtomicU64::new(0));
    each(20_000, |rng| {
        let out = fuzz::run(&hostile(rng));
        let opens = out.opens.iter().flatten();
        opened.fetch_add(opens.clone().filter(|r| r.is_ok()).count() as u64, Relaxed);
        failed.fetch_add(opens.filter(|r| r.is_err()).count() as u64, Relaxed);
        faults.fetch_add(out.faults.iter().flatten().count() as u64, Relaxed);
    });
    // The buses are neither all fine nor all broken.
    let n = runs(20_000);
    for (what, count) in [("opened", opened), ("failed", failed), ("faults", faults)] {
        let count = count.into_inner();
        assert!(count > n / 4, "{what}: {count} in {n} runs");
    }
}

/// Noise, and inputs of every length up to the changes.
#[test]
fn noise() {
    each(2_000, |rng| {
        let len = rng.below(FIXED as u64 + 8 * CHANGES as u64 + 100);
        let data: Vec<u8> = (0..len).map(|_| rng.next() as u8).collect();
        fuzz::run(&data);
    });
    for len in 0..FIXED {
        fuzz::run(&vec![0; len]);
    }
}
