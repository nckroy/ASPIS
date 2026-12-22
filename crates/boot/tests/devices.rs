// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What a driver gets of the hardware (ADR 0073, rule 6; C20b): every
//! refusal of a request, the record that is written once, and how the
//! boot's pieces of device memory are halved down to a region. The halving
//! is checked against a model of the kernel's untyped memory, in seeded
//! runs too.

mod common;

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};

use aspis_boot::devices::*;
use aspis_boot::manifest::types::*;
use common::*;
use kmem::untyped::split;

const KIB: u64 = 1 << 10;

fn region(base: u64, bits: u8) -> Region {
    Region { base, bits }
}

/// A request for these regions.
fn regions(all: &[Region]) -> Resources {
    let mut r = Resources::default();
    for (to, region) in r.regions.iter_mut().zip(all) {
        *to = Some(*region);
    }
    r
}

/// A request for these interrupts, each triggered by an edge.
fn interrupts(all: &[u32]) -> Resources {
    let mut r = Resources::default();
    for (to, intid) in r.interrupts.iter_mut().zip(all) {
        *to = Some(Interrupt {
            intid: *intid,
            edge: true,
        });
    }
    r
}

fn requesters(first: u32, last: u32) -> Resources {
    Resources {
        requesters: Some(Requesters { first, last }),
        ..Resources::default()
    }
}

/// The device memory of the tests: 1 MiB at 0x900_0000, and 4 KiB apart.
const RANGES: [(u64, u64); 2] = [(0x900_0000, 0x910_0000), (0xa00_1000, 0xa00_2000)];

/// The boot's pieces of these ranges, as the kernel divides them, each with
/// a slot of its own.
fn pieces(ranges: &[(u64, u64)]) -> Pieces {
    let mut p = Pieces::new();
    for (n, (base, bits)) in ranges
        .iter()
        .flat_map(|&(start, end)| split(start, end, true))
        .enumerate()
    {
        assert!(p.add(region(base, bits), n as u64));
    }
    p
}

/// A manager that starts in order, two drivers without device control, and
/// one with it.
fn node() -> Manifest<'static> {
    let on_request = |name| Entry {
        start: Start::OnRequest,
        ..entry(name)
    };
    manifest_of(vec![
        entry("manager"),
        on_request("clock"),
        on_request("dog"),
        Entry {
            routes: seq(vec![route("device_control", Resource::DeviceControl)]),
            ..on_request("bus")
        },
    ])
}

fn drivers(m: &Manifest<'static>) -> Drivers<'static> {
    Drivers::of(m, |e| (*e.name).to_owned().leak())
}

/// Asks in a node where nobody asked for anything yet.
fn first(name: &str, r: &Resources) -> Result<usize, Refused> {
    let records = Records::new();
    let answer = records.ask(&drivers(&node()), &pieces(&RANGES), name, r);
    // A refusal writes nothing down.
    for n in 0..aspis_boot::ENTRIES {
        let expected = (answer == Ok(n)).then_some(*r);
        assert_eq!(records.get(n), expected, "entry {n} after {answer:?}");
    }
    answer
}

#[test]
fn an_entry_that_starts_on_request_gets_what_was_asked() {
    let r = Resources {
        interrupts: interrupts(&[32, 1019]).interrupts,
        ..regions(&[region(0x900_0000, 12), region(0xa00_1000, 12)])
    };
    assert_eq!(first("clock", &r), Ok(1));
    assert_eq!(first("dog", &Resources::default()), Ok(2));
    assert_eq!(first("bus", &requesters(0, u32::MAX)), Ok(3));
    assert_eq!(first("bus", &requesters(7, 7)), Ok(3));
}

#[test]
fn only_an_entry_that_starts_on_request() {
    let r = Resources::default();
    for name in ["manager", "nobody", "", "cloc", "clock "] {
        assert_eq!(first(name, &r), Err(Refused::NoSuchEntry), "{name}");
    }
}

#[test]
fn a_region_is_whole_device_memory() {
    let bad = |r| {
        assert_eq!(
            first("clock", &regions(&[r])),
            Err(Refused::BadRegion),
            "{r:?}"
        )
    };
    // Sizes out of bounds.
    for bits in [0, 1, 11, 27, 63, 64, 255] {
        bad(region(0x900_0000, bits));
    }
    // Bases that aren't multiples.
    bad(region(0x900_0800, 12));
    bad(region(0x900_1000, 13));
    // Past the end of the addresses.
    bad(region(u64::MAX - 0xfff, 12));
    // No device memory, before, between and after it; and in part.
    bad(region(0x8ff_f000, 12));
    bad(region(0x910_0000, 12));
    bad(region(0xa00_0000, 12));
    bad(region(0xa00_0000, 13));
    bad(region(0x900_0000, 21));
    // All of it.
    assert_eq!(first("clock", &regions(&[region(0x900_0000, 20)])), Ok(1));
}

#[test]
fn regions_of_one_request_are_apart() {
    let (page, two) = (region(0x900_2000, 12), region(0x900_2000, 13));
    let inside = region(0x900_3000, 12);
    for all in [[page, page], [page, two], [two, page], [two, inside]] {
        assert_eq!(
            first("clock", &regions(&all)),
            Err(Refused::BadRegion),
            "{all:?}"
        );
    }
    let last = [region(0x900_0000, 12), region(0x900_1000, 12), page, page];
    assert_eq!(first("clock", &regions(&last)), Err(Refused::BadRegion));
    assert_eq!(first("clock", &regions(&[page, inside])), Ok(1));
}

#[test]
fn an_interrupt_is_an_spi() {
    for intid in [0, 31, 1020, 1023, 4096, 8192, u32::MAX] {
        let r = interrupts(&[33, intid]);
        assert_eq!(first("clock", &r), Err(Refused::BadInterrupt), "{intid}");
    }
    let twice = interrupts(&[40, 41, 40]);
    assert_eq!(first("clock", &twice), Err(Refused::BadInterrupt));
}

#[test]
fn requesters_come_with_device_control_alone() {
    let none = Resources::default();
    let bad = Err(Refused::BadRequesters);
    assert_eq!(first("clock", &requesters(0, 7)), bad);
    assert_eq!(first("bus", &none), bad);
    assert_eq!(first("bus", &requesters(8, 7)), bad);
}

#[test]
fn what_another_entry_has_is_taken() {
    let records = Records::new();
    let (d, p) = (drivers(&node()), pieces(&RANGES));
    let ask = |name: &str, r: &Resources| records.ask(&d, &p, name, r);
    let clock = Resources {
        interrupts: interrupts(&[40]).interrupts,
        ..regions(&[region(0x900_4000, 14)])
    };
    assert_eq!(ask("clock", &clock), Ok(1));
    for r in [
        region(0x900_4000, 14),
        region(0x900_7000, 12),
        region(0x900_0000, 16),
    ] {
        assert_eq!(ask("dog", &regions(&[r])), Err(Refused::BadRegion), "{r:?}");
    }
    // Triggered by a level this time: the number counts.
    let mut level = interrupts(&[40]);
    level.interrupts[0] = Some(Interrupt {
        intid: 40,
        edge: false,
    });
    assert_eq!(ask("dog", &level), Err(Refused::BadInterrupt));
    // The refusals left the entry free to ask for something else.
    let dog = Resources {
        interrupts: interrupts(&[41]).interrupts,
        ..regions(&[region(0x900_8000, 15)])
    };
    assert_eq!(ask("dog", &dog), Ok(2));
    assert_eq!((records.get(1), records.get(2)), (Some(clock), Some(dog)));
}

#[test]
fn a_record_is_written_once() {
    let records = Records::new();
    let (d, p) = (drivers(&node()), pieces(&RANGES));
    let ask = |r: &Resources| records.ask(&d, &p, "bus", r);
    let level = Interrupt {
        intid: 41,
        edge: false,
    };
    let mut r = Resources {
        interrupts: interrupts(&[40, 0]).interrupts,
        requesters: requesters(0, 0xffff).requesters,
        ..regions(&[region(0x900_0000, 12), region(0x900_1000, 12)])
    };
    r.interrupts[1] = Some(level);
    assert_eq!(ask(&r), Ok(3));
    for _ in 0..3 {
        assert_eq!(ask(&r), Ok(3), "the same request again");
    }
    // Everything that can differ.
    type Change = fn(&mut Resources);
    let changes: [Change; 8] = [
        |r| r.regions[0] = None,
        |r| r.regions[2] = Some(region(0x900_2000, 12)),
        |r| r.regions.swap(0, 1),
        |r| r.interrupts[0] = None,
        |r| r.interrupts.swap(0, 1),
        |r| r.interrupts[1].as_mut().unwrap().edge = true,
        |r| r.requesters = None,
        |r| r.requesters.as_mut().unwrap().last = 0xfffe,
    ];
    for (n, change) in changes.iter().enumerate() {
        let mut other = r;
        change(&mut other);
        assert_eq!(ask(&other), Err(Refused::Different), "change {n}");
        assert_eq!(records.get(3), Some(r));
    }
}

/// B reads a record while D writes it: it sees none of it, or all.
#[test]
fn a_record_is_read_whole() {
    let (d, p) = (drivers(&node()), pieces(&RANGES));
    let r = Resources {
        interrupts: interrupts(&[40, 41, 42, 43]).interrupts,
        requesters: requesters(1, 2).requesters,
        ..regions(&[0, 1, 2, 3].map(|n| region(0x900_0000 + n * 4 * KIB, 12)))
    };
    for _ in 0..runs(200) {
        let (records, started) = (Records::new(), AtomicBool::new(false));
        std::thread::scope(|scope| {
            scope.spawn(|| {
                while !started.load(Ordering::Acquire) {
                    std::hint::spin_loop();
                }
                assert_eq!(records.ask(&d, &p, "bus", &r), Ok(3));
            });
            started.store(true, Ordering::Release);
            // The writer ends, so this does.
            loop {
                if let Some(seen) = records.get(3) {
                    assert_eq!(seen, r);
                    break;
                }
                std::hint::spin_loop();
            }
        });
    }
}

/// The kernel's untyped memory, as far as halving it goes.
#[derive(Default)]
struct Kernel {
    /// What is in each slot, and whether something was made from it.
    slots: BTreeMap<u64, (Region, bool)>,
}

impl Kernel {
    /// With the boot's pieces in the slots that [`pieces`] gives them.
    fn with(ranges: &[(u64, u64)]) -> Kernel {
        let all = ranges.iter().flat_map(|&(s, e)| split(s, e, true));
        let slots = all.enumerate();
        Kernel {
            slots: slots
                .map(|(n, (base, bits))| (n as u64, (region(base, bits), false)))
                .collect(),
        }
    }

    fn halve(&mut self, slot: u64, bits: u8) -> Result<[u64; 2], &'static str> {
        let (from, used) = self.slots.get_mut(&slot).ok_or("an empty slot")?;
        if *used || from.bits != bits + 1 {
            return Err("it is used, or isn't of twice the size");
        }
        *used = true;
        let base = from.base;
        let next = self.slots.keys().max().unwrap() + 1;
        self.slots.insert(next, (region(base, bits), false));
        let upper = region(base + (1 << bits), bits);
        self.slots.insert(next + 1, (upper, false));
        Ok([next, next + 1])
    }
}

/// Has B take each region, and checks what it gets: exactly the region, a
/// piece that nothing was made from, and the same one the next time.
fn take(ranges: &[(u64, u64)], all: &[Region]) -> usize {
    let (mut p, mut kernel) = (pieces(ranges), Kernel::with(ranges));
    let mut got = Vec::new();
    for r in all {
        let slot = p.hold(*r, |s, bits| kernel.halve(s, bits)).unwrap();
        assert_eq!(kernel.slots[&slot], (*r, false));
        got.push(slot);
    }
    for (r, slot) in all.iter().zip(&got) {
        assert_eq!(p.hold(*r, |_, _| Err("again")), Ok(*slot), "{r:?}");
        assert_eq!(kernel.slots[slot], (*r, false));
    }
    let boot = pieces(ranges).counts().0;
    assert_eq!(p.counts(), (boot, kernel.slots.len() - boot));
    p.counts().1
}

#[test]
fn a_piece_is_halved_down_to_the_region() {
    // A piece of the boot's is a region as it is.
    assert_eq!(take(&RANGES, &[region(0xa00_1000, 12)]), 0);
    assert_eq!(take(&RANGES, &[region(0x900_0000, 20)]), 0);
    // 1 MiB to 4 KiB takes 8 halvings, and the next page is there then.
    assert_eq!(take(&RANGES, &[region(0x900_5000, 12)]), 16);
    let two = [region(0x900_5000, 12), region(0x900_4000, 12)];
    assert_eq!(take(&RANGES, &two), 16);
    // From the largest piece that the kernel makes.
    let all = [(0, 1 << 47)];
    assert_eq!(take(&all, &[region((1 << 47) - (4 << 10), 12)]), 70);
}

#[test]
fn a_region_in_no_whole_piece_is_never_given() {
    let mut p = pieces(&RANGES);
    let mut kernel = Kernel::with(&RANGES);
    let two = region(0x900_4000, 13);
    p.hold(two, |s, bits| kernel.halve(s, bits)).unwrap();
    // In what is held, around it, and in no piece at all.
    for r in [
        region(0x900_5000, 12),
        region(0x900_4000, 14),
        region(0x800_0000, 12),
    ] {
        let before = kernel.slots.len();
        let got = p.hold(r, |s, bits| kernel.halve(s, bits));
        assert_eq!(got, Err(NotHeld::Nowhere), "{r:?}");
        assert_eq!(kernel.slots.len(), before, "{r:?}");
    }
    // A refusal of the kernel's leaves the piece whole, for another try.
    let r = region(0x908_0000, 12);
    assert_eq!(p.hold(r, |_, _| Err("no")), Err(NotHeld::Kernel("no")));
    assert!(p.hold(r, |s, bits| kernel.halve(s, bits)).is_ok());
}

/// A node with this many drivers.
fn many(n: usize) -> Manifest<'static> {
    let all = (0..n).map(|i| Entry {
        start: Start::OnRequest,
        ..entry(&format!("driver-{i}"))
    });
    manifest_of(all.collect())
}

/// Device memory of 32 pieces, each of 2^40 octets: 28 halvings to a page.
/// So there is room for four pages far apart, and not for five.
#[test]
fn the_halves_have_a_bound() {
    let far = [(1 << 45, (1 << 45) + (1 << 40))];
    let page = |n: u64| region((1 << 45) + (n << 37), 12);
    let (d, p, records) = (drivers(&many(9)), pieces(&far), Records::new());
    let mut wanted: Vec<Region> = Vec::new();
    let mut refused = 0;
    for n in 0..8 {
        let answer = records.ask(&d, &p, &format!("driver-{n}"), &regions(&[page(n)]));
        let all = wanted.iter().copied().chain([page(n)]);
        let fits = p.halvings(all) <= MAX_HALVES / 2;
        assert_eq!(
            answer,
            if fits {
                Ok(n as usize)
            } else {
                Err(Refused::BadRegion)
            }
        );
        if fits {
            wanted.push(page(n));
        } else {
            refused += 1;
        }
    }
    assert!((4..8).contains(&wanted.len()) && refused > 0, "{wanted:?}");
    assert!(take(&far, &wanted) <= MAX_HALVES);
    // A page beside one that is there already still fits.
    let beside = regions(&[region((1 << 45) + 0x1000, 12)]);
    assert_eq!(records.ask(&d, &p, "driver-8", &beside), Ok(8));

    // B refuses too, should D ever let one through.
    let (mut p, mut kernel) = (pieces(&far), Kernel::with(&far));
    let mut last = Ok(0);
    for n in 0..8 {
        last = p.hold(page(n), |s, bits| kernel.halve(s, bits));
    }
    assert_eq!(last, Err(NotHeld::Full));
    assert!(p.counts().1 <= MAX_HALVES);
}

#[test]
fn the_boots_pieces_have_a_bound() {
    let mut p = Pieces::new();
    let page = |n: usize| region((n as u64) << 13, 12);
    for n in 0..MAX_PIECES {
        assert!(p.add(page(n), n as u64));
    }
    assert!(!p.add(page(MAX_PIECES), 0));
    assert_eq!(p.counts(), (MAX_PIECES, 0));
}

/// xorshift64*.
struct Rng(u64);

impl Rng {
    fn below(&mut self, n: u64) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        (self.0.wrapping_mul(0x2545_f491_4f6c_dd1d) >> 32) % n
    }
}

/// Random device memory, and random requests, most of them close together.
/// What D takes, B can give: in the order of the requests and in the
/// reverse, with exactly the halves that D counted.
#[test]
fn what_is_taken_can_be_given() {
    let mut taken = 0;
    for seed in 1..=runs(300) {
        let mut rng = Rng(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1);
        let mut at = 0x800_0000;
        let ranges: Vec<_> = (0..1 + rng.below(4))
            .map(|_| {
                let start = at + rng.below(64) * 4 * KIB;
                let most = 1 << rng.below(16);
                at = start + (1 + rng.below(most)) * 4 * KIB;
                (start, at)
            })
            .collect();
        let (d, p, records) = (drivers(&many(12)), pieces(&ranges), Records::new());
        let mut all = Vec::new();
        for n in 0..12 {
            let mut r = Resources::default();
            for to in r.regions.iter_mut().take(rng.below(5) as usize) {
                let most = 1 + rng.below(8);
                let bits = 12 + rng.below(most) as u8;
                let (start, end) = ranges[rng.below(ranges.len() as u64) as usize];
                let base = start + rng.below(end - start + 0x2000);
                *to = Some(region(base >> bits << bits, bits));
            }
            let name = format!("driver-{n}");
            if records.ask(&d, &p, &name, &r) == Ok(n) {
                all.extend(r.regions());
            }
        }
        // They are inside the memory, and apart.
        for (n, r) in all.iter().enumerate() {
            let end = r.base + (1 << r.bits);
            assert!(
                ranges.iter().any(|&(s, e)| s <= r.base && end <= e),
                "seed {seed}"
            );
            let apart = |o: &Region| o.base + (1 << o.bits) <= r.base || end <= o.base;
            assert!(all[..n].iter().all(apart), "seed {seed}: {all:?}");
        }
        let halves = 2 * p.halvings(all.iter().copied());
        assert_eq!(take(&ranges, &all), halves, "seed {seed}");
        taken += all.len();
        all.reverse();
        assert_eq!(take(&ranges, &all), halves, "seed {seed}");
    }
    assert!(taken > 1_000, "only {taken} regions were taken");
}
