// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The registers of a device, its reset, its features, its queues' setup and
//! its configuration, against the model device.

mod common;

use std::cell::{Cell, RefCell};

use aspis_virtio::model::{
    Answer, BAR_SIZE, Bench, CAPABILITIES, CONFIGURATION_LENGTH, Device, FEATURE, OTHER_BAR,
    Selects,
};
use aspis_virtio::queue::RINGS;
use aspis_virtio::transport::{
    ACCESS_PLATFORM, ORDER_PLATFORM, RESET_LOOKS, RESET_MS, TRIES, VERSION_1, status,
};
use aspis_virtio::{Fault, Features, Part, Queue, Region, Regions, Time, Transport};
use common::{Driver, FEATURES, device, find};

/// What is found where these words of the space differ.
fn found(words: &[(usize, u32)]) -> Result<Regions, Fault> {
    let mut d = Device::new();
    for &(at, value) in words {
        d.space[at / 4] = value;
    }
    find(Bench(&RefCell::new(d)))
}

#[test]
fn qemus_registers_are_found() {
    let region = |offset, length| Region {
        bar: 4,
        offset,
        length,
    };
    let regions = Regions {
        common: region(0, 0x1000),
        notify: region(0x3000, 0x1000),
        multiplier: 4,
        interrupt: region(0x1000, 0x1000),
        device: Some(region(0x2000, CONFIGURATION_LENGTH)),
    };
    assert_eq!(found(&[]), Ok(regions));
    // The random device has no configuration of its own.
    let without = Regions {
        device: None,
        ..regions
    };
    assert_eq!(found(&[(0x60, 0x0010_7009)]), Ok(without));
}

/// A second structure of a kind changes nothing, however wrong it is. The
/// PCI window (kind 5) becomes one, over the start of the free space.
#[test]
fn repeats_are_ignored() {
    let fine = found(&[]).unwrap();
    for kind in 1..=4 {
        let again = [
            (0x84, kind << 24 | 0x14_0009),
            (0x88, 4),
            (0x8c, 0xffff_fff1),
            (0x90, 0xffff_ffff),
        ];
        assert_eq!(found(&again), Ok(fine), "kind {kind}");
    }
}

/// A structure in a BAR that the driver doesn't have isn't one, and a later
/// one of its kind counts.
#[test]
fn a_structure_in_no_bar_is_passed_over() {
    // Two common structures: the first in BAR 0, which isn't memory, or in
    // a BAR that can't be.
    for bar in [0, 1, 6, 255] {
        let later = [
            (0x44, bar),
            (0x84, 0x0110_0009),
            (0x88, 4),
            (0x8c, 0x40),
            (0x90, 0x38),
        ];
        let regions = found(&later).unwrap();
        assert_eq!((regions.common.offset, regions.common.length), (0x40, 0x38));
        assert_eq!(found(&[(0x44, bar)]), Err(Fault::Missing(Part::Common)));
    }
    // One in another BAR of memory is one.
    let other = [(0x54, OTHER_BAR.into()), (0x58, 0xf0), (0x5c, 0x10)];
    assert_eq!(found(&other).unwrap().interrupt.bar, OTHER_BAR);
}

#[test]
fn structures_out_of_their_bar_are_refused() {
    let last = BAR_SIZE as u32;
    let cases = [
        // Common: at 0x40.
        (Part::Common, 0x48, last),
        (Part::Common, 0x48, last - 0xffc),
        (Part::Common, 0x48, 0xffff_f000),
        (Part::Common, 0x48, 2),
        (Part::Common, 0x4c, last + 1),
        (Part::Common, 0x4c, u32::MAX),
        (Part::Common, 0x4c, 0x37),
        // The interrupt status: at 0x50.
        (Part::Interrupt, 0x5c, 0),
        (Part::Interrupt, 0x58, last),
        // The device's configuration: at 0x60.
        (Part::Device, 0x6c, 0),
        (Part::Device, 0x68, 0x2001),
        (Part::Device, 0x68, last - CONFIGURATION_LENGTH + 4),
        // The notifications: at 0x70.
        (Part::Notify, 0x7c, 1),
        (Part::Notify, 0x7c, 0x1001),
        (Part::Notify, 0x78, 0x3001),
    ];
    for (part, at, value) in cases {
        assert_eq!(
            found(&[(at, value)]),
            Err(Fault::Region(part)),
            "{at:#x} is {value:#x}"
        );
    }
    // Too short a capability, or one that leaves the space.
    assert_eq!(
        found(&[(0x40, 0x010c_5009)]),
        Err(Fault::Region(Part::Common))
    );
    assert_eq!(
        found(&[(0x70, 0x0210_8409)]),
        Err(Fault::Region(Part::Notify))
    );
    let end = [(0x34, 0xf4), (0xf4, 0x0110_4009)];
    assert_eq!(found(&end), Err(Fault::Region(Part::Common)));
    // To the last octet of the BAR is inside.
    assert!(found(&[(0x48, last - 0x38), (0x4c, 0x38)]).is_ok());
}

#[test]
fn lists_that_loop_or_leave_are_refused() {
    assert_eq!(found(&[(0x40, 0x0110_4009)]), Err(Fault::List));
    assert_eq!(found(&[(0x80, 0), (0x84, 0x4009)]), Err(Fault::List));
    assert_eq!(found(&[(0x84, 0x3c05)]), Err(Fault::List));
    assert_eq!(found(&[(0x34, 0)]), Err(Fault::Missing(Part::Common)));
    let without = |at: usize| found(&[(at, CAPABILITIES[at / 4 - 16] & 0x00ff_ffff)]);
    assert_eq!(without(0x50), Err(Fault::Missing(Part::Interrupt)));
    assert_eq!(without(0x70), Err(Fault::Missing(Part::Notify)));
    assert_eq!(Regions::find(|_| None, |_| None), Err(Fault::Space));
}

#[test]
fn an_honest_device_starts() {
    let device = RefCell::new(Device::new());
    let mut driver = Driver::new(&device);
    // Not a step before the reset, though the firmware left it running.
    assert_eq!(
        driver.transport.negotiate(FEATURES, || panic!("too early")),
        Err(Fault::Stage)
    );
    driver.start().unwrap();
    assert_eq!(
        device.borrow().status(),
        status::ACKNOWLEDGE | status::DRIVER | status::FEATURES_OK | status::DRIVER_OK
    );
    assert_eq!(device.borrow().accepted(), driver.transport.features());
    for (q, queue) in driver.queues.iter().enumerate() {
        assert_eq!(queue.size(), 64);
        assert_eq!(device.borrow().queue(q).size, 64);
        assert_eq!(device.borrow().queue(q).vector, q as u16 + 1);
    }
    // Both pages of rings are zeroed, and so interrupts are wanted.
    assert!(device.borrow().memory[..2 * RINGS].iter().all(|o| *o == 0));
    // Everything has its turn.
    let mut q = Queue::new(0);
    let again = driver.transport.attach(&mut driver.bench, &mut q, 0, None);
    assert_eq!(again, Err(Fault::Stage));
    assert_eq!(driver.transport.run(), Err(Fault::Stage));
    assert_eq!(driver.transport.configuration_vector(0), Err(Fault::Stage));
}

/// The model time that a reset took, and how it ended.
fn reset(device: Device<'_>) -> (Result<(), Fault>, u64, u64) {
    let device = RefCell::new(device);
    let mut driver = Driver::new(&device);
    let (before, start) = (device.borrow().accesses(), device.borrow().now());
    let result = driver.transport.reset(&mut driver.bench);
    // A device that isn't reset is given nothing.
    if result.is_err() {
        let next = driver.transport.negotiate(FEATURES, || panic!("too early"));
        assert_eq!(next, Err(Fault::Stage));
    }
    let d = device.borrow();
    (result, d.now() - start, d.accesses() - before)
}

#[test]
fn a_reset_has_a_limit() {
    assert_eq!(reset(Device::new()), (Ok(()), 0, 2));
    let looks = |looks| device(|d| d.reset_looks = looks).into_inner();
    assert_eq!(reset(looks(300)), (Ok(()), 299, 301));
    // It never comes back.
    let (result, ms, accesses) = reset(looks(u32::MAX));
    assert_eq!(result, Err(Fault::Reset));
    assert!(ms <= RESET_MS && accesses <= 1 + u64::from(RESET_LOOKS));
    // Nor does the clock move.
    let mut stuck = looks(u32::MAX);
    stuck.clock_stands = true;
    let stuck = reset(stuck);
    assert_eq!(stuck, (Err(Fault::Reset), 0, 1 + u64::from(RESET_LOOKS)));
    // It is gone: every register reads as ones.
    let mut gone = Device::new();
    let ones = [5, 0, 0x14, 0, 0xff, 0xff, 0xff, 0xff];
    gone.next_step(&ones);
    assert_eq!(reset(gone).0, Err(Fault::Reset));
}

/// The clock is far past the limit at the second look, as after a long pause
/// of the whole machine, but the answer is there.
#[test]
fn an_answer_counts_however_late_the_look() {
    struct Late(u64);
    impl Time for Late {
        fn now_ms(&mut self) -> u64 {
            self.0
        }
        fn pause(&mut self) {
            self.0 += 60_000;
        }
    }
    let device = device(|d| {
        d.reset_looks = 1;
    });
    let mut driver = Driver::new(&device);
    assert_eq!(driver.transport.reset(&mut Late(0)), Ok(()));
    device.borrow_mut().reset_looks = 2;
    // The first look comes at 0 ms and the second at 60 s.
    assert_eq!(driver.transport.reset(&mut Late(0)), Ok(()));
    device.borrow_mut().reset_looks = 3;
    let result = driver.transport.reset(&mut Late(0));
    assert_eq!(result, Err(Fault::Reset));
}

/// Settles the features with a device that offers `offered`.
fn settle(offered: u64, features: Features) -> (Result<u64, Fault>, u8, u64) {
    let device = device(|d| {
        d.offered = offered;
    });
    let mut driver = Driver::new(&device);
    driver.transport.reset(&mut driver.bench).unwrap();
    let result = driver.transport.negotiate(features, || true);
    if result.is_err() {
        // Nothing goes on without another reset.
        assert_eq!(driver.transport.run(), Err(Fault::Stage));
        let attached = driver
            .transport
            .attach(&mut driver.bench, &mut driver.queues[0], 0, None);
        assert_eq!(attached, Err(Fault::Stage));
        assert_eq!(driver.transport.features(), 0);
    }
    let d = device.borrow();
    (result, d.status(), d.accepted())
}

#[test]
fn features_are_settled() {
    let named = |needed, wanted| Features { needed, wanted };
    let always = VERSION_1 | ACCESS_PLATFORM;
    // Of all that there are, only those named, and the two.
    let all = settle(u64::MAX, named(1, FEATURE | ORDER_PLATFORM));
    let taken = always | 1 | FEATURE | ORDER_PLATFORM;
    assert_eq!((all.0, all.2), (Ok(taken), taken));
    assert_eq!(settle(u64::MAX, named(0, 0)).0, Ok(always));
    // One that isn't offered isn't taken, and none is that the library
    // doesn't know, though it is wanted: an indirect table, an event index,
    // a packed queue, order of use.
    assert_eq!(settle(VERSION_1, named(0, FEATURE)).0, Ok(VERSION_1));
    let unknown = 1 << 28 | 1 << 29 | 1 << 34 | 1 << 35 | 1 << 38 | 1 << 40 | 1 << 41;
    assert_eq!(settle(u64::MAX, named(0, unknown)).0, Ok(always));

    // What is needed and isn't there.
    let failed = |r: (Result<u64, Fault>, u8, u64), lacks| {
        assert_eq!(r.0, Err(Fault::Features(lacks)));
        assert_ne!(r.1 & status::FAILED, 0, "the device isn't told");
        assert_eq!(r.1 & status::FEATURES_OK, 0);
    };
    failed(settle(!VERSION_1, named(0, 0)), VERSION_1);
    failed(settle(0, named(FEATURE, 0)), VERSION_1 | FEATURE);
    failed(settle(always, named(FEATURE, 0)), FEATURE);
    let translated = named(ACCESS_PLATFORM, 0);
    failed(settle(VERSION_1, translated), ACCESS_PLATFORM);
    failed(settle(u64::MAX, named(1 << 28, 0)), 1 << 28);
}

#[test]
fn a_device_that_drops_features_ok_is_refused() {
    let device = device(|d| {
        d.drops_features_ok = true;
    });
    let mut driver = Driver::new(&device);
    assert_eq!(driver.start(), Err(Fault::FeaturesRefused));
    assert_ne!(device.borrow().status() & status::FAILED, 0);
    assert_eq!(driver.transport.run(), Err(Fault::Stage));
    // A reset helps, once it takes them.
    device.borrow_mut().behave();
    assert_eq!(driver.start(), Ok(()));
}

#[test]
fn a_device_without_bus_mastering_is_told_nothing() {
    let device = RefCell::new(Device::new());
    let mut driver = Driver::new(&device);
    driver.transport.reset(&mut driver.bench).unwrap();
    let before = device.borrow().accesses();
    let result = driver.transport.negotiate(FEATURES, || false);
    assert_eq!(result, Err(Fault::Master));
    assert_eq!(device.borrow().accesses(), before);
}

/// Attaches queue 0 of a device that `change` changed.
fn attach(change: impl FnOnce(&mut Device<'_>), rings: usize) -> Result<u16, Fault> {
    let device = RefCell::new(Device::new());
    change(&mut device.borrow_mut());
    let mut driver = Driver::new(&device);
    driver.settle().unwrap();
    let mut queue = Queue::new(rings);
    let transport: &mut Transport<_> = &mut driver.transport;
    let result = transport.attach(&mut driver.bench, &mut queue, 0, Some(2));
    assert_eq!(queue.size(), result.unwrap_or(0));
    if result.is_err() {
        assert_eq!(transport.run(), Err(Fault::Stage));
        assert!(!device.borrow().queue(0).on, "left on");
    }
    result
}

#[test]
fn queues_are_set_up_or_refused() {
    for (offered, size) in [(4, 4), (5, 4), (63, 32), (64, 64), (256, 64), (32768, 64)] {
        assert_eq!(attach(|d| d.queue_size = offered, 0), Ok(size));
    }
    for offered in 0..4 {
        let result = attach(|d| d.queue_size = offered, 0);
        assert_eq!(result, Err(Fault::Queue(0)));
    }
    // The last place of the notifications, and the first past them.
    assert_eq!(attach(|d| d.notify_off[0] = 0x3ff, 0), Ok(64));
    let past = attach(|d| d.notify_off[0] = 0x400, 0);
    assert_eq!(past, Err(Fault::Notify(0)));
    let past = attach(|d| d.notify_off[0] = 0xffff, 0);
    assert_eq!(past, Err(Fault::Notify(0)));
    let none = attach(|d| d.no_vectors = true, 0);
    assert_eq!(none, Err(Fault::Vector(2)));
    // The driver's own mistakes.
    for rings in [8, 4 * RINGS, 3 * RINGS + 16, usize::MAX - 4095] {
        assert_eq!(attach(|_| {}, rings), Err(Fault::Memory), "{rings:#x}");
    }
    // A queue that is on after the reset.
    let on = |d: &mut Device<'_>| d.next_step(&[5, 0, 0x1c, 0, 1, 0, 0, 0]);
    let device = RefCell::new(Device::new());
    let mut driver = Driver::new(&device);
    driver.settle().unwrap();
    on(&mut device.borrow_mut());
    let result = driver
        .transport
        .attach(&mut driver.bench, &mut driver.queues[0], 0, None);
    assert_eq!(result, Err(Fault::Queue(0)));
}

#[test]
fn a_device_that_needs_a_reset_doesnt_start() {
    let device = RefCell::new(Device::new());
    let mut driver = Driver::new(&device);
    driver.settle().unwrap();
    let ones = [5, 0, 0x14, 0, 0x4f, 0, 0, 0];
    device.borrow_mut().next_step(&ones);
    assert_eq!(driver.transport.run(), Err(Fault::NeedsReset));
    assert!(driver.transport.needs_reset());
    device.borrow_mut().behave();
    driver.start().unwrap();
    assert!(!driver.transport.needs_reset());
}

/// A device may say that its configuration goes on to the end of the BAR. The
/// driver believes it, and reads up to there and no further. What it gets is
/// the device's to say.
#[test]
fn a_configuration_as_long_as_the_device_says() {
    let start = 0x2000;
    let length = BAR_SIZE as u32 - start;
    let device = device(|d| d.space[0x6c / 4] = length);
    let mut driver = Driver::new(&device);
    driver.start().unwrap();
    let t = &mut driver.transport;
    assert_eq!(t.configuration(|c| c.read8(0xff)), Ok(0x9f));
    assert_eq!(t.configuration(|c| c.read16(0xfe)), Ok(0x9f9e));
    assert_eq!(
        t.configuration(|c| c.read64(0xfc)),
        Ok(0xa3a2_a1a0_9f9e_9d9c)
    );
    for at in 0..=length {
        let result = t.configuration(|c| c.read8(at));
        assert_eq!(result.is_ok(), at < length, "{at:#x}");
    }
    for at in [length - 7, length - 4, u32::MAX - 7, u32::MAX - 3] {
        let result = t.configuration(|c| c.read64(at));
        assert_eq!(result, Err(Fault::Configuration), "{at:#x}");
    }
    // One that goes on past the BAR isn't used at all.
    let long = [(0x6c, length + 1)];
    assert_eq!(found(&long), Err(Fault::Region(Part::Device)));
}

#[test]
fn a_configuration_is_read_in_one_generation() {
    let device = RefCell::new(Device::new());
    let mut driver = Driver::new(&device);
    let early = driver.transport.configuration(|c| c.read8(0));
    assert_eq!(early, Err(Fault::Stage));
    driver.start().unwrap();
    let t = &mut driver.transport;
    assert_eq!(t.configuration(|c| c.read8(1)), Ok(0xa1));
    assert_eq!(t.configuration(|c| c.read16(2)), Ok(0xa3a2));
    assert_eq!(t.configuration(|c| c.read32(4)), Ok(0xa7a6_a5a4));
    let long = t.configuration(|c| c.read64(8));
    assert_eq!(long, Ok(0xafae_adac_abaa_a9a8));
    // Inside the structure, though the BAR goes on, and aligned.
    let end = CONFIGURATION_LENGTH;
    assert!(t.configuration(|c| c.read32(end - 4)).is_ok());
    for at in [end - 3, end - 2, end, u32::MAX - 3] {
        let result = t.configuration(|c| c.read32(at));
        assert_eq!(result, Err(Fault::Configuration), "{at:#x}");
    }
    let half = t.configuration(|c| c.read64(end - 4));
    assert_eq!(half, Err(Fault::Configuration));

    // One that never settles.
    device.borrow_mut().generation_moves = true;
    let tries = Cell::new(0);
    let result = t.configuration(|c| {
        tries.set(tries.get() + 1);
        c.read8(0)
    });
    assert_eq!(result, Err(Fault::Generation));
    assert_eq!(tries.get(), TRIES);
    // One that changes once: its first generation differs, and the value of
    // that try is thrown away.
    device.borrow_mut().generation_moves = false;
    let once = [
        [5 | 1 << 3, 0, 0x15, 0, 99, 0, 0, 0],
        [5 | 1 << 3, 0, 0, 0x20, 1, 0, 0, 0],
    ]
    .concat();
    let once = once.leak();
    device.borrow_mut().next_step(once);
    tries.set(0);
    let result = t.configuration(|c| {
        tries.set(tries.get() + 1);
        c.read8(0)
    });
    assert_eq!((result, tries.get()), (Ok(0xa0), 2));
}

/// Asks an input device: what to ask for is written, and then the answer's
/// size is read, and its first and its last octet.
fn ask(driver: &mut Driver<'_, '_>, select: u8, subsel: u8) -> Result<(u8, u8, u8), Fault> {
    driver.transport.configuration(|c| {
        c.write8(0, select)?;
        c.write8(1, subsel)?;
        let size = c.read8(2)?;
        let last = u32::from(size.max(1)) - 1;
        Some((size, c.read8(8)?, c.read8(8 + last)?))
    })
}

#[test]
fn a_configuration_answers_what_it_is_asked() {
    let answers = [
        Answer::new(0x11, 1, &[1, 2, 3]),
        Answer::new(0x11, 0x11, &[7]),
        // It lies about its length: within the structure, and past it.
        Answer {
            size: 9,
            ..Answer::new(0x12, 0, &[5])
        },
        Answer {
            size: 200,
            ..Answer::new(0x12, 1, &[5])
        },
    ];
    let mut model = Device::new();
    model.selects = Some(Selects::new(&answers));
    let device = RefCell::new(model);
    let mut driver = Driver::new(&device);
    let early = driver.transport.configuration(|c| c.write8(0, 1));
    assert_eq!(early, Err(Fault::Stage));
    driver.settle().unwrap();
    assert_eq!(ask(&mut driver, 0x11, 1), Ok((3, 1, 3)));
    assert_eq!(ask(&mut driver, 0x11, 0x11), Ok((1, 7, 7)));
    assert_eq!(ask(&mut driver, 0x11, 2), Ok((0, 0, 0)));
    assert_eq!(ask(&mut driver, 0x12, 0), Ok((9, 5, 0)));
    assert_eq!(ask(&mut driver, 0x12, 1), Err(Fault::Configuration));

    // A write outside the structure is none.
    let accesses = device.borrow().accesses();
    for at in [CONFIGURATION_LENGTH, 0x1000, u32::MAX] {
        let write = driver.transport.configuration(|c| c.write8(at, 1));
        assert_eq!(write, Err(Fault::Configuration), "{at:#x}");
    }
    // Two looks at the generation for each.
    assert_eq!(device.borrow().accesses(), accesses + 6);
}

/// Once it runs, each write is a change, so an answer never has one
/// generation: a driver asks before.
#[test]
fn a_running_device_is_not_asked() {
    let answers = [Answer::new(1, 0, b"x")];
    let mut model = Device::new();
    model.selects = Some(Selects::new(&answers));
    let device = RefCell::new(model);
    let mut driver = Driver::new(&device);
    driver.settle().unwrap();
    assert_eq!(ask(&mut driver, 1, 0), Ok((1, b'x', b'x')));
    driver.transport.run().unwrap();
    assert_eq!(ask(&mut driver, 1, 0), Err(Fault::Generation));
    // A look alone changes nothing.
    assert_eq!(driver.transport.configuration(|c| c.read8(2)), Ok(1));
}
