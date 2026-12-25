// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The split queue against the model device: one that serves requests
//! properly, and each way to break the queue.

mod common;

use std::cell::RefCell;

use aspis_virtio::model::{ADDRESS, BAR, COMMON, DATA, Device, MEMORY, NOTIFY};
use aspis_virtio::queue::{MAX_SIZE, RINGS};
use aspis_virtio::{Broken, Queue, Refused, Regions, Registers, Segment, Shared, Transport};
use common::{Driver, FEATURES, device, slot};

/// The used ring of queue 0.
const USED: usize = 0x800;

fn started<'a>(device: &'a RefCell<Device<'static>>) -> Driver<'a, 'static> {
    let mut driver = Driver::new(device);
    driver.start().expect("an honest device");
    driver
}

/// A request like the disk's: a header, data, and a status octet.
fn like_a_disks(n: usize) -> [Segment; 3] {
    [
        Segment::readable(slot(3 * n), 16),
        Segment::writable(slot(3 * n + 1), 64),
        Segment::writable(slot(3 * n + 2), 1),
    ]
}

fn write16(driver: &Driver<'_, '_>, at: usize, value: u16) {
    driver.device(|d| d.memory[at..at + 2].copy_from_slice(&value.to_le_bytes()));
}

fn write32(driver: &Driver<'_, '_>, at: usize, value: u32) {
    driver.device(|d| d.memory[at..at + 4].copy_from_slice(&value.to_le_bytes()));
}

#[test]
fn requests_of_several_segments_are_answered() {
    let device = RefCell::new(Device::new());
    let mut driver = started(&device);
    let all: Vec<[Segment; 3]> = (0..4).map(like_a_disks).collect();
    for (n, segments) in all.iter().enumerate() {
        driver.bench.copy_in(segments[0].at, &[n as u8 + 1; 16]);
        let tag = 100 + n as u32;
        driver.queues[0]
            .submit(&mut driver.bench, segments, tag)
            .unwrap();
    }
    assert_eq!((driver.queues[0].out(), driver.queues[0].free()), (4, 52));
    assert!(driver.notify(0));
    assert_eq!(driver.poll(0), Ok(vec![]));
    // Out of order: the third, the first, the fourth.
    for pick in [2, 0, 1] {
        assert_eq!(driver.serve(0, pick, u32::MAX), Some(65));
    }
    let done = driver.poll(0).unwrap();
    assert_eq!(done, [(102, 65), (100, 65), (103, 65)]);
    for n in [2, 0, 3] {
        driver.is_answered(&all[n], 65);
    }
    assert_eq!((driver.queues[0].out(), driver.queues[0].free()), (1, 61));
    assert_eq!(driver.serve(0, 0, u32::MAX), Some(65));
    assert_eq!(driver.poll(0), Ok(vec![(101, 65)]));
    assert_eq!(device.borrow().queue(0).sent, 4);

    // One that is only read, and one that is only written.
    let only = [Segment::readable(slot(0), 5)];
    driver.queues[1]
        .submit(&mut driver.bench, &only, 1)
        .unwrap();
    let only = [Segment::writable(slot(1), 5)];
    driver.queues[1]
        .submit(&mut driver.bench, &only, 2)
        .unwrap();
    assert_eq!(driver.serve(1, 0, u32::MAX), Some(0));
    assert_eq!(driver.serve(1, 0, u32::MAX), Some(5));
    assert_eq!(driver.poll(1), Ok(vec![(1, 0), (2, 5)]));
}

/// The indexes count on past the size, and wrap at 2^16. Requests of one to
/// three segments leave the free descriptors in every order.
#[test]
fn the_indexes_wrap() {
    let device = device(|d| {
        d.queue_size = 4;
        d.most = 4_000_000;
    });
    let mut driver = started(&device);
    let (mut next, mut done) = (0u32, 0u32);
    while done < 70_000 {
        for _ in 0..2 {
            let n = next as usize;
            let segments = &like_a_disks(n % 8)[..1 + n % 3];
            match driver.queues[0].submit(&mut driver.bench, segments, next) {
                Ok(()) => next += 1,
                Err(e) => assert_eq!(e, Refused::Full),
            }
        }
        // It holds one or two, and finishes the first.
        let octets = driver.serve(0, 0, u32::MAX).expect("a request");
        assert_eq!(driver.poll(0), Ok(vec![(done, octets)]));
        done += 1;
    }
    assert!(driver.queues[0].out() <= 2);
}

#[test]
fn a_full_queue_refuses() {
    let device = RefCell::new(Device::new());
    let mut driver = started(&device);
    for n in 0..u32::from(MAX_SIZE) {
        let s = [Segment::writable(slot(n as usize), 1)];
        driver.queues[0].submit(&mut driver.bench, &s, n).unwrap();
    }
    let s = [Segment::writable(slot(64), 1)];
    let before = driver.device(|d| d.accesses());
    let full = driver.queues[0].submit(&mut driver.bench, &s, 64);
    assert_eq!(full, Err(Refused::Full));
    assert_eq!(driver.device(|d| d.accesses()), before);
    // The other queue isn't.
    driver.queues[1].submit(&mut driver.bench, &s, 0).unwrap();
    // One poll takes them all.
    while driver.serve(0, 0, u32::MAX).is_some() {}
    let all: Vec<_> = (0..64).map(|n| (n, 1)).collect();
    assert_eq!(driver.poll(0), Ok(all));
    // Every descriptor is free again: one request with all of them.
    let all = [Segment::writable(slot(0), 1); 64];
    driver.queues[0].submit(&mut driver.bench, &all, 7).unwrap();
    assert_eq!(driver.serve(0, 0, u32::MAX), Some(64));
    assert_eq!(driver.poll(0), Ok(vec![(7, 64)]));
}

#[test]
fn short_answers_say_so() {
    let device = RefCell::new(Device::new());
    let mut driver = started(&device);
    let segments = like_a_disks(0);
    for limit in [0, 1, 64, 65] {
        driver.queues[0]
            .submit(&mut driver.bench, &segments, limit)
            .unwrap();
        assert_eq!(driver.serve(0, 0, limit), Some(limit));
        assert_eq!(driver.poll(0), Ok(vec![(limit, limit)]));
        driver.is_answered(&segments, limit);
    }
}

/// The hint spares a write of the register, and nothing else: requests are
/// taken and answered as ever.
#[test]
fn the_hint_is_only_a_hint() {
    let device = device(|d| {
        d.no_notify = true;
    });
    let mut driver = started(&device);
    let segments = like_a_disks(0);
    for (tag, told) in [(1, true), (2, false), (3, false)] {
        driver.queues[0]
            .submit(&mut driver.bench, &segments, tag)
            .unwrap();
        // The first time it hasn't said anything yet.
        assert_eq!(driver.notify(0), told);
        driver.serve(0, 0, u32::MAX).unwrap();
        assert_eq!(driver.poll(0), Ok(vec![(tag, 65)]));
    }
    assert_eq!(device.borrow().queue(0).told, 1);
    // Other bits of the flags mean nothing.
    write16(&driver, USED, 0xfffe);
    assert!(driver.notify(0));
}

/// Three requests are out on a queue. The device does something, and the
/// next poll breaks the queue, for good.
fn breaks(how: Broken, device_does: impl FnOnce(&Driver<'_, '_>)) {
    let device = RefCell::new(Device::new());
    let mut driver = started(&device);
    for n in 0..3 {
        driver.queues[0]
            .submit(&mut driver.bench, &like_a_disks(n), n as u32)
            .unwrap();
    }
    device_does(&driver);
    assert_eq!(driver.poll(0), Err(how));
    assert_eq!(driver.queues[0].broken(), Some(how));

    // Nothing more is taken, though the device does it right now, and
    // nothing is even read.
    driver.device(|d| d.memory[USED..USED + 600].fill(0));
    driver.serve(0, 0, u32::MAX);
    let before = driver.device(|d| d.accesses());
    for _ in 0..3 {
        assert_eq!(driver.poll(0), Err(how));
        let more = driver.queues[0].submit(&mut driver.bench, &like_a_disks(3), 3);
        assert_eq!(more, Err(Refused::Broken));
        assert!(!driver.notify(0));
    }
    assert_eq!(driver.device(|d| d.accesses()), before);

    // The other queue goes on.
    let s = [Segment::writable(slot(12), 3)];
    driver.queues[1].submit(&mut driver.bench, &s, 9).unwrap();
    driver.serve(1, 0, u32::MAX).unwrap();
    assert_eq!(driver.poll(1), Ok(vec![(9, 3)]));

    // After a reset, all is well.
    driver.start().unwrap();
    assert_eq!(driver.queues[0].broken(), None);
    assert_eq!((driver.queues[0].out(), driver.queues[0].free()), (0, 64));
    driver.queues[0]
        .submit(&mut driver.bench, &like_a_disks(0), 5)
        .unwrap();
    assert!(driver.notify(0));
    driver.serve(0, 0, u32::MAX).unwrap();
    assert_eq!(driver.poll(0), Ok(vec![(5, 65)]));
    driver.is_answered(&like_a_disks(0), 65);
}

/// The device puts entries in the used ring.
fn uses(entries: &[(u32, u32)]) -> impl FnOnce(&Driver<'_, '_>) + '_ {
    move |driver| {
        for (i, (id, len)) in entries.iter().enumerate() {
            write32(driver, USED + 4 + 8 * i, *id);
            write32(driver, USED + 8 + 8 * i, *len);
        }
        write16(driver, USED + 2, entries.len() as u16);
    }
}

#[test]
fn an_index_too_far_ahead_breaks() {
    // Three are out. Their heads are 0, 3 and 6.
    for index in [4, 64, 65, 0x8000, 0xffff] {
        breaks(Broken::Index, |d| write16(d, USED + 2, index));
    }
}

#[test]
fn an_id_that_isnt_out_breaks() {
    // The middle of a chain, a free one, one past the queue, and numbers
    // that are right in their low octets.
    for id in [1, 9, 63, 64, 0x100, 0x1_0000, 0x8000_0000, u32::MAX] {
        breaks(Broken::Id, uses(&[(id, 1)]));
    }
    // Twice in one poll.
    breaks(Broken::Id, uses(&[(3, 65), (3, 65)]));
    breaks(Broken::Id, uses(&[(0, 1), (6, 1), (0, 1)]));
}

#[test]
fn a_length_too_large_breaks() {
    for octets in [66, 81, u32::MAX] {
        breaks(Broken::Length, uses(&[(0, octets)]));
    }
    // A chain that is only read takes nothing.
    let device = RefCell::new(Device::new());
    let mut driver = started(&device);
    let s = [Segment::readable(slot(0), 64)];
    driver.queues[0].submit(&mut driver.bench, &s, 1).unwrap();
    uses(&[(0, 1)])(&driver);
    assert_eq!(driver.poll(0), Err(Broken::Length));
}

/// QEMU's input devices say of a status request how many octets they read. A
/// queue that is made for that takes it, and nothing larger, and gives no
/// octets. A request with something to write is held to the rule all the same.
#[test]
fn a_queue_may_let_the_device_count_what_it_reads() {
    // Whoever starts it, and after a reset too.
    for starts in 1..=2 {
        let polls = |s: &[Segment], octets: u32| {
            let device = RefCell::new(Device::new());
            let mut driver = Driver::new(&device);
            driver.queues[0] = Queue::new(0).counting_reads();
            (0..starts).for_each(|_| driver.start().expect("an honest device"));
            driver.queues[0].submit(&mut driver.bench, s, 1).unwrap();
            uses(&[(0, octets)])(&driver);
            driver.poll(0)
        };
        let two = [Segment::readable(slot(0), 8), Segment::readable(slot(1), 4)];
        for octets in [0, 1, 12] {
            assert_eq!(polls(&two, octets), Ok(vec![(1, 0)]));
        }
        for octets in [13, u32::MAX] {
            assert_eq!(polls(&two, octets), Err(Broken::Length));
        }
        let both = like_a_disks(0);
        assert_eq!(polls(&both, 65), Ok(vec![(1, 65)]));
        assert_eq!(polls(&both, 66), Err(Broken::Length));
        assert_eq!(polls(&both[1..], 66), Err(Broken::Length));
    }
}

/// A request that came back is not out any more, in a later poll either.
#[test]
fn a_request_comes_back_once() {
    let device = RefCell::new(Device::new());
    let mut driver = started(&device);
    for n in 0..2 {
        driver.queues[0]
            .submit(&mut driver.bench, &like_a_disks(n), n as u32)
            .unwrap();
    }
    uses(&[(3, 65)])(&driver);
    assert_eq!(driver.poll(0), Ok(vec![(1, 65)]));
    uses(&[(3, 65), (3, 65)])(&driver);
    assert_eq!(driver.poll(0), Err(Broken::Id));
}

/// The device may write what it likes to the descriptors and the available
/// ring: the driver doesn't notice.
#[test]
fn nothing_is_read_back() {
    let device = RefCell::new(Device::new());
    let mut driver = started(&device);
    for tag in 0..200 {
        driver.queues[0]
            .submit(&mut driver.bench, &like_a_disks(0), tag)
            .unwrap();
        driver.serve(0, 0, u32::MAX).unwrap();
        driver.device(|d| d.memory[..USED].fill(tag as u8 | 0x80));
        // The honest device reads its index back: it must be right.
        write16(&driver, 0x402, tag as u16 + 1);
        write16(&driver, 0x400, 0);
        assert_eq!(driver.poll(0), Ok(vec![(tag, 65)]));
    }
}

#[test]
fn bad_requests_are_refused() {
    let device = RefCell::new(Device::new());
    let mut driver = Driver::new(&device);
    let one = [Segment::readable(DATA, 1)];
    let early = driver.queues[0].submit(&mut driver.bench, &one, 0);
    assert_eq!(early, Err(Refused::Detached));
    assert_eq!(driver.poll(0), Ok(vec![]));
    driver.start().unwrap();

    let (r, w) = (Segment::readable, Segment::writable);
    let cases: &[(&[Segment], Refused)] = &[
        (&[], Refused::Segments),
        (&[r(DATA, 1); 65], Refused::Segments),
        (&[w(DATA, 1), r(DATA, 1)], Refused::Order),
        (&[r(DATA, 1), w(DATA, 1), r(DATA, 1)], Refused::Order),
        (&[r(DATA, 0)], Refused::Length),
        (&[r(DATA, 1), w(DATA, 0)], Refused::Length),
        (&[r(MEMORY, 1)], Refused::Place),
        (&[r(MEMORY - 1, 2)], Refused::Place),
        (&[r(DATA, 1), w(usize::MAX, 1)], Refused::Place),
        (&[w(0, 1)], Refused::Place),
        (&[r(RINGS - 1, 2)], Refused::Place),
        (&[w(0, u32::MAX)], Refused::Place),
    ];
    let before = device.borrow().accesses();
    for (segments, refused) in cases {
        let result = driver.queues[0].submit(&mut driver.bench, segments, 0);
        assert_eq!(result, Err(*refused), "{segments:?}");
    }
    // The page before the second queue's rings, up to them, and over them.
    let second = &mut driver.queues[1];
    let over = second.submit(&mut driver.bench, &[r(RINGS - 1, 2)], 0);
    assert_eq!(over, Err(Refused::Place));
    let around = second.submit(&mut driver.bench, &[r(0, MEMORY as u32)], 0);
    assert_eq!(around, Err(Refused::Place));
    assert_eq!(device.borrow().accesses(), before);
    assert_eq!((driver.queues[0].out(), driver.queues[0].free()), (0, 64));
    // The ends are inside.
    let ends = [r(RINGS, 1), w(MEMORY - 1, 1)];
    let ends = driver.queues[0].submit(&mut driver.bench, &ends, 0);
    assert_eq!(ends, Ok(()));
}

/// The model's memory, said to be larger than any one request may be. The
/// device sees each page this much further on than where it would follow the
/// one before.
struct Large<S>(S, u64);

impl<S: Shared> Shared for Large<S> {
    fn size(&self) -> usize {
        1 << 40
    }
    fn address(&self, at: usize) -> u64 {
        self.0.address(at) + at as u64 / 4096 * self.1
    }
    fn load8(&mut self, at: usize) -> u8 {
        self.0.load8(at)
    }
    fn load16(&mut self, at: usize) -> u16 {
        self.0.load16(at)
    }
    fn load32(&mut self, at: usize) -> u32 {
        self.0.load32(at)
    }
    fn load64(&mut self, at: usize) -> u64 {
        self.0.load64(at)
    }
    fn store8(&mut self, at: usize, value: u8) {
        self.0.store8(at, value);
    }
    fn store16(&mut self, at: usize, value: u16) {
        self.0.store16(at, value);
    }
    fn store32(&mut self, at: usize, value: u32) {
        self.0.store32(at, value);
    }
    fn store64(&mut self, at: usize, value: u64) {
        self.0.store64(at, value);
    }
    fn copy_in(&mut self, at: usize, from: &[u8]) {
        self.0.copy_in(at, from);
    }
    fn copy_out(&mut self, at: usize, to: &mut [u8]) {
        self.0.copy_out(at, to);
    }
    fn acquire(&mut self) {
        self.0.acquire();
    }
    fn publish(&mut self) {
        self.0.publish();
    }
    fn full(&mut self) {
        self.0.full();
    }
}

/// A chain has under 2^32 octets, and the length that comes back is held to
/// all of them.
#[test]
fn the_longest_request() {
    let device = RefCell::new(Device::new());
    let mut driver = Driver::new(&device);
    driver.settle().unwrap();
    let mut memory = Large(driver.bench, 0);
    let mut queue = Queue::new(0);
    driver
        .transport
        .attach(&mut memory, &mut queue, 0, None)
        .unwrap();
    let half = Segment::writable(DATA, 1 << 31);
    let over = queue.submit(&mut memory, &[half, half], 0);
    assert_eq!(over, Err(Refused::Length));
    let rest = Segment::writable(DATA, (1 << 31) - 1);
    queue.submit(&mut memory, &[half, rest], 3).unwrap();
    uses(&[(0, u32::MAX)])(&driver);
    driver.device(|d| d.next_step(&[]));
    let done = queue.poll(&mut memory).unwrap();
    assert_eq!(done.as_slice()[0].octets, u32::MAX);
}

/// The traits are all that a driver gives: registers that aren't the model's
/// do as well. Here each access is written down.
#[test]
fn a_queue_is_told_at_its_own_place() {
    struct Log<R>(R, Vec<(u64, u16)>);
    impl<R: Registers> Registers for Log<R> {
        fn read8(&mut self, bar: u8, at: u64) -> u8 {
            self.0.read8(bar, at)
        }
        fn read16(&mut self, bar: u8, at: u64) -> u16 {
            self.0.read16(bar, at)
        }
        fn read32(&mut self, bar: u8, at: u64) -> u32 {
            self.0.read32(bar, at)
        }
        fn write8(&mut self, bar: u8, at: u64, value: u8) {
            self.0.write8(bar, at, value);
        }
        fn write16(&mut self, bar: u8, at: u64, value: u16) {
            assert_eq!(bar, BAR);
            if at >= NOTIFY {
                self.1.push((at, value));
            }
            self.0.write16(bar, at, value);
        }
        fn write32(&mut self, bar: u8, at: u64, value: u32) {
            self.0.write32(bar, at, value);
        }
    }
    let device = device(|d| {
        d.notify_off = [9, 5];
    });
    let mut driver = Driver::new(&device);
    let regions: Regions = *driver.transport.regions();
    assert_eq!(u64::from(regions.common.offset), COMMON);
    let mut log = Log(driver.bench, Vec::new());
    let mut transport = Transport::new(&mut log, regions);
    transport.reset(&mut driver.bench).unwrap();
    let on = || {
        device.borrow_mut().master();
        true
    };
    transport.negotiate(FEATURES, on).unwrap();
    for (i, q) in driver.queues.iter_mut().enumerate() {
        transport
            .attach(&mut driver.bench, q, i as u16, None)
            .unwrap();
    }
    transport.run().unwrap();
    for q in [1, 0] {
        device.borrow_mut().next_step(&[]);
        let told = transport.notify(&mut driver.bench, &driver.queues[q]);
        assert_eq!(told, Ok(true));
    }
    assert_eq!(log.1, [(NOTIFY + 20, 1), (NOTIFY + 36, 0)]);
}

/// Without an IOMMU each page may be anywhere. The device gets each
/// segment's own address, and never one that runs on into a page elsewhere.
#[test]
fn pages_that_dont_follow() {
    let device = RefCell::new(Device::new());
    let mut driver = Driver::new(&device);
    driver.settle().unwrap();
    let mut memory = Large(driver.bench, 0x10_0000);
    let mut queue = Queue::new(0);
    driver
        .transport
        .attach(&mut memory, &mut queue, 0, None)
        .unwrap();
    let (r, w) = (Segment::readable, Segment::writable);
    for over in [r(RINGS + 4095, 2), w(RINGS, 4097), w(RINGS + 1, 4096)] {
        let refused = queue.submit(&mut memory, &[over], 0);
        assert_eq!(refused, Err(Refused::Place), "{over:?}");
    }
    let good = [r(RINGS, 4096), w(2 * RINGS + 8, 4088)];
    queue.submit(&mut memory, &good, 0).unwrap();
    let at = |n: usize| {
        let d = device.borrow();
        u64::from_le_bytes(d.memory[16 * n..][..8].try_into().unwrap())
    };
    assert_eq!(at(0), ADDRESS + 0x1000 + 0x10_0000);
    assert_eq!(at(1), ADDRESS + 0x2000 + 0x20_0000 + 8);
}
