// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The order of the driver's accesses, from a trace of an honest device's
//! runs: which barrier is between which two, and that each value that the
//! device writes is read once.
//!
//! The host runs everything in one order, so a missing barrier shows in no
//! result. Here it does.

mod common;

use std::cell::RefCell;

use aspis_virtio::model::{BAR, Bench, DATA, Device, FEATURE, NOTIFY};
use aspis_virtio::queue::RINGS;
use aspis_virtio::{Features, Queue, Registers, Segment, Shared, Transport};
use common::{Rng, each, find, slot};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Access {
    Load(usize, usize),
    Store(usize, u64),
    CopyIn(usize),
    CopyOut(usize),
    Acquire,
    Publish,
    Full,
    Read(u64),
    Write(u64, u32),
    /// Bus mastering is turned on.
    Master,
}
use Access::*;

/// The device, and all that is done with it.
#[derive(Clone, Copy)]
struct Traced<'a>(Bench<'a, 'static>, &'a RefCell<Vec<Access>>);

impl Traced<'_> {
    fn log(&self, a: Access) {
        self.1.borrow_mut().push(a);
    }
}

impl Registers for Traced<'_> {
    fn read8(&mut self, bar: u8, at: u64) -> u8 {
        self.log(Read(at));
        self.0.read8(bar, at)
    }
    fn read16(&mut self, bar: u8, at: u64) -> u16 {
        self.log(Read(at));
        self.0.read16(bar, at)
    }
    fn read32(&mut self, bar: u8, at: u64) -> u32 {
        self.log(Read(at));
        self.0.read32(bar, at)
    }
    fn write8(&mut self, bar: u8, at: u64, value: u8) {
        self.log(Write(at, value.into()));
        self.0.write8(bar, at, value);
    }
    fn write16(&mut self, bar: u8, at: u64, value: u16) {
        assert_eq!(bar, BAR);
        self.log(Write(at, value.into()));
        self.0.write16(bar, at, value);
    }
    fn write32(&mut self, bar: u8, at: u64, value: u32) {
        self.log(Write(at, value));
        self.0.write32(bar, at, value);
    }
}

impl Shared for Traced<'_> {
    fn size(&self) -> usize {
        self.0.size()
    }
    fn address(&self, at: usize) -> u64 {
        self.0.address(at)
    }
    fn load8(&mut self, at: usize) -> u8 {
        self.log(Load(at, 1));
        self.0.load8(at)
    }
    fn load16(&mut self, at: usize) -> u16 {
        self.log(Load(at, 2));
        self.0.load16(at)
    }
    fn load32(&mut self, at: usize) -> u32 {
        self.log(Load(at, 4));
        self.0.load32(at)
    }
    fn load64(&mut self, at: usize) -> u64 {
        self.log(Load(at, 8));
        self.0.load64(at)
    }
    fn store8(&mut self, at: usize, value: u8) {
        self.log(Store(at, value.into()));
        self.0.store8(at, value);
    }
    fn store16(&mut self, at: usize, value: u16) {
        self.log(Store(at, value.into()));
        self.0.store16(at, value);
    }
    fn store32(&mut self, at: usize, value: u32) {
        self.log(Store(at, value.into()));
        self.0.store32(at, value);
    }
    fn store64(&mut self, at: usize, value: u64) {
        self.log(Store(at, value));
        self.0.store64(at, value);
    }
    fn copy_in(&mut self, at: usize, from: &[u8]) {
        self.log(CopyIn(at));
        self.0.copy_in(at, from);
    }
    fn copy_out(&mut self, at: usize, to: &mut [u8]) {
        self.log(CopyOut(at));
        self.0.copy_out(at, to);
    }
    fn acquire(&mut self) {
        self.log(Acquire);
    }
    fn publish(&mut self) {
        self.log(Publish);
    }
    fn full(&mut self) {
        self.log(Full);
    }
}

/// Where the parts of a page of rings are.
const AVAILABLE_INDEX: usize = 0x402;
const USED_FLAGS: usize = 0x800;
const USED_INDEX: usize = 0x802;
const USED: usize = 0x804;

/// Holds a trace to the rules, and gives how many entries of the used rings
/// were read, and how often a queue was told.
fn hold(trace: &[Access], size: usize) -> (usize, usize) {
    // Stores that no barrier has put before the next store, and those that
    // none has put before the next load.
    let (mut unpublished, mut unsettled) = (0, 0);
    // A used index was read, and no barrier came since.
    let mut early = false;
    let mut flags_read = false;
    // The next entry of each queue's used ring, counted on past its size.
    let mut next = [0; 2];
    let mut told = 0;
    for (i, a) in trace.iter().enumerate() {
        let around = || &trace[i.saturating_sub(12)..(i + 4).min(trace.len())];
        match *a {
            Publish => unpublished = 0,
            Acquire => early = false,
            Full => (unpublished, unsettled, early) = (0, 0, false),
            CopyIn(at) => {
                assert!(at >= DATA);
                unpublished += 1;
                unsettled += 1;
            }
            Store(at, _) => {
                if at % RINGS == AVAILABLE_INDEX {
                    assert_eq!(unpublished, 0, "handed over too early: {:?}", around());
                }
                unpublished += 1;
                unsettled += 1;
                flags_read = false;
            }
            Load(at, octets) => {
                let (q, offset) = (at / RINGS, at % RINGS);
                match offset {
                    USED_INDEX => {
                        assert_eq!(octets, 2);
                        early = true;
                    }
                    USED_FLAGS => {
                        assert_eq!(unsettled, 0, "the hint is read too early: {:?}", around());
                        flags_read = true;
                    }
                    _ => {
                        assert!(!early, "an entry before its barrier: {:?}", around());
                        // Each entry once, in order: its ID, then its length.
                        assert_eq!(octets, 4);
                        let entry: usize = next[q];
                        let place = USED + 8 * (entry / 2 % size) + 4 * (entry % 2);
                        assert_eq!(offset, place, "not the next: {:?}", around());
                        next[q] += 1;
                    }
                }
            }
            CopyOut(_) => assert!(!early, "data before its barrier: {:?}", around()),
            Write(at, _) => {
                // The queues are told, and turned on, after what they need.
                assert_eq!(unpublished, 0, "a register too early: {:?}", around());
                if at >= NOTIFY {
                    assert_eq!(unsettled, 0, "told too early: {:?}", around());
                    assert!(flags_read, "told without a look at the hint");
                    flags_read = false;
                    told += 1;
                }
            }
            Read(_) | Master => {}
        }
    }
    assert!(next.iter().all(|n| n % 2 == 0));
    (next.iter().sum::<usize>() / 2, told)
}

/// A driver that writes a trace, and what it did.
#[test]
fn every_barrier_is_in_its_place() {
    each(300, |rng| {
        let size = [4, 8, 64][rng.below(3) as usize];
        let device = common::device(|d| d.queue_size = size);
        let trace = RefCell::new(Vec::new());
        let mut bench = Bench(&device);
        let mut traced = Traced(bench, &trace);
        let mut transport = Transport::new(traced, find(bench).unwrap());
        transport.reset(&mut bench).unwrap();
        let master = || {
            traced.log(Master);
            device.borrow_mut().master();
            true
        };
        let features = Features {
            needed: 0,
            wanted: FEATURE,
        };
        transport.negotiate(features, master).unwrap();
        let mut queues = [Queue::new(0), Queue::new(RINGS)];
        for (i, q) in queues.iter_mut().enumerate() {
            transport.attach(&mut traced, q, i as u16, Some(1)).unwrap();
        }
        transport.run().unwrap();

        let (mut entries, mut told) = (0, 0);
        for _ in 0..200 {
            device.borrow_mut().next_step(&[]);
            work(
                rng,
                &device,
                traced,
                &mut transport,
                &mut queues,
                &mut entries,
                &mut told,
            );
        }
        let trace = trace.borrow();
        assert_eq!(hold(&trace, size.into()), (entries, told));
        assert!(entries > 0 && told > 0);

        // The reset comes first of all, with its answer, then bus mastering,
        // then the rest.
        let master = trace.iter().position(|a| *a == Master).unwrap();
        assert_eq!(trace[..master], [Write(0x14, 0), Read(0x14)]);
        assert_eq!(trace.iter().filter(|a| **a == Master).count(), 1);
    });
}

fn work(
    rng: &mut Rng,
    device: &RefCell<Device<'static>>,
    mut traced: Traced<'_>,
    transport: &mut Transport<Traced<'_>>,
    queues: &mut [Queue; 2],
    entries: &mut usize,
    told: &mut usize,
) {
    let q = rng.below(2) as usize;
    match rng.below(4) {
        0 => {
            let count = 1 + rng.below(3) as usize;
            let segments = [
                Segment::readable(slot(0), 16),
                Segment::readable(slot(1), 9),
                Segment::writable(slot(2), 40),
            ];
            traced.copy_in(slot(0), &[7; 16]);
            // A full queue is as good.
            let _ = queues[q].submit(&mut traced, &segments[3 - count..], 1);
        }
        1 => {
            let before = device.borrow().queue(q).told;
            transport.notify(&mut traced, &queues[q]).unwrap();
            *told += (device.borrow().queue(q).told - before) as usize;
        }
        2 => {
            let mut d = device.borrow_mut();
            d.no_notify = rng.below(3) == 0;
            for _ in 0..rng.below(4) {
                d.serve(q, rng.below(4) as usize, u32::MAX);
            }
        }
        _ => {
            let done = queues[q].poll(&mut traced).unwrap();
            *entries += done.as_slice().len();
            for c in done.as_slice() {
                let mut data = vec![0; c.octets as usize];
                if !data.is_empty() {
                    traced.copy_out(slot(2), &mut data);
                }
            }
        }
    }
}
