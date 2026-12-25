// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What the tests of the virtio drivers' request logic share: the model
//! device of `aspis-virtio`, with a device configuration of its own and more
//! memory, and seeded random numbers.
//!
//! The first page of the shared memory for each queue is the model's own, so
//! its rules hold: the driver never reads its rings back, and reads what the
//! device wrote once. A page past those is the test's.
#![allow(dead_code)]

use std::cell::RefCell;
use std::rc::Rc;

use aspis_driver::virtio::Shape;
use aspis_driver::{Device, Held};
use aspis_virtio::model::{self, ADDRESS, BAR, Bench, CONFIGURATION, NOTIFY, RINGS_OF_DRIVER};
use aspis_virtio::queue::RINGS;
use aspis_virtio::transport::ACCESS_PLATFORM;
use aspis_virtio::{Fault, Queue, Regions, Registers, Shared, Time, Transport};

pub use aspis_virtio::model::RINGS_OF_DEVICE;

/// xorshift64*, seeded through splitmix64.
pub struct Rng(u64);

impl Rng {
    pub fn new(seed: u64) -> Rng {
        // Neighbors must not begin alike.
        let mut z = seed.wrapping_add(0x9e37_79b9_7f4a_7c15);
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        Rng((z ^ (z >> 31)) | 1)
    }

    pub fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    pub fn below(&mut self, n: u64) -> u64 {
        (self.next() >> 16) % n
    }

    pub fn once_in(&mut self, n: u64) -> bool {
        self.below(n) == 0
    }
}

/// Runs `case` for each of `n` seeds, times `KSCHED_RUNS_SCALE` if it is
/// set, as the nightly workflow sets it. It names the seed that fails.
pub fn each(n: u64, case: impl Fn(&mut Rng) + std::panic::RefUnwindSafe) {
    let scale = std::env::var("KSCHED_RUNS_SCALE")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(1)
        .max(1);
    for seed in 0..n.saturating_mul(scale) {
        let run = std::panic::catch_unwind(|| case(&mut Rng::new(seed)));
        if let Err(e) = run {
            eprintln!("seed {seed}");
            std::panic::resume_unwind(e);
        }
    }
}

/// A request that the device took: its descriptors, each an offset in the
/// shared memory, how many octets, and whether the device writes them.
#[derive(Clone, Debug)]
pub struct Request {
    pub queue: usize,
    head: u16,
    pub parts: Vec<(usize, usize, bool)>,
}

impl Request {
    /// Has it be one that isn't out.
    pub fn misname(&mut self) {
        self.head += 1;
    }
}

/// What lies behind the queues: a disk, or a network.
pub trait Back {
    /// The octets of the device's configuration.
    fn configuration(&mut self) -> Vec<u8>;
    /// The driver writes this octet of it.
    fn configure(&mut self, at: usize, value: u8) {
        panic!("a write of {value} at {at} of the configuration");
    }
    /// The driver waits, or rings: `now` is the clock. The device may
    /// finish requests, through [`Bus::finish`].
    fn work(&mut self, bus: &mut Bus<'_>, now: u64);
    /// The device was reset. What it had is gone.
    fn reset(&mut self);
}

/// The device's way to its queues and to the shared memory.
pub struct Bus<'a> {
    ring: &'a RefCell<model::Device<'static>>,
    more: &'a RefCell<Vec<u8>>,
    /// How many pages the queues' rings have.
    rings: usize,
    taken: &'a mut Vec<u16>,
    given: &'a mut Vec<u16>,
}

impl Bus<'_> {
    /// The next request of a queue that the driver made available.
    pub fn take(&mut self, queue: usize) -> Option<Request> {
        let d = self.ring.borrow();
        let side = d.queue(queue);
        if !side.on || d.status() & 4 == 0 {
            return None;
        }
        let rings = queue * RINGS;
        let index = d.half(rings + RINGS_OF_DRIVER + 2);
        let taken = &mut self.taken[queue];
        if *taken == index {
            return None;
        }
        let entry = usize::from(*taken % side.size);
        let head = d.half(rings + RINGS_OF_DRIVER + 4 + 2 * entry);
        *taken = taken.wrapping_add(1);
        let mut parts = Vec::new();
        let mut at = head;
        loop {
            let from = rings + 16 * usize::from(at);
            let octets = &d.memory[from..from + 16];
            let address = u64::from_le_bytes(octets[..8].try_into().unwrap());
            let n = u32::from_le_bytes(octets[8..12].try_into().unwrap());
            let flags = u16::from_le_bytes([octets[12], octets[13]]);
            parts.push(((address - ADDRESS) as usize, n as usize, flags & 2 != 0));
            if flags & 1 == 0 {
                break;
            }
            at = u16::from_le_bytes([octets[14], octets[15]]);
        }
        Some(Request { queue, head, parts })
    }

    /// Puts a request in the used ring, with this many octets written.
    pub fn finish(&mut self, request: &Request, octets: u32) {
        let mut d = self.ring.borrow_mut();
        let size = d.queue(request.queue).size;
        let used = request.queue * RINGS + RINGS_OF_DEVICE;
        let given = &mut self.given[request.queue];
        let entry = used + 4 + 8 * usize::from(*given % size);
        *given = given.wrapping_add(1);
        d.memory[entry..entry + 4].copy_from_slice(&u32::from(request.head).to_le_bytes());
        d.memory[entry + 4..entry + 8].copy_from_slice(&octets.to_le_bytes());
        d.memory[used + 2..used + 4].copy_from_slice(&given.to_le_bytes());
    }

    fn data(&self, at: usize) -> usize {
        let at = at.checked_sub(self.rings * RINGS);
        at.expect("a request with the rings in it")
    }

    pub fn load(&self, at: usize, octets: usize) -> Vec<u8> {
        let from = self.data(at);
        self.more.borrow()[from..from + octets].to_vec()
    }

    pub fn store(&mut self, at: usize, octets: &[u8]) {
        let from = self.data(at);
        self.more.borrow_mut()[from..from + octets.len()].copy_from_slice(octets);
    }
}

/// The parts that both of the driver's traits reach.
pub struct Inside<B> {
    ring: RefCell<model::Device<'static>>,
    more: RefCell<Vec<u8>>,
    back: RefCell<B>,
    rings: usize,
    /// The indexes of the available and of the used ring, for each queue.
    indexes: RefCell<(Vec<u16>, Vec<u16>)>,
    pub now: std::cell::Cell<u64>,
}

impl<B: Back> Inside<B> {
    pub fn back<R>(&self, f: impl FnOnce(&mut B) -> R) -> R {
        f(&mut self.back.borrow_mut())
    }

    pub fn work(&self) {
        let (taken, given) = &mut *self.indexes.borrow_mut();
        let mut bus = Bus {
            ring: &self.ring,
            more: &self.more,
            rings: self.rings,
            taken,
            given,
        };
        self.back.borrow_mut().work(&mut bus, self.now.get());
    }
}

/// The registers and the memory, as the driver has them.
pub struct Ends<B>(Rc<Inside<B>>);

impl<B> Clone for Ends<B> {
    fn clone(&self) -> Self {
        Ends(Rc::clone(&self.0))
    }
}

impl<B: Back> Ends<B> {
    /// The octets of the device's configuration that a read of `n` at `at`
    /// gives, if it is one.
    fn own<const N: usize>(&self, bar: u8, at: u64) -> Option<[u8; N]> {
        let at = at.checked_sub(CONFIGURATION)? as usize;
        if bar != BAR || at as u64 >= NOTIFY - CONFIGURATION {
            return None;
        }
        // The model checks the place too.
        let all = self.0.back.borrow_mut().configuration();
        Some(std::array::from_fn(|i| {
            all.get(at + i).copied().unwrap_or(0)
        }))
    }
}

impl<B: Back> Registers for Ends<B> {
    fn read8(&mut self, bar: u8, at: u64) -> u8 {
        let there = Bench(&self.0.ring).read8(bar, at);
        self.own(bar, at).map_or(there, u8::from_le_bytes)
    }
    fn read16(&mut self, bar: u8, at: u64) -> u16 {
        let there = Bench(&self.0.ring).read16(bar, at);
        self.own(bar, at).map_or(there, u16::from_le_bytes)
    }
    fn read32(&mut self, bar: u8, at: u64) -> u32 {
        let there = Bench(&self.0.ring).read32(bar, at);
        self.own(bar, at).map_or(there, u32::from_le_bytes)
    }
    fn write8(&mut self, bar: u8, at: u64, value: u8) {
        if bar == BAR && (CONFIGURATION..NOTIFY).contains(&at) {
            // QEMU's configuration would change under a driver that runs.
            assert_eq!(self.0.ring.borrow().status() & 4, 0, "it runs");
            let at = (at - CONFIGURATION) as usize;
            return self.0.back.borrow_mut().configure(at, value);
        }
        Bench(&self.0.ring).write8(bar, at, value);
        // A write of 0 to the status is a reset.
        if (bar, at, value) == (BAR, 0x14, 0) {
            let (taken, given) = &mut *self.0.indexes.borrow_mut();
            taken.fill(0);
            given.fill(0);
            self.0.back.borrow_mut().reset();
        }
    }
    fn write16(&mut self, bar: u8, at: u64, value: u16) {
        Bench(&self.0.ring).write16(bar, at, value);
        if bar == BAR && at >= NOTIFY {
            self.0.work();
        }
    }
    fn write32(&mut self, bar: u8, at: u64, value: u32) {
        Bench(&self.0.ring).write32(bar, at, value);
    }
}

/// One access of `$n` octets: the model's in the rings, else the test's.
macro_rules! load {
    ($self:ident, $at:ident, $n:literal, $f:ident, $t:ty) => {{
        assert!($at.is_multiple_of($n), "{:#x}", $at);
        match $at.checked_sub($self.0.rings * RINGS) {
            None => Bench(&$self.0.ring).$f($at),
            Some(at) => {
                let more = $self.0.more.borrow();
                <$t>::from_le_bytes(more[at..at + $n].try_into().unwrap())
            }
        }
    }};
}

macro_rules! store {
    ($self:ident, $at:ident, $n:literal, $f:ident, $value:ident) => {{
        assert!($at.is_multiple_of($n), "{:#x}", $at);
        match $at.checked_sub($self.0.rings * RINGS) {
            None => Bench(&$self.0.ring).$f($at, $value),
            Some(at) => {
                let mut more = $self.0.more.borrow_mut();
                more[at..at + $n].copy_from_slice(&$value.to_le_bytes());
            }
        }
    }};
}

impl<B: Back> Shared for Ends<B> {
    fn size(&self) -> usize {
        self.0.rings * RINGS + self.0.more.borrow().len()
    }
    fn address(&self, at: usize) -> u64 {
        ADDRESS + at as u64
    }
    fn load8(&mut self, at: usize) -> u8 {
        load!(self, at, 1, load8, u8)
    }
    fn load16(&mut self, at: usize) -> u16 {
        load!(self, at, 2, load16, u16)
    }
    fn load32(&mut self, at: usize) -> u32 {
        load!(self, at, 4, load32, u32)
    }
    fn load64(&mut self, at: usize) -> u64 {
        load!(self, at, 8, load64, u64)
    }
    fn store8(&mut self, at: usize, value: u8) {
        store!(self, at, 1, store8, value);
    }
    fn store16(&mut self, at: usize, value: u16) {
        store!(self, at, 2, store16, value);
    }
    fn store32(&mut self, at: usize, value: u32) {
        store!(self, at, 4, store32, value);
    }
    fn store64(&mut self, at: usize, value: u64) {
        store!(self, at, 8, store64, value);
    }
    fn copy_in(&mut self, at: usize, from: &[u8]) {
        let at = at - self.0.rings * RINGS;
        self.0.more.borrow_mut()[at..at + from.len()].copy_from_slice(from);
    }
    fn copy_out(&mut self, at: usize, to: &mut [u8]) {
        let at = at - self.0.rings * RINGS;
        to.copy_from_slice(&self.0.more.borrow()[at..at + to.len()]);
    }
    fn acquire(&mut self) {}
    fn publish(&mut self) {}
    fn full(&mut self) {}
}

impl<B> Time for Ends<B> {
    fn now_ms(&mut self) -> u64 {
        self.0.now.get()
    }
    fn pause(&mut self) {
        self.0.now.set(self.0.now.get() + 1);
    }
}

/// The device, as the request logic has it.
pub struct Model<B, const N: usize> {
    ends: Ends<B>,
    transport: Transport<Ends<B>>,
    memory: Ends<B>,
    queues: [Queue; N],
    shape: Shape<N>,
    pub translated: bool,
    /// What it logged.
    pub lines: Vec<String>,
    /// How often it was reset.
    pub resets: u32,
    /// After how many milliseconds an interrupt for nothing ends each wait,
    /// if one does. With 0 they come one after the other.
    pub wakes: Option<u64>,
    /// Whether the clock stands still while the driver waits.
    pub stopped: bool,
    /// How often the driver waited.
    pub waits: u32,
}

impl<B: Back, const N: usize> Model<B, N> {
    /// A device behind an IOMMU, with these features of its kind.
    pub fn new(shape: Shape<N>, back: B, offers: u64) -> Model<B, N> {
        let pages = shape.parts.iter().sum::<u64>() as usize;
        let mut ring = model::Device::new();
        ring.offered = ring.offered & !model::FEATURE | offers;
        ring.most = u64::MAX;
        let regions = {
            let space = ring.space;
            Regions::find(
                |at| space.get(usize::from(at / 4)).copied(),
                |bar| ring.bar(bar),
            )
        };
        let ends = Ends(Rc::new(Inside {
            ring: RefCell::new(ring),
            more: RefCell::new(vec![0xee; (pages - N) * RINGS]),
            back: RefCell::new(back),
            rings: N,
            indexes: RefCell::new((vec![0; N], vec![0; N])),
            now: std::cell::Cell::new(1_000),
        }));
        Model {
            transport: Transport::new(ends.clone(), regions.expect("the model's registers")),
            memory: ends.clone(),
            ends,
            queues: shape.rings.map(Queue::new),
            shape,
            translated: true,
            lines: Vec::new(),
            resets: 0,
            wakes: None,
            stopped: false,
            waits: 0,
        }
    }

    /// The model of the registers, to make it misbehave.
    pub fn ring<R>(&self, f: impl FnOnce(&mut model::Device<'static>) -> R) -> R {
        f(&mut self.ends.0.ring.borrow_mut())
    }

    pub fn back<R>(&self, f: impl FnOnce(&mut B) -> R) -> R {
        f(&mut self.ends.0.back.borrow_mut())
    }

    /// What both ends reach, for a server that takes time.
    pub fn inside(&self) -> Rc<Inside<B>> {
        Rc::clone(&self.ends.0)
    }

    pub fn now(&self) -> u64 {
        self.ends.0.now.get()
    }

    /// Time passes, and the device works.
    pub fn pass(&self, ms: u64) {
        let now = &self.ends.0.now;
        now.set(now.get() + if self.stopped { 0 } else { ms });
        self.ends.0.work();
    }

    /// The device works without a word from the driver.
    pub fn work(&self) {
        self.ends.0.work();
    }

    /// The octets of the shared memory past the rings.
    pub fn memory(&self) -> Vec<u8> {
        self.ends.0.more.borrow().clone()
    }

    pub fn accepted(&self) -> u64 {
        self.ends.0.ring.borrow().accepted()
    }
}

impl<B: Back, const N: usize> Device<N> for Model<B, N> {
    type Registers = Ends<B>;
    type Memory = Ends<B>;

    fn held(&mut self) -> Held<'_, Ends<B>, Ends<B>, N> {
        // Each look at the device is a step, after which it may read the
        // used ring again.
        self.ends.0.ring.borrow_mut().next_step(&[]);
        Held {
            transport: &mut self.transport,
            memory: &mut self.memory,
            queues: &mut self.queues,
        }
    }

    fn translated(&self) -> bool {
        self.translated
    }

    fn settle(&mut self) -> Result<(), Fault> {
        self.resets += 1;
        self.ends.0.ring.borrow_mut().next_step(&[]);
        self.transport.reset(&mut self.ends)?;
        self.ends.0.more.borrow_mut().fill(0);
        let mut features = self.shape.features;
        if self.translated {
            features.needed |= ACCESS_PLATFORM;
        }
        let ring = &self.ends.0.ring;
        self.transport.negotiate(features, || {
            ring.borrow_mut().master();
            true
        })?;
        if self.shape.configuration {
            self.transport.configuration_vector(N as u16)?;
        }
        for (n, q) in (0..).zip(&mut self.queues) {
            self.transport.attach(&mut self.memory, q, n, Some(n))?;
        }
        Ok(())
    }

    /// The clock jumps by as long as the driver waits, and the device works.
    fn wait(&mut self, ms: u64) {
        assert!(ms > 0, "a wait for no time");
        self.waits += 1;
        self.pass(self.wakes.unwrap_or(ms).min(ms));
    }

    fn pause(&mut self) {
        self.pass(1);
    }

    fn acknowledge(&mut self) {}

    fn now_ms(&mut self) -> u64 {
        self.ends.now_ms()
    }

    fn failed(&mut self, why: &dyn std::fmt::Display) {
        self.lines.push(why.to_string());
    }

    fn say(&mut self, what: std::fmt::Arguments<'_>) {
        self.lines.push(what.to_string());
    }
}
