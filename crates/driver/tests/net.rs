// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The network driver's requests, against a device that delivers frames,
//! holds those that it sends, moves its link and breaks the rules when a
//! test says so.

mod common;

use std::cell::RefCell;
use std::collections::VecDeque;
use std::rc::Rc;

use aspis_driver::net::{
    BUFFER, EACH_WAY, Ended, Error, Events, Frame, HEADER, Link, MAX_FRAME, MIN_FRAME, PAGES,
    SEND_MS, SHAPE, SLOT, SLOTS, feature,
};
use aspis_driver::{Buffer, Device as _};
use aspis_virtio::Fault;

use common::{Back, Bus, Model, Request, each};

/// What the device says about a frame that it delivers.
#[derive(Clone, Debug)]
enum Comes {
    Frame(Vec<u8>),
    /// It writes nothing, and says that it wrote this many octets.
    Lies(u32),
    /// It says that it finished a request that isn't out.
    Breaks,
}

struct Inner {
    address: [u8; 6],
    up: bool,
    /// What is on its way to the driver. It waits for a slot.
    coming: VecDeque<Comes>,
    /// What the driver sent, once the device was done with it.
    sent: Vec<Vec<u8>>,
    /// Frames that the device still sends, and whether it holds them.
    holds: bool,
    held: Vec<Request>,
    /// The slots for frames that the device has.
    slots: VecDeque<Request>,
}

#[derive(Clone)]
struct Net(Rc<RefCell<Inner>>);

impl Net {
    fn new() -> Net {
        Net(Rc::new(RefCell::new(Inner {
            address: [2, 0, 0, 0, 0, 7],
            up: true,
            coming: VecDeque::new(),
            sent: Vec::new(),
            holds: false,
            held: Vec::new(),
            slots: VecDeque::new(),
        })))
    }

    fn with<R>(&self, f: impl FnOnce(&mut Inner) -> R) -> R {
        f(&mut self.0.borrow_mut())
    }

    fn comes(&self, frame: &[u8]) {
        self.with(|n| n.coming.push_back(Comes::Frame(frame.to_vec())));
    }

    fn sent(&self) -> Vec<Vec<u8>> {
        self.with(|n| std::mem::take(&mut n.sent))
    }
}

impl Inner {
    fn send(&mut self, bus: &mut Bus<'_>, r: &Request) {
        let [(header, HEADER, false), (at, octets, false)] = r.parts[..] else {
            panic!("a frame to send: {r:?}");
        };
        assert_eq!(bus.load(header, HEADER), [0; HEADER]);
        self.sent.push(bus.load(at, octets));
        bus.finish(r, 0);
    }
}

impl Back for Net {
    fn configuration(&mut self) -> Vec<u8> {
        let n = self.0.borrow();
        let mut c = n.address.to_vec();
        c.extend(u16::from(n.up).to_le_bytes());
        c
    }

    fn work(&mut self, bus: &mut Bus<'_>, _: u64) {
        let n = &mut *self.0.borrow_mut();
        while let Some(r) = bus.take(0) {
            let [(_, HEADER, true), (at, SLOT, true)] = r.parts[..] else {
                panic!("a slot for a frame: {r:?}");
            };
            let start = bus.load(at, MIN_FRAME.into());
            assert!(start.iter().all(|&o| o == 0), "a slot that isn't cleared");
            n.slots.push_back(r);
        }
        while let Some(r) = bus.take(1) {
            n.held.push(r);
        }
        if !n.holds {
            for r in std::mem::take(&mut n.held) {
                n.send(bus, &r);
            }
        }
        while !n.slots.is_empty() {
            let Some(what) = n.coming.pop_front() else {
                break;
            };
            let mut r = n.slots.pop_front().unwrap();
            match what {
                Comes::Frame(f) => {
                    // What the driver doesn't read may be anything.
                    bus.store(r.parts[0].0, &[0xff; HEADER]);
                    bus.store(r.parts[1].0, &f);
                    bus.finish(&r, (HEADER + f.len()) as u32);
                }
                Comes::Lies(octets) => bus.finish(&r, octets),
                Comes::Breaks => {
                    r.misname();
                    bus.finish(&r, 100);
                }
            }
        }
    }

    fn reset(&mut self) {
        let n = &mut *self.0.borrow_mut();
        n.held.clear();
        n.slots.clear();
    }
}

struct Slots {
    octets: Vec<u8>,
    given: bool,
}

impl Buffer for Slots {
    fn take_back(&mut self) {
        self.given = false;
    }
    fn clear(&mut self) {
        assert!(!self.given, "cleared while a client has it");
        self.octets.fill(0);
    }
    fn read(&mut self, at: usize, to: &mut [u8]) {
        to.copy_from_slice(&self.octets[at..at + to.len()]);
    }
    fn write(&mut self, at: usize, from: &[u8]) {
        self.octets[at..at + from.len()].copy_from_slice(from);
    }
}

/// How often the client's eventcount advanced.
#[derive(Default)]
struct Count {
    now: u64,
    given: bool,
}

impl Events for Count {
    fn take_back(&mut self) {
        self.given = false;
    }
    fn advance(&mut self) {
        self.now += 1;
    }
}

type Driver = Link<Model<Net, 2>, Slots, Count>;

fn start_with(model: Model<Net, 2>) -> Result<Driver, Ended> {
    let buffer = Slots {
        octets: vec![0x55; BUFFER],
        given: false,
    };
    Link::start(model, buffer, Count::default())
}

fn model(net: &Net) -> Model<Net, 2> {
    Model::new(SHAPE, net.clone(), feature::MAC | feature::STATUS)
}

const ME: u64 = 7;

fn open(l: &mut Driver, who: u64) {
    l.open(who).expect("it opens");
    (l.buffer.given, l.events.given) = (true, true);
}

fn opened(net: &Net) -> Driver {
    let mut l = start_with(model(net)).expect("it starts");
    open(&mut l, ME);
    l
}

fn frame(n: usize, length: usize) -> Vec<u8> {
    (0..length).map(|i| (n * 31 + i) as u8 | 1).collect()
}

/// The device works, and interrupts.
fn interrupt(l: &mut Driver) {
    l.device.work();
    l.look().expect("a look");
}

/// The frame in one of the client's slots.
fn at(l: &Driver, f: &Frame) -> Vec<u8> {
    let from = usize::from(f.slot) * SLOT;
    l.buffer.octets[from..from + usize::from(f.length)].to_vec()
}

fn received(l: &mut Driver, give_back: &[u16]) -> Vec<Frame> {
    let frames = l.receive(ME, give_back).expect("a receive");
    frames.as_slice().to_vec()
}

/// Puts a frame in a send slot.
fn put(l: &mut Driver, slot: u16, octets: &[u8]) -> Frame {
    l.buffer.write(usize::from(slot) * SLOT, octets);
    Frame {
        slot,
        length: octets.len() as u16,
    }
}

const FIRST: u16 = EACH_WAY as u16;

#[test]
fn the_memory_is_the_manifests() {
    assert_eq!(PAGES, 35);
    assert_eq!(SHAPE.parts.iter().sum::<u64>(), PAGES);
    assert_eq!(SLOTS * SLOT, BUFFER);
}

#[test]
fn frames_come_in_order_and_whole() {
    let net = Net::new();
    let mut l = opened(&net);
    assert!(l.buffer.octets.iter().all(|&o| o == 0));
    assert!(received(&mut l, &[]).is_empty());
    let frames = [frame(1, 14), frame(2, 1_514), frame(3, 60)];
    for f in &frames {
        net.comes(f);
    }
    let before = l.events.now;
    interrupt(&mut l);
    assert!(l.events.now > before);
    let got = received(&mut l, &[]);
    let there: Vec<_> = got.iter().map(|f| at(&l, f)).collect();
    assert_eq!(there, frames);
    // Those slots are the client's now, and nothing changes in them.
    let theirs: Vec<_> = got.iter().map(|f| f.slot).collect();
    for n in 0..100 {
        net.comes(&frame(n, 100));
        interrupt(&mut l);
    }
    let there: Vec<_> = got.iter().map(|f| at(&l, f)).collect();
    assert_eq!(there, frames);
    let more = received(&mut l, &theirs);
    assert_eq!(more.len(), EACH_WAY - 3);
    for (n, f) in more.iter().enumerate() {
        assert_eq!(at(&l, f), frame(n, 100));
        assert!(!theirs.contains(&f.slot));
    }
}

#[test]
fn frames_are_sent_in_order_and_whole() {
    let net = Net::new();
    let mut l = opened(&net);
    let frames: Vec<_> = (0..EACH_WAY).map(|n| frame(n, 14 + n * 48)).collect();
    // The last slot first.
    let named: Vec<_> = (0..EACH_WAY)
        .map(|n| put(&mut l, (SLOTS - 1 - n) as u16, &frames[n]))
        .collect();
    let taken = l.send(ME, &named).expect("a send");
    assert_eq!(usize::from(taken), EACH_WAY);
    // The slots are the driver's until `sent` gives them.
    assert_eq!(l.send(ME, &named[..1]), Err(Error::BadSlot));
    let before = l.events.now;
    interrupt(&mut l);
    assert!(l.events.now > before, "nobody hears of what was sent");
    assert_eq!(net.sent(), frames);
    let free = l.sent(ME).expect("a sent");
    assert_eq!(free.as_slice().len(), EACH_WAY);
    assert!(l.sent(ME).expect("a sent").as_slice().is_empty());
    assert_eq!(l.send(ME, &named[..1]), Ok(1));
}

#[test]
fn a_slot_that_the_device_has_stays_its_own() {
    let net = Net::new();
    let mut l = opened(&net);
    net.with(|n| n.holds = true);
    let f = put(&mut l, FIRST, &frame(1, 60));
    assert_eq!(l.send(ME, &[f]), Ok(1));
    interrupt(&mut l);
    assert!(l.sent(ME).unwrap().as_slice().is_empty());
    assert_eq!(l.send(ME, &[f]), Err(Error::BadSlot));
    // What the client writes there now isn't sent.
    l.buffer.octets.fill(0xaa);
    net.with(|n| n.holds = false);
    interrupt(&mut l);
    assert_eq!(net.sent(), [frame(1, 60)]);
    assert_eq!(l.sent(ME).unwrap().as_slice(), [FIRST]);
}

#[test]
fn what_is_refused_does_nothing() {
    let net = Net::new();
    let mut l = opened(&net);
    let good = put(&mut l, FIRST, &frame(1, 60));
    let slot = |slot| Frame { slot, length: 60 };
    let length = |length| Frame {
        slot: FIRST + 1,
        length,
    };
    for bad in [0, FIRST - 1, SLOTS as u16, u16::MAX, FIRST] {
        // The last one names the good slot twice.
        assert_eq!(l.send(ME, &[good, slot(bad)]), Err(Error::BadSlot));
    }
    for bad in [0, MIN_FRAME - 1, MAX_FRAME + 1, SLOT as u16, u16::MAX] {
        assert_eq!(l.send(ME, &[good, length(bad)]), Err(Error::BadLength));
    }
    interrupt(&mut l);
    assert!(net.sent().is_empty(), "a refused call sent something");

    net.comes(&frame(1, 60));
    net.comes(&frame(2, 60));
    interrupt(&mut l);
    let mine = received(&mut l, &[])[0].slot;
    let idle = (0..FIRST).rev().find(|&n| n != mine).unwrap();
    net.comes(&frame(3, 60));
    interrupt(&mut l);
    for bad in [idle, FIRST, SLOTS as u16, u16::MAX, mine] {
        let r = l.receive(ME, &[mine, bad]);
        assert_eq!(r.map(|_| ()), Err(Error::BadSlot), "{bad}");
    }
    // The good slot wasn't taken, and the frame is still there.
    assert_eq!(received(&mut l, &[mine]).len(), 1);
}

#[test]
fn the_last_open_wins() {
    let net = Net::new();
    let mut l = start_with(model(&net)).expect("it starts");
    assert_eq!(l.receive(ME, &[]).map(|_| ()), Err(Error::NotOpen));
    assert_eq!(l.send(ME, &[]), Err(Error::NotOpen));
    assert_eq!(l.sent(ME).map(|_| ()), Err(Error::NotOpen));
    // Nobody has the link, so no frame is taken.
    net.comes(&frame(1, 60));
    interrupt(&mut l);
    assert_eq!(net.with(|n| n.coming.len()), 1);
    net.with(|n| n.coming.clear());

    open(&mut l, ME);
    net.comes(&frame(2, 60));
    net.with(|n| n.holds = true);
    let f = put(&mut l, FIRST, &frame(3, 60));
    assert_eq!(l.send(ME, &[f]), Ok(1));
    interrupt(&mut l);
    let changes = l.info(ME).link_changes;
    open(&mut l, 8);
    assert!(l.info(8).open && !l.info(ME).open);
    assert_ne!(l.info(8).link_changes, changes);
    assert_eq!(l.receive(ME, &[]).map(|_| ()), Err(Error::NotOpen));
    assert_eq!(l.send(ME, &[f]), Err(Error::NotOpen));
    assert_eq!(l.sent(ME).map(|_| ()), Err(Error::NotOpen));
    // Nothing of the old client's is there, and every slot is as new.
    assert!(l.buffer.octets.iter().all(|&o| o == 0));
    assert!(l.device.memory()[2048..].iter().all(|&o| o == 0));
    assert!(l.receive(8, &[]).unwrap().as_slice().is_empty());
    assert!(l.sent(8).unwrap().as_slice().is_empty());
    net.with(|n| n.holds = false);
    assert_eq!(l.send(8, &[f]), Ok(1));
}

/// A frame that is none wakes nobody, and its slot is used again.
#[test]
fn a_dropped_frame_wakes_nobody() {
    let net = Net::new();
    let mut l = opened(&net);
    let before = l.events.now;
    let lies = [
        0,
        1,
        HEADER as u32,
        HEADER as u32 + 13,
        // The device says that it wrote a frame, and there is none.
        HEADER as u32 + 60,
        HEADER as u32 + 1_515,
        (HEADER + SLOT) as u32,
    ];
    for n in 0..20 {
        for &octets in &lies {
            net.with(|n| n.coming.push_back(Comes::Lies(octets)));
        }
        interrupt(&mut l);
        assert_eq!(l.events.now, before, "round {n}");
    }
    assert!(received(&mut l, &[]).is_empty());
    // Every slot is there for real ones, of which only so many wake.
    for n in 0..100 {
        net.comes(&frame(n, 60));
    }
    interrupt(&mut l);
    let woken = l.events.now;
    assert!(woken > before);
    interrupt(&mut l);
    interrupt(&mut l);
    assert_eq!(l.events.now, woken, "frames without a slot woke the client");
    assert_eq!(received(&mut l, &[]).len(), EACH_WAY);
    assert_eq!(l.device.resets, 2, "one for the start, one for the open");
}

/// Moves the link's state, and says so as a device does.
fn link(l: &Driver, net: &Net, states: &[bool]) {
    for &up in states {
        net.with(|n| n.up = up);
        l.device
            .ring(|d| d.generation = d.generation.wrapping_add(1));
    }
}

#[test]
fn each_change_of_the_link_counts() {
    let net = Net::new();
    let mut l = opened(&net);
    let mut before = l.info(ME);
    assert!(before.link_up);
    assert_eq!(l.address(), &[2, 0, 0, 0, 0, 7]);
    let mut woken = l.events.now;
    // What was seen of it, however often it moved between two looks.
    for (states, times) in [
        (&[false][..], 1),
        (&[true], 1),
        (&[false, true], 2),
        (&[false, true, false], 1),
        (&[], 0),
    ] {
        link(&l, &net, states);
        interrupt(&mut l);
        let now = l.info(ME);
        assert_eq!(now.link_changes, before.link_changes + times, "{states:?}");
        assert_eq!(now.link_up, *states.last().unwrap_or(&before.link_up));
        assert_eq!(l.events.now > woken, times > 0, "{states:?}");
        (before, woken) = (now, l.events.now);
    }
}

#[test]
fn a_device_without_a_status_is_up() {
    let net = Net::new();
    net.with(|n| n.up = false);
    let m = Model::new(SHAPE, net.clone(), feature::MAC);
    let l = start_with(m).expect("it starts");
    assert!(l.info(ME).link_up);
    let m = Model::new(SHAPE, net, feature::STATUS);
    assert_eq!(
        start_with(m).err(),
        Some(Ended::Fault(Fault::Features(feature::MAC)))
    );
}

/// It is reset once, every send slot comes back, and the client hears of it.
#[test]
fn a_device_that_breaks_a_queue() {
    let net = Net::new();
    let mut l = opened(&net);
    net.comes(&frame(1, 60));
    interrupt(&mut l);
    let kept = received(&mut l, &[])[0];
    net.with(|n| n.holds = true);
    let f = put(&mut l, FIRST, &frame(2, 60));
    assert_eq!(l.send(ME, &[f]), Ok(1));
    net.comes(&frame(3, 60));
    interrupt(&mut l);
    let (before, woken, resets) = (l.info(ME), l.events.now, l.device.resets);
    net.with(|n| n.coming.push_back(Comes::Breaks));
    interrupt(&mut l);
    let now = l.info(ME);
    assert_eq!(l.device.resets, resets + 1);
    assert_eq!(l.device.lines.len(), 1);
    assert!(now.open && now.link_changes == before.link_changes + 1);
    assert!(l.events.now > woken);
    assert_eq!(l.sent(ME).unwrap().as_slice(), [FIRST]);
    // The frame that waited is lost. The client's slot is still its own.
    assert_eq!(at(&l, &kept), frame(1, 60));
    assert!(received(&mut l, &[]).is_empty());
    net.with(|n| n.holds = false);
    for n in 0..EACH_WAY {
        net.comes(&frame(n, 60));
    }
    assert_eq!(l.send(ME, &[f]), Ok(1));
    interrupt(&mut l);
    let got = received(&mut l, &[kept.slot]);
    assert_eq!(got.len(), EACH_WAY - 1, "all but the client's slot");
    assert!(got.iter().all(|g| g.slot != kept.slot));
}

#[test]
fn a_device_that_never_stops_breaking() {
    let net = Net::new();
    let mut l = opened(&net);
    for _ in 0..200 {
        net.with(|n| n.coming.push_back(Comes::Breaks));
        interrupt(&mut l);
    }
    assert_eq!(l.device.lines.len(), 65);
    assert_eq!(l.device.lines[64], "logs no more failures");
    net.comes(&frame(1, 60));
    interrupt(&mut l);
    assert_eq!(received(&mut l, &[]).len(), 1);
}

/// A device that takes frames and never sends them is reset after a while,
/// with nothing from it or from the client: the driver knows when to look.
#[test]
fn a_device_that_keeps_what_it_is_to_send() {
    let net = Net::new();
    let mut l = opened(&net);
    assert_eq!(l.due(), None, "nothing is out");
    net.with(|n| n.holds = true);
    let send = |l: &mut Driver, slots: std::ops::Range<u16>| {
        let frames: Vec<_> = slots.map(|s| put(l, s, &frame(1, 60))).collect();
        assert_eq!(l.send(ME, &frames), Ok(frames.len() as u16));
    };
    send(&mut l, FIRST..FIRST + 8);
    assert_eq!(l.due(), Some(SEND_MS));
    l.device.pass(2_000);
    send(&mut l, FIRST + 8..SLOTS as u16);
    // The oldest counts, and a look before its time changes nothing.
    let before = (l.info(ME).link_changes, l.device.resets, l.events.now);
    for left in [3_000, 1_000, 1] {
        let passes = l.due().expect("frames are out") - left;
        l.device.pass(passes);
        assert_eq!(l.due(), Some(left));
        l.look().expect("a look");
    }
    let now = (l.info(ME).link_changes, l.device.resets, l.events.now);
    assert_eq!(now, before);
    assert!(l.sent(ME).expect("a sent").as_slice().is_empty());

    l.device.pass(1);
    assert_eq!(l.due(), Some(0));
    l.look().expect("a look");
    assert_eq!(l.device.lines, ["it didn't send a frame in time"]);
    assert_eq!(l.device.resets, before.1 + 1);
    assert_eq!(l.info(ME).link_changes, before.0 + 1);
    assert!(l.events.now > before.2, "nobody told the client");
    assert_eq!(l.due(), None);
    let free = l.sent(ME).expect("a sent").as_slice().to_vec();
    assert_eq!(free, (FIRST..SLOTS as u16).collect::<Vec<_>>());

    // It works again, and what it does in time is no failure.
    send(&mut l, FIRST..FIRST + 1);
    l.device.pass(SEND_MS - 1);
    net.with(|n| n.holds = false);
    // The look is late, and the frame isn't.
    l.device.pass(10_000);
    l.look().expect("a look");
    assert_eq!(net.sent().len(), 1);
    assert_eq!((l.device.lines.len(), l.due()), (1, None));
}

/// Whichever call comes first finds the frame that is late.
#[test]
fn a_call_finds_a_late_frame_too() {
    type Call = fn(&mut Driver);
    let calls: [Call; 3] = [
        |l| assert!(l.receive(ME, &[]).expect("a receive").as_slice().is_empty()),
        |l| assert_eq!(l.sent(ME).expect("a sent").as_slice(), [FIRST]),
        |l| {
            let f = put(l, FIRST + 1, &frame(2, 60));
            assert_eq!(l.send(ME, &[f]), Ok(1));
        },
    ];
    for call in calls {
        let net = Net::new();
        let mut l = opened(&net);
        net.with(|n| n.holds = true);
        let f = put(&mut l, FIRST, &frame(1, 60));
        assert_eq!(l.send(ME, &[f]), Ok(1));
        l.device.pass(SEND_MS);
        let before = l.info(ME).link_changes;
        call(&mut l);
        assert_eq!(l.info(ME).link_changes, before + 1);
        assert_eq!(l.device.lines, ["it didn't send a frame in time"]);
    }
}

#[test]
fn a_device_that_comes_back_as_another() {
    let net = Net::new();
    let mut l = opened(&net);
    net.with(|n| {
        n.address[5] = 8;
        n.coming.push_back(Comes::Breaks);
    });
    l.device.work();
    assert_eq!(l.look(), Err(Ended::Changed));

    let mut l = opened(&net);
    // It stays in its reset.
    l.device.ring(|d| d.reset_looks = u32::MAX);
    assert_eq!(l.open(ME), Err(Ended::Fault(Fault::Reset)));
}

/// A device with small queues: what doesn't fit stays the client's, or waits
/// in the driver.
#[test]
fn small_queues() {
    let net = Net::new();
    let m = model(&net);
    m.ring(|d| d.queue_size = 8);
    let mut l = start_with(m).expect("it starts");
    open(&mut l, ME);
    net.with(|n| n.holds = true);
    let named: Vec<_> = (0..6)
        .map(|n| put(&mut l, FIRST + n, &frame(n.into(), 60)))
        .collect();
    assert_eq!(l.send(ME, &named), Ok(4));
    assert_eq!(l.send(ME, &named[4..]), Ok(0));
    net.with(|n| n.holds = false);
    interrupt(&mut l);
    assert_eq!(l.sent(ME).unwrap().as_slice().len(), 4);
    assert_eq!(l.send(ME, &named[4..]), Ok(2));
    let mut came = 0;
    for n in 0..40 {
        net.comes(&frame(n, 60));
    }
    for _ in 0..40 {
        interrupt(&mut l);
        let got = received(&mut l, &[]);
        came += got.len();
        let back: Vec<_> = got.iter().map(|f| f.slot).collect();
        came += received(&mut l, &back).len();
    }
    assert!(came >= EACH_WAY, "{came} frames came");
}

/// One client among a network that sends, breaks and moves its link, in an
/// order by seed.
///
/// - What it receives is what was sent to it, in order, each once.
/// - Frames are lost only by a reset, and the client hears of each reset.
/// - What it sends goes out in order, each once, and a frame that didn't was
///   lost to a reset.
/// - It has a slot, or the driver has it: none is ever lost.
/// - If its eventcount stood still, there is nothing new for it.
#[test]
fn a_client_on_a_bad_network() {
    each(300, |rng| {
        let net = Net::new();
        let mut l = opened(&net);
        let mut mine: Vec<u16> = Vec::new();
        let mut free: Vec<u16> = (FIRST..SLOTS as u16).collect();
        let (mut next, mut expected) = (0_u32, 0_u32);
        let (mut out, mut arrived) = (0_u32, 0_u32);
        let mut read = l.events.now;
        let mut known = l.info(ME).link_changes;
        // Whether it heard of a change since the last frame that came.
        let mut changed = false;
        for _ in 0..200 {
            match rng.below(10) {
                0..=2 => {
                    for _ in 0..rng.below(12) {
                        let mut f = frame(1, 14 + rng.below(1_500) as usize);
                        f[..4].copy_from_slice(&(next + 1).to_be_bytes());
                        next += 1;
                        net.comes(&f);
                    }
                }
                3 | 4 => {
                    // Enough for a frame that is held to get late.
                    if rng.once_in(4) {
                        l.device.pass(rng.below(4_000));
                    }
                    interrupt(&mut l);
                }
                5 | 6 => {
                    let n = rng.below(mine.len() as u64 + 1) as usize;
                    let back: Vec<_> = mine.drain(..n).collect();
                    let got = received(&mut l, &back);
                    assert!(got.is_empty() || l.events.now > read, "it slept on");
                    let now = l.info(ME).link_changes;
                    changed |= now != known;
                    known = now;
                    for f in &got {
                        let octets = at(&l, f);
                        let n = u32::from_be_bytes(octets[..4].try_into().unwrap()) - 1;
                        assert_eq!(octets[4..], frame(1, octets.len())[4..]);
                        assert!(n == expected || changed && n > expected, "{n} {expected}");
                        changed = false;
                        expected = n + 1;
                        assert!(!mine.contains(&f.slot));
                        mine.push(f.slot);
                    }
                    read = l.events.now;
                }
                7 => {
                    let n = rng.below(free.len() as u64 + 1) as usize;
                    let mut frames = Vec::new();
                    for (i, &slot) in free[..n].iter().enumerate() {
                        let mut f = frame(2, 14 + rng.below(1_500) as usize);
                        f[..4].copy_from_slice(&(out + 1 + i as u32).to_be_bytes());
                        frames.push(put(&mut l, slot, &f));
                    }
                    let taken = l.send(ME, &frames).expect("a send");
                    out += u32::from(taken);
                    free.drain(..usize::from(taken));
                }
                8 => {
                    for &n in l.sent(ME).expect("a sent").as_slice() {
                        assert!(!free.contains(&n));
                        free.push(n);
                    }
                }
                _ => match rng.below(4) {
                    0 => net.with(|n| n.coming.push_back(Comes::Breaks)),
                    1 => net.with(|n| n.holds = !n.holds),
                    2 => link(&l, &net, &[rng.once_in(2)]),
                    _ => net.with(|n| n.coming.push_back(Comes::Lies(rng.below(2_060) as u32))),
                },
            }
            for f in net.sent() {
                let n = u32::from_be_bytes(f[..4].try_into().unwrap());
                assert!(n > arrived, "{n} went out after {arrived}");
                assert_eq!(f[4..], frame(2, f.len())[4..]);
                arrived = n;
            }
        }
        // In the end every slot comes back.
        net.with(|n| {
            n.holds = false;
            n.coming.clear();
        });
        interrupt(&mut l);
        received(&mut l, &mine);
        interrupt(&mut l);
        for &n in l.sent(ME).expect("a sent").as_slice() {
            free.push(n);
        }
        free.sort_unstable();
        assert_eq!(free, (FIRST..SLOTS as u16).collect::<Vec<_>>());
        net.with(|n| n.coming.clear());
        received(&mut l, &[]);
        assert!(l.device.translated());
    });
}
