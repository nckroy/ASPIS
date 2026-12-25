// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The split virtqueue (VIRTIO 1.4, section 2.7).
//!
//! The driver keeps in private memory which descriptors are out, how many
//! octets the device may write in each chain, and what the chain is for. The
//! descriptor table and the available ring are only written, never read
//! back, so it doesn't matter what the device does to them.
//!
//! | What the device writes | How it is read |
//! |---|---|
//! | `used.idx` | Once in each poll, then an acquire barrier. If it is further ahead than chains are out, the queue is broken |
//! | An entry's `id` | Once. It is the head of a chain that is out, or the queue is broken |
//! | An entry's `len` | Once. It is no more than the octets that the device may write in that chain, or the queue is broken |
//! | `used.flags` | Once for each notification, as a hint |

use crate::{Shared, memory::PAGE};

/// Most entries of a queue.
pub const MAX_SIZE: u16 = 64;
/// Fewest entries of a queue that can be used.
pub const MIN_SIZE: u16 = 4;
/// What a queue's rings take: a page, for them alone.
pub const RINGS: usize = 4096;

/// Where the three parts start in the page, with room for [`MAX_SIZE`]
/// entries each.
pub(crate) const DRIVER: usize = 0x400;
pub(crate) const DEVICE: usize = 0x800;
const _: () = assert!(16 * MAX_SIZE as usize <= DRIVER);
const _: () = assert!(DRIVER + 6 + 2 * MAX_SIZE as usize <= DEVICE);
const _: () = assert!(DEVICE + 6 + 8 * MAX_SIZE as usize <= RINGS);
/// The indexes of the available and the used ring, after their flags.
const INDEX: usize = 2;
/// The rings' entries.
const ENTRIES: usize = 4;

/// A descriptor's flags: another follows, and the device may write.
const NEXT: u16 = 1;
const WRITE: u16 = 2;
/// The used ring's flag: the device needs no notification.
const NO_NOTIFY: u16 = 1;

/// A part of a request: `octets` octets at `at` in the shared memory.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Segment {
    pub at: usize,
    pub octets: u32,
    /// Whether the device writes it. If not, it reads it.
    pub writable: bool,
}

impl Segment {
    pub const fn readable(at: usize, octets: u32) -> Segment {
        Segment {
            at,
            octets,
            writable: false,
        }
    }

    pub const fn writable(at: usize, octets: u32) -> Segment {
        Segment {
            at,
            octets,
            writable: true,
        }
    }
}

/// Why a request wasn't taken. The device saw nothing of it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refused {
    /// The queue isn't attached to a device.
    Detached,
    /// The queue is broken.
    Broken,
    /// Too few descriptors are free now.
    Full,
    /// The request has no segment, or more than the queue has entries.
    Segments,
    /// A segment that the device reads comes after one that it writes.
    Order,
    /// A segment has no octets, or the request has 2^32 or more.
    Length,
    /// A segment isn't inside the shared memory, meets the queue's rings, or
    /// crosses into a page that doesn't follow for the device.
    Place,
}

impl core::fmt::Display for Refused {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Refused::Detached => "the queue isn't attached",
            Refused::Broken => "the queue is broken",
            Refused::Full => "the queue is full",
            Refused::Segments => "a request with no segment, or too many",
            Refused::Order => "a readable segment after a writable one",
            Refused::Length => "a request of an impossible length",
            Refused::Place => "a segment out of place",
        })
    }
}

/// How a device broke a queue. It is final until the device's reset.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Broken {
    /// It says that it finished more requests than are out.
    Index,
    /// It finished a request that isn't out.
    Id,
    /// It says that it wrote more than it may.
    Length,
}

impl core::fmt::Display for Broken {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Broken::Index => "it finished more requests than are out",
            Broken::Id => "it finished a request that isn't out",
            Broken::Length => "it wrote more than it may",
        })
    }
}

/// A request that the device finished.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Completion {
    /// What [`Queue::submit`] was told.
    pub tag: u32,
    /// How many octets the device wrote, from the first writable one on. It
    /// is never more than the request has. What lies past them is whatever
    /// was there before.
    pub octets: u32,
}

/// What one poll took, in the device's order.
#[derive(Clone, Copy, Debug)]
pub struct Completions {
    items: [Completion; MAX_SIZE as usize],
    count: usize,
}

impl Completions {
    pub fn as_slice(&self) -> &[Completion] {
        self.items.get(..self.count).unwrap_or_default()
    }

    pub fn is_empty(&self) -> bool {
        self.count == 0
    }
}

/// A chain that is out, by its head.
#[derive(Clone, Copy, Debug)]
struct Chain {
    tag: u32,
    /// The octets that the device may write.
    writable: u32,
    /// How many octets it may read, where a device may count these. Otherwise 0.
    counted: u32,
    descriptors: u16,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum State {
    Detached,
    Attached,
    Broken(Broken),
}

/// A queue's driver side.
#[derive(Debug)]
pub struct Queue {
    /// Where its page of rings starts in the shared memory.
    rings: usize,
    state: State,
    size: u16,
    /// Its notification: the BAR, the place in it, and the queue's number.
    notify: (u8, u64, u16),
    chains: [Option<Chain>; MAX_SIZE as usize],
    /// How many chains are out.
    out: u16,
    /// The next descriptor of each, in a chain and in the list of free ones.
    next: [u16; MAX_SIZE as usize],
    first_free: u16,
    free: u16,
    /// The driver's index in the available ring, and in the used ring. Both
    /// count on past the size, and wrap at 2^16.
    given: u16,
    taken: u16,
    /// See [`Queue::counting_reads`].
    counts_reads: bool,
}

impl Queue {
    /// A queue whose rings take [`RINGS`] octets at `rings`, a multiple of
    /// 4,096. [`Transport::attach`](crate::Transport::attach) starts it.
    pub const fn new(rings: usize) -> Queue {
        Queue {
            rings,
            state: State::Detached,
            size: 0,
            notify: (0, 0, 0),
            chains: [None; MAX_SIZE as usize],
            out: 0,
            next: [0; MAX_SIZE as usize],
            first_free: 0,
            free: 0,
            given: 0,
            taken: 0,
            counts_reads: false,
        }
    }

    /// The same for a queue whose requests the device only reads, and which may
    /// say of one that it "wrote" as many octets as it read. The standard has 0
    /// there (section 2.7.8.2 of virtio 1.3), but QEMU's input devices say so
    /// of each status request (`virtio_input_handle_sts`). Such a request is
    /// completed with 0 octets, and a larger number still breaks the queue.
    pub const fn counting_reads(self) -> Queue {
        Queue {
            counts_reads: true,
            ..self
        }
    }

    /// The same queue as it was made.
    const fn anew(&self) -> Queue {
        Queue {
            counts_reads: self.counts_reads,
            ..Queue::new(self.rings)
        }
    }

    /// Its size: 4 to 64 entries once it is attached.
    pub fn size(&self) -> u16 {
        self.size
    }

    /// How many descriptors are free: a request takes one for each segment.
    pub fn free(&self) -> u16 {
        self.free
    }

    /// How many requests are out.
    pub fn out(&self) -> u16 {
        self.out
    }

    /// How the device broke it, if it did.
    pub fn broken(&self) -> Option<Broken> {
        match self.state {
            State::Broken(b) => Some(b),
            _ => None,
        }
    }

    pub(crate) fn detach(&mut self) {
        *self = self.anew();
    }

    /// Starts it empty, with zeroed rings and as many entries as the device
    /// offers, up to [`MAX_SIZE`]. Gives that size and where the device finds
    /// the three parts, or `None` when the page isn't one of `memory`'s. The
    /// device must be reset.
    pub(crate) fn start<M: Shared>(
        &mut self,
        memory: &mut M,
        most: u16,
        notify: (u8, u64, u16),
    ) -> Option<(u16, [u64; 3])> {
        // The largest power of 2 that isn't over what the device offers.
        let size = 1 << most.min(MAX_SIZE).checked_ilog2()?;
        let end = self.rings.checked_add(RINGS)?;
        if !self.rings.is_multiple_of(RINGS) || end > memory.size() {
            return None;
        }
        let page = memory.address(self.rings);
        if !page.is_multiple_of(16) || page.checked_add(RINGS as u64).is_none() {
            return None;
        }
        for at in (self.rings..end).step_by(8) {
            memory.store64(at, 0);
        }
        memory.publish();
        *self = Queue {
            state: State::Attached,
            size,
            notify,
            next: core::array::from_fn(|i| i as u16 + 1),
            free: size,
            ..self.anew()
        };
        Some((size, [page, page + DRIVER as u64, page + DEVICE as u64]))
    }

    /// Gives the device a request, whose segments are in the shared memory:
    /// first those that it reads, then those that it writes. `tag` comes back
    /// with its [`Completion`]. After one or more,
    /// [`Transport::notify`](crate::Transport::notify) tells the device.
    ///
    /// The driver leaves the segments alone until the request is completed,
    /// or the device reset.
    pub fn submit<M: Shared>(
        &mut self,
        memory: &mut M,
        segments: &[Segment],
        tag: u32,
    ) -> Result<(), Refused> {
        match self.state {
            State::Attached => {}
            State::Detached => return Err(Refused::Detached),
            State::Broken(_) => return Err(Refused::Broken),
        }
        let (count, readable, writable) = self.check(memory, segments)?;
        if count > self.free {
            return Err(Refused::Full);
        }

        let head = self.first_free;
        let mut at = head;
        let mut left = count;
        for s in segments {
            left -= 1;
            let next = self.next.get(usize::from(at)).copied().unwrap_or(0);
            let descriptor = self.rings + 16 * usize::from(at);
            let mut flags = if s.writable { WRITE } else { 0 };
            if left > 0 {
                flags |= NEXT;
            }
            memory.store64(descriptor, memory.address(s.at));
            memory.store32(descriptor + 8, s.octets);
            memory.store16(descriptor + 12, flags);
            memory.store16(descriptor + 14, if left > 0 { next } else { 0 });
            at = next;
        }
        self.first_free = at;
        self.free -= count;
        if let Some(c) = self.chains.get_mut(usize::from(head)) {
            *c = Some(Chain {
                tag,
                writable,
                counted: if self.counts_reads && writable == 0 {
                    readable
                } else {
                    0
                },
                descriptors: count,
            });
        }
        self.out += 1;

        let driver = self.rings + DRIVER;
        let entry = usize::from(self.given % self.size);
        memory.store16(driver + ENTRIES + 2 * entry, head);
        // The device sees the descriptors, the entry and the request's data
        // before it sees the index that hands them over.
        memory.publish();
        self.given = self.given.wrapping_add(1);
        memory.store16(driver + INDEX, self.given);
        Ok(())
    }

    /// How many descriptors a request takes, and how many octets the device
    /// reads, and how many it may write.
    fn check<M: Shared>(
        &self,
        memory: &M,
        segments: &[Segment],
    ) -> Result<(u16, u32, u32), Refused> {
        if segments.is_empty() || segments.len() > usize::from(self.size) {
            return Err(Refused::Segments);
        }
        let (mut all, mut writable) = (0u32, 0u32);
        for s in segments {
            if !s.writable && writable > 0 {
                return Err(Refused::Order);
            }
            if s.octets == 0 {
                return Err(Refused::Length);
            }
            all = all.checked_add(s.octets).ok_or(Refused::Length)?;
            if s.writable {
                writable += s.octets;
            }
            let end = s.at.checked_add(s.octets as usize).ok_or(Refused::Place)?;
            let apart = end <= self.rings || s.at >= self.rings + RINGS;
            if end > memory.size() || !apart || !in_one_run(memory, s.at, end) {
                return Err(Refused::Place);
            }
        }
        Ok((segments.len() as u16, all - writable, writable))
    }

    /// Where to tell the device about new requests, if it needs that.
    pub(crate) fn wants_notify<M: Shared>(&self, memory: &mut M) -> Option<(u8, u64, u16)> {
        if self.state != State::Attached {
            return None;
        }
        // The index is out before the hint is read, or both sides could wait
        // for each other, and before the register is written.
        memory.full();
        let flags = memory.load16(self.rings + DEVICE);
        (flags & NO_NOTIFY == 0).then_some(self.notify)
    }

    /// Takes the requests that the device finished: at most as many as are
    /// out, and so no more than the queue has entries.
    ///
    /// If the queue is [`Broken`], it gives nothing, now and until the device
    /// was reset: not even what the device finished well before that.
    pub fn poll<M: Shared>(&mut self, memory: &mut M) -> Result<Completions, Broken> {
        let mut done = Completions {
            items: [Completion::default(); MAX_SIZE as usize],
            count: 0,
        };
        match self.state {
            State::Attached => {}
            State::Detached => return Ok(done),
            State::Broken(b) => return Err(b),
        }
        let device = self.rings + DEVICE;
        let index = memory.load16(device + INDEX);
        // What the device wrote before the index is there from here on: the
        // entries, and the requests' data.
        memory.acquire();
        let ahead = index.wrapping_sub(self.taken);
        if ahead > self.out {
            return Err(self.breaks(Broken::Index));
        }
        for _ in 0..ahead {
            let entry = device + ENTRIES + 8 * usize::from(self.taken % self.size);
            let id = memory.load32(entry);
            let octets = memory.load32(entry + 4);
            let chain = usize::try_from(id)
                .ok()
                .and_then(|i| self.chains.get_mut(i))
                .and_then(Option::take);
            let Some(chain) = chain else {
                return Err(self.breaks(Broken::Id));
            };
            if octets > chain.writable.max(chain.counted) {
                return Err(self.breaks(Broken::Length));
            }
            let octets = octets.min(chain.writable);
            self.release(id as u16, chain.descriptors);
            self.taken = self.taken.wrapping_add(1);
            if let Some(item) = done.items.get_mut(done.count) {
                *item = Completion {
                    tag: chain.tag,
                    octets,
                };
                done.count += 1;
            }
        }
        Ok(done)
    }

    fn breaks(&mut self, how: Broken) -> Broken {
        self.state = State::Broken(how);
        how
    }

    /// Puts a chain's descriptors at the head of the free ones.
    fn release(&mut self, head: u16, descriptors: u16) {
        let mut last = head;
        for _ in 1..descriptors {
            last = self.next.get(usize::from(last)).copied().unwrap_or(0);
        }
        if let Some(n) = self.next.get_mut(usize::from(last)) {
            *n = self.first_free;
        }
        self.first_free = head;
        self.free += descriptors;
        self.out -= 1;
    }
}

/// Whether the device sees the octets from `at` to before `end`, which are
/// inside the memory, at addresses that follow each other.
fn in_one_run<M: Shared>(memory: &M, at: usize, end: usize) -> bool {
    let first = memory.address(at);
    let mut next = at - at % PAGE + PAGE;
    while next < end {
        if first.checked_add((next - at) as u64) != Some(memory.address(next)) {
            return false;
        }
        next += PAGE;
    }
    true
}
