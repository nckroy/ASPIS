// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The 16 places, over 1,000 seeded lives of a node: 200 crashes of 20
//! servers each, with resets and power cuts at any access to the disk and the
//! region. `KSCHED_RUNS_SCALE` times as many nightly.
//!
//! The copies' heads and bodies are made here, without encryption: nothing in
//! the places looks inside, and the lives would take minutes.

mod common;

use std::collections::HashMap;

use aspis_crash_copy::places::{
    Entry, Found, KEPT_S, Places, Stored, erase, expire, store, waiting,
};
use aspis_crash_copy::types::{CrashHead, Date, EndKind, KeyKind, Method, SealedKey};
use aspis_crash_copy::{
    Failed, MAX_SEQUENCE, Medium, Name, PAGE, PLACE_LEN, PLACES, Place, Room, page,
};
use aspis_crypto::hash::sha3_256;
use common::cores::Rng;
use common::{BOTH, Memory, copied, large, opened, room};
use idl_rt::view::{Array, Bytes, Seq, Str};

/// The number of seeded lives.
fn lives() -> u64 {
    let scale = std::env::var("KSCHED_RUNS_SCALE")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(1);
    1000 * scale
}

/// The most accesses of one life. A life that takes more doesn't end.
const MOST: usize = 1_000_000;

/// A made-up copy: its head's page and its body, of a page or two.
fn made_up(r: &mut Rng, server: &str, sequence: u64, time: Option<i64>) -> (Vec<u8>, Vec<u8>) {
    let core = 1 + r.below(2 * PAGE as u64 - 40) as usize;
    let body: Vec<u8> = std::iter::repeat_with(|| r.next().to_le_bytes())
        .flatten()
        .take(core + 16)
        .collect();
    (head(server, sequence, time, &body), body)
}

fn head(server: &str, sequence: u64, time: Option<i64>, body: &[u8]) -> Vec<u8> {
    let hash = sha3_256(body);
    let head = CrashHead {
        format: 1,
        method: Method::XWing,
        sequence,
        server: Str::Borrowed(server),
        run: 1,
        ended: EndKind::Fault,
        time: time.map(|seconds| Date { seconds, nanos: 0 }),
        core_length: body.len() as u32 - 16,
        body_length: body.len() as u32,
        pieces: 1,
        pages_left_out: 0,
        holes: 0,
        threads_left_out: 0,
        image: Array(Seq::Slice(&[1; 32])),
        program: Array(Seq::Slice(&[2; 32])),
        salt: Array(Seq::Slice(&[3; 16])),
        memory_kib: 1,
        passes: 1,
        keys: Seq::Slice(&[SealedKey {
            kind: KeyKind::Administrator,
            ciphertext: Array(Seq::Slice(&[4; 1120])),
            wrapped: Bytes::Borrowed(&[5; 48]),
        }]),
        body_hash: Array(Seq::Slice(&hash)),
    };
    let mut out = [0; PAGE];
    page::write(&head, &mut out).unwrap();
    out.to_vec()
}

/// A disk that forgets: a write lasts from the next flush on. A power cut
/// leaves any of the pages that were written since, each whole, and none of
/// the others.
#[derive(Default)]
struct Disk {
    lasting: Memory,
    /// Pages written since the last flush.
    waiting: Vec<(u64, [u8; PAGE])>,
}

impl Disk {
    fn cut(&mut self, r: &mut Rng) {
        for (at, page) in std::mem::take(&mut self.waiting) {
            if r.below(2) == 0 {
                put(&mut self.lasting, at, &page);
            }
        }
    }
}

/// Writes a page, and forgets one of zeros.
fn put(memory: &mut Memory, at: u64, page: &[u8; PAGE]) {
    assert!(at.is_multiple_of(PAGE as u64) && at < PLACES as u64 * PLACE_LEN);
    if *page == [0; PAGE] {
        memory.pages.remove(&(at / PAGE as u64));
    } else {
        memory.pages.insert(at / PAGE as u64, Box::new(*page));
    }
}

/// A node: a disk, the region, and the access after which it stops.
#[derive(Default)]
struct Node {
    disk: Disk,
    region: Memory,
    used: usize,
    stops: Option<usize>,
}

/// One of a node's two media.
struct Of<'n>(&'n mut Node, bool);

impl Node {
    fn step(&mut self) -> Result<(), Failed> {
        self.used += 1;
        assert!(self.used < MOST, "this life doesn't end");
        if self.stops.is_some_and(|stops| self.used > stops) {
            return Err(Failed);
        }
        Ok(())
    }

    /// [`store`] over this node's media.
    fn store(&mut self, room: &mut Room) -> Result<Stored, Failed> {
        let shared = std::cell::RefCell::new(self);
        store(
            &mut Place::first(&mut Shared(&shared, true)),
            &mut Shared(&shared, false),
            room,
        )
    }

    fn places(&mut self, room: &mut Room) -> Places {
        assert!(self.stops.is_none());
        Places::read(&mut Of(self, false), room).unwrap()
    }
}

/// The same behind a cell, since [`store`] uses both at once.
struct Shared<'c, 'n>(&'c std::cell::RefCell<&'n mut Node>, bool);

impl Medium for Shared<'_, '_> {
    fn read(&mut self, at: u64, to: &mut [u8]) -> Result<(), Failed> {
        Of(&mut self.0.borrow_mut(), self.1).read(at, to)
    }
    fn write(&mut self, at: u64, from: &[u8]) -> Result<(), Failed> {
        Of(&mut self.0.borrow_mut(), self.1).write(at, from)
    }
    fn flush(&mut self) -> Result<(), Failed> {
        Of(&mut self.0.borrow_mut(), self.1).flush()
    }
}

impl Medium for Of<'_> {
    fn read(&mut self, at: u64, to: &mut [u8]) -> Result<(), Failed> {
        self.0.step()?;
        if self.1 {
            self.0.region.get(at, to);
            return Ok(());
        }
        // Whole pages, and what waits to be written is read back.
        assert!(at.is_multiple_of(PAGE as u64) && to.len().is_multiple_of(PAGE));
        self.0.disk.lasting.get(at, to);
        for (written, page) in &self.0.disk.waiting {
            if (at..at + to.len() as u64).contains(written) {
                to[(written - at) as usize..][..PAGE].copy_from_slice(page);
            }
        }
        Ok(())
    }

    fn write(&mut self, at: u64, from: &[u8]) -> Result<(), Failed> {
        self.0.step()?;
        if self.1 {
            self.0.region.set(at, from);
            return Ok(());
        }
        assert!(at.is_multiple_of(PAGE as u64));
        let (pages, rest) = from.as_chunks::<PAGE>();
        assert!(rest.is_empty());
        for (n, page) in pages.iter().enumerate() {
            let at = at + (n * PAGE) as u64;
            self.0.disk.waiting.push((at, *page));
        }
        Ok(())
    }

    fn flush(&mut self) -> Result<(), Failed> {
        self.0.step()?;
        if !self.1 {
            for (at, page) in std::mem::take(&mut self.0.disk.waiting) {
                put(&mut self.0.disk.lasting, at, &page);
            }
        }
        Ok(())
    }
}

/// The copies that a life made, by the hash in the head's page.
type Made = HashMap<[u8; 32], (Entry, Vec<u8>, Vec<u8>)>;

/// What must be true of a disk at every moment that a start could find: each
/// head is one that was made, with its whole body behind it, and no server has
/// a third copy. Gives the copies.
///
/// It compares octets and asks nothing of the crate.
fn sound(node: &Node, made: &Made, what: &str) -> Vec<Entry> {
    let mut copies: Vec<Entry> = Vec::new();
    for at in 0..PLACES {
        let base = at as u64 * PLACE_LEN;
        let page = node.disk.lasting.octets(base, PAGE);
        if page.iter().all(|octet| *octet == 0) {
            continue;
        }
        let (entry, head, body) = &made[&page[PAGE - 32..]];
        assert!(page == *head, "{what}: the head in place {at}");
        let there = node.disk.lasting.octets(base + PAGE as u64, body.len());
        assert!(there == *body, "{what}: the body in place {at}");
        copies.push(*entry);
    }
    for entry in &copies {
        let own = copies.iter().filter(|e| e.server == entry.server).count();
        assert!(own <= 2, "{what}: {own} of {:?}", entry.server);
    }
    copies
}

/// How many cuts there were, how many copies were found on the disk already,
/// and after how many crashes the disk was full.
type Seen = [u64; 3];

fn life(seed: u64, room: &mut Room) -> Seen {
    let mut r = Rng::new(seed);
    let [mut cuts, mut already, mut full] = [0; 3];
    let mut made = Made::new();
    let mut before = Vec::new();
    let mut node = Node::default();
    for crash in 0..200 {
        let what = format!("seed {seed}, crash {crash}");
        // Some servers crash more often than others.
        let server = format!("server-{}", r.below(20).min(r.below(20)));
        let highest = before.iter().map(|e: &Entry| e.sequence).max();
        let sequence = node.places(room).next_sequence();
        assert_eq!(sequence, highest.unwrap_or(0) + 1, "{what}");
        let (head, body) = made_up(&mut r, &server, sequence, None);
        node.region.set(PAGE as u64, &body);
        node.region.set(0, &head);
        let digest: [u8; 32] = head[PAGE - 32..].try_into().unwrap();
        let entry = Entry {
            sequence,
            server: Name::new(&server).unwrap(),
            made: None,
            head: digest,
        };
        made.insert(digest, (entry, head, body));

        // One try in two is cut short somewhere, and there is another until
        // the copy is written.
        let mut tries = 0;
        // A power cut took the region before the disk had the copy.
        let mut lost = false;
        let stored = loop {
            tries += 1;
            assert!(tries < 100, "{what}");
            node.stops = (r.below(2) == 0).then(|| node.used + r.below(40) as usize);
            let done = node.store(room);
            node.stops = None;
            if let Ok(stored) = done {
                // Writes that nobody flushed: there are none.
                assert!(node.disk.waiting.is_empty(), "{what}");
                break stored;
            }
            cuts += 1;
            node.disk.cut(&mut r);
            let copies = sound(&node, &made, &what);
            // The copy is on the disk or in the region, whole.
            let on_disk = copies.contains(&entry);
            let there = waiting(&mut Place::first(&mut Of(&mut node, true)), room);
            let in_region = there.unwrap() == Some(entry);
            assert!(on_disk || in_region || lost, "{what}: the copy is lost");
            // One older copy at most is gone.
            let gone = before.iter().filter(|e| !copies.contains(e)).count();
            assert!(gone <= 1, "{what}: {gone} copies lost");
            if r.below(4) == 0 {
                // The power was gone, and RAM forgets.
                node.region = Memory::default();
                lost |= !on_disk;
            }
        };
        let copies = sound(&node, &made, &what);
        full += u64::from(copies.len() == PLACES);
        already += u64::from(matches!(stored, Stored::Already(_)));
        // `Nothing` is for a region that a power cut emptied. If the disk had
        // the copy by then, it still has.
        assert_eq!(copies.contains(&entry), !lost, "{what}");
        assert_eq!(node.region.page(), [0; PAGE], "{what}");
        before = copies;
    }
    [cuts, already, full]
}

#[test]
fn lives_with_a_cut_at_any_moment() {
    // Four threads, as CI's machines have.
    let seen = std::thread::scope(|scope| {
        let threads = [0, 1, 2, 3].map(|first| {
            scope.spawn(move || {
                let mut room = room();
                let mut seen: Seen = [0; 3];
                for seed in (first..lives()).step_by(4) {
                    let new = life(seed, &mut room);
                    seen = core::array::from_fn(|i| seen[i] + new[i]);
                }
                seen
            })
        });
        let all = threads.map(|thread| thread.join().unwrap());
        all.into_iter()
            .reduce(|a, b| core::array::from_fn(|i| a[i] + b[i]))
            .unwrap()
    });
    println!("cuts, copies written twice, crashes with a full disk: {seen:?}");
    let [cuts, already, full] = seen.map(|n| n / lives());
    assert!(cuts > 20 && already > 1 && full > 50, "{seen:?}");
}

/// A server that crashes twice in each of 20 boots, on an empty disk, has two
/// places in the end, and they are the last two copies.
#[test]
fn two_crashes_in_each_of_twenty_boots() {
    let mut room = room();
    let mut r = Rng::new(1);
    let mut node = Node::default();
    for n in 1..=40 {
        let sequence = node.places(&mut room).next_sequence();
        assert_eq!(sequence, n);
        let (head, body) = made_up(&mut r, "one", sequence, None);
        node.region.set(PAGE as u64, &body);
        node.region.set(0, &head);
        // The first two take a place each, and then they take turns.
        assert_eq!(node.store(&mut room), Ok(Stored::At((n as usize - 1) % 2)));
    }
    let places = node.places(&mut room);
    let mut left: Vec<_> = places.copies().map(|(_, e)| e.sequence).collect();
    left.sort();
    assert_eq!(left, [39, 40]);
}

fn put_copy(disk: &mut Memory, at: usize, head: &[u8], body: &[u8]) {
    disk.set(at as u64 * PLACE_LEN, head);
    disk.set(at as u64 * PLACE_LEN + PAGE as u64, body);
}

/// The whole way: a real copy goes from the region to the disk and opens there.
/// Written twice, the second is dropped.
#[test]
fn a_real_copy() {
    let mut room = room();
    let (mut region, done) = copied(&mut large(), &BOTH);
    let again = region.clone();
    let mut disk = Memory::default();
    put_copy(&mut disk, 0, &head("another", 1, None, &[1; 99]), &[1; 99]);
    let mut stored =
        |region: &mut Memory| store(&mut Place::first(region), &mut disk, &mut room).unwrap();
    assert_eq!(stored(&mut region), Stored::At(1));
    assert_eq!(stored(&mut region), Stored::Nothing);
    region = again;
    assert_eq!(stored(&mut region), Stored::Already(1));
    assert_eq!(region.page(), [0; PAGE]);

    let entry = *Places::read(&mut disk, &mut room)
        .unwrap()
        .copies()
        .nth(1)
        .unwrap()
        .1;
    assert_eq!((entry.sequence, entry.head), (7, done.head));
    assert_eq!(entry.made, Some(1_800_000_000));
    let mut place = Memory::default();
    place.set(0, &disk.octets(PLACE_LEN, 200_000));
    let core = opened(&mut place, BOTH[1]);
    assert_eq!(core.len() as u64, done.core.size);
    // Behind the body's end the last page is zeros.
    let end = PLACE_LEN + PAGE as u64 + core.len() as u64 + 3 * 16;
    assert!(disk.octets(end, PAGE).iter().all(|o| *o == 0));
}

/// A region whose copy isn't whole is free, and nothing of it is stored.
#[test]
fn a_damaged_region() {
    let mut room = room();
    let (whole, _) = copied(&mut large(), &BOTH);
    for (at, what) in [(100, "the head"), (5000, "the body"), (150_000, "its end")] {
        let mut region = whole.clone();
        let mut octet = region.octets(at, 1);
        octet[0] ^= 1;
        region.set(at, &octet);
        let mut disk = Memory::default();
        assert_eq!(waiting(&mut Place::first(&mut region), &mut room), Ok(None));
        let done = store(&mut Place::first(&mut region), &mut disk, &mut room);
        assert_eq!(done, Ok(Stored::Nothing), "{what}");
        assert!(disk.log.is_empty() && region.page() == [0; PAGE], "{what}");
    }
}

/// 30 days on a trusted clock, and what stays.
#[test]
fn copies_of_thirty_days_ago_are_erased() {
    assert_eq!(KEPT_S, 2_592_000);
    let now = 1_800_000_000;
    let times = [
        Some(now - KEPT_S - 1),
        Some(now - KEPT_S),
        Some(now - KEPT_S + 1),
        Some(now),
        None,
        Some(now + 1),
        Some(now + 100 * KEPT_S),
        Some(i64::MIN),
        Some(i64::MAX),
    ];
    let mut disk = Memory::default();
    let mut room = room();
    let body = [7; 9000];
    for (at, time) in times.iter().enumerate() {
        put_copy(
            &mut disk,
            at,
            &head(&format!("s{at}"), 1, *time, &body),
            &body,
        );
        // Something older at the place's end.
        disk.set((at as u64 + 1) * PLACE_LEN - 5, &[9; 5]);
    }
    assert_eq!(expire(&mut disk, now, &mut room), Ok(2));
    let left: Vec<usize> = Places::read(&mut disk, &mut room)
        .unwrap()
        .copies()
        .map(|(at, _)| at)
        .collect();
    // An age that no i64 holds is none.
    assert_eq!(left, [2, 3, 4, 5, 6, 7, 8]);
    // All of the place is zeros, and the next begins as it did.
    let first = disk.octets(0, 2 * PLACE_LEN as usize);
    assert!(first.iter().all(|o| *o == 0));
    assert_eq!(disk.octets(3 * PLACE_LEN - 5, 5), [9; 5]);
    // The heads went first, each with a flush behind it.
    assert_eq!((disk.log[0].0, disk.log[0].1.len()), (0, PAGE));
    assert_eq!(disk.flushes[0], 1);
    assert_eq!(expire(&mut disk, now, &mut room), Ok(0));
    assert_eq!(expire(&mut disk, now + 1, &mut room), Ok(1));
    assert!(erase(&mut disk, PLACES, &mut room).is_err());
}

/// What somebody else wrote: heads of a later version stay for as long as there
/// is another place, a number of 2^63 is no copy, and the highest number there
/// is doesn't end the copies.
#[test]
fn what_somebody_else_wrote() {
    let mut room = room();
    let mut disk = Memory::default();
    let body = [7; 100];
    let hashed = |mut page: Vec<u8>, at: usize, octet| {
        page[at] = octet;
        let hash = sha3_256(&page[..PAGE - 32]);
        page[PAGE - 32..].copy_from_slice(&hash);
        page
    };
    put_copy(
        &mut disk,
        0,
        &hashed(head("a", 1, None, &body), 5, 2),
        &body,
    );
    put_copy(
        &mut disk,
        1,
        &hashed(head("a", 1, None, &body), 7, 0x80),
        &body,
    );
    put_copy(&mut disk, 2, &head("a", MAX_SEQUENCE, None, &body), &body);
    disk.set(3 * PLACE_LEN, &[1; PAGE]);
    let places = Places::read(&mut disk, &mut room).unwrap();
    let kinds = places.found().map(|found| match found {
        Found::Empty => 0,
        Found::Unknown => 1,
        Found::Copy(_) => 2,
    });
    assert_eq!(kinds, [1, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    assert_eq!(places.next_sequence(), MAX_SEQUENCE);
    assert_eq!(places.choose(&Name::new("a").unwrap()), 1);

    // Three copies of one server: the next takes the oldest.
    for (at, sequence) in [(4, 6), (5, 4), (6, 5)] {
        put_copy(&mut disk, at, &head("b", sequence, None, &body), &body);
    }
    let places = Places::read(&mut disk, &mut room).unwrap();
    assert_eq!(places.choose(&Name::new("b").unwrap()), 5);
}
