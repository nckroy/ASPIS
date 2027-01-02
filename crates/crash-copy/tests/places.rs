// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Eschatology, the partition for copies, over 1,000 seeded lives of a node:
//! 200 crashes of 20 servers each, with resets and power cuts at any access to
//! the disk and the region. In one crash of four the disk can't be read when
//! the copy is made. Between the crashes the days go by, administrators change
//! for how many of them copies are kept, and old copies are erased, all with
//! cuts too. Nineteen lives of twenty have a partition with 16 places, and the
//! twentieth one with 64 and 100 servers. `KSCHED_RUNS_SCALE` times as many
//! nightly.
//!
//! The copies' heads and bodies are made here, without encryption: nothing in
//! the places looks inside, and the lives would take minutes.

mod common;

use std::collections::HashMap;

use aspis_crash_copy::eschatology::{DAYS, HEAD_AT, HEAD_LEN, Head, Seen, partition_len};
use aspis_crash_copy::places::{
    DISK_DAYS, Entry, Found, Places, Stored, erase, expire, store, waiting,
};
use aspis_crash_copy::types::{CrashHead, Date, EndKind, KeyKind, Method, SealedKey};
use aspis_crash_copy::{
    Eschatology, Failed, MAX_SEQUENCE, Medium, Name, OPENS_A_DISK, PAGE, PLACE_LEN, PLACES, Place,
    Room, page,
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

/// The places of the smaller partition.
const FEW: usize = 16;
/// A day in seconds.
const DAY: i64 = 86_400;
/// When the tests begin.
const NOW: i64 = 1_800_000_000;

/// The partition with [`FEW`] places that `disk` is.
fn few<M: Medium>(disk: &mut M) -> Eschatology<'_, M> {
    Eschatology::new(disk, partition_len(FEW as u64)).unwrap()
}

/// Where a place begins.
fn lies(place: usize) -> u64 {
    HEAD_LEN + place as u64 * PLACE_LEN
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
    assert!(at.is_multiple_of(PAGE as u64) && at < partition_len(PLACES as u64));
    if *page == [0; PAGE] {
        memory.pages.remove(&(at / PAGE as u64));
    } else {
        memory.pages.insert(at / PAGE as u64, Box::new(*page));
    }
}

/// A node: a disk, the region, and the access after which it stops.
struct Node {
    /// How many places its partition has.
    places: usize,
    disk: Disk,
    region: Memory,
    used: usize,
    stops: Option<usize>,
}

/// One of a node's two media.
struct Of<'n>(&'n mut Node, bool);

impl Node {
    fn new(places: usize) -> Self {
        Self {
            places,
            disk: Disk::default(),
            region: Memory::default(),
            used: 0,
            stops: None,
        }
    }

    /// Runs one job on the partition.
    fn on_disk<T>(&mut self, job: impl FnOnce(&mut Eschatology<'_, Of<'_>>) -> T) -> T {
        let length = partition_len(self.places as u64);
        job(&mut Eschatology::new(&mut Of(self, false), length).unwrap())
    }

    /// For every second try, the access after which the node stops: most often
    /// one of the first after every place's head was read.
    fn may_stop(&mut self, r: &mut Rng) {
        let most = self.places as u64 + if r.below(4) == 0 { 300 } else { 24 };
        self.stops = (r.below(2) == 0).then(|| self.used + r.below(most) as usize);
    }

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
        let length = partition_len(self.places as u64);
        let shared = std::cell::RefCell::new(self);
        store(
            &mut Place::first(&mut Shared(&shared, true)),
            &mut Eschatology::new(&mut Shared(&shared, false), length).unwrap(),
            room,
        )
    }

    fn places(&mut self, room: &mut Room) -> Places {
        assert!(self.stops.is_none());
        self.on_disk(|disk| Places::read(disk, room)).unwrap()
    }

    /// For how many days copies are kept, as far as the disk says.
    fn days(&mut self, room: &mut Room) -> Option<u32> {
        self.on_disk(|disk| disk.head(room)).unwrap().days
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
            // Zeros over zeros change nothing, whatever a cut leaves.
            let disk = &mut self.0.disk;
            if *page == [0; PAGE]
                && !disk.lasting.pages.contains_key(&(at / PAGE as u64))
                && disk.waiting.iter().all(|(other, _)| *other != at)
            {
                continue;
            }
            disk.waiting.push((at, *page));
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

/// A copy that a life made: what is read of it in the region, its head's page
/// and body, and in which crash it was made.
type Copy = (Entry, Vec<u8>, Vec<u8>, usize);

/// The copies that a life made, by the hash in the head's page.
type Made = HashMap<[u8; 32], Copy>;

/// The pages on a disk that were checked, by their hash: the hash that each had
/// in the region, and its number in the disk's order. To hash every page at
/// every cut would take most of the time.
type Checked = HashMap<[u8; 32], ([u8; 32], u64)>;

/// Takes the number in the disk's order out of a head's page, and makes the
/// hash right: the page as it was in the region.
fn unnumbered(page: &[u8]) -> (u64, Vec<u8>) {
    let hash = |page: &[u8]| sha3_256(&page[..PAGE - 32]);
    assert_eq!(page[PAGE - 32..], hash(page), "the page's hash");
    let order = u64::from_be_bytes(page[PAGE - 40..PAGE - 32].try_into().unwrap());
    let mut page = page.to_vec();
    page[PAGE - 40..PAGE - 32].fill(0);
    let new = hash(&page);
    page[PAGE - 32..].copy_from_slice(&new);
    (order, page)
}

/// What must be true of a disk at every moment that a start could find: each
/// head is one that was made, with its whole body behind it, and no server has
/// a third copy. The numbers in the disk's order rise with the copies' age.
/// Gives the copies.
///
/// It compares octets and asks nothing of the crate.
fn sound(node: &Node, made: &Made, checked: &mut Checked, what: &str) -> Vec<Entry> {
    let mut copies: Vec<Entry> = Vec::new();
    let mut orders = Vec::new();
    for at in 0..node.places {
        let base = lies(at);
        let page = node.disk.lasting.octets(base, PAGE);
        if page.iter().all(|octet| *octet == 0) {
            continue;
        }
        let hash: [u8; 32] = page[PAGE - 32..].try_into().unwrap();
        let (digest, order) = *checked.entry(hash).or_insert_with(|| {
            let (order, page) = unnumbered(&page);
            (page[PAGE - 32..].try_into().unwrap(), order)
        });
        let (entry, head, body, crash) = &made[&digest];
        orders.push((*crash, order));
        assert!(
            page[..PAGE - 40] == head[..PAGE - 40]
                && page[PAGE - 40..PAGE - 32] == order.to_be_bytes(),
            "{what}: the head in place {at}"
        );
        let there = node.disk.lasting.octets(base + PAGE as u64, body.len());
        assert!(there == *body, "{what}: the body in place {at}");
        copies.push(*entry);
    }
    orders.sort();
    assert!(orders.is_sorted_by(|a, b| a.1 < b.1), "{what}: {orders:?}");
    for entry in &copies {
        let own = copies.iter().filter(|e| e.server == entry.server).count();
        assert!(own <= 2, "{what}: {own} of {:?}", entry.server);
    }
    copies
}

/// Which copy goes for the next one of `server`, by the crashes that they were
/// made in: the older of the server's own two, and on a full disk the oldest
/// of those whose server has two, or else the oldest of all.
fn victim(before: &[Entry], made: &Made, server: &Name, places: usize) -> Option<Entry> {
    let of = |server: &Name| before.iter().filter(|e| e.server == *server).count();
    let oldest = |which: &dyn Fn(&Entry) -> bool| {
        let copies = before.iter().filter(|e| which(e));
        copies.min_by_key(|e| made[&e.head].3).copied()
    };
    if of(server) == 2 {
        oldest(&|e| e.server == *server)
    } else if before.len() < places {
        None
    } else {
        oldest(&|e| of(&e.server) == 2).or(oldest(&|_| true))
    }
}

/// Whether a copy is old enough to go. `first` has for each copy when old
/// copies were erased for the first time since it is on the disk.
///
/// Another server's goes by its own time and the days that were set, and the
/// storage server's after 30 days at the most, from the earlier of its own time
/// and that first time. A time in the future is none.
fn is_old(copy: &Entry, first: &HashMap<[u8; 32], i64>, now: i64, days: Option<u32>) -> bool {
    let own = copy.made.filter(|made| *made <= now);
    let (from, days) = if copy.server.as_str() == "storage" {
        let first = first.get(&copy.head).copied();
        (
            own.into_iter().chain(first).min(),
            days.unwrap_or(30).min(30),
        )
    } else {
        let Some(days) = days else { return false };
        (own, days)
    };
    from.is_some_and(|from| now - from >= i64::from(days) * DAY)
}

/// How many cuts there were, how many copies were found on the disk already,
/// after how many crashes the disk was full, and how many copies were erased
/// for their age.
type Counts = [u64; 4];

fn life(seed: u64, room: &mut Room) -> Counts {
    let mut r = Rng::new(seed);
    let [mut cuts, mut already, mut full, mut old] = [0; 4];
    let (places, servers) = match seed % 20 {
        19 => (PLACES, 100),
        _ => (FEW, 20),
    };
    // The date, what administrators set, and when each copy was first looked
    // at. A node in four is never told a number.
    let mut now = NOW;
    let mut days = None;
    let is_told = r.below(4) != 0;
    let mut first = HashMap::new();
    let mut made = Made::new();
    let mut checked = Checked::new();
    let mut before = Vec::new();
    let mut node = Node::new(places);
    for crash in 0..200 {
        let what = format!("seed {seed}, crash {crash}");
        // Some servers crash more often than others.
        let server = match r.below(servers).min(r.below(servers)) {
            0 => OPENS_A_DISK.into(),
            n => format!("server-{n}"),
        };
        let highest = before.iter().map(|e: &Entry| e.sequence).max();
        let sequence = if r.below(4) == 0 {
            // The disk isn't there, or its driver is what crashed.
            Places::NONE.next_sequence()
        } else {
            let sequence = node.places(room).next_sequence();
            assert_eq!(sequence, highest.unwrap_or(0) + 1, "{what}");
            sequence
        };
        let time = match r.below(8) {
            0 | 1 => None,
            2 => Some(now + r.below(60 * DAY as u64) as i64),
            _ => Some(now),
        };
        let (head, body) = made_up(&mut r, &server, sequence, time);
        node.region.set(PAGE as u64, &body);
        node.region.set(0, &head);
        let digest: [u8; 32] = head[PAGE - 32..].try_into().unwrap();
        let entry = Entry {
            sequence,
            order: 0,
            server: Name::new(&server).unwrap(),
            made: time,
            head: digest,
        };
        let goes = victim(&before, &made, &entry.server, places);
        made.insert(digest, (entry, head, body, crash));

        // One try in two is cut short somewhere, and there is another until
        // the copy is written.
        let mut tries = 0;
        // A power cut took the region before the disk had the copy.
        let mut lost = false;
        let stored = loop {
            tries += 1;
            assert!(tries < 100, "{what}");
            node.may_stop(&mut r);
            let done = node.store(room);
            node.stops = None;
            if let Ok(stored) = done {
                // Writes that nobody flushed: there are none.
                assert!(node.disk.waiting.is_empty(), "{what}");
                break stored;
            }
            if r.below(4) == 0 {
                // No cut: an access failed, and the next try finds what was
                // written before it, whether it lasts or not.
                continue;
            }
            cuts += 1;
            node.disk.cut(&mut r);
            let copies = sound(&node, &made, &mut checked, &what);
            // The copy is on the disk or in the region, whole.
            let on_disk = copies.contains(&entry);
            let there = waiting(&mut Place::first(&mut Of(&mut node, true)), room);
            let in_region = there.unwrap() == Some(entry);
            assert!(on_disk || in_region || lost, "{what}: the copy is lost");
            // No older copy is gone but the one that was to go.
            for entry in before.iter().filter(|e| !copies.contains(e)) {
                assert_eq!(Some(*entry), goes, "{what}: the wrong copy is lost");
            }
            if r.below(4) == 0 {
                // The power was gone, and RAM forgets.
                node.region = Memory::default();
                lost |= !on_disk;
            }
        };
        let copies = sound(&node, &made, &mut checked, &what);
        full += u64::from(copies.len() == places);
        already += u64::from(matches!(stored, Stored::Already(_)));
        // `Nothing` is for a region that a power cut emptied. If the disk had
        // the copy by then, it still has.
        assert_eq!(copies.contains(&entry), !lost, "{what}");
        let gone: Vec<Entry> = before
            .iter()
            .filter(|e| !copies.contains(e))
            .copied()
            .collect();
        // If the new copy was lost, the old one may be gone or not.
        assert!(
            gone == Vec::from_iter(goes) || lost && gone.is_empty(),
            "{what}: {gone:?}"
        );
        assert_eq!(node.region.page(), [0; PAGE], "{what}");
        before = copies;

        now += r.below(2 * DAY as u64) as i64;
        if is_told && r.below(8) == 0 {
            let new = [7, 20, 30, 100, 3_650][r.below(5) as usize];
            for tries in 0.. {
                assert!(tries < 100, "{what}");
                node.may_stop(&mut r);
                let done = node.on_disk(|disk| disk.keep_for(new, room));
                node.stops = None;
                if let Ok(taken) = done {
                    assert!(taken && node.disk.waiting.is_empty(), "{what}");
                    break;
                }
                if r.below(4) == 0 {
                    continue;
                }
                cuts += 1;
                node.disk.cut(&mut r);
                // The old number or the new one, or none if the cut came
                // between the two pages.
                let there = node.days(room);
                let may_be = [days, Some(new), None];
                assert!(may_be.contains(&there), "{what}: {there:?}");
            }
            days = Some(new);
            assert_eq!(sound(&node, &made, &mut checked, &what), before, "{what}");
        }
        if r.below(2) == 0 {
            for copy in &before {
                first.entry(copy.head).or_insert(now);
            }
            let (goes, stays): (Vec<_>, Vec<_>) = before
                .iter()
                .partition(|copy| is_old(copy, &first, now, days));
            old += goes.len() as u64;
            for tries in 0.. {
                // An erased place takes 130 accesses, and it is done for good.
                assert!(tries < 1_000, "{what}");
                node.may_stop(&mut r);
                let done = node.on_disk(|disk| expire(disk, now, room));
                node.stops = None;
                if done.is_ok() {
                    assert!(node.disk.waiting.is_empty(), "{what}");
                    break;
                }
                if r.below(4) == 0 {
                    continue;
                }
                cuts += 1;
                node.disk.cut(&mut r);
                let copies = sound(&node, &made, &mut checked, &what);
                for copy in &stays {
                    assert!(copies.contains(copy), "{what}: {copy:?} is gone");
                }
            }
            before = sound(&node, &made, &mut checked, &what);
            assert_eq!(before, stays, "{what}: what stays, {days:?} days");
        }
        assert_eq!(node.days(room), days, "{what}");
    }
    [cuts, already, full, old]
}

#[test]
fn lives_with_a_cut_at_any_moment() {
    // Four threads, as CI's machines have.
    let seen = std::thread::scope(|scope| {
        let threads = [0, 1, 2, 3].map(|first| {
            scope.spawn(move || {
                let mut room = room();
                let mut seen: Counts = [0; 4];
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
    println!("cuts, copies written twice, crashes with a full disk, old copies: {seen:?}");
    let [cuts, already, full, old] = seen.map(|n| n / lives());
    assert!(
        cuts > 20 && already > 1 && full > 20 && old > 20,
        "{seen:?}"
    );
}

/// A server that crashes twice in each of 20 boots, on an empty disk, has two
/// places in the end, and they are the last two copies.
#[test]
fn two_crashes_in_each_of_twenty_boots() {
    let mut room = room();
    let mut r = Rng::new(1);
    let mut node = Node::new(FEW);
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

/// Makes a copy of `server`, with the sequence number `sequence`, and stores
/// it. Gives its hash.
fn crash(node: &mut Node, r: &mut Rng, server: &str, sequence: u64, room: &mut Room) -> [u8; 32] {
    let (head, body) = made_up(r, server, sequence, None);
    node.region.set(PAGE as u64, &body);
    node.region.set(0, &head);
    assert!(matches!(node.store(room), Ok(Stored::At(_))));
    head[PAGE - 32..].try_into().unwrap()
}

/// The server whose crash takes the disk away crashes again and again: each
/// copy has the sequence number 1, and still the last two are what is left.
#[test]
fn copies_that_were_numbered_without_a_disk() {
    let mut room = room();
    let mut r = Rng::new(2);
    let mut node = Node::new(FEW);
    let mut made = Vec::new();
    for n in 0..10 {
        let places = if n < 2 {
            node.places(&mut room)
        } else {
            Places::NONE
        };
        let sequence = places.next_sequence();
        made.push(crash(&mut node, &mut r, "driver", sequence, &mut room));
        let places = node.places(&mut room);
        let last = &made[made.len().saturating_sub(2)..];
        assert_eq!(places.copies().count(), last.len());
        assert!(
            last.iter().all(|head| places.place_of(head).is_some()),
            "crash {n}"
        );
    }
}

/// Somebody wrote 16 heads once, with any numbers. The node's copies take
/// their places one after the other, and none that was just made goes for the
/// next one.
#[test]
fn forged_numbers_do_not_last() {
    let mut room = room();
    let mut r = Rng::new(3);
    let half = 1 << 63;
    let mut patterns: Vec<(Vec<u64>, bool)> = vec![
        (vec![u64::MAX; FEW], true),
        (vec![u64::MAX - 1; FEW], true),
        (vec![0; FEW], true),
        ((0..FEW as u64).map(|n| n << 60).collect(), true),
        ((0..FEW as u64).map(|n| u64::MAX - n).collect(), true),
        // Two numbers with the same gap behind each.
        ((0..FEW as u64).map(|n| n % 2 * half).collect(), false),
        ((0..FEW as u64).map(|n| n / 15 * half).collect(), false),
    ];
    for _ in 0..200 {
        let near = r.next();
        let any = |_| match r.below(3) {
            0 => r.next(),
            1 => near.wrapping_add(r.below(20)),
            _ => near.wrapping_add(half),
        };
        patterns.push(((0..FEW).map(any).collect(), false));
    }
    for (orders, all_go) in patterns {
        let mut node = Node::new(FEW);
        for (at, order) in orders.iter().enumerate() {
            let body = [7; 100];
            let mut page: [u8; PAGE] = head(&format!("forged-{at}"), MAX_SEQUENCE, None, &body)
                .try_into()
                .unwrap();
            page::set_order(&mut page, *order);
            put_copy(&mut node.disk.lasting, at, &page, &body);
        }
        let mut made: Vec<[u8; 32]> = Vec::new();
        for n in 0..3 * FEW {
            let sequence = node.places(&mut room).next_sequence();
            made.push(crash(
                &mut node,
                &mut r,
                &format!("server-{n}"),
                sequence,
                &mut room,
            ));
            let places = node.places(&mut room);
            // As a rule all of the last 16, and always the last two.
            let kept = if all_go { FEW } else { 2 };
            for head in made.iter().rev().take(kept) {
                assert!(places.place_of(head).is_some(), "{orders:?}, crash {n}");
            }
        }
        let places = node.places(&mut room);
        let forged = places.copies().filter(|(_, e)| !made.contains(&e.head));
        assert_eq!(forged.count(), 0, "{orders:?}");
    }
}

fn put_copy(disk: &mut Memory, at: usize, head: &[u8], body: &[u8]) {
    disk.set(lies(at), head);
    disk.set(lies(at) + PAGE as u64, body);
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
    let mut stored = |region: &mut Memory| {
        store(&mut Place::first(region), &mut few(&mut disk), &mut room).unwrap()
    };
    assert_eq!(stored(&mut region), Stored::At(1));
    assert_eq!(stored(&mut region), Stored::Nothing);
    region = again;
    assert_eq!(stored(&mut region), Stored::Already(1));
    assert_eq!(region.page(), [0; PAGE]);

    let entry = *Places::read(&mut few(&mut disk), &mut room)
        .unwrap()
        .copies()
        .nth(1)
        .unwrap()
        .1;
    // Behind the other copy, which has the number 0.
    assert_eq!((entry.sequence, entry.order), (7, 1));
    assert_eq!(entry.head, done.head);
    assert_eq!(entry.made, Some(1_800_000_000));
    let mut place = Memory::default();
    place.set(0, &disk.octets(lies(1), 200_000));
    let core = opened(&mut place, BOTH[1]);
    assert_eq!(core.len() as u64, done.core.size);
    // Behind the body's end the last page is zeros.
    let end = lies(1) + PAGE as u64 + core.len() as u64 + 3 * 16;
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
        let done = store(
            &mut Place::first(&mut region),
            &mut few(&mut disk),
            &mut room,
        );
        assert_eq!(done, Ok(Stored::Nothing), "{what}");
        assert!(disk.log.is_empty() && region.page() == [0; PAGE], "{what}");
    }
}

/// A copy of `server`, made at `time`, in the place `at`. Gives its hash.
fn put_made(disk: &mut Memory, at: usize, server: &str, time: Option<i64>) -> [u8; 32] {
    let body = [7; 9000];
    let head = head(server, 1, time, &body);
    put_copy(disk, at, &head, &body);
    head[PAGE - 32..].try_into().unwrap()
}

/// Erases what is old at `now`. Gives the places that still have a copy.
fn left(disk: &mut Memory, now: i64) -> Vec<usize> {
    let mut room = room();
    let mut few = few(disk);
    let before = Places::read(&mut few, &mut room).unwrap().copies().count();
    let erased = expire(&mut few, now, &mut room).unwrap();
    let places = Places::read(&mut few, &mut room).unwrap();
    let left: Vec<usize> = places.copies().map(|(at, _)| at).collect();
    assert_eq!(before - erased, left.len());
    left
}

fn keep_for(disk: &mut Memory, days: u32) {
    assert_eq!(few(disk).keep_for(days, &mut room()), Ok(true));
}

/// As many days as were set, on a trusted clock, and what stays.
#[test]
fn copies_are_erased_after_the_days_that_were_set() {
    for days in [7, 30, 3_650] {
        let kept = i64::from(days) * DAY;
        let times = [
            Some(NOW - kept - 1),
            Some(NOW - kept),
            Some(NOW - kept + 1),
            Some(NOW),
            None,
            Some(NOW + 1),
            Some(NOW + 100 * kept),
            Some(i64::MIN),
            Some(i64::MAX),
        ];
        let mut disk = Memory::default();
        for (at, time) in times.iter().enumerate() {
            put_made(&mut disk, at, &format!("s{at}"), *time);
            // Something older at the place's end.
            disk.set(lies(at + 1) - 5, &[9; 5]);
        }
        // Without a number nothing goes for its age, and nothing is written.
        assert_eq!(left(&mut disk, NOW), (0..9).collect::<Vec<_>>());
        assert!(disk.log.is_empty());
        keep_for(&mut disk, days);
        disk.log.clear();
        disk.flushes.clear();
        // An age that no i64 holds is none.
        assert_eq!(left(&mut disk, NOW), [2, 3, 4, 5, 6, 7, 8]);
        // All of the place is zeros, and the next begins as it did.
        let first = disk.octets(lies(0), 2 * PLACE_LEN as usize);
        assert!(first.iter().all(|o| *o == 0));
        assert_eq!(disk.octets(lies(3) - 5, 5), [9; 5]);
        // The heads went first, each with a flush behind it.
        assert_eq!((disk.log[0].0, disk.log[0].1.len()), (lies(0), PAGE));
        assert_eq!(disk.flushes[0], 1);
        assert_eq!(left(&mut disk, NOW).len(), 7);
        assert_eq!(left(&mut disk, NOW + 1), [3, 4, 5, 6, 7, 8]);
    }
}

/// A copy of the storage server opens the whole disk, so it goes after 30 days,
/// or sooner if fewer are set, whatever else is set and also if nothing is.
#[test]
fn a_copy_that_opens_the_disk_goes_after_thirty_days() {
    assert_eq!((DISK_DAYS, OPENS_A_DISK), (30, "storage"));
    for (days, kept) in [(None, 30), (Some(7), 7), (Some(30), 30), (Some(3_650), 30)] {
        let kept = kept * DAY;
        let mut disk = Memory::default();
        put_made(&mut disk, 0, OPENS_A_DISK, Some(NOW));
        put_made(&mut disk, 1, "storage2", Some(NOW));
        // Without a time, from the future, and from a time that no clock gave.
        let (later, before) = (NOW + 5 * DAY, [0, 1, 2, 3, 4, 5]);
        put_made(&mut disk, 2, OPENS_A_DISK, None);
        put_made(&mut disk, 3, OPENS_A_DISK, Some(NOW + 100 * DAY));
        put_made(&mut disk, 4, OPENS_A_DISK, Some(i64::MIN));
        // This one's time is soon past, and it counts from before that.
        put_made(&mut disk, 5, OPENS_A_DISK, Some(later + 2 * DAY));
        if let Some(days) = days {
            keep_for(&mut disk, days);
        }
        assert_eq!(left(&mut disk, later), before, "{days:?}");
        assert_eq!(left(&mut disk, NOW + kept - 1), before, "{days:?}");
        let other = match days {
            Some(days) if days <= 30 => vec![],
            _ => vec![1],
        };
        let with_others = |rest: &[usize]| [&other[..], rest].concat();
        assert_eq!(left(&mut disk, NOW + kept), with_others(&[2, 3, 4, 5]));
        let all = with_others(&[2, 3, 4, 5]);
        assert_eq!(left(&mut disk, later + kept - 1), all, "{days:?}");
        assert_eq!(left(&mut disk, later + kept), other, "{days:?}");
        assert_eq!(few(&mut disk).head(&mut room()).unwrap().days, days);
    }
}

/// A new copy in the same place doesn't inherit the date of the one before, and
/// a date that the clock hasn't reached counts from now.
#[test]
fn since_when_a_copy_is_known() {
    let mut disk = Memory::default();
    let mut room = room();
    let first = put_made(&mut disk, 3, OPENS_A_DISK, None);
    assert_eq!(left(&mut disk, NOW), [3]);
    let short = |hash: [u8; 32]| <[u8; 16]>::try_from(&hash[..16]).unwrap();
    let mut seen = |disk: &mut Memory| few(disk).head(&mut room).unwrap().seen;
    let is = |hash, first| {
        let mut seen = [None; PLACES];
        let copy = short(hash);
        seen[3] = Some(Seen { copy, first });
        seen
    };
    assert_eq!(seen(&mut disk), is(first, NOW));
    // The same again writes nothing.
    let writes = disk.log.len();
    assert_eq!(left(&mut disk, NOW + 29 * DAY), [3]);
    assert_eq!(disk.log.len(), writes);

    let second = put_made(&mut disk, 3, OPENS_A_DISK, Some(NOW + 1_000 * DAY));
    assert_eq!(left(&mut disk, NOW + 30 * DAY), [3]);
    assert_eq!(seen(&mut disk), is(second, NOW + 30 * DAY));
    // Somebody set the clock back.
    assert_eq!(left(&mut disk, NOW), [3]);
    assert_eq!(seen(&mut disk), is(second, NOW));
    assert_eq!(left(&mut disk, NOW + 30 * DAY - 1), [3]);
    assert!(left(&mut disk, NOW + 30 * DAY).is_empty());

    // The date of a copy that is gone goes with the next one's.
    put_made(&mut disk, 2, "another", None);
    assert_eq!(left(&mut disk, NOW), [2]);
    assert_eq!(seen(&mut disk), is(second, NOW));
    let third = put_made(&mut disk, 3, OPENS_A_DISK, None);
    assert_eq!(left(&mut disk, NOW + DAY), [2, 3]);
    assert_eq!(seen(&mut disk), is(third, NOW + DAY));
}

/// For how many days copies may be kept, and that no other number is taken.
#[test]
fn the_numbers_of_days() {
    let setting = aspis_tree::settings::KEEP_COPIES_DAYS;
    assert_eq!(DAYS, setting.bounds);
    let mut disk = Memory::default();
    let mut room = room();
    for days in [0, 6, 3_651, u32::MAX] {
        assert_eq!(few(&mut disk).keep_for(days, &mut room), Ok(false));
    }
    assert!(disk.log.is_empty());
    for (n, days) in [7, 3_650, 7].into_iter().enumerate() {
        disk.flushes.clear();
        keep_for(&mut disk, days);
        // The same again writes nothing, and only flushes.
        keep_for(&mut disk, days);
        let head = few(&mut disk).head(&mut room).unwrap();
        assert_eq!((head.number, head.days), (2 * n as u64 + 2, Some(days)));
        // Both pages, and each with a flush before it and behind it.
        let n = 2 * n;
        let lies: Vec<u64> = disk.log[n..].iter().map(|(at, _)| *at).collect();
        assert_eq!(lies, HEAD_AT);
        assert_eq!(disk.flushes, [n, n + 1, n + 2, n + 2]);
    }
}

/// A write of the head that ends at any access, with its page there, not there
/// or in parts, leaves the old number of days, the new one or none, until it is
/// told again. Then the next write is cut too, without a cut in between: one of
/// the two pages is still whole.
#[test]
fn a_cut_in_the_partitions_head() {
    let mut room = room();
    let days = |disk: &Memory, room: &mut Room| {
        let mut disk = disk.clone();
        disk.left = None;
        few(&mut disk).head(room).unwrap().days
    };
    for writes_before in 1..4 {
        let mut whole = Memory::default();
        for n in 0..writes_before {
            keep_for(&mut whole, 100 + n);
        }
        let old = Some(100 + writes_before - 1);
        whole.log.clear();
        // Two reads, a flush, and a write and a flush for each page.
        for stops in 0..=7 {
            let mut disk = whole.clone();
            disk.left = Some(stops);
            let done = few(&mut disk).keep_for(200, &mut room);
            assert_eq!(done.is_ok(), stops == 7);
            let now = match stops {
                0..4 => old,
                4 | 5 => None,
                _ => Some(200),
            };
            assert_eq!(days(&disk, &mut room), now, "{stops}");
            let mut again = disk.clone();
            again.left = None;
            keep_for(&mut again, 200);
            assert_eq!(days(&again, &mut room), Some(200), "{stops}");
            let Some((at, page)) = disk.log.first().cloned() else {
                continue;
            };
            for part in [0, 1, 20, 512, 2_048, 4_064, PAGE - 1] {
                let mut torn = whole.clone();
                torn.set(at, &page[..part]);
                let there = few(&mut torn).head(&mut room).unwrap();
                assert!(there.number != 0, "{part}");
                let mut octets = [0; PAGE];
                torn.get(at, &mut octets);
                let is_whole = Head::decode(&octets).is_some();
                assert_eq!(there.days, old.filter(|_| is_whole), "{part}");
                // It goes on from there.
                keep_for(&mut torn, 300);
                assert_eq!(days(&torn, &mut room), Some(300));
            }
        }
    }

    // The flush behind a write fails, and the disk has the page in its cache
    // alone. The next number makes it last before it touches the other page.
    let mut node = Node::new(FEW);
    let set = |node: &mut Node, days, stops: Option<usize>, room: &mut Room| {
        node.stops = stops.map(|stops| node.used + stops);
        let done = node.on_disk(|disk| disk.keep_for(days, room));
        node.stops = None;
        done
    };
    assert_eq!(set(&mut node, 100, None, &mut room), Ok(true));
    assert!(set(&mut node, 200, Some(4), &mut room).is_err());
    assert_eq!(node.disk.waiting.len(), 1);
    assert!(set(&mut node, 300, Some(4), &mut room).is_err());
    let [(at, _)] = node.disk.waiting[..] else {
        panic!("{}", node.disk.waiting.len());
    };
    node.disk.waiting.clear();
    node.disk.lasting.set(at, &[0xff; PAGE]);
    let head = node.on_disk(|disk| disk.head(&mut room)).unwrap();
    assert_eq!((head.number, head.days), (3, None));
}

/// More days were set, and then one of the two pages is damaged, erased or
/// written by a later version. The number that was replaced erases nothing.
#[test]
fn a_number_that_was_replaced_never_counts_again() {
    let old = [(0, 100), (1, 300)];
    let mut whole = Memory::default();
    keep_for(&mut whole, 30);
    for (at, days) in old {
        put_made(&mut whole, at, &format!("s{at}"), Some(NOW - days * DAY));
    }
    put_made(&mut whole, 2, OPENS_A_DISK, Some(NOW - 30 * DAY));
    keep_for(&mut whole, 365);
    assert_eq!(left(&mut whole.clone(), NOW), [0, 1]);
    for lies in HEAD_AT {
        let mut good = [0; PAGE];
        whole.get(lies, &mut good);
        let mut wrong = good;
        wrong[2_000] ^= 1;
        let mut later = good;
        later[11] += 1;
        let hash = sha3_256(&later[..PAGE - 32]);
        later[PAGE - 32..].copy_from_slice(&hash);
        for page in [wrong, later, [0; PAGE]] {
            let mut disk = whole.clone();
            disk.set(lies, &page);
            assert_eq!(few(&mut disk).head(&mut room()).unwrap().days, None);
            assert_eq!(left(&mut disk, NOW), [0, 1]);
            keep_for(&mut disk, 365);
            assert_eq!(left(&mut disk, NOW + 64 * DAY), [0, 1]);
            assert_eq!(left(&mut disk, NOW + 65 * DAY), [0]);
        }
    }
}

/// Whatever else is where the head lies, no number of days is known, and the
/// next write makes a head again.
#[test]
fn a_head_that_is_none() {
    let mut room = room();
    let good = {
        let mut disk = Memory::default();
        keep_for(&mut disk, 50);
        disk.page()
    };
    let hashed = |at: usize, octet: u8| {
        let mut page = good;
        page[at] = octet;
        let hash = sha3_256(&page[..PAGE - 32]);
        page[PAGE - 32..].copy_from_slice(&hash);
        page
    };
    let mut changed = good;
    changed[4_000] ^= 1;
    for (page, what) in [
        ([0; PAGE], "zeros"),
        ([0xff; PAGE], "ones"),
        (changed, "a wrong hash"),
        (hashed(0, b'E'), "another name"),
        (hashed(11, 2), "another format"),
        (hashed(15, 6), "too few days"),
        (hashed(14, 0xff), "too many"),
        (hashed(47, 1), "a date of no copy"),
        (hashed(1_560, 1), "something behind it"),
    ] {
        assert_eq!(Head::decode(&page), None, "{what}");
        let mut disk = Memory::default();
        disk.set(HEAD_AT[0], &page);
        disk.set(HEAD_AT[1], &page);
        assert_eq!(few(&mut disk).head(&mut room), Ok(Head::NONE), "{what}");
        // Another server's old copy stays, and a storage server's doesn't.
        put_made(&mut disk, 0, "another", Some(0));
        put_made(&mut disk, 1, OPENS_A_DISK, Some(0));
        assert_eq!(left(&mut disk, NOW), [0], "{what}");
        keep_for(&mut disk, 3_650);
        assert!(left(&mut disk, NOW).is_empty(), "{what}");
        // With one good page the rest of it counts, and not the days.
        disk.set(HEAD_AT[0], &page);
        disk.set(HEAD_AT[1], &good);
        let head = few(&mut disk).head(&mut room).unwrap();
        assert_eq!((head.number, head.days), (1, None), "{what}");
        keep_for(&mut disk, 50);
        let head = few(&mut disk).head(&mut room).unwrap();
        assert_eq!((head.number, head.days), (3, Some(50)), "{what}");
    }
    assert_eq!(Head::decode(&hashed(15, 0)).unwrap().days, None);
}

/// As many places as fit behind the head, and 64 at the most.
#[test]
fn how_many_places_a_partition_has() {
    let least = HEAD_LEN + PLACE_LEN;
    for (length, places) in [
        (0, None),
        (HEAD_LEN, None),
        (least - 1, None),
        (least, Some(1)),
        (partition_len(16) - 1, Some(15)),
        (partition_len(16), Some(16)),
        (partition_len(64) - 1, Some(63)),
        (partition_len(64), Some(64)),
        (partition_len(65), Some(64)),
        (u64::MAX, Some(64)),
    ] {
        let mut disk = Memory::default();
        let found = Eschatology::new(&mut disk, length).map(|disk| disk.places());
        assert_eq!(found, places, "{length}");
    }
    // The last place of the largest ends where the partition does, and there is
    // no other.
    let mut disk = Memory::default();
    let mut large = Eschatology::new(&mut disk, partition_len(64)).unwrap();
    let page = [0xaa; PAGE];
    assert!(large.place(64).is_none() && large.place(usize::MAX).is_none());
    let mut place = large.place(63).unwrap();
    assert_eq!(
        place.read(PLACE_LEN - PAGE as u64, &mut page.clone()),
        Ok(())
    );
    assert!(place.read(PLACE_LEN, &mut page.clone()).is_err());
    erase(&mut large.place(63).unwrap(), &mut room()).unwrap();
    let (first, last) = (disk.log.first().unwrap(), disk.log.last().unwrap());
    assert_eq!(first.0, lies(63));
    assert_eq!(last.0 + last.1.len() as u64, partition_len(64));
}

/// A copy whose head is damaged can be put right by hand, so it goes too, at
/// once. One of a later format stays, and so does a place without a head.
#[test]
fn copies_with_a_damaged_head_are_erased() {
    let mut room = room();
    let mut disk = Memory::default();
    let body = [7; 9000];
    let now = 1_800_000_000;
    let good = head("a", 1, Some(now), &body);
    let changed = |at: usize, by, right| {
        let mut page = good.clone();
        page[at] ^= by;
        if right {
            let hash = sha3_256(&page[..PAGE - 32]);
            page[PAGE - 32..].copy_from_slice(&hash);
        }
        page
    };
    let heads = [
        good.clone(),
        // One bit of the hash, one of the head, and a sequence number of 2^63
        // or more behind a right hash.
        changed(PAGE - 1, 1, false),
        changed(100, 8, false),
        changed(7, 0x80, true),
        // A later format.
        changed(5, 3, true),
        vec![0; PAGE],
    ];
    for (at, head) in heads.iter().enumerate() {
        put_copy(&mut disk, at, head, &body);
    }
    let places = Places::read(&mut few(&mut disk), &mut room).unwrap();
    assert_eq!(places.found()[1..4], [Found::Damaged; 3]);
    assert_eq!(expire(&mut few(&mut disk), now, &mut room), Ok(3));
    for (at, head) in heads.iter().enumerate() {
        let there = disk.octets(lies(at), PAGE + body.len());
        if (1..4).contains(&at) {
            assert!(there.iter().all(|o| *o == 0), "{at}");
        } else {
            assert!(there == [&head[..], &body].concat(), "{at}");
        }
    }
    assert_eq!(expire(&mut few(&mut disk), now, &mut room), Ok(0));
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
    disk.set(lies(3), &[1; PAGE]);
    let places = Places::read(&mut few(&mut disk), &mut room).unwrap();
    let kinds = places.found().iter().map(|found| match found {
        Found::Empty => 0,
        Found::Unknown => 1,
        Found::Copy(_) => 2,
        Found::Damaged => 3,
    });
    let kinds: Vec<u8> = kinds.collect();
    assert_eq!(kinds, [1, 3, 2, 3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    assert_eq!(places.next_sequence(), MAX_SEQUENCE);
    assert_eq!(places.choose(&Name::new("a").unwrap()), 1);

    // Three copies of one server: the next takes the oldest.
    for (at, order) in [(4, 6), (5, 4), (6, 5)] {
        let mut page: [u8; PAGE] = head("b", 1, None, &body).try_into().unwrap();
        page::set_order(&mut page, order);
        put_copy(&mut disk, at, &page, &body);
    }
    let places = Places::read(&mut few(&mut disk), &mut room).unwrap();
    assert_eq!(places.choose(&Name::new("b").unwrap()), 5);
}
