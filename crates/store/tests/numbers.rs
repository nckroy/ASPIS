// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! No number is given twice (ADR 0077, rule 10), whatever crashes,
//! restarts, copies and set-backs come between. A number that was given
//! twice shows in nothing else, so these tests look at every one, and in
//! two ways: where it is given, and on the disk with the key.

mod common;

use std::{
    cell::Cell,
    collections::{BTreeMap, BTreeSet},
    rc::Rc,
};

use aspis_store::{
    Block, BlockDevice, Error, Numbers, Source, Store,
    format::Volume,
    memory::MIN_FRAMES,
    mount::{Probe, format, mount, probe},
    numbers::Answer,
    testing::{
        Image, KEY, LOCK, Loss, Model, Op, Rng, Room, Seeded, Shape, SimDisk, Workload,
        ledger::{self, Entry},
        objects::device,
        restart, runs,
        scan::{self, Kind},
    },
};
use common::history::BLOCKS;

const VOLUME: Volume = Volume {
    uuid: common::UUID,
    blocks: BLOCKS,
};

/// Every number that was given in a run, with what it was used for.
#[derive(Default)]
struct Given(BTreeMap<[u8; 16], Entry>);

impl Given {
    /// Takes what was sealed since the last time. The disk must have the
    /// same numbers in the same order. A page that no node names, since a
    /// crash or an error came first, has none that shows.
    fn take(&mut self, disk: &SimDisk) -> BTreeMap<Kind, u64> {
        let sealed = ledger::take();
        let written = scan::writes(disk, &KEY, &VOLUME);
        // The last block may have been sealed and never written.
        let count = written.len();
        assert!(count == sealed.len() || count + 1 == sealed.len());
        let mut kinds = BTreeMap::new();
        for ((kind, found), entry) in written.iter().zip(&sealed) {
            assert!(*kind == Kind::Unknown || found == entry, "{kind:?}");
            *kinds.entry(*kind).or_insert(0) += 1;
        }
        for entry in sealed {
            let before = self.0.insert(entry.number, entry);
            assert_eq!(before, None, "a number was given twice");
        }
        kinds
    }
}

/// More blocks than any model here needs.
const PLENTY: u64 = 1 << 20;

/// A volume's objects with their sizes, for a workload to choose from.
fn objects<D: BlockDevice, S: Source>(store: &mut Store<'_, D, S>) -> Model {
    let mut model = Model::default();
    let mut last = None;
    while let Some((id, stat)) = store.next_object(last).unwrap() {
        let create = Op::Create(id, stat.manager, stat.size);
        model = model.expect(&create, PLENTY).0;
        last = Some(id);
    }
    model
}

/// 500 volumes, each with some lives of the store: with calls, and with a
/// format that is mounted at once. They end in a restart, in a power cut at
/// any point, in an error of the disk, or in a mount that fails. In between
/// the disk is copied, and both copies are used from then on, or it is set
/// back to an earlier state. Some lives take a new prefix every few blocks.
#[test]
fn no_number_is_given_twice() {
    let mut room = Room::new(BLOCKS, MIN_FRAMES);
    let mut kinds: BTreeMap<Kind, u64> = BTreeMap::new();
    let mut ends = [0_u64; 6];
    let (mut formats, mut prefixes) = (0, 0);
    for seed in 0..runs(500) {
        let mut rng = Rng::new(seed);
        let mut given = Given::default();
        let mut start = seed << 8;
        let mut next = |rng: &mut Rng| {
            start += 1;
            let each = [u32::MAX, 1 + rng.below(9) as u32][rng.below(2) as usize];
            Numbers::new(Seeded::renewing(start, each)).unwrap()
        };
        ledger::record();
        // The disks that are in use, and states to go back to.
        let mut disks = vec![SimDisk::new(BLOCKS)];
        let mut old: Vec<Image> = Vec::new();
        let shape = Shape {
            objects: 4,
            pages: 3,
            commits: 3,
        };
        let mut calls = Workload::new(seed, shape).with_sequences(9);
        for life in 0..5 {
            let which = rng.below(disks.len() as u64) as usize;
            let disk = &mut disks[which];
            let mut numbers = next(&mut rng);
            // At first, and after a power cut within the format.
            let work = room.work();
            if probe(disk, work) == Ok(Probe::Empty) {
                format(disk, work, common::UUID, &KEY, &LOCK, &mut numbers).unwrap();
                formats += 1;
            }
            let end = rng.below(6) as usize;
            ends[end] += 1;
            if end == 5 && life > 0 {
                // A mount that an error ends, within its checkpoint or
                // before.
                disk.fail_write(rng.below(5), true);
                assert!(mount(&mut *disk, room.memory(), &KEY, numbers).is_err());
            } else {
                let mounted = mount(&mut *disk, room.memory(), &KEY, numbers);
                let (mut store, _) = mounted.unwrap();
                if end == 4 {
                    device(&mut store).fail_write(rng.below(20), true);
                }
                let mut model = objects(&mut store);
                for _ in 0..12 {
                    let op = calls.next(&model);
                    let _ = op.call(&mut store);
                    model = model.expect(&op, PLENTY).0;
                }
            }
            for (kind, count) in given.take(disk) {
                *kinds.entry(kind).or_insert(0) += count;
            }
            ledger::record();
            let mut image = disk.image().clone();
            if end >= 3 {
                let point = rng.below(disk.events() as u64 + 1) as usize;
                image = disk.crash(point, Loss::Random(rng.draw()));
            }
            old.push(image.clone());
            match end {
                1 => disks.push(SimDisk::from_image(image.clone())),
                2 => image = old[rng.below(old.len() as u64) as usize].clone(),
                _ => {}
            }
            disks[which] = SimDisk::from_image(image);
        }
        let mut each: Vec<&[u8]> = given.0.keys().map(|n| &n[..12]).collect();
        each.dedup();
        prefixes += each.len();
    }
    ledger::take();
    for kind in [Kind::Root, Kind::Node, Kind::Log, Kind::Wiped, Kind::Page] {
        assert!(kinds.get(&kind).is_some_and(|n| *n > 500), "{kinds:?}");
    }
    assert!(ends.iter().all(|n| *n > 200), "{ends:?}");
    assert!(prefixes > 3000 && formats > 510, "{prefixes}, {formats}");
}

/// What an entropy service and its clients share in the tests of a copied
/// computer. A copy has one of its own.
struct Service {
    /// The state that a copy has too.
    rng: Rng,
    /// Noise of this machine alone, once the service has taken it.
    noise: Rc<Cell<Option<u64>>>,
    /// Whether a restore was signaled that no reseed has answered.
    signaled: Rc<Cell<bool>>,
    /// How many blocks each prefix is for.
    each: u32,
}

impl Source for Service {
    fn ask(&mut self, sealed: Option<u32>) -> Answer {
        let noise = self.noise.take();
        if let Some(noise) = noise {
            self.rng = Rng::new(self.rng.draw() ^ noise);
            self.signaled.set(false);
        }
        if self.signaled.get() {
            return Answer::Stop;
        }
        // A reseed changes the prefix at once.
        if noise.is_none() && sealed.is_some_and(|n| n < self.each) {
            return Answer::Keep;
        }
        let mut prefix = [0; 12];
        self.rng.fill(&mut prefix);
        Answer::New(prefix)
    }
}

/// What one of two computers did that were one while its store ran.
struct Copy {
    /// What it sealed before its entropy service reseeded, and after.
    before: Vec<Entry>,
    after: Vec<Entry>,
    /// How its last call ended.
    last: Result<(), Error>,
    /// Whether anything was written to its disk since the copy.
    wrote: bool,
}

/// Goes on with a store that was just mounted when the computer was copied:
/// the numbers go on where they were, and so does the entropy service. The
/// calls say `own`, which each copy has another of. The service takes noise
/// of its own before the call of number `reseed`.
fn copy(image: &Image, own: u8, signal: bool, reseed: Option<u32>) -> Copy {
    // This is another computer, for the guard too.
    restart(0);
    let mut room = Room::new(BLOCKS, MIN_FRAMES);
    let service = Service {
        rng: Rng::new(77),
        noise: Rc::default(),
        signaled: Rc::default(),
        each: 5,
    };
    let (noise, signaled) = (service.noise.clone(), service.signaled.clone());
    let numbers = Numbers::new(service).unwrap();
    let mut disk = SimDisk::from_image(image.clone());
    let (mut store, _) = mount(&mut disk, room.memory(), &KEY, numbers).unwrap();
    let mounted = device(&mut store).calls().1;
    signaled.set(signal);
    let mut before = Vec::new();
    let mut last = Ok(());
    ledger::record();
    for call in 0..20 {
        if reseed == Some(call) {
            before = ledger::take();
            ledger::record();
            noise.set(Some(own.into()));
        }
        last = store.set_genesis(&[own; 40], None);
    }
    let mut after = ledger::take();
    if reseed.is_none() {
        before = std::mem::take(&mut after);
    }
    Copy {
        before,
        after,
        last,
        wrote: disk.calls().1 != mounted,
    }
}

fn numbers_of(sealed: &[Entry]) -> BTreeSet<[u8; 16]> {
    sealed.iter().map(|e| e.number).collect()
}

/// A computer that is copied while it runs, and both go on. This is what
/// the store can't prevent, and how far it goes: if nobody signals it, both
/// give the same numbers, with other data, until each entropy service has
/// taken noise of its own. After that they have none in common. If it is
/// signaled, there is none in common at all.
#[test]
fn a_computer_that_was_copied() {
    let mut room = Room::new(BLOCKS, MIN_FRAMES);
    let image = common::history::empty(&mut room).image().clone();

    let [a, b] = [1, 2].map(|own| copy(&image, own, false, Some(10)));
    assert_eq!((a.last, b.last), (Ok(()), Ok(())));
    assert!(a.before.len() >= 20);
    assert_eq!(numbers_of(&a.before), numbers_of(&b.before));
    let leaks = a.before.iter().zip(&b.before);
    let leaks = leaks.filter(|(a, b)| a.address == b.address && a.tag != b.tag);
    assert!(leaks.count() > 10, "the test must see what it looks for");
    assert!(a.after.len() >= 20 && b.after.len() == a.after.len());
    assert!(numbers_of(&a.after).is_disjoint(&numbers_of(&b.after)));
    for (one, other) in [(&a, &b), (&b, &a)] {
        assert!(numbers_of(&one.after).is_disjoint(&numbers_of(&other.before)));
    }

    // A server that was told waits for the reseed, and then goes on.
    let [a, b] = [1, 2].map(|own| copy(&image, own, true, Some(0)));
    assert_eq!((a.last, b.last), (Ok(()), Ok(())));
    assert!(a.before.is_empty() && b.before.is_empty());
    assert!(a.after.len() >= 40 && b.after.len() == a.after.len());
    assert!(numbers_of(&a.after).is_disjoint(&numbers_of(&b.after)));

    // Without a reseed nothing is sealed and nothing is written, and the
    // volume stops. A reseed that comes later doesn't start it again.
    for reseed in [None, Some(5)] {
        let stopped = copy(&image, 1, true, reseed);
        assert!(stopped.before.is_empty() && stopped.after.is_empty());
        assert_eq!(stopped.last, Err(Error::Offline));
        assert!(!stopped.wrote);
    }
}

/// Each call that seals something says why it can't, once the source says
/// stop, and writes nothing. What was committed is there at the next mount.
#[test]
fn a_store_without_a_number_stops() {
    /// Gives one prefix, and stops when it is told.
    struct Told(Rc<Cell<bool>>);
    impl Source for Told {
        fn ask(&mut self, sealed: Option<u32>) -> Answer {
            match sealed {
                _ if self.0.get() => Answer::Stop,
                None => Answer::New([7; 12]),
                Some(_) => Answer::Keep,
            }
        }
    }
    let mut room = Room::new(BLOCKS, MIN_FRAMES);
    let id = common::object(9, [1; 5]);
    let other = common::object(10, [1; 5]);
    let page = Box::new(Block([5; 4096]));
    type Volume<'a, 'b> = Store<'a, &'b mut SimDisk, Told>;
    type Call = fn(&mut Volume<'_, '_>, &Block) -> Result<(), Error>;
    let calls: [Call; 7] = [
        |s, page| s.write_page(common::object(9, [1; 5]), 1, page),
        |s, _| s.commit(&[common::object(10, [1; 5])]),
        |s, _| s.checkpoint(),
        |s, _| s.reserve_block(&common::AUTHORITY, 1).map(|_| ()),
        |s, _| s.replace_seed(&[1; 64]),
        |s, _| s.set_genesis(b"x", None),
        |s, _| s.add_authority(&common::UUID),
    ];
    for call in calls {
        restart(0);
        let mut disk = common::history::empty(&mut room);
        let stop = Rc::new(Cell::new(false));
        let numbers = Numbers::new(Told(stop.clone())).unwrap();
        let (mut store, _) = mount(&mut disk, room.memory(), &KEY, numbers).unwrap();
        store.add_authority(&common::AUTHORITY).unwrap();
        store.create(id, 9, 8192).unwrap();
        store.write_page(id, 0, &page).unwrap();
        store.commit(&[id]).unwrap();
        store.create(other, 9, 1).unwrap();
        let events = device(&mut store).events();
        stop.set(true);
        ledger::record();
        assert_eq!(call(&mut store, &page), Err(Error::NoNumber));
        assert!(store.info().offline);
        stop.set(false);
        assert_eq!(call(&mut store, &page), Err(Error::Offline));
        // What is there can be read.
        let mut read = Box::new(Block::ZERO);
        assert_eq!(store.read_page(id, 0, &mut read), Ok(()));
        assert!(read.0 == page.0);
        assert!(ledger::take().is_empty());
        assert_eq!(disk.events(), events);

        let (mut store, _) = aspis_store::testing::mount(&mut disk, room.memory()).unwrap();
        assert_eq!(store.read_page(id, 0, &mut read), Ok(()));
        assert!(read.0 == page.0);
        assert_eq!(store.stat(other, 9), Err(Error::NoSuchObject));
    }
}

/// Numbers whose count is near its end. A source that gives a new prefix in
/// time is asked for one there, and nothing stops. One that has none to give
/// stops the volume after the number before the last, and the count never
/// begins again.
#[test]
fn the_count_near_its_end() {
    struct Same;
    impl Source for Same {
        fn ask(&mut self, _: Option<u32>) -> Answer {
            Answer::Keep
        }
    }
    let mut near = [9; 16];
    near[12..].copy_from_slice(&(u32::MAX - 30).to_be_bytes());
    let mut room = Room::new(BLOCKS, MIN_FRAMES);
    let id = common::object(9, [1; 5]);

    restart(0);
    let mut disk = common::history::empty(&mut room);
    ledger::record();
    let numbers = Numbers::at(Seeded::new(1), &near);
    let (mut store, _) = mount(&mut disk, room.memory(), &KEY, numbers).unwrap();
    for n in 0..20 {
        store.set_genesis(&[n; 9], None).unwrap();
    }
    let sealed = ledger::take();
    assert_eq!(numbers_of(&sealed).len(), sealed.len());
    let mut old = sealed.iter().filter(|e| e.number[..12] == near[..12]);
    assert_eq!(old.clone().count(), 30);
    assert_eq!(
        old.next_back().unwrap().number[12..],
        (u32::MAX - 1).to_be_bytes()
    );
    assert_eq!(sealed[30].number[12..], [0; 4]);

    restart(0);
    let mut disk = common::history::empty(&mut room);
    ledger::record();
    let numbers = Numbers::at(Same, &near);
    let (mut store, _) = mount(&mut disk, room.memory(), &KEY, numbers).unwrap();
    let mut wrote = 0;
    let stopped = loop {
        assert!(wrote < 40, "the count ends");
        match store.set_genesis(&[wrote; 9], None) {
            Ok(()) => wrote += 1,
            Err(e) => break e,
        }
    };
    assert_eq!((stopped, store.info().offline), (Error::NoNumber, true));
    assert_eq!(store.create(id, 9, 1), Err(Error::Offline));
    let sealed = ledger::take();
    assert_eq!((numbers_of(&sealed).len(), sealed.len()), (30, 30));
    let (store, _) = aspis_store::testing::mount(&mut disk, room.memory()).unwrap();
    let genesis = store.genesis();
    assert!(genesis == [wrote - 1; 9] || genesis == [wrote; 9]);
}
