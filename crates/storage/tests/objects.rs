// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Seeded clients of a whole server: they create, map, write, read, commit,
//! resize, close, delete and revert objects, read and write pages of closed
//! ones by calls, and search for what they have, with evictions and background
//! work in between, requests of the memory server in the middle of their
//! calls, writes that race with the server, disks that fail, and power cuts.
//! A reference holds what each object should be.
//!
//! What has to be true after each step is in `testing::whole` and
//! `testing::reference`: what a client reads is the reference's, no page
//! leaves the memory that isn't safe, and after a restart each object is as
//! it was last committed.

use std::{cell::Cell, rc::Rc};

use aspis_object_id::ObjectId;
use aspis_pager::clock::Phase;
use aspis_storage::{
    open::MOST_EACH,
    serve::{LARGEST, Refused, Server},
    testing::{
        Plain, Point, Reference, Whole,
        cache::{Call, Memory},
        reference::{ATTRIBUTES, Object, Version},
        whole::Around,
    },
};
use aspis_store::testing::{Loss, Rng, Room, runs, samples};

const PAGE: u64 = 4096;
const BLOCKS: u64 = 2048;
const STEPS: u64 = 1_000;
/// The objects that a seed uses, of two managers.
const OBJECTS: u64 = 12;

/// What a seed did, to see that it did something.
#[derive(Default, Debug)]
struct Done {
    reads: u64,
    writes: u64,
    commits: u64,
    cuts: u64,
    races: u64,
    evicted: u64,
    restarts: u64,
    stops: u64,
    offline: u64,
    no_space: u64,
    many_open: u64,
    reverts: u64,
    deletions: u64,
    grown: u64,
    shrunk: u64,
    /// Calls in which pages left the memory, and those in front of which the
    /// memory server's request stopped the volume.
    beside: u64,
    before: u64,
    /// Pages read and written by calls, calls about an open object, and parts
    /// of a search.
    fetched: u64,
    put: u64,
    was_open: u64,
    searched: u64,
}

struct Clients<'r, 'w, 'c, 'm> {
    rng: &'r mut Rng,
    w: &'w mut Whole<'c, 'm>,
    all: &'r mut Reference,
    done: &'r mut Done,
    spare: &'r mut Room,
    /// The volume takes no more changes.
    stopped: bool,
    /// Whether anything can fail in this run.
    faults: bool,
    /// Whether the memory server asks in the middle of calls.
    asks: bool,
    pinned: Vec<(Memory, u64)>,
    /// The objects of the call in which the volume stopped. What it says of
    /// them until it is mounted again, nobody knows.
    unknown: Vec<ObjectId>,
    /// Where each manager's search goes on.
    places: [Option<ObjectId>; 2],
}

fn id(n: u64) -> ObjectId {
    samples::object(n, [7; 5])
}

/// A write of a client's that happens while the server works.
struct Raced {
    of: ObjectId,
    at: u64,
    octets: Vec<u8>,
    landed: Rc<Cell<bool>>,
}

impl<'c, 'm> Clients<'_, '_, 'c, 'm> {
    fn pick(&mut self) -> (ObjectId, u32) {
        let id = id(1 + self.rng.below(OBJECTS));
        let other = self.rng.one_in(20);
        let of = self.all.objects.get(&id).map_or(0, |o| o.manager);
        let manager = if of == 0 || other {
            1 + self.rng.below(2) as u32
        } else {
            of
        };
        (id, manager)
    }

    /// An object that is open and has octets.
    fn pick_open(&mut self) -> Option<(ObjectId, Memory, u64)> {
        for _ in 0..8 {
            let (id, _) = self.pick();
            let size = self.all.objects.get(&id).and_then(|o| o.current.as_ref());
            if let (Some(m), Some(size)) = (self.w.memory(id), size.map(Version::size))
                && size > 0
            {
                return Some((id, m, size));
            }
        }
        None
    }

    fn octets(&mut self, most: u64) -> Vec<u8> {
        let mut octets = vec![0; 1 + self.rng.below(most) as usize];
        self.rng.fill(&mut octets);
        octets
    }

    fn size(&mut self) -> u64 {
        let pages = match self.rng.below(8) {
            0 => 0,
            1 => self.rng.below(150),
            _ => self.rng.below(7),
        };
        let odd = [0, 1, self.rng.below(PAGE)][self.rng.below(3) as usize];
        pages * PAGE + odd
    }

    /// Prepares a write that races with the next message.
    fn race(&mut self) -> Option<Raced> {
        if !self.rng.one_in(3) {
            return None;
        }
        let (of, memory, size) = self.pick_open()?;
        // Within one page, whose octets the client knows to be there.
        let page = self.rng.below(size.div_ceil(PAGE));
        let within = self.rng.below(PAGE.min(size - page * PAGE));
        let mut octets = self.octets(300);
        octets.truncate((PAGE - within) as usize);
        let points = [
            Point::Cleaned,
            Point::Copying,
            Point::Evicting,
            Point::Zeroed,
        ];
        let point = points[self.rng.below(4) as usize];
        let landed = Rc::new(Cell::new(false));
        let (is, what) = (landed.clone(), octets.clone());
        self.w.cache.race(point, move |c| {
            // A page that isn't there is asked for by a write of its own.
            if c.state(memory, page).is_some() {
                is.set(c.write(memory, page, within as usize, &what).is_ok());
            }
        });
        Some(Raced {
            of,
            at: page * PAGE + within,
            octets,
            landed,
        })
    }

    /// What the write did to the object, which was open and still is. Says
    /// whether it happened.
    fn raced(&mut self, r: &Option<Raced>) -> bool {
        self.w.cache.no_races();
        let Some(r) = r.as_ref().filter(|r| r.landed.get()) else {
            return false;
        };
        self.done.races += 1;
        let object = self.all.objects.get_mut(&r.of).unwrap();
        if let Some(v) = &mut object.current {
            v.write(r.at, &r.octets);
        }
        true
    }

    /// A call that hears the memory server, which asks at some of the looks
    /// in the runs that have that.
    fn call<R>(&mut self, f: impl FnOnce(&mut Server<'c, 'm, Plain>) -> R) -> R {
        if self.asks {
            let mut rng = Rng::new(self.rng.draw());
            self.w.asks.at_looks(move |a| {
                if rng.one_in(3) {
                    let phase = [Phase::Clean, Phase::Dirty][rng.below(2) as usize];
                    let within = [1, 100, 5_000][rng.below(3) as usize];
                    a.ask(1 + rng.below(80) as u32, phase, within);
                }
            });
        }
        let used = self.w.cache.used();
        let r = self.w.turn(f);
        self.w.asks.no_looks();
        let went = used.saturating_sub(self.w.cache.used());
        self.done.beside += u64::from(self.asks && went > 0);
        r
    }

    /// Whether the volume stopped, by what the server says of it. An answer
    /// of [`Refused::Failed`] needs a fault.
    fn failed(&mut self, what: &str) {
        assert!(self.faults, "{what} failed, and nothing was wrong");
        let takes = self.w.server.storage().unwrap().takes_changes();
        if !takes && !self.stopped {
            self.stopped = true;
            self.done.stops += 1;
        }
    }

    /// Compares the answer to a change with what the reference says. True:
    /// it took place.
    fn answer(
        &mut self,
        what: &str,
        is: Result<(), Refused>,
        should: Result<(), Refused>,
        id: ObjectId,
    ) -> bool {
        let should = match should {
            Ok(()) if self.stopped => Err(Refused::Offline),
            s => s,
        };
        if self.unknown.contains(&id) {
            assert!(self.stopped && is.is_err(), "{what} of {id}: {is:?}");
            return false;
        }
        match is {
            Err(Refused::Failed) => {
                self.failed(what);
                if self.stopped {
                    self.unknown.push(id);
                    // It may have been made in part. Nobody can use it.
                    self.all.objects.entry(id).or_default().current = None;
                }
                false
            }
            // An eviction before the call's own work stopped the volume, and
            // nothing of the call ran.
            Err(Refused::Offline) if self.asks && !self.stopped => {
                self.failed(what);
                assert!(self.stopped, "{what} of {id}: offline");
                self.done.before += 1;
                false
            }
            Err(Refused::NoSpace(_)) if should.is_ok() => {
                self.done.no_space += 1;
                false
            }
            // The kernel wouldn't make a page zero. Nothing changed.
            Err(Refused::System) if self.faults && what == "resize" => false,
            is => {
                assert_eq!(is, should, "{what} of {id}");
                self.done.offline += u64::from(is == Err(Refused::Offline));
                is.is_ok()
            }
        }
    }

    fn open_of(&self, manager: u32) -> usize {
        let all = self.all.objects.iter();
        let open = all.filter(|(id, o)| o.manager == manager && self.w.memory(**id).is_some());
        open.count()
    }

    fn create(&mut self) {
        let (id, manager) = self.pick();
        let (size, most) = (self.size(), self.size());
        let manager = if self.rng.one_in(2) { 1 } else { manager };
        let most = if self.rng.one_in(50) {
            LARGEST + 1
        } else {
            most
        };
        let there = self.all.objects.get(&id);
        let there = there.is_some_and(Object::is_there);
        let should = if most > LARGEST {
            Err(Refused::TooLarge)
        } else if self.stopped {
            Err(Refused::Offline)
        } else if self.open_of(manager) >= MOST_EACH {
            Err(Refused::TooManyOpen)
        } else if there {
            Err(Refused::Exists)
        } else {
            Ok(())
        };
        let is = self.w.turn(|s| s.create(id, manager, size, most));
        self.done.many_open += u64::from(is == Err(Refused::TooManyOpen));
        if self.answer("create", is.map(|_| ()), should, id) {
            self.all.objects.insert(
                id,
                Object {
                    manager,
                    committed: None,
                    current: Some(Version::zeros(size)),
                    deleted: false,
                },
            );
            let memory = self.w.memory(id).expect("it is open");
            let pages = size.max(most).div_ceil(PAGE).max(1);
            assert_eq!(self.w.cache.pages(memory), pages);
        } else if self.stopped {
            // The entry that a failure made has no manager yet.
            let o = self.all.objects.entry(id).or_default();
            o.manager = o.manager.max(1);
        }
    }

    fn open(&mut self) {
        let (id, manager) = self.pick();
        let size = self.all.current(id, manager).map(|v| v.size());
        let read_only = self.rng.one_in(3);
        let is_open = self.w.memory(id).is_some();
        // As much as it has room for, if it is open.
        let most = if is_open { 0 } else { self.size() };
        let full = !is_open && self.open_of(manager) >= MOST_EACH;
        let is = self.w.turn(|s| match read_only {
            true => s.open_read_only(id, manager),
            false => s.open(id, manager, most),
        });
        match (is, size) {
            (Ok(o), Some(size)) => {
                assert_eq!(o.size, size);
                assert!(read_only || !self.stopped, "a stopped volume opened {id}");
                let memory = self.w.memory(id).unwrap();
                assert!(!read_only || self.w.cache.has_read_only(memory));
            }
            (Err(Refused::NoSuchObject), None) => {}
            (Err(Refused::Offline), Some(_)) if self.stopped && !read_only => {}
            (Err(Refused::TooManyOpen), Some(_)) if full => self.done.many_open += 1,
            (Err(Refused::Failed), _) => self.failed("open"),
            _ if self.unknown.contains(&id) => {}
            other => panic!("open of {id}: {other:?}"),
        }
    }

    fn read(&mut self) {
        let Some((id, memory, size)) = self.pick_open() else {
            return;
        };
        let page = self.rng.below(size.div_ceil(PAGE));
        match self.w.read(memory, page) {
            Ok(octets) => {
                let v = self.all.objects.get_mut(&id).unwrap();
                let v = v.current.as_mut().unwrap();
                assert!(v.shows(page, &octets), "page {page} of {id}");
                self.done.reads += 1;
            }
            // Every frame is pinned, or unsaved.
            Err(None) => self.no_frame(),
            Err(Some(key)) => assert!(self.faults, "{key:?}"),
        }
    }

    /// Every frame is pinned, or holds what couldn't be written back.
    fn no_frame(&mut self) {
        self.look();
        assert!(self.stopped || !self.pinned.is_empty(), "no frame");
    }

    fn write(&mut self) {
        let Some((id, memory, size)) = self.pick_open() else {
            return;
        };
        let at = self.rng.below(size);
        let most = [64, 3 * PAGE][self.rng.below(2) as usize];
        let mut octets = self.octets(most);
        // Past the size, but within what the memory was made for. A page
        // there can't be had, unless one was left.
        let room = self.w.cache.pages(memory) * PAGE - at;
        octets.truncate(room as usize);
        let end = size.next_multiple_of(PAGE);
        if !self.rng.one_in(4) {
            octets.truncate((size - at) as usize);
        }
        // Page by page, since one may fail after others were written.
        let mut from = 0;
        while from < octets.len() {
            let place = at + from as u64;
            let count = ((PAGE - place % PAGE) as usize).min(octets.len() - from);
            let now = &octets[from..from + count];
            match self.w.write(memory, place, now) {
                Ok(()) => {
                    let o = self.all.objects.get_mut(&id).unwrap();
                    o.current.as_mut().unwrap().write(place, now);
                    self.done.writes += 1;
                }
                Err(None) => {
                    self.no_frame();
                    return;
                }
                Err(Some(key)) => {
                    assert!(self.faults || place >= end, "{key:?}");
                    return;
                }
            }
            from += count;
        }
    }

    fn resize(&mut self) {
        let (id, manager) = self.pick();
        let mut size = self.size();
        let old = self.all.current(id, manager).map(|v| v.size());
        if let Some(old) = old
            && self.rng.one_in(2)
        {
            // Near the old end.
            size = (old + self.rng.below(2 * PAGE)).saturating_sub(PAGE);
        }
        let size = if self.rng.one_in(50) {
            LARGEST + 1
        } else {
            size
        };
        let made_for = self.made_for(id);
        let should = match old {
            None => Err(Refused::NoSuchObject),
            Some(_) if size > LARGEST => Err(Refused::TooLarge),
            Some(_) => match made_for.filter(|&m| size > m) {
                Some(m) => Err(Refused::OverMaximum(m)),
                None => Ok(()),
            },
        };
        let race = self.race();
        self.w.grows = old.map(|old| (id, old));
        let is = self.call(|s| s.resize(id, manager, size));
        let raced = self.raced(&race);
        if self.answer("resize", is, should, id) {
            let v = self.all.current(id, manager).unwrap();
            v.resize(size);
            if let (Some(r), Some(old)) = (race.filter(|r| raced && r.of == id), old) {
                // What the client wrote past the end beside the call may
                // show now, or zeros.
                let inside = old.saturating_sub(r.at).min(r.octets.len() as u64);
                v.raced(r.at + inside, &r.octets[inside as usize..]);
            }
            self.done.grown += u64::from(old < Some(size));
            self.done.shrunk += u64::from(old > Some(size));
        }
    }

    fn made_for(&self, id: ObjectId) -> Option<u64> {
        let s = self.w.server.storage().unwrap();
        let row = s.table().find(&id)?;
        Some(s.table().get(row)?.0.maximum)
    }

    fn commit(&mut self) {
        let (first, manager) = self.pick();
        let mut set = vec![first];
        for _ in 0..self.rng.below(4) {
            let (id, _) = self.pick();
            if self.all.owns(id, manager) || self.rng.one_in(20) {
                set.push(id);
            }
        }
        let twice = (1..set.len()).any(|i| set[..i].contains(&set[i]));
        let should = if twice {
            Err(Refused::InvalidSet)
        } else if set.iter().all(|id| self.all.owns(*id, manager)) {
            Ok(())
        } else {
            Err(Refused::NoSuchObject)
        };
        let race = self.race();
        let before = self.all.clone();
        let is = self.call(|s| s.commit(&set, manager));
        if is == Err(Refused::Failed) {
            self.raced(&race);
            self.failed("commit");
            if self.stopped {
                self.all.commit_in_doubt(&set);
                self.unknown = set;
            }
            return;
        }
        let raced = self.raced(&race);
        let of = set.iter().find(|id| self.unknown.contains(id));
        if !self.answer("commit", is, should, *of.unwrap_or(&first)) {
            return;
        }
        self.done.commits += 1;
        self.all.commit(&set);
        if let Some(r) = race.filter(|r| raced && set.contains(&r.of)) {
            // The commit has the write, or some of it, or nothing.
            let mut v = before.objects[&r.of].current.clone();
            if let Some(v) = &mut v {
                v.raced(r.at, &r.octets);
            }
            self.all.objects.get_mut(&r.of).unwrap().committed = v;
        }
        if self.rng.one_in(6) {
            // The answer is true now, and not only once the server rests.
            let mut then = self.all.clone();
            let disk = self.w.disk.clone();
            Around::after_a_cut(&disk, self.spare, |s| then.check_mounted(s));
            self.done.cuts += 1;
        }
    }

    fn close(&mut self) {
        let (id, manager) = self.pick();
        let should = match self.all.current(id, manager) {
            Some(_) => Ok(()),
            None => Err(Refused::NoSuchObject),
        };
        let was_open = self.w.memory(id);
        let race = self.race();
        let before = self.all.clone();
        let is = self.call(|s| s.close(id, manager));
        let raced = self.raced(&race);
        match is {
            Ok(()) if was_open.is_none() => assert_eq!(should, Ok(())),
            Ok(()) => {
                assert!(should.is_ok() && !self.stopped);
                assert!(!self.w.cache.is_there(was_open.unwrap()));
                if let Some(r) = race.filter(|r| raced && r.of == id) {
                    // The client's own write came as its object went.
                    let mut v = before.objects[&id].current.clone().unwrap();
                    v.raced(r.at, &r.octets);
                    self.all.objects.get_mut(&id).unwrap().current = Some(v);
                }
            }
            _ if self.unknown.contains(&id) => {}
            // Its octets are in memory still, so nothing of it is lost.
            Err(Refused::Failed) => {
                self.failed("close");
                assert!(self.w.memory(id).is_some());
            }
            e => {
                let should = should.and(Err(Refused::Offline));
                assert_eq!(e, should, "close of {id}");
                assert!(should != Err(Refused::Offline) || self.stopped);
            }
        }
    }

    fn delete(&mut self) {
        let (id, manager) = self.pick();
        let should = match self.all.current(id, manager) {
            Some(_) => Ok(()),
            None => Err(Refused::NoSuchObject),
        };
        let is = self.call(|s| s.delete(id, manager));
        if self.answer("delete", is, should, id) {
            self.all.delete(id);
            assert_eq!(self.w.memory(id), None);
            self.done.deletions += 1;
        }
    }

    fn revert(&mut self) {
        let (id, manager) = self.pick();
        let should = match self.all.owns(id, manager) {
            true => Ok(()),
            false => Err(Refused::NoSuchObject),
        };
        let is = self.call(|s| s.revert(id, manager));
        if self.answer("revert", is, should, id) {
            self.all.revert(id);
            assert_eq!(self.w.memory(id), None);
            self.done.reverts += 1;
        }
    }

    fn attribute(&mut self) {
        let (id, manager) = self.pick();
        let attribute = self.rng.below(5) as u32 + ATTRIBUTES.start - 1;
        let there = self.all.current(id, manager).cloned();
        let right = ATTRIBUTES.contains(&attribute);
        let should = match &there {
            None => Err(Refused::NoSuchObject),
            Some(_) if self.stopped => Err(Refused::Offline),
            Some(_) if !right => Err(Refused::InvalidAttribute),
            Some(_) => Ok(()),
        };
        match self.rng.below(3) {
            0 => {
                let value = self.octets(512);
                let is = self.call(|s| s.set_attribute(id, manager, attribute, &value));
                if self.answer("set_attribute", is, should, id) {
                    let v = self.all.current(id, manager).unwrap();
                    v.attributes.insert(attribute, value);
                }
            }
            1 => {
                let has = there.is_some_and(|v| v.attributes.contains_key(&attribute));
                let should = should.and(if has {
                    Ok(())
                } else {
                    Err(Refused::NoSuchAttribute)
                });
                let is = self.call(|s| s.remove_attribute(id, manager, attribute));
                if self.answer("remove_attribute", is, should, id) {
                    let v = self.all.current(id, manager).unwrap();
                    v.attributes.remove(&attribute);
                }
            }
            _ => {
                let mut buffer = Box::new([0; 512]);
                let is = self.w.turn(|s| {
                    let value = s.attribute(id, manager, attribute, &mut buffer);
                    value.map(<[u8]>::to_vec)
                });
                let should = match &there {
                    None => Err(Refused::NoSuchObject),
                    Some(_) if !right => Err(Refused::InvalidAttribute),
                    Some(v) => match v.attributes.get(&attribute) {
                        Some(value) => Ok(value.clone()),
                        None => Err(Refused::NoSuchAttribute),
                    },
                };
                match is {
                    Err(Refused::Failed) => self.failed("attribute"),
                    _ if self.unknown.contains(&id) => {}
                    is => assert_eq!(is, should),
                }
            }
        }
    }

    /// A page of an object, or the one past its end, and what a call about it
    /// should say while the volume takes changes.
    fn pick_page(&mut self) -> (ObjectId, u32, u64, Result<(), Refused>) {
        let (mut id, mut manager) = self.pick();
        for _ in 0..4 {
            if self.w.memory(id).is_some() {
                (id, manager) = self.pick();
            }
        }
        let size = self.all.current(id, manager).map(|v| v.size());
        let pages = size.map_or(0, |s| s.div_ceil(PAGE));
        let page = self.rng.below(pages + 1);
        let should = match size {
            None => Err(Refused::NoSuchObject),
            Some(_) if self.w.memory(id).is_some() => Err(Refused::ObjectIsOpen),
            Some(_) if page == pages => Err(Refused::PastEnd),
            Some(_) => Ok(()),
        };
        self.done.was_open += u64::from(should == Err(Refused::ObjectIsOpen));
        (id, manager, page, should)
    }

    /// Reads a page by a call, which a volume that has stopped gives too.
    fn fetch(&mut self) {
        let (id, manager, page, should) = self.pick_page();
        let is = self.w.turn(|s| {
            let read = s.read_page(id, manager, page)?;
            Ok((read.data().to_vec(), read.size))
        });
        match is {
            Err(Refused::Failed) => self.failed("read_page"),
            _ if self.unknown.contains(&id) => {}
            Ok((data, size)) => {
                assert_eq!(should, Ok(()), "read_page of {id}");
                assert_ne!(data.last(), Some(&0), "zeros at the end");
                let v = self.all.current(id, manager).unwrap();
                assert_eq!(size, v.size());
                let mut octets = [0; PAGE as usize];
                octets[..data.len()].copy_from_slice(&data);
                assert!(v.shows(page, &octets), "page {page} of {id}");
                self.done.fetched += 1;
            }
            Err(e) => assert_eq!(Err(e), should, "read_page of {id}"),
        }
    }

    /// Writes a page by a call, all of it or its start.
    fn put(&mut self) {
        let (id, manager, page, should) = self.pick_page();
        let mut data = match self.rng.below(4) {
            0 => vec![],
            1 => vec![0; PAGE as usize],
            _ => vec![0; 1 + self.rng.below(PAGE) as usize],
        };
        self.rng.fill(&mut data);
        let is = self.call(|s| s.write_page(id, manager, page, &data));
        if self.answer("write_page", is, should, id) {
            data.resize(PAGE as usize, 0);
            let v = self.all.current(id, manager).unwrap();
            v.write(page * PAGE, &data);
            self.done.put += 1;
        }
    }

    /// A part of a manager's search: all that it owns between where the last
    /// part ended and where this one does.
    fn search(&mut self) {
        let manager = 1 + self.rng.below(2) as u32;
        let place = manager as usize - 1;
        let after = self.places[place].filter(|_| !self.rng.one_in(5));
        let found = match self.call(|s| s.objects(manager, after)) {
            Ok(found) => found,
            Err(e) => {
                assert_eq!(e, Refused::Failed);
                return self.failed("objects");
            }
        };
        let to = found.last();
        assert!(found.done || to > after, "it stands still");
        assert!(!found.missing, "no node is damaged here");
        let within = |id: &ObjectId| Some(*id) > after && (found.done || Some(*id) <= to);
        let known = |id: &ObjectId| !self.unknown.contains(id);
        let all = self.all.objects.keys().copied();
        let its = all.filter(|id| within(id) && known(id) && self.all.owns(*id, manager));
        let is = found.ids().iter().copied().filter(known);
        assert_eq!(is.collect::<Vec<_>>(), its.collect::<Vec<_>>());
        self.places[place] = to.filter(|_| !found.done);
        self.done.searched += 1;
    }

    fn reclaim(&mut self) {
        let phase = [Phase::Clean, Phase::Dirty][self.rng.below(2) as usize];
        let race = self.race();
        let pages = 1 + self.rng.below(100) as u32;
        let evicted = self.w.reclaim(pages, phase, 1_000);
        self.raced(&race);
        assert!(evicted <= pages);
        assert!(evicted == 0 || !self.stopped, "a stopped volume evicted");
        self.done.evicted += u64::from(evicted);
        self.look();
    }

    /// Whether a page that was evicted, or background work, stopped the
    /// volume.
    fn look(&mut self) {
        if !self.w.server.storage().unwrap().takes_changes() {
            self.failed("background work");
        }
    }

    fn pin(&mut self) {
        if self.pinned.len() > 2 || self.rng.one_in(2) {
            for (memory, page) in self.pinned.drain(..) {
                self.w.cache.pin(memory, page, false);
            }
        } else if let Some((_, memory, size)) = self.pick_open() {
            let page = self.rng.below(size.div_ceil(PAGE));
            if self.w.cache.pin(memory, page, true) {
                self.pinned.push((memory, page));
            }
        }
    }

    fn fault(&mut self) {
        let (after, lasts) = (self.rng.below(30), self.rng.one_in(2));
        match self.rng.below(5) {
            0 => self.w.disk.fault(|d| d.fail_read(after, lasts)),
            1 => self.w.disk.fault(|d| d.fail_write(after, lasts)),
            2 => self.w.disk.fault(|d| d.fail_flush(after, lasts)),
            3 => {
                let calls = [Call::Clean, Call::Look, Call::Copy, Call::Zero];
                let call = calls[self.rng.below(4) as usize];
                self.w.cache.refuse(call, after / 8);
            }
            _ => self.w.disk.mend(),
        }
    }

    /// A step. False: the run ends.
    fn step(&mut self) -> bool {
        self.look();
        match self.rng.below(100) {
            0..20 => self.write(),
            20..38 => self.read(),
            38..48 => self.commit(),
            48..55 => self.create(),
            55..63 => self.open(),
            63..71 => self.resize(),
            71..74 => self.close(),
            74..77 => self.delete(),
            77..80 => self.revert(),
            80..84 => self.attribute(),
            84..86 => self.fetch(),
            86..88 => self.put(),
            88..92 => self.reclaim(),
            92 => self.pin(),
            93..97 => {
                use aspis_storage::start::Process;
                let ms = self.rng.below(7_000);
                self.w.outside.sleep_ms(ms);
                self.w.idle();
                self.look();
            }
            97 if self.faults => self.fault(),
            98 => return !self.rng.one_in(3),
            _ => self.search(),
        }
        // A volume that has stopped is told once, and then mounted again.
        if self.stopped && self.rng.one_in(20) {
            self.w.idle();
            assert_eq!(self.w.reports, 1);
            return false;
        }
        true
    }
}

fn seed(seed: u64, done: &mut Done) {
    let mut rng = Rng::new(seed);
    aspis_store::testing::restart(seed << 20);
    let frames = [8, 40, 300][rng.below(3) as usize];
    let mut around = Around::new(seed, BLOCKS, frames);
    around.disk.takes(rng.below(20));
    let mut all = Reference::default();
    let mut spare = Room::new(BLOCKS, 48);
    let faulty = rng.one_in(3);
    if rng.one_in(3) {
        // An object that nobody uses leaves little space for the others.
        let (filler, rest) = (id(OBJECTS + 1), 100 + rng.below(200));
        all.others.push(filler);
        around.run(|w| {
            let free = w.server.storage().unwrap().store().info().available;
            let made = w.turn(|s| s.create(filler, 3, (free - rest) * PAGE, 0));
            made.unwrap();
            w.turn(|s| s.commit(&[filler], 3)).unwrap();
        });
    }
    // 200 of the 500 seeds.
    let asks = seed % 5 < 2;
    let mut steps = 0;
    while steps < STEPS {
        around.run(|w| {
            all.check_mounted(w.server.storage().unwrap().store());
            let mut c = Clients {
                rng: &mut rng,
                w,
                all: &mut all,
                done,
                spare: &mut spare,
                stopped: false,
                faults: faulty,
                asks,
                pinned: Vec::new(),
                unknown: Vec::new(),
                places: [None; 2],
            };
            while steps < STEPS {
                steps += 1;
                if !c.step() {
                    break;
                }
            }
            if !c.stopped {
                assert_eq!(c.w.reports, 0);
            }
        });
        done.restarts += 1;
        around.disk.mend();
        let loss = match rng.below(4) {
            0 => Loss::All,
            1 => Loss::None,
            2 => Loss::AllButLast,
            _ => Loss::Random(rng.draw()),
        };
        let image = around.disk.sim(|d| d.crash(d.events(), loss));
        around.disk.put(image);
    }
    around.run(|w| all.check_mounted(w.server.storage().unwrap().store()));
}

#[test]
fn every_object_is_what_its_clients_made_it() {
    let mut done = Done::default();
    for s in 0..runs(500) {
        // The seed shows with the panic.
        println!("seed {s}");
        seed(s, &mut done);
    }
    println!("{done:?}");
    for (what, n) in [
        ("reads", done.reads),
        ("writes", done.writes),
        ("commits", done.commits),
        ("cuts", done.cuts),
        ("races", done.races),
        ("evicted", done.evicted),
        ("stops", done.stops),
        ("offline", done.offline),
        ("no_space", done.no_space),
        ("reverts", done.reverts),
        ("deletions", done.deletions),
        ("grown", done.grown),
        ("shrunk", done.shrunk),
        ("beside", done.beside),
        ("fetched", done.fetched),
        ("put", done.put),
        ("was_open", done.was_open),
        ("searched", done.searched),
    ] {
        assert!(n > 100, "only {n} {what}");
    }
    assert!(done.before > 0, "no request stopped a volume before a call");
}
