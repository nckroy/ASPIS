// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The log service, one round at a time.
//!
//! A round looks at each ring and the kernel's, and makes at most one commit.
//! Nobody wakes it, so no server can keep it busy.
//!
//! **Nothing counts as stored before the storage said so.** If a commit fails
//! or no answer comes, its pages go again with the next one. The writers'
//! pages, the queue of crash records and the flags stay as they were.
//!
//! **What a commit has goes in an order,** so that a crash between two commits
//! leaves nothing that can't be understood: the boots and the names first,
//! then crash and boot records, then lines, those with warnings first, and
//! then what is erased. At most eight pages, of every kind together. The first
//! page of a new stretch goes before all lines.

mod commit;
mod formers;
mod stop;
mod stretches;
mod sweep;

use core::fmt::Write as _;

pub use stretches::Room;
use stretches::{Grow, Stale};

use aspis_interfaces::aspis::log::v1::consts;
use aspis_interfaces::aspis::log::v1::types::{Call, Written};
use aspis_log::events::Event;
use aspis_log::text::Text;
use aspis_log::{Clean, Level, Reader, counters, front, ring};
use aspis_object_id::{ObjectId, Uuid, well_known};
use idl_rt::view::{Str, Unknown};

use crate::boots::{Anchor, Boot, Boots};
use crate::crash::{self, Kind, Slot};
use crate::ends::Found;
use crate::form::{BIG, FORM_PAGE, Half, KERNEL, Key, Layout, NAMES_PAGE, PAGE, PLACES, Page};
use crate::form::{RECORD_PAGES, RECORDS, ROOT, Rows, STRETCH_DAYS, Stretches, WRITERS, check};
use crate::limits;
use crate::names::{MARK_WORDS, NAME, Names, Short};
use crate::view::{self, Index, Pages, UNREADABLE};
use crate::who::{Early, Who};
use crate::world::{Entry, Failed, From, KernelLine, Node, REMEMBERED, Said, Storage};
use crate::writer::{Kept, Line, Place, Writer};

/// The entries that it looks at: the root server and the manifest's.
pub const ENTRIES: usize = 1 + PLACES;
/// The longest record of a server's ring, and of the kernel's and the
/// counters.
const LONG: usize = BESIDE_TEXT + consts::MAX_TEXT as usize;
/// The octets of a record without a call beside its text.
const BESIDE_TEXT: usize = 8 + 1 + 2 + 4 + 4;
/// The longest text of a server's in the kernel's ring, in octets.
const USER_TEXT: usize = 512;
const RECORD: usize = BESIDE_TEXT + USER_TEXT;
const _: () = assert!(RECORD >= ring::RECORD);
/// The crash records that wait for a commit.
const QUEUE: usize = 4;

/// Beside the first pages and a boot's record, a commit has room for the
/// root server's and the kernel's lines. If the first page of a stretch is in it
/// too, the boot's record waits for the next one.
const _: () = assert!(2 + RECORD_PAGES + 2 <= limits::COMMIT_PAGES);

/// What the log service is told when it starts.
#[derive(Clone, Copy, Debug)]
pub struct Setup {
    /// The node's counts in a second.
    pub frequency: u32,
    /// The log service's own name in the manifest.
    pub name: &'static str,
}

/// How the log service does.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Status {
    /// It opens its object, or waits for the node's identity.
    Waiting,
    Running,
    /// The disk had no room, the log was made anew because it was damaged, or
    /// the storage fails.
    Degraded,
}

/// What a `stop` came to.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Stopped {
    /// The mark is on the disk.
    pub marked: bool,
    pub commits: u32,
    pub pages: u32,
    /// The pages of lines that weren't stored in time.
    pub left: u32,
    /// The lines that were seen and left out: those over a server's limit,
    /// each older than what was kept of it, and those that were still in the
    /// servers' rings when the time was up.
    pub dropped: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum State {
    /// It has no object, and tries at this count.
    Closed {
        next: u64,
    },
    /// It reads which days each stretch has, from this place on.
    Stretches {
        place: usize,
    },
    /// It reads where each writer was.
    Loading {
        writer: usize,
    },
    Open,
}

/// An entry, as the log service follows it.
#[derive(Clone)]
struct Source {
    /// Its place among the writers.
    writer: Option<usize>,
    reader: Reader,
    /// The ring was read to its end once.
    passed: bool,
    counters: [u64; counters::COUNTERS],
    count_now: bool,
    /// When its nonsense was last said, and how much there was then.
    said_at: Option<u64>,
    nonsense: u64,
    /// In a `stop`: the first number from which lines are kept, and the first
    /// from which warnings are.
    keep_from: u64,
    warnings_from: u64,
    /// Up to when an earlier run of this boot read, or 0. Of its lines in the
    /// kernel's ring, those until then were seen.
    seen_until: u64,
}

impl Source {
    const NEW: Source = Source {
        writer: None,
        reader: Reader::after(0),
        passed: false,
        counters: [0; counters::COUNTERS],
        count_now: false,
        said_at: None,
        nonsense: 0,
        keep_from: 0,
        warnings_from: 0,
        seen_until: 0,
    };
}

/// A crash record that waits for a commit.
#[derive(Clone, Copy)]
struct Pending {
    slot: usize,
    /// It is new. Else only `copied` is written into the one that is there.
    new: bool,
    number: u32,
    name: Short<NAME>,
    run: u16,
    boot: u32,
    observed: u64,
    sequence: u64,
    summary: Short<{ crash::SUMMARY }>,
    copied: Short<{ crash::COPIED }>,
}

/// How far the erasing of old records is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Sweep {
    Idle,
    /// The page of this number of this half of this writer, or its oldest.
    Lines {
        writer: usize,
        half: Half,
        number: u64,
    },
    /// This page of a crash or boot record. The first one goes last.
    Record {
        slot: usize,
        page: usize,
    },
    /// What lies on the first pages, and who read.
    First,
    /// The logs of earlier authorities, one in each commit.
    Former,
}

const SWEEP: Sweep = Sweep::Lines {
    writer: 0,
    half: Half::Day,
    number: 0,
};

/// The place of a server that left the manifest, which is emptied for another
/// one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Wipe {
    writer: usize,
    name: Short<NAME>,
    /// Pages that are still to be looked at: those of each stretch, which go
    /// first, and then those of the ring.
    left: u32,
}

/// The record of this boot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum BootRecord {
    /// It waits for what the last boot left, since this count.
    Collecting {
        since: u64,
    },
    /// It waits for a commit.
    Ready {
        slot: usize,
        number: u32,
        observed: u64,
    },
    Done,
}

/// The object, while the storage is there.
pub(crate) struct Object<'a, S> {
    pub(crate) storage: &'a mut S,
    pub(crate) id: ObjectId,
}

impl<S: Storage> Pages for Object<'_, S> {
    type Error = Failed;

    fn page(&mut self, page: u32, into: &mut Page) -> Result<(), Failed> {
        match self.storage.read(self.id, page, into) {
            Err(Failed::Unreadable) => {
                into.fill(UNREADABLE);
                Ok(())
            }
            other => other,
        }
    }
}

/// The log service. It is some 200 KiB, and lies in a static or on a heap.
pub struct Service {
    setup: Setup,
    state: State,
    object: Option<(ObjectId, Uuid)>,
    layout: Layout,
    pub(crate) stretches: Stretches,
    /// The newest stretch's first page isn't stored yet.
    first_page: bool,
    /// How far the pages are looked at that are left from the newest
    /// stretch's former days.
    stale: Option<Stale>,
    grow: Grow,
    /// For this stretch it was found that the log gets no longer, even without
    /// the logs of earlier authorities.
    no_more_on: Option<u32>,
    /// For how many days records are kept, if somebody said it in this run.
    told: Option<u32>,
    /// What was last said of the room.
    room_said: Option<Room>,
    pub(crate) boots: Boots,
    pub(crate) names: Names,
    pub(crate) writers: [Writer; WRITERS],
    sources: [Source; ENTRIES],
    kernel_passed: bool,
    /// The last line of the kernel's ring that was dealt with, and the last
    /// that an earlier run of this boot kept as the kernel's.
    kernel_done: Option<u64>,
    kernel_known: Option<u64>,
    pub(crate) who: Who,
    early: Early,
    pub(crate) slots: [Option<Slot>; RECORDS],
    next_record: u32,
    queue: [Option<Pending>; QUEUE],
    boot_record: BootRecord,
    summary: Short<{ crash::SUMMARY }>,
    report: [u8; limits::REPORT],
    report_len: usize,
    /// The report's lines that had no room, and whether some were overwritten
    /// before they were read.
    report_left: u32,
    report_gaps: bool,
    words: Option<Short<MARK_WORDS>>,
    unsettled: u32,
    /// The words of the shutdown that goes on.
    ending: Option<Short<MARK_WORDS>>,
    pub(crate) scratch: [Page; 2],
    /// The list of the reply that is made.
    pub(crate) reply: [u8; crate::serve::LIST],
    boots_dirty: bool,
    names_dirty: bool,
    /// Since when something waits for a commit, and since when it is urgent.
    since: Option<u64>,
    urgent: Option<u64>,
    last_commit: Option<u64>,
    /// When the last three commits came that came sooner.
    sooner: [Option<u64>; limits::SOONER],
    /// A commit had no answer, so an old one may still be under way.
    unanswered: bool,
    sweep: Sweep,
    wipe: Option<Wipe>,
    highest_day: u32,
    looked_at: Option<u64>,
    asked_at: u64,
    counted_at: u64,
    swept_at: Option<u64>,
    said: Option<Failed>,
    /// The date is further on than it can be, which was said.
    jumped: bool,
    /// The object's first page couldn't be read when it was last tried.
    form_unreadable: bool,
    /// Lines that were seen and not kept, since the last `stop` began.
    dropped: u32,
    waits_said: bool,
    damaged: bool,
    no_room: bool,
    /// The page of the log that was last found damaged, and whether it was
    /// said.
    bad_page: Option<(u32, bool)>,
}

impl Service {
    pub const fn new(setup: Setup) -> Service {
        Service {
            setup,
            state: State::Closed { next: 0 },
            object: None,
            layout: Layout::SMALL,
            stretches: Stretches::new(),
            first_page: false,
            stale: None,
            grow: Grow::Done,
            no_more_on: None,
            told: None,
            room_said: None,
            boots: Boots::new(),
            names: Names::new(),
            writers: [const { Writer::new() }; WRITERS],
            sources: [Source::NEW; ENTRIES],
            kernel_passed: false,
            kernel_done: None,
            kernel_known: None,
            who: Who::new(),
            early: Early::new(),
            slots: [None; RECORDS],
            next_record: 1,
            queue: [None; QUEUE],
            boot_record: BootRecord::Done,
            summary: Short::EMPTY,
            report: [0; limits::REPORT],
            report_len: 0,
            report_left: 0,
            report_gaps: false,
            words: None,
            unsettled: 0,
            ending: None,
            scratch: [[0; PAGE]; 2],
            reply: [0; crate::serve::LIST],
            boots_dirty: false,
            names_dirty: false,
            since: None,
            urgent: None,
            last_commit: None,
            sooner: [None; limits::SOONER],
            unanswered: false,
            sweep: Sweep::Idle,
            wipe: None,
            highest_day: 0,
            looked_at: None,
            asked_at: 0,
            counted_at: 0,
            swept_at: None,
            said: None,
            jumped: false,
            form_unreadable: false,
            dropped: 0,
            waits_said: false,
            damaged: false,
            no_room: false,
            bad_page: None,
        }
    }

    /// How it does.
    pub fn status(&self) -> Status {
        if self.no_room || self.damaged || self.said.is_some() {
            Status::Degraded
        } else if self.state == State::Open {
            Status::Running
        } else {
            Status::Waiting
        }
    }

    /// The object that it has open, with its sizes.
    pub fn object(&self) -> Option<(ObjectId, Layout)> {
        let open = self.state == State::Open;
        self.object
            .filter(|_| open)
            .map(|(id, _)| (id, self.layout))
    }

    /// The boots that it knows.
    pub fn boots(&self) -> &Boots {
        &self.boots
    }

    /// How many pages of every kind a start and a round may look at are in
    /// [`limits`]. This is which stretches there are.
    pub fn stretches(&self) -> &Stretches {
        &self.stretches
    }

    fn counts(&self, ms: u64) -> u64 {
        let counts = u128::from(ms) * u128::from(self.setup.frequency);
        u64::try_from(counts / 1000).unwrap_or(u64::MAX)
    }

    fn since(&self, then: u64, now: u64, ms: u64) -> bool {
        now.saturating_sub(then) >= self.counts(ms)
    }

    fn boot(&self) -> u32 {
        self.boots.newest().map_or(0, |b| b.number)
    }

    /// The day of the node's running time.
    fn day(&self, now: u64) -> u32 {
        let ran = self.boots.newest().map_or(0, |b| b.ran_at(now));
        u32::try_from(ran / limits::DAY_MS).unwrap_or(u32::MAX)
    }

    /// The day that a line of now belongs to: the running time's, but always
    /// one of the newest stretch.
    fn line_day(&self, now: u64) -> u32 {
        let newest = self.stretches.newest().map_or(0, |(_, s)| s);
        let first = newest.saturating_mul(STRETCH_DAYS);
        let last = first.saturating_add(STRETCH_DAYS - 1);
        self.day(now).clamp(first, last)
    }

    fn place(&self, writer: usize) -> Place {
        let (place, stretch) = self.stretches.newest().unwrap_or_default();
        Place {
            spans: [
                self.layout.day(writer, place, Some(stretch)),
                self.layout.recent(writer),
            ],
            allowance: self.layout.allowance(writer),
            longest: if writer == KERNEL { LONG } else { RECORD },
            times: if writer < BIG { limits::BIG_TIMES } else { 1 },
        }
    }

    /// Notes that something waits for a commit.
    fn waits(&mut self, now: u64) {
        self.since.get_or_insert(now);
    }

    fn fails(&mut self, node: &mut impl Node, why: Failed) {
        if self.said != Some(why) {
            self.said = Some(why);
            node.say(Said::StorageFails(why));
        }
    }

    // ---- A round ----------------------------------------------------------

    /// Does one round, and says after how many counts the next one is due. It
    /// ends early once a `stop` is asked for.
    pub fn round<N: Node, S: Storage>(&mut self, node: &mut N, storage: &mut S) -> u64 {
        let wait = self.counts(limits::ROUND_MS);
        match self.state {
            State::Closed { next } if node.now() >= next => {
                if let Err(why) = self.open(node, storage) {
                    if why != Failed::NoRoom {
                        self.fails(node, why);
                    }
                    let after = match why {
                        Failed::NoRoom => limits::NO_ROOM_MS,
                        _ => limits::FAILED_MS,
                    };
                    let next = node.now().saturating_add(self.counts(after));
                    self.state = State::Closed { next };
                }
                if matches!(self.state, State::Stretches { .. }) {
                    0
                } else {
                    wait
                }
            }
            State::Closed { .. } => wait,
            State::Stretches { .. } | State::Loading { .. } => match self.load(node, storage) {
                Ok(()) if self.state == State::Open => {
                    self.said = None;
                    0
                }
                Ok(()) => 0,
                Err(why) => {
                    self.fails(node, why);
                    let next = node.now().saturating_add(self.counts(limits::FAILED_MS));
                    self.state = State::Closed { next };
                    wait
                }
            },
            State::Open => {
                self.read(node, storage);
                if self.state == State::Open && !node.stop_asked() {
                    let now = node.now();
                    if self.due(now) {
                        // What failed waits for the next one.
                        let _ = self.commit(node, storage, limits::ANSWER_MS, false);
                    } else {
                        self.grow(node, storage);
                    }
                }
                wait
            }
        }
    }

    /// One look at everything there is to read.
    fn read<N: Node, S: Storage>(&mut self, node: &mut N, storage: &mut S) {
        let now = node.now();
        if self
            .looked_at
            .is_none_or(|t| self.since(t, now, limits::LOOK_MS))
        {
            self.looked_at = Some(now);
            self.look(node);
        }
        self.begin_stretch(now);
        if self.since(self.counted_at, now, limits::HOUR_MS) {
            self.counted_at = now;
            self.sources.iter_mut().for_each(|s| s.count_now = true);
        }
        for n in 0..ENTRIES {
            if node.stop_asked() {
                return;
            }
            self.ring(node, storage, n, limits::ROUND_RECORDS);
            if self.sources[n].count_now {
                self.count(node, storage, n, false);
            }
        }
        if node.stop_asked() {
            return;
        }
        self.kernel(node, storage, limits::ROUND_KERNEL);
        self.note_boot(node, false);
        self.begin_sweep(node);
        if self.since(self.asked_at, node.now(), limits::AUTHORITY_AGAIN_MS) {
            self.asked_at = node.now();
            self.ask(node, storage);
        }
    }

    // ---- The object --------------------------------------------------------

    /// Opens the log's object, or makes it.
    fn open<N: Node, S: Storage>(&mut self, node: &mut N, storage: &mut S) -> Result<(), Failed> {
        let [newest, before] = storage.authorities()?;
        self.asked_at = node.now();
        let named = newest.and_then(|a| Some((well_known::node_log(a)?, a)));
        let Some((id, authority)) = named else {
            if !self.waits_said {
                self.waits_said = true;
                node.say(Said::WaitsForIdentity);
            }
            let next = node.now().saturating_add(self.counts(limits::AUTHORITY_MS));
            self.state = State::Closed { next };
            return Ok(());
        };
        self.forget_all();
        self.object = Some((id, authority));
        let mut damaged = false;
        if let Some(pages) = storage.open(id)? {
            // The whole log goes with its first page. So it is looked at
            // twice, some seconds apart.
            let first = storage.read(id, FORM_PAGE, &mut self.scratch[0]);
            let before = self.form_unreadable;
            self.form_unreadable = first == Err(Failed::Unreadable);
            if self.form_unreadable && !before {
                return Err(Failed::Unreadable);
            }
            let mut object = Object { storage, id };
            let [buf, _] = &mut self.scratch;
            // A longer one was about to grow. A shorter one can only be if the
            // storage lost what it had committed. It costs the stretches that
            // aren't there, and no others.
            if let Some(index) = Index::read(&mut object, buf)?
                && let Some(layout) = index.layout.of_pages(pages)
            {
                if layout != index.layout {
                    layout.write(buf);
                    storage.write(id, FORM_PAGE, buf)?;
                    storage.commit(&[id], limits::CREATE_MS)?;
                    self.damaged = true;
                    node.say(Said::BadPage { page: FORM_PAGE });
                }
                self.layout = layout;
                self.boots = index.boots;
                self.names = index.names;
                self.state = State::Stretches { place: 0 };
                return Ok(());
            }
            // Of zeros alone it is one that was made and never begun.
            object.page(FORM_PAGE, buf)?;
            damaged = buf.iter().any(|o| *o != 0);
        }
        // Also if it isn't there: the last try may have deleted it alone.
        formers::delete(storage, id)?;
        self.create(node, storage, id, before)?;
        self.damaged |= damaged;
        node.say(Said::Made { damaged });
        self.state = State::Stretches { place: 0 };
        Ok(())
    }

    /// Makes the object, with all of its space: as many stretches as the days
    /// want and the volume allows, or else one, and then it grows once there is
    /// room. If there isn't even room for that beside the logs of earlier
    /// authorities, in the log's part of the volume or on the disk, they go,
    /// the oldest first.
    fn create<N: Node, S: Storage>(
        &mut self,
        node: &mut N,
        storage: &mut S,
        id: ObjectId,
        before: Option<Uuid>,
    ) -> Result<(), Failed> {
        let volume = storage.volume()?;
        let days = self.days().unwrap_or(limits::KEEP_DAYS);
        let one = Layout::of(volume);
        self.take_formers(storage, id, before)?;
        let made = loop {
            let beside = self.beside(storage)?;
            let mut made = Err(Failed::NoRoom);
            if beside == 0 || one.is_within(volume, beside) {
                for layout in [one.fitting(volume, beside, days), one] {
                    if made == Err(Failed::NoRoom) {
                        made = storage.create(id, layout.pages()).map(|()| layout);
                    }
                }
            }
            if made != Err(Failed::NoRoom) || !self.drop_oldest(storage)? {
                break made;
            }
        };
        if made == Err(Failed::NoRoom) && !self.no_room {
            self.no_room = true;
            node.say(Said::NoRoom);
        }
        self.layout = made?;
        self.no_room = false;
        let [buf, _] = &mut self.scratch;
        self.layout.write(buf);
        storage.write(id, FORM_PAGE, buf)?;
        self.names.days = self.told;
        self.names.write(buf);
        storage.write(id, NAMES_PAGE, buf)?;
        storage.commit(&[id], limits::CREATE_MS)
    }

    /// Forgets the object that was open, and all that came from it, but for
    /// who read and isn't stored yet.
    fn forget_all(&mut self) {
        self.early.take_over(&self.who);
        self.object = None;
        self.stretches = Stretches::new();
        (self.first_page, self.stale, self.grow) = (false, None, Grow::Done);
        (self.room_said, self.no_more_on) = (None, None);
        self.boots = Boots::new();
        self.names = Names::new();
        self.writers.iter_mut().for_each(Writer::clear);
        self.sources.iter_mut().for_each(|s| *s = Source::NEW);
        self.who = Who::new();
        self.slots = [None; RECORDS];
        self.queue = [None; QUEUE];
        self.boot_record = BootRecord::Done;
        (self.boots_dirty, self.names_dirty) = (false, false);
        (self.since, self.urgent, self.last_commit) = (None, None, None);
        self.unanswered = false;
        (self.sweep, self.wipe) = (Sweep::Idle, None);
        (self.highest_day, self.next_record) = (0, 1);
        (self.looked_at, self.swept_at) = (None, None);
        self.jumped = false;
    }

    /// Reads which days some of the stretches have, or where one writer was, or
    /// what comes after the writers.
    fn load<N: Node, S: Storage>(&mut self, node: &mut N, storage: &mut S) -> Result<(), Failed> {
        let Some((id, _)) = self.object else {
            return Err(Failed::Refused);
        };
        let mut object = Object { storage, id };
        let writer = match self.state {
            State::Stretches { place } => {
                let end = self.layout.stretches() as usize;
                let to = end.min(place + limits::STRETCH_LOOKS);
                let [buf, _] = &mut self.scratch;
                for place in place..to {
                    let all = &mut self.stretches;
                    view::stretch(&mut object, &self.layout, place, all, buf)?;
                }
                self.state = if to < end {
                    State::Stretches { place: to }
                } else {
                    State::Loading { writer: 0 }
                };
                return Ok(());
            }
            State::Loading { writer } => writer,
            _ => return Err(Failed::Refused),
        };
        let place = self.place(writer.min(WRITERS - 1));
        let [buf, _] = &mut self.scratch;
        if let Some(w) = self.writers.get_mut(writer) {
            let [rows, _] = Rows::both(self.layout, writer, &self.stretches);
            let page = self.names.was(writer, &self.stretches);
            let was = self.names.was.as_ref();
            let was = was.and_then(|w| w.writers.get(writer)).copied();
            let day = w.load(
                &mut object,
                &place,
                (&rows, &self.stretches),
                (page, was),
                buf,
            )?;
            self.highest_day = self.highest_day.max(day);
            self.state = State::Loading { writer: writer + 1 };
            return Ok(());
        }
        for slot in 0..RECORDS {
            let record = crate::view::record(&mut object, &self.layout, slot, buf)?;
            self.slots[slot] = record.as_ref().map(Slot::of);
            let next = record.map_or(0, |r| r.number).saturating_add(1);
            self.next_record = self.next_record.max(next);
        }
        crate::view::who(&mut object, &self.layout, &mut self.who)?;
        self.begin(node);
        self.state = State::Open;
        Ok(())
    }

    /// Finds out which boot this is, and begins with it.
    fn begin(&mut self, node: &mut impl Node) {
        let now = node.now();
        let newest = |boots: &Boots| boots.newest().map_or(0, |b| b.number);
        let remembered = recall(&node.recall());
        let known = newest(&self.boots);
        // What the lines say of the last boot's end.
        let last = self.writers.iter().map(|w| w.key).max().unwrap_or_default();
        if let Some(boot) = self.boots.newest_mut() {
            let seen = self.writers.iter().map(|w| w.key);
            let seen = seen.filter(|k| k.boot == boot.number).map(|k| k.observed);
            // What else has a count of that boot. Once the boot has left the
            // table, nothing of it may look older than this.
            let number = boot.number;
            let slots = self.slots.iter().flatten();
            let slots = slots.filter(|s| s.boot == number).map(|s| s.observed);
            let who = (0..crate::who::ENTRIES).filter_map(|n| self.who.get(n));
            let who = who.filter(|r| r.boot == number).map(|r| r.first);
            let seen = seen.chain(slots).chain(who);
            boot.last = boot.last.max(seen.max().unwrap_or(0));
        }
        if remembered != Some(known) || known == 0 {
            // A boot that the disk doesn't know. If memory names one, this
            // boot has begun before, and the disk didn't hear of it.
            let next = known.max(last.boot).saturating_add(1);
            let number = remembered.filter(|n| *n > known).unwrap_or(next);
            let by_table = self.boots.newest().map_or(0, |b| b.ran_at(b.last));
            let newest = self.stretches.newest().map_or(0, |(_, s)| s);
            let highest = self.highest_day.max(newest.saturating_mul(STRETCH_DAYS));
            let by_pages = u64::from(highest) * limits::DAY_MS;
            self.boots.push(Boot {
                number,
                start: now,
                last: now,
                frequency: self.setup.frequency.max(1),
                ran_before: by_table.max(by_pages),
                anchor: None,
            });
            self.names.bound = self.boots.bound;
            (self.boots_dirty, self.names_dirty) = (true, true);
            self.waits(now);
            node.remember(&remember(number));
        }
        let boot = self.boot();
        for former in self.names.formers.iter_mut().flatten() {
            if former.boot == 0 && former.date.is_none() {
                (former.boot, former.at) = (boot, now);
                self.names_dirty = true;
            }
        }
        let noted = |s: &Option<Slot>| s.is_some_and(|s| s.boot == boot);
        if !self.slots[..crash::BOOTS].iter().any(noted) {
            self.boot_record = BootRecord::Collecting { since: now };
        }
        (self.report_len, self.words, self.unsettled) = (0, None, 0);
        (self.report_left, self.report_gaps) = (0, false);
        let kernels = self.writers[KERNEL].key;
        self.kernel_known = (kernels.boot == boot).then_some(kernels.sequence);
        (self.kernel_done, self.kernel_passed) = (None, false);
        self.counted_at = now;
        self.begin_keeping(now);
        // Whoever came before there was a day to count them on.
        let day = self.day(now);
        if self.early.count(&mut self.who, day, boot, now) {
            self.waits(now);
        }
        node.kernel_again();
    }

    /// Asks whether the node has another authority. Then what waits is stored,
    /// and the log goes over to an object of the new one.
    fn ask<N: Node, S: Storage>(&mut self, node: &mut N, storage: &mut S) {
        let Ok([Some(newest), _]) = storage.authorities() else {
            return;
        };
        if self.object.is_some_and(|(_, a)| a != newest) && newest.is_v8() {
            if self.since.is_some() {
                let _ = self.commit(node, storage, limits::ANSWER_MS, false);
            }
            self.state = State::Closed { next: 0 };
        }
    }

    // ---- What is read ------------------------------------------------------

    /// Gives each entry its place.
    fn look(&mut self, node: &mut impl Node) {
        for n in 0..ENTRIES {
            let Some(entry) = node.entry(n) else { continue };
            if self.sources[n].writer.is_some() {
                continue;
            }
            let writer = if n == 0 {
                Some(ROOT)
            } else if let Some(writer) = self.names.find(entry.name) {
                self.wipe
                    .is_none_or(|w| w.writer != writer)
                    .then_some(writer)
            } else if let Some(free) = self.free() {
                self.names.set(free, entry.name);
                self.names_dirty = true;
                Some(free)
            } else {
                None
            };
            let Some(writer) = writer else {
                if self.wipe.is_none() && self.names.find(entry.name).is_none() {
                    let name = Short::of(entry.name);
                    self.wipe = self.leaver(node).map(|writer| Wipe {
                        writer,
                        name,
                        left: self.pages_of(writer),
                    });
                }
                continue;
            };
            let key = self.writers[writer].key;
            let source = &mut self.sources[n];
            source.writer = Some(writer);
            let same = key.boot == self.boots.newest().map_or(0, |b| b.number);
            (source.reader, source.seen_until) = if same {
                (Reader::after(key.sequence), key.observed)
            } else {
                (Reader::default(), 0)
            };
        }
        if self.names_dirty || self.wipe.is_some() {
            self.waits(node.now());
        }
    }

    /// The pages of a place: its ring, and its part of each stretch.
    fn pages_of(&self, writer: usize) -> u32 {
        let [day, recent] = self.place(writer).spans;
        recent.count + self.layout.stretches() * day.count
    }

    /// An empty place that nobody has.
    fn free(&self) -> Option<usize> {
        (BIG..WRITERS).find(|w| self.names.get(*w).is_none() && !self.has_lines(*w))
    }

    /// Whether there may be lines in a place.
    fn has_lines(&self, writer: usize) -> bool {
        self.writers[writer].ends.iter().any(|e| !e.is_empty())
    }

    /// A place to empty for a new server: one with lines that lost its name,
    /// or else, of those whose servers left the manifest, the one whose newest
    /// line is the oldest.
    fn leaver(&self, node: &impl Node) -> Option<usize> {
        let stays =
            |name: &str| (1..ENTRIES).any(|n| node.entry(n).is_some_and(|e| e.name == name));
        (BIG..WRITERS)
            .filter(|w| self.names.get(*w).is_none_or(|name| !stays(name)))
            .min_by_key(|w| (self.names.get(*w).is_some(), self.writers[*w].key))
    }

    /// Reads one server's ring. True if there is more, which has to wait for
    /// a commit or for the next round. **A record that can't be kept since the
    /// storage gives no page stays in the ring,** and is read again.
    fn ring<N: Node, S: Storage>(
        &mut self,
        node: &mut N,
        storage: &mut S,
        n: usize,
        most: usize,
    ) -> bool {
        let (now, Some(writer)) = (node.now(), self.sources[n].writer) else {
            return false;
        };
        let mut failed = None;
        let mut more = true;
        let mut reader = self.sources[n].reader.clone();
        let day = self.line_day(now);
        if let (Some(entry), Some(words)) = (node.entry(n), node.ring(n)) {
            for _ in 0..most {
                let queue_full = n == 0 && self.queue.iter().all(Option::is_some);
                if !self.writers[writer].can_take(&self.place(writer), day) || queue_full {
                    break;
                }
                let before = reader.clone();
                let round = reader.round(words, 1, |r| {
                    failed = self.line(storage, &entry, writer, now, n, &r).err();
                });
                if failed.is_some() {
                    reader = before;
                    break;
                }
                if round.taken == 0 {
                    more = round.more;
                    break;
                }
            }
        } else {
            more = false;
        }
        let counts = reader.counts();
        self.sources[n].reader = reader;
        self.sources[n].passed |= !more;
        self.nonsense(node, n, counts.damaged + counts.anew);
        if let Some(why) = failed {
            self.fails(node, why);
        }
        more
    }

    /// Says that a server writes nonsense, once a minute at most.
    fn nonsense(&mut self, node: &mut impl Node, n: usize, count: u64) {
        let now = node.now();
        let source = &self.sources[n];
        let rests = source
            .said_at
            .is_some_and(|t| !self.since(t, now, limits::NONSENSE_MS));
        if count <= source.nonsense || rests {
            return;
        }
        let name = node.entry(n).map(|e| Short::<NAME>::of(e.name));
        self.sources[n].nonsense = count;
        self.sources[n].said_at = Some(now);
        node.say(Said::Nonsense {
            name: name.unwrap_or_default().as_str(),
        });
    }

    /// Takes a record out of a server's ring. After an error nothing has
    /// changed.
    fn line<S: Storage>(
        &mut self,
        storage: &mut S,
        entry: &Entry<'_>,
        writer: usize,
        now: u64,
        n: usize,
        record: &aspis_log::Record<'_>,
    ) -> Result<(), Failed> {
        let written = &record.written;
        let mut text = Text::<{ consts::MAX_TEXT as usize }>::new(usize::MAX);
        let _ = write!(text, "{}", Clean(&written.text));
        let mut action = Text::<{ consts::MAX_ACTION as usize }>::new(usize::MAX);
        let call = written.call.as_ref().map(|call| {
            let _ = write!(action, "{}", Clean(&call.action));
            Call {
                action: Str::Borrowed(action.as_str()),
                unknown_: Unknown::default(),
                ..call.clone()
            }
        });
        let clean = Written {
            at: written.at.min(now),
            // `panic` is the kernel's word.
            level: level(written.level).min(Level::ERROR),
            run: written.run,
            text: Str::Borrowed(text.as_str()),
            event: written.event,
            date: written.date.clone().filter(|_| entry.gives_date),
            call,
            unknown_: Unknown::default(),
        };
        // Numbers go up within a boot, whatever the ring says.
        let boot = self.boot();
        let last = self.writers[writer].key;
        let sequence = if last.boot == boot {
            record.number.max(last.sequence.saturating_add(1))
        } else {
            record.number
        };
        let source = &self.sources[n];
        let warning = clean.level >= Level::WARNING;
        let kept =
            record.number >= source.keep_from || warning && record.number >= source.warnings_from;
        if kept {
            let sooner = !entry.never_sooner;
            let sequence = Some(sequence);
            self.keep(storage, writer, sequence, record.lost, &clean, now, sooner)?;
        } else {
            self.writers[writer].lose(record.lost.saturating_add(1));
            self.dropped = self.dropped.saturating_add(1);
        }
        // What the line says counts, whether or not there was room for it.
        if let Some(date) = &clean.date {
            self.dated(clean.at, date.seconds, now);
        }
        if n == 0
            && let Some(number) = clean.event
        {
            self.event(number, text.as_str(), sequence, now);
        }
        Ok(())
    }

    /// Where a writer's next line stands. A line without a number of its own,
    /// such as the counters, has the last one's, and comes later.
    fn next_key(&self, writer: usize, sequence: Option<u64>, now: u64) -> Key {
        let boot = self.boot();
        let last = self.writers[writer].key;
        let last = if last.boot == boot {
            last
        } else {
            Key::default()
        };
        let (sequence, least) = match sequence {
            Some(sequence) => (sequence, last.observed),
            None => (last.sequence, last.observed.saturating_add(1)),
        };
        Key {
            boot,
            sequence,
            observed: now.max(least),
        }
    }

    /// Keeps a line, whoever wrote it. After an error nothing has changed.
    #[allow(clippy::too_many_arguments)]
    fn keep<S: Storage>(
        &mut self,
        storage: &mut S,
        writer: usize,
        sequence: Option<u64>,
        lost: u32,
        written: &Written<'_>,
        now: u64,
        sooner: bool,
    ) -> Result<(), Failed> {
        let Some((id, _)) = self.object else {
            return Err(Failed::Refused);
        };
        let (day, place) = (self.line_day(now), self.place(writer));
        let warning = written.level >= Level::WARNING;
        let key = self.next_key(writer, sequence, now);
        let w = &mut self.writers[writer];
        let line = Line {
            key,
            lost,
            written,
            warning,
            sooner: warning && sooner,
        };
        let mut object = Object { storage, id };
        let waited = w.dirty;
        let kept = w.keep(&mut object, &place, day, self.setup.frequency, &line)?;
        if kept != Kept::Dropped {
            if !waited {
                w.since = now;
            }
            self.waits(now);
        } else {
            self.dropped = self.dropped.saturating_add(1);
        }
        if kept == Kept::Stored && line.sooner {
            self.urgent.get_or_insert(now);
        }
        Ok(())
    }

    /// Reads the kernel's ring. True if there may be more.
    ///
    /// **What was overwritten in it counts as lost from the kernel's lines,**
    /// whoever wrote the line that comes after the gap. It can't be known
    /// whose lines they were, and nobody else has the kernel's.
    fn kernel<N: Node, S: Storage>(&mut self, node: &mut N, storage: &mut S, most: usize) -> bool {
        let now = node.now();
        let day = self.line_day(now);
        for _ in 0..most {
            if !self.writers[KERNEL].can_take(&self.place(KERNEL), day) {
                return true;
            }
            let Some(line) = node.kernel() else {
                self.kernel_passed = true;
                return false;
            };
            let number = line.number;
            if self.kernel_done.is_some_and(|done| number <= done) {
                continue;
            }
            // Clean, and in memory of its own, so that the node can be asked.
            let most = match line.from {
                From::Entry(_) => USER_TEXT,
                _ => usize::MAX,
            };
            let mut text = Text::<{ consts::MAX_TEXT as usize }>::new(most);
            let _ = write!(text, "{}", Clean(line.text));
            // What an earlier run kept has its gaps counted.
            let known = self.kernel_known.is_some_and(|known| number <= known);
            let line = KernelLine {
                lost: if known { 0 } else { line.lost },
                text: text.as_str(),
                ..line
            };
            if let Err(why) = self.kernel_line(node, storage, now, day, &line) {
                self.fails(node, why);
                // It comes again.
                node.kernel_again();
                return true;
            }
            self.kernel_done = Some(number);
        }
        true
    }

    /// Takes a line of the kernel's ring, whose text is clean. After an error
    /// nothing has changed.
    ///
    /// Lines of servers that have a ring of their own are copies, and are
    /// skipped. Those that say that they are none are kept: what a server said
    /// before its ring was there, and a line that its ring dropped.
    fn kernel_line<S: Storage>(
        &mut self,
        node: &impl Node,
        storage: &mut S,
        now: u64,
        day: u32,
        line: &KernelLine<'_>,
    ) -> Result<(), Failed> {
        let boot = self.boot();
        // Whose it is, whether it has its number, and whether it hurries.
        let whose = match line.from {
            From::Kernel => Some((KERNEL, true, true)),
            From::Entry(n) => node.entry(n).zip(self.sources.get(n)).and_then(|(e, s)| {
                let copy = front::copied(e.name, line.text) || line.at <= s.seen_until;
                let skipped = e.has_ring && copy;
                Some((s.writer.filter(|_| !skipped)?, !e.has_ring, !e.never_sooner))
            }),
            From::LastReport => {
                self.collect(line.text, line.lost);
                None
            }
            From::LastWords => {
                self.words.get_or_insert(Short::of(line.text));
                None
            }
            From::Nobody => None,
        };
        // The kernel's own line says itself what was lost before it.
        let mut lost = line.lost;
        if let Some((writer, numbered, sooner)) = whose {
            let last = self.writers[writer].key;
            let known = numbered && last.boot == boot && line.number <= last.sequence;
            if known {
                // The run before this one had it.
            } else if !self.writers[writer].can_take(&self.place(writer), day) {
                self.writers[writer].lose(1);
                self.dropped = self.dropped.saturating_add(1);
            } else {
                let highest = if writer == KERNEL {
                    Level::PANIC
                } else {
                    Level::ERROR
                };
                let written = Written {
                    at: line.at.min(now),
                    level: level(line.level).min(highest),
                    run: 0,
                    text: Str::Borrowed(line.text),
                    event: None,
                    date: None,
                    call: None,
                    unknown_: Unknown::default(),
                };
                let number = numbered.then_some(line.number);
                let its = if writer == KERNEL {
                    core::mem::take(&mut lost)
                } else {
                    0
                };
                self.keep(storage, writer, number, its, &written, now, sooner)?;
            }
        }
        self.writers[KERNEL].lose(lost);
        Ok(())
    }

    /// Adds a line to the last boot's report, and says where lines are
    /// missing. Once one has no room, nothing follows it but how many there
    /// were.
    fn collect(&mut self, line: &str, lost: u32) {
        if !matches!(self.boot_record, BootRecord::Collecting { .. }) {
            return;
        }
        if lost > 0 && self.report_left == 0 {
            self.report_gaps = true;
            let mut gap = Text::<{ limits::REPORT_END }>::new(usize::MAX);
            let _ = write!(gap, "(up to {lost} lines were overwritten here)");
            self.report_line(gap.as_str(), limits::REPORT_END);
        }
        self.report_line(line, limits::REPORT_END);
    }

    /// Adds a line to the report, and leaves so much of its room.
    fn report_line(&mut self, line: &str, leaves: usize) {
        let new = (self.report_len > 0).then_some(b'\n');
        let end = self.report_len + line.len() + usize::from(new.is_some());
        if self.report_left > 0 && leaves > 0 || end > limits::REPORT - leaves {
            self.report_left = self.report_left.saturating_add(1);
            return;
        }
        let room = self.report.get_mut(self.report_len..).unwrap_or_default();
        for (to, from) in room.iter_mut().zip(new.into_iter().chain(line.bytes())) {
            *to = from;
        }
        self.report_len = end;
    }

    /// The node's date at a count, from the one entry that is believed.
    ///
    /// The boot's anchor stands at the count of now, and not at the one that
    /// the entry claims. How long a date has stood hangs on it.
    fn dated(&mut self, at: u64, seconds: i64, now: u64) {
        let Some(boot) = self.boots.newest_mut() else {
            return;
        };
        let known = boot.date_at(at);
        if known.is_none_or(|k| k.abs_diff(seconds) > limits::DATE_DIFFERS_S) {
            let since = now.saturating_sub(at) / u64::from(boot.frequency.max(1));
            let since = i64::try_from(since).unwrap_or(i64::MAX);
            boot.anchor = Some(Anchor {
                at: now,
                seconds: seconds.saturating_add(since),
            });
            boot.last = boot.last.max(now);
            self.boots_dirty = true;
            self.waits(now);
        }
    }

    /// Takes the counters of a server that changed, as one line.
    fn count<N: Node, S: Storage>(&mut self, node: &mut N, storage: &mut S, n: usize, ends: bool) {
        let (Some(writer), Some((id, _))) = (self.sources[n].writer, self.object) else {
            return;
        };
        let now = node.now();
        if !ends && !self.writers[writer].can_count(LONG) {
            return;
        }
        let Some(page) = node.counters(n) else {
            self.sources[n].count_now = false;
            return;
        };
        let mut text = Text::<{ consts::MAX_TEXT as usize }>::new(usize::MAX);
        let _ = text.write_str("counters:");
        let (mut some, mut wrong) = (false, false);
        let mut values = self.sources[n].counters;
        for (at, before) in values.iter_mut().enumerate() {
            match counters::read(page, at) {
                counters::Place::Counter(c) if c.value != *before => {
                    let _ = write!(text, " {}={}", c.name(), c.value);
                    *before = c.value;
                    some = true;
                }
                counters::Place::Damaged => wrong = true,
                _ => {}
            }
        }
        if wrong {
            let more = self.sources[n].nonsense + 1;
            self.nonsense(node, n, more);
        }
        if !some {
            self.sources[n].count_now = false;
            return;
        }
        let written = Written {
            at: now,
            level: Level::INFO,
            run: 0,
            text: Str::Borrowed(text.as_str()),
            event: None,
            date: None,
            call: None,
            unknown_: Unknown::default(),
        };
        let (day, place) = (self.line_day(now), self.place(writer));
        let key = self.next_key(writer, None, now);
        let w = &mut self.writers[writer];
        let line = Line {
            key,
            lost: 0,
            written: &written,
            warning: false,
            sooner: false,
        };
        if !w.dirty {
            w.since = now;
        }
        let mut object = Object { storage, id };
        match w.count(&mut object, &place, day, &line, ends) {
            Ok(true) => {
                self.sources[n].counters = values;
                self.sources[n].count_now = false;
                self.waits(now);
            }
            Ok(false) => {}
            Err(why) => self.fails(node, why),
        }
    }

    // ---- Crash and boot records ----------------------------------------------

    /// Takes an event of the root server's.
    fn event(&mut self, number: u32, text: &str, sequence: u64, now: u64) {
        let boot = self.boot();
        match Event::read(number, text) {
            Some(Event::Boot { unsettled }) => self.unsettled = unsettled,
            Some(Event::Ending { what }) => self.ending = Some(Short::of(what)),
            Some(Event::Ended { entry, run, .. }) => {
                let known = |s: &Slot| s.boot == boot && s.sequence == sequence;
                if self.slots.iter().flatten().any(known) {
                    return;
                }
                let slot = crash::choose(&self.slots, Kind::End, entry);
                let pending = Pending {
                    slot,
                    new: true,
                    number: self.number(),
                    name: Short::of(entry),
                    run,
                    boot,
                    observed: now,
                    sequence,
                    summary: Short::of(text),
                    copied: Short::EMPTY,
                };
                // A record that waits for the same place is no longer wanted.
                for waits in &mut self.queue {
                    if waits.is_some_and(|p| p.slot == slot) {
                        *waits = None;
                    }
                }
                self.enqueue(pending, now);
                self.slots[slot] = Some(Slot::of(&pending.record()));
            }
            Some(Event::Copied { entry, run, what }) => {
                let its = |s: &Slot| s.boot == boot && s.run == run && s.is(entry);
                let found = self.slots.iter().enumerate();
                let found = found.filter(|(_, s)| s.as_ref().is_some_and(its));
                let Some((slot, Some(s))) = found.max_by_key(|(_, s)| s.map(|s| s.number)) else {
                    return;
                };
                let copied = Short::of(what);
                let mut waits = self.queue.iter_mut().flatten();
                if let Some(p) = waits.find(|p| p.slot == slot) {
                    p.copied = copied;
                    return;
                }
                let pending = Pending {
                    slot,
                    new: false,
                    number: s.number,
                    name: Short::EMPTY,
                    run,
                    boot,
                    observed: now,
                    sequence,
                    summary: Short::EMPTY,
                    copied,
                };
                self.enqueue(pending, now);
            }
            None => {}
        }
    }

    fn number(&mut self) -> u32 {
        let number = self.next_record;
        self.next_record = number.saturating_add(1);
        number
    }

    fn enqueue(&mut self, pending: Pending, now: u64) {
        // `ring` looks for a free place before it takes a line.
        if let Some(free) = self.queue.iter_mut().find(|p| p.is_none()) {
            *free = Some(pending);
            self.waits(now);
        }
    }

    /// Makes the record of this boot, once all is there that the last one may
    /// have left, or at once if this is the end.
    fn note_boot(&mut self, node: &mut impl Node, ends: bool) {
        let BootRecord::Collecting { since } = self.boot_record else {
            return;
        };
        let now = node.now();
        let root = self.sources[0].passed || node.entry(0).is_none_or(|e| !e.has_ring);
        let late = ends || self.since(since, now, limits::BOOT_RECORD_MS);
        if !(self.kernel_passed && root || late) {
            return;
        }
        let boot = self.boot();
        let last = self.boots.iter().rev().nth(1).map(|b| b.number);
        // The log service's own ends in the last boot.
        let own = self.slots.iter().flatten();
        let own = own.filter(|s| Some(s.boot) == last && s.is(self.setup.name));
        let given_up = own.clone().any(|s| s.given_up) || own.count() >= crash::EACH;
        let report = self.report_len > 0;
        if self.report_left > 0 {
            let mut end = Text::<{ limits::REPORT_END }>::new(usize::MAX);
            let _ = write!(end, "(cut here: {} more lines)", self.report_left);
            self.report_line(end.as_str(), 0);
        }
        let found = Found {
            boot: last,
            report,
            cut: self.report_left > 0 || self.report_gaps || !self.kernel_passed,
            words: self.words.as_ref().map(Short::as_str),
            mark: self.names.mark.as_ref().map(|(b, w)| (*b, w.as_str())),
            given_up,
        };
        let mut text = Text::<{ crash::SUMMARY }>::new(usize::MAX);
        if self.unsettled > 0 {
            let _ = write!(text, "{} starts in a row did not settle. ", self.unsettled);
        }
        let _ = write!(text, "{found}");
        self.summary = Short::of(text.as_str());
        let slot = crash::choose(&self.slots, Kind::Boot, "");
        let number = self.number();
        self.boot_record = BootRecord::Ready {
            slot,
            number,
            observed: now,
        };
        let record = boot_record(number, boot, now, &self.summary, self.report());
        self.slots[slot] = Some(Slot::of(&record));
        self.waits(now);
        node.say(Said::LastBoot(self.summary.as_str()));
    }

    /// What there is of the last boot's report.
    fn report(&self) -> &[u8] {
        self.report.get(..self.report_len).unwrap_or_default()
    }

    // ---- Who reads -----------------------------------------------------------

    /// Counts a reader's bind, or one that was refused. While the log isn't
    /// open they are remembered, and counted once it is: a session that began
    /// then can read later.
    pub fn bound(&mut self, label: &str, refused: bool, now: u64) {
        if self.state != State::Open {
            let (bound, refused) = (u32::from(!refused), u32::from(refused));
            self.early.add(label, bound, refused);
            return;
        }
        let (day, boot) = (self.day(now), self.boot());
        self.who.count(label, day, boot, now, refused);
        self.waits(now);
    }
}

impl Pending {
    fn record(&self) -> crash::Record<'_> {
        crash::Record {
            number: self.number,
            kind: Kind::End,
            name: self.name.as_str(),
            run: self.run,
            boot: self.boot,
            observed: self.observed,
            sequence: self.sequence,
            summary: self.summary.as_str(),
            copied: self.copied.as_str(),
            report: 0,
            report_check: 0,
        }
    }
}

/// The record of a boot, which says how the one before it ended.
fn boot_record<'a>(
    number: u32,
    boot: u32,
    observed: u64,
    summary: &'a Short<{ crash::SUMMARY }>,
    report: &[u8],
) -> crash::Record<'a> {
    crash::Record {
        number,
        kind: Kind::Boot,
        name: "",
        run: 0,
        boot,
        observed,
        sequence: 0,
        summary: summary.as_str(),
        copied: "",
        report: report.len() as u32,
        report_check: crash::report_check(report),
    }
}

/// A level that this code knows: one between two counts as the lower one.
fn level(level: Level) -> Level {
    [
        Level::PANIC,
        Level::ERROR,
        Level::WARNING,
        Level::NOTICE,
        Level::INFO,
    ]
    .into_iter()
    .find(|l| level >= *l)
    .unwrap_or(Level::DEBUG)
}

/// The number of this boot, as it is remembered over a restart.
fn remember(boot: u32) -> [u8; REMEMBERED] {
    let mut to = [0; REMEMBERED];
    to[4..8].copy_from_slice(&boot.to_be_bytes());
    let sum = check(0x424f_4f54, &[&to[4..]]);
    to[..4].copy_from_slice(&sum.to_be_bytes());
    to
}

fn recall(from: &[u8; REMEMBERED]) -> Option<u32> {
    let boot = u32::from_be_bytes([from[4], from[5], from[6], from[7]]);
    (boot > 0 && remember(boot) == *from).then_some(boot)
}
