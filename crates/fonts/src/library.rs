// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The fonts that people load: from the font disk ([`crate::disk`]) into the
//! node's store, and from there, whenever the service starts, to whoever answers
//! clients ([`crate::service`]).
//!
//! **A font is an object of the store** ([`Store`]), whose octets are its file.
//! Its digest, its family and who loaded it when are attributes. One more
//! object, without octets, says which family somebody chose for the node's
//! windows.
//!
//! **A font is there whole or not at all.** A file is read whole, held to its
//! digest and checked before the store hears of it. Then one commit has the new
//! object with all its octets and attributes, and the deletion of the one that it
//! replaces. Only after that is it used.
//!
//! **The store is right, and not what this remembers.** [`Library::sync`] looks
//! at every object: at the start, and after a change of which nobody knows
//! whether it was kept. It first drops what was never committed, such as what
//! was written of a font when a run ended.
//!
//! **What can't be read stays where it is.** A stored file that isn't what was
//! stored, that the disk can't read, or whose check fails now, isn't used. It is
//! counted, the log names it, and a person can take it away by its family. The
//! others aren't held up by it.

use alloc::{boxed::Box, vec::Vec};
use core::fmt;

use aspis_font_info::{About, Name, is_for_windows};
use aspis_interfaces::aspis::font::v1::types::{DiskState, FontProblem as Problem};

use crate::{
    Checked, Refused,
    disk::{self, Disk, FileName, Offer, Unread},
    limits,
    loading::{Memory, Unused, Words, check},
    service::Digest,
};

pub type Id = [u8; 32];

/// The attributes. A font has the first three, and the fourth if it is known who
/// loaded it.
pub const DIGEST: u32 = 0x100;
pub const FAMILY: u32 = 0x101;
/// The name that its file had on the font disk.
pub const FILE: u32 = 0x102;
/// A person's object ID, and then the seconds since 1970 as eight octets, the
/// highest first, if the node knew the date.
pub const LOADED: u32 = 0x103;
/// The family that somebody chose for windows. The object with it is no font.
pub const CHOSEN: u32 = 0x110;

/// The octets of a page of the store.
pub const PAGE: usize = 4096;

/// Why the store didn't do something.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Lost {
    /// The disk is full.
    NoSpace,
    /// What is on the disk isn't what was written.
    Damaged,
    /// The disk can't read or write at that place. Whether a change that ends so
    /// was kept shows later.
    Broken,
    /// It gave no answer, and may have done it.
    Unsure,
    /// It can't now, and did nothing.
    Away,
}

impl Lost {
    /// Whether a change may have been kept all the same.
    const fn may_be_done(self) -> bool {
        matches!(self, Self::Unsure | Self::Broken)
    }

    /// Whether it is about that one object, and others can be read.
    const fn is_of_one(self) -> bool {
        matches!(self, Self::Damaged | Self::Broken)
    }
}

/// The objects that a search found.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Listed {
    pub objects: Vec<Id>,
    /// A part of the list can't be read, so there may be others.
    pub missing: bool,
}

/// The service's objects in the node's store.
pub trait Store {
    /// A new piece of work begins. All its calls have one limit in time.
    fn begin(&mut self);
    fn objects(&mut self) -> Result<Listed, Lost>;
    /// Makes an object with a new ID, all zeros.
    fn create(&mut self, octets: usize) -> Result<Id, Lost>;
    /// None if there is no such attribute, or no such object.
    fn attribute(&mut self, object: &Id, attribute: u32) -> Result<Option<Vec<u8>>, Lost>;
    fn set_attribute(&mut self, object: &Id, attribute: u32, value: &[u8]) -> Result<(), Lost>;
    /// Adds the page's octets to `into`, as many as the object has there, and
    /// answers the object's size. [`Lost::Damaged`] if it ends before that page.
    fn read_page(&mut self, object: &Id, page: u32, into: &mut Vec<u8>) -> Result<u64, Lost>;
    fn write_page(&mut self, object: &Id, page: u32, octets: &[u8]) -> Result<(), Lost>;
    fn delete(&mut self, object: &Id) -> Result<(), Lost>;
    /// Drops what wasn't committed. It is well if there is no such object.
    fn revert(&mut self, object: &Id) -> Result<(), Lost>;
    /// Keeps all changes of these, or none.
    fn commit(&mut self, objects: &[Id]) -> Result<(), Lost>;
}

/// A font's file.
#[derive(Debug)]
pub enum File {
    /// In the initial image, which stays mapped.
    Image(&'static [u8]),
    Heap(Vec<u8>),
}

impl AsRef<[u8]> for File {
    fn as_ref(&self) -> &[u8] {
        match self {
            Self::Image(file) => file,
            Self::Heap(file) => file,
        }
    }
}

/// What to do.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum What {
    Load {
        file: FileName,
        /// The person who wants it, and the date.
        by: Option<Id>,
        at: Option<i64>,
    },
    Remove(Name),
    Choose(Option<Name>),
}

/// What the thread that answers asks for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Job {
    /// Which files the font disk has.
    Look,
    Task(u32, What),
}

/// What it hears.
#[derive(Debug)]
pub enum News {
    /// This font is there now, instead of those.
    Passed {
        file: File,
        font: Box<Checked>,
        digest: Digest,
        shipped: bool,
        instead_of: Vec<Digest>,
    },
    /// These are gone.
    Gone(Vec<Digest>),
    /// So many files can't be used.
    Refused(u8),
    /// The family that somebody chose for windows.
    Chosen(Option<Name>),
    /// What there was at the start has been looked at.
    Done,
    Disk(DiskState, Vec<Offer>),
    Ended {
        task: u32,
        /// The family that it was about, as far as that is known.
        family: Option<Name>,
        problem: Option<Problem>,
    },
}

/// What the thread has around it.
pub trait Around {
    fn tell(&mut self, news: News);
    /// A line of the log.
    fn log(&mut self, line: fmt::Arguments<'_>);
    /// A check goes on for long. This is called now and then.
    fn rests(&mut self) {}
}

/// A font in the store.
#[derive(Clone, Copy, Debug)]
struct Kept {
    id: Id,
    digest: Digest,
    /// None if that can't be read.
    family: Option<Name>,
    octets: usize,
    /// None if it isn't used.
    about: Option<About>,
}

/// What ended a task, and the family that it was about.
#[derive(Clone, Copy, Debug)]
struct Failed(Problem, Option<Name>);

impl From<Problem> for Failed {
    fn from(problem: Problem) -> Self {
        Self(problem, None)
    }
}

/// The library (module docs).
#[derive(Debug)]
pub struct Library<S, W> {
    /// None on a node that keeps nothing.
    store: Option<S>,
    memory: Memory<W>,
    shipped: Vec<(About, Digest)>,
    /// Files of the image that aren't used.
    unused: u8,
    kept: Vec<Kept>,
    chosen: Option<(Id, Name)>,
    /// The store has what is remembered here, and nothing that isn't committed.
    is_synced: bool,
}

/// Why a file isn't taken, as the interface says it.
pub const fn problem(why: Unused) -> Problem {
    let why = match why {
        Unused::EndedTheRun => return Problem::ENDED_THE_SERVICE,
        Unused::Refused(why) => why,
    };
    match why {
        Refused::TooLong => Problem::FILE_TOO_LONG,
        Refused::Collection => Problem::COLLECTION,
        Refused::Compressed => Problem::WEB_FONT,
        Refused::Type1 => Problem::TYPE_1,
        Refused::NotAFont => Problem::NO_FONT,
        Refused::TooManyTables | Refused::Without(_) | Refused::Broken(_) => Problem::BROKEN,
        Refused::NoOutlines => Problem::NO_OUTLINES,
        Refused::NoCharacters => Problem::NO_CHARACTERS,
        Refused::NoName => Problem::NO_NAME,
        Refused::Letter(..) => Problem::LETTER,
        Refused::TooDear => Problem::TOO_DEAR,
    }
}

const fn unread(why: Unread) -> Problem {
    match why {
        Unread::NoDisk => Problem::NO_DISK,
        Unread::Unreadable => Problem::UNREADABLE,
        Unread::Changed => Problem::CHANGED,
        Unread::TooLong => Problem::FILE_TOO_LONG,
        Unread::NoMemory => Problem::TOO_LARGE,
    }
}

fn name(octets: &[u8]) -> Option<Name> {
    Name::new(core::str::from_utf8(octets).ok()?)
}

/// Whether two are the same family, weight and slant.
fn same_face(a: &About, b: &About) -> bool {
    a.family.is(b.family.as_str()) && (a.weight, a.italic) == (b.weight, b.italic)
}

impl<S: Store, W: Words> Library<S, W> {
    /// Nothing is known yet. `memory` says which files ended a run.
    pub fn new(store: Option<S>, memory: Memory<W>) -> Self {
        Self {
            store,
            memory,
            shipped: Vec::new(),
            unused: 0,
            kept: Vec::new(),
            chosen: None,
            is_synced: false,
        }
    }

    /// Whether [`Library::sync`] has to be called again.
    pub const fn wants_sync(&self) -> bool {
        self.store.is_some() && !self.is_synced
    }

    /// A file of the initial image. None says that it isn't there, or isn't what
    /// was built.
    pub fn shipped(
        &mut self,
        label: &str,
        file: Option<(&'static [u8], &Digest)>,
        around: &mut impl Around,
    ) {
        let Some((file, digest)) = file else {
            self.unused = self.unused.saturating_add(1);
            self.tell_refused(around);
            return;
        };
        match check(file, digest, &mut self.memory, || around.rests()) {
            Ok(font) => {
                self.shipped.push((font.about, *digest));
                around.tell(News::Passed {
                    file: File::Image(file),
                    font: Box::new(font),
                    digest: *digest,
                    shipped: true,
                    instead_of: Vec::new(),
                });
            }
            Err(why) => {
                around.log(format_args!("{label} is refused: {why}"));
                self.unused = self.unused.saturating_add(1);
                self.tell_refused(around);
            }
        }
    }

    /// Whether a font of this family came with the system.
    fn ships(&self, family: &Name) -> bool {
        let mut shipped = self.shipped.iter();
        shipped.any(|(about, _)| about.family.is(family.as_str()))
    }

    fn tell_refused(&self, around: &mut impl Around) {
        let kept = self.kept.iter().filter(|kept| kept.about.is_none()).count();
        let all = usize::from(self.unused) + kept;
        around.tell(News::Refused(u8::try_from(all).unwrap_or(u8::MAX)));
    }

    /// Finds out what the store has, and drops what was never committed. What
    /// wasn't known here is read, checked and told of, and what is gone too.
    pub fn sync(&mut self, around: &mut impl Around) -> Result<(), Lost> {
        let Some(store) = &mut self.store else {
            return Err(Lost::Away);
        };
        self.is_synced = false;
        store.begin();
        let Listed {
            mut objects,
            missing,
        } = store.objects()?;
        // Their numbers go up, so the order is that in which they were loaded.
        objects.sort_unstable();
        let (mut fonts, mut chosen) = (Vec::new(), None);
        for id in &objects {
            store.revert(id)?;
            let digest = match store.attribute(id, DIGEST) {
                // There is something, and it is no font that can be used.
                Err(why) if why.is_of_one() => Some(Vec::new()),
                digest => digest?,
            };
            if let Some(digest) = digest {
                fonts.push((*id, digest));
            } else if let Some(family) = store.attribute(id, CHOSEN)?
                && let Some(family) = name(&family)
            {
                chosen = Some((*id, family));
            }
        }
        if missing {
            around.log(format_args!(
                "a part of the store's list is damaged, so fonts may be missing"
            ));
        }
        if self.chosen != chosen && !(missing && chosen.is_none()) {
            self.chosen = chosen;
            around.tell(News::Chosen(chosen.map(|(_, family)| family)));
        }
        if !missing {
            self.forget(|kept| !fonts.iter().any(|(id, _)| *id == kept.id), around);
        }
        for (id, digest) in fonts {
            if !self.kept.iter().any(|kept| kept.id == id) {
                self.take_in(id, &digest, around)?;
            }
        }
        self.is_synced = true;
        Ok(())
    }

    /// Forgets those that are gone, and tells of them.
    fn forget(&mut self, is_gone: impl Fn(&Kept) -> bool, around: &mut impl Around) {
        let gone: Vec<_> = self.kept.iter().filter(|k| is_gone(k)).copied().collect();
        if gone.is_empty() {
            return;
        }
        self.kept.retain(|kept| !is_gone(kept));
        let used = gone.iter().filter(|kept| kept.about.is_some());
        around.tell(News::Gone(used.map(|kept| kept.digest).collect()));
        self.tell_refused(around);
    }

    /// Reads a stored font that isn't known yet, and has it used if it is good.
    fn take_in(&mut self, id: Id, digest: &[u8], around: &mut impl Around) -> Result<(), Lost> {
        let Some(store) = &mut self.store else {
            return Err(Lost::Away);
        };
        let family = match store.attribute(&id, FAMILY) {
            Err(why) if why.is_of_one() => None,
            family => family?,
        };
        let family = family.and_then(|octets| name(&octets));
        let label = family.as_ref().map_or("without a name", Name::as_str);
        let file = match read(store, &id) {
            Ok(file) => Some(file),
            Err(why) if why.is_of_one() => {
                if why == Lost::Broken {
                    around.log(format_args!("the disk can't read a stored font: {label:?}"));
                }
                None
            }
            Err(why) => return Err(why),
        };
        let digest = Digest::try_from(digest).ok();
        let is = |file: &Vec<u8>| Some(initfs::sha512(file)) == digest;
        let digest = digest.unwrap_or([0; 64]);
        let mut kept = Kept {
            id,
            digest,
            family,
            octets: file.as_ref().map_or(0, Vec::len),
            about: None,
        };
        // One with a shipped font's name came before that font did.
        if family.is_some_and(|family| self.ships(&family)) {
            around.log(format_args!(
                "a stored font has the name of one that came with the system: {label:?}"
            ));
            self.kept.push(kept);
            self.tell_refused(around);
            return Ok(());
        }
        let Some(file) = file.filter(is) else {
            around.log(format_args!(
                "a stored font isn't what was stored: {label:?}"
            ));
            self.kept.push(kept);
            self.tell_refused(around);
            return Ok(());
        };
        match check(&file, &digest, &mut self.memory, || around.rests()) {
            Ok(font) => {
                kept.about = Some(font.about);
                self.kept.push(kept);
                around.tell(News::Passed {
                    file: File::Heap(file),
                    font: Box::new(font),
                    digest,
                    shipped: false,
                    instead_of: Vec::new(),
                });
            }
            Err(why) => {
                around.log(format_args!("a stored font is refused: {label:?}: {why}"));
                self.kept.push(kept);
                self.tell_refused(around);
            }
        }
        Ok(())
    }

    /// Does what was asked for, and tells how it went.
    pub fn job(&mut self, job: Job, disk: &mut impl Disk, around: &mut impl Around) {
        let (task, what) = match job {
            Job::Task(task, what) => (task, what),
            Job::Look => {
                let (state, files) = match disk::offers(disk) {
                    Ok(files) => (DiskState::READY, files),
                    Err(Unread::NoDisk) => (DiskState::NONE, Vec::new()),
                    Err(_) => (DiskState::UNREADABLE, Vec::new()),
                };
                return around.tell(News::Disk(state, files));
            }
        };
        let done = match what {
            What::Load { file, by, at } => self.load(&file, (by, at), disk, around),
            What::Remove(family) => self.remove(family, around),
            What::Choose(family) => self.choose(family, around),
        };
        let (family, problem) = match done {
            Ok(family) => (family, None),
            Err(Failed(problem, family)) => (family, Some(problem)),
        };
        // Who asked for it is in the node manager's log.
        let of = family.as_ref().map_or("", Name::as_str);
        match (problem, what) {
            (Some(why), _) => around.log(format_args!(
                "task {task}: {of:?}: not done, problem {} of aspis.font",
                why.0
            )),
            (None, What::Load { file, .. }) => {
                around.log(format_args!("task {task}: {of:?} is loaded from {file:?}"));
            }
            (None, What::Remove(_)) => around.log(format_args!("task {task}: {of:?} is gone")),
            (None, What::Choose(None)) => {
                around.log(format_args!("task {task}: windows use the system's font"));
            }
            (None, What::Choose(Some(_))) => {
                around.log(format_args!("task {task}: {of:?} is chosen for windows"));
            }
        }
        around.tell(News::Ended {
            task,
            family,
            problem,
        });
    }

    /// The store, which has nothing that isn't committed.
    fn ready(&mut self, around: &mut impl Around) -> Result<&mut S, Problem> {
        if !self.is_synced {
            self.sync(around).map_err(|_| Problem::NOT_KEPT)?;
        }
        let store = self.store.as_mut().ok_or(Problem::NOT_KEPT)?;
        store.begin();
        Ok(store)
    }

    /// The end of a change. `prepared` is what came before the commit, and `set`
    /// the objects that it was about. If nobody knows whether the store kept it,
    /// the store is asked, and `is_done` says it then: `Ok(true)` is that the
    /// news of it were told already.
    fn end(
        &mut self,
        prepared: Result<(), Lost>,
        set: &[Id],
        around: &mut impl Around,
        is_done: impl FnOnce(&Self) -> bool,
    ) -> Result<bool, Problem> {
        let store = self.store.as_mut().ok_or(Problem::NOT_KEPT)?;
        let was_prepared = prepared.is_ok();
        let why = match prepared.and_then(|()| store.commit(set)) {
            Ok(()) => return Ok(false),
            Err(why) => why,
        };
        if was_prepared && why.may_be_done() {
            self.is_synced = false;
            return match self.sync(around) {
                Ok(()) if is_done(self) => Ok(true),
                Ok(()) => Err(Problem::NOT_KEPT),
                Err(_) => Err(Problem::UNSURE),
            };
        }
        for id in set {
            if store.revert(id).is_err() {
                self.is_synced = false;
            }
        }
        // It may have made an object whose ID nobody heard.
        if why.may_be_done() {
            self.is_synced = false;
        }
        Err(match why {
            Lost::NoSpace => Problem::NO_ROOM,
            _ => Problem::NOT_KEPT,
        })
    }

    fn load(
        &mut self,
        wanted: &FileName,
        by: (Option<Id>, Option<i64>),
        disk: &mut impl Disk,
        around: &mut impl Around,
    ) -> Result<Option<Name>, Failed> {
        // First of all, so that nobody waits for a file that can't be kept.
        self.ready(around)?;
        let offers = disk::offers(disk).map_err(unread)?;
        let offer = offers.iter().find(|offer| offer.name == *wanted);
        let offer = offer.ok_or(Problem::NO_FILE)?;
        let digest = offer.digest;
        let used = self.kept.iter().filter(|kept| kept.about.is_some());
        let mut used = used.map(|kept| &kept.digest);
        if used.any(|d| *d == digest) || self.shipped.iter().any(|(_, d)| *d == digest) {
            return Err(Problem::THERE_ALREADY.into());
        }
        let file = disk::read(disk, offer).map_err(unread)?;
        let font = check(&file, &digest, &mut self.memory, || around.rests());
        let font = font.map_err(|why| {
            around.log(format_args!("{wanted:?} is refused: {why}"));
            problem(why)
        })?;
        let about = font.about;
        let family = Some(about.family);
        // Otherwise a person could have all others, and the pad for passphrases
        // too, see letters that aren't the system's. In another weight too: a
        // system's font that lacks it would take the nearest there is.
        if self.ships(&about.family) {
            return Err(Failed(Problem::SHIPPED, family));
        }
        // The same file, if the stored one is damaged, and the same face.
        let goes = |kept: &Kept| {
            kept.digest == digest || kept.about.is_some_and(|a| same_face(&a, &about))
        };
        let (old, others): (Vec<&Kept>, Vec<&Kept>) = self.kept.iter().partition(|kept| goes(kept));
        if others.len() >= limits::LOADED {
            return Err(Failed(Problem::TOO_MANY, family));
        }
        let sum: usize = others.iter().map(|kept| kept.octets).sum();
        if sum + file.len() > limits::LOADED_OCTETS {
            return Err(Failed(Problem::TOO_LARGE, family));
        }
        let replaced: Vec<(Id, Digest)> = old.iter().map(|kept| (kept.id, kept.digest)).collect();

        let store = self.ready(around)?;
        let mut set = Vec::new();
        let prepared = store.create(file.len()).and_then(|id| {
            set.push(id);
            for (page, octets) in (0..).zip(file.chunks(PAGE)) {
                store.write_page(&id, page, octets)?;
            }
            store.set_attribute(&id, DIGEST, &digest)?;
            store.set_attribute(&id, FAMILY, about.family.as_str().as_bytes())?;
            store.set_attribute(&id, FILE, wanted.as_str().as_bytes())?;
            if let (Some(person), at) = by {
                let mut value = person.to_vec();
                value.extend(at.iter().flat_map(|at| at.to_be_bytes()));
                store.set_attribute(&id, LOADED, &value)?;
            }
            for (id, _) in &replaced {
                set.push(*id);
                store.delete(id)?;
            }
            Ok(())
        });
        let new = set.first().copied().unwrap_or_default();
        let is_told = self.end(prepared, &set, around, |this| {
            this.kept.iter().any(|kept| kept.id == new)
        });
        if is_told.map_err(|why| Failed(why, family))? {
            return Ok(family);
        }
        let was_unused = old_unused(&self.kept, &replaced);
        self.kept
            .retain(|kept| !replaced.iter().any(|(id, _)| *id == kept.id));
        self.kept.push(Kept {
            id: new,
            digest,
            family,
            octets: file.len(),
            about: Some(about),
        });
        around.tell(News::Passed {
            file: File::Heap(file),
            font: Box::new(font),
            digest,
            shipped: false,
            instead_of: replaced.iter().map(|(_, digest)| *digest).collect(),
        });
        if was_unused {
            self.tell_refused(around);
        }
        Ok(family)
    }

    fn remove(&mut self, family: Name, around: &mut impl Around) -> Result<Option<Name>, Failed> {
        self.ready(around)?;
        let is = |kept: &Kept| kept.family.is_some_and(|f| f.is(family.as_str()));
        let of: Vec<_> = self.kept.iter().filter(|k| is(k)).copied().collect();
        let Some(known) = of.first().and_then(|kept| kept.family) else {
            let mut shipped = self.shipped.iter().map(|(about, _)| about.family);
            let shipped = shipped.find(|f| f.is(family.as_str()));
            return Err(match shipped {
                Some(known) => Failed(Problem::SHIPPED, Some(known)),
                None => Failed(Problem::NO_FAMILY, Some(family)),
            });
        };
        let store = self.ready(around)?;
        let set: Vec<Id> = of.iter().map(|kept| kept.id).collect();
        let prepared = set.iter().try_for_each(|id| store.delete(id));
        let is_told = self.end(prepared, &set, around, |this| !this.kept.iter().any(is));
        if !is_told.map_err(|why| Failed(why, Some(known)))? {
            self.forget(is, around);
        }
        Ok(Some(known))
    }

    fn choose(
        &mut self,
        family: Option<Name>,
        around: &mut impl Around,
    ) -> Result<Option<Name>, Failed> {
        self.ready(around)?;
        let family = match family {
            None => None,
            Some(family) => {
                let shipped = self.shipped.iter().map(|(about, _)| about);
                let loaded = self.kept.iter().filter_map(|kept| kept.about.as_ref());
                let all = shipped.chain(loaded);
                let known = all.clone().find(|a| a.family.is(family.as_str()));
                let known = known.ok_or(Failed(Problem::NO_FAMILY, Some(family)))?;
                if !is_for_windows(all, family.as_str()) {
                    return Err(Failed(Problem::NOT_MONOSPACED, Some(known.family)));
                }
                Some(known.family)
            }
        };
        let before = self.chosen;
        if before.map(|(_, family)| family) == family {
            return Ok(family);
        }
        let store = self.ready(around)?;
        let mut set: Vec<Id> = before.iter().map(|(id, _)| *id).collect();
        let prepared = match (&family, before) {
            (None, Some((id, _))) => store.delete(&id),
            (None, None) => Ok(()),
            (Some(family), before) => {
                let id = match before {
                    Some((id, _)) => Ok(id),
                    None => store.create(0).inspect(|id| set.push(*id)),
                };
                id.and_then(|id| store.set_attribute(&id, CHOSEN, family.as_str().as_bytes()))
            }
        };
        let is_told = self.end(prepared, &set, around, |this| {
            this.chosen.map(|(_, family)| family) == family
        });
        if !is_told.map_err(|why| Failed(why, family))? {
            let id = set.first().copied().unwrap_or_default();
            self.chosen = family.map(|family| (id, family));
            around.tell(News::Chosen(family));
        }
        Ok(family)
    }
}

/// Whether one of those that go wasn't used.
fn old_unused(kept: &[Kept], replaced: &[(Id, Digest)]) -> bool {
    let goes = |kept: &&Kept| replaced.iter().any(|(id, _)| *id == kept.id);
    kept.iter().filter(goes).any(|kept| kept.about.is_none())
}

/// A stored file. [`Lost::Damaged`] if it can't be one.
fn read(store: &mut impl Store, id: &Id) -> Result<Vec<u8>, Lost> {
    let mut file = Vec::new();
    for page in 0.. {
        let size = store.read_page(id, page, &mut file)?;
        let size = usize::try_from(size).unwrap_or(usize::MAX);
        if size > limits::FILE || file.len() > size {
            return Err(Lost::Damaged);
        }
        if file.len() == size {
            break;
        }
        if file.len() != (page as usize + 1) * PAGE {
            return Err(Lost::Damaged);
        }
        // All at once, so that it isn't copied again and again.
        if page == 0 && file.try_reserve_exact(size - file.len()).is_err() {
            return Err(Lost::Away);
        }
    }
    Ok(file)
}
