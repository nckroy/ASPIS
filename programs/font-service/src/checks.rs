// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The main thread, once the other one runs: it checks the files of the image,
//! reads what people loaded from the node's store, and then does what it is asked
//! for, one thing after another. What it does is
//! [`Library`](aspis_fonts::library::Library)'s. This gives it the store, the font
//! disk, and the way to the other thread.
//!
//! **It alone calls other servers,** which may take long to answer. It calls them
//! from [`shares::CHECKS_PRIORITY`](aspis_fonts::shares::CHECKS_PRIORITY).

use core::fmt;
use core::sync::atomic::{AtomicU64, Ordering};

use aspis_call::limits::Timing;
use aspis_driver::process::{Log, sleep_ms};
use aspis_fonts::library::{Around, Library, News};
use aspis_fonts::loading::{Memory, WORDS, Words};
use aspis_fonts::shipped;
use aspis_rt::handoff::Handoff;
use aspis_rt::id;
use aspis_rt::interfaces::address_space::v1 as space;
use aspis_rt::kernel::AddressSpace;
use aspis_rt::slots::{CSlot, Slots};
use aspis_rt::window::Rw;
use aspis_session::{Caller, Kernel, Rt, Space};
use initfs::{Error, Image, Kind};

use crate::answers::{Receiver, Sender};
use crate::{CHECKS_ARENA, HEAP, drive, store};

/// Slots of its own: for its sessions, and for what an object or a disk brings.
pub const SLOTS: u64 = 32;
/// How long after a store that couldn't be read it is tried again, at first and
/// at the most. Each time it is twice as long.
const AGAIN: u64 = 5_000_000_000;
const AGAIN_MOST: u64 = 60_000_000_000;

pub struct Given {
    pub image: &'static [u8],
    pub page: Rw,
    pub log: Log,
    pub news: Sender,
    /// The other thread's, for when there are news.
    pub bell: CSlot,
    pub jobs: Receiver,
    /// This one's, for when there is a job.
    pub work: CSlot,
    pub slots: Slots,
    pub timing: Timing,
    pub store: Option<store::Parts>,
    pub disk: Option<drive::Parts>,
    /// The file in whose check a test's run is to end.
    #[cfg(aspis_test_build)]
    pub ends_in: &'static str,
    /// Whether a test has an image without fonts.
    #[cfg(aspis_test_build)]
    pub lacks_all: bool,
}

static GIVEN: Handoff<Given> = Handoff::new();
/// Whether there is something in it.
static BEGINS: AtomicU64 = AtomicU64::new(0);

/// Has the main thread check the files.
pub fn begin(given: Given) {
    if GIVEN.put(given).is_ok() {
        BEGINS.store(1, Ordering::Release);
        let _ = <AddressSpace as space::Calls>::word_wake(BEGINS.as_ptr() as u64, 1);
    }
}

/// The words of the page that outlives a run.
struct Page(Rw);

const _: () = assert!(WORDS * 8 <= 4096);

impl Words for Page {
    fn get(&self, at: usize) -> u64 {
        self.0.read_word(8 * at as u64).unwrap_or(0)
    }

    fn set(&mut self, at: usize, word: u64) {
        let written = self.0.write_word(8 * at as u64, word);
        debug_assert!(written, "a word that isn't in the page");
    }
}

/// The image, of whole pages. It is as long as its header says.
fn parse(pages: &'static [u8]) -> Image<'static> {
    let image = match Image::parse(pages) {
        Err(Error::LengthMismatch { declared, .. }) => {
            let len = usize::try_from(declared).unwrap_or(usize::MAX);
            Image::parse(pages.get(..len).unwrap_or(pages))
        }
        other => other,
    };
    match image {
        Ok(image) => image,
        Err(e) => panic!("the initial image: {e:?}"),
    }
}

/// What the library has around it.
struct Rest {
    kernel: Rt,
    log: Log,
    news: Sender,
    bell: CSlot,
    /// A test ends the run in the check that goes on.
    #[cfg(aspis_test_build)]
    ends: bool,
}

impl Around for Rest {
    fn tell(&mut self, news: News) {
        let mut news = news;
        // The other thread takes them as they come.
        while let Err(back) = self.news.send(news) {
            news = back;
            sleep_ms(1);
        }
        assert!(
            self.kernel.advance(self.bell),
            "the kernel refused the bell"
        );
    }

    fn log(&mut self, line: fmt::Arguments<'_>) {
        self.log.say(line);
    }

    fn rests(&mut self) {
        #[cfg(aspis_test_build)]
        if self.ends {
            panic!("a test ends the check of this file");
        }
    }
}

/// The main thread's work.
pub fn run() -> ! {
    while BEGINS.load(Ordering::Acquire) == 0 {
        // It returns at once if the word has changed.
        let _ = <AddressSpace as space::Calls>::word_wait(BEGINS.as_ptr() as u64, 8, 0, None);
    }
    let (Some(given), Some(kernel)) = (GIVEN.take(), Rt::new()) else {
        panic!("the thread that checks files was given nothing");
    };
    assert!(HEAP.inner().claim(CHECKS_ARENA), "no heap to check with");
    let mut slots = given.slots;
    let space = Space::new(&mut slots);
    let caller = Caller {
        kernel,
        space: &space,
        prefix: id::request_prefix,
        timing: given.timing,
    };
    let mut rest = Rest {
        kernel,
        log: given.log,
        news: given.news,
        bell: given.bell,
        #[cfg(aspis_test_build)]
        ends: false,
    };
    let store = given.store.map(|parts| store::Kept::new(&caller, parts));
    let mut disk = drive::Drive::new(&caller, given.disk);
    let mut library = Library::new(store, Memory::new(Page(given.page)));
    let image = parse(given.image);
    for name in shipped::FILES {
        let entry = image.entry(name).filter(|entry| entry.kind == Kind::Data);
        #[cfg(aspis_test_build)]
        let entry = entry.filter(|_| !given.lacks_all);
        if entry.is_none() {
            rest.log.say(format_args!("the image has no {name}"));
        }
        // The boot stub has looked at the whole image. This one costs little, and
        // says which file it is.
        let good = entry.filter(|entry| entry.verify());
        if entry.is_some() && good.is_none() {
            rest.log.say(format_args!("{name} isn't what was built"));
        }
        #[cfg(aspis_test_build)]
        {
            rest.ends = given.ends_in == name;
        }
        library.shipped(name, good.map(|e| (e.data, e.digest)), &mut rest);
    }
    #[cfg(aspis_test_build)]
    {
        rest.ends = given.ends_in == "loaded";
    }
    let (jobs, work) = (given.jobs, given.work);
    serve(&mut library, &mut disk, &mut rest, jobs, work, given.timing)
}

/// Reads the store, and does what comes, for good.
fn serve(
    library: &mut Library<store::Kept<'_>, Page>,
    disk: &mut drive::Drive<'_>,
    rest: &mut Rest,
    mut jobs: Receiver,
    work: CSlot,
    timing: Timing,
) -> ! {
    let kernel = rest.kernel;
    let (mut pause, mut is_done) = (AGAIN, false);
    let mut next = kernel.now();
    loop {
        // Its count first, so that a job that comes later ends the wait.
        let Some(seen) = kernel.count(work) else {
            panic!("the kernel refuses the bell for work");
        };
        if library.wants_sync() && kernel.now() >= next {
            match library.sync(rest) {
                Ok(()) => pause = AGAIN,
                Err(why) => {
                    rest.log
                        .say(format_args!("the node's store can't be read: {why:?}"));
                    next = kernel.now().saturating_add(timing.counts(pause));
                    pause = (2 * pause).min(AGAIN_MOST);
                }
            }
        }
        // What the store has comes later then, as a font does that is loaded.
        if !is_done {
            is_done = true;
            rest.tell(News::Done);
        }
        while let Some(job) = jobs.receive() {
            library.job(job, disk, rest);
            // Nobody has the disk's buffer while there is nothing to do.
            disk.close();
        }
        let until = library.wants_sync().then_some(next);
        // However it ends, there is a look at everything.
        let _ = kernel.wait_count(work, seen.saturating_add(1), until);
    }
}
