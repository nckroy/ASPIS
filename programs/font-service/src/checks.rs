// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The main thread, once the other one runs: it checks the files, one after
//! another, and hands over what passed.

use alloc::boxed::Box;

use aspis_driver::process::Log;
use aspis_driver::stay;
use aspis_fonts::loading::{Memory, WORDS, Words, check};
use aspis_fonts::service::Digest;
use aspis_fonts::{Checked, shipped};
use aspis_rt::handoff::Handoff;
use aspis_rt::interfaces::address_space::v1 as space;
use aspis_rt::kernel::AddressSpace;
use aspis_rt::slots::CSlot;
use aspis_rt::window::Rw;
use aspis_session::{Kernel, Rt};
use core::sync::atomic::{AtomicU64, Ordering};
use initfs::{Error, Image, Kind};

use crate::answers::Sender;
use crate::{CHECKS_ARENA, HEAP};

/// What the thread that answers hears.
pub enum News {
    Passed {
        file: &'static [u8],
        font: Box<Checked>,
        digest: Digest,
    },
    Refused,
    /// There is no other file.
    Done,
}

pub struct Given {
    pub image: &'static [u8],
    pub page: Rw,
    pub log: Log,
    pub news: Sender,
    pub bell: CSlot,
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
    let mut news = given.news;
    let mut tell = |what: News| {
        // There is room for one of each file, and for the last.
        const { assert!(shipped::FILES.len() < 8) };
        assert!(news.send(what).is_ok(), "no room for a font");
        assert!(kernel.advance(given.bell), "the kernel refused the bell");
    };
    let mut memory = Memory::new(Page(given.page));
    let image = parse(given.image);
    for name in shipped::FILES {
        let entry = image.entry(name).filter(|entry| entry.kind == Kind::Data);
        #[cfg(aspis_test_build)]
        let entry = entry.filter(|_| !given.lacks_all);
        let Some(entry) = entry else {
            given.log.say(format_args!("the image has no {name}"));
            tell(News::Refused);
            continue;
        };
        // The boot stub has looked at the whole image. This one costs little, and
        // says which file it is.
        if !entry.verify() {
            given.log.say(format_args!("{name} isn't what was built"));
            tell(News::Refused);
            continue;
        }
        let rests = || {
            #[cfg(aspis_test_build)]
            if given.ends_in == name {
                panic!("a test ends the check of this file");
            }
        };
        match check(entry.data, entry.digest, &mut memory, rests) {
            Ok(font) => tell(News::Passed {
                file: entry.data,
                font: Box::new(font),
                digest: *entry.digest,
            }),
            Err(why) => {
                given.log.say(format_args!("{name} is refused: {why}"));
                tell(News::Refused);
            }
        }
    }
    tell(News::Done);
    stay()
}
