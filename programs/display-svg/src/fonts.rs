// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The thread that fetches letters from the font service (C44a). It alone calls
//! that, and each of its calls may take as long as it likes: nobody waits for this
//! thread. The one that draws leaves its wishes in a ring, and takes what came out
//! of another.
//!
//! **Nothing that the service says is believed** (`aspis_text::fetch`).

use aspis_driver::Calls;
use aspis_driver::process::Log;
use aspis_log::fixed;
use aspis_rt::handoff::Ring;
use aspis_rt::slots::CSlot;
use aspis_session::Kernel;
use aspis_text::Wish;
use aspis_text::client::Client;
use aspis_text::fetch::{Fetcher, News};
use aspis_text::limits::WISHES;

use crate::shared::{AGAIN_NS, FONTS_ARENA, HEAP, now, ring};
use crate::threads::{Place, begin};

/// The name of the grant on the font service in the boot manifest. A node may
/// have none.
pub const GRANT: &str = "fonts";

/// The thread's stack: over twice the octets that were seen in use
/// (`screen-times`).
pub const STACK: u64 = 128 << 10;
/// For its session, and the eventcount that comes with it.
pub const SLOTS: u64 = 32;

/// What came and isn't taken yet. Each can be the largest block there is, so few
/// are on their way.
const NEWS: usize = 2;

pub static WISHED: Ring<Wish, WISHES> = Ring::new();
pub static CAME: Ring<News, NEWS> = Ring::new();
pub type Wishes = aspis_rt::handoff::Sender<'static, Wish, WISHES>;
pub type Came = aspis_rt::handoff::Receiver<'static, News, NEWS>;

pub struct Given {
    pub log: Log,
    pub grant: CSlot,
    pub wishes: aspis_rt::handoff::Receiver<'static, Wish, WISHES>,
    pub came: aspis_rt::handoff::Sender<'static, News, NEWS>,
    /// This thread's, and that of the one that draws.
    pub bell: CSlot,
    pub drawing: CSlot,
}

pub static GIVEN: Place<Given> = Place::new();

pub extern "C" fn thread(_: u64) -> ! {
    begin(&GIVEN, run)
}

fn run(calls: &Calls<'_>, g: Given) {
    assert!(HEAP.inner().claim(FONTS_ARENA), "no heap to fetch letters");
    let kernel = calls.kernel;
    let (mut wishes, mut came) = (g.wishes, g.came);
    let mut fetcher = Fetcher::new(Client::new(calls, g.grant));
    // What finds no place in the ring.
    let mut waits: Option<News> = None;
    loop {
        // Before all that it looks at: what comes later rings again.
        let seen = match kernel.count(g.bell) {
            Some(n) => n,
            None => panic!("the kernel refuses an eventcount"),
        };
        while fetcher.has_room()
            && let Some(wish) = wishes.receive()
        {
            fetcher.wish(wish, now());
        }
        if waits.is_none() {
            waits = fetcher.step(now());
            if let Some(news) = &waits {
                say(&g.log, news);
            }
        }
        let until = match waits.take().map(|news| came.send(news)) {
            Some(Ok(())) => {
                ring(&kernel, g.drawing);
                continue;
            }
            Some(Err(news)) => {
                waits = Some(news);
                now().saturating_add(AGAIN_NS)
            }
            None => fetcher.next(now()),
        };
        if until > now() {
            // It is rung, or its time has come.
            let until = Some(calls.timing.counts(until));
            let _ = kernel.wait_count(g.bell, seen.saturating_add(1), until);
        }
    }
}

/// The log hears which fonts there are, by their number alone, and when the
/// service goes away and comes back.
fn say(log: &Log, news: &News) {
    match news {
        News::Fonts(fonts, letters) => fixed!(
            log,
            INFO,
            "{} fonts are there now, and {} blocks of letters came with them",
            fonts.list.len(),
            letters.len()
        ),
        News::Away => fixed!(
            log,
            WARNING,
            "the font service doesn't answer, so letters that aren't here yet are \
             shown as others"
        ),
        News::Back => fixed!(log, INFO, "the font service answers again"),
        News::Answer(..) => {}
    }
}
