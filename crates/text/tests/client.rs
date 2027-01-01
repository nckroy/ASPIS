// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The client and the real font service, over sessions on a fake kernel.

mod common;
#[path = "../../fonts/tests/common/served.rs"]
mod served;

use aspis_session::testing::{Fault, Op, Thread};
use aspis_text::{
    Text, Wish,
    client::Client,
    fetch::{Fetcher, News},
};
use common::{SHIPPED, console, file};
use served::{BIND, Site};

/// Nanoseconds of a count.
const MS: u64 = 1_000_000;

struct Desk {
    text: Text<'static>,
    fetcher: Fetcher<Client<'static, Thread>>,
    lists: usize,
    /// Whether each of the others that were heard is `Away`.
    aways: Vec<bool>,
}

impl Desk {
    fn new(site: &Site) -> Self {
        Self {
            text: Text::new(console()),
            fetcher: Fetcher::new(Client::new(&site.caller(), site.grant())),
            lists: 0,
            aways: Vec::new(),
        }
    }

    /// The thread's loop, for so many milliseconds.
    fn run(&mut self, site: &Site, millis: u64) {
        let end = site.node.now() + millis;
        for _ in 0..200_000 {
            while self.fetcher.has_room()
                && let Some(wish) = self.text.wish()
            {
                self.fetcher.wish(wish, site.node.now() * MS);
            }
            let now = site.node.now();
            if now >= end {
                return;
            }
            let next = self.fetcher.next(now * MS).div_ceil(MS);
            if next > now {
                site.node.pass(next.min(end) - now);
                continue;
            }
            match self.fetcher.step(now * MS) {
                Some(News::Fonts(fonts, letters)) => {
                    self.lists += 1;
                    assert!(self.text.set_fonts(fonts));
                    for (wish, opened) in letters {
                        assert!(opened.is_sound());
                        self.text.answer_opened(wish, Some(opened));
                    }
                    self.text.try_again();
                }
                Some(News::Answer(wish, opened)) => {
                    assert!(opened.as_ref().is_none_or(|opened| opened.is_sound()));
                    self.text.answer_opened(wish, opened);
                }
                Some(News::Away) => {
                    self.aways.push(true);
                    self.text.give_up();
                }
                Some(News::Back) => {
                    self.aways.push(false);
                    self.text.try_again();
                }
                None => {}
            }
        }
        panic!("it doesn't rest");
    }
}

fn serve(site: &Site, files: &[Vec<u8>]) {
    for file in files {
        site.add(file);
    }
    site.service.borrow_mut().checks(false);
}

fn files() -> Vec<Vec<u8>> {
    SHIPPED.iter().map(|name| file(name)).collect()
}

fn wish(letter: char) -> Wish {
    Wish {
        font: 3,
        block: u32::from(letter) / 32,
    }
}

#[test]
fn letters_come_over_one_session() {
    let site = Site::new();
    serve(&site, &files());
    let mut desk = Desk::new(&site);
    desk.run(&site, 1_000);
    assert_eq!((desk.lists, desk.text.wish()), (1, None));
    let called = site.called();
    assert_eq!(called.iter().filter(|m| **m == BIND).count(), 1);
    assert!(called.len() < 80, "{} calls", called.len());
    desk.fetcher.wish(wish('\u{2200}'), site.node.now() * MS);
    desk.run(&site, 1_000);
    assert!(!site.called().contains(&BIND));
    // It only looks at the eventcount now.
    desk.run(&site, 60_000);
    assert!(site.called().is_empty());
    drop(desk);
    site.check();
}

/// **At each call** the service ends, and starts again without a font. Its files
/// pass their check one after another, and in the end all is there. Nothing that
/// was there goes, and no slot is lost.
#[test]
fn the_service_may_end_at_any_call() {
    let files = files();
    let calls = {
        let site = Site::new();
        serve(&site, &files);
        let mut desk = Desk::new(&site);
        desk.run(&site, 1_000);
        site.called().len()
    };
    // The first calls end in every way that there is.
    let ways = (0..5).flat_map(|n| Fault::ALL.map(|fault| (n, fault)));
    for (n, fault) in ways.chain((5..calls).map(|n| (n, Fault::Exit))) {
        let mut site = Site::new();
        serve(&site, &files);
        let mut desk = Desk::new(&site);
        fails_at(&site.client, n, fault);
        // The call that fails is the last that this run gets.
        for _ in 0..1_000 {
            desk.run(&site, 1);
        }
        let lists = desk.lists;
        site.restart();
        desk.fetcher.wish(wish('\u{2200}'), site.node.now() * MS);
        for file in &files {
            site.add(file);
            desk.run(&site, 100);
        }
        site.service.borrow_mut().checks(false);
        desk.run(&site, 3_000);
        assert!(
            desk.lists >= 1 && desk.lists <= lists.max(1) + 1,
            "{n}, {fault:?}"
        );
        assert!(desk.aways.is_empty(), "{n}, {fault:?}");
        assert_eq!(desk.text.wish(), None, "{n}, {fault:?}");
        drop(desk);
        site.check();
    }
}

/// The client's call of this number gets no answer, as when its server ends.
fn fails_at(client: &Thread, n: usize, fault: Fault) {
    fn a_call(op: &Op) -> bool {
        matches!(op, Op::Call(_))
    }
    let again = client.clone();
    client.before(a_call, move || match n {
        0 => Some(fault),
        n => {
            fails_at(&again, n - 1, fault);
            None
        }
    });
}

#[test]
fn nobody_there_is_no_session_and_no_storm() {
    let mut site = Site::new();
    site.end();
    let mut desk = Desk::new(&site);
    desk.run(&site, 30_000);
    assert_eq!(desk.aways, [true]);
    let called = site.called();
    assert!((5..=35).contains(&called.len()), "{} calls", called.len());
    assert!(called.iter().all(|m| *m == BIND));
    site.restart();
    serve(&site, &files());
    desk.run(&site, 3_000);
    assert_eq!((desk.lists, desk.text.wish()), (1, None));
    drop(desk);
    site.check();
}
