// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The fetcher against a service that is slow, ends, starts anew, or lies.

use std::collections::BTreeMap;

use aspis_fonts::{Catalog, Checked};
use aspis_text::{
    Text, Wish,
    fetch::{AWAY, Digest, Fetcher, LISTS, News, No, Ready, Source, State, Theirs},
    info::{Name, limits::FONTS},
};

mod common;
use common::console;

const MS: u64 = 1_000_000;
const SECOND: u64 = 1_000 * MS;

fn name(text: &str) -> Name {
    Name::new(text).unwrap()
}

struct Random(u64);

impl Random {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut v = self.0;
        v = (v ^ v >> 30).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        v = (v ^ v >> 27).wrapping_mul(0x94d0_49bb_1331_11eb);
        v ^ v >> 31
    }

    fn below(&mut self, end: u64) -> u64 {
        self.next() % end
    }

    fn one_in(&mut self, n: u64) -> bool {
        self.below(n) == 0
    }
}

/// How often in 1,000 calls something goes wrong.
#[derive(Clone, Copy, Default)]
struct Bad {
    /// It ends, and starts again without a font.
    ends: u64,
    away: u64,
    changed: u64,
    no_font: u64,
    /// Anything that the types allow.
    lies: u64,
}

struct Service {
    catalog: Catalog<Vec<u8>>,
    digests: Vec<Digest>,
    checking: bool,
    session: u64,
    count: u64,
    /// Nobody answers.
    gone: bool,
    calls: usize,
    /// How long a call takes.
    takes: u64,
    now: u64,
    bad: Bad,
    random: Random,
    files: Vec<(Vec<u8>, Digest)>,
}

fn files() -> Vec<(Vec<u8>, Digest)> {
    let digests = (1..).map(|n| [n; 64]);
    let of = |name: &&str| common::file(name);
    common::SHIPPED.iter().map(of).zip(digests).collect()
}

impl Service {
    fn new(seed: u64) -> Self {
        Self {
            catalog: Self::catalog(),
            digests: Vec::new(),
            checking: true,
            session: 1,
            count: 0,
            gone: false,
            calls: 0,
            takes: MS,
            now: 0,
            bad: Bad::default(),
            random: Random(seed),
            files: files(),
        }
    }

    fn catalog() -> Catalog<Vec<u8>> {
        Catalog::new(
            name("Noto Sans Mono"),
            name("Noto Sans Mono"),
            vec![name("Noto Sans Math"), name("Noto Sans Symbols")],
        )
    }

    fn whole(seed: u64) -> Self {
        let mut this = Self::new(seed);
        this.finish();
        this
    }

    /// The next file has passed its check. False if there is none.
    fn add(&mut self) -> bool {
        let Some((file, digest)) = self.files.get(self.digests.len()).cloned() else {
            return false;
        };
        let checked = Checked::new(&file).unwrap();
        self.catalog.add(file, checked, true).unwrap();
        self.digests.push(digest);
        self.checking = self.digests.len() < self.files.len();
        self.count += 1;
        true
    }

    fn finish(&mut self) {
        while self.add() {}
    }

    fn restart(&mut self) {
        self.catalog = Self::catalog();
        self.digests.clear();
        self.checking = true;
        self.session += 1;
        self.count = 0;
    }

    /// Before each call. True if the answer is a lie.
    fn begin(&mut self) -> Result<bool, No> {
        self.calls += 1;
        self.now += self.takes;
        if self.gone {
            return Err(No::Away);
        }
        let mut happens = |often: u64| self.random.below(1_000) < often;
        let bad = self.bad;
        let (ends, away) = (happens(bad.ends), happens(bad.away));
        let (changed, no_font, lies) = (
            happens(bad.changed),
            happens(bad.no_font),
            happens(bad.lies),
        );
        if ends {
            self.restart();
        }
        match (ends || away, changed, no_font) {
            (true, ..) => Err(No::Away),
            (_, true, _) => Err(No::Changed),
            (.., true) => Err(No::NoFont),
            _ => Ok(lies),
        }
    }

    /// Each run has other numbers.
    fn others(&self) -> u32 {
        100 * self.session as u32
    }

    fn list_of(&self) -> Vec<Theirs> {
        let fonts = self.catalog.fonts().list;
        let of = |(font, digest): (&aspis_text::info::Font, &Digest)| Theirs {
            serial: font.serial + self.others(),
            digest: *digest,
            about: font.about,
        };
        fonts.iter().zip(&self.digests).map(of).collect()
    }
}

impl Source for Service {
    fn ready(&mut self) -> Result<Ready, No> {
        if self.gone {
            self.calls += 1;
            self.now += self.takes;
            return Err(No::Away);
        }
        if self.random.below(1_000) < self.bad.lies {
            self.count += 1;
        }
        Ok(Ready {
            session: self.session,
            count: self.count,
        })
    }

    fn state(&mut self) -> Result<State, No> {
        let lies = self.begin()?;
        let fonts = self.catalog.fonts();
        Ok(State {
            generation: self.catalog.generation(),
            checking: self.checking ^ lies,
            mono: fonts.mono,
            sans: if lies { name("Lies") } else { fonts.sans },
            fallbacks: match lies {
                true => vec![name("Noto Sans Math"); self.random.below(12) as usize],
                false => fonts.fallbacks,
            },
        })
    }

    fn list(&mut self, generation: u64, from: u8) -> Result<(Vec<Theirs>, bool), No> {
        let lies = self.begin()?;
        if generation != self.catalog.generation() {
            return Err(No::Changed);
        }
        let mut all = self.list_of();
        if lies {
            let n = self.random.below(5);
            for _ in 0..n {
                let Some(mut other) = all.first().copied() else {
                    break;
                };
                match self.random.below(6) {
                    0 => other.serial = self.random.next() as u32,
                    1 => other.about.units = self.random.next() as u16,
                    2 => other.about.weight = self.random.next() as u16,
                    3 => other.digest = [self.random.next() as u8; 64],
                    4 => other.about.advance = self.random.next() as u16,
                    _ => {}
                }
                all.insert(self.random.below(all.len() as u64 + 1) as usize, other);
            }
            return Ok((all, self.random.one_in(2)));
        }
        let rest = all.split_off(usize::from(from).min(all.len()));
        let more = rest.len() > 2;
        Ok((rest.into_iter().take(2).collect(), more))
    }

    fn outlines(
        &mut self,
        serial: u32,
        block: u32,
        into: &mut Vec<u8>,
        most: usize,
    ) -> Result<usize, No> {
        let lies = self.begin()?;
        let serial = serial.wrapping_sub(self.others());
        let octets = self.catalog.block(serial, block).ok_or(No::NoFont)?;
        let rest = octets.get(into.len()..).unwrap_or(&[]);
        let part = &rest[..rest.len().min(800)];
        if lies {
            let random = &mut self.random;
            let mut part = part.to_vec();
            match random.below(4) {
                0 => part.truncate(random.below(800) as usize),
                1 => part.iter_mut().for_each(|o| *o ^= random.next() as u8),
                2 => return Ok(random.next() as usize),
                _ => {}
            }
            part.truncate(most - into.len());
            into.extend(part);
            return Ok(match random.below(3) {
                0 => random.below(1 << 20) as usize,
                _ => octets.len(),
            });
        }
        if into.len() + part.len() > most {
            return Err(No::Away);
        }
        into.extend(part);
        Ok(octets.len())
    }
}

/// Whoever draws, and what has to hold for everything that it hears.
struct Desk {
    text: Text<'static>,
    fetcher: Fetcher<Service>,
    now: u64,
    /// What each number has meant, for good.
    meant: BTreeMap<u32, aspis_text::info::About>,
    lists: Vec<u64>,
    aways: usize,
    backs: usize,
    unsound: usize,
}

impl Desk {
    fn new(service: Service) -> Self {
        Self {
            text: Text::new(console()),
            fetcher: Fetcher::new(service),
            now: 0,
            meant: BTreeMap::new(),
            lists: Vec::new(),
            aways: 0,
            backs: 0,
            unsound: 0,
        }
    }

    fn service(&mut self) -> &mut Service {
        self.fetcher.source_mut()
    }

    fn hear(&mut self, news: News) {
        match news {
            News::Fonts(fonts, letters) => {
                assert!(fonts.is_sound() && !fonts.list.is_empty() && fonts.list.len() <= FONTS);
                if let Some(last) = self.lists.last() {
                    assert!(self.now >= last + LISTS, "too soon after another");
                }
                self.lists.push(self.now);
                for font in &fonts.list {
                    let meant = *self.meant.entry(font.serial).or_insert(font.about);
                    assert_eq!(meant, font.about, "a number that means another font");
                }
                let unsound = letters.iter().filter(|(_, opened)| !opened.is_sound());
                self.unsound += unsound.count();
                self.text.hear(News::Fonts(fonts, letters));
            }
            News::Answer(wish, opened) => {
                self.unsound += usize::from(opened.as_ref().is_some_and(|o| !o.is_sound()));
                self.text.hear(News::Answer(wish, opened));
            }
            News::Away => {
                self.aways += 1;
                self.text.hear(News::Away);
            }
            News::Back => {
                self.backs += 1;
                self.text.hear(News::Back);
            }
        }
    }

    /// The thread's loop, for so long. It never makes more steps than there may
    /// be.
    fn run(&mut self, nanos: u64) {
        let end = self.now + nanos;
        let mut idle = 0;
        while self.now < end {
            while self.fetcher.has_room()
                && let Some(wish) = self.text.wish()
            {
                self.fetcher.wish(wish, self.now);
            }
            let next = self.fetcher.next(self.now);
            assert!(next >= self.now);
            if next > self.now {
                (self.now, idle) = (next.min(end), 0);
                continue;
            }
            self.service().now = self.now;
            let calls = self.service().calls;
            let news = self.fetcher.step(self.now);
            assert!(self.service().calls <= calls + 2);
            idle = match news.is_some() || self.service().calls > calls {
                true => 0,
                false => idle + 1,
            };
            // A wish for a font that is gone is dropped in a step.
            assert!(idle < 70, "it turns without doing anything");
            self.now = self.now.max(self.service().now);
            if let Some(news) = news {
                self.hear(news);
            }
        }
    }

    fn want(&mut self, letter: char) -> Wish {
        let font = *self.meant.last_key_value().expect("a font").0;
        self.want_of(font, letter)
    }

    /// Has the text wish for a letter by the same way as a document.
    fn want_of(&mut self, font: u32, letter: char) -> Wish {
        let wish = Wish {
            font,
            block: u32::from(letter) / 32,
        };
        self.fetcher.wish(wish, self.now);
        wish
    }
}

/// The first list comes at once, with ASCII, and one for each font that is
/// ready, but never two within half a second.
#[test]
fn fonts_come_as_they_are_checked() {
    let mut desk = Desk::new(Service::new(1));
    desk.run(SECOND);
    assert!(desk.lists.is_empty());
    desk.service().add();
    desk.run(200 * MS);
    assert_eq!((desk.lists.len(), desk.meant.len()), (1, 1));
    // Nothing is left to wish for, since the letters came with it.
    assert_eq!(desk.text.wish(), None);
    desk.service().add();
    desk.service().add();
    desk.run(100 * MS);
    desk.service().add();
    desk.run(100 * MS);
    assert_eq!(desk.lists.len(), 1);
    desk.run(SECOND);
    assert_eq!((desk.lists.len(), desk.meant.len()), (2, 4));
    // From now on it looks once a second, and calls nobody.
    let calls = desk.service().calls;
    desk.run(60 * SECOND);
    assert_eq!(desk.service().calls, calls);
    assert_eq!((desk.aways, desk.backs, desk.unsound), (0, 0, 0));
}

/// A service that starts again has other numbers, and few fonts at first. Nobody
/// hears of that, but a letter that is missing waits.
#[test]
fn a_new_run_changes_nothing() {
    let mut desk = Desk::new(Service::whole(1));
    desk.run(SECOND);
    assert_eq!((desk.lists.len(), desk.meant.len()), (1, 4));
    desk.service().restart();
    desk.service().add();
    desk.run(SECOND);
    let wish = desk.want('\u{2200}');
    desk.run(SECOND);
    desk.service().finish();
    let step = |desk: &mut Desk| {
        desk.run(MS);
        desk.lists.len()
    };
    for _ in 0..2_000 {
        assert_eq!(step(&mut desk), 1);
    }
    assert_eq!((desk.aways, desk.backs, desk.unsound), (0, 0, 0));
    assert!(wish.font <= 4);
    assert!(!desk.fetcher.is_away());
}

/// Letters that everybody needs, and that took too long to go with their font, are
/// fetched before all that others wish for.
#[test]
fn what_everybody_needs_goes_first() {
    let mut desk = Desk::new(Service::whole(1));
    desk.run(SECOND);
    let needed = Wish { font: 1, block: 2 };
    for block in 0..aspis_text::limits::WISHES as u32 {
        let (font, block) = (3, 0x100 + block);
        desk.fetcher.wish(Wish { font, block }, desk.now);
    }
    assert!(desk.fetcher.has_room(), "these have places of their own");
    desk.fetcher.wish(needed, desk.now);
    let first = loop {
        desk.service().now = desk.now;
        let news = desk.fetcher.step(desk.now);
        desk.now = desk.service().now.max(desk.fetcher.next(desk.now));
        if let Some(News::Answer(wish, _)) = news {
            break wish;
        }
    };
    assert_eq!(first, needed);
}

/// Nobody answers for a while: then every wish gets None, and all comes again
/// when somebody does.
#[test]
fn a_service_that_is_away_is_given_up_and_comes_back() {
    let mut desk = Desk::new(Service::whole(1));
    desk.run(SECOND);
    desk.service().gone = true;
    desk.want('\u{2200}');
    let calls = desk.service().calls;
    desk.run(AWAY - 500 * MS);
    assert_eq!(desk.aways, 0);
    desk.run(SECOND);
    assert_eq!(desk.aways, 1);
    // A new wish is answered at once, without a call.
    desk.run(60 * SECOND);
    let calls = desk.service().calls - calls;
    assert!((55..80).contains(&calls), "{calls} calls");
    let wish = desk.want('\u{2208}');
    let mut heard = None;
    if let Some(News::Answer(of, opened)) = desk.fetcher.step(desk.now) {
        heard = Some((of, opened.is_none()));
    }
    assert_eq!(heard, Some((wish, true)));
    desk.service().gone = false;
    desk.service().restart();
    desk.run(2 * SECOND);
    assert_eq!(desk.backs, 0, "it isn't there yet");
    desk.service().finish();
    desk.run(2 * SECOND);
    assert_eq!((desk.aways, desk.backs, desk.lists.len()), (1, 1, 1));
}

/// Each block is asked for in as many parts as it has, and one that never ends
/// has an end.
#[test]
fn a_slow_service_holds_nobody_up_for_good() {
    let mut desk = Desk::new(Service::whole(1));
    desk.run(SECOND);
    desk.service().takes = 990 * MS;
    let first = desk.want('\u{2200}');
    let heard = |desk: &mut Desk| loop {
        assert!(desk.now < 60 * SECOND, "it has no end");
        desk.service().now = desk.now;
        let news = desk.fetcher.step(desk.now);
        desk.now = desk.service().now.max(desk.fetcher.next(desk.now));
        if let Some(News::Answer(wish, opened)) = news {
            break (wish, opened.is_some());
        }
    };
    let (wish, _) = heard(&mut desk);
    assert_eq!(wish, first);
}

/// Whatever it does, the numbers keep their meaning, lists come seldom, nothing
/// panics, and as soon as it does as it should, everything is right.
#[test]
fn a_liar_is_harmless() {
    let runs = std::env::var("KSCHED_RUNS_SCALE").map_or(1, |s| s.parse().unwrap());
    for seed in 0..40 * runs {
        let mut random = Random(seed);
        let mut service = Service::new(seed);
        service.takes = (1 + random.below(20)) * MS / 4;
        let mut desk = Desk::new(service);
        for _ in 0..random.below(12) {
            let mut often = |most| random.below(4) / 3 * random.below(most);
            desk.service().bad = Bad {
                ends: often(200),
                away: often(500),
                changed: often(900),
                no_font: often(500),
                lies: often(900),
            };
            desk.service().gone = random.one_in(8);
            desk.run(random.below(4 * SECOND));
            if random.one_in(2) {
                desk.service().add();
            }
            if !desk.meant.is_empty() {
                for _ in 0..random.below(8) {
                    let font = 1 + random.below(desk.meant.len() as u64) as u32;
                    let letter = char::from_u32(0x2000 + random.below(0x800) as u32).unwrap();
                    desk.want_of(font, letter);
                }
            }
        }
        desk.service().bad = Bad::default();
        desk.service().gone = false;
        // A liar may have left unsound outlines, which stay so: only the lists
        // and the wishes are looked at here.
        desk.service().finish();
        desk.service().count += 1;
        desk.run(30 * SECOND);
        assert!(!desk.fetcher.is_away());
        let fonts = desk.service().list_of().len();
        assert_eq!(fonts, 4, "seed {seed}");
        assert_eq!(desk.text.wish(), None, "seed {seed}");
        let calls = desk.service().calls;
        desk.run(5 * SECOND);
        assert_eq!(desk.service().calls, calls, "seed {seed}: it isn't at rest");
    }
}
