// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! [`Fetcher`], how letters get here from the font service.
//!
//! It belongs to a thread that does nothing else, since each call waits for the
//! service. That thread calls [`Fetcher::step`] when [`Fetcher::next`] says so,
//! passes on what it hands out, and brings the wishes of [`Text`].
//! The thread that draws never waits: it takes what is there.
//!
//! **Nothing that the service says is believed.** Lists and outlines are held to
//! the limits of `aspis-font-info`, each answer has to fit the ones before it,
//! and whatever doesn't counts as no answer. However often the service says that
//! something is new, a list is handed over at most every [`LISTS`].
//!
//! **The service may end at any moment, and starts again.** Its fonts then have
//! other numbers, and come one after another, as it checks them. So:
//!
//! - **A font has a number of our own** as long as it is there, whatever the
//!   service calls it. It is known by its file's digest.
//! - **A shorter list waits** while the service is still checking files. Letters
//!   that are on the screen stay as they are.
//! - **Whoever wishes for a letter hears something in the end.** After [`AWAY`]
//!   without an answer the service counts as away ([`News::Away`]), and every
//!   wish is answered with None. When it is back, [`News::Back`] says so.
//!
//! **A new list brings the letters with it that everybody needs,** printable
//! ASCII. So text that is there never vanishes for a moment when a font comes.

use alloc::{collections::VecDeque, vec::Vec};

use aspis_font_info::{
    About, Font, Fonts, Name,
    limits::{BLOCK_OCTETS, FONTS},
};

use crate::{
    blocks::{Opened, Wish},
    limits::{FIRST, PRIMED, WISHES},
    text::{Text, at_once},
};

const MS: u64 = 1_000_000;
const SECOND: u64 = 1_000 * MS;

/// How long the service may give no answer before it counts as away, in
/// nanoseconds.
pub const AWAY: u64 = 3 * SECOND;
/// The least time between two lists that are handed over.
pub const LISTS: u64 = 500 * MS;
/// How often the service's eventcount is looked at, if nothing else is to be
/// done.
pub const LOOK: u64 = SECOND;
/// The same while the service is checking files.
pub const LOOK_SOON: u64 = 50 * MS;
/// How long to wait after a call that failed. It doubles each time.
const PAUSE: core::ops::RangeInclusive<u64> = 50 * MS..=SECOND;
/// How long one block may take. The largest one of the shipped fonts takes some
/// 50 calls.
const LONGEST: u64 = 10 * SECOND;
/// A part of a block has at least so many octets, if it isn't the last. The
/// service gives 800.
const LEAST: usize = 256;
/// How often a block is asked for of a font that the service then says it
/// doesn't have.
const TRIES: u8 = 3;
/// How often a list may change while it is read, before the wishes come first
/// and the list waits for [`LISTS`].
const CHANGES: u8 = 8;

/// A file's SHA-512 digest.
pub type Digest = [u8; 64];

/// Why there is no answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum No {
    /// The fonts have changed since the list was begun.
    Changed,
    /// The service has no font of this number.
    NoFont,
    /// It can't be reached, or says what can't be.
    Away,
}

/// The session with the service that there is now.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ready {
    /// Another one for each session. The service's numbers mean the same fonts
    /// within one.
    pub session: u64,
    /// What its eventcount says.
    pub count: u64,
}

/// What the service says of itself.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct State {
    pub generation: u64,
    pub checking: bool,
    pub mono: Name,
    pub sans: Name,
    pub fallbacks: Vec<Name>,
}

/// A font as the service has it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Theirs {
    pub serial: u32,
    pub digest: Digest,
    pub about: About,
}

/// The font service. Each call has an end of its own, a second at the most.
pub trait Source {
    /// The session that there is, or a new one. It makes no call if there is
    /// one.
    fn ready(&mut self) -> Result<Ready, No>;
    fn state(&mut self) -> Result<State, No>;
    /// The fonts from this place on, and whether there are more.
    fn list(&mut self, generation: u64, from: u8) -> Result<(Vec<Theirs>, bool), No>;
    /// Adds the octets of a block's outlines from `into.len()` on, at most `most`
    /// of them in all, and answers how many the whole block has.
    fn outlines(
        &mut self,
        serial: u32,
        block: u32,
        into: &mut Vec<u8>,
        most: usize,
    ) -> Result<usize, No>;
}

/// What whoever draws has to hear, in this order.
#[derive(Debug)]
pub enum News {
    /// These are the fonts from now on ([`Text::set_fonts`]), with the letters
    /// that everybody needs of those that are new. Whatever was answered with
    /// None is to be wished for again ([`Text::try_again`]).
    Fonts(Fonts, Vec<(Wish, Opened)>),
    /// The answer to a wish ([`Text::answer_opened`]).
    Answer(Wish, Option<Opened>),
    /// Nobody answers ([`Text::give_up`]).
    Away,
    /// Somebody answers again, and has the same fonts
    /// ([`Text::try_again`]).
    Back,
}

/// What whoever draws has to do once it has heard something ([`Text::hear`]).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Heard {
    /// Documents look again.
    pub letters: bool,
    /// Widths that were told may be others now.
    pub measures: bool,
}

impl Heard {
    #[must_use]
    pub const fn and(self, other: Self) -> Self {
        Self {
            letters: self.letters | other.letters,
            measures: self.measures | other.measures,
        }
    }
}

impl Text<'_> {
    /// Takes what a [`Fetcher`] says. It takes no longer than the letters that
    /// came with it.
    pub fn hear(&mut self, news: News) -> Heard {
        let (letters, fonts) = match news {
            News::Fonts(fonts, letters) => {
                // The fetcher hands over no list that isn't sound.
                let is_new = self.set_fonts(fonts);
                for (wish, opened) in letters {
                    self.bring(wish, opened);
                }
                (self.try_again() || is_new, is_new)
            }
            News::Answer(wish, opened) => (self.answer_opened(wish, opened), false),
            News::Away => (self.give_up(), false),
            News::Back => (self.try_again(), false),
        };
        Heard {
            letters,
            measures: self.widths_came() || fonts,
        }
    }
}

/// A font that was handed over.
#[derive(Clone, Copy, Debug)]
struct Mine {
    serial: u32,
    /// In this session. None if the service hasn't named it yet.
    theirs: Option<u32>,
    digest: Digest,
    about: About,
}

#[derive(Clone, Copy, Debug)]
struct Asked {
    wish: Wish,
    since: u64,
    tries: u8,
}

/// A block of which some parts are here.
#[derive(Debug)]
struct Parts {
    wish: Wish,
    /// The font's number at the service.
    theirs: u32,
    since: u64,
    octets: Vec<u8>,
    /// None before the first part.
    length: Option<usize>,
}

/// How far the list was read.
#[derive(Debug)]
enum Reading {
    /// It is to be read.
    State,
    List(State, Vec<Theirs>),
    /// All of it is here, and it may be handed over from this time on.
    Whole(Fonts, Vec<Mine>, u64),
    /// The letters that go with it are being fetched, the last one first.
    Letters {
        fonts: Fonts,
        mine: Vec<Mine>,
        wanted: Vec<Wish>,
        parts: Option<Parts>,
        there: Vec<(Wish, Opened)>,
        /// How many octets those have.
        primed: usize,
    },
}

/// See the module's documentation. All times are in nanoseconds.
#[derive(Debug)]
pub struct Fetcher<S> {
    source: S,
    session: Option<u64>,
    /// The eventcount's count at which the list was read last.
    seen: Option<u64>,
    /// When it was looked at.
    looked_at: u64,
    checking: bool,
    reading: Option<Reading>,
    /// How often the list has changed while it was read.
    changes: u8,
    /// A list that was ready was read once more, since there was a newer one.
    reread: bool,
    /// It isn't read before this.
    read_at: u64,

    /// Of the list that was handed over.
    mine: Vec<Mine>,
    given: Option<Fonts>,
    given_at: Option<u64>,
    /// The letters that were to go with it. One that took too long is wished for.
    primed: Vec<Wish>,
    /// The last number of our own.
    serial: u32,

    wishes: VecDeque<Asked>,
    parts: Option<Parts>,
    /// The next call is for a wish, if both a wish and the list wait.
    wish_first: bool,

    /// Since when every call has failed.
    failing: Option<u64>,
    away: bool,
    /// Some wish was answered with None that may be answered later.
    owes: bool,
    again_at: u64,
    pause: u64,
}

impl<S: Source> Fetcher<S> {
    /// Nothing is called yet.
    pub const fn new(source: S) -> Self {
        Self {
            source,
            session: None,
            seen: None,
            looked_at: 0,
            checking: false,
            reading: None,
            changes: 0,
            reread: false,
            read_at: 0,
            mine: Vec::new(),
            given: None,
            given_at: None,
            primed: Vec::new(),
            serial: 0,
            wishes: VecDeque::new(),
            parts: None,
            wish_first: false,
            failing: None,
            away: false,
            owes: false,
            again_at: 0,
            pause: *PAUSE.start(),
        }
    }

    /// Whether [`Fetcher::wish`] takes another one.
    pub fn has_room(&self) -> bool {
        self.wishes.len() < WISHES + FIRST
    }

    /// Fetches these letters some time. It is lost if there is no room.
    pub fn wish(&mut self, wish: Wish, now: u64) {
        if self.has_room() {
            self.wishes.push_back(Asked {
                wish,
                since: now,
                tries: 0,
            });
        }
    }

    /// Whether the service counts as away.
    pub const fn is_away(&self) -> bool {
        self.away
    }

    pub const fn source(&self) -> &S {
        &self.source
    }

    pub const fn source_mut(&mut self) -> &mut S {
        &mut self.source
    }

    fn theirs(&self, font: u32) -> Option<Option<u32>> {
        let mine = self.mine.iter().find(|mine| mine.serial == font)?;
        Some(mine.theirs)
    }

    /// Whether a wish can be asked for now, or needs no asking.
    fn is_due(&self, asked: &Asked, now: u64) -> bool {
        self.theirs(asked.wish.font) != Some(None) || now >= asked.since.saturating_add(AWAY)
    }

    /// When [`Fetcher::step`] has something to do next, if no wish comes.
    pub fn next(&self, now: u64) -> u64 {
        if self.away && !self.wishes.is_empty() {
            return now;
        }
        if now < self.again_at {
            let away = self.failing.filter(|_| !self.away);
            let away = away.map_or(u64::MAX, |since| since.saturating_add(AWAY));
            return self.again_at.min(away).max(now);
        }
        if self.parts.is_some() || self.wishes.iter().any(|asked| self.is_due(asked, now)) {
            return now;
        }
        let look = if self.checking { LOOK_SOON } else { LOOK };
        let mut next = self.looked_at.saturating_add(look);
        for asked in &self.wishes {
            next = next.min(asked.since.saturating_add(AWAY));
        }
        match &self.reading {
            Some(Reading::Whole(_, _, at)) => next.min(*at),
            Some(_) => next.min(self.read_at),
            None if self.seen.is_none() => next.min(self.read_at),
            None => next,
        }
        .max(now)
    }

    /// Makes at most one call, but for the bind of a new session, and says what
    /// there is to pass on.
    pub fn step(&mut self, now: u64) -> Option<News> {
        if let Some(since) = self.failing
            && !self.away
            && now >= since.saturating_add(AWAY)
        {
            (self.away, self.owes) = (true, true);
            self.wishes.clear();
            return Some(News::Away);
        }
        if self.away
            && let Some(asked) = self.wishes.pop_front()
        {
            return Some(News::Answer(asked.wish, None));
        }
        if now < self.again_at {
            return None;
        }
        self.looked_at = now;
        let ready = match self.source.ready() {
            Ok(ready) => ready,
            Err(_) => return self.failed(now),
        };
        if self.session != Some(ready.session) {
            self.session = Some(ready.session);
            self.mine.iter_mut().for_each(|mine| mine.theirs = None);
            (self.seen, self.reading, self.parts) = (None, None, None);
        }
        if self.reading.is_none() && self.seen != Some(ready.count) && now >= self.read_at {
            // The count was read before the state is.
            self.seen = Some(ready.count);
            self.reading = Some(Reading::State);
        }

        let waits = match &self.reading {
            Some(Reading::Whole(_, _, at)) => now < *at,
            Some(_) => false,
            None => true,
        };
        let wishes = self.parts.is_some() || self.wishes.iter().any(|a| self.is_due(a, now));
        let wish = wishes && (waits || self.wish_first);
        self.wish_first = !wish;
        let done = match (wish, waits) {
            (true, _) => self.fetch(now),
            (false, false) => self.read(now, ready.count),
            _ => return None,
        };
        match done {
            Ok(news) => news,
            Err(_) => self.failed(now),
        }
    }

    /// A call got no answer that can be used.
    fn failed(&mut self, now: u64) -> Option<News> {
        self.failing.get_or_insert(now);
        self.again_at = now.saturating_add(self.pause);
        self.pause = (2 * self.pause).min(*PAUSE.end());
        (self.reading, self.seen, self.parts) = (None, None, None);
        None
    }

    fn worked(&mut self) {
        self.failing = None;
        self.away = false;
        self.pause = *PAUSE.start();
    }

    /// The next part of a wish.
    fn fetch(&mut self, now: u64) -> Result<Option<News>, No> {
        if self.parts.is_none() {
            let due = |asked: &Asked| self.is_due(asked, now);
            // What everybody needs goes before all else.
            let first = |asked: &Asked| due(asked) && self.primed.contains(&asked.wish);
            let place = self.wishes.iter().position(first);
            let place = place.or_else(|| self.wishes.iter().position(due));
            let Some(asked) = place.and_then(|place| self.wishes.remove(place)) else {
                return Ok(None);
            };
            let theirs = match self.theirs(asked.wish.font) {
                // Whoever wished for it will hear that the font is gone, or has.
                None => return Ok(None),
                Some(None) => {
                    self.owes = true;
                    return Ok(Some(News::Answer(asked.wish, None)));
                }
                Some(Some(theirs)) => theirs,
            };
            // It stays the first one until it is here.
            self.wishes.push_front(asked);
            self.parts = Some(Parts::new(asked.wish, theirs, now));
        }
        let Some(parts) = &mut self.parts else {
            return Ok(None);
        };
        let (wish, theirs) = (parts.wish, parts.theirs);
        if parts.is_late(now) {
            self.parts = None;
            self.wishes.pop_front();
            return Ok(Some(News::Answer(wish, None)));
        }
        match parts.fetch(&mut self.source) {
            Ok(false) => Ok(None),
            Ok(true) => {
                let octets = self.parts.take().map(|parts| parts.octets);
                self.wishes.pop_front();
                self.worked();
                let about = self.mine.iter().find(|mine| mine.serial == wish.font);
                let opened = about.zip(octets);
                let opened = opened.map(|(mine, octets)| Opened::new(octets.into(), &mine.about));
                Ok(opened.map(|opened| News::Answer(wish, Some(opened))))
            }
            Err(No::NoFont) => {
                self.parts = None;
                // The list is read again, which says how the service calls it now.
                self.seen = None;
                for mine in &mut self.mine {
                    mine.theirs = mine.theirs.filter(|number| *number != theirs);
                }
                let Some(mut asked) = self.wishes.pop_front() else {
                    return Ok(None);
                };
                asked.tries += 1;
                if asked.tries >= TRIES {
                    return Ok(Some(News::Answer(wish, None)));
                }
                self.wishes.push_back(asked);
                Ok(None)
            }
            Err(no) => Err(no),
        }
    }

    /// The next step of the list.
    fn read(&mut self, now: u64, count: u64) -> Result<Option<News>, No> {
        match self.reading.take() {
            None => Ok(None),
            Some(Reading::State) => {
                let state = self.source.state()?;
                self.reading = Some(Reading::List(state, Vec::new()));
                Ok(None)
            }
            Some(Reading::List(state, mut list)) => {
                // Those that were passed over count too.
                let from = u8::try_from(list.len()).map_err(|_| No::Away)?;
                match self.source.list(state.generation, from) {
                    Ok((some, more)) if some.is_empty() && more => Err(No::Away),
                    Ok((some, more)) => {
                        list.extend(some);
                        if more && list.len() < FONTS {
                            self.reading = Some(Reading::List(state, list));
                            return Ok(None);
                        }
                        list.truncate(FONTS);
                        self.changes = 0;
                        self.worked();
                        Ok(self.weigh(state, list, now))
                    }
                    Err(No::Changed) => {
                        self.seen = None;
                        self.changes += 1;
                        if self.changes >= CHANGES {
                            self.changes = 0;
                            self.read_at = now.saturating_add(LISTS);
                        }
                        Ok(None)
                    }
                    Err(no) => Err(no),
                }
            }
            Some(Reading::Whole(fonts, mine, at)) => {
                if now < at {
                    self.reading = Some(Reading::Whole(fonts, mine, at));
                    return Ok(None);
                }
                if self.seen != Some(count) && !self.reread {
                    // There is a newer one. It isn't put off again and again.
                    (self.seen, self.reread) = (Some(count), true);
                    self.reading = Some(Reading::State);
                    return Ok(None);
                }
                let mut wanted: Vec<_> = at_once(&fonts).collect();
                wanted.retain(|wish| !self.primed.contains(wish));
                wanted.sort_unstable();
                wanted.dedup();
                self.reading = Some(Reading::Letters {
                    fonts,
                    mine,
                    wanted,
                    parts: None,
                    there: Vec::new(),
                    primed: 0,
                });
                Ok(None)
            }
            Some(Reading::Letters {
                fonts,
                mine,
                mut wanted,
                mut parts,
                mut there,
                mut primed,
            }) => {
                if parts.is_none() {
                    // Past so many octets the rest comes when it is wished for.
                    let wish = wanted.pop().filter(|_| primed < PRIMED);
                    let Some(wish) = wish else {
                        return Ok(Some(self.hand_over(fonts, mine, there, now)));
                    };
                    let theirs = mine.iter().find(|mine| mine.serial == wish.font);
                    let theirs = theirs.and_then(|mine| mine.theirs).ok_or(No::Away)?;
                    parts = Some(Parts::new(wish, theirs, now));
                }
                // Whoever draws will wish for one that takes too long.
                parts = parts.filter(|parts| !parts.is_late(now));
                if let Some(some) = &mut parts {
                    match some.fetch(&mut self.source) {
                        Ok(false) => {}
                        Ok(true) => {
                            let about = mine.iter().find(|mine| mine.serial == some.wish.font);
                            if let Some(mine) = about {
                                primed += some.octets.len();
                                let octets = core::mem::take(&mut some.octets);
                                there.push((some.wish, Opened::new(octets.into(), &mine.about)));
                            }
                            parts = None;
                        }
                        Err(No::NoFont) => {
                            // It was in the list a moment ago.
                            self.seen = None;
                            self.read_at = now.saturating_add(LISTS);
                            return Ok(None);
                        }
                        Err(no) => return Err(no),
                    }
                }
                self.reading = Some(Reading::Letters {
                    fonts,
                    mine,
                    wanted,
                    parts,
                    there,
                    primed,
                });
                Ok(None)
            }
        }
    }

    /// A whole list is here.
    fn weigh(&mut self, state: State, list: Vec<Theirs>, now: u64) -> Option<News> {
        self.checking = state.checking;
        self.read_at = now.saturating_add(LOOK_SOON);
        let mut new: Vec<Mine> = Vec::with_capacity(list.len());
        let mut serial = self.serial;
        for theirs in list {
            let same = |mine: &Mine| mine.digest == theirs.digest && mine.about == theirs.about;
            let twice = |mine: &Mine| mine.theirs == Some(theirs.serial) || same(mine);
            if !theirs.about.is_sound() || new.iter().any(twice) {
                continue;
            }
            let own = match self.mine.iter().find(|mine| same(mine)) {
                Some(mine) => mine.serial,
                None => {
                    // None is ever used twice.
                    let Some(next) = serial.checked_add(1) else {
                        continue;
                    };
                    serial = next;
                    next
                }
            };
            new.push(Mine {
                serial: own,
                theirs: Some(theirs.serial),
                digest: theirs.digest,
                about: theirs.about,
            });
        }
        // Those that stay can be asked for from now on.
        for mine in &mut self.mine {
            let there = new.iter().find(|new| new.serial == mine.serial);
            mine.theirs = there.and_then(|there| there.theirs);
        }
        let has_all = self.mine.iter().all(|mine| mine.theirs.is_some());
        if state.checking && !has_all {
            return None;
        }
        let fonts = Fonts {
            list: (new.iter())
                .map(|mine| Font {
                    serial: mine.serial,
                    about: mine.about,
                })
                .collect(),
            mono: state.mono,
            sans: state.sans,
            fallbacks: state.fallbacks,
        };
        // Without a font the letters stay as they are.
        if fonts.list.is_empty() || !fonts.is_sound() {
            return None;
        }
        if self.given.as_ref() == Some(&fonts) {
            return core::mem::take(&mut self.owes).then_some(News::Back);
        }
        self.serial = serial;
        let at = self.given_at.map_or(now, |at| at.saturating_add(LISTS));
        self.reading = Some(Reading::Whole(fonts, new, at));
        None
    }

    fn hand_over(
        &mut self,
        fonts: Fonts,
        mine: Vec<Mine>,
        there: Vec<(Wish, Opened)>,
        now: u64,
    ) -> News {
        self.primed = at_once(&fonts).collect();
        self.given = Some(fonts.clone());
        self.given_at = Some(now);
        self.reread = false;
        self.mine = mine;
        self.owes = false;
        self.worked();
        News::Fonts(fonts, there)
    }
}

impl Parts {
    const fn new(wish: Wish, theirs: u32, now: u64) -> Self {
        Self {
            wish,
            theirs,
            since: now,
            octets: Vec::new(),
            length: None,
        }
    }

    /// Whether it takes too long.
    const fn is_late(&self, now: u64) -> bool {
        now > self.since.saturating_add(LONGEST)
    }

    /// Fetches the next part. True when all are here.
    fn fetch(&mut self, source: &mut impl Source) -> Result<bool, No> {
        let before = self.octets.len();
        let most = self.length.unwrap_or(BLOCK_OCTETS);
        let length = source.outlines(self.theirs, self.wish.block, &mut self.octets, most)?;
        let now = self.octets.len();
        let same = self.length.is_none_or(|before| before == length);
        if !same || length > BLOCK_OCTETS || now > length || now < length && now - before < LEAST {
            return Err(No::Away);
        }
        if self.length.is_none() {
            self.octets.reserve_exact(length - now);
        }
        self.length = Some(length);
        Ok(now == length)
    }
}
