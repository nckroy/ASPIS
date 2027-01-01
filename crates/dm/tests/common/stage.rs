// SPDX-FileCopyrightText: 2026-2027 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Display SVG for dm's tests, behind dm's own trait.
//!
//! **The half that takes keys is the real one in every test:** its modes, its
//! rates, its limits, its events and their encoding. The half that draws is one
//! of two:
//!
//! - [`Half::Real`]: the real one, with real documents and pictures.
//! - [`Half::Small`]: a model with real documents and no pictures, for seeded
//!   runs. It does each batch, and says that the pad is shown once it has all.
//!
//! **The letters are those of `aspis-text`,** as in the program. Without a font they
//! are the console's in the cells that the real ones will have. [`Stage::fonts`]
//! brings the shipped fonts, or others.

#![allow(dead_code, reason = "not every test uses all of it")]

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use aspis_call::{
    stream::{BatchWriter, StreamBatch, StreamEntry},
    streams::Pulled,
};
use aspis_display_svg::{
    Action, Cursor, Desk, Font, Key as Pressed, Kind as Made, MANAGER, Mode, NotDone, Owner, PIXEL,
    Pictures, Point, Refusal, Size, Studio, Svg, ToDesk, ToStudio, Turn, Unchanged, Under, Whose,
    Width, arrivals::Arrivals, batch,
};
use aspis_dm::{
    heard::{on_screen, on_surface},
    order::{Next, Order, pulls},
    screen::{Answer, Display, Kind, No},
    windows::Area,
};
use aspis_interfaces::aspis::{
    screen::v1::types as screens,
    surface::v1::types::{Modifiers, PointerAction},
};
use aspis_raster::Format;
use aspis_svg::{Document, FontFamily, Op, Style, Tools};
use aspis_text::{Opened, Text, fetch::News};

pub use aspis_dm::heard::Heard;

#[path = "../../../text/tests/common/mod.rs"]
pub mod text;

use text::Files;

pub const DM: u64 = 100;
pub const F12: u32 = 0x7_0045;

type Real = Studio<Svg<Text<'static>>>;

thread_local! {
    /// Whether dm's own code runs now, and not this test's.
    pub static INSIDE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Until this is dropped it is this test's code that runs.
struct Outside(bool);

impl Outside {
    fn new() -> Self {
        Self(INSIDE.replace(false))
    }
}

impl Drop for Outside {
    fn drop(&mut self) {
        INSIDE.set(self.0);
    }
}

/// The model of the half that draws.
pub struct Small {
    tools: Tools<Text<'static>>,
    documents: BTreeMap<u64, (Made, Document)>,
    changes: VecDeque<(u64, u64, Vec<u8>)>,
    epoch: Option<u64>,
    clients: bool,
    hit: Option<(u64, i32, i32)>,
    placed: BTreeSet<u64>,
    /// The root's last change, if nobody was told yet that it is on the screen.
    shows: Option<(u64, u64)>,
    /// How often widths may have changed.
    generation: u32,
    out: VecDeque<ToDesk>,
}

impl Small {
    fn new() -> Self {
        Self {
            tools: Tools::new(Text::new(text::console())).unwrap(),
            documents: BTreeMap::new(),
            changes: VecDeque::new(),
            epoch: None,
            clients: false,
            hit: None,
            placed: BTreeSet::new(),
            shows: None,
            generation: 0,
            out: VecDeque::new(),
        }
    }

    fn take(&mut self, m: ToStudio) {
        match m {
            ToStudio::Create {
                surface,
                kind,
                size,
                ..
            } => {
                let document = Document::new(size, kind == Made::Root);
                self.documents.insert(surface, (kind, document));
            }
            ToStudio::Close { surface } => {
                self.documents.remove(&surface);
                self.placed.remove(&surface);
                self.changes.retain(|(s, ..)| *s != surface);
                self.out.push_back(ToDesk::Gone { surface });
            }
            ToStudio::Resize { surface, size } => {
                if let Some((_, document)) = self.documents.get_mut(&surface) {
                    document.resize(size, self.tools.letters());
                }
            }
            ToStudio::Change {
                surface,
                number,
                batch,
            } => self.changes.push_back((surface, number, batch.0.clone())),
            ToStudio::Measure {
                surface,
                number,
                question,
            } => {
                let (_, document) = self.documents.get(&surface).unwrap();
                let style = Style {
                    font_family: question.font.family,
                    font_size: aspis_raster::Num::from_raw(question.font.size),
                    font_weight: question.font.weight,
                    ..Style::INITIAL
                };
                let text = std::str::from_utf8(&question.text.0).unwrap();
                let is = document.measure(self.tools.letters(), &style, text, None);
                let width = Width {
                    width: is.width.raw(),
                    letter: is.letter,
                    monospaced: is.line.monospaced,
                    ascent: is.line.ascent.raw(),
                    descent: is.line.descent.raw(),
                };
                self.out.push_back(ToDesk::Measured {
                    surface,
                    number,
                    width,
                });
            }
            ToStudio::Show { epoch, clients } => {
                self.epoch = Some(epoch);
                self.clients = clients;
            }
            ToStudio::Hit { ticket, x, y } => self.hit = Some((ticket, x, y)),
            _ => {}
        }
    }

    /// What the studio does with it.
    fn hear(&mut self, news: impl IntoIterator<Item = News>) {
        for news in news {
            let heard = self.tools.letters_mut().hear(news);
            if heard.letters {
                for (_, document) in self.documents.values_mut() {
                    document.refresh(self.tools.letters());
                }
            }
            if heard.measures {
                self.generation += 1;
                self.out.push_back(ToDesk::Fonts {
                    generation: self.generation,
                });
            }
        }
    }

    fn root(&self) -> Option<(u64, &Document)> {
        let mut all = self.documents.iter();
        let root = all.find(|(_, (kind, _))| *kind == Made::Root);
        root.map(|(surface, (_, document))| (*surface, document))
    }

    /// The surfaces that the root document shows, the topmost last.
    fn shown(&self) -> Vec<(u64, aspis_raster::PixelRect)> {
        let mut all = Vec::new();
        if let Some((_, root)) = self.root() {
            root.placed(&mut |p| all.push((p.surface, p.covers)));
        }
        all
    }

    /// Does one thing. False if there is nothing to do. Nothing gets to the
    /// screen while that is dark.
    fn turn(&mut self, is_dark: bool) -> bool {
        if let Some((surface, number, batch)) = self.changes.pop_front() {
            let (kind, document) = self.documents.get_mut(&surface).unwrap();
            if *kind == Made::Root {
                self.shows = Some((surface, number));
            }
            let sent = batch::Sent(&batch);
            let answer = match document.prepare(&sent, 2 << 20, self.tools.letters()) {
                Ok(prepared) => {
                    prepared.keep();
                    Ok(())
                }
                Err(no) => panic!("dm sent something bad: {no:?}"),
            };
            self.out.push_back(ToDesk::Changed {
                surface,
                number,
                answer,
            });
            let now: BTreeSet<u64> = self.shown().into_iter().map(|(s, _)| s).collect();
            let known: Vec<u64> = self.documents.keys().copied().collect();
            for surface in known {
                let placed = now.contains(&surface);
                if placed != self.placed.contains(&surface) {
                    self.out.push_back(ToDesk::Placed { surface, placed });
                }
            }
            self.placed = now;
            return true;
        }
        if !is_dark && let Some((surface, change)) = self.shows.take() {
            self.out.push_back(ToDesk::Shown { surface, change });
            return true;
        }
        if let Some((ticket, x, y)) = self.hit.take() {
            let at = aspis_raster::Point::new(
                aspis_raster::Num::from_raw(x),
                aspis_raster::Num::from_raw(y),
            );
            let root = self.documents.iter().find(|(_, d)| d.0 == Made::Root);
            let under = root.map(|(root, (_, document))| {
                let hit = document.hit(&mut self.tools, at);
                let inside = hit.and_then(|hit| hit.shows);
                let inside = inside.filter(|i| self.documents.contains_key(&i.surface));
                let (surface, x, y) = inside.map_or((*root, x, y), |inside| {
                    (inside.surface, inside.at.x.raw(), inside.at.y.raw())
                });
                Under {
                    surface,
                    x,
                    y,
                    element: None,
                }
            });
            self.out.push_back(ToDesk::Hit { ticket, under });
            return true;
        }
        if let Some(epoch) = self.epoch.take() {
            let is_pad = |s: &u64| self.documents.get(s).is_some_and(|d| d.0 == Made::Pad);
            if let Some(surface) = self.placed.iter().copied().find(is_pad) {
                self.out.push_back(ToDesk::PadShown { surface, epoch });
            }
        }
        false
    }
}

pub enum Half {
    Real(Box<(Real, Pictures<Text<'static>>)>),
    Small(Box<Small>),
}

/// Somebody who reads events, up to a position.
#[derive(Clone, Copy)]
struct Reader {
    whose: Option<u64>,
    cookie: u64,
    after: u64,
}

type Meanwhile = Box<dyn FnMut(&mut Desk<u8>)>;

pub struct Stage {
    pub desk: Desk<u8>,
    pub half: Half,
    readers: Vec<Reader>,
    /// What was pulled, in the order in which it was typed.
    order: Order<Heard>,
    /// What happens before each pull, for the runs that try that.
    pub meanwhile: Option<Meanwhile>,
    /// The fonts that the node has. Their letters come as Display SVG asks for them.
    files: Option<Files>,
    /// The blocks of 32 letters that it asked the font service for.
    pub asked: BTreeSet<u32>,
    /// How many times dm asked how wide the letters are.
    pub measured: u64,
    /// How many changes, operations and octets went over, by surface.
    pub sent: BTreeMap<u64, (u64, u64, u64)>,
    /// How often a change had to wait: `Later`.
    pub later: u64,
    /// The surfaces with a change that has no answer yet.
    under_way: BTreeSet<u64>,
    /// The next changes are refused or held back, for the runs that try that.
    pub refuse: u32,
    /// Nothing gets to the glass, as while the display's driver is gone. What is
    /// drawn waits for it.
    pub is_dark: bool,
    /// A whole frame waits for the glass.
    waits: bool,
    /// What came of each `focus`.
    pub focused: u64,
    /// Where the half that draws shows the text cursor, and in which surface, as it
    /// was told last.
    pub cursor: Option<(u64, Cursor)>,
    pub now: u64,
}

fn size(wide: i32, high: i32) -> Size {
    Size {
        width: wide.max(0) as u32,
        height: high.max(0) as u32,
    }
}

impl Stage {
    pub fn new(half: Half, wide: i32, high: i32) -> Self {
        let mut desk = Desk::new();
        desk.set_screen(size(wide, high));
        desk.make_console(size(wide, high)).unwrap();
        let by = Owner {
            badge: DM,
            session: 1,
            grant: 1,
        };
        desk.open(by).unwrap();
        let mut stage = Self {
            desk,
            half,
            readers: Vec::new(),
            order: Order::new(),
            meanwhile: None,
            files: None,
            asked: BTreeSet::new(),
            measured: 0,
            sent: BTreeMap::new(),
            later: 0,
            under_way: BTreeSet::new(),
            refuse: 0,
            is_dark: false,
            waits: false,
            focused: 0,
            cursor: None,
            now: 0,
        };
        stage.listen(None);
        stage
    }

    pub fn small(wide: i32, high: i32) -> Self {
        Self::new(Half::Small(Box::new(Small::new())), wide, high)
    }

    pub fn real(wide: i32, high: i32) -> Self {
        Self::with_letters(Text::new(text::console()), wide, high)
    }

    pub fn with_letters(letters: Text<'static>, wide: i32, high: i32) -> Self {
        let tools = Tools::new(letters).unwrap();
        let easel = Pictures::new(tools, Format::Bgrx8888);
        Self::new(Half::Real(Box::new((Studio::new(), easel))), wide, high)
    }

    /// The node has these fonts from now on.
    pub fn fonts(&mut self, files: Files) {
        self.hear([News::Fonts(files.fonts(), Vec::new())]);
        self.files = Some(files);
    }

    fn hear(&mut self, news: impl IntoIterator<Item = News>) {
        match &mut self.half {
            Half::Real(real) => {
                Arrivals::default().take(&mut real.0, &mut real.1, news.into_iter());
            }
            Half::Small(small) => small.hear(news),
        }
    }

    /// Brings the letters that Display SVG asks for. Whether there were any.
    fn brings(&mut self) -> bool {
        let Some(files) = &self.files else {
            return false;
        };
        let letters = match &mut self.half {
            Half::Real(real) => real.1.letters_mut(),
            Half::Small(small) => small.tools.letters_mut(),
        };
        let mut news = Vec::new();
        while let Some(wish) = letters.wish() {
            self.asked.insert(wish.block);
            let fonts = files.fonts();
            let font = fonts.list.iter().find(|font| font.serial == wish.font);
            let octets = files.block(wish.font, wish.block);
            let opened = font.zip(octets).map(|(f, o)| Opened::new(o, &f.about));
            news.push(News::Answer(wish, opened));
        }
        let any = !news.is_empty();
        self.hear(news);
        any
    }

    /// What Display SVG draws letters with.
    pub fn letters(&self) -> &Text<'static> {
        match &self.half {
            Half::Real(real) => real.1.tools().letters(),
            Half::Small(small) => small.tools.letters(),
        }
    }

    fn listen(&mut self, surface: Option<u64>) {
        let (l, whose) = match surface {
            None => (self.desk.listen_screen(DM).unwrap(), Whose::Manager(DM)),
            Some(s) => (self.desk.listen(s).unwrap(), Whose::Surface(s)),
        };
        let after = self.desk.listening(whose, l, l.cookie as u32, None);
        if let Some(surface) = surface {
            self.order.listens(surface, after);
        }
        self.readers.push(Reader {
            whose: surface,
            cookie: l.cookie,
            after,
        });
    }

    /// The document that Display SVG has of a surface.
    pub fn document(&self, surface: u64) -> Option<&Document> {
        match &self.half {
            Half::Real(real) => real.0.document(surface).map(Svg::document),
            Half::Small(small) => small.documents.get(&surface).map(|(_, d)| d),
        }
    }

    /// Whether a person can see any of this surface now.
    pub fn is_shown(&self, surface: u64) -> bool {
        match &self.half {
            Half::Real(real) => real.0.shown().any(|s| s == surface),
            Half::Small(small) => {
                let is_dms = self
                    .desk
                    .describe(surface)
                    .is_ok_and(|d| d.client == MANAGER);
                small.placed.contains(&surface) && (small.clients || is_dms)
            }
        }
    }

    /// The pixels on the screen, a row after the other.
    pub fn pixels(&self) -> Vec<u8> {
        let Half::Real(real) = &self.half else {
            panic!("the model has no pictures");
        };
        let size = real.1.screen();
        let row = |y| real.1.front(y, 0, size.width as i32);
        (0..size.height as i32).flat_map(row).copied().collect()
    }

    /// All that waits goes over, and is done. The screen shows it then.
    pub fn work(&mut self) {
        for _ in 0..20_000 {
            while self.desk.next_ended().is_some() {}
            while let Some(m) = self.desk.next_message() {
                if let ToStudio::Cursor(cursor) = &m {
                    self.cursor = *cursor;
                }
                match &mut self.half {
                    Half::Real(real) => real.0.take(m, &mut real.1),
                    Half::Small(small) => small.take(m),
                }
            }
            let mut goes_on = match &mut self.half {
                Half::Real(real) => {
                    let turn = real.0.turn(&mut real.1);
                    self.waits |= matches!(turn, Turn::Frame { .. });
                    // One from before the last word of who may be seen isn't put
                    // on the screen, as in the program.
                    if self.waits && !real.0.may_put() {
                        real.0.drop_frame();
                        self.waits = false;
                    }
                    if self.waits && !self.is_dark {
                        real.0.presented();
                        self.waits = false;
                    }
                    turn != Turn::Idle
                }
                Half::Small(small) => small.turn(self.is_dark),
            };
            while let Some(m) = match &mut self.half {
                Half::Real(real) => real.0.next_message(),
                Half::Small(small) => small.out.pop_front(),
            } {
                goes_on = true;
                self.desk.take(m);
            }
            goes_on |= self.brings();
            if !goes_on {
                return;
            }
        }
        panic!("Display SVG never comes to rest");
    }

    // The person.

    pub fn key(&mut self, usage: u32, action: Action, modifiers: u8, text: &str) {
        let key = Pressed::new(usage, action, Modifiers(modifiers), text).unwrap();
        self.desk.key(&key);
    }

    /// The pointer, at a pixel of the screen. A button is the left one.
    pub fn point(&mut self, action: PointerAction, at: (i32, i32), wheel: i32) {
        let pressed = matches!(action, PointerAction::DOWN | PointerAction::UP);
        self.button(action, at, u16::from(pressed), wheel);
    }

    /// The same with any button.
    pub fn button(&mut self, action: PointerAction, at: (i32, i32), button: u16, wheel: i32) {
        self.desk.point(Point {
            action,
            x: at.0 * PIXEL + PIXEL / 2,
            y: at.1 * PIXEL + PIXEL / 2,
            button,
            wheel,
            modifiers: Modifiers(0),
        });
    }

    // What dm hears.

    /// All that waits, in the order in which it was typed.
    pub fn events(&mut self) -> Vec<Heard> {
        let live: BTreeSet<u64> = self.desk.surfaces().collect();
        for reader in &self.readers {
            if let Some(s) = reader.whose.filter(|s| !live.contains(s)) {
                self.order.forget(s);
            }
        }
        self.readers
            .retain(|r| r.whose.is_none_or(|s| live.contains(&s)));
        let streams: Vec<_> = pulls(live, true).collect();
        let mut all = Vec::new();
        streams.iter().for_each(|s| self.pull(*s));
        loop {
            match self.order.step() {
                Next::Event(heard) => all.push(heard),
                Next::Pull(surface) => self.pull(Some(surface)),
                Next::Again => streams.iter().for_each(|s| self.pull(*s)),
                Next::Nothing => return all,
            }
        }
    }

    /// Reads what waits for one reader.
    fn pull(&mut self, whose: Option<u64>) {
        let mut buf = vec![0; 4_096];
        // The console has no reader.
        let Some(reader) = self.readers.iter_mut().find(|r| r.whose == whose) else {
            return;
        };
        if let Some(meanwhile) = &mut self.meanwhile {
            meanwhile(&mut self.desk);
        }
        loop {
            let mut out = BatchWriter::with_credit(&mut buf, u32::MAX).unwrap();
            match self.desk.pull(reader.cookie, reader.after, &mut out) {
                Pulled::Batch => {}
                _ => panic!("the stream ended"),
            }
            let long = out.finish().unwrap();
            let batch = StreamBatch::decode(&buf[..long]).unwrap();
            let mut any = false;
            for entry in batch.iter() {
                any = true;
                let at = entry.position();
                reader.after = at;
                match (entry, whose) {
                    (StreamEntry::Item { item, .. }, None) => {
                        let (heard, before) = on_screen(item);
                        self.order.screen(heard, before);
                    }
                    (StreamEntry::Item { item, .. }, Some(s)) => {
                        let heard = on_surface(s, item);
                        let lets_go = heard.as_ref().is_some_and(Heard::lets_go);
                        self.order.surface(s, at, heard, lets_go);
                    }
                    (StreamEntry::Lost { .. }, None) => self.order.screen(Heard::Lost(None), None),
                    (StreamEntry::Lost { .. }, Some(s)) => {
                        self.order.surface(s, at, Some(Heard::Lost(Some(s))), false);
                    }
                    _ => panic!("the stream ended"),
                }
            }
            if !any {
                return;
            }
        }
    }

    pub fn mode(&self) -> Mode {
        self.desk.mode()
    }

    fn answered(&mut self, answer: Result<(), Refusal>) -> Answer {
        match answer {
            Ok(()) => Answer::Done,
            Err(Refusal::Checking) => Answer::Checking,
            Err(Refusal::Later { after }) => {
                self.later += 1;
                Answer::Later { after }
            }
            Err(Refusal::Unchanged(Unchanged::Bad { problem, at })) => {
                panic!("dm sent something bad: {problem:?} at {at}")
            }
            Err(Refusal::Unchanged(no)) => panic!("dm went past a limit: {no:?}"),
            Err(Refusal::WrongNumber { .. } | Refusal::NoSuchSurface) => Answer::Lost,
        }
    }
}

fn not_done(no: NotDone) -> No {
    match no {
        NotDone::AttentionFirst => No::AttentionFirst,
        NotDone::OverLimit(_) | NotDone::Later => No::Full,
        _ => No::Gone,
    }
}

impl Display for Stage {
    fn create(&mut self, client: u32, kind: Kind, wide: i32, high: i32) -> Result<u64, No> {
        let _outside = Outside::new();
        let kind = match kind {
            Kind::Root => Made::Root,
            Kind::Pad => Made::Pad,
            Kind::Window => Made::Window,
        };
        let made = self.desk.create(DM, client, Some(kind), size(wide, high));
        let surface = made.map_err(|no| {
            assert_eq!(no, NotDone::Later, "dm goes past a limit");
            not_done(no)
        })?;
        self.listen(Some(surface));
        Ok(surface)
    }

    fn close(&mut self, surface: u64) {
        let _outside = Outside::new();
        self.desk.close(DM, surface).unwrap();
        self.under_way.remove(&surface);
        self.readers.retain(|r| r.whose != Some(surface));
        self.order.forget(surface);
    }

    fn resize(&mut self, surface: u64, wide: i32, high: i32) -> Result<(), No> {
        let _outside = Outside::new();
        let done = self.desk.resize(DM, surface, size(wide, high));
        assert!(!matches!(done, Err(NotDone::OverLimit(_))), "{done:?}");
        done.map_err(not_done)
    }

    fn focus(&mut self, to: Option<u64>) -> Result<(), No> {
        let _outside = Outside::new();
        self.focused += 1;
        self.desk.focus(DM, to).map_err(not_done)
    }

    fn lock(&mut self) {
        let _outside = Outside::new();
        self.desk.lock(DM).unwrap();
    }

    fn reserve(&mut self, chords: &mut dyn Iterator<Item = u32>) {
        let _outside = Outside::new();
        let chords = chords.map(|usage| screens::Chord {
            modifiers: screens::u1::Modifiers(0),
            usage,
        });
        self.desk.reserve(DM, chords).unwrap();
    }

    fn change(&mut self, now: u64, surface: u64, number: u64, ops: &[Op<'_>]) -> Answer {
        let _outside = Outside::new();
        if self.refuse > 0 {
            self.refuse -= 1;
            return match self.refuse % 4 {
                0 => Answer::Lost,
                1 => Answer::Refused,
                _ => Answer::Later { after: 1_000_000 },
            };
        }
        assert!(!self.under_way.contains(&surface), "one change at a time");
        // dm's program refuses the change if it comes to that.
        let octets = batch::write(ops).expect("`aspis.surface/1` has a form for all that dm says");
        let answer = self.desk.change(now, surface, number, &octets);
        if answer == Err(Refusal::Checking) {
            self.under_way.insert(surface);
            let sent = self.sent.entry(surface).or_default();
            *sent = (
                sent.0 + 1,
                sent.1 + ops.len() as u64,
                sent.2 + octets.len() as u64,
            );
        }
        self.answered(answer)
    }

    fn answer(&mut self, now: u64, surface: u64, number: u64) -> Answer {
        let _outside = Outside::new();
        let answer = self.desk.change(now, surface, number, &[]);
        if answer != Err(Refusal::Checking) {
            self.under_way.remove(&surface);
        }
        self.answered(answer)
    }

    fn measure(
        &mut self,
        now: u64,
        surface: u64,
        number: u64,
        size: i32,
    ) -> Result<Option<i32>, Answer> {
        let _outside = Outside::new();
        let font = Font {
            family: FontFamily::Mono,
            size: size * PIXEL,
            weight: 400,
        };
        let is = self.desk.measure(now, surface, number, font, "M", None);
        let is = is.map_err(|no| self.answered(Err(no)))?;
        self.measured += 1;
        assert_eq!(is.width % PIXEL, 0, "cells are whole pixels");
        Ok(is.monospaced.then_some(is.width / PIXEL))
    }

    fn cursor(&mut self, now: u64, surface: u64, at: Option<Area>) -> Answer {
        let _outside = Outside::new();
        let cursor = at.map(|at| Cursor {
            x: at.x * PIXEL,
            y: at.y * PIXEL,
            width: (at.wide * PIXEL) as u32,
            height: (at.high * PIXEL) as u32,
        });
        let answer = self.desk.set_cursor(now, surface, cursor);
        self.answered(answer)
    }
}
