// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What dm asks of Display SVG ([`Display`]), and one surface there as dm holds
//! it ([`Canvas`]).
//!
//! **At most one change of a surface is under way.** Whatever comes in the
//! meantime is only a newer state. When the answer is there, the next change is
//! the difference to what is so by then. So no program can make a queue here,
//! however much it writes.

use aspis_svg::Op;

use crate::{
    limits::{BATCH, RETRY, WAITED},
    scene::{Drawn, Scene, Way},
    windows::Area,
};

/// What a surface is for, as `aspis.surface/1` has it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// The document of the whole screen.
    Root,
    /// Where passphrases are typed. Only the attention key leads there.
    Pad,
    Window,
}

/// Why Display SVG didn't do something.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum No {
    /// Nobody has pressed the attention key.
    AttentionFirst,
    /// There is no room now.
    Full,
    /// There is no such surface, or dm doesn't have the screen any more.
    Gone,
}

/// What came of a change.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Answer {
    Done,
    /// The answer comes later, and the surface's holder hears of it.
    Checking,
    /// It wasn't taken. It may be sent again after so many nanoseconds.
    Later {
        after: u64,
    },
    /// The document is as it was.
    Refused,
    /// The change had another number than the next one, or the surface is gone.
    Lost,
}

/// Display SVG, as `aspis.screen/1` and `aspis.surface/1` have it. No method
/// waits.
pub trait Display {
    fn create(&mut self, client: u32, kind: Kind, wide: i32, high: i32) -> Result<u64, No>;
    fn close(&mut self, surface: u64);
    fn resize(&mut self, surface: u64, wide: i32, high: i32) -> Result<(), No>;
    fn focus(&mut self, to: Option<u64>) -> Result<(), No>;
    fn lock(&mut self);
    /// Which keys come to dm and to no surface.
    fn reserve(&mut self, chords: &mut dyn Iterator<Item = u32>);
    /// Changes a surface's document. The numbers count up from 1.
    fn change(&mut self, now: u64, surface: u64, number: u64, ops: &[Op<'_>]) -> Answer;
    /// What came of the last change.
    fn answer(&mut self, now: u64, surface: u64, number: u64) -> Answer;
    /// How wide a letter of the font for pads is at this size, both in whole pixels.
    /// None if its letters aren't all as wide. The numbers count up from 1, apart
    /// from those of the changes.
    fn measure(
        &mut self,
        now: u64,
        surface: u64,
        number: u64,
        size: i32,
    ) -> Result<Option<i32>, Answer>;
    /// Where the text cursor is, once the surface has the focus.
    fn cursor(&mut self, now: u64, surface: u64, at: Option<Area>) -> Answer;
}

/// Asks how wide the letters are: once for each surface that it is asked at, and
/// again whenever the fonts are others.
#[derive(Default)]
pub struct Ruler {
    surface: Option<u64>,
    /// The last question that Display SVG took.
    number: u64,
    /// The size that is asked about, and since when.
    asks: Option<(i32, u64)>,
    /// What was asked for may not hold any more.
    stale: bool,
    not_before: u64,
}

impl Ruler {
    /// Asks again.
    pub const fn again(&mut self) {
        self.stale = true;
    }

    /// Asks, or looks for the answer: the size, and how wide the letters are. This
    /// is called at each turn. The surface is any that is there for long.
    pub fn measure(
        &mut self,
        now: u64,
        display: &mut impl Display,
        surface: Option<u64>,
        size: i32,
    ) -> Option<(i32, Option<i32>)> {
        if self.surface != surface {
            *self = Self {
                surface,
                stale: true,
                ..Self::default()
            };
        }
        let surface = surface?;
        let (size, since) = match self.asks {
            Some(asks) => asks,
            None if self.stale && self.not_before <= now => {
                self.stale = false;
                self.number += 1;
                (size, now)
            }
            None => return None,
        };
        self.asks = None;
        match display.measure(now, surface, self.number, size) {
            Ok(wide) => return Some((size, wide)),
            Err(Answer::Checking) => self.asks = Some((size, since)),
            Err(Answer::Later { after }) => {
                // It took no number.
                self.number -= 1;
                self.stale = true;
                self.not_before = now.saturating_add(after);
            }
            // The surface is gone, or nothing is known of it. The next one is asked,
            // and until then the letters are as they were.
            Err(Answer::Done | Answer::Refused | Answer::Lost) => {}
        }
        None
    }

    /// When there is something to do next. An answer comes by itself, and this is
    /// for one that got lost.
    pub fn next(&self, now: u64) -> Option<u64> {
        self.surface?;
        match self.asks {
            Some((_, since)) => Some(since.saturating_add(WAITED).max(now + 1)),
            None => self.stale.then_some(self.not_before),
        }
    }
}

/// A change without its answer.
struct Sent {
    then: Drawn,
    whole: bool,
    since: u64,
}

/// One surface.
pub struct Canvas {
    client: u32,
    kind: Kind,
    /// The least time between two changes.
    every: u64,
    surface: Option<u64>,
    size: (i32, i32),
    /// The last change that Display SVG took a number for.
    number: u64,
    /// The last of them that is on the screen, as far as dm has heard.
    shown: u64,
    sent: Option<Sent>,
    /// What it has.
    drawn: Drawn,
    /// Whether that is all of the last scene.
    whole: bool,
    /// Before that nothing is to be sent.
    not_before: u64,
    /// Changes in a row that were refused.
    refused: u32,
    cursor: Option<Area>,
    cursor_not_before: u64,
}

impl Canvas {
    pub fn new(client: u32, kind: Kind, every: u64) -> Self {
        Self {
            client,
            kind,
            every,
            surface: None,
            size: (0, 0),
            number: 0,
            shown: 0,
            sent: None,
            drawn: Drawn::new(),
            whole: false,
            not_before: 0,
            refused: 0,
            cursor: None,
            cursor_not_before: 0,
        }
    }

    pub fn surface(&self) -> Option<u64> {
        self.surface
    }

    pub fn is(&self, surface: u64) -> bool {
        self.surface == Some(surface)
    }

    /// Its size there.
    pub fn size(&self) -> (i32, i32) {
        self.size
    }

    /// What Display SVG has.
    pub fn drawn(&self) -> &Drawn {
        &self.drawn
    }

    /// Whether Display SVG has all of the last scene, and has said so.
    pub fn is_settled(&self) -> bool {
        self.surface.is_some() && self.whole && self.sent.is_none()
    }

    /// The last change that Display SVG took a number for.
    pub fn number(&self) -> u64 {
        self.number
    }

    /// The change of this number, and with it all before, is on the screen.
    pub fn shows(&mut self, change: u64) {
        self.shown = self.shown.max(change);
    }

    /// The last change that is on the screen. It can be far behind what
    /// Display SVG has: a document is drawn in several rounds, and nothing gets
    /// to the glass while the display's driver is gone.
    pub fn shown(&self) -> u64 {
        self.shown
    }

    /// Makes the surface, or gives it this size.
    pub fn place(&mut self, now: u64, display: &mut impl Display, (wide, high): (i32, i32)) {
        match self.surface {
            Some(_) if self.size == (wide, high) => {}
            Some(surface) => match display.resize(surface, wide, high) {
                Ok(()) => self.size = (wide, high),
                Err(No::Gone) => self.forget(),
                Err(_) => self.not_before = self.not_before.max(now + RETRY),
            },
            None if now < self.not_before => {}
            None => match display.create(self.client, self.kind, wide, high) {
                Ok(surface) => {
                    self.surface = Some(surface);
                    self.size = (wide, high);
                }
                Err(_) => self.not_before = now + RETRY,
            },
        }
    }

    /// The surface has ended. The next one begins with nothing.
    pub fn forget(&mut self) {
        let not_before = self.not_before;
        *self = Self::new(self.client, self.kind, self.every);
        self.not_before = not_before;
    }

    pub fn close(&mut self, display: &mut impl Display) {
        if let Some(surface) = self.surface {
            display.close(surface);
        }
        self.forget();
    }

    /// The next change needn't wait for its time. Display SVG's own limits
    /// still count.
    pub fn hurry(&mut self, now: u64) {
        self.not_before = self.not_before.min(now);
    }

    /// Looks whether the change under way is done.
    pub fn settle(&mut self, now: u64, display: &mut impl Display) {
        if let (Some(surface), Some(_)) = (self.surface, &self.sent) {
            let answer = display.answer(now, surface, self.number);
            self.take(now, display, answer);
        }
    }

    fn take(&mut self, now: u64, display: &mut impl Display, answer: Answer) {
        match answer {
            Answer::Checking => {}
            Answer::Done => {
                if let Some(sent) = self.sent.take() {
                    self.drawn = sent.then;
                    self.whole = sent.whole;
                }
                self.refused = 0;
            }
            Answer::Later { after } => {
                // It took no number.
                self.sent = None;
                self.number -= 1;
                self.whole = false;
                self.not_before = now.saturating_add(after);
            }
            Answer::Refused | Answer::Lost => {
                self.sent = None;
                self.whole = false;
                self.refused += 1;
                self.not_before = now + RETRY;
                // Nobody knows what is there, or it won't do. A new surface
                // begins with nothing.
                if answer == Answer::Lost || self.refused > 1 {
                    self.close(display);
                }
            }
        }
    }

    /// Whether a change could be sent now.
    pub fn is_free(&self, now: u64) -> bool {
        self.surface.is_some() && self.sent.is_none() && self.not_before <= now
    }

    /// Sends what is different in this scene, or a part of it if that is much.
    /// Only for one that [is free](Self::is_free).
    pub fn draw(&mut self, now: u64, display: &mut impl Display, scene: &Scene) {
        let Some(surface) = self.surface else {
            return;
        };
        let Some(Way { ops, then, whole }) = self.drawn.towards(scene, BATCH) else {
            self.whole = scene.is_whole();
            if !self.whole {
                self.not_before = now + RETRY;
            }
            return;
        };
        self.number += 1;
        self.not_before = if whole { now + self.every } else { now };
        self.whole = false;
        self.sent = Some(Sent {
            then,
            whole: whole && scene.is_whole(),
            since: now,
        });
        let answer = display.change(now, surface, self.number, &ops);
        self.take(now, display, answer);
    }

    /// There was no memory for a scene. It is tried again later.
    pub fn rest(&mut self, now: u64) {
        self.not_before = now + RETRY;
    }

    /// Says where the text cursor is.
    pub fn point(&mut self, now: u64, display: &mut impl Display, at: Option<Area>) {
        let Some(surface) = self.surface else {
            return;
        };
        if self.cursor != at && self.cursor_not_before <= now {
            match display.cursor(now, surface, at) {
                Answer::Later { after } => self.cursor_not_before = now.saturating_add(after),
                _ => self.cursor = at,
            }
        }
    }

    /// When there is something to do next, if `wants` says that there is
    /// something to draw. While a change is under way its answer comes by
    /// itself, and this is only for one that got lost.
    pub fn next(&self, now: u64, wants: bool, cursor: Option<Area>) -> Option<u64> {
        let drawing = match &self.sent {
            Some(sent) => Some(sent.since.saturating_add(WAITED).max(now + 1)),
            None if self.surface.is_none() || wants => Some(self.not_before),
            None => None,
        };
        let points = self.surface.is_some() && self.cursor != cursor;
        let pointing = points.then_some(self.cursor_not_before);
        drawing.into_iter().chain(pointing).min()
    }
}
