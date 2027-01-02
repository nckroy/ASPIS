// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The half on the thread that draws: the documents, their memory, and whose
//! turn it is.
//!
//! # One turn
//!
//! [`Studio::turn`] does a small, bounded piece of work, and the program calls
//! it again as long as there is some:
//!
//! 1. a hit test, if one waits. A person's click goes first;
//! 2. the check of one batch, or one text to measure;
//! 3. one piece of drawing, of [`PIECE`] units of work.
//!
//! So neither who asks nor who draws holds up the other. For 2 the clients take
//! turns, whatever number of surfaces each has: who was served longest ago is
//! next.
//!
//! # One round
//!
//! 1. The pad, if the root document shows it, for up to [`PAD_BUDGET`].
//! 2. The console, for up to [`CONSOLE_BUDGET`], so that no client keeps the log
//!    from the screen.
//! 3. The clients in turn, who was drawn longest ago first, each for up to
//!    [`CLIENT_BUDGET`] over all its surfaces that the root document shows, and
//!    together for up to [`CLIENTS_BUDGET`]. A client begins only if a whole
//!    budget is left, so nobody's turn is spent on a rest. A last piece that goes
//!    past a client's budget takes nothing from the others'.
//! 4. The root document, for up to [`ROOT_BUDGET`]. Its drawing puts all
//!    pictures together: where it shows a surface, it copies the last whole
//!    picture of that.
//!
//! **The window that a person types into goes before the other clients',** with
//! its check and its drawing, between two pieces of theirs and right before the
//! root document's drawing. It has the budget of its client and no more. Once it
//! is drawn, the others together have [`CLIENT_BUDGET`] left in that round, not
//! [`CLIENTS_BUDGET`]. **When its check went before somebody who waits, the next
//! one is theirs.** Without that, checks that cost a little less than the budget
//! would keep out everybody, the window manager too: where nothing is drawn, a
//! round is one turn and pays all of it off. So a letter is seen soon however
//! many others draw, and each round still brings those on.
//!
//! Whoever isn't done goes on in the next round, and its picture before stays.
//! A change to a document waits until its drawing is done, so a client that
//! changes faster than it is drawn still gets drawn.
//!
//! **A client pays for its checks too.** A batch of a few octets may take as
//! long as a drawing. So what checks and texts take comes out of the same
//! [`CLIENT_BUDGET`], and all clients' together out of [`CHECKS_BUDGET`]. What
//! one takes beyond its budget it owes, and it is neither checked nor drawn
//! until enough rounds have gone by. The window manager's own checks and the
//! console's wait for nobody's budget.
//!
//! # One frame
//!
//! A frame is whole when the root document's drawing is done, in the same round
//! or in a later one. Then [`Studio::turn`] says [`Turn::Frame`], and the
//! program puts it on the screen, which may take long. **What says that
//! something is on the screen is told only after the program has called
//! [`Studio::presented`],** and before that no other drawing of the root begins.
//! All else goes on meanwhile.
//!
//! **A surface's new picture is shown only between two drawings of the root.**
//! That asks for it piece by piece, so part of the old one and part of the new
//! one would be in one frame otherwise. Until then the surface counts as being
//! drawn.
//!
//! # What is hidden
//!
//! While the screen is locked, or a passphrase is typed, no client's surface is
//! drawn, shown or told that it was ([`ToStudio::Show`]). The changes are
//! checked and done all the same. What was half drawn is dropped.
//!
//! Each such message begins an epoch. The studio then makes a frame even if no
//! document has changed. Once one that was begun in this epoch and shows the pad
//! is on the screen, it says [`ToDesk::PadShown`], but not while a change of the
//! pad or of the root document waits or isn't on the screen. So a person who
//! types a passphrase sees all that the window manager did to either before it
//! gave the focus. Before that no key reaches the pad.
//!
//! # The arrow and the text cursor
//!
//! [`Studio::time`] says when each is to be there, and never both. **The text
//! cursor's block is in the root document's drawing,** with the surface that it
//! is over, so what lies above that hides it, and it comes and goes with a
//! frame. **The arrow is in no picture.** Whoever writes the front to the glass
//! lays it over that ([`Pictures::put`](crate::Pictures::put)), so a movement
//! waits for no document. It only waits for a front without the block.
//!
//! # Memory
//!
//! The sums are worked out from the documents that are there, each time, over
//! at most [`SURFACES`] of them. So nothing has to be given back when a surface
//! ends, and nothing can be forgotten. The pictures are counted by the desk.

use alloc::vec::Vec;

use aspis_raster::PixelRect;
use aspis_svg::Face;

use crate::{
    document::{Block, Cursor, Damage, Document, Easel, Fixed, PIXEL, Placed, Refused},
    kind::{CONSOLE, Kind, MANAGER},
    limits::{
        CHECKS_BUDGET, CLIENT_BUDGET, CLIENT_MEMORY, CLIENTS_BUDGET, CONSOLE_BUDGET,
        CONSOLE_MEMORY, CURSOR_SIDE, MANAGER_MEMORY, OCTETS_OF_A_STEP, PAD_BUDGET, PIECE,
        ROOT_BUDGET, SET_ASIDE, SHARED_MEMORY, STEPS_OF_A_UNIT, SURFACES, WAY_BACK,
    },
    message::{Limit, Outbox, Question, ToDesk, ToStudio, Unchanged, Under, Words},
    person::Person,
};

/// What a turn did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Turn {
    /// Nothing waits, or all that does waits for [`Studio::presented`]. The
    /// program waits for a message or for the screen.
    Idle,
    Worked,
    /// A frame is whole. The program puts it on the screen and then calls
    /// [`Studio::presented`], also if it is the same as before.
    Frame {
        /// Counted from 1.
        number: u64,
        /// It has pixels that the frame before hasn't.
        changed: bool,
    },
}

/// Which state of a document a picture shows.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct State {
    /// Goes up whenever the document looks different. 0 is a picture that was
    /// never drawn.
    look: u64,
    /// The last change that is in it.
    change: u64,
}

struct Slot<D> {
    surface: u64,
    client: u32,
    kind: Kind,
    document: D,
    /// What the document is now, and what each picture shows of it: its canvas,
    /// its shown picture, the front and the glass. The last two only if it is
    /// to be seen there.
    now: State,
    canvas: State,
    shown: State,
    front: Option<State>,
    glass: Option<State>,
    /// The canvas is whole, and these pixels of it aren't shown yet.
    ready: Option<Damage>,
    /// The desk was told that the root document shows it.
    told_placed: bool,
    /// The last change that the desk was told is on the screen.
    told: u64,
    change: Option<(u64, Words)>,
    measure: Option<(u64, Question)>,
    /// A change was served last, so a text is next.
    measure_next: bool,
    /// Letters came or went since the document looked at them.
    looks: bool,
    /// When it was served last, and drawn last, on [`Studio::clock`].
    served: u64,
    drawn: u64,
    /// The units of its client's budget that it used in this round, and what
    /// it owes from those before.
    spent: u32,
    overruns: u64,
}

impl<D: Document> Slot<D> {
    /// Nobody may change it or begin to draw it.
    fn is_busy(&self) -> bool {
        self.document.drawing() || self.ready.is_some()
    }

    /// A change waits, and nothing is in its way.
    fn may_change(&self) -> bool {
        self.change.is_some() && !self.is_busy()
    }

    fn wants_service(&self) -> bool {
        self.measure.is_some() || self.may_change()
    }

    /// The document has taken this change.
    fn changed(&mut self, number: u64) {
        let before = self.now;
        self.now.change = number;
        if self.document.damaged() {
            self.now.look += 1;
            return;
        }
        // It looks as before, so each picture of it has the change already.
        // Whoever waits for that would wait for a frame that doesn't come.
        let [front, glass] = [&mut self.front, &mut self.glass];
        let all = [&mut self.canvas, &mut self.shown].into_iter();
        for picture in all.chain(front).chain(glass) {
            if picture.look == before.look {
                *picture = self.now;
            }
        }
    }

    /// Has the document look at the letters again, if it has to. Returns the units
    /// that it took.
    fn look(&mut self, easel: &D::Easel) -> u32 {
        if !core::mem::take(&mut self.looks) {
            return 0;
        }
        let before = self.document.steps();
        if self.document.refresh(easel) {
            self.now.look += 1;
        }
        let steps = self.document.steps().saturating_sub(before);
        u32::try_from(steps / STEPS_OF_A_UNIT).unwrap_or(u32::MAX)
    }

    /// Its octets beyond what is set aside for each surface.
    fn beyond(octets: usize) -> usize {
        octets.saturating_sub(SET_ASIDE)
    }
}

/// Who is drawn, and with how much left.
#[derive(Clone, Copy)]
enum Stage {
    Pad {
        left: u32,
    },
    Console {
        left: u32,
    },
    /// The next client is to be chosen.
    Next,
    Client(u32),
    Root {
        left: u32,
    },
}

#[derive(Clone, Copy)]
struct Round {
    stage: Stage,
    /// What is left for the drawing of clients, and for their checks.
    clients: u32,
    checks: u32,
    /// The clock when it began: a client drawn since had its turn.
    began: u64,
}

/// What the last whole frame shows, or the glass.
#[derive(Default)]
struct Seen {
    /// The epoch in which it was begun.
    epoch: Option<u64>,
    /// The surfaces that the root document shows there, with the hidden ones.
    placed: Vec<u64>,
}

/// The documents, and whose turn it is (module docs).
pub struct Studio<D> {
    slots: Vec<Slot<D>>,
    /// The surfaces that the root document names since it changed last. A number
    /// that was no surface's then shows nothing, even if one gets it later,
    /// until the root document changes.
    named: Vec<u64>,
    front: Seen,
    glass: Seen,
    /// The program has a frame that it hasn't put on the screen yet.
    presenting: bool,
    /// The front is from before the last [`ToStudio::Show`].
    outdated: bool,
    /// What the desk said last ([`ToStudio::Show`]).
    epoch: u64,
    clients: bool,
    /// The desk was told of the pad in this epoch.
    pad_told: bool,
    /// A frame is to be made, though the root document has nothing to draw.
    owed: bool,
    hit: Option<(u64, Fixed, Fixed)>,
    /// The surface that a person types into.
    focus: Option<u64>,
    /// Its check went before somebody who waits. So the next one is theirs.
    went_ahead: bool,
    /// Where text goes in, and the block there that the root document's drawing
    /// has now.
    cursor: Option<(u64, Cursor)>,
    block: Option<(u64, Block)>,
    /// The last whole frame has a block in it.
    front_has_block: bool,
    person: Person,
    /// Goes up with each turn that somebody gets.
    clock: u64,
    round: Option<Round>,
    rounds: u64,
    frames: u64,
    /// All units so far.
    work: u64,
    out: Outbox<ToDesk>,
    /// How often the fonts were others.
    fonts: u32,
}

impl<D: Document> Default for Studio<D> {
    fn default() -> Self {
        Self::new()
    }
}

impl<D: Document> Studio<D> {
    pub fn new() -> Self {
        let seen = || Seen {
            epoch: None,
            placed: Vec::with_capacity(SURFACES),
        };
        Studio {
            slots: Vec::with_capacity(SURFACES),
            named: Vec::with_capacity(SURFACES),
            front: seen(),
            glass: seen(),
            presenting: false,
            outdated: false,
            epoch: 0,
            clients: false,
            pad_told: false,
            owed: false,
            hit: None,
            focus: None,
            went_ahead: false,
            cursor: None,
            block: None,
            front_has_block: false,
            person: Person::default(),
            clock: 0,
            round: None,
            rounds: 0,
            frames: 0,
            work: 0,
            out: Outbox::new(),
            fonts: 0,
        }
    }

    /// The octets of all documents.
    pub fn octets(&self) -> usize {
        self.slots.iter().map(|s| s.document.octets()).sum()
    }

    /// A surface's document.
    pub fn document(&self, surface: u64) -> Option<&D> {
        self.get(surface).map(|s| &s.document)
    }

    /// The surfaces that the root document shows on the screen, without those
    /// that ended, but with those that are hidden.
    pub fn placed(&self) -> impl Iterator<Item = u64> {
        let there = |s: &&u64| self.get(**s).is_some();
        self.glass.placed.iter().filter(there).copied()
    }

    /// Those of them that nothing hides. While the screen is locked or a
    /// passphrase is typed, no client's is among them.
    pub fn shown(&self) -> impl Iterator<Item = u64> {
        self.placed().filter(|s| {
            let slot = self.get(*s);
            slot.is_some_and(|s| self.may_show(s))
        })
    }

    /// How many rounds have begun.
    pub const fn rounds(&self) -> u64 {
        self.rounds
    }

    /// The units of work that it did: drawing, copying, checks and texts.
    pub const fn work(&self) -> u64 {
        self.work
    }

    /// It is `now`, in nanoseconds. The program calls it after it has handed over
    /// what the desk says and before a turn. Returns when it wants to be called
    /// at the latest, if nothing happens before.
    pub fn time(&mut self, now: u64) -> Option<u64> {
        let cursor = self.cursor().is_some();
        self.person.time(now, cursor)
    }

    /// The pixel of the screen that the arrow points at, for whoever puts the
    /// front on the glass. None if there is none now.
    ///
    /// It is never there while the front has the text cursor's block, whatever
    /// time it is: a movement turns the block off, and then the arrow waits for
    /// the next frame.
    pub fn arrow(&self) -> Option<(i32, i32)> {
        self.person.arrow().filter(|_| !self.front_has_block)
    }

    /// Whether the last whole frame has the text cursor's block in it.
    pub const fn front_has_block(&self) -> bool {
        self.front_has_block
    }

    /// Whether the last whole frame shows a root document that has had a change:
    /// the window manager is there and says something. With the first such frame
    /// the program claims the display. Until then the kernel's console stays on
    /// the screen, and says why if no window manager comes.
    pub fn front_has_root(&self) -> bool {
        let front = self.root().and_then(|r| r.front);
        front.is_some_and(|f| f.change > 0)
    }

    /// Where the text cursor is, if a person can see that place: in the picture
    /// of this surface. Its block is there half a second in one and a half
    /// (`person`).
    pub fn cursor(&self) -> Option<(u64, Cursor)> {
        let seen = |s: u64| self.get(s).is_some_and(|s| self.is_seen(s));
        self.cursor.filter(|(s, _)| seen(*s))
    }

    fn may_show(&self, s: &Slot<D>) -> bool {
        self.clients || s.client == MANAGER
    }

    /// Whether the root document shows it, and nothing hides it.
    fn is_seen(&self, s: &Slot<D>) -> bool {
        s.kind == Kind::Root || (self.may_show(s) && self.named.contains(&s.surface))
    }

    fn get(&self, surface: u64) -> Option<&Slot<D>> {
        self.slots.iter().find(|s| s.surface == surface)
    }

    fn get_mut(&mut self, surface: u64) -> Option<&mut Slot<D>> {
        self.slots.iter_mut().find(|s| s.surface == surface)
    }

    fn root(&self) -> Option<&Slot<D>> {
        self.slots.iter().find(|s| s.kind == Kind::Root)
    }

    fn root_mut(&mut self) -> Option<&mut Slot<D>> {
        self.slots.iter_mut().find(|s| s.kind == Kind::Root)
    }

    // ---- The desk ----------------------------------------------------------

    /// The next message for the desk.
    pub fn next_message(&mut self) -> Option<ToDesk> {
        self.out.pop()
    }

    /// A message from the desk. What takes long waits for its turn, but for the
    /// memory of pictures, which is taken and cleared here.
    pub fn take(&mut self, m: ToStudio, easel: &mut D::Easel) {
        match m {
            ToStudio::Screen { size, pointer } => {
                easel.set_screen(size);
                // Nothing is there until the next frame is, also if the program
                // still has one.
                for s in &mut self.slots {
                    (s.front, s.glass) = (None, None);
                }
                (self.front.epoch, self.glass.epoch) = (None, None);
                self.front.placed.clone_from(&self.glass.placed);
                self.front_has_block = false;
                self.person.screen(pointer);
                self.all_of_the_root();
            }
            ToStudio::Create {
                surface,
                client,
                kind,
                size,
            } => {
                debug_assert!(self.slots.len() < SURFACES, "the desk has no more places");
                self.slots.push(Slot {
                    surface,
                    client,
                    kind,
                    document: D::new(size, kind == Kind::Root),
                    now: State { look: 1, change: 0 },
                    canvas: State::default(),
                    shown: State::default(),
                    front: None,
                    glass: None,
                    ready: None,
                    told_placed: false,
                    told: 0,
                    change: None,
                    measure: None,
                    measure_next: false,
                    looks: false,
                    // It is behind everybody who waits now, so a client gets
                    // no turn sooner by asking for new surfaces.
                    served: self.clock,
                    drawn: self.clock,
                    spent: 0,
                    overruns: 0,
                });
                if kind == Kind::Root {
                    easel.clear();
                } else {
                    easel.make(surface, size);
                }
            }
            // The desk may have taken back the message that it was made, so
            // this answers for any.
            ToStudio::Close { surface } => {
                if self.root().is_some_and(|r| r.surface == surface) {
                    // Without a root document nothing is shown.
                    easel.clear();
                    self.named.clear();
                    self.drop_hidden();
                    self.owed = true;
                } else if self.get(surface).is_some_and(|s| self.is_seen(s)) {
                    // It goes from the screen.
                    self.redraw(surface, None);
                }
                easel.end(surface);
                self.slots.retain(|s| s.surface != surface);
                self.named.retain(|s| *s != surface);
                self.out.forget(surface);
                self.out.push(ToDesk::Gone { surface });
            }
            ToStudio::Resize { surface, size } => {
                let Some(s) = self.get_mut(surface) else {
                    return;
                };
                s.document.resize(size, easel);
                s.now.look += 1;
                s.ready = None;
                if s.kind == Kind::Root {
                    easel.clear();
                    // What has a place may be another surface now.
                    self.name();
                } else {
                    easel.resize(surface, size);
                    self.redraw(surface, None);
                }
            }
            ToStudio::Change {
                surface,
                number,
                batch,
            } => {
                if let Some(s) = self.get_mut(surface) {
                    debug_assert!(s.change.is_none(), "one change of a surface waits");
                    s.change = Some((number, batch));
                }
            }
            ToStudio::Measure {
                surface,
                number,
                question,
            } => {
                if let Some(s) = self.get_mut(surface) {
                    debug_assert!(s.measure.is_none(), "one text of a surface waits");
                    s.measure = Some((number, question));
                }
            }
            ToStudio::Show { epoch, clients } => {
                self.epoch = epoch;
                self.pad_told = false;
                // The desk says it again if there is one now.
                self.cursor = None;
                // Nothing that was begun before goes into a frame of this
                // epoch, the window manager's own neither. What is ready is
                // whole, and so it may.
                self.round = None;
                for s in &mut self.slots {
                    s.document.drop_paint();
                }
                if core::mem::replace(&mut self.clients, clients) != clients {
                    // Every client's surface comes, or goes from the screen.
                    for i in 0..self.slots.len() {
                        if let Some(s) = self.slots.get(i)
                            && s.client != MANAGER
                        {
                            self.redraw(s.surface, None);
                        }
                    }
                }
                self.owed = true;
                self.outdated = true;
            }
            ToStudio::Focus(focus) => self.focus = focus,
            ToStudio::Cursor(cursor) => {
                self.cursor = cursor;
                self.person.placed();
            }
            ToStudio::Stirred { by, pointer } => self.person.stirred(by, pointer),
            ToStudio::Hit { ticket, x, y } => {
                debug_assert!(self.hit.is_none(), "one hit test waits");
                self.hit = Some((ticket, x, y));
            }
        }
    }

    /// The screen's pictures are new, so all of the root document is to be
    /// drawn.
    fn all_of_the_root(&mut self) {
        self.owed = true;
        if let Some(root) = self.root_mut() {
            root.document.redraw(PixelRect {
                x0: 0,
                y0: 0,
                x1: i32::MAX,
                y1: i32::MAX,
            });
        }
    }

    /// The root document has to be drawn again wherever it shows a surface: all
    /// of that, or only these pixels of it. If it is being drawn, it begins
    /// again.
    fn redraw(&mut self, surface: u64, pixels: Option<&Damage>) {
        if !self.named.contains(&surface) {
            return;
        }
        self.owed = true;
        let Some(root) = self.root_mut() else {
            return;
        };
        let mut damage = Damage::NONE;
        root.document.placed(&mut |placed: Placed| {
            if placed.surface != surface {
                return;
            }
            let all = placed.covers;
            let Some(pixels) = pixels else {
                return damage.add(all);
            };
            for part in pixels.rects() {
                damage.add(moved(part, &all).intersect(&all));
            }
        });
        for part in damage.rects() {
            root.document.redraw(*part);
        }
    }

    /// Whether the front may go to the glass. It may not between a
    /// [`ToStudio::Show`] and the next whole frame. What the glass lacks of the
    /// front may be a client's picture then that nobody has seen, or all of
    /// them, after the display's driver was away. The arrow waits as well, since
    /// it lies over the front.
    pub const fn may_put(&self) -> bool {
        !self.outdated
    }

    /// The easel's letters are others now: fonts came or went, or letters did
    /// that weren't there yet. The program says it before the next turn. Each
    /// document whose picture isn't right any more is drawn again.
    ///
    /// **To look again is a client's work.** One that has used up its budget does it
    /// in a later round, and until then none of its surfaces is drawn.
    pub fn letters_changed(&mut self, easel: &D::Easel) {
        for s in &mut self.slots {
            s.looks = true;
        }
        self.look_again(easel);
    }

    fn look_again(&mut self, easel: &D::Easel) {
        for i in 0..self.slots.len() {
            let Some(client) = self.slots.get(i).filter(|s| s.looks).map(|s| s.client) else {
                continue;
            };
            if !is_own(client) && !self.has_budget(client) {
                continue;
            }
            let Some(s) = self.slots.get_mut(i) else {
                break;
            };
            let units = s.look(easel);
            if !is_own(client) {
                s.spent = s.spent.saturating_add(units);
            }
            self.worked(units);
        }
    }

    /// Which letters' outlines the pictures of all documents were made from, for
    /// whoever has no room for more of them.
    pub fn letters_used(&self, tell: &mut dyn FnMut(Face, u32)) {
        for s in &self.slots {
            s.document.letters_used(tell);
        }
    }

    /// What was measured may not hold any more: there are other fonts, or widths
    /// came that weren't there yet. Every surface hears it, once for all that is
    /// said before it looks. It goes with [`Studio::letters_changed`].
    pub fn measures_changed(&mut self) {
        self.fonts = self.fonts.wrapping_add(1);
        self.out.push(ToDesk::Fonts {
            generation: self.fonts,
        });
    }

    /// The program lets go of a whole frame that it hasn't begun to put and may
    /// not put any more ([`Studio::may_put`]). So the drawing of the next one
    /// begins at once. What the frame changed is in the front, and goes to the
    /// glass with the next one, as far as that still has it.
    pub fn drop_frame(&mut self) {
        self.presenting &= !self.outdated;
    }

    /// The program has put the last frame on the screen.
    pub fn presented(&mut self) {
        if !core::mem::take(&mut self.presenting) {
            return;
        }
        self.glass.epoch = self.front.epoch;
        self.glass.placed.clone_from(&self.front.placed);
        for s in &mut self.slots {
            s.glass = s.front;
        }
        self.tell();
    }

    // ---- Turns -------------------------------------------------------------

    /// One turn (module docs). The program looks at its messages, the time and
    /// the display's driver before each, also if there is more to draw (the
    /// crate's docs have that loop).
    pub fn turn(&mut self, easel: &mut D::Easel) -> Turn {
        let pointed = self.point(easel);
        if self.round.is_none() {
            if !self.is_wanted() {
                return if pointed { Turn::Worked } else { Turn::Idle };
            }
            self.begin_round();
        }
        self.look_again(easel);
        self.serve(easel);
        self.draw(easel)
    }

    fn tick(&mut self) -> u64 {
        // At one in each nanosecond it lasts for 584 years.
        self.clock = self.clock.saturating_add(1);
        self.clock
    }

    fn worked(&mut self, units: u32) {
        self.work = self.work.saturating_add(units.into());
    }

    /// Whether anybody waits for something that can be done now.
    fn is_wanted(&self) -> bool {
        let root = self.root().is_some_and(|r| r.document.damaged());
        let root = root || self.owed || self.wanted_block() != self.block;
        let others = |s: &Slot<D>| s.looks || s.wants_service() || self.wants_drawing(s);
        root && !self.presenting || self.slots.iter().any(others)
    }

    /// Answers the hit test that waits.
    fn point(&mut self, easel: &mut D::Easel) -> bool {
        let Some((ticket, x, y)) = self.hit.take() else {
            return false;
        };
        let under = self.under(x, y, easel);
        self.out.push(ToDesk::Hit { ticket, under });
        true
    }

    /// What a person points at. Where a surface is hidden, that is the root
    /// document.
    fn under(&self, x: Fixed, y: Fixed, easel: &mut D::Easel) -> Option<Under> {
        let root = self.root()?;
        let hit = root.document.hit(x, y, easel);
        let shown = hit.and_then(|h| h.shows).and_then(|inside| {
            let s = self.get(inside.surface)?;
            (s.kind != Kind::Root && self.may_show(s)).then_some((s, inside))
        });
        Some(match shown {
            Some((s, inside)) => {
                let hit = s.document.hit(inside.x, inside.y, easel);
                Under {
                    surface: s.surface,
                    x: inside.x,
                    y: inside.y,
                    element: hit.map(|h| h.element),
                }
            }
            None => Under {
                surface: root.surface,
                x,
                y,
                element: hit.map(|h| h.element),
            },
        })
    }

    /// Of the slots that `want` something, the client whose turn was longest
    /// ago, by `when`.
    fn next_client(
        &self,
        want: impl Fn(&Slot<D>) -> bool,
        when: impl Fn(&Slot<D>) -> u64,
    ) -> Option<(u32, u64)> {
        let of = |client| {
            let its = self.slots.iter().filter(|s| s.client == client);
            its.map(&when).max().unwrap_or(0)
        };
        let waiting = self.slots.iter().filter(|s| want(s));
        waiting
            .map(|s| (s.client, of(s.client)))
            .min_by_key(|(_, last)| *last)
    }

    /// What a client has used of its budget, and what it owes.
    fn spent(&self, client: u32) -> u32 {
        let its = self.slots.iter().filter(|s| s.client == client);
        its.fold(0, |sum, s| sum.saturating_add(s.spent))
    }

    fn has_budget(&self, client: u32) -> bool {
        self.spent(client) < CLIENT_BUDGET
    }

    /// The window of a client that a person types into, if it `wants` something
    /// and its client has some of its budget left. The window manager's and the
    /// console wait for nobody's anyway.
    fn focused(&self, wants: impl Fn(&Slot<D>) -> bool) -> Option<(usize, &Slot<D>)> {
        let focus = self.focus?;
        let mut all = self.slots.iter().enumerate();
        all.find(|(_, s)| s.surface == focus)
            .filter(|(_, s)| !is_own(s.client) && wants(s) && self.has_budget(s.client))
    }

    /// Checks one batch or measures one text.
    fn serve(&mut self, easel: &mut D::Easel) {
        let checks = self.round.is_some_and(|r| r.checks > 0);
        let may = |client| is_own(client) || checks && self.has_budget(client);
        let next = {
            let want = |s: &Slot<D>| s.wants_service() && may(s.client);
            self.next_client(want, |s| s.served)
                .map(|(client, _)| client)
        };
        // A person waits for that one, and it has its own budget for it. But it
        // goes before the others only every other time.
        let typed = self.focused(|s| s.wants_service()).map(|(_, s)| s.client);
        let typed = typed.filter(|_| !self.went_ahead || next.is_none());
        let Some(client) = typed.or(next) else {
            return;
        };
        self.went_ahead = typed.is_some() && next.is_some_and(|next| next != client);
        let now = self.tick();
        let mine = self.slots.iter().enumerate();
        let mine = mine.filter(|(_, s)| s.client == client && s.wants_service());
        let first = |s: &Slot<D>| (typed.is_some() && Some(s.surface) != self.focus, s.served);
        let Some((at, _)) = mine.min_by_key(|(_, s)| first(s)) else {
            return;
        };
        let room = self.room(at, client);
        let Some(s) = self.slots.get_mut(at) else {
            return;
        };
        s.served = now;
        let surface = s.surface;
        let mut steps = 0;
        let mut changed = false;
        let change_now = s.may_change() && !(s.measure_next && s.measure.is_some());
        s.measure_next = change_now;
        if change_now {
            if let Some((number, batch)) = s.change.take() {
                let before = s.document.steps();
                let answer = room.change(&mut s.document, &batch.0, easel);
                // Reading it is work as well, whatever became of it.
                steps = s.document.steps().saturating_sub(before)
                    + (batch.0.len() / OCTETS_OF_A_STEP) as u64;
                if answer.is_ok() {
                    s.changed(number);
                    changed = true;
                }
                self.out.push(ToDesk::Changed {
                    surface,
                    number,
                    answer,
                });
            }
        } else if let Some((number, q)) = s.measure.take() {
            let text = core::str::from_utf8(&q.text.0).unwrap_or("");
            let width = s.document.measure(q.font, text, q.at, easel);
            steps = text.len() as u64;
            self.out.push(ToDesk::Measured {
                surface,
                number,
                width,
            });
        }
        let units = steps.div_ceil(STEPS_OF_A_UNIT).max(1);
        let units = u32::try_from(units).unwrap_or(u32::MAX);
        if !is_own(client) {
            if let Some(s) = self.slots.get_mut(at) {
                s.spent = s.spent.saturating_add(units);
            }
            if let Some(round) = &mut self.round {
                round.checks = round.checks.saturating_sub(units);
            }
        }
        self.worked(units);
        if changed && self.slots.get(at).is_some_and(|s| s.kind == Kind::Root) {
            self.name();
        }
        // A change that needs no drawing is on the screen already, and one that
        // was refused is over.
        self.tell();
    }

    /// What the document at this place may grow to.
    fn room(&self, at: usize, client: u32) -> Room {
        let others = || {
            let all = self.slots.iter().enumerate();
            all.filter(move |(i, _)| *i != at).map(|(_, s)| s)
        };
        let of_client = others().filter(|s| s.client == client);
        let of_all = others().filter(|s| !is_own(s.client));
        Room {
            most: match client {
                MANAGER => MANAGER_MEMORY,
                CONSOLE => CONSOLE_MEMORY,
                _ => CLIENT_MEMORY,
            },
            used: of_client.map(|s| s.document.octets()).sum(),
            shared: (!is_own(client))
                .then(|| of_all.map(|s| Slot::<D>::beyond(s.document.octets())).sum()),
        }
    }

    // ---- Drawing -----------------------------------------------------------

    /// The root document isn't asked here.
    fn wants_drawing(&self, s: &Slot<D>) -> bool {
        s.kind != Kind::Root && s.ready.is_none() && s.document.damaged() && self.is_seen(s)
    }

    fn begin_round(&mut self) {
        self.rounds = self.rounds.saturating_add(1);
        // Each client pays one budget of what it used and owes.
        for i in 0..self.slots.len() {
            let Some(client) = self.slots.get(i).map(|s| s.client) else {
                break;
            };
            // Once for each, at its first surface.
            if self.slots.iter().position(|s| s.client == client) != Some(i) {
                continue;
            }
            let mut pays = CLIENT_BUDGET;
            for s in self.slots.iter_mut().filter(|s| s.client == client) {
                let some = s.spent.min(pays);
                s.spent -= some;
                pays -= some;
            }
        }
        self.round = Some(Round {
            stage: Stage::Pad { left: PAD_BUDGET },
            clients: CLIENTS_BUDGET,
            checks: CHECKS_BUDGET,
            began: self.clock,
        });
    }

    /// One piece of a round.
    fn draw(&mut self, easel: &mut D::Easel) -> Turn {
        // Each step either draws, or goes on to a later stage, or to a client
        // that has something to draw and may.
        while let Some(mut round) = self.round.take() {
            if let Some(turn) = self.draw_focused(&mut round, easel) {
                self.round = Some(round);
                return turn;
            }
            match round.stage {
                Stage::Pad { left } => {
                    if let Some(left) = self.paint_kind(Kind::Pad, left, easel) {
                        round.stage = Stage::Pad { left };
                        self.round = Some(round);
                        return Turn::Worked;
                    }
                    round.stage = Stage::Console {
                        left: CONSOLE_BUDGET,
                    };
                }
                Stage::Console { left } => {
                    if let Some(left) = self.paint_kind(Kind::Console, left, easel) {
                        round.stage = Stage::Console { left };
                        self.round = Some(round);
                        return Turn::Worked;
                    }
                    round.stage = Stage::Next;
                }
                Stage::Next => {
                    let client = self.next_client(
                        |s| {
                            let may = self.has_budget(s.client);
                            !s.kind.is_rare() && may && self.wants_drawing(s)
                        },
                        // The pad's drawing isn't a turn of the window manager's
                        // windows, nor the root document's.
                        |s| if s.kind.is_rare() { 0 } else { s.drawn },
                    );
                    round.stage = match client {
                        Some((client, last))
                            if last <= round.began && round.clients >= CLIENT_BUDGET =>
                        {
                            Stage::Client(client)
                        }
                        _ => {
                            self.clients_overran();
                            Stage::Root { left: ROOT_BUDGET }
                        }
                    };
                }
                Stage::Client(client) => {
                    let left = CLIENT_BUDGET.saturating_sub(self.spent(client));
                    let at = self.of_client(client).filter(|_| left > 0);
                    if let Some(at) = at {
                        let (work, _) = self.paint(at, left.min(PIECE), easel);
                        if let Some(s) = self.slots.get_mut(at) {
                            s.spent = s.spent.saturating_add(work);
                        }
                        // What goes past its budget the client owes by itself.
                        // So there is a turn for [`CLIENTS_A_ROUND`] of them.
                        round.clients = round.clients.saturating_sub(work.min(left));
                        self.round = Some(round);
                        return Turn::Worked;
                    }
                    round.stage = Stage::Next;
                }
                Stage::Root { left } => {
                    // Its drawing may have been dropped while some waited.
                    self.show_ready(easel);
                    if self.presenting {
                        return Turn::Worked;
                    }
                    self.draw_block(easel);
                    let root = self.slots.iter().position(|s| s.kind == Kind::Root);
                    let root = root.filter(|i| {
                        let root = self.slots.get(*i);
                        root.is_some_and(|r| r.document.damaged())
                    });
                    match root {
                        Some(at) if left > 0 => {
                            let (work, drawn) = self.paint(at, left.min(PIECE), easel);
                            if let Some(drawn) = drawn {
                                return self.end_frame(&drawn, easel);
                            }
                            round.stage = Stage::Root {
                                left: left.saturating_sub(work),
                            };
                            self.round = Some(round);
                        }
                        Some(at) => self.overran(at),
                        None if self.owed => return self.end_frame(&Damage::NONE, easel),
                        None => {}
                    }
                    return Turn::Worked;
                }
            }
            self.round = Some(round);
        }
        Turn::Worked
    }

    /// One piece of the window that a person types into, if it is the clients'
    /// part of the round, or if the root document's drawing hasn't begun. Once it
    /// is done, the person is to see it soon: the others together have one
    /// client's budget left in this round.
    fn draw_focused(&mut self, round: &mut Round, easel: &mut D::Easel) -> Option<Turn> {
        let root_is_drawn = self.root().is_some_and(|r| r.document.drawing());
        match round.stage {
            Stage::Next | Stage::Client(_) => {}
            Stage::Root { .. } if !root_is_drawn && !self.presenting => {}
            _ => return None,
        }
        let (at, s) = self.focused(|s| self.wants_drawing(s))?;
        let left = CLIENT_BUDGET.saturating_sub(self.spent(s.client));
        let (work, drawn) = self.paint(at, left.min(PIECE), easel);
        if let Some(s) = self.slots.get_mut(at) {
            s.spent = s.spent.saturating_add(work);
        }
        if drawn.is_some() {
            round.clients = round.clients.min(CLIENT_BUDGET);
        }
        Some(Turn::Worked)
    }

    /// The block that is to be in the next frame. Another place of the text
    /// cursor that has the same pixels is the same block, and draws nothing.
    fn wanted_block(&self) -> Option<(u64, Block)> {
        let (surface, cursor) = self.cursor().filter(|_| self.person.block())?;
        Some((surface, self.place(surface, &cursor)))
    }

    /// Before the root document's drawing begins: from now on it has the block
    /// that there is to be.
    fn draw_block(&mut self, easel: &mut D::Easel) {
        if self.root().is_some_and(|r| r.document.drawing()) {
            return;
        }
        let new = self.wanted_block();
        let old = core::mem::replace(&mut self.block, new);
        if old == new {
            return;
        }
        easel.set_block(new.map(|(_, block)| block));
        for (surface, block) in [old, new].into_iter().flatten() {
            if block.surface.is_some() {
                self.redraw(surface, Some(&Damage::of(block.at)));
            } else if let Some(root) = self.root_mut() {
                root.document.redraw(block.at);
            }
        }
        self.owed = true;
    }

    /// The block of a text cursor: the nearest whole pixels, at least one and at
    /// most [`CURSOR_SIDE`] on each side. So what the root document draws anew
    /// for it is small, whatever its holder says.
    fn place(&self, surface: u64, cursor: &Cursor) -> Block {
        let is_root = self.root().is_some_and(|r| r.surface == surface);
        let nearest = |v: i64| {
            let pixel = i64::from(PIXEL);
            let v = (v + pixel / 2).div_euclid(pixel);
            i32::try_from(v).unwrap_or(i32::MAX)
        };
        let side = |from: i32, long: u32| {
            let first = nearest(from.into());
            let end = nearest(i64::from(from) + i64::from(long));
            let most = first.saturating_add_unsigned(CURSOR_SIDE);
            (first, end.clamp(first + 1, most))
        };
        let (x0, x1) = side(cursor.x, cursor.width);
        let (y0, y1) = side(cursor.y, cursor.height);
        Block {
            surface: (!is_root).then_some(surface),
            at: PixelRect { x0, y0, x1, y1 },
        }
    }

    /// Draws a piece of the pad or of the console, of each of which there is one
    /// at most. Returns what is left of its budget, or None if it isn't to be
    /// drawn any more in this round.
    fn paint_kind(&mut self, kind: Kind, left: u32, easel: &mut D::Easel) -> Option<u32> {
        let wants = |s: &Slot<D>| s.kind == kind && self.wants_drawing(s);
        let at = self.slots.iter().position(wants)?;
        if left == 0 {
            self.overran(at);
            return None;
        }
        let (work, _) = self.paint(at, left.min(PIECE), easel);
        Some(left.saturating_sub(work))
    }

    /// The client's surface that was drawn longest ago, of those that are to
    /// be.
    fn of_client(&self, client: u32) -> Option<usize> {
        let all = self.slots.iter().enumerate();
        all.filter(|(_, s)| s.client == client && !s.kind.is_rare() && self.wants_drawing(s))
            .min_by_key(|(_, s)| s.drawn)
            .map(|(i, _)| i)
    }

    /// Draws a piece of one document. Returns the work, and which pixels of the
    /// picture differ from the one before when it is done.
    fn paint(&mut self, at: usize, budget: u32, easel: &mut D::Easel) -> (u32, Option<Damage>) {
        let now = self.tick();
        // The root's drawing copies the pictures of these.
        let mut seen = [0; SURFACES];
        let mut count = 0;
        for s in self.slots.iter().filter(|s| self.is_seen(s)) {
            if let Some(place) = seen.get_mut(count) {
                *place = s.surface;
                count += 1;
            }
        }
        let Some(s) = self.slots.get_mut(at) else {
            return (budget, None);
        };
        s.drawn = now;
        // No drawing goes on with other letters than it began with.
        let looked = s.look(easel);
        let seen = seen.get(..count).unwrap_or(&[]);
        let p = s.document.paint(s.surface, seen, easel, budget);
        // A document that says it did nothing mustn't be asked for ever.
        let work = p.work.max(1).saturating_add(looked);
        let mut drawn = None;
        if p.done {
            drawn = Some(p.drawn);
            s.canvas = s.now;
            if s.kind != Kind::Root {
                s.ready = drawn;
                self.show_ready(easel);
            }
        }
        self.worked(work);
        (work, drawn)
    }

    /// Shows the pictures that are ready, unless the root document is being
    /// drawn. The work was counted when each was done.
    fn show_ready(&mut self, easel: &mut D::Easel) {
        if self.root().is_some_and(|r| r.document.drawing()) {
            return;
        }
        for i in 0..self.slots.len() {
            let Some(s) = self.slots.get_mut(i) else {
                break;
            };
            let Some(drawn) = s.ready.take() else {
                continue;
            };
            let surface = s.surface;
            easel.show(surface, &drawn);
            s.shown = s.canvas;
            if self.get(surface).is_some_and(|s| self.is_seen(s)) {
                self.redraw(surface, Some(&drawn));
            }
        }
    }

    /// The root document has changed, and names these surfaces.
    fn name(&mut self) {
        let mut before = [0; SURFACES];
        for (place, s) in before.iter_mut().zip(&self.named) {
            *place = *s;
        }
        let before = before.get(..self.named.len()).unwrap_or(&[]);
        let (slots, named) = (&self.slots, &mut self.named);
        named.clear();
        let Some(root) = slots.iter().find(|s| s.kind == Kind::Root) else {
            return;
        };
        root.document.placed(&mut |placed: Placed| {
            let is = |s: &Slot<D>| s.surface == placed.surface && s.kind != Kind::Root;
            if !named.contains(&placed.surface) && slots.iter().any(is) {
                named.push(placed.surface);
            }
        });
        // The change itself may be somewhere else than an element that names a
        // surface which wasn't there before.
        for i in 0..self.named.len() {
            if let Some(s) = self.named.get(i).copied().filter(|s| !before.contains(s)) {
                self.redraw(s, None);
            }
        }
        self.owed |= before.iter().any(|s| !self.named.contains(s));
        self.drop_hidden();
    }

    /// Drops the drawings of surfaces that aren't shown. Nobody would finish
    /// them, and their changes would wait for that.
    fn drop_hidden(&mut self) {
        for s in &mut self.slots {
            if s.kind != Kind::Root && !self.named.contains(&s.surface) {
                s.document.drop_paint();
            }
        }
    }

    /// A budget is used up, and the surface isn't done.
    fn overran(&mut self, at: usize) {
        if let Some(s) = self.slots.get_mut(at) {
            s.overruns = s.overruns.saturating_add(1);
            let (surface, frames) = (s.surface, s.overruns);
            self.out.push(ToDesk::Overrun { surface, frames });
        }
    }

    /// No client is drawn any more in this round. Whoever has used its budget up
    /// and isn't done has overrun it. Whoever had no turn has not.
    fn clients_overran(&mut self) {
        for i in 0..self.slots.len() {
            let overran = self.slots.get(i).is_some_and(|s| {
                !s.kind.is_rare() && self.wants_drawing(s) && !self.has_budget(s.client)
            });
            if overran {
                self.overran(i);
            }
        }
    }

    /// The root document is drawn, or there is none.
    fn end_frame(&mut self, drawn: &Damage, easel: &mut D::Easel) -> Turn {
        let changed = easel.frame(drawn);
        self.frames = self.frames.saturating_add(1);
        self.owed = false;
        self.presenting = true;
        self.outdated = false;
        self.front.epoch = Some(self.epoch);
        self.front.placed.clone_from(&self.named);
        self.front_has_block = self.block.is_some();
        for i in 0..self.slots.len() {
            let seen = self.slots.get(i).is_some_and(|s| self.is_seen(s));
            if let Some(s) = self.slots.get_mut(i) {
                let shown = if s.kind == Kind::Root {
                    s.canvas
                } else {
                    s.shown
                };
                s.front = seen.then_some(shown);
            }
        }
        self.show_ready(easel);
        Turn::Frame {
            number: self.frames,
            changed,
        }
    }

    // ---- What is on the glass ------------------------------------------------

    /// Tells the desk what is on the glass, where that is news. It is true at
    /// any time.
    fn tell(&mut self) {
        for i in 0..self.slots.len() {
            let Some(s) = self.slots.get(i) else { break };
            let seen = s.kind == Kind::Root || self.may_show(s);
            let change = s.glass.filter(|_| seen).map_or(0, |g| g.change);
            let placed = self.glass.placed.contains(&s.surface);
            let Some(s) = self.slots.get_mut(i) else {
                break;
            };
            let surface = s.surface;
            if change > s.told {
                s.told = change;
                self.out.push(ToDesk::Shown { surface, change });
            }
            if placed != s.told_placed {
                s.told_placed = placed;
                self.out.push(ToDesk::Placed { surface, placed });
            }
        }
        self.tell_pad();
    }

    /// Tells that the pad is on the screen, once in an epoch, with the root
    /// document around it, both as they are now and with no change that waits.
    fn tell_pad(&mut self) {
        if self.pad_told || self.glass.epoch != Some(self.epoch) {
            return;
        }
        let Some(pad) = self.slots.iter().find(|s| s.kind == Kind::Pad) else {
            return;
        };
        let whole = |s: &Slot<D>| {
            let as_now = s.glass.is_some_and(|g| g.look == s.now.look);
            as_now && s.change.is_none()
        };
        // One that the root document names no more may be gone without a pixel
        // that changed, if it lay past an edge.
        let named = self.named.contains(&pad.surface);
        if named && whole(pad) && self.root().is_some_and(whole) {
            self.pad_told = true;
            self.out.push(ToDesk::PadShown {
                surface: pad.surface,
                epoch: self.epoch,
            });
        }
    }
}

/// Whether a client is the window manager or the server itself, whose parts are
/// apart from the clients'.
const fn is_own(client: u32) -> bool {
    matches!(client, MANAGER | CONSOLE)
}

/// Pixels of a surface, where an element shows it.
fn moved(part: &PixelRect, to: &PixelRect) -> PixelRect {
    PixelRect {
        x0: part.x0.saturating_add(to.x0),
        y0: part.y0.saturating_add(to.y0),
        x1: part.x1.saturating_add(to.x0),
        y1: part.y1.saturating_add(to.y0),
    }
}

/// What a document may grow to.
struct Room {
    /// Most octets of the client's documents together.
    most: usize,
    /// What its others have.
    used: usize,
    /// What all other clients' surfaces, and this one's others, have beyond
    /// what is set aside. None for the window manager, whose part is its own.
    shared: Option<usize>,
}

impl Room {
    /// Does a batch, if there is room for what the document is then.
    fn change<D: Document>(
        &self,
        document: &mut D,
        batch: &[u8],
        easel: &D::Easel,
    ) -> Result<(), Unchanged> {
        // One batch at a time takes a way back, so that counts once.
        let room = self.most.saturating_sub(self.used).saturating_add(WAY_BACK);
        let mut fits = Ok(());
        let done = document.change(batch, room, easel, &mut |price| {
            fits = self.check::<D>(price.octets);
            fits.is_ok()
        });
        match done {
            Ok(()) => fits,
            Err(Refused::Over { bound, maximum, .. }) => Err(Unchanged::Over {
                limit: Limit::Document(bound),
                maximum,
            }),
            Err(Refused::Bad { problem, at, .. }) => Err(Unchanged::Bad { problem, at }),
            // Refused::Memory. A client can bring down what its documents hold.
            Err(_) => over(Limit::ClientMemory, self.most),
        }
    }

    fn check<D: Document>(&self, octets: usize) -> Result<(), Unchanged> {
        if self.used.saturating_add(octets) > self.most {
            return over(Limit::ClientMemory, self.most);
        }
        let beyond = Slot::<D>::beyond(octets);
        match self.shared {
            Some(shared) if shared.saturating_add(beyond) > SHARED_MEMORY => {
                over(Limit::SharedMemory, SHARED_MEMORY)
            }
            _ => Ok(()),
        }
    }
}

fn over(limit: Limit, maximum: usize) -> Result<(), Unchanged> {
    Err(Unchanged::Over {
        limit,
        maximum: maximum as u64,
    })
}
