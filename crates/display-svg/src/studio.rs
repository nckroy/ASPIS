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
//! # One frame
//!
//! 1. The root document, for up to [`ROOT_BUDGET`].
//! 2. The pad, if the root shows it, for up to [`PAD_BUDGET`].
//! 3. The clients in turn, who was drawn longest ago first, each for up to
//!    [`CLIENT_BUDGET`] over all its surfaces that the root shows, and
//!    together for up to [`CLIENTS_BUDGET`]. A client begins only if a whole
//!    budget is left, so nobody's turn is spent on a rest.
//!
//! Whoever isn't done goes on in the next frame, and its picture before stays.
//! A change to a document waits until its drawing is done, so a client that
//! changes faster than it is drawn still gets drawn.
//!
//! # What is hidden
//!
//! While the screen is locked, or a passphrase is typed, no client's surface is
//! drawn, shown or told that it was ([`ToStudio::Show`]). The changes are
//! checked and done all the same. What was half drawn is dropped.
//!
//! Each such message begins an epoch. The studio then makes a frame even if no
//! document has changed. Once one shows the pad, it says [`ToDesk::PadShown`],
//! but not while a change of the pad or of the root document waits or isn't
//! drawn. So a person who types a passphrase sees all that the window manager
//! did to either before it gave the focus. Before that no key reaches the pad.
//!
//! # Memory
//!
//! The sums are worked out from the documents that are there, each time, over
//! at most [`SURFACES`] of them. So nothing has to be given back when a surface
//! ends, and nothing can be forgotten.

use alloc::vec::Vec;

use crate::{
    document::{Cursor, Document, Fixed},
    kind::{Kind, MANAGER},
    limits::{
        CLIENT_BUDGET, CLIENT_MEMORY, CLIENTS_BUDGET, MANAGER_MEMORY, PAD_BUDGET, PIECE,
        ROOT_BUDGET, SET_ASIDE, SHARED_MEMORY, SURFACES,
    },
    message::{Limit, Outbox, Question, ToDesk, ToStudio, Unchanged, Under, Words},
};

/// Where the surfaces' pictures are.
pub trait Layers<C: ?Sized> {
    /// The canvas of a surface.
    fn layer(&mut self, surface: u64) -> &mut C;
}

/// What a turn did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Turn {
    /// Nothing waits. The program waits for a message.
    Idle,
    Worked,
    /// A frame is over. The program shows it before it hands on the messages
    /// that wait, since those say what is on the screen.
    Frame {
        /// Counted from 1.
        number: u64,
        /// Some picture is new, or other surfaces are to be seen
        /// ([`Studio::shown`]). Otherwise the screen has it all already.
        changed: bool,
    },
}

struct Slot<D> {
    surface: u64,
    client: u32,
    kind: Kind,
    document: D,
    /// The document's drawing is in progress.
    drawing: bool,
    /// Its picture is what the document is now, and was so in this epoch.
    fresh: bool,
    /// The desk was told that the root document shows it.
    told_placed: bool,
    /// The last change that is in the document.
    last: u64,
    /// The last one that is in the picture.
    picture: u64,
    /// The last one that the desk was told is shown.
    told: u64,
    change: Option<(u64, Words)>,
    measure: Option<(u64, Question)>,
    /// A change was served last, so a text is next.
    measure_next: bool,
    /// When it was served last, and drawn last, on [`Studio::clock`].
    served: u64,
    drawn: u64,
    overruns: u64,
}

impl<D: Document> Slot<D> {
    /// A change waits, and nothing is in its way.
    fn may_change(&self) -> bool {
        self.change.is_some() && !self.drawing
    }

    fn wants_service(&self) -> bool {
        self.measure.is_some() || self.may_change()
    }

    /// Its octets beyond what is set aside for each surface.
    fn beyond(octets: usize) -> usize {
        octets.saturating_sub(SET_ASIDE)
    }
}

/// Who is drawn, and with how much left.
#[derive(Clone, Copy)]
enum Stage {
    Root {
        left: u32,
    },
    Pad {
        left: u32,
    },
    /// The next client is to be chosen.
    Next,
    Client {
        client: u32,
        left: u32,
    },
}

#[derive(Clone, Copy)]
struct Frame {
    stage: Stage,
    /// What is left for clients.
    clients: u32,
    /// The clock when it began: a client drawn since had its turn.
    began: u64,
    changed: bool,
}

/// The documents, and whose turn it is (module docs).
pub struct Studio<D> {
    slots: Vec<Slot<D>>,
    /// The surfaces that the root document's last picture shows.
    placed: Vec<u64>,
    /// What the desk said last ([`ToStudio::Show`]).
    epoch: u64,
    clients: bool,
    /// The desk was told of the pad in this epoch.
    pad_told: bool,
    /// A frame is to be made, though no document has changed: other surfaces
    /// are to be seen than before.
    owed: bool,
    hit: Option<(u64, Fixed, Fixed)>,
    cursor: Option<(u64, Cursor)>,
    /// Goes up with each turn that somebody gets.
    clock: u64,
    frame: Option<Frame>,
    frames: u64,
    out: Outbox<ToDesk>,
}

impl<D: Document> Default for Studio<D> {
    fn default() -> Self {
        Self::new()
    }
}

impl<D: Document> Studio<D> {
    pub fn new() -> Self {
        Studio {
            slots: Vec::with_capacity(SURFACES),
            placed: Vec::with_capacity(SURFACES),
            epoch: 0,
            clients: false,
            pad_told: false,
            owed: false,
            hit: None,
            cursor: None,
            clock: 0,
            frame: None,
            frames: 0,
            out: Outbox::new(),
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

    /// The surfaces that the root document's last picture shows, without those
    /// that ended.
    pub fn placed(&self) -> impl Iterator<Item = u64> {
        let there = |s: &&u64| self.get(**s).is_some();
        self.placed.iter().filter(there).copied()
    }

    /// Those that a frame shows now: without clients' while the screen is
    /// locked or a passphrase is typed. The program puts only these on the
    /// screen, and the root document below them.
    pub fn shown(&self) -> impl Iterator<Item = u64> {
        self.placed().filter(|s| {
            let slot = self.get(*s);
            slot.is_some_and(|s| self.may_show(s))
        })
    }

    /// The text cursor, if a person is to see it: a block over the picture of
    /// this surface. The program draws it and blinks it, which takes no frame,
    /// so it asks for it anew after each message.
    pub fn cursor(&self) -> Option<(u64, Cursor)> {
        let seen = |s: u64| self.get(s).is_some_and(|s| self.is_seen(s));
        self.cursor.filter(|(s, _)| seen(*s))
    }

    fn may_show(&self, s: &Slot<D>) -> bool {
        self.clients || (s.client == MANAGER && s.kind != Kind::Console)
    }

    /// Whether the root document shows it, and nothing hides it.
    fn is_seen(&self, s: &Slot<D>) -> bool {
        s.kind == Kind::Root || (self.may_show(s) && self.placed.contains(&s.surface))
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

    // ---- The desk ----------------------------------------------------------

    /// The next message for the desk.
    pub fn next_message(&mut self) -> Option<ToDesk> {
        self.out.pop()
    }

    /// A message from the desk. What takes long waits for its turn.
    pub fn take(&mut self, m: ToStudio) {
        match m {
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
                    drawing: false,
                    fresh: false,
                    told_placed: false,
                    last: 0,
                    picture: 0,
                    told: 0,
                    change: None,
                    measure: None,
                    measure_next: false,
                    // It is behind everybody who waits now, so a client gets
                    // no turn sooner by asking for new surfaces.
                    served: self.clock,
                    drawn: self.clock,
                    overruns: 0,
                });
            }
            // The desk may have taken back the message that it was made, so
            // this answers for any.
            ToStudio::Close { surface } => {
                let root = self.root().is_some_and(|r| r.surface == surface);
                // What it showed goes from the screen.
                self.owed |= self.get(surface).is_some_and(|s| self.is_seen(s));
                self.slots.retain(|s| s.surface != surface);
                // Without a root document nothing is shown.
                self.placed.retain(|s| *s != surface && !root);
                self.drop_hidden();
                self.out.forget(surface);
                self.out.push(ToDesk::Gone { surface });
            }
            ToStudio::Resize { surface, size } => {
                if let Some(s) = self.get_mut(surface) {
                    s.document.resize(size);
                    s.drawing = false;
                    s.fresh = false;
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
                self.clients = clients;
                self.pad_told = false;
                self.owed = true;
                // Nothing that was begun before goes into a frame of this
                // epoch, the window manager's own neither.
                self.frame = None;
                for s in &mut self.slots {
                    if s.drawing {
                        s.document.drop_paint();
                        s.drawing = false;
                    }
                    s.fresh = !s.document.damaged();
                }
            }
            ToStudio::Cursor(cursor) => self.cursor = cursor,
            ToStudio::Hit { ticket, x, y } => {
                debug_assert!(self.hit.is_none(), "one hit test waits");
                self.hit = Some((ticket, x, y));
            }
        }
    }

    // ---- Turns -------------------------------------------------------------

    /// One turn (module docs).
    pub fn turn<L: Layers<D::Canvas>>(&mut self, layers: &mut L) -> Turn {
        let mut worked = false;
        if let Some((ticket, x, y)) = self.hit.take() {
            let under = self.under(x, y);
            self.out.push(ToDesk::Hit { ticket, under });
            worked = true;
        }
        worked |= self.serve();
        match self.draw(layers) {
            Turn::Idle if worked => Turn::Worked,
            other => other,
        }
    }

    fn tick(&mut self) -> u64 {
        // At one in each nanosecond it lasts for 584 years.
        self.clock = self.clock.saturating_add(1);
        self.clock
    }

    /// What a person points at. Where a surface is hidden, that is the root
    /// document.
    fn under(&self, x: Fixed, y: Fixed) -> Option<Under> {
        let root = self.root()?;
        let hit = root.document.hit(x, y);
        let shown = hit.and_then(|h| h.shows).and_then(|inside| {
            let s = self.get(inside.surface)?;
            (s.kind != Kind::Root && self.may_show(s)).then_some((s, inside))
        });
        Some(match shown {
            Some((s, inside)) => Under {
                surface: s.surface,
                x: inside.x,
                y: inside.y,
                element: s.document.hit(inside.x, inside.y).map(|h| h.element),
            },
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

    /// Checks one batch or measures one text.
    fn serve(&mut self) -> bool {
        let Some((client, _)) = self.next_client(Slot::wants_service, |s| s.served) else {
            return false;
        };
        let now = self.tick();
        let mine = self.slots.iter().enumerate();
        let mine = mine.filter(|(_, s)| s.client == client && s.wants_service());
        let Some((at, _)) = mine.min_by_key(|(_, s)| s.served) else {
            return false;
        };
        let room = self.room(at, client);
        let Some(s) = self.slots.get_mut(at) else {
            return false;
        };
        s.served = now;
        let change_now = s.may_change() && !(s.measure_next && s.measure.is_some());
        s.measure_next = change_now;
        if change_now {
            if let Some((number, batch)) = s.change.take() {
                let answer = room.check(&s.document, &batch.0).map(|()| {
                    s.document.apply(&batch.0);
                    s.last = number;
                    s.fresh &= !s.document.damaged();
                });
                let surface = s.surface;
                self.out.push(ToDesk::Changed {
                    surface,
                    number,
                    answer,
                });
                self.unseen(at);
            }
        } else if let Some((number, q)) = s.measure.take() {
            let text = core::str::from_utf8(&q.text.0).unwrap_or("");
            let width = s.document.measure(q.style, text, q.at);
            let surface = s.surface;
            self.out.push(ToDesk::Measured {
                surface,
                number,
                width,
            });
        }
        true
    }

    /// A change that needs no drawing is in the picture already, and one that
    /// was refused is over. Whoever waits for that would wait for a frame that
    /// doesn't come.
    fn unseen(&mut self, at: usize) {
        if let Some(s) = self.slots.get_mut(at)
            && !s.document.damaged()
        {
            s.picture = s.last;
        }
        // Between two frames every picture is on the screen, unless a frame was
        // dropped with what was drawn for it. Then another one is owed.
        if self.frame.is_none() && !self.owed {
            self.tell_shown();
            self.tell_pad();
        }
    }

    /// What the document at this place may grow to.
    fn room(&self, at: usize, client: u32) -> Room {
        let others = || {
            let all = self.slots.iter().enumerate();
            all.filter(move |(i, _)| *i != at).map(|(_, s)| s)
        };
        let of_client = others().filter(|s| s.client == client);
        let of_all = others().filter(|s| s.client != MANAGER);
        Room {
            most: if client == MANAGER {
                MANAGER_MEMORY
            } else {
                CLIENT_MEMORY
            },
            used: of_client.map(|s| s.document.octets()).sum(),
            shared: (client != MANAGER)
                .then(|| of_all.map(|s| Slot::<D>::beyond(s.document.octets())).sum()),
        }
    }

    // ---- Drawing -----------------------------------------------------------

    fn wants_drawing(&self, s: &Slot<D>) -> bool {
        s.document.damaged() && self.is_seen(s)
    }

    /// One piece of a frame.
    fn draw<L: Layers<D::Canvas>>(&mut self, layers: &mut L) -> Turn {
        let mut frame = match self.frame.take() {
            Some(f) => f,
            None if self.owed || self.slots.iter().any(|s| self.wants_drawing(s)) => Frame {
                stage: Stage::Root { left: ROOT_BUDGET },
                clients: CLIENTS_BUDGET,
                began: self.clock,
                // Other surfaces are to be seen.
                changed: core::mem::take(&mut self.owed),
            },
            None => return Turn::Idle,
        };
        // Each step either draws, or goes on to a later stage, or to a client
        // that has something to draw.
        loop {
            let (left, at) = match frame.stage {
                Stage::Root { left } => (left, self.of_kind(Kind::Root)),
                Stage::Pad { left } => (left, self.of_kind(Kind::Pad)),
                Stage::Client { client, left } => (left, self.of_client(client)),
                Stage::Next => {
                    let client = self.next_client(
                        |s| !s.kind.is_rare() && self.wants_drawing(s),
                        // The root's and the pad's drawing isn't a turn of the
                        // window manager's windows.
                        |s| if s.kind.is_rare() { 0 } else { s.drawn },
                    );
                    match client {
                        Some((client, last))
                            if last <= frame.began && frame.clients >= CLIENT_BUDGET =>
                        {
                            frame.stage = Stage::Client {
                                client,
                                left: CLIENT_BUDGET,
                            };
                            continue;
                        }
                        _ => return self.end_frame(frame.changed),
                    }
                }
            };
            let Some(at) = at.filter(|_| left > 0) else {
                self.overran(frame.stage);
                frame.stage = match frame.stage {
                    Stage::Root { .. } => Stage::Pad { left: PAD_BUDGET },
                    _ => Stage::Next,
                };
                continue;
            };
            let (work, done) = self.paint(at, left.min(PIECE), layers);
            frame.changed |= done;
            let left = left.saturating_sub(work);
            frame.stage = match frame.stage {
                Stage::Root { .. } => Stage::Root { left },
                Stage::Pad { .. } => Stage::Pad { left },
                Stage::Client { client, .. } => {
                    frame.clients = frame.clients.saturating_sub(work);
                    Stage::Client { client, left }
                }
                Stage::Next => Stage::Next,
            };
            self.frame = Some(frame);
            return Turn::Worked;
        }
    }

    fn of_kind(&self, kind: Kind) -> Option<usize> {
        let mut all = self.slots.iter();
        all.position(|s| s.kind == kind && self.wants_drawing(s))
    }

    /// The client's surface that was drawn longest ago, of those that are to
    /// be.
    fn of_client(&self, client: u32) -> Option<usize> {
        let all = self.slots.iter().enumerate();
        all.filter(|(_, s)| s.client == client && !s.kind.is_rare() && self.wants_drawing(s))
            .min_by_key(|(_, s)| s.drawn)
            .map(|(i, _)| i)
    }

    /// Draws a piece of one document. Returns the work and whether its picture
    /// is done.
    fn paint<L: Layers<D::Canvas>>(
        &mut self,
        at: usize,
        budget: u32,
        layers: &mut L,
    ) -> (u32, bool) {
        let now = self.tick();
        let Some(s) = self.slots.get_mut(at) else {
            return (budget, false);
        };
        s.drawn = now;
        let p = s.document.paint(layers.layer(s.surface), budget);
        s.drawing = !p.done;
        if p.done {
            s.picture = s.last;
            s.fresh = true;
            if s.kind == Kind::Root {
                self.place(at);
            }
        }
        // A document that says it did nothing mustn't be asked for ever.
        (p.work.max(1), p.done)
    }

    /// The root document has a new picture, which shows these surfaces. A number
    /// that is no surface's shows nothing, even if one gets it later, until the
    /// root is drawn again.
    fn place(&mut self, root: usize) {
        let Some(root) = self.slots.get(root) else {
            return;
        };
        let (slots, placed) = (&self.slots, &mut self.placed);
        placed.clear();
        root.document.placed(&mut |surface| {
            let there = slots
                .iter()
                .any(|s| s.surface == surface && s.kind != Kind::Root);
            if there && !placed.contains(&surface) {
                placed.push(surface);
            }
        });
        self.drop_hidden();
    }

    /// Drops the drawings of surfaces that aren't shown. Nobody would finish
    /// them, and their changes would wait for that.
    fn drop_hidden(&mut self) {
        for s in &mut self.slots {
            if s.drawing && !self.placed.contains(&s.surface) && s.kind != Kind::Root {
                s.document.drop_paint();
                s.drawing = false;
            }
        }
    }

    /// A budget is used up, or nothing is left to draw with it.
    fn overran(&mut self, stage: Stage) {
        for i in 0..self.slots.len() {
            let Some(s) = self.slots.get(i) else { break };
            let its = match stage {
                Stage::Root { .. } => s.kind == Kind::Root,
                Stage::Pad { .. } => s.kind == Kind::Pad,
                Stage::Client { client, .. } => s.client == client && !s.kind.is_rare(),
                Stage::Next => false,
            };
            if !its || !self.wants_drawing(s) {
                continue;
            }
            if let Some(s) = self.slots.get_mut(i) {
                s.overruns = s.overruns.saturating_add(1);
                let (surface, frames) = (s.surface, s.overruns);
                self.out.push(ToDesk::Overrun { surface, frames });
            }
        }
    }

    fn end_frame(&mut self, changed: bool) -> Turn {
        self.frames = self.frames.saturating_add(1);
        self.tell_shown();
        self.tell_placed();
        self.tell_pad();
        Turn::Frame {
            number: self.frames,
            changed,
        }
    }

    /// Tells which changes the screen shows, where that is news.
    fn tell_shown(&mut self) {
        for i in 0..self.slots.len() {
            let Some(s) = self.slots.get(i) else { break };
            if !self.is_seen(s) || s.picture <= s.told {
                continue;
            }
            if let Some(s) = self.slots.get_mut(i) {
                s.told = s.picture;
                self.out.push(ToDesk::Shown {
                    surface: s.surface,
                    change: s.picture,
                });
            }
        }
    }

    /// Tells which surfaces the root document shows, where that is news.
    fn tell_placed(&mut self) {
        for s in &mut self.slots {
            let placed = self.placed.contains(&s.surface);
            if placed != s.told_placed {
                s.told_placed = placed;
                self.out.push(ToDesk::Placed {
                    surface: s.surface,
                    placed,
                });
            }
        }
    }

    /// Tells that the pad is on the screen, once in an epoch, with the root
    /// document around it, both as they are now and with no change that waits.
    fn tell_pad(&mut self) {
        let Some(pad) = self.slots.iter().find(|s| s.kind == Kind::Pad) else {
            return;
        };
        let now = |s: &Slot<D>| s.fresh && s.change.is_none();
        let whole = now(pad) && self.root().is_some_and(now) && self.is_seen(pad);
        if whole && !self.pad_told {
            self.pad_told = true;
            self.out.push(ToDesk::PadShown {
                surface: pad.surface,
                epoch: self.epoch,
            });
        }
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
    fn check<D: Document>(&self, document: &D, batch: &[u8]) -> Result<(), Unchanged> {
        let price = document.check(batch)?;
        let over = |limit, maximum: usize| {
            Err(Unchanged::Over {
                limit,
                maximum: maximum as u64,
            })
        };
        if self.used.saturating_add(price.octets) > self.most {
            return over(Limit::ClientMemory, self.most);
        }
        let beyond = Slot::<D>::beyond(price.octets);
        match self.shared {
            Some(shared) if shared.saturating_add(beyond) > SHARED_MEMORY => {
                over(Limit::SharedMemory, SHARED_MEMORY)
            }
            _ => Ok(()),
        }
    }
}
