// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Who gets the keys: the focus, and the attention key.
//!
//! | Mode | Keys | Clients' surfaces |
//! |---|---|---|
//! | [`Open`](Mode::Open) | To the surface with the focus, reserved ones to the window manager | Shown |
//! | [`Locked`](Mode::Locked), [`Pressed`](Mode::Pressed), [`Waiting`](Mode::Waiting) | **Dropped,** reserved ones too | Hidden |
//! | [`Entry`](Mode::Entry) | To the pad alone, reserved ones to the window manager | Hidden |
//!
//! **A press of the attention key does all of this in the call that brings the
//! key,** and tells the window manager last ([`Desk::go_dark`]).
//!
//! **One press is good for one entry.** From `Entry` the ways lead to `Open`
//! and `Locked`, and from there no pad gets the keys without another press.
//!
//! **Why an epoch.** The studio says which pad a frame shows, and in which
//! epoch that frame was begun. Each press, and each time that a pad is to get
//! the keys, begins a new one. So a frame from before never opens the way for
//! keys, however late its message comes.

use aspis_interfaces::aspis::surface::v1::types::Modifiers;

use super::{
    Desk, Live, Place,
    reading::{screen, surface},
};
use crate::{
    key::{Action, Key, Told},
    kind::{Kind, MANAGER},
    message::ToStudio,
    refusal::NotDone,
};

/// Who may get keys now (module docs).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    /// Nobody, until the attention key is pressed.
    Locked,
    /// Nobody, until the window manager gives the focus to its pad.
    Pressed,
    /// Nobody, until this pad is on the screen.
    Waiting { pad: u64 },
    /// This pad, and nobody else.
    Entry { pad: u64 },
    /// Whoever has the focus.
    Open,
}

impl<G: Copy + Eq> Desk<G> {
    pub fn mode(&self) -> Mode {
        self.mode
    }

    /// The surface that gets the keys now.
    pub fn target(&self) -> Option<u64> {
        match self.mode {
            Mode::Entry { pad } => Some(pad),
            Mode::Open => self.focus,
            Mode::Locked | Mode::Pressed | Mode::Waiting { .. } => None,
        }
    }

    /// How often the keys went to somebody else than before, or the screen went
    /// dark. **When it has changed, the input side has to let go of every key** before it gives
    /// another event (`aspis_input`'s `Input::release_all`). Otherwise it goes on
    /// repeating the one that is held, into the new surface.
    pub fn moves(&self) -> u64 {
        self.moves
    }

    /// `focus`.
    pub fn focus(&mut self, badge: u64, to: Option<u64>) -> Result<(), NotDone> {
        self.managed_by(badge)?;
        let Some(to) = to else {
            match self.mode {
                Mode::Open => self.move_focus(None),
                // The press before is still good for an entry.
                Mode::Waiting { .. } => self.mode = Mode::Pressed,
                Mode::Entry { .. } => self.go_dark(Mode::Locked),
                Mode::Locked | Mode::Pressed => {}
            }
            return Ok(());
        };
        let kind = self.get(to).map(|l| l.kind);
        match (kind, self.mode) {
            // Nobody reads what is typed there.
            (None | Some(Kind::Console), _) => Err(NotDone::NoSuchSurface),
            (Some(Kind::Pad), Mode::Waiting { pad } | Mode::Entry { pad }) if pad == to => Ok(()),
            // There is one pad at a time, and a mode names one that is there.
            (Some(Kind::Pad), Mode::Pressed | Mode::Waiting { .. }) => {
                self.mode = Mode::Waiting { pad: to };
                self.begin_epoch();
                Ok(())
            }
            (Some(Kind::Root | Kind::Window), Mode::Entry { .. }) => {
                self.lift();
                self.mode = Mode::Open;
                self.focus = Some(to);
                self.moves = self.moves.saturating_add(1);
                self.tell(to, surface::FOCUS);
                self.begin_epoch();
                self.look();
                Ok(())
            }
            (Some(Kind::Root | Kind::Window), Mode::Open) => {
                if self.focus != Some(to) {
                    self.move_focus(Some(to));
                }
                Ok(())
            }
            _ => Err(NotDone::AttentionFirst),
        }
    }

    /// `lock`.
    pub fn lock(&mut self, badge: u64) -> Result<(), NotDone> {
        self.managed_by(badge)?;
        if self.mode != Mode::Locked {
            self.go_dark(Mode::Locked);
        }
        Ok(())
    }

    /// The attention key went down.
    pub(super) fn press(&mut self) {
        self.go_dark(Mode::Pressed);
        self.presses = self.presses.saturating_add(1);
        self.tell_manager(screen::ATTENTION);
    }

    /// Takes the keys from everybody, and hides what isn't the window
    /// manager's own. Nothing of this waits for anybody.
    pub(super) fn go_dark(&mut self, mode: Mode) {
        self.lift();
        // Reserved keys that are held go up as well: their own ups will be
        // dropped.
        self.let_go_all(Told::Manager);
        self.focus = None;
        self.mode = mode;
        self.moves = self.moves.saturating_add(1);
        // A click from before says nothing about what is shown from now on.
        self.points.clear();
        self.events.unmark(screen::CLICKED);
        if let Some((_, event)) = &mut self.asked {
            *event = None;
        }
        let had = self.buttons.emptied();
        self.let_go_pointer(had);
        self.begin_epoch();
        self.look();
    }

    fn begin_epoch(&mut self) {
        self.epoch = self.epoch.saturating_add(1);
        // The studio forgets the text cursor with that, so it is told again.
        self.cursor = None;
        self.out.push(ToStudio::Show {
            epoch: self.epoch,
            clients: self.mode == Mode::Open,
        });
    }

    /// The studio says that a frame shows this pad.
    pub(super) fn pad_shown(&mut self, surface: u64, epoch: u64) {
        if self.mode == (Mode::Waiting { pad: surface }) && epoch == self.epoch {
            self.mode = Mode::Entry { pad: surface };
            self.moves = self.moves.saturating_add(1);
            self.tell(surface, surface::FOCUS);
        }
    }

    fn move_focus(&mut self, to: Option<u64>) {
        self.lift();
        self.focus = to;
        self.moves = self.moves.saturating_add(1);
        if let Some(to) = to {
            self.tell(to, surface::FOCUS);
        }
    }

    /// Whoever gets the keys gets no more. A window is told that each key is up
    /// that it was told is down. What waits at a pad is wiped, since nobody
    /// needs a passphrase that wasn't finished.
    fn lift(&mut self) {
        let Some(from) = self.target() else { return };
        let by = Told::Surface(from);
        if self.get(from).is_some_and(|l| l.kind == Kind::Pad) {
            let held = self.keys.forget(by);
            if let Some(live) = self.get_mut(from) {
                live.events.wipe(held);
            }
        }
        self.let_go_all(by);
        self.tell(from, surface::FOCUS);
    }

    /// Tells this one that all is up that it was told is down. Whether there was
    /// anything.
    pub(super) fn let_go_all(&mut self, by: Told) -> bool {
        let mut any = false;
        while let Some(usage) = self.keys.forget_one(by) {
            self.let_go(usage, by);
            any = true;
        }
        any
    }

    /// Tells that a key is up that isn't known to be.
    pub(super) fn let_go(&mut self, usage: u32, told: Told) {
        if let Some(up) = Key::new(usage, Action::Up, Modifiers(0), "") {
            self.give(&up, told);
        }
    }

    /// A surface is about to end. If it has the focus, that is gone.
    pub(super) fn lose(&mut self, surface: u64) {
        match self.mode {
            // The press before is still good for another pad.
            Mode::Waiting { pad } if pad == surface => self.mode = Mode::Pressed,
            Mode::Entry { pad } if pad == surface => self.go_dark(Mode::Locked),
            Mode::Open if self.focus == Some(surface) => {
                self.focus = None;
                self.moves = self.moves.saturating_add(1);
                self.keys.forget(Told::Surface(surface));
            }
            _ => {}
        }
    }

    /// Whether a surface can be seen while the screen is as it is now.
    pub(super) fn may_show(&self, live: &Live) -> bool {
        self.mode == Mode::Open || live.client == MANAGER
    }

    /// Tells each holder whose surface has come or gone from the screen.
    pub(super) fn look(&mut self) {
        for at in 0..self.places.len() {
            let Some(Place::Live { surface, live }) = self.places.get(at) else {
                continue;
            };
            let (surface, visible) = (*surface, live.placed && self.may_show(live));
            if live.visible == visible {
                continue;
            }
            if let Some(live) = self.get_mut(surface) {
                live.visible = visible;
            }
            if !visible && self.buttons.holder() == Some(surface) {
                let had = self.buttons.breaks();
                self.let_go_pointer(had);
            }
            self.tell(surface, surface::VISIBLE);
        }
    }
}
