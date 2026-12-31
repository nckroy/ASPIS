// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Letters that come while surfaces are drawn (C44a). The program's thread for
//! fonts brings them ([`aspis_text::fetch`]), and here the documents hear of them.
//!
//! **Nothing waits for a letter.** A document whose letter isn't there yet is drawn
//! without it, and drawn again where it belongs once it came. So what a screen
//! shows in the end is what it would show if every font had been there from the
//! start (`tests/fonts.rs`).

use alloc::vec::Vec;

use aspis_text::{
    Text, Wish,
    fetch::{Heard, News},
};

use crate::{document::Document, limits::SECOND, pictures::Pictures, studio::Studio};

/// How long to wait before room is made for outlines again. Each time all
/// documents ask anew for what they lack, and are drawn again.
pub const ROOM_EVERY: u64 = 10 * SECOND;

/// An easel that draws letters of fonts that come and go.
pub trait Lettered {
    fn letters(&mut self) -> &mut Text<'static>;
}

impl Lettered for Pictures<Text<'static>> {
    fn letters(&mut self) -> &mut Text<'static> {
        self.letters_mut()
    }
}

/// See the module's documentation. All times are in nanoseconds.
#[derive(Debug, Default)]
pub struct Arrivals {
    room_at: u64,
}

impl Arrivals {
    /// All that came since the last look, before the studio's next turn. Whether
    /// documents had to look again.
    pub fn take<D>(
        &mut self,
        studio: &mut Studio<D>,
        easel: &mut D::Easel,
        news: impl Iterator<Item = News>,
    ) -> bool
    where
        D: Document,
        D::Easel: Lettered,
    {
        let letters = easel.letters();
        let heard = news.map(|news| letters.hear(news));
        let heard = heard.fold(Heard::default(), Heard::and);
        if heard.letters {
            studio.letters_changed(easel);
        }
        if heard.measures {
            studio.measures_changed();
        }
        heard.letters
    }

    /// Letters were refused for want of room: those that no document shows go.
    /// When it looks again, if there are such letters still.
    pub fn make_room<D>(
        &mut self,
        studio: &mut Studio<D>,
        easel: &mut D::Easel,
        now: u64,
    ) -> Option<u64>
    where
        D: Document,
        D::Easel: Lettered,
    {
        if !easel.letters().is_full() {
            return None;
        }
        if now >= self.room_at {
            self.room_at = now.saturating_add(ROOM_EVERY);
            let mut used = Vec::new();
            studio.letters_used(&mut |face, block| used.push((face, block)));
            if easel.letters().make_room(&used) {
                studio.letters_changed(easel);
            }
        }
        Some(self.room_at)
    }

    /// Whether some letters are still on their way.
    pub fn waits<E: Lettered>(&self, easel: &mut E) -> bool {
        easel.letters().waits()
    }

    /// The next letters that somebody is to bring, after the studio's turn.
    pub fn wish<E: Lettered>(&mut self, easel: &mut E) -> Option<Wish> {
        easel.letters().wish()
    }
}
