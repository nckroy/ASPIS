// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What a person sees when the window manager doesn't come back.
//!
//! The server isn't told that the root server has given up on it, so it goes by
//! time: if a window manager had the screen, and [`GONE_AFTER`] later none has
//! opened it again, the desk makes a root document of its own with one fixed
//! sentence, [`GONE_SAYS`]. It never has the log, a surface or a name in it. The
//! next `open` takes it away.
//!
//! It is a surface like others, but nobody holds it, so nothing that ends what
//! has no session ends it. Keys, the attention key among them, and what the
//! pointer does go to nobody, and neither the arrow nor a text cursor shows.
//!
//! If no window manager ever had the screen, nothing happens: the kernel's
//! console is still there.

use alloc::vec::Vec;

use aspis_raster::Num;
use aspis_svg::{Attribute, FontFamily, Ink, Kind as Shape, Op, ROOT, TextAnchor};

use super::Desk;
use crate::{
    batch, cell_height,
    document::Size,
    kind::{Kind, MANAGER},
    limits::GONE_AFTER,
    look::{GONE_COLOR, GONE_SAYS},
    message::By,
};

/// When the desk tries again that had no place or no memory for it.
const AGAIN: u64 = crate::limits::SECOND / 10;

/// Whether the window manager is gone, and what stands there for it.
#[derive(Debug, Default)]
pub(super) struct Gone {
    /// A window manager has had the screen, and has it no more.
    pub(super) had: bool,
    /// Since when, as far as the desk was told the time.
    since: Option<u64>,
    /// The document with the sentence, and the size of the screen that it was
    /// made for.
    pub(super) says: Option<(u64, Size)>,
}

impl<G: Copy + Eq> Desk<G> {
    /// It is `now`, in the nanoseconds of [`Desk::change`]. The program calls it
    /// after each message, and again at the time that it returns.
    pub fn alone(&mut self, now: u64) -> Option<u64> {
        if self.manager.is_some() || !self.gone.had {
            return None;
        }
        let since = *self.gone.since.get_or_insert(now);
        let due = since.saturating_add(GONE_AFTER);
        if now < due {
            return Some(due);
        }
        if self.gone.says.is_some_and(|(_, size)| size == self.size) {
            return None;
        }
        self.takes_away();
        match self.writes(now) {
            Some(()) => None,
            None => Some(now.saturating_add(AGAIN)),
        }
    }

    /// Makes the document. None if that can't be done now.
    fn writes(&mut self, now: u64) -> Option<()> {
        let size = self.size;
        let batch = sentence(size)?;
        let surface = self.put(MANAGER, Kind::Root, size).ok()?;
        self.gone.says = Some((surface, size));
        // The arrow goes as at a key.
        self.stirred(By::Key);
        // Its answer is for nobody: it is always the same small batch.
        let _ = self.change(now, surface, 1, &batch);
        Some(())
    }

    fn takes_away(&mut self) {
        if let Some((surface, _)) = self.gone.says.take() {
            self.end(surface, None);
        }
    }

    /// There is a window manager again.
    pub(super) fn is_back(&mut self) {
        self.takes_away();
        self.gone = Gone::default();
    }
}

/// The sentence in the middle of the screen, in the console's letters.
fn sentence(size: Size) -> Option<Vec<u8>> {
    let pixels = |n: u32| i32::try_from(n).ok().and_then(|n| Num::whole(n).ok());
    const TEXT: u32 = 1;
    let set = |value| Op::Set {
        element: TEXT,
        value,
    };
    batch::write(&[
        Op::Create {
            element: TEXT,
            kind: Shape::Text,
        },
        set(Attribute::X(pixels(size.width / 2)?)),
        set(Attribute::Y(pixels(size.height / 2)?)),
        set(Attribute::TextAnchor(TextAnchor::Middle)),
        set(Attribute::FontFamily(FontFamily::Console)),
        set(Attribute::FontSize(pixels(cell_height(size.width))?)),
        set(Attribute::Fill(Ink::Color(GONE_COLOR))),
        Op::Text {
            element: TEXT,
            text: GONE_SAYS,
        },
        Op::Insert {
            element: TEXT,
            into: ROOT,
            before: None,
        },
    ])
}
