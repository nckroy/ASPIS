// SPDX-FileCopyrightText: 2026-2027 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What dm hears of Display SVG: the events of `aspis.screen/1` and
//! `aspis.surface/1`, read once for the program and for the tests, and which of
//! [`Dm`]'s methods each is for.
//!
//! One that can't be read is [`Heard::Other`]: nothing happens then, as with what
//! a newer Display SVG may tell.

use aspis_interfaces::aspis::{
    screen::v1::{self as screen, types as screens},
    surface::v1::{
        self as surface, consts,
        types::{self as surfaces, KeyAction, PointerAction},
    },
};
use idl_rt::wire::{DecodeCx, Mode, decode_all};

use crate::{
    dm::{Cx, Dm, Press, Sessions},
    order::Before,
    screen::Display,
    typed,
};

/// It has no `Debug`, since a key may be a letter of a passphrase.
#[derive(Clone, PartialEq, Eq)]
pub enum Heard {
    Attention,
    Reserved {
        key: u32,
        modifiers: u8,
        down: bool,
        from: Option<u64>,
    },
    /// Events are missing in this surface's stream, or in the screen's.
    Lost(Option<u64>),
    Screen(i32, i32),
    Clicked(u64),
    Focus(u64, bool),
    Ended(u64),
    Key(u64, typed::Key),
    Pointer(u64, Press, (i32, i32)),
    /// The surface's changes up to this one are on the screen.
    Shown(u64, u64),
    /// The node has other fonts, or more of their letters.
    Fonts(u64),
    /// Anything else, such as that an answer is there.
    Other,
}

const PIXEL: i32 = consts::PIXEL as i32;

impl Heard {
    /// The surface has lost the keys with it.
    pub fn lets_go(&self) -> bool {
        matches!(self, Heard::Focus(_, false))
    }
}

/// An event of the screen's stream, and what was typed before it.
pub fn on_screen(octets: &[u8]) -> (Heard, Option<Before>) {
    use screens::Happening as H;
    let mut cx = DecodeCx::new(screen::MINOR, Mode::Tolerant, 0);
    let Ok(event) = decode_all(octets, &mut cx, screens::Event::decode) else {
        return (Heard::Other, None);
    };
    let mut before = None;
    let heard = match event.what {
        H::Attention(_) => Heard::Attention,
        H::ReservedKey(r) => {
            before = Some(Before {
                surface: r.surface,
                after: r.after,
            });
            Heard::Reserved {
                key: r.key.usage,
                modifiers: r.key.modifiers.0,
                down: r.down,
                from: r.surface,
            }
        }
        H::Ended(e) => Heard::Ended(e.surface),
        H::Screen(s) => match (i32::try_from(s.width), i32::try_from(s.height)) {
            (Ok(wide), Ok(high)) => Heard::Screen(wide, high),
            _ => Heard::Other,
        },
        H::Clicked(c) => Heard::Clicked(c.surface),
        _ => Heard::Other,
    };
    (heard, before)
}

/// An event of a surface's stream. None if dm has nothing to do for it.
pub fn on_surface(surface: u64, octets: &[u8]) -> Option<Heard> {
    use surfaces::Happening as H;
    let mut cx = DecodeCx::new(surface::MINOR, Mode::Tolerant, 0);
    let event = decode_all(octets, &mut cx, surfaces::Event::decode).ok()?;
    Some(match event.what {
        H::Focus(f) => Heard::Focus(surface, f.held),
        H::Key(k) => {
            let action = match k.action {
                KeyAction::DOWN => typed::Action::Down,
                KeyAction::REPEAT => typed::Action::Repeat,
                _ => typed::Action::Up,
            };
            Heard::Key(
                surface,
                typed::Key::new(k.usage, action, k.modifiers.0, &k.text)?,
            )
        }
        H::Pointer(p) => {
            let press = match p.action {
                PointerAction::DOWN if p.button == 1 => Press::Down,
                PointerAction::UP if p.button == 1 => Press::Up,
                PointerAction::DOWN => Press::OtherDown(p.button),
                PointerAction::UP => Press::OtherUp(p.button),
                PointerAction::MOVED => Press::Moved,
                _ if p.wheel != 0 => Press::Wheel(p.wheel),
                _ => return None,
            };
            Heard::Pointer(
                surface,
                press,
                (p.x.div_euclid(PIXEL), p.y.div_euclid(PIXEL)),
            )
        }
        H::Shown(s) => Heard::Shown(surface, s.change),
        H::FontsChanged(_) => Heard::Fonts(surface),
        _ => Heard::Other,
    })
}

impl Dm {
    /// Does what is to be done for it.
    pub fn hear<D: Display, S: Sessions>(&mut self, cx: &mut Cx<'_, D, S>, heard: Heard) {
        match heard {
            Heard::Attention => self.attention(cx),
            Heard::Reserved {
                key,
                modifiers,
                down,
                from,
            } => self.reserved_key(cx, key, modifiers, down, from),
            Heard::Lost(from) => self.lost(from),
            Heard::Screen(wide, high) => self.resize((wide, high)),
            Heard::Clicked(surface) => self.clicked(cx, surface),
            Heard::Focus(surface, has) => self.focus(surface, has),
            Heard::Ended(surface) => self.ended(surface),
            Heard::Key(surface, key) => self.key(cx, surface, &key),
            Heard::Pointer(surface, press, at) => self.pointer(cx, surface, press, at),
            Heard::Shown(surface, change) => self.shown(cx, surface, change),
            Heard::Fonts(surface) => self.fonts_changed(surface),
            Heard::Other => {}
        }
    }
}
