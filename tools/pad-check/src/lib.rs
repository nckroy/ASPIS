// SPDX-FileCopyrightText: 2026-2027 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Says which login pad a picture of a node's screen shows, if it shows one, and
//! holds it to dm's own drawing (C46a; ADR 0106, proposed).
//!
//! **Every number comes from `aspis_dm::look`,** and the pad that a picture is held
//! to is drawn here by what draws it on a node, from the same document. A shape has
//! one right picture on every machine (ADR 0010, rule 10), so each pixel has to be
//! the same: the pad's edges, the logo, the rule, the labels and the boxes.
//!
//! What a person typed and the lines below the boxes aren't known here. Of those
//! places this says only that nothing but letters is on them, in ink on the right
//! ground, with the text cursor and the plate of a choice where they may be.
//!
//! The labels are in the letters of the shipped font, or in the console's, which
//! stand in until Display SVG has the font and on a node without a font service.

#![forbid(unsafe_code)]

use aspis_display_svg::look::BLOCK;
use aspis_dm::{
    limits::BATCH,
    look::{
        CHOICE_LEFT, FIELD_EDGE, FIELD_RIGHT, FIELD_ROOM, FIELD_STAND, FIELD_TOPS, LETTERS,
        PAD_EDGE, PAD_HIGH, PAD_LOW_BY, PAD_WIDE, PAGE_TOPS, RELIEF, Sizes,
    },
    relief,
    root::entry_area,
    scene::Drawn,
    windows::Area,
};
use aspis_fonts::{Catalog, Checked, info::Name, shipped};
use aspis_login::{picture::Picture, texts};
use aspis_raster::{Canvas, Color, Format};
use aspis_svg::{Console, Document, Size, Tools};
use aspis_text::Text;
use glyph_atlas::Atlas;

/// A color as a picture has it.
pub type Rgb = [u8; 3];

const fn rgb(c: Color) -> Rgb {
    [c.r, c.g, c.b]
}

// ---- Pictures -----------------------------------------------------------------

/// A picture of a screen, or of a part of one.
pub struct Shown {
    pub wide: usize,
    pub high: usize,
    /// Row by row from the top left.
    pub pixels: Vec<Rgb>,
}

impl Shown {
    /// Reads what QEMU's `screendump` writes: a binary PPM with 8 bits a color.
    pub fn parse(file: &[u8]) -> Result<Shown, String> {
        let mut rest = file;
        let mut word = || {
            let from = rest.iter().position(|c| !c.is_ascii_whitespace())?;
            let word = &rest[from..];
            let end = word.iter().position(u8::is_ascii_whitespace)?;
            rest = &word[end..];
            std::str::from_utf8(&word[..end]).ok()
        };
        let head = [word(), word(), word(), word()];
        let [Some("P6"), Some(wide), Some(high), Some("255")] = head else {
            return Err("not a binary PPM with 8 bits a color".into());
        };
        let side = |text: &str| text.parse::<usize>().ok().filter(|n| *n <= 1 << 15);
        let (Some(wide), Some(high)) = (side(wide), side(high)) else {
            return Err(format!("a picture of {wide} by {high}"));
        };
        // One white-space octet ends the head.
        let (pixels, over) = rest.get(1..).unwrap_or_default().as_chunks::<3>();
        if pixels.len() != wide * high || !over.is_empty() {
            return Err("the picture isn't whole".into());
        }
        let pixels = pixels.to_vec();
        Ok(Shown { wide, high, pixels })
    }

    fn at(&self, x: i32, y: i32) -> Option<Rgb> {
        let (x, y) = (usize::try_from(x).ok()?, usize::try_from(y).ok()?);
        let is_in = x < self.wide && y < self.high;
        is_in.then(|| self.pixels[y * self.wide + x])
    }
}

// ---- What the pad can be --------------------------------------------------------

/// Which boxes are there, and which of them has the keys.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Boxes {
    /// No box: before F12, after an answer, and the choices.
    None,
    LogIn(Option<usize>),
    New(Option<usize>),
    /// The passphrase's alone, below a name that nobody types.
    Locked(bool),
    Date(bool),
}

impl Boxes {
    pub const ALL: [Boxes; 11] = [
        Boxes::LogIn(None),
        Boxes::LogIn(Some(0)),
        Boxes::LogIn(Some(1)),
        Boxes::New(None),
        Boxes::New(Some(0)),
        Boxes::New(Some(1)),
        Boxes::Locked(false),
        Boxes::Locked(true),
        Boxes::Date(false),
        Boxes::Date(true),
        Boxes::None,
    ];

    /// The words for the boot test, which has them as text.
    pub fn says(self) -> String {
        let (what, labels, here) = match self {
            Boxes::None => return "no boxes".into(),
            Boxes::LogIn(here) => ("log in", [texts::NAME, texts::PASSPHRASE], here),
            Boxes::New(here) => ("new", [texts::NEW_ONE, texts::ONCE_MORE], here),
            Boxes::Locked(here) => ("locked", ["", texts::PASSPHRASE], here.then_some(1)),
            Boxes::Date(here) => ("date", [texts::DATE, ""], here.then_some(0)),
        };
        match here.and_then(|n| labels.get(n)) {
            Some(label) => format!("{what}, the keys go to {label}"),
            None => format!("{what}, no box has the keys"),
        }
    }

    /// The pad with nothing typed, and without its lines.
    pub fn picture(self) -> Picture {
        let mut picture = Picture::new();
        let mut both = |labels: [&'static str; 2], here: Option<usize>| {
            for (n, label) in labels.into_iter().enumerate() {
                picture.field(label, "", here == Some(n));
            }
        };
        match self {
            Boxes::None => {}
            Boxes::LogIn(here) => both([texts::NAME, texts::PASSPHRASE], here),
            Boxes::New(here) => both([texts::NEW_ONE, texts::ONCE_MORE], here),
            Boxes::Locked(here) => {
                picture.known(texts::NAME, "");
                picture.field(texts::PASSPHRASE, "", here);
            }
            Boxes::Date(here) => picture.field(texts::DATE, "", here),
        }
        picture
    }
}

/// The three sizes of the console's letters.
pub fn letters<'a>(files: [&'a [u8]; 3]) -> Result<Console<'a>, String> {
    let [a, b, c] = files.map(|file| Atlas::parse(file).map_err(|e| e.to_string()));
    Console::new([a?, b?, c?]).ok_or("the letters are too large".into())
}

/// The font of the pad, which the font service has on a node.
pub type Font = Catalog<Vec<u8>>;

/// Reads its file, the regular one of [`shipped::MONO`], as the font service does, and
/// that of the family that the windows have in its place, if somebody chose one.
pub fn font(file: Vec<u8>, chosen: Option<Vec<u8>>) -> Result<Font, String> {
    let mono = Name::new(shipped::MONO).ok_or("a font without a name")?;
    let mut font = Catalog::new(mono, mono, Vec::new());
    let checked = Checked::new(&file).map_err(|e| format!("the font: {e:?}"))?;
    font.add(file, checked, true)
        .map_err(|e| format!("the font: {e:?}"))?;
    if let Some(file) = chosen {
        let checked = Checked::new(&file).map_err(|e| format!("the chosen font: {e:?}"))?;
        let family = checked.about.family;
        font.add(file, checked, false)
            .map_err(|e| format!("the chosen font: {e:?}"))?;
        font.choose(Some(family));
    }
    Ok(font)
}

/// Draws a pad of this size as a node does, which has this font or none.
pub fn draw(
    picture: &Picture,
    letters: Console<'_>,
    font: Option<&Font>,
    (wide, high): (i32, i32),
) -> Result<Shown, String> {
    let mut letters = Text::new(letters);
    if font.is_some_and(|font| !letters.set_fonts(font.fonts())) {
        return Err("the font isn't within the limits".into());
    }
    let (scene, _) = relief::page(picture, &LETTERS, (wide, high));
    let size = |n: i32| u32::try_from(n).map_err(|_| "a pad with no size");
    let (width, height) = (size(wide)?, size(high)?);
    let mut document = Document::new(Size { width, height }, false);
    let of = |e| format!("the pad's document: {e:?}");
    const ROOM: usize = 8 << 20;
    let mut drawn = Drawn::new();
    while let Some(way) = drawn.towards(&scene, BATCH) {
        document
            .prepare(&way.ops[..], ROOM, &letters)
            .map_err(of)?
            .keep();
        let is_whole = way.whole;
        drawn = way.then;
        if is_whole {
            break;
        }
    }
    if let Some(font) = font {
        while let Some(wish) = letters.wish() {
            letters.answer(wish, font.block(wish.font, wish.block));
        }
        document.refresh(&letters);
    }
    let row = width as usize * 4;
    let mut octets = vec![0; row * height as usize];
    let mut tools = Tools::new(letters).map_err(|e| format!("{e:?}"))?;
    let mut canvas = Canvas::new(&mut octets, width, height, row, Format::Bgrx8888)
        .map_err(|e| format!("{e:?}"))?;
    if !document
        .paint(&mut tools, &mut (), &mut canvas, u32::MAX)
        .done
    {
        return Err("the pad isn't drawn whole".into());
    }
    let (pixels, _) = octets.as_chunks::<4>();
    Ok(Shown {
        wide: width as usize,
        high: height as usize,
        pixels: pixels.iter().map(|&[b, g, r, _]| [r, g, b]).collect(),
    })
}

// ---- The comparison ---------------------------------------------------------------

fn holds(area: &Area, x: i32, y: i32) -> bool {
    (area.x..area.right()).contains(&x) && (area.y..area.below()).contains(&y)
}

/// The rows of a field's letters, from the pad's corner.
fn text_row(field: usize, up: i32) -> i32 {
    FIELD_TOPS[field] - up + FIELD_STAND - LETTERS.stand
}

/// Where letters may be that this doesn't know, with their ground: what is typed in
/// each box, or the name of whose screen it is, and all below the boxes.
fn unknown(boxes: Boxes, high: i32) -> Vec<(Area, Color)> {
    let up = if high >= PAD_HIGH { 0 } else { PAD_LOW_BY };
    let fields = boxes.picture().fields;
    let first = relief::field_left(&LETTERS) + FIELD_ROOM;
    let mut all: Vec<_> = fields
        .iter()
        .enumerate()
        .map(|(n, field)| {
            let (right, ground) = match field.is_typed {
                true => (FIELD_RIGHT - FIELD_EDGE - 1, RELIEF.well),
                false => (FIELD_RIGHT, RELIEF.ground),
            };
            let cells = Area::new(first, text_row(n, up), right - first, LETTERS.line);
            (cells, ground)
        })
        .collect();
    let top = PAGE_TOPS[fields.len()] - up;
    let wide = PAD_WIDE - PAD_EDGE - CHOICE_LEFT;
    let lines = Area::new(CHOICE_LEFT, top, wide, high - PAD_EDGE - top);
    all.push((lines, RELIEF.ground));
    all
}

/// Whether a letter in ink on this ground can have such a pixel, as the console's
/// letters are mixed.
fn is_letter(color: Rgb, ground: Color) -> bool {
    let on = rgb(ground);
    let ink = |t: u32| on.map(|c| (u32::from(c) * (255 - t) + 127) / 255);
    let near = |t: u32| {
        let mixed = ink(t);
        color
            .iter()
            .zip(mixed)
            .all(|(is, may)| u32::from(*is).abs_diff(may) <= 1)
    };
    (0..=255).any(near)
}

/// What there is to say of a picture.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Found {
    /// Nothing there looks like the pad.
    NoPad,
    Pad(Boxes),
}

/// One state of the pad beside a picture.
struct Beside {
    boxes: Boxes,
    /// How many of the pixels that are known were compared, and how many differ.
    known: usize,
    wrong: usize,
    /// The first one that does, or the first one that no letter has.
    first: Option<String>,
}

fn beside(shown: &Shown, at: Area, boxes: Boxes, right: &Shown) -> Beside {
    let places = unknown(boxes, at.high);
    let has_cursor = boxes.picture().fields.iter().any(|f| f.is_here);
    let mut result = Beside {
        boxes,
        known: 0,
        wrong: 0,
        first: None,
    };
    for y in 0..at.high {
        for x in 0..at.wide {
            let is = shown.at(at.x + x, at.y + y);
            let place = places.iter().position(|(area, _)| holds(area, x, y));
            let is_right = match (place.map(|n| (n, places[n].1)), is) {
                (_, None) => false,
                (None, is) => {
                    result.known += 1;
                    is == right.at(x, y)
                }
                (Some((n, ground)), Some(is)) => {
                    let is_below = n + 1 == places.len();
                    let plate = [RELIEF.light, RELIEF.dark].map(rgb);
                    is_letter(is, ground)
                        || (is_below && boxes == Boxes::None && plate.contains(&is))
                        || (!is_below && has_cursor && is == rgb(BLOCK))
                }
            };
            if !is_right {
                result.wrong += 1;
                result.first.get_or_insert_with(|| {
                    let should = match place {
                        None => format!("{:02x?}", right.at(x, y)),
                        Some(_) => "a letter's".into(),
                    };
                    format!("at {x},{y} of the pad is {is:02x?}, and not {should}")
                });
            }
        }
    }
    result
}

/// The pads that a screen of one size can show, drawn once, with the font and
/// without it.
pub struct Judge {
    screen: (usize, usize),
    at: Area,
    right: Vec<(Boxes, Shown)>,
}

impl Judge {
    pub fn new(screen: (usize, usize), letters: Console<'_>, font: &Font) -> Result<Judge, String> {
        let side = |n: usize| i32::try_from(n).map_err(|e| e.to_string());
        let at = entry_area(&Sizes::default(), (side(screen.0)?, side(screen.1)?));
        let size = (at.wide, at.high);
        let right = [Some(font), None]
            .into_iter()
            .flat_map(|font| Boxes::ALL.map(|b| Ok((b, draw(&b.picture(), letters, font, size)?))));
        let right = right.collect::<Result<_, String>>()?;
        Ok(Judge { screen, at, right })
    }

    pub fn is_for(&self, shown: &Shown) -> bool {
        (shown.wide, shown.high) == self.screen
    }

    /// Which pad a picture shows. One that is nearly a pad and has a wrong pixel is
    /// an error, which says where.
    pub fn look(&self, shown: &Shown) -> Result<Found, String> {
        let all = self.right.iter();
        let nearest = all
            .map(|(boxes, right)| beside(shown, self.at, *boxes, right))
            .min_by_key(|b| b.wrong)
            .ok_or("no pad to compare with")?;
        match nearest.first {
            None => Ok(Found::Pad(nearest.boxes)),
            // Windows and the bare screen have hardly a pixel of it.
            Some(_) if nearest.wrong * 2 > nearest.known => Ok(Found::NoPad),
            Some(why) => Err(format!(
                "{} of its pixels are wrong beside \"{}\": {why}",
                nearest.wrong,
                nearest.boxes.says()
            )),
        }
    }
}
