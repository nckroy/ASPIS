// SPDX-FileCopyrightText: 2026-2027 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Judges what the runs of Display SVG show on the screen (C45a;
//! `programs/test-screen`, whose numbers these are).

use std::fs;
use std::path::Path;

use crate::ppm::Ppm;
use aspis_fonts::shipped::FILES;

use crate::font_text;
use crate::screen_text::{Reader, UNREADABLE};

#[allow(dead_code, reason = "the program uses the rest")]
#[path = "../../programs/test-screen/src/look.rs"]
mod look;
pub use look::PAGES;

use look::{Rect, Rgb};

/// The ground of the kernel's console.
const CONSOLE: Rgb = [0x14, 0x18, 0x1f];
/// Most of its text.
const CONSOLE_TEXT: Rgb = [0xd8, 0xde, 0xe9];

type Judged = Result<(), String>;

fn read(run: &Path, name: &str) -> Result<Ppm, String> {
    let path = run.join(name);
    let of = |e: String| format!("{}: {e}", path.display());
    let file = fs::read(&path).map_err(|e| of(e.to_string()))?;
    Ppm::parse(&file).map_err(of)
}

/// Whether each pixel of a rectangle is this color, or, where a text lies on
/// it, a mix of this color and the text's.
fn has(p: &Ppm, what: &str, [x, y, w, h]: Rect, color: Rgb) -> Judged {
    let (x, y) = (x as usize, y as usize);
    let part = || (y..y + h as usize).flat_map(|y| &p.row(y)[x..x + w as usize]);
    match part().find(|c| **c != color) {
        None => Ok(()),
        Some(c) => Err(format!("{what} has {c:02x?}, and not only {color:02x?}")),
    }
}

/// Whether there is text on this ground, whose own color is among its pixels.
fn has_text(p: &Ppm, what: &str, [x, y, w, h]: Rect, ground: Rgb) -> Judged {
    let (x, y) = (x as usize, y as usize);
    let part = || (y..y + h as usize).flat_map(|y| &p.row(y)[x..x + w as usize]);
    let count = |color: Rgb| part().filter(|c| **c == color).count();
    match (count(ground), count(look::TEXT)) {
        (g, t) if g > t && t > 10 => Ok(()),
        counts => Err(format!(
            "{what}: {counts:?} pixels of the ground and the text"
        )),
    }
}

/// The part of the console's surface that no window hides.
const LEFT: Rect = [
    0,
    look::CONSOLE_TOP,
    look::WINDOWS[0][0] - look::EDGE,
    768 - look::CONSOLE_TOP,
];

/// The bar, the frames, the windows and the ground between the bar and the
/// console. The first window has the rectangle of a long batch or not.
fn stand_ins(p: &Ppm, large: bool) -> Judged {
    root_document(p)?;
    for (i, ([x, y, w, h], color)) in
        (look::WINDOWS.into_iter().zip(look::WINDOW_COLORS)).enumerate()
    {
        has_text(p, "a window's text", [x, y, w, 60], color)?;
        let below = [x, y + 60, w, h - 60];
        if i == 0 && large {
            let [lx, ly, lw, lh] = look::LARGE;
            let there = [x + lx, y + ly, lw, lh];
            has(p, "what the long batch draws", there, look::LARGE_COLOR)?;
        } else {
            has(p, "a window", below, color)?;
        }
    }
    Ok(())
}

/// The root document but for the windows: the bar, the frames, and the ground
/// between the bar and the console.
fn root_document(p: &Ppm) -> Judged {
    right_size(p)?;
    let [_, _, width, bar] = look::BAR;
    // Behind the longest that the bar says of what happened.
    let end = look::BAR_SAYS.0 + 34 * look::LETTER.0;
    let after = [end, 0, width - end, bar];
    has(p, "the bar's end", after, look::BAR_COLOR)?;
    has_text(p, "the bar's text", [0, 0, 400, bar], look::BAR_COLOR)?;
    let between = [0, bar, width, look::CONSOLE_TOP - bar];
    has(p, "the ground", between, look::GROUND)?;
    for [x, y, w, h] in look::WINDOWS {
        let edge = look::EDGE;
        for [x, y, w, h] in [
            [x - edge, y - edge, w + 2 * edge, edge],
            [x - edge, y + h, w + 2 * edge, edge],
            [x - edge, y, edge, h],
            [x + w, y, edge, h],
        ] {
            has(p, "a frame", [x, y, w, h], look::FRAME)?;
        }
    }
    Ok(())
}

fn right_size(p: &Ppm) -> Judged {
    match (p.width, p.height) {
        (1024, 768) => Ok(()),
        (w, h) => Err(format!("a screen of {w}x{h}")),
    }
}

/// The text rows of the console, whose cells are where the kernel had them. The
/// first is the kernel's first text row.
fn text(p: &Ppm) -> Result<Vec<String>, String> {
    Ok(Reader::built()?.rows(p, CONSOLE, look::CONSOLE_TOP as usize))
}

/// The screen is the kernel's console, with its title and what it wrote.
pub fn kernels_console(p: &Ppm) -> Judged {
    let rows = text(p)?;
    match rows.iter().any(|r| r.contains(SAID)) {
        true => Ok(()),
        false => Err(format!("no \"{SAID}\" of the kernel's: {rows:#?}")),
    }
}

/// What the console says in every boot. It leaves out what the UART has before a
/// record.
const SAID: &str = " cores online";

/// The kernel's record of a thread that faults, which comes while nothing else
/// happens on the screen, as the console has it.
const FAULT: &str = "thread 0x";

/// The pictures of the run `screen`: the kernel's console before the claim, the
/// stand-in's picture after it, that with one more record in the console's text,
/// and the same when the machine is off.
///
/// That one's node has no font, so all its letters stand in for others. The one of
/// `gpu-screen` has them all.
pub fn the_picture(run: &Path, has_fonts: bool) -> Judged {
    let letters = if has_fonts { real()? } else { to_come()? };
    let before = read(run, "console.ppm")?;
    kernels_console(&before)?;
    let picture = read(run, "picture.ppm")?;
    stand_ins(&picture, false)?;
    has_letters(&picture, &letters)?;
    let logged = read(run, "logged.ppm")?;
    stand_ins(&logged, false)?;
    let has = |p: &Ppm| text(p).map(|rows| rows.iter().any(|r| r.starts_with(FAULT)));
    if (has(&picture)?, has(&logged)?) != (false, true) {
        return Err("the console doesn't show the kernel's last record".into());
    }
    let after = read(run, "after.ppm")?;
    if logged != after {
        return Err("something was drawn after the claim".into());
    }
    let [x, y, w, h] = LEFT.map(|n| n as usize);
    let same = |y: usize| before.row(y)[x..x + w] == picture.row(y)[x..x + w];
    match (y..y + h).find(|y| !same(*y)) {
        None => Ok(()),
        Some(y) => Err(format!("the console's text isn't the kernel's in row {y}")),
    }
}

/// Those of `gpu-screen-large`: the kernel's console in the firmware's size, and
/// then the stand-in's picture on a screen of this one, larger than the picture is
/// made for. Its corner at the top left is as on a small one, the ground and the
/// console go on beside that, and the console has the kernel's text.
pub fn the_large_picture(run: &Path, size: (usize, usize)) -> Judged {
    let before = read(run, "console.ppm")?;
    right_size(&before)?;
    kernels_console(&before)?;
    let picture = read(run, "picture.ppm")?;
    on_a_large_screen(&picture, size)?;
    has_letters(&picture, &real()?)?;
    kernels_console(&picture)
}

fn on_a_large_screen(p: &Ppm, size: (usize, usize)) -> Judged {
    if (p.width, p.height) != size {
        return Err(format!("a screen of {}x{}", p.width, p.height));
    }
    stand_ins(&p.corner(1024, 768), false)?;
    let (width, height) = (p.width as u32, p.height as u32);
    let ([_, _, bar, _], top) = (look::BAR, look::CONSOLE_TOP);
    has(
        p,
        "beside the bar",
        [bar, 0, width - bar, top],
        look::GROUND,
    )?;
    // The console's surface is as high as the screen below the kernel's title and
    // logo, seven rows of the kernel's own cells.
    let console = height - 7 * 16;
    // The last row of cells may be cut short, and has no text then.
    has(
        p,
        "the end of the console",
        [width - 8, top, 8, console],
        CONSOLE,
    )?;
    let below = top + console;
    has(
        p,
        "below the console",
        [0, below, width, height - below],
        look::GROUND,
    )
}

/// Those of `screen-dark`: the stand-in's picture, and then nothing at all.
pub fn the_dark(run: &Path) -> Judged {
    stand_ins(&read(run, "picture.ppm")?, false)?;
    let dark = read(run, "dark.ppm")?;
    let whole = [0, 0, dark.width as u32, dark.height as u32];
    has(&dark, "the screen", whole, [0; 3])
}

/// That of `screen-still`: all of the stand-in's picture, and the console's text.
pub fn the_still(run: &Path) -> Judged {
    let still = read(run, "still.ppm")?;
    stand_ins(&still, false)?;
    kernels_console(&still)
}

/// Those of `screen-nobody`: the kernel's console, and the same with more text.
pub fn the_kernels(run: &Path) -> Judged {
    let (before, after) = (read(run, "console.ppm")?, read(run, "after.ppm")?);
    kernels_console(&before)?;
    let is_last = |rows: &[String]| rows.iter().any(|r| r == LAST);
    let rows = text(&after)?;
    match (is_last(&text(&before)?), is_last(&rows)) {
        (false, true) => Ok(()),
        _ => Err(format!("the kernel didn't go on writing: {rows:#?}")),
    }
}

/// The last line that the kernel writes.
const LAST: &str = "off, reason 1";

/// The picture with the long batch in the first window.
pub fn large(p: &Ppm) -> Judged {
    stand_ins(p, true)
}

/// The picture while the pad is up: the root document with nothing of any
/// client's, nor the console.
pub fn the_pad(p: &Ppm) -> Judged {
    alone(p, Some((look::PAD, Some(look::PAD_COLOR))))
}

/// The root document with this over it, and nothing of any client's.
fn alone(p: &Ppm, over: Option<(Rect, Option<Rgb>)>) -> Judged {
    let mut want = vec![(look::BAR, None)];
    want.extend(over);
    for [x, y, w, h] in look::WINDOWS {
        let edge = look::EDGE;
        let frame = [x - edge, y - edge, w + 2 * edge, h + 2 * edge];
        want.push((frame, Some(look::FRAME)));
    }
    right_size(p)?;
    has_text(
        p,
        "the bar's text",
        [0, 0, 400, look::BAR[3]],
        look::BAR_COLOR,
    )?;
    let inside = |x: usize, y: usize, [left, top, w, h]: Rect| {
        let (x, y) = (x as u32, y as u32);
        (left..left + w).contains(&x) && (top..top + h).contains(&y)
    };
    for y in 0..p.height {
        for (x, is) in p.row(y).iter().enumerate() {
            let part = want.iter().find(|(at, _)| inside(x, y, *at));
            let color = part.map_or(Some(look::GROUND), |(_, color)| *color);
            if color.is_some_and(|c| c != *is) {
                return Err(format!("{is:02x?} beside the pad, at {x},{y}"));
            }
        }
    }
    Ok(())
}

/// The letters of windows, which the font service reads from its files while the
/// node runs.
fn real() -> Result<Reader, String> {
    font_text::reader(&FILES, look::SIZE, 400, &PAGES.concat().concat())
}

/// Those that stand in for them where there is no font: the ones in Display SVG
/// itself, in the same cells.
fn to_come() -> Result<Reader, String> {
    font_text::reader(&[], look::SIZE, 400, "")
}

/// The bar and both windows have their texts, in these letters.
fn has_letters(p: &Ppm, letters: &Reader) -> Judged {
    let [first, second] = look::WINDOW_TEXTS;
    let [a, b] = look::WINDOWS.map(|at| (at, (16, 40)));
    let [on_a, on_b] = look::WINDOW_COLORS;
    for (text, on, (corner, at)) in [
        (look::BAR_TEXT, look::BAR_COLOR, (look::BAR, (8, 22))),
        (first, on_a, a),
        (second, on_b, b),
    ] {
        let count = text.chars().count();
        let is = row(p, letters, (on, look::TEXT), corner, at, count);
        if is != text {
            return Err(format!("\"{is}\", and not \"{text}\""));
        }
    }
    Ok(())
}

/// The text of a row in this color whose letters stand on a line, in a surface
/// with its corner at `corner`.
fn row(
    p: &Ppm,
    letters: &Reader,
    colors: (Rgb, Rgb),
    corner: Rect,
    (x, y): (u32, u32),
    count: usize,
) -> String {
    let at = (corner[0] + x, corner[1] + y - look::ABOVE);
    letters.row(p, colors, (at.0 as usize, at.1 as usize), count)
}

/// What is typed in each of the windows, which must have these titles.
fn windows(p: &Ppm, titles: [&str; 2]) -> Result<[String; 2], String> {
    root_document(p)?;
    let letters = real()?;
    let window = |n: usize| {
        let (corner, colors) = (look::WINDOWS[n], (look::WINDOW_COLORS[n], look::TEXT));
        let read = |at| row(p, &letters, colors, corner, at, look::LINE_LETTERS);
        let title = read((16, 40));
        if title != titles[n] {
            return Err(format!("the title \"{title}\", not \"{}\"", titles[n]));
        }
        let (x, y) = look::LINES_AT;
        let lines = (0..look::LINES as u32).map(|line| read((x, y + line * look::LINE_STEP)));
        let lines = lines.collect::<Vec<_>>().concat();
        // The text cursor may be behind the letters.
        Ok(lines.strip_suffix(UNREADABLE).unwrap_or(&lines).to_string())
    };
    Ok([window(0)?, window(1)?])
}

/// The pad with so many letters: as many dots, and nothing else but what it says.
fn dots(p: &Ppm, letters: u32) -> Judged {
    alone(p, Some((look::PAD, None)))?;
    let [left, top, width, height] = look::PAD;
    let colors = (look::PAD_COLOR, look::PAD_TEXT_COLOR);
    let says = row(p, &real()?, colors, look::PAD, look::PAD_SAYS, 31);
    if says != "Ready: type, then press Enter." {
        return Err(format!("the pad says \"{says}\""));
    }
    let count = (0..look::DOTS_MOST).take_while(|n| {
        let [x, y, w, h] = look::dot(*n);
        let middle = (left + x + w / 2, top + y + h / 2);
        p.row(middle.1 as usize)[middle.0 as usize] == look::PAD_TEXT_COLOR
    });
    let count = count.count() as u32;
    if count != letters {
        return Err(format!("{count} dots, not {letters}"));
    }
    let is_dot = |x: u32, y: u32| {
        (0..letters)
            .map(look::dot)
            .any(|[dx, dy, w, h]| (dx..dx + w).contains(&x) && (dy..dy + h).contains(&y))
    };
    let below = look::PAD_SAYS.1 + 8;
    for (x, y) in (below..height).flat_map(|y| (0..width).map(move |x| (x, y))) {
        let is = p.row((top + y) as usize)[(left + x) as usize];
        if is != look::PAD_COLOR && !is_dot(x, y) {
            return Err(format!("{is:02x?} in the pad, at {x},{y}"));
        }
    }
    Ok(())
}

/// The pages of the run `screen-fonts` in the first window, as they are to be there,
/// and all other text beside them.
fn pages(p: &Ppm, letters: &Reader, pages: &[&[&str]]) -> Judged {
    root_document(p)?;
    has_letters(p, letters)?;
    let (corner, colors) = (look::WINDOWS[0], (look::WINDOW_COLORS[0], look::TEXT));
    let (x, y) = look::LINES_AT;
    for (n, text) in (0..).zip(pages.concat()) {
        let at = (x, y + n * look::LINE_STEP);
        let is = row(p, letters, colors, corner, at, look::LINE_LETTERS);
        if is != text {
            return Err(format!("\"{is}\", and not \"{text}\""));
        }
    }
    Ok(())
}

/// The pictures of `screen-fonts`: the first page, the second while there is no font
/// service, both once it runs again, and all three after it ended in the middle of
/// the third.
pub fn the_fonts(run: &Path) -> Judged {
    let letters = real()?;
    let [first, second, third] = PAGES;
    let of = |name: &str, all: &[&[&str]]| {
        let judged = pages(&read(run, &format!("{name}.ppm"))?, &letters, all);
        judged.map_err(|e| format!("{name}: {e}"))
    };
    of("first", &[first])?;
    // What was there is there. Of what is new only ASCII is, whose letters came with
    // the font, and every other one is a U+FFFD.
    let known = |text: &&str| -> String {
        let one = |c: char| if c.is_ascii() { c } else { font_text::REPLACED };
        text.chars().map(one).collect()
    };
    let lacks: Vec<String> = second.iter().map(known).collect();
    let lacks: Vec<&str> = lacks.iter().map(String::as_str).collect();
    of("without", &[first, &lacks])?;
    of("again", &[first, second])?;
    of("last", &[first, second, third])
}

/// That of `screen-fonts-check`, whose font service has ended in the check of the
/// regular font: the next run has refused that file, and the bold one is the nearest
/// to what is asked for.
pub fn the_next_font(run: &Path) -> Judged {
    let bold = font_text::reader(&FILES[1..], look::SIZE, 400, "")?;
    pages(&read(run, "bold.ppm")?, &bold, &PAGES[..1])
}

/// What the run `screen-typing` types into the two windows.
pub const TYPED: [&str; 2] = ["aspen", "birch"];

/// The pictures of `screen-typing`: letters in both windows, a passphrase of so
/// many letters in the pad, and the windows after it.
pub fn the_letters(run: &Path, letters: u32) -> Judged {
    let read = |name: &str| read(run, &format!("{name}.ppm"));
    let two = windows(&read("two")?, look::WINDOW_TEXTS)?;
    if two != TYPED {
        return Err(format!("two.ppm: the windows have {two:?}"));
    }
    dots(&read("dots")?, letters).map_err(|e| format!("dots.ppm: {e}"))?;
    let after = windows(&read("after")?, look::WINDOW_TEXTS)?;
    match right_after(&after) {
        true => Ok(()),
        false => Err(format!("after.ppm: the windows have {after:?}")),
    }
}

/// `q` was held while the focus went from the second window to the first, and
/// then `x` and `y` were typed there. Shift was held too, and pressed again by
/// nobody, so none of them is a capital.
fn right_after([first, second]: &[String; 2]) -> bool {
    let held = second.strip_prefix(TYPED[1]).unwrap_or_default();
    held.len() > 1 && held.chars().all(|c| c == 'q') && *first == format!("{}xy", TYPED[0])
}

/// Those of `screen-trick`: the window with `Passphrase:`, and after F12 the root
/// document alone, but for the arrow.
pub fn the_trick(run: &Path) -> Judged {
    windows(
        &read(run, "before.ppm")?,
        [look::TRICK, look::WINDOW_TEXTS[1]],
    )?;
    alone(&read(run, "pressed.ppm")?, None)?;
    // The click may have brought the arrow already, in the middle, where the
    // pointer is that never moved.
    let ([x, y], [w, h]) = ([512, 384], [10, 18]);
    let arrow = [x - TIP.0 as u32, y - TIP.1 as u32, w, h];
    alone(&read(run, "typed.ppm")?, Some((arrow, None)))
}

/// The arrow, as `crates/display-svg/src/look.rs` draws it: `R` is all red, `W`
/// all white, `+` something between them and the ground, and a space nothing.
const ARROW: [&[u8; 10]; 18] = [
    b"       ++W",
    b"      +++W",
    b"     +++RW",
    b"    +++RRW",
    b"   +++RRRW",
    b"  +++RRRRW",
    b" +++RRRRRW",
    b"+++RRRRRRW",
    b"++RRRRRRRW",
    b"WWWW+RRRRW",
    b"  +++R++RW",
    b"  ++R++++W",
    b" +++R++++W",
    b" ++R+++   ",
    b"+++R++    ",
    b"++R+++    ",
    b"++R++     ",
    b"WWW++     ",
];
/// Where in it the tip is.
pub const TIP: (usize, usize) = (8, 1);

const RED: Rgb = [0xff, 0, 0];
const WHITE: Rgb = [0xff; 3];

/// Where the arrow points in each picture of `screen-pointer`: into the window
/// with the focus, and then at each corner and the middle of each edge.
pub const POINTS: [(&str, (usize, usize)); 9] = [
    ("window", (800, 300)),
    ("top-left", (0, 0)),
    ("top", (512, 0)),
    ("top-right", (1023, 0)),
    ("left", (0, 384)),
    ("right", (1023, 384)),
    ("bottom-left", (0, 767)),
    ("bottom", (512, 767)),
    ("bottom-right", (1023, 767)),
];

/// Whether the text cursor is there, behind so many letters of the first window's
/// first line, and all of it. If the arrow points at a pixel, it is there, cut off at
/// the screen's edges, and over the text cursor. Nothing else on the screen is red.
fn red(p: &Ppm, arrow: Option<(usize, usize)>, letters: usize) -> Result<bool, String> {
    right_size(p)?;
    let (width, height) = look::CURSOR;
    let at = |corner: u32, line: u32| (corner + line) as usize;
    let x = at(look::WINDOWS[0][0], look::LINES_AT.0) + letters * width as usize;
    let y = at(look::WINDOWS[0][1], look::LINES_AT.1 - look::ABOVE);
    let inside = |right: usize, down: usize| {
        (x..x + width as usize).contains(&right) && (y..y + height as usize).contains(&down)
    };
    // The pixels of the text cursor that the arrow leaves free, and the red ones of them.
    let (mut free, mut reds) = (0, 0);
    for down in 0..p.height {
        for (right, is) in p.row(down).iter().enumerate() {
            let part = arrow.map_or(b' ', |(x, y)| {
                let column = (right + TIP.0).checked_sub(x).filter(|c| *c < 10);
                let line = (down + TIP.1).checked_sub(y);
                let line = line.and_then(|line| ARROW.get(line));
                line.zip(column).map_or(b' ', |(line, column)| line[column])
            });
            // Its edge goes through the middle of the pixel that it points at.
            let is_tip = arrow == Some((right, down));
            let fits = match part {
                b'R' => *is == RED,
                b'W' => *is == WHITE,
                b' ' if inside(right, down) => {
                    free += 1;
                    reds += u32::from(*is == RED);
                    true
                }
                b' ' => *is != RED,
                _ if is_tip => is[0] == 0xff && is[1] < 0xa0 && is[2] < 0xa0,
                _ => true,
            };
            if !fits {
                return Err(format!(
                    "{is:02x?} at {right},{down}, for an arrow at {arrow:?}, and a text cursor \
                     at {x},{y}"
                ));
            }
        }
    }
    match reds {
        0 => Ok(false),
        n if n == free => Ok(true),
        n => Err(format!("a text cursor of {n} pixels, and not {free}")),
    }
}

/// Whether the arrow points at this pixel. What comes back is whether the text cursor
/// is there too.
fn arrow_at(p: &Ppm, at: (usize, usize), letters: usize) -> Result<bool, String> {
    red(p, Some(at), letters)
}

/// Whether the text cursor is there, and no arrow.
fn cursor_behind(p: &Ppm, letters: usize) -> Result<bool, String> {
    red(p, None, letters)
}

/// How many letters `screen-pointer` types, each before a picture.
pub const LETTERS: [&str; 3] = ["one", "two", "three"];
/// Where the arrow points in the pictures behind those, each of which comes behind one
/// more letter and then a movement.
const AFTER_A_KEY: [(&str, (usize, usize)); 3] = [
    ("four", (800, 300)),
    ("five", (250, 187)),
    ("six", (800, 300)),
];

/// The pictures of `screen-pointer`: the arrow at each of [`POINTS`], none more
/// than a second after it moved, and none once a key goes down. The text cursor
/// blinks beside it all the time, and is there when a key goes down. So one picture of
/// three has to have it, alone and then beside an arrow that came after the key.
pub fn the_arrow(run: &Path) -> Judged {
    let read = |name: &str| read(run, &format!("{name}.ppm"));
    for (name, at) in POINTS {
        arrow_at(&read(name)?, at, 0).map_err(|e| format!("{name}: {e}"))?;
    }
    cursor_behind(&read("gone")?, 0).map_err(|e| format!("gone: {e}"))?;
    let mut any = false;
    for (n, name) in LETTERS.into_iter().enumerate() {
        any |= cursor_behind(&read(name)?, n + 1).map_err(|e| format!("{name}: {e}"))?;
    }
    let mut both = false;
    for (n, (name, at)) in AFTER_A_KEY.into_iter().enumerate() {
        let letters = LETTERS.len() + n + 1;
        both |= arrow_at(&read(name)?, at, letters).map_err(|e| format!("{name}: {e}"))?;
    }
    match (any, both) {
        (true, true) => Ok(()),
        (false, _) => Err("no text cursor after a key".into()),
        (_, false) => Err("no text cursor beside the arrow".into()),
    }
}

/// The strip of `hold`: the cells that this lap has painted, and then those of
/// the lap before. A cell between others of the other color is a change that
/// never came to the screen.
fn strip(p: &Ppm) -> Judged {
    let laps: Vec<usize> = (0..look::CELLS)
        .map(|n| {
            let [x, y, w, h] = look::cell(n);
            let is = p.row((y + h / 2) as usize)[(x + w / 2) as usize];
            let lap = look::LAPS.iter().position(|c| *c == is);
            lap.ok_or(format!("cell {n} of the strip has {is:02x?}"))
        })
        .collect::<Result<_, _>>()?;
    match laps.windows(2).filter(|w| w[0] != w[1]).count() {
        0 | 1 => Ok(()),
        _ => Err(format!("a change of the strip is missing: {laps:?}")),
    }
}

/// That of `screen-flood`.
pub fn the_pad_in_a_flood(run: &Path) -> Judged {
    the_pad(&read(run, "pad.ppm")?)
}

/// The pictures of the run `screen-restarts`: at first, after each restart, and
/// between two runs of the stand-in, when nobody has a root document.
pub fn the_restarts(run: &Path) -> Judged {
    for name in ["first", "driver", "server", "client"] {
        let of = |e: String| format!("{name}: {e}");
        let picture = read(run, &format!("{name}.ppm"))?;
        stand_ins(&picture, false).map_err(of)?;
        strip(&picture).map_err(of)?;
        kernels_console(&picture).map_err(of)?;
    }
    nobodys(run)
}

/// Those of `gpu-screen-restarts-large`, with a screen of this size, larger than the
/// one that the kernel drew on. The console's letters are as high as the kernel's in
/// each picture, also after Display SVG's end: [`kernels_console`] reads no others.
pub fn the_large_restarts(run: &Path, size: (usize, usize)) -> Judged {
    for name in ["first", "driver", "server", "client"] {
        let of = |e: String| format!("{name}: {e}");
        let picture = read(run, &format!("{name}.ppm"))?;
        on_a_large_screen(&picture, size).map_err(of)?;
        kernels_console(&picture).map_err(of)?;
    }
    nobodys(run)
}

fn nobodys(run: &Path) -> Judged {
    let nobody = read(run, "nobody.ppm")?;
    let whole = [0, 0, nobody.width as u32, nobody.height as u32];
    has(&nobody, "the screen without a root document", whole, NOBODY)
}

/// The screen between two window managers.
const NOBODY: Rgb = [0, 0, 0];

/// What stands there when the window manager doesn't come back
/// (`crates/display-svg/src/look.rs`).
const GONE_SAYS: &str = "The window system has stopped. This node needs a restart.";

/// Those of `screen-gone`: nothing, then the sentence alone, and the same after
/// keys and a click.
pub fn the_end(run: &Path) -> Judged {
    let black = read(run, "black.ppm")?;
    right_size(&black)?;
    has(&black, "the screen", [0, 0, 1024, 768], NOBODY).map_err(|e| format!("black.ppm: {e}"))?;
    let says = read(run, "says.ppm")?;
    the_sentence(&says, &Reader::built()?).map_err(|e| format!("says.ppm: {e}"))?;
    match read(run, "after.ppm")? == says {
        true => Ok(()),
        false => Err("after.ppm: a key or a click changed something".into()),
    }
}

/// The sentence in the middle of a screen that is black otherwise.
fn the_sentence(p: &Ppm, letters: &Reader) -> Judged {
    let count = GONE_SAYS.chars().count();
    let (w, h) = letters.cell;
    let (wide, high) = (count * w, p.height);
    let colors = (NOBODY, CONSOLE_TEXT);
    let first = p.width.saturating_sub(wide) / 2;
    let places =
        (high / 2 - h..high / 2 + h).flat_map(|y| (first - 1..=first + 1).map(move |x| (x, y)));
    let mut read = places.map(|at| (at, letters.row(p, colors, at, count)));
    let Some(((x, y), _)) = read.find(|(_, text)| text == GONE_SAYS) else {
        return Err("the sentence isn't in the middle".into());
    };
    for line in 0..high {
        let is_text = |x_: usize| (y..y + h).contains(&line) && (x..x + wide).contains(&x_);
        let row = p.row(line).iter().enumerate();
        if let Some((x, c)) = row.into_iter().find(|(x, c)| !is_text(*x) && **c != NOBODY) {
            return Err(format!("{c:02x?} beside the sentence, at {x},{line}"));
        }
    }
    Ok(())
}

/// None of the stand-in's colors is left, so another picture has taken its
/// place. White is everybody's.
pub fn is_gone(p: &Ppm) -> Judged {
    let colors = [
        look::GROUND,
        look::BAR_COLOR,
        look::FRAME,
        look::WINDOW_COLORS[0],
        look::WINDOW_COLORS[1],
        look::PAD_COLOR,
        look::LAPS[0],
        look::LAPS[1],
    ];
    match p.find(|c| colors.contains(&c)) {
        Some(at) => Err(format!("{at}: the stand-in's picture is still there")),
        None => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const WIDTH: usize = 1024;

    /// A picture that a test paints.
    struct Paint(Vec<Rgb>);

    impl Paint {
        fn rect(&mut self, [x, y, w, h]: Rect, color: Rgb) {
            let [x, y, w, h] = [x, y, w, h].map(|n| n as usize);
            for y in y..y + h {
                self.0[y * WIDTH + x..][..w].fill(color);
            }
        }

        fn picture(&self) -> Ppm {
            let mut file = format!("P6\n{WIDTH} {}\n255\n", self.0.len() / WIDTH).into_bytes();
            file.extend(self.0.iter().flatten());
            Ppm::parse(&file).unwrap()
        }
    }

    /// The stand-in's picture, with a blot in place of each text.
    fn right() -> Paint {
        let mut p = Paint(vec![look::GROUND; WIDTH * 768]);
        p.rect(look::BAR, look::BAR_COLOR);
        p.rect([8, 10, 20, 8], look::TEXT);
        p.rect(LEFT, CONSOLE);
        for ([x, y, w, h], color) in look::WINDOWS.into_iter().zip(look::WINDOW_COLORS) {
            let edge = look::EDGE;
            let around = [x - edge, y - edge, w + 2 * edge, h + 2 * edge];
            p.rect(around, look::FRAME);
            p.rect([x, y, w, h], color);
            p.rect([x + 16, y + 28, 20, 8], look::TEXT);
        }
        laps(&mut p, 0..look::CELLS, 1);
        p
    }

    fn laps(p: &mut Paint, cells: impl IntoIterator<Item = u32>, lap: usize) {
        for n in cells {
            p.rect(look::cell(n), look::LAPS[lap]);
        }
    }

    #[test]
    fn the_stand_ins_picture_is_told_from_another() {
        let mut p = right();
        assert_eq!(stand_ins(&p.picture(), false), Ok(()));
        assert!(stand_ins(&p.picture(), true).is_err());
        let [x, y, ..] = look::WINDOWS[0];
        let [lx, ly, w, h] = look::LARGE;
        p.rect([x + lx, y + ly, w, h], look::LARGE_COLOR);
        assert_eq!(stand_ins(&p.picture(), true), Ok(()));
        // One pixel is enough, in each part.
        for (x, y) in [(720, 20), (5, 100), (637, 200), (800, 300), (983, 683)] {
            let mut p = right();
            p.rect([x, y, 1, 1], [0, 0, 0]);
            assert!(stand_ins(&p.picture(), false).is_err(), "{x} {y}");
        }
        assert!(stand_ins(&Paint(vec![look::GROUND; WIDTH]).picture(), false).is_err());
    }

    /// A picture that is too small, or stretched, or has nothing beside the small
    /// one, is no large one.
    #[test]
    fn a_large_screen_has_more_than_a_small_one() {
        let small = right().picture();
        let large = |ground: Rgb, console: Rgb| {
            let mut file = b"P6\n1920 1080\n255\n".to_vec();
            let at = |x: usize, y: usize| match (x < WIDTH && y < 768, (112..1080).contains(&y)) {
                (true, _) => small.row(y)[x],
                (_, false) => ground,
                _ => console,
            };
            let all = (0..1080).flat_map(|y| (0..1920).map(move |x| (x, y)));
            file.extend(all.flat_map(|(x, y)| at(x, y)));
            Ppm::parse(&file).unwrap()
        };
        let size = (1920, 1080);
        let p = large(look::GROUND, CONSOLE);
        assert_eq!(on_a_large_screen(&p, size), Ok(()));
        assert!(on_a_large_screen(&p, (1920, 1200)).is_err());
        assert!(on_a_large_screen(&small, size).is_err());
        assert!(on_a_large_screen(&large(NOBODY, CONSOLE), size).is_err());
        assert!(on_a_large_screen(&large(look::GROUND, NOBODY), size).is_err());
    }

    #[test]
    fn nothing_of_a_clients_is_beside_the_pad() {
        let locked = || {
            let mut p = Paint(vec![look::GROUND; WIDTH * 768]);
            p.rect(look::BAR, look::BAR_COLOR);
            p.rect([8, 10, 20, 8], look::TEXT);
            for [x, y, w, h] in look::WINDOWS {
                p.rect([x - 4, y - 4, w + 8, h + 8], look::FRAME);
            }
            p
        };
        assert!(the_pad(&locked().picture()).is_err());
        let up = || {
            let mut p = locked();
            p.rect(look::PAD, look::PAD_COLOR);
            p
        };
        assert_eq!(the_pad(&up().picture()), Ok(()));
        for (x, y) in [(0, 767), (700, 200), (400, 350), (500, 50)] {
            let mut p = up();
            p.rect([x, y, 1, 1], [9, 9, 200]);
            assert!(the_pad(&p.picture()).is_err(), "{x} {y}");
        }
        assert!(the_pad(&right().picture()).is_err());
    }

    /// Paints the arrow, with a color of its own where it is neither red nor
    /// white.
    fn point(p: &mut Paint, (x, y): (usize, usize)) {
        for (line, row) in ARROW.iter().enumerate() {
            for (column, part) in row.iter().enumerate() {
                let color = match part {
                    b'R' => RED,
                    b'W' => WHITE,
                    b'+' => [0xff, 0x80, 0x80],
                    _ => continue,
                };
                let at = (x + column).checked_sub(TIP.0);
                let at = at.zip((y + line).checked_sub(TIP.1));
                if let Some((x, y)) = at.filter(|(x, y)| *x < WIDTH && *y < 768) {
                    p.rect([x as u32, y as u32, 1, 1], color);
                }
            }
        }
    }

    #[test]
    fn an_arrow_that_is_off_by_one_is_seen() {
        for (name, at) in POINTS {
            let mut p = right();
            point(&mut p, at);
            assert_eq!(arrow_at(&p.picture(), at, 0), Ok(false), "{name}");
            let (x, y) = at;
            let near = [(x.max(1) - 1, y), (x, y.max(1) - 1), (x + 1, y), (x, y + 1)];
            for other in near
                .into_iter()
                .filter(|n| *n != at && n.0 < WIDTH && n.1 < 768)
            {
                assert!(
                    arrow_at(&p.picture(), other, 0).is_err(),
                    "{name} {other:?}"
                );
            }
            // The text cursor may be beside it, whole and in its place.
            p.rect([656, 225, 9, 19], RED);
            assert_eq!(arrow_at(&p.picture(), at, 0), Ok(true), "{name}");
            assert!(arrow_at(&p.picture(), at, 1).is_err(), "{name}");
            p.rect([656, 225, 1, 1], look::WINDOW_COLORS[0]);
            assert!(arrow_at(&p.picture(), at, 0).is_err(), "{name}");
        }
        assert!(arrow_at(&right().picture(), (300, 300), 0).is_err());
    }

    /// Where the arrow is over the text cursor, the arrow is seen.
    #[test]
    fn the_arrow_lies_over_the_text_cursor() {
        for at in [(658, 230), (664, 226), (670, 220)] {
            let mut p = right();
            p.rect([656, 225, 9, 19], RED);
            point(&mut p, at);
            assert_eq!(arrow_at(&p.picture(), at, 0), Ok(true), "{at:?}");
            // And never the other way round.
            p.rect([656, 225, 9, 19], RED);
            assert!(arrow_at(&p.picture(), at, 0).is_err(), "{at:?}");
        }
    }

    #[test]
    fn the_text_cursor_is_in_one_place() {
        let mut p = right();
        assert_eq!(cursor_behind(&p.picture(), 2), Ok(false));
        p.rect([656 + 18, 225, 9, 19], RED);
        assert_eq!(cursor_behind(&p.picture(), 2), Ok(true));
        assert!(cursor_behind(&p.picture(), 1).is_err());
        p.rect([656 + 18, 225, 3, 19], look::WINDOW_COLORS[0]);
        assert!(cursor_behind(&p.picture(), 2).is_err());
        point(&mut p, (300, 300));
        assert!(cursor_behind(&p.picture(), 2).is_err());
    }

    #[test]
    fn a_word_more_than_the_sentence_is_seen() {
        use crate::screen_text::testing::{Canvas, letters};
        let r = letters();
        let is = |text: &str, spot: Option<usize>| {
            let mut c = Canvas::new(1024, 768, NOBODY);
            let x = 512 - text.len() * r.cell.0 / 2;
            c.write(&r, (x, 380), text, NOBODY, 0);
            if let Some(at) = spot {
                c.pixels[at] = [1, 0, 0];
            }
            the_sentence(&c.picture(), &r)
        };
        assert_eq!(is(GONE_SAYS, None), Ok(()));
        assert!(is(&GONE_SAYS.replace("system", "manager"), None).is_err());
        assert!(is(&format!("{GONE_SAYS} dm"), None).is_err());
        assert!(is(GONE_SAYS, Some(0)).is_err());
        assert!(is(GONE_SAYS, Some(385 * 1024 + 900)).is_err());
    }

    #[test]
    fn a_letter_too_many_is_seen_and_a_dot_too_few() {
        let of = |a: &str, b: &str| right_after(&[a.into(), b.into()]);
        assert!(of("aspenxy", "birchqqq"));
        for (a, b) in [
            ("aspenqxy", "birchqqq"),
            ("aspenxy", "birch"),
            ("aspenxy", "birchqqx"),
            ("aspenx", "birchqqq"),
            ("aspenXy", "birchqqq"),
        ] {
            assert!(!of(a, b), "{a} {b}");
        }
    }

    #[test]
    fn one_pixel_of_the_picture_is_left() {
        let mut p = Paint(vec![CONSOLE; WIDTH * 768]);
        assert_eq!(is_gone(&p.picture()), Ok(()));
        p.rect([1023, 767, 1, 1], look::LAPS[1]);
        assert!(is_gone(&p.picture()).is_err());
        assert!(is_gone(&right().picture()).is_err());
    }

    #[test]
    fn a_change_that_is_missing_is_seen() {
        let mut p = right();
        assert_eq!(strip(&p.picture()), Ok(()));
        for n in 0..look::CELLS {
            laps(&mut p, [n], 0);
            assert_eq!(strip(&p.picture()), Ok(()), "{n}");
        }
        // Whichever is missing is seen once two more have come.
        for missing in 0..look::CELLS {
            let mut p = right();
            for n in (0..missing + 3).filter(|n| *n != missing) {
                laps(&mut p, [n % look::CELLS], (n / look::CELLS) as usize);
            }
            assert!(strip(&p.picture()).is_err(), "{missing}");
        }
        let mut p = right();
        p.rect(look::cell(3), [1, 2, 3]);
        assert!(strip(&p.picture()).is_err());
    }
}
