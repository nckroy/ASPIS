// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The letters of dm's windows: their one setting, the fonts that come and go while
//! somebody works, and that nothing is cut off or overlaps at any size.

mod common;
#[path = "common/font.rs"]
mod font;
#[path = "common/stage.rs"]
mod stage;
#[path = "common/world.rs"]
mod world;

use aspis_dm::{
    dm::Dm,
    look::{LETTERS, Letters, PAD_HIGH, PAD_WIDE, SIZE, SIZES, Sizes},
    person::Up,
    screen::{Answer, Ruler},
    windows::Area,
};
use aspis_raster::PixelRect;
use aspis_svg::{Document, Handle, Kind, ROOT};
use font::{scaled, uneven};
use stage::{Half, Stage, text::shipped};
use world::{ENTER, NAME, World, f};

type Make = fn(&mut Stage, (i32, i32), Option<u64>) -> Dm;

/// dm with letters of this size.
fn sized<const N: i32>(display: &mut Stage, screen: (i32, i32), console: Option<u64>) -> Dm {
    let mut dm = Dm::new(display, screen, console);
    dm.set_letters(N);
    dm
}

fn logged_in(stage: Stage, make: Make) -> World {
    let mut w = World::of(stage, make);
    w.log_in();
    w
}

fn letters(w: &World) -> Letters {
    w.dm.windows().sizes().letters
}

/// Nobody asks for a size, and all is as with the font already: nothing moves when it
/// comes.
#[test]
fn nothing_moves_when_the_font_comes() {
    let mut w = World::logged_in(Stage::small(1024, 768));
    assert_eq!(letters(&w), LETTERS);
    assert_eq!((LETTERS.size, LETTERS.width, LETTERS.line), (15, 9, 19));
    let by = w.shell(1);
    w.write(by, "something");
    w.rest();
    let before = (w.area(1), *w.dm.windows().sizes());
    let changes: Vec<u64> = w.stage.sent.values().map(|s| s.0).collect();
    w.stage.fonts(shipped());
    w.rest();
    assert_eq!((w.area(1), *w.dm.windows().sizes()), before);
    let now: Vec<u64> = w.stage.sent.values().map(|s| s.0).collect();
    assert_eq!(
        now, changes,
        "dm sends nothing: Display SVG has the letters"
    );
    w.check();
}

/// Display SVG has outlines and drawn letters only of what is in a document, and asks
/// the font service for them, 32 at a time. So no letter of a passphrase may ever be
/// in one: dm shows a sign for each. Nor may one that no passphrase can have.
#[test]
fn no_letter_of_a_passphrase_is_ever_to_be_drawn() {
    const OTHER: char = '\u{416}';
    let block = u32::from(OTHER) / 32;
    let asks = |w: &mut World| {
        w.f12();
        if w.dm.person().up() == Up::LogIn {
            w.types(NAME);
            w.tap(ENTER, 0);
        }
        for letter in "~{~}~".chars().chain([OTHER]) {
            w.types(&letter.to_string());
            assert!(!w.seen().contains(['~', '{', '}', OTHER]), "{}", w.seen());
        }
        // The last one can't be in a passphrase, and dm says so.
        w.f12();
        if w.dm.person().up() == Up::LogIn {
            w.types(NAME);
            w.tap(ENTER, 0);
        }
        w.types(&"~{~}~".repeat(4));
        w.tap(ENTER, 0);
        assert!(!w.seen().contains(['~', '{', '}', OTHER]), "{}", w.seen());
        assert!(w.answer(true));
    };
    let mut w = World::new(Stage::small(1024, 768));
    w.stage.fonts(shipped());
    w.rest();
    asks(&mut w);
    w.lock();
    asks(&mut w);
    w.shell(1);
    w.rest();
    let small = u32::from('a') / 32;
    assert!(w.stage.asked.contains(&small), "{:?}", w.stage.asked);
    assert!(!w.stage.asked.contains(&block), "{:?}", w.stage.asked);
    // In a pad they are seen, and asked for.
    w.types(&format!("~{OTHER}"));
    w.rest();
    assert!(w.seen().contains(&format!("~{OTHER}")));
    assert!(w.stage.asked.contains(&block), "{:?}", w.stage.asked);
}

/// A font that is wider or narrower. Each pad has other cells then, with all that was
/// in it.
#[test]
fn the_cells_follow_the_font() {
    let mut w = World::logged_in(Stage::small(1024, 768));
    let by = w.shell(1);
    w.write(by, &"wide ".repeat(40));
    w.types("typed");
    let mut cells = Vec::new();
    for (files, width) in [
        (shipped(), 9),
        // 600 of 750 units, and of 1300.
        (scaled(750), 12),
        (scaled(1_300), 7),
        // Its letters aren't all as wide, so the cells stay.
        (uneven(), 7),
        (shipped(), 9),
    ] {
        w.stage.fonts(files);
        w.rest();
        assert_eq!(letters(&w), Letters::wide(SIZE, width));
        w.check();
        assert_eq!(w.input(), "typed");
        w.types("!");
        w.tap(world::LEFT, 0);
        w.tap(0x7_004c, 0);
        assert_eq!(w.input(), "typed");
        let sizes = w.dm.windows().sizes();
        cells.push(sizes.columns(w.area(1).wide));
    }
    assert!(cells[1] < cells[0] && cells[0] < cells[2], "{cells:?}");
    assert_eq!((cells[2], cells[0]), (cells[3], cells[4]));
}

/// A font so wide that too little of a text fits on the screen at this size:
/// it is smaller then, and stays so until the font is gone.
#[test]
fn a_font_that_is_too_wide_is_smaller() {
    let mut w = World::of(Stage::small(1024, 768), sized::<40>);
    assert_eq!(letters(&w), Letters::of(25));
    w.stage.fonts(scaled(800));
    w.rest();
    let sizes = *w.dm.windows().sizes();
    assert!(sizes.fits((1024, 768)) && sizes.letters.size < 25);
    // One larger, and 3 wide for each 4 of it.
    let next = sizes.letters.size + 1;
    let next = Sizes::of(Letters::wide(next, (next * 3 + 2) / 4));
    assert!(!next.fits((1024, 768)), "{sizes:?}");
    let asked = w.stage.measured;
    w.rest();
    assert_eq!(w.stage.measured, asked);
    w.log_in();
    w.check();
    // The system's own font again, and then the wide one.
    w.stage.fonts(shipped());
    w.rest();
    assert_eq!(letters(&w), Letters::wide(25, 15));
    w.check();
    w.stage.fonts(scaled(800));
    w.rest();
    assert_eq!(*w.dm.windows().sizes(), sizes);
    // On a larger screen there is room again.
    w.with(|dm, _| dm.resize((2560, 1440)));
    w.rest();
    assert_eq!(letters(&w).size, 40);
}

/// Fonts that change over and over are asked about as often as they do, and not more.
#[test]
fn dm_asks_once_for_each_change() {
    let mut w = World::logged_in(Stage::small(1024, 768));
    let before = w.stage.measured;
    w.stage.now += 10_000_000_000;
    w.command("wfull");
    w.types("something");
    assert_eq!(w.stage.measured, before);
    for nth in 1..=20 {
        w.stage.fonts(scaled(900 + nth));
        w.rest();
    }
    let asked = w.stage.measured - before;
    // The list, and then the letters.
    assert!((20..=60).contains(&asked), "{asked}");
}

/// Every letter is inside of its document, and no two texts lie on each other.
fn is_neat(document: &Document, letters: Letters, what: &str) {
    let size = document.size();
    let mut all: Vec<(PixelRect, String)> = Vec::new();
    let mut next: Vec<Handle> = vec![ROOT];
    while let Some(number) = next.pop() {
        let look = document.look(number).unwrap();
        if look.kind == Kind::Text
            && !look.text.trim().is_empty()
            && let Some(drawn) = look.drawn
        {
            let is = drawn.covers;
            let is_inside = is.x0 >= 0
                && is.y0 >= 0
                && is.x1 <= size.width as i32
                && is.y1 <= size.height as i32;
            assert!(is_inside, "{what}: {:?} is cut: {is:?}", look.text);
            all.push((is, look.text.to_string()));
        }
        next.extend(document.children(number));
    }
    assert!(!all.is_empty(), "{what}");
    // A letter may reach a pixel or two over its cell's side.
    let slack = 1 + letters.size / 8;
    for (nth, (one, says)) in all.iter().enumerate() {
        for (other, too) in &all[nth + 1..] {
            let wide = one.x1.min(other.x1) - one.x0.max(other.x0);
            let high = one.y1.min(other.y1) - one.y0.max(other.y0);
            assert!(
                wide <= slack || high <= slack,
                "{what}: {says:?} at {one:?} lies on {too:?} at {other:?}"
            );
        }
    }
}

/// At each size and on each screen: the login, a pad full of text with accents, the
/// help, and what dm says.
#[test]
fn nothing_is_cut_or_overlaps_at_any_size() {
    let makes: [(i32, Make); 6] = [
        (12, sized::<12>),
        (15, sized::<15>),
        (18, sized::<18>),
        (20, sized::<20>),
        (25, sized::<25>),
        (40, sized::<40>),
    ];
    for screen in [(1024, 768), (1280, 1024), (2560, 1440)] {
        for (size, make) in makes {
            let what = format!("{size} at {screen:?}");
            let mut stage = Stage::small(screen.0, screen.1);
            stage.fonts(shipped());
            let mut w = World::of(stage, make);
            assert!(letters(&w).size <= size && SIZES.contains(&letters(&w).size));
            w.f12();
            let entry = w.dm.entry().surface().unwrap();
            let sizes = *w.dm.windows().sizes();
            is_neat(w.document(entry), sizes.pad, &what);
            // The pad is on the screen, and no part of it is missing.
            let at = aspis_dm::root::entry_area(&sizes, screen);
            assert_eq!((at.wide, at.high), (PAD_WIDE, PAD_HIGH));
            assert!(Area::new(0, sizes.bar, screen.0, screen.1 - sizes.bar).holds(&at));
            w.tap(world::ESCAPE, 0);
            w.log_in();
            let by = w.shell(1);
            for _ in 0..60 {
                w.write(by, "\u{c9}\u{c5}\u{d6} gjpqy |");
            }
            w.rest();
            w.types("gjpqy \u{c9}\u{c5}");
            w.command("wh -on");
            for step in 0..3 {
                let root = w.dm.root().surface().unwrap();
                is_neat(w.document(root), letters(&w), &what);
                for window in w.dm.windows().shown() {
                    let aspis_dm::windows::Holds::Pad(pad) = window.holds else {
                        continue;
                    };
                    let surface = w.dm.canvas(pad).unwrap().surface().unwrap();
                    is_neat(
                        w.document(surface),
                        letters(&w),
                        &format!("{what}, pad {pad}"),
                    );
                }
                match step {
                    0 => w.tap(f(9), 1),
                    _ => w.tap(f(10), 0),
                }
            }
            // With hidden windows, whose names are in the bar, and then locked.
            w.command("cp");
            w.command("wi");
            let root = |w: &World| w.dm.root().surface().unwrap();
            is_neat(w.document(root(&w)), letters(&w), &what);
            w.check();
            w.lock();
            is_neat(w.document(root(&w)), letters(&w), &what);
        }
    }
}

/// Display SVG that says what it is told to.
struct Says(Vec<Result<Option<i32>, Answer>>, Vec<(u64, i32)>);

impl aspis_dm::screen::Display for Says {
    fn create(
        &mut self,
        _: u32,
        _: aspis_dm::screen::Kind,
        _: i32,
        _: i32,
    ) -> Result<u64, aspis_dm::screen::No> {
        unreachable!()
    }
    fn close(&mut self, _: u64) {}
    fn resize(&mut self, _: u64, _: i32, _: i32) -> Result<(), aspis_dm::screen::No> {
        unreachable!()
    }
    fn focus(&mut self, _: Option<u64>) -> Result<(), aspis_dm::screen::No> {
        unreachable!()
    }
    fn lock(&mut self) {}
    fn reserve(&mut self, _: &mut dyn Iterator<Item = u32>) {}
    fn change(&mut self, _: u64, _: u64, _: u64, _: &[aspis_svg::Op<'_>]) -> Answer {
        unreachable!()
    }
    fn answer(&mut self, _: u64, _: u64, _: u64) -> Answer {
        unreachable!()
    }
    fn measure(&mut self, _: u64, _: u64, number: u64, size: i32) -> Result<Option<i32>, Answer> {
        self.1.push((number, size));
        self.0.remove(0)
    }
    fn cursor(&mut self, _: u64, _: u64, _: Option<Area>) -> Answer {
        unreachable!()
    }
}

/// The ruler's numbers: one that Display SVG put off is used again, one whose answer
/// is on its way is asked for until it is there, and one that is lost is let go.
#[test]
fn the_rulers_numbers_go_on() {
    let mut says = Says(
        vec![
            Err(Answer::Later { after: 5 }),
            Err(Answer::Checking),
            Err(Answer::Checking),
            Ok(Some(9)),
            Err(Answer::Checking),
            Ok(None),
            Err(Answer::Lost),
        ],
        Vec::new(),
    );
    let mut ruler = Ruler::default();
    assert_eq!(ruler.next(0), None);
    assert_eq!(ruler.measure(0, &mut says, None, 15), None);
    assert_eq!(ruler.measure(0, &mut says, Some(7), 15), None);
    // It was put off, and isn't asked before that.
    assert_eq!(ruler.next(0), Some(5));
    assert_eq!(ruler.measure(4, &mut says, Some(7), 15), None);
    assert_eq!(says.1, [(1, 15)]);
    assert_eq!(ruler.measure(5, &mut says, Some(7), 15), None);
    assert!(ruler.next(5) > Some(5));
    // Another size meanwhile: the question under way stays the same.
    assert_eq!(ruler.measure(6, &mut says, Some(7), 20), None);
    ruler.again();
    assert_eq!(
        ruler.measure(7, &mut says, Some(7), 20),
        Some((15, Some(9)))
    );
    // It was asked for again before the answer came, so it is.
    assert_eq!(ruler.measure(8, &mut says, Some(7), 20), None);
    assert_eq!(ruler.measure(9, &mut says, Some(7), 20), Some((20, None)));
    assert_eq!(ruler.measure(10, &mut says, Some(7), 20), None);
    assert_eq!(ruler.next(10), None);
    // The next surface counts anew.
    assert_eq!(ruler.measure(11, &mut says, Some(8), 20), None);
    assert_eq!(ruler.next(11), None);
    assert_eq!(
        says.1,
        [
            (1, 15),
            (1, 15),
            (1, 15),
            (1, 15),
            (2, 20),
            (2, 20),
            (1, 20)
        ]
    );
}

/// The real half that draws: letters of the real font are on the glass, and a click
/// finds the letter that is under it.
#[test]
fn a_click_finds_its_letter_at_another_size() {
    let mut stage = Stage::real(1024, 768);
    assert!(matches!(stage.half, Half::Real(_)));
    stage.fonts(shipped());
    let mut w = logged_in(stage, sized::<20>);
    assert_eq!(letters(&w), Letters::wide(20, 12));
    let by = w.shell(1);
    w.write(by, "one two three");
    w.rest();
    w.types("alpha beta");
    let at = w.place(1, "alpha beta", 6);
    w.click(at);
    w.types("X");
    assert_eq!(w.input(), "alpha Xbeta");
    w.tap(ENTER, 0);
    w.check();
}
