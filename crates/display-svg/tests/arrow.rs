// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The arrow and the text cursor's block: how they look, where they can be,
//! and when, each to the nanosecond. Then what is handed to the display's
//! driver. `screen.rs` has all of it in seeded runs.

mod stage;
mod wall;

use aspis_display_svg::{
    Action, By, Cursor, Easel, Key, Kind, MANAGER, Mode, PIXEL, Point, Size, ToStudio, Turn,
    limits::SECOND,
};
use aspis_interfaces::aspis::surface::v1::types::{Modifiers, PointerAction};
use aspis_raster::{Color, PixelRect};
use aspis_svg::Damage;
use stage::{DM, F12, Random, Stage, line, rect, shows};
use wall::{Paper, Wall, Watched, field};

const HALF: u64 = SECOND / 2;
const RED: [u8; 4] = [0, 0, 255, 0];

const fn size(width: u32, height: u32) -> Size {
    Size { width, height }
}

fn pixel(x: i32, y: i32) -> PixelRect {
    PixelRect::new(x, y, x + 1, y + 1)
}

/// The pointer is moved to the middle of this pixel.
fn moved(x: i32, y: i32) -> Point {
    Point {
        action: PointerAction::MOVED,
        x: x * PIXEL + PIXEL / 2,
        y: y * PIXEL + PIXEL / 2,
        button: 0,
        wheel: 0,
        modifiers: Modifiers(0),
    }
}

fn key(usage: u32, action: Action, text: &str) -> Key {
    Key::new(usage, action, Modifiers(0), text).unwrap()
}

/// FNV-1a.
fn checksum(octets: &[u8]) -> u64 {
    octets.iter().fold(0xcbf2_9ce4_8422_2325, |sum, o| {
        (sum ^ u64::from(*o)).wrapping_mul(0x100_0000_01b3)
    })
}

/// A screen that is this color everywhere.
fn plain(size: Size, color: Color) -> Stage<Watched> {
    let mut s = Stage::new(Wall::new(), size);
    s.open();
    let root = s.make(MANAGER, Kind::Root, size).unwrap();
    let all = PixelRect::sized(0, 0, size.width, size.height);
    s.change(root, &rect(1, all, color)).unwrap();
    s.rest();
    s
}

/// It is one picture on every machine. Whoever changes its looks changes these
/// numbers, and looks at the new picture.
#[test]
fn the_arrow_is_this_picture() {
    let field_size = size(10, 18);
    let grounds = [
        (Color::rgb(0, 0, 0), 0x53d2_a81b_866c_e5f1),
        (Color::rgb(255, 255, 255), 0x4dae_0762_492f_a5cb),
        (Color::rgb(0x33, 0x66, 0x99), 0xaf51_b376_9bc9_e59b),
    ];
    let mut told = vec![];
    for (ground, sum) in grounds {
        let mut s = plain(field_size, ground);
        let mut paper = Paper::new(field_size);
        s.easel.put(Some((8, 1)), &mut paper);
        let pixels = &paper.pixels;
        // White around red. The tip is on the red path's edge, which covers half
        // of that pixel.
        let [_, g, r, _] = pixels.at(8, 1).unwrap();
        assert!(r == 255 && (100..156).contains(&g), "{r}, {g}");
        assert_eq!(pixels.at(8, 6), Some(RED));
        assert_eq!(pixels.at(9, 6), Some([255, 255, 255, 0]));
        let away = ground;
        assert_eq!(pixels.at(0, 0), Some([away.b, away.g, away.r, 0]));
        let is = checksum(pixels.all.as_flattened());
        told.push((is, sum));
        if ground == Color::rgb(0, 0, 0) {
            for y in 0..18 {
                let row = (0..10).map(|x| pixels.at(x, y).unwrap());
                let row = row.map(|[b, _, r, _]| format!("{r:3}/{b:3} "));
                println!("{}", row.collect::<String>());
            }
        }
    }
    let right = told.iter().all(|(is, want)| is == want);
    assert!(right, "{told:#x?}");
}

/// The arrow points at each pixel of the screen, and at no other. What lies
/// off the screen is cut off, and the glass is right each time.
#[test]
fn the_tip_reaches_every_pixel() {
    let (width, height) = (23, 21);
    let mut s = plain(size(width, height), Color::rgb(0, 0x80, 0));
    let mut paper = Paper::new(size(width, height));
    for y in -2..height as i32 + 2 {
        for x in -2..width as i32 + 2 {
            s.desk.point(moved(x, y));
            s.talk();
            s.studio.time(0);
            let points = (x.clamp(0, width as i32 - 1), y.clamp(0, height as i32 - 1));
            assert_eq!(s.studio.arrow(), Some(points));
            let damage = s.easel.put(Some(points), &mut paper);
            assert_ne!(paper.pixels.at(points.0, points.1), Some([0, 0x80, 0, 0]));
            // No more than where it was and where it is.
            let first = (x, y) == (-2, -2);
            let area: u64 = damage.rects().iter().map(PixelRect::area).sum();
            assert!(first || area <= 2 * 10 * 18, "{area}");
        }
    }
}

/// The same on a large screen, along its edges.
#[test]
fn the_tip_reaches_the_corners_of_a_large_screen() {
    let (width, height) = (1024, 768);
    let mut s = plain(size(width, height), Color::rgb(0x40, 0x40, 0x40));
    let mut paper = Paper::new(size(width, height));
    let (right, bottom) = (width as i32 - 1, height as i32 - 1);
    let some = |last: i32| (0..=last).step_by(151).chain([1, last - 1, last]);
    let sides = some(right)
        .flat_map(|x| [(x, 0), (x, bottom)])
        .chain(some(bottom).flat_map(|y| [(0, y), (right, y)]));
    for (x, y) in sides {
        s.desk.point(moved(x, y));
        s.talk();
        s.studio.time(0);
        assert_eq!(s.studio.arrow(), Some((x, y)));
        s.easel.put(Some((x, y)), &mut paper);
        assert_ne!(paper.pixels.at(x, y), Some([0x40, 0x40, 0x40, 0]));
    }
    // Far past the edges it stays at the corner, and goes on from there.
    let mut far = moved(0, 0);
    (far.x, far.y) = (i32::MAX, i32::MIN);
    s.desk.point(far);
    assert_eq!(s.desk.pointer(), Some((1024 * PIXEL - 1, 0)));
    // On a smaller screen it is at the nearest place, at both halves.
    s.desk.set_screen(size(100, 50));
    s.talk();
    s.studio.time(0);
    assert_eq!(s.desk.pointer(), Some((100 * PIXEL - 1, 0)));
    assert_eq!(s.studio.arrow(), Some((99, 0)));
}

/// Turns until a frame is whole, with a look before each.
fn frame(s: &mut Stage<Watched>, mut look: impl FnMut(&mut Stage<Watched>)) {
    for _ in 0..stage::PATIENCE {
        look(s);
        if matches!(s.step(), Turn::Frame { .. }) {
            return;
        }
    }
    panic!("no frame comes");
}

/// A window with letters, and its text cursor over one of them.
struct Typing {
    s: Stage<Watched>,
    window: u64,
    root: u64,
}

const SCREEN: Size = size(100, 80);
/// Where the window is, and in it the block.
const AT: PixelRect = PixelRect::new(20, 10, 80, 60);
const BLOCK: PixelRect = PixelRect::new(8, 16, 17, 32);

const fn cursor(at: PixelRect) -> Cursor {
    Cursor {
        x: at.x0 * PIXEL,
        y: at.y0 * PIXEL,
        width: ((at.x1 - at.x0) * PIXEL) as u32,
        height: ((at.y1 - at.y0) * PIXEL) as u32,
    }
}

impl Typing {
    fn new() -> Self {
        let mut s = Stage::new(Wall::new(), SCREEN);
        s.open();
        let root = s.make(MANAGER, Kind::Root, SCREEN).unwrap();
        let window = s.make(1, Kind::Window, size(60, 50)).unwrap();
        s.change(root, &shows(1, window, AT)).unwrap();
        let ink = Color::rgb(0, 200, 0);
        s.change(window, &line(1, 0, 28, "letters", ink)).unwrap();
        s.desk.focus(DM, Some(window)).unwrap();
        s.desk.set_cursor(window, Some(cursor(BLOCK))).unwrap();
        s.talk();
        Self { s, window, root }
    }

    /// It is `now`, and all is drawn that is to be.
    fn at(&mut self, now: u64) -> Option<u64> {
        self.s.talk();
        let next = self.s.studio.time(now);
        self.s.rest();
        next
    }

    /// The pixels of the front that are the block's, as one rectangle.
    fn block(&self) -> PixelRect {
        let mut all = PixelRect::EMPTY;
        let mut count = 0;
        for y in 0..SCREEN.height as i32 {
            for x in 0..SCREEN.width as i32 {
                if self.s.easel.front.at(x, y) == Some(RED) {
                    all = all.union(&pixel(x, y));
                    count += 1;
                }
            }
        }
        assert_eq!(all.area(), count, "it has no holes");
        assert_eq!(!all.is_empty(), self.s.studio.front_has_block());
        all
    }

    fn types(&mut self) {
        for action in [Action::Down, Action::Up] {
            self.s.desk.key(&key(0x7_0004, action, "a"));
        }
    }
}

const ON: PixelRect = PixelRect::new(28, 26, 37, 42);
const OFF: PixelRect = PixelRect::EMPTY;

/// On for half a second, off for a whole one, and on at once after a key. It
/// hides the letter below it.
#[test]
fn the_block_blinks() {
    let mut t = Typing::new();
    let start = 77;
    for (after, next, block) in [
        (0, HALF, ON),
        (HALF - 1, HALF, ON),
        (HALF, 3 * HALF, OFF),
        (3 * HALF - 1, 3 * HALF, OFF),
        (3 * HALF, 4 * HALF, ON),
        // Nobody asked for a while.
        (100 * HALF, 102 * HALF, OFF),
        (102 * HALF, 103 * HALF, ON),
    ] {
        assert_eq!(t.at(start + after), Some(start + next), "{after}");
        assert_eq!(t.block(), block, "{after}");
    }
    // A key while it is off, and one while it is on.
    let off = start + 104 * HALF;
    assert_eq!(t.at(off), Some(start + 105 * HALF));
    for now in [off + 9, off + 99] {
        t.types();
        assert_eq!(t.at(now), Some(now + HALF));
        assert_eq!(t.block(), ON);
    }
    // A repeat and an up are no new beginning: the letter that a repeat types
    // moves the text cursor.
    let now = off + 99 + HALF;
    t.s.desk.key(&key(0x7_0004, Action::Down, "a"));
    assert_eq!(t.at(now), Some(now + HALF));
    for action in [Action::Repeat, Action::Up] {
        t.s.desk.key(&key(0x7_0004, action, "a"));
    }
    assert_eq!(t.at(now + HALF), Some(now + 3 * HALF));
    assert_eq!(t.block(), OFF);
    let there = PixelRect::new(17, 16, 26, 32);
    t.s.desk.set_cursor(t.window, Some(cursor(there))).unwrap();
    let now = now + 2 * HALF;
    assert_eq!(t.at(now), Some(now + HALF));
    assert_eq!(t.block(), PixelRect::new(37, 26, 46, 42));
    // A clock that goes back stands still.
    assert_eq!(t.at(0), Some(now + HALF));
    // Without a text cursor that anybody sees, nothing changes by itself.
    t.s.desk.set_cursor(t.window, None).unwrap();
    assert_eq!(t.at(now + 1), None);
    assert_eq!(t.block(), OFF);
    t.s.desk.set_cursor(t.window, Some(cursor(BLOCK))).unwrap();
    assert_eq!(t.at(now + 2), Some(now + 2 + HALF));
    t.s.change(t.root, &[aspis_svg::Op::Remove { element: 1 }])
        .unwrap();
    assert_eq!(t.at(now + 3), None);
    assert_eq!(t.block(), OFF);
}

/// The arrow stays a second, or until a key.
#[test]
fn the_arrow_goes_when_nobody_moves_it() {
    let mut t = Typing::new();
    assert_eq!(t.at(5), Some(5 + HALF));
    assert_eq!(t.s.studio.arrow(), None, "before the first movement");
    t.s.desk.point(moved(50, 40));
    let now = 100;
    assert_eq!(t.at(now), Some(now + SECOND));
    assert_eq!((t.s.studio.arrow(), t.block()), (Some((50, 40)), OFF));
    assert_eq!(t.at(now + SECOND - 1), Some(now + SECOND));
    assert!(t.s.studio.arrow().is_some());
    // Its end begins with the block on.
    let gone = now + SECOND;
    assert_eq!(t.at(gone), Some(gone + HALF));
    assert_eq!((t.s.studio.arrow(), t.block()), (None, ON));
    // Each movement gives it a whole second, a click where it is doesn't, and a
    // key takes it at once.
    let now = gone + 7;
    for i in 0..5 {
        t.s.desk.point(moved(i, 40));
        assert_eq!(
            t.at(now + i as u64 * HALF),
            Some(now + i as u64 * HALF + SECOND)
        );
    }
    let last = now + 4 * HALF;
    let mut click = moved(4, 40);
    click.action = PointerAction::DOWN;
    t.s.desk.point(click);
    assert_eq!(t.at(last + 1), Some(last + SECOND));
    t.types();
    assert_eq!(t.at(last + 2), Some(last + 2 + HALF));
    assert_eq!((t.s.studio.arrow(), t.block()), (None, ON));
    // Of both between two calls the later one counts.
    t.s.desk.point(moved(1, 1));
    t.types();
    t.at(last + 3);
    assert_eq!((t.s.studio.arrow(), t.block()), (None, ON));
    t.types();
    t.s.desk.point(moved(1, 1));
    t.at(last + 4);
    assert_eq!((t.s.studio.arrow(), t.block()), (Some((1, 1)), OFF));
}

/// A key that nobody gets hides the arrow too, and the attention key.
#[test]
fn every_key_hides_the_arrow() {
    let mut s: Stage<Watched> = Stage::new(Wall::new(), SCREEN);
    let root = s.make(MANAGER, Kind::Root, SCREEN).unwrap();
    s.change(root, &[]).unwrap();
    for (now, usage) in [(1, 0x7_0004), (2, F12)] {
        s.desk.point(moved(3, 3));
        s.talk();
        assert_eq!(s.studio.time(now), Some(now + SECOND));
        assert_eq!(s.studio.arrow(), Some((3, 3)));
        s.desk.key(&key(usage, Action::Down, ""));
        s.talk();
        assert_eq!(s.studio.time(now), None);
        assert_eq!(s.studio.arrow(), None);
    }
    assert_eq!(s.desk.mode(), Mode::Pressed);
}

/// The arrow waits until the front has no block, however late that is, and the
/// block until the arrow is gone.
#[test]
fn never_both() {
    let mut t = Typing::new();
    let mut paper = Paper::new(SCREEN);
    t.at(0);
    assert_eq!(t.block(), ON);
    t.s.easel.put(t.s.studio.arrow(), &mut paper);
    t.s.desk.point(moved(30, 30));
    t.s.talk();
    // Its time goes by without a frame, and it is never there.
    for now in [0, 1, HALF, SECOND - 1] {
        assert_eq!(t.s.studio.time(now), Some(SECOND));
        assert_eq!(t.s.studio.arrow(), None);
        assert!(!t.s.easel.real.wants_put(None));
    }
    frame(&mut t.s, |s| assert_eq!(s.studio.arrow(), None));
    // At once with the frame, before anybody has put it on the screen.
    assert_eq!(t.s.studio.arrow(), Some((30, 30)));
    t.s.easel.put(Some((30, 30)), &mut paper);
    // A key: the arrow goes before the next frame, and the block comes with
    // that.
    t.types();
    t.s.talk();
    t.s.studio.time(SECOND - 1);
    assert_eq!(t.s.studio.arrow(), None);
    assert!(t.s.easel.real.wants_put(None));
    let damage = t.s.easel.put(None, &mut paper);
    assert_eq!(damage, Damage::of(field((30, 30))));
    assert_eq!(t.block(), OFF);
    // The driver is slow, so there is no frame yet.
    assert_eq!(t.s.step(), Turn::Idle);
    t.s.present();
    t.s.rest();
    assert_eq!(t.block(), ON);
}

/// However often the block and the arrow change, a drawing of the root document
/// that has begun goes on to its end. So a slow one is seen.
#[test]
fn no_drawing_begins_again_for_the_block() {
    let mut t = Typing::new();
    let all = PixelRect::sized(0, 0, SCREEN.width, SCREEN.height);
    let half = aspis_svg::Attribute::FillOpacity(aspis_raster::Opacity(0x7fff));
    for batch in 0..8 {
        let mut ops = vec![];
        for i in 0..200 {
            let element = 10 + 200 * batch + i;
            ops.extend(rect(element, all, Color::rgb(9, 9, i as u8)));
            ops.push(stage::set(element, half));
        }
        t.s.change(t.root, &ops).unwrap();
    }
    let mut now = 0;
    for _ in 0..3 {
        t.at(now);
        let color = Color::rgb(0, 0, 77 + (now % 100) as u8);
        let ink = aspis_svg::Attribute::Fill(aspis_svg::Ink::Color(color));
        assert!(
            t.s.send(t.root, &stage::octets(&[stage::set(10, ink)]))
                .is_err()
        );
        t.s.talk();
        let begun = t.s.easel.begun;
        let mut pieces = 0;
        frame(&mut t.s, |s| {
            now += HALF + 1;
            s.studio.time(now);
            pieces += 1;
        });
        assert_eq!(t.s.easel.begun, begun + 1);
        assert!(pieces > 3, "{pieces}");
        t.s.present();
    }
}

/// The block is a part of its surface: a window above hides it, and the edges
/// cut it off.
#[test]
fn the_block_is_in_its_surface() {
    let mut t = Typing::new();
    let mut now = 0;
    let mut place = |t: &mut Typing, at: PixelRect| {
        t.s.desk.set_cursor(t.window, Some(cursor(at))).unwrap();
        now += 1;
        t.at(now);
        t.block()
    };
    let on = |x0, y0, x1, y1| PixelRect::new(20 + x0, 10 + y0, 20 + x1, 10 + y1);
    // The window's own edges, all outside, and no size.
    let r = PixelRect::new;
    assert_eq!(place(&mut t, r(-3, -3, 6, 5)), on(0, 0, 6, 5));
    assert_eq!(place(&mut t, r(55, 40, 99, 99)), on(55, 40, 60, 50));
    assert_eq!(place(&mut t, r(3, 3, 3, 3)), on(3, 3, 4, 4));
    let far = Cursor {
        x: i32::MIN,
        y: i32::MAX,
        width: u32::MAX,
        height: u32::MAX,
    };
    t.s.desk.set_cursor(t.window, Some(far)).unwrap();
    t.at(1_000);
    let red = |t: &Typing| t.s.easel.front.all.contains(&RED);
    assert!(!red(&t));
    // Another window over a part of it.
    assert_eq!(t.at(1_001 + 3 * HALF), Some(1_000 + 4 * HALF));
    let other = t.s.make(2, Kind::Window, size(20, 60)).unwrap();
    t.s.change(other, &[]).unwrap();
    let above = shows(2, other, r(33, 0, 53, 60));
    t.s.change(t.root, &above).unwrap();
    t.s.desk.set_cursor(t.window, Some(cursor(BLOCK))).unwrap();
    t.at(1_002 + 3 * HALF);
    assert_eq!(t.block(), r(28, 26, 33, 42));
    // An element that shows only the window's first rows.
    let ops = [
        aspis_svg::Op::Remove { element: 2 },
        stage::set(1, aspis_svg::Attribute::Height(stage::n(20))),
    ];
    t.s.change(t.root, &ops).unwrap();
    assert_eq!(t.block(), r(28, 26, 37, 30));
    // Of the root document it is over all but the surfaces.
    t.s.desk.focus(DM, Some(t.root)).unwrap();
    t.s.desk
        .set_cursor(t.root, Some(cursor(r(10, 12, 25, 20))))
        .unwrap();
    t.at(1_003 + 3 * HALF);
    assert_eq!(t.block(), r(10, 12, 20, 20));
    // The attention key hides whoever's it is.
    t.s.desk.focus(DM, Some(t.window)).unwrap();
    t.at(1_004 + 3 * HALF);
    assert_eq!(t.block(), r(28, 26, 37, 30));
    t.s.press();
    assert_eq!(t.at(1_005 + 3 * HALF), None);
    assert!(!red(&t));
}

/// The studio is told that a key was pressed, and nothing of which.
#[test]
fn the_studio_never_hears_which_key() {
    let mut all = vec![];
    for (usage, held, text) in [(0x7_0004, 0, "a"), (0x7_0005, 2, "B"), (0x7_0028, 0, "\n")] {
        let mut t = Typing::new();
        t.s.listens = true;
        for action in [Action::Down, Action::Repeat, Action::Up] {
            let key = Key::new(usage, action, Modifiers(held), text).unwrap();
            t.s.desk.key(&key);
        }
        t.s.talk();
        let told: Vec<_> = t.s.told.drain(..).collect();
        let by = By::Key;
        assert_eq!(told, [ToStudio::Stirred { by, pointer: None }]);
        all.push(format!("{told:?}"));
    }
    assert!(all.windows(2).all(|w| w[0] == w[1]));
    // Of many keys and movements one message waits.
    let mut t = Typing::new();
    t.s.listens = true;
    for i in 0..500 {
        t.types();
        t.s.desk.point(moved(i % 100, 7));
    }
    t.s.talk();
    let stirred = |m: &&ToStudio| matches!(m, ToStudio::Stirred { .. });
    let told: Vec<_> = t.s.told.iter().filter(stirred).cloned().collect();
    let last = ToStudio::Stirred {
        by: By::Pointer,
        pointer: Some((99, 7)),
    };
    assert_eq!(told, [last]);
}

/// Whatever was drawn, the driver takes it: at most sixteen rectangles, whose
/// areas are together no more than the screen's.
#[test]
fn the_driver_takes_every_hand_over() {
    let (width, height) = (60, 50);
    let mut r = Random(7);
    let mut paper = Paper::new(size(width, height));
    let mut wall = Wall::new();
    wall.set_screen(size(width, height));
    let screen = wall.area();
    assert_eq!(wall.put(None, &mut paper), Damage::of(screen), "the first");
    assert_eq!(wall.put(None, &mut paper), Damage::NONE);
    let mut joined = 0;
    for _ in 0..3_000 {
        let mut drawn = Damage::NONE;
        if r.one_in(9) {
            // Three of which no two are better as one, and that share much.
            let (a, b) = (r.within(24, 29), r.within(31, 36));
            let (top, bottom) = (r.within(2, 14), r.within(36, 48));
            drawn.add(PixelRect::new(0, 0, a, 50));
            drawn.add(PixelRect::new(b, 0, 60, 50));
            drawn.add(PixelRect::new(0, top, 60, bottom));
        }
        for _ in 0..r.below(6) {
            let (x, y) = (r.within(0, 55), r.within(0, 45));
            let part = PixelRect::new(x, y, x + r.within(1, 60), y + r.within(1, 50));
            drawn.add(part.intersect(&screen));
        }
        let area: u64 = drawn.rects().iter().map(PixelRect::area).sum();
        joined += u32::from(area > screen.area());
        wall.real.frame(&drawn);
        let arrow = r.one_in(2).then(|| (r.within(0, 59), r.within(0, 49)));
        let damage = wall.put(arrow, &mut paper);
        for part in drawn.rects() {
            for y in part.y0..part.y1 {
                for x in part.x0..part.x1 {
                    let has = |p: &PixelRect| p.contains(&pixel(x, y));
                    assert!(damage.rects().iter().any(has));
                }
            }
        }
    }
    println!("{joined} of them were too much for the driver");
    assert!(joined > 20);
    // A buffer that was lost.
    wall.real.again();
    let mut paper = Paper::new(size(width, height));
    assert!(wall.real.wants_put(None));
    assert_eq!(wall.put(Some((9, 9)), &mut paper), Damage::of(screen));
}
