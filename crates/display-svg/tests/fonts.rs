// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Fonts and letters that come while surfaces are drawn (C44a). In the end the
//! pixels are those of a screen that had every font from the start.

mod stage;
#[path = "../../text/tests/common/mod.rs"]
mod text;

use aspis_display_svg::{
    Kind, Pictures, Size, Svg,
    arrivals::{Arrivals, ROOM_EVERY},
    limits::CLIENT_BUDGET,
};
use aspis_fonts::info::{BLOCK, Piece, Place, Writer};
use aspis_raster::{Color, Format, PixelRect};
use aspis_svg::{
    Attribute, Families, FontFamily, Generic, Handle, Kind as Shape, List, Op, Step, Tools,
};
use aspis_text::{Opened, Text, Wish, fetch::News, limits};
use stage::{DM, Random, Stage, create, insert, line, n, set, shows};
use text::{Files, SHIPPED, add, console, empty, file};

type Real = Pictures<Text<'static>>;
type Screen = Stage<Svg<Text<'static>>>;

const SCREEN: Size = Size {
    width: 360,
    height: 240,
};
const WINDOW: Size = Size {
    width: 200,
    height: 120,
};
const WHITE: Color = Color::rgb(255, 255, 255);

/// A screen and the letters that come to it.
struct Seen {
    stage: Screen,
    arrivals: Arrivals,
    wishes: Vec<Wish>,
}

impl Seen {
    fn new() -> (Self, [u64; 2]) {
        let tools = Tools::new(Text::new(console())).unwrap();
        let mut stage = Screen::new(Real::new(tools, Format::Bgrx8888), SCREEN);
        stage.open();
        let windows = [0, 1].map(|_| stage.make(1, Kind::Window, WINDOW).unwrap());
        let root = stage.make(0, Kind::Root, SCREEN).unwrap();
        let mut ops = stage::rect(1, PixelRect::new(0, 0, 360, 240), Color::rgb(20, 40, 60));
        for (at, window) in (0i32..).zip(windows) {
            let place = PixelRect::new(10 + 90 * at, 5 + 70 * at, 210 + 90 * at, 125 + 70 * at);
            ops.extend(shows(2 + at as Handle, window, place));
        }
        stage.change(root, &ops).unwrap();
        let seen = Self {
            stage,
            arrivals: Arrivals::default(),
            wishes: vec![],
        };
        (seen, windows)
    }

    fn hear(&mut self, news: Vec<News>) {
        let Stage { studio, easel, .. } = &mut self.stage;
        self.arrivals.take(studio, easel, news.into_iter());
        self.stage.talk();
    }

    /// The program's loop, once.
    fn turn(&mut self) {
        self.stage.turn();
        while let Some(wish) = self.arrivals.wish(&mut self.stage.easel) {
            self.wishes.push(wish);
        }
    }

    /// Every wish is answered, until there is none, and all is drawn.
    fn rest(&mut self, files: &Files) {
        for _ in 0..1_000 {
            self.stage.rest();
            self.turn();
            if self.wishes.is_empty() {
                return;
            }
            let wishes = std::mem::take(&mut self.wishes);
            self.hear(wishes.into_iter().map(|w| answer(files, w)).collect());
        }
        panic!("somebody wishes for ever");
    }

    fn front(&self) -> Vec<u8> {
        let rows = 0..SCREEN.height as i32;
        rows.flat_map(|y| self.stage.easel.front(y, 0, SCREEN.width as i32))
            .copied()
            .collect()
    }
}

fn answer(files: &Files, wish: Wish) -> News {
    let fonts = files.fonts();
    let font = fonts.list.iter().find(|font| font.serial == wish.font);
    let octets = files.block(wish.font, wish.block);
    News::Answer(
        wish,
        font.zip(octets).map(|(f, o)| Opened::new(o, &f.about)),
    )
}

/// One change of a window's text, some of them with letters of other fonts.
fn change(random: &mut Random, there: &mut Vec<Handle>, next: &mut Handle) -> Vec<Vec<u8>> {
    const TEXTS: [&str; 8] = [
        "Every letter, 0123",
        "\u{211d}\u{2200}x \u{27fa} y",
        "\u{e9}t\u{e9} \u{416}\u{3a9}",
        "\u{1f728} \u{3042}?",
        "\u{250c}\u{2500}\u{2510}\u{2588}\u{2502}",
        "{[(~@#)]}",
        "   ",
        "wide WIDE \u{fb01} \u{1e9e}",
    ];
    let mut out = vec![];
    match random.below(5) {
        0 if there.len() > 6 => {
            let gone = there.remove(random.below(there.len() as u64) as usize);
            out.push(stage::octets(&[Op::Remove { element: gone }]));
        }
        1 if !there.is_empty() => {
            let element = random.of(there).unwrap();
            let by = [Step::Translate(n(0), n(random.within(-17, 17)))];
            out.push(stage::octets(&[set(
                element,
                Attribute::Transform(List::new(&by)),
            )]));
        }
        2 if !there.is_empty() => {
            let element = random.of(there).unwrap();
            let text = random.of(&TEXTS).unwrap();
            out.push(stage::octets(&[Op::Text { element, text }]));
        }
        _ => {
            let (element, text) = (*next, random.of(&TEXTS).unwrap());
            *next += 1;
            there.push(element);
            let names = ["Nobody's", "Noto Sans Math"];
            let families = [Families {
                names: List::new(&names),
                generic: Generic::Mono,
            }];
            let family = random.of(&[
                FontFamily::Mono,
                FontFamily::Mono,
                FontFamily::Sans,
                FontFamily::Console,
                FontFamily::List(0),
            ]);
            let mut ops = vec![Op::Families(List::new(&families))];
            let (x, y) = (random.within(-10, 90), random.within(5, 118));
            ops.extend(line(element, x, y, text, WHITE));
            let size = random.of(&[15, 15, 15, 9, 21, 80]).unwrap();
            ops.push(set(element, Attribute::FontFamily(family.unwrap())));
            ops.push(set(element, Attribute::FontSize(n(size))));
            let weight = random.of(&[400, 700]).unwrap();
            ops.push(set(element, Attribute::FontWeight(weight)));
            out.push(stage::octets(&ops));
        }
    }
    out
}

fn runs(count: u64) -> u64 {
    let scale = std::env::var("KSCHED_RUNS_SCALE").ok();
    count * scale.and_then(|s| s.parse().ok()).unwrap_or(1)
}

/// Fonts come one after another, letters in any order, some not at first, and the
/// service goes away and comes back, while windows are changed. Whenever all came
/// that is there, the screen is that of a program that had it from the start.
#[test]
fn it_never_matters_when_a_font_came() {
    let shipped = SHIPPED.map(file);
    let mut compared = 0;
    for seed in 0..runs(24) {
        let mut random = Random(0xf0_a7 + seed);
        let mut files = empty();
        let mut order: Vec<_> = (0..SHIPPED.len()).collect();
        for i in (1..order.len()).rev() {
            order.swap(i, random.below(i as u64 + 1) as usize);
        }
        let (mut late, windows) = Seen::new();
        let mut batches: Vec<(u64, Vec<u8>)> = vec![];
        let mut there = [vec![], vec![]];
        let mut next = [1, 1];
        for _ in 0..60 {
            match random.below(8) {
                0 => {
                    if let Some(which) = order.pop() {
                        add(&mut files, shipped[which].clone());
                        late.hear(vec![News::Fonts(files.fonts(), vec![])]);
                    }
                }
                1 | 2 if !late.wishes.is_empty() => {
                    // Some of them, and in another order.
                    let mut news = vec![];
                    for _ in 0..random.within(1, 4) {
                        if late.wishes.is_empty() {
                            break;
                        }
                        let at = random.below(late.wishes.len() as u64) as usize;
                        let wish = late.wishes.remove(at);
                        news.push(match random.one_in(6) {
                            true => News::Answer(wish, None),
                            false => answer(&files, wish),
                        });
                    }
                    late.hear(news);
                }
                3 if random.one_in(3) => {
                    late.wishes.clear();
                    late.hear(vec![News::Away]);
                    if random.one_in(2) {
                        late.turn();
                    }
                    late.hear(vec![News::Back]);
                }
                4 | 5 => {
                    let w = random.below(2) as usize;
                    for batch in change(&mut random, &mut there[w], &mut next[w]) {
                        batches.push((windows[w], batch.clone()));
                        let _ = late.stage.send(windows[w], &batch);
                        while late.stage.answer(windows[w])
                            == Err(aspis_display_svg::Refusal::Checking)
                        {
                            late.turn();
                        }
                        late.stage.answer(windows[w]).unwrap();
                    }
                }
                _ => late.turn(),
            }
            if random.one_in(12) {
                compared += 1;
                late.hear(vec![News::Back]);
                late.rest(&files);
                compare(&mut late, &files, &batches, seed);
            }
        }
    }
    assert!(compared > 60, "{compared}");
}

/// The same changes with all fonts and letters before the first of them.
fn compare(late: &mut Seen, files: &Files, batches: &[(u64, Vec<u8>)], seed: u64) {
    let (mut early, _) = Seen::new();
    if !files.fonts().list.is_empty() {
        early.hear(vec![News::Fonts(files.fonts(), vec![])]);
    }
    early.rest(files);
    for (window, batch) in batches {
        let _ = early.stage.send(*window, batch);
        early.rest(files);
        early.stage.answer(*window).unwrap();
    }
    let (is, want) = (late.front(), early.front());
    if is != want {
        let at = is.iter().zip(&want).position(|(a, b)| a != b).unwrap() / 4;
        let (x, y) = (at % SCREEN.width as usize, at / SCREEN.width as usize);
        panic!(
            "seed {seed}, {} fonts: another pixel at {x}, {y}",
            files.fonts().list.len()
        );
    }
}

/// Each window hears of new fonts once, and what `measure` said of the lines is
/// the font's then.
#[test]
fn windows_hear_of_new_fonts() {
    let (mut seen, windows) = Seen::new();
    seen.stage.listens = true;
    let mut files = empty();
    add(&mut files, file(SHIPPED[0]));
    seen.hear(vec![News::Fonts(files.fonts(), vec![])]);
    let said = |seen: &mut Seen| {
        let said = std::mem::take(&mut seen.stage.said);
        said.into_iter()
            .filter(|m| matches!(m, aspis_display_svg::ToDesk::Fonts { .. }))
            .count()
    };
    assert_eq!(said(&mut seen), 1);
    // Letters alone change no width of a monospaced font.
    seen.rest(&files);
    assert_eq!(said(&mut seen), 0);
    seen.hear(vec![News::Away, News::Back]);
    seen.rest(&files);
    assert_eq!(said(&mut seen), 0);
    for window in windows {
        assert!(seen.stage.desk.describe(window).is_ok());
    }
    let _ = DM;
}

/// A client whose windows all wait for the letter that came pays for it that they
/// look again. Past its budget they look in later rounds, and all of them do.
#[test]
fn to_look_again_is_a_clients_own_work() {
    let (mut seen, [mine, _]) = Seen::new();
    let mut files = empty();
    add(&mut files, file(SHIPPED[0]));
    // The first font lacks the letter, so after its answer all wait for this one's.
    add(&mut files, file(SHIPPED[2]));
    seen.hear(vec![News::Fonts(files.fonts(), vec![])]);
    seen.rest(&files);
    let theirs: Vec<u64> = (0..6)
        .map(|_| seen.stage.make(2, Kind::Window, WINDOW).unwrap())
        .collect();
    // All of one block: only what it lacks is asked for.
    let long = "a\u{2c00}".repeat(900);
    for window in &theirs {
        for element in 1..=24 {
            let ops = line(element, 4, 30, &long, WHITE);
            seen.stage.change(*window, &ops).unwrap();
        }
    }
    seen.stage
        .change(mine, &line(1, 4, 30, "\u{2c00}", WHITE))
        .unwrap();
    seen.turn();
    while seen.stage.studio.turn(&mut seen.stage.easel) != aspis_display_svg::Turn::Idle {
        seen.stage.studio.presented();
    }
    let wishes = std::mem::take(&mut seen.wishes);
    assert!(!wishes.is_empty());
    let before = seen.stage.studio.work();
    seen.hear(wishes.into_iter().map(|w| answer(&files, w)).collect());
    let took = seen.stage.studio.work() - before;
    let budget = u64::from(CLIENT_BUDGET);
    assert!((budget..budget * 2).contains(&took), "{took}");
    seen.rest(&files);
    let all = seen.stage.studio.work() - before;
    assert!(all > took * 5 / 4, "{all} after {took}");
}

/// Somebody shows letter after letter whose outlines are as large as they may be.
/// What is on the screen stays on it, room is made seldom, and no more memory is
/// taken than there may be.
#[test]
fn a_full_cache_keeps_what_is_on_the_screen() {
    let (mut seen, [mine, theirs]) = Seen::new();
    let mut files = empty();
    add(&mut files, file(SHIPPED[0]));
    seen.hear(vec![News::Fonts(files.fonts(), vec![])]);
    seen.stage
        .change(mine, &line(1, 4, 30, "I stay \u{416}", WHITE))
        .unwrap();
    seen.rest(&files);
    let before = seen.front();

    let place = |x, y| Place { x, y };
    let long: Vec<Piece> = (0..4_000)
        .map(|i| match i {
            0 => Piece::Move(place(0, 0)),
            _ => Piece::Line(place(i % 7 * 50, i % 11 * 40)),
        })
        .collect();
    let mut writer = Writer::default();
    for i in 0..BLOCK {
        writer.letter(600, if i == 0 { &long[..] } else { &[] });
    }
    let large = writer.done().unwrap();
    let about = files.fonts().list[0].about;

    let mut ops = vec![create(1, Shape::Text), set(1, Attribute::Y(n(200)))];
    ops.push(insert(1));
    seen.stage.change(theirs, &ops).unwrap();
    let (mut rooms, mut now, mut full) = (0, 0, 0);
    let mut letter = 0x4e00;
    for _ in 0..1_000 {
        let text = char::from_u32(letter).unwrap().to_string();
        letter += BLOCK;
        let op = Op::Text {
            element: 1,
            text: &text,
        };
        seen.stage.change(theirs, &[op]).unwrap();
        for _ in 0..4 {
            seen.turn();
            let wishes = std::mem::take(&mut seen.wishes);
            let news = wishes.into_iter().map(|wish| match wish.block * BLOCK {
                0x4e00.. => News::Answer(wish, Some(Opened::new(large.clone(), &about))),
                _ => answer(&files, wish),
            });
            seen.hear(news.collect());
        }
        now += ROOM_EVERY / 500;
        let Stage { studio, easel, .. } = &mut seen.stage;
        let was = easel.letters_mut().is_full();
        full += u32::from(was);
        let next = seen.arrivals.make_room(studio, easel, now);
        assert_eq!(was, next.is_some());
        rooms += u32::from(was && !easel.letters_mut().is_full());
        assert!(easel.letters_mut().octets().0 <= limits::OUTLINES + 128 * limits::BLOCKS);
    }
    assert_eq!(rooms, 2, "it was full for {full} steps");
    assert!(full > rooms, "it waits for the next time");
    seen.stage
        .change(theirs, &[Op::Remove { element: 1 }])
        .unwrap();
    seen.rest(&files);
    assert!(seen.front() == before, "what was there is there");
}
