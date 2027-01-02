// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! How much heap Display SVG's logic takes with every limit reached (C45a),
//! for its program's row: all surfaces, all documents' memory, the places for
//! events, and a longest batch and a longest text that wait at each surface.
//! And that typing takes none, so no copy of a letter is left behind in a block
//! that was given back. Then the same with real documents, real pictures and as many
//! outlines and pictures of letters as are kept, and
//! what the console's text takes with every letter of a screen changed. It
//! is here since counting needs an allocator, which needs `unsafe`, and
//! `fuzz-alloc` is one.
//!
//! **All of it is in three heaps of the kind and the sizes that the program has,**
//! one for each of its threads that has one. So a heap that is too small, or in too many
//! small pieces for the next picture, ends the test.

use aspis_display_svg::{
    Action, Cell, ConsoleText, Desk, Document, Font, Key, Kind, Limit, MANAGER, Mode, NotDone,
    Owner, Pictures as Shown, Refusal, Size, Studio, Svg, ToDesk, ToStudio, TooMany, Turn,
    Unchanged, batch,
    limits::{
        ATTENTION, BATCH, CHORDS, CLIENT_MEMORY, CONSOLE_MEMORY, DRAWING_HEAP, EVENTS, FONTS_HEAP,
        KEYS_HEAP, MADE, MANAGER_MEMORY, MEASURED, MEMORY, PIXELS, SECOND, SET_ASIDE,
        SHARED_MEMORY, WAITING, WAY_BACK,
    },
    testing::{ELEMENT, EMPTY, Element, Flat, Op, Pictures, TEXT, What, batch},
};
use aspis_fonts::{
    Catalog, Checked,
    info::{BLOCK, Name, Piece, Place, Writer},
};
use aspis_interfaces::aspis::{
    screen::v1::types::{Chord, u1::Modifiers as Beside},
    surface::v1::types::Modifiers,
};
use aspis_raster::{Format, Num, Path, Raster};
use aspis_rt::heap::{
    ThreadPointer,
    crossing::{Crossing, Sizes},
};
use aspis_svg::{Ask, Attribute, Console, Generic, Glyphs, Letters, Pen, Tools};
use aspis_text::{Opened, Text};
use fuzz_alloc::{
    Bounded, Heap, Within,
    mine::{live, peak, reset_peak},
    within,
};
use klog::{
    Level,
    screen::{Item, OnScreen},
};

struct Drawing;
impl Sizes<1> for Drawing {
    const OCTETS: [usize; 1] = [DRAWING_HEAP];
}
struct Keys;
impl Sizes<1> for Keys {
    const OCTETS: [usize; 1] = [KEYS_HEAP];
}
struct FontsArena;
impl Sizes<1> for FontsArena {
    const OCTETS: [usize; 1] = [FONTS_HEAP];
}
type Arena<S, const TOTAL: usize> = Crossing<ThreadPointer, S, 1, TOTAL>;
static DRAWING: Arena<Drawing, DRAWING_HEAP> = Crossing::new();
static KEYS: Arena<Keys, KEYS_HEAP> = Crossing::new();
static FONTS: Arena<FontsArena, FONTS_HEAP> = Crossing::new();

#[global_allocator]
static ALLOC: Bounded<Within<3>> = Bounded::over(Within([
    Heap {
        from: &DRAWING,
        has: |at| DRAWING.addresses()[0].contains(&at),
    },
    Heap {
        from: &KEYS,
        has: |at| KEYS.addresses()[0].contains(&at),
    },
    Heap {
        from: &FONTS,
        has: |at| FONTS.addresses()[0].contains(&at),
    },
]));

/// What the thread that draws does.
fn drawing<T>(work: impl FnOnce() -> T) -> T {
    within(0, work)
}

/// What the thread that takes keys does.
fn keys<T>(work: impl FnOnce() -> T) -> T {
    within(1, work)
}

/// What the thread that fetches letters does.
fn fonts<T>(work: impl FnOnce() -> T) -> T {
    within(2, work)
}

const DM: u64 = 1;
/// What both halves may take beside the documents and what waits: their lists
/// and queues.
const OWN: usize = 64 * 1024;

/// The places for events of a surface, or of the window manager: 32 octets of
/// text each, a pointer event, and some numbers.
const QUEUE: usize = EVENTS * 96;

/// What the console's text takes at most beside its document, with the batch
/// that it sends.
const CONSOLE_TEXT: usize = 384 * 1024;

struct Server {
    desk: Desk<u8>,
    studio: Studio<Flat>,
    /// Nothing is shown, so nothing is drawn.
    pictures: Pictures,
    now: u64,
}

impl Server {
    fn talk(&mut self) {
        while let Some(m) = keys(|| self.desk.next_message()) {
            drawing(|| self.studio.take(m, &mut self.pictures));
        }
        while let Some(m) = drawing(|| self.studio.next_message()) {
            keys(|| self.desk.take(m));
        }
    }

    fn window(&mut self, client: u32) -> u64 {
        let size = Size {
            width: 1,
            height: 1,
        };
        let made = keys(|| self.desk.create(DM, client, Some(Kind::Window), size));
        self.talk();
        made.unwrap()
    }

    fn rest(&mut self) {
        drawing(|| {
            while self.studio.turn(&mut self.pictures) != Turn::Idle {
                self.studio.presented();
            }
        });
        self.talk();
    }

    /// Fills a document up to this price with one text.
    fn fill(&mut self, surface: u64, octets: usize) {
        let element = Element {
            what: What::Text((octets - EMPTY - ELEMENT) as u32),
            x: 0,
            y: 0,
            width: 0,
            height: 0,
            cost: 0,
        };
        let ops = batch(&[Op::Create(1, element)]);
        self.now += SECOND;
        let asked = keys(|| self.desk.change(self.now, surface, 1, &ops));
        assert_eq!(asked, Err(Refusal::Checking));
        self.talk();
        self.rest();
        assert_eq!(self.desk.change(self.now, surface, 1, &[]), Ok(()));
    }
}

/// Keys go to a pad and a window, more than wait, and nobody takes any memory
/// for that.
fn typing_takes_nothing() {
    let mut desk: Desk<u8> = Desk::new();
    let by = Owner {
        badge: DM,
        session: 1,
        grant: 0,
    };
    desk.open(by).unwrap();
    let size = Size {
        width: 1,
        height: 1,
    };
    let mut made = |client, kind| desk.create(DM, client, Some(kind), size).unwrap();
    let (pad, window) = (made(MANAGER, Kind::Pad), made(1, Kind::Window));
    let types = |desk: &mut Desk<u8>| {
        for n in 1..3 * EVENTS as u32 {
            for action in [Action::Down, Action::Repeat, Action::Up] {
                let text = if action == Action::Up { "" } else { "secret" };
                desk.key(&Key::new(n, action, Modifiers(0), text).unwrap());
            }
        }
    };
    let begin = live();
    reset_peak();
    // A list of reserved keys takes none either. So a right one is never
    // refused as a wrong one because the memory is short.
    let chord = |usage| Chord {
        modifiers: Beside(1),
        usage,
    };
    for count in [CHORDS, 1, CHORDS] {
        let all = (0..count as u32).map(|n| chord(1_000 + n));
        assert_eq!(desk.reserve(DM, all), Ok(()));
        let one_more = (0..=CHORDS as u32).map(chord);
        assert_eq!(desk.reserve(DM, one_more), Err(NotDone::BadChords));
    }
    assert_eq!((live(), peak()), (begin, begin));
    let press = Key::new(ATTENTION.usage, Action::Down, Modifiers(0), "").unwrap();
    desk.key(&press);
    types(&mut desk);
    desk.focus(DM, Some(pad)).unwrap();
    let show = std::iter::from_fn(|| desk.next_message())
        .filter_map(|m| match m {
            ToStudio::Show { epoch, .. } => Some(epoch),
            _ => None,
        })
        .last();
    let surface = pad;
    let epoch = show.unwrap();
    desk.take(ToDesk::PadShown { surface, epoch });
    assert_eq!(desk.mode(), Mode::Entry { pad });
    types(&mut desk);
    assert_eq!(desk.remains().len(), EVENTS);
    // That list took some.
    reset_peak();
    desk.focus(DM, Some(window)).unwrap();
    types(&mut desk);
    assert_eq!((live(), peak()), (begin, begin));
    assert!(desk.remains().iter().all(|(s, ..)| *s == window));
}

#[path = "../../../crates/svg/tests/common/letters.rs"]
#[allow(dead_code)]
mod letters;

/// Real documents.
struct Real {
    desk: Desk<u8>,
    studio: Studio<Svg<Text<'static>>>,
    pictures: Shown<Text<'static>>,
    now: u64,
}

impl Real {
    fn rest(&mut self) {
        loop {
            while let Some(m) = keys(|| self.desk.next_message()) {
                drawing(|| self.studio.take(m, &mut self.pictures));
            }
            let turn = drawing(|| {
                let turn = self.studio.turn(&mut self.pictures);
                self.studio.presented();
                turn
            });
            while let Some(m) = drawing(|| self.studio.next_message()) {
                keys(|| self.desk.take(m));
            }
            if turn == Turn::Idle {
                return;
            }
        }
    }

    fn change(&mut self, surface: u64, ops: &[Write<'_>]) -> Result<(), Refusal> {
        self.now += SECOND;
        let number = self.desk.describe(surface).unwrap().last_change + 1;
        let octets = batch::write(ops).unwrap();
        let sent = keys(|| self.desk.change(self.now, surface, number, &octets));
        assert_eq!(sent, Err(Refusal::Checking));
        self.rest();
        self.desk.change(self.now, surface, number, &[])
    }

    fn make(&mut self, client: u32, kind: Kind, width: u32, height: u32) -> u64 {
        let size = Size { width, height };
        let made = keys(|| self.desk.create(DM, client, Some(kind), size));
        self.rest();
        made.unwrap()
    }

    /// Texts until one more is refused, which must be for want of memory.
    fn fill(&mut self, surface: u64) {
        let words = "w".repeat(aspis_svg::limits::TEXT_OF_ONE);
        for element in 1.. {
            let ops = text(element, &words);
            match self.change(surface, &ops) {
                Ok(()) => {}
                Err(Refusal::Unchanged(Unchanged::Over { limit, .. })) => {
                    let memory = [Limit::ClientMemory, Limit::SharedMemory];
                    let own = Limit::Document(aspis_svg::Bound::Text);
                    assert!(memory.contains(&limit) || limit == own, "{limit:?}");
                    return;
                }
                other => panic!("{other:?}"),
            }
        }
    }
}

/// An operation of a real document.
type Write<'a> = aspis_svg::Op<'a>;

/// A text out of sight, which is little work.
fn text(element: u32, words: &str) -> [Write<'_>; 4] {
    let above = Attribute::Y(aspis_raster::Num::from_raw(-900 << 12));
    [
        Write::Create {
            element,
            kind: aspis_svg::Kind::Text,
        },
        Write::Text {
            element,
            text: words,
        },
        Write::Set {
            element,
            value: above,
        },
        Write::Insert {
            element,
            into: aspis_svg::ROOT,
            before: None,
        },
    ]
}

/// The first screen, of the firmware's size, and the largest that any driver has
/// (`aspis_virtio_gpu::modes::TABLE`): the root's, the pad's and the console's
/// pictures are as large as the screen.
const SCREENS: [Size; 2] = [
    Size {
        width: 1024,
        height: 768,
    },
    Size {
        width: 1920,
        height: 1200,
    },
];

/// Text with a font, whose outlines and pictures take all that they may.
fn full_letters(console: Console<'static>) -> Text<'static> {
    let file = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../assets/fonts/NotoSansMono-Regular.ttf"
    );
    let file = std::fs::read(file).unwrap();
    let name = |text| Name::new(text).unwrap();
    let mut files = Catalog::new(name("Noto Sans Mono"), name("Noto Sans"), vec![]);
    let checked = Checked::new(&file).unwrap();
    let serial = files.add(&file[..], checked, true).unwrap();
    let mut text = drawing(|| Text::new(console));
    assert!(drawing(|| text.set_fonts(files.fonts())));
    let about = files.fonts().list[0].about;
    let mut octets = 0;
    let answers = |text: &mut Text<'_>, mut octets: Option<Box<[u8]>>, ascii| {
        while let Some(wish) = drawing(|| text.wish()) {
            assert_eq!(wish.font, serial);
            let is = match ascii {
                true => fonts(|| files.block(serial, wish.block)),
                false => octets.take(),
            };
            let opened = is.map(|is| fonts(|| Opened::new(is, &about)));
            assert!(drawing(|| text.answer_opened(wish, opened)));
        }
    };

    // Pictures of many sizes, past what is kept.
    let (mut raster, mut path) = drawing(|| (Raster::new().unwrap(), Path::new()));
    for pixels in (20..=64).rev() {
        let ask = Ask::generic(Generic::Mono, Num::whole(pixels).unwrap(), 400);
        let face = drawing(|| text.face(&ask));
        for letter in ' '..='~' {
            if text.letter(face, letter).waits {
                answers(&mut text, None, true);
            }
            let mut pen = Pen::new(&mut raster, &mut path);
            drawing(|| text.glyph(face, letter, &mut pen));
        }
    }
    drawing(|| drop((raster, path)));

    // And blocks as large as a letter may be.
    let place = |x, y| Place { x, y };
    let long: Vec<Piece> = (0..4_000)
        .map(|i| match i {
            0 => Piece::Move(place(0, 0)),
            _ => Piece::Line(place(i % 7 * 50, i % 11 * 40)),
        })
        .collect();
    let ask = Ask::generic(Generic::Mono, Num::whole(15).unwrap(), 400);
    let face = drawing(|| text.face(&ask));
    for block in (0x4e00 / BLOCK).. {
        if text.is_full() {
            break;
        }
        let large = fonts(|| {
            let mut writer = Writer::default();
            for i in 0..BLOCK {
                writer.letter(600, if i == 0 { &long[..] } else { &[] });
            }
            writer.done().unwrap()
        });
        octets += large.len();
        let letter = char::from_u32(block * BLOCK).unwrap();
        drawing(|| text.letter(face, letter));
        answers(&mut text, Some(large), false);
    }
    let (outlines, pictures) = text.octets();
    println!("{octets} octets of long letters; outlines {outlines}, pictures {pictures}");
    assert!(outlines > aspis_text::limits::OUTLINES * 9 / 10);
    assert!(pictures > aspis_text::limits::PICTURES / 2);
    text
}

/// Every surface that there may be, with as many pixels as there may be, and
/// documents that fill the memory.
fn real_documents_and_pictures(screen: Size) {
    let screen_pixels = screen.width * screen.height;
    let console = letters::console();
    let begin = live();
    let text = full_letters(console);
    let tools = drawing(|| Tools::new(text).unwrap());
    let of_tools = live() - begin;
    let mut s = Real {
        desk: keys(Desk::new),
        studio: drawing(Studio::new),
        pictures: drawing(|| Shown::new(tools, Format::Bgrx8888)),
        now: 0,
    };
    // With the places for all surfaces.
    let empty = live() - begin;
    s.desk.set_screen(screen);
    let by = Owner {
        badge: DM,
        session: 1,
        grant: 0,
    };
    s.desk.open(by).unwrap();
    let root = s.make(MANAGER, Kind::Root, screen.width, screen.height);
    let pad = s.make(MANAGER, Kind::Pad, screen.width, screen.height);
    let console = keys(|| s.desk.make_console(screen)).unwrap();
    s.rest();
    // 29 windows with all the pixels.
    let windows = MADE as u32 - 2;
    let pixels = PIXELS / windows;
    let mut all = vec![root, pad, console];
    for client in 0..windows {
        all.push(s.make(1 + client / 2, Kind::Window, 1024, pixels / 1024));
    }
    let two = s.desk.create(DM, 1, Some(Kind::Window), screen);
    assert_eq!(
        two,
        Err(NotDone::OverLimit(TooMany::Pixels { most: PIXELS }))
    );
    let of_pictures = s.pictures.octets();
    let most_pictures = 4 * 2 * (PIXELS + 3 * screen_pixels) as usize;
    assert!(of_pictures <= most_pictures);
    assert!(of_pictures >= most_pictures * 95 / 100, "{of_pictures}");
    for surface in &all {
        s.fill(*surface);
    }
    let documents = s.studio.octets();
    // The window manager has only two, and neither may hold half of its part.
    assert!(
        documents <= MEMORY + CONSOLE_MEMORY && documents > MEMORY * 6 / 10,
        "{documents}"
    );
    let full = live() - begin;
    let bound = documents + of_pictures + of_tools + QUEUE * (MADE + 2) + OWN;
    assert!(full <= bound, "{full} of {bound}");

    // A batch that has a way back for much of a client's memory.
    let window = all[3];
    reset_peak();
    let count = s.studio.document(window).unwrap().document().elements() as u32;
    let ops: Vec<_> = (1..=count)
        .map(|element| Write::Text { element, text: "" })
        .collect();
    s.change(window, &ops).unwrap();
    let more = peak() - begin - full;
    assert!(more <= WAY_BACK + WAITING + OWN, "{more}");

    // The largest new size: both of a window's pictures are there twice at
    // most.
    let small = Size {
        width: 1,
        height: 1,
    };
    for surface in &all[3..] {
        keys(|| s.desk.resize(DM, *surface, small)).unwrap();
    }
    s.rest();
    reset_peak();
    let large = Size {
        width: 4096,
        height: 1_500,
    };
    keys(|| s.desk.resize(DM, window, large)).unwrap();
    s.rest();
    assert!(peak() - begin <= bound, "{} of {bound}", peak() - begin);

    keys(|| {
        s.desk.settle(|_| false, |_| true);
        while s.desk.next_ended().is_some() {}
    });
    s.rest();
    // The console and its pictures stay.
    let left = s.studio.octets();
    assert_eq!(left, s.studio.document(console).unwrap().octets());
    let screens = 4 * 2 * 2 * screen_pixels as usize;
    assert_eq!(s.pictures.octets(), screens);
    let after = live() - begin;
    assert!(
        after <= left + screens + empty + 2 * QUEUE,
        "{after} and {empty}"
    );
    println!(
        "tools {of_tools}, empty {empty}, pictures {of_pictures}, documents {documents}, full {full}, \
         for a batch {more} more"
    );
}

#[test]
fn every_limit_at_once() {
    assert!(DRAWING.claim(0) && KEYS.claim(0) && FONTS.claim(0));
    keys(typing_takes_nothing);
    one_kind_of_documents();
    for screen in SCREENS {
        real_documents_and_pictures(screen);
    }
    for screen in SCREENS {
        keys(|| the_consoles_text(screen));
    }
    let mib = |octets: usize| octets as f64 / f64::from(1 << 20);
    println!(
        "the most of the drawing thread's {:.1} MiB: {:.1}, of the keys' {:.1}: {:.1}, \
         and of the fonts' {:.1}: {:.1}",
        mib(DRAWING_HEAP),
        mib(DRAWING.most(0)),
        mib(KEYS_HEAP),
        mib(KEYS.most(0)),
        mib(FONTS_HEAP),
        mib(FONTS.most(0))
    );
}

/// A screen full of letters of four octets, all of which another
/// record changes. This is on the thread that takes keys, beside its queues.
fn the_consoles_text(screen: Size) {
    let mut desk: Desk<u8> = Desk::new();
    desk.set_screen(screen);
    let surface = desk.make_console(screen).unwrap();
    while desk.next_message().is_some() {}
    let begin = live();
    reset_peak();
    let cell = Cell {
        width: 8,
        height: 16,
        baseline: 12,
    };
    let mut text = ConsoleText::new(surface, cell, Level::Info);
    let lines = ["\u{1f600}".repeat(250), "\u{1f601}".repeat(250)];
    // The first hundred records are the first letter's, and then the other's.
    let next = |to: u64| {
        let lines = &lines;
        move |p: u64| {
            (p < to).then(|| Item {
                level: Level::Notice,
                tag: "kernel",
                text: lines[usize::from(p >= 100)].as_str(),
                position: p + 1,
                lost: false,
            })
        }
    };
    text.begin(screen, &OnScreen::default(), next(0));
    let mut now = 0;
    for to in [100, 200] {
        for _ in 0..10 {
            now += SECOND;
            text.turn(now, &mut desk, next(to));
            while let Some(m) = desk.next_message() {
                if let ToStudio::Change {
                    surface, number, ..
                } = m
                {
                    let answer = Ok(());
                    desk.take(ToDesk::Changed {
                        surface,
                        number,
                        answer,
                    });
                }
            }
        }
    }
    let (keeps, most) = (live() - begin, peak() - begin);
    println!("the console's text: {keeps}, at most {most}");
    assert!(keeps <= CONSOLE_TEXT / 2 && most <= CONSOLE_TEXT, "{most}");
}

/// The tests' small documents, which take the memory to the octet.
fn one_kind_of_documents() {
    let begin = live();
    let mut s = Server {
        desk: keys(Desk::new),
        studio: drawing(Studio::new),
        pictures: Pictures::default(),
        now: 0,
    };
    let empty = live() - begin;
    s.desk
        .open(Owner {
            badge: DM,
            session: 1,
            grant: 0,
        })
        .unwrap();
    let largest = EMPTY + ELEMENT + TEXT;
    let mut all = vec![];
    // The window manager's part, then what is shared, by clients with two
    // surfaces each, and what is set aside at every other surface.
    let mut left = MANAGER_MEMORY;
    while left > 0 {
        let one = left.min(largest);
        left -= one;
        all.push((MANAGER, one));
    }
    let mut left = SHARED_MEMORY;
    for i in 0.. {
        let one = left.min(CLIENT_MEMORY / 2 - SET_ASIDE);
        left -= one;
        all.push((1 + i / 2, one + SET_ASIDE));
        if all.len() == MADE {
            break;
        }
    }
    let documents: usize = all.iter().map(|(_, n)| n).sum();
    let surfaces: Vec<_> = all
        .into_iter()
        .map(|(client, octets)| {
            let surface = s.window(client);
            s.fill(surface, octets);
            surface
        })
        .collect();
    let screen = Size {
        width: 1024,
        height: 768,
    };
    let console = keys(|| s.desk.make_console(screen)).unwrap();
    s.talk();
    s.fill(console, CONSOLE_MEMORY);
    let documents = documents + CONSOLE_MEMORY;
    assert_eq!(s.studio.octets(), documents);
    assert!(documents <= MEMORY + CONSOLE_MEMORY);
    let full = live() - begin;

    // The longest of each waits at every surface. No batch is checked before
    // all are there.
    let long = vec![0xff; BATCH];
    let words = "x".repeat(MEASURED);
    let others = live() - begin - full;
    reset_peak();
    s.now += SECOND;
    for surface in &surfaces {
        let changed = keys(|| s.desk.change(s.now, *surface, 2, &long));
        assert_eq!(changed, Err(Refusal::Checking));
        let font = Font::INITIAL;
        let measured = keys(|| s.desk.measure(s.now, *surface, 1, font, &words, None));
        assert_eq!(measured, Err(Refusal::Checking));
        s.talk();
    }
    let waiting = live() - begin - others;
    s.rest();
    let most = peak() - begin - others;
    for surface in &surfaces {
        let refused = s.desk.change(s.now, *surface, 2, &[]);
        assert!(matches!(
            refused,
            Err(Refusal::Unchanged(Unchanged::Bad { .. }))
        ));
    }
    let bound = documents + WAITING + MADE * (MEASURED + QUEUE) + 2 * QUEUE + OWN;
    assert!(empty <= QUEUE + OWN && most <= bound, "{most} of {bound}");

    // All of it comes back but the console's.
    keys(|| {
        s.desk.settle(|_| false, |_| true);
        while s.desk.next_ended().is_some() {}
    });
    s.talk();
    assert_eq!(s.studio.octets(), CONSOLE_MEMORY);
    drop(surfaces);
    // The map of the tests' pictures keeps a place for the next.
    s.pictures = Pictures::default();
    let after = live() - begin - others;
    // Not before the last count: the test runner keeps what is printed.
    println!(
        "empty {empty}, documents {documents} of {MEMORY} and {CONSOLE_MEMORY}, full {full}, \
         with all that waits {waiting}, most {most}"
    );
    // The console stays as long as the server does.
    let left = empty + CONSOLE_MEMORY + QUEUE;
    assert!(after <= left, "{after} of {left}");
}
