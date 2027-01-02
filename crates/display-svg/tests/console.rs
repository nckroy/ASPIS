// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The console's surface on the screen is the kernel's own picture from its
//! first text row down, pixel for pixel, and goes on as the kernel would have.

mod kernel;
mod stage;

use aspis_display_svg::{
    Cell, ConsoleText, Document, Kind, MANAGER, Mode, Next, Pictures, Refusal, Size, Svg,
    cell_height,
    limits::{CONSOLE_MEMORY, CONSOLE_RECORDS, SECOND},
    shares::{DRAWING, FONTS, KEYS, PERIOD_US, Share, WAKER, WHOLE_US},
};
use aspis_raster::{Format, PixelRect};
use aspis_svg::{Tools, limits};
use kernel::{Kernel, Ring};
use klog::Level;
use stage::{DM, Letters, Random, Stage, letters, real, shows};

const LEVELS: [Level; 6] = [
    Level::Debug,
    Level::Info,
    Level::Notice,
    Level::Warning,
    Level::Error,
    Level::Panic,
];

/// Both halves with an open screen and a console, and the ring and the kernel's
/// console beside them.
struct World {
    s: Stage<Svg<Letters>>,
    ring: Ring,
    kernel: Kernel,
    text: ConsoleText,
    console: u64,
    root: u64,
    level: Level,
}

/// The kernel's letters of this height.
fn atlas(height: u32) -> glyph_atlas::Atlas<'static> {
    let all = letters::atlases();
    all.into_iter().find(|(h, _)| *h == height).unwrap().1
}

impl World {
    /// `fill` writes what the kernel draws before it hands over, and `after`
    /// what comes before Display SVG reads the ring.
    fn new(
        height: u32,
        screen: Size,
        top: u32,
        level: Level,
        fill: impl FnOnce(&mut Ring, &mut Kernel),
        after: impl FnOnce(&mut Ring),
    ) -> Self {
        let mut ring = Ring::default();
        let mut kernel = Kernel::new(atlas(height), screen.width, screen.height, top, level);
        fill(&mut ring, &mut kernel);
        let claimed = kernel.on_screen(&ring);
        after(&mut ring);

        let tools = Tools::new(real()).unwrap();
        let mut s = Stage::new(Pictures::new(tools, Format::Bgrx8888), screen);
        s.open();
        let cell = Cell::of(&real(), height);
        assert_eq!((cell.width, cell.height), kernel.cell());
        let size = cell.below(screen, claimed.first_row);
        let console = s.desk.make_console(size).unwrap();
        let mut text = ConsoleText::new(console, cell, level);
        text.begin(size, &claimed, |p| ring.next(p));
        let root = s.make(MANAGER, Kind::Root, screen).unwrap();
        let (y, right) = (kernel.top() as i32, screen.width as i32);
        let at = PixelRect::new(0, y, right, screen.height as i32);
        s.change(root, &shows(1, console, at)).unwrap();
        Self {
            s,
            ring,
            kernel,
            text,
            console,
            root,
            level,
        }
    }

    fn turn(&mut self) -> Next {
        let ring = &self.ring;
        let number = |s: &Stage<_>| s.desk.describe(self.console).unwrap().last_change;
        let was = number(&self.s);
        self.s.now += SECOND;
        let next = self
            .text
            .turn(self.s.now, &mut self.s.desk, |p| ring.next(p));
        assert!(number(&self.s) <= was + 1, "one batch in a turn");
        next
    }

    /// Until all that the ring has is on the screen.
    fn rest(&mut self) {
        for _ in 0..1_000 {
            let next = self.turn();
            let numbers = self.s.desk.describe(self.console).unwrap();
            let waits = self
                .s
                .desk
                .change(self.s.now, self.console, numbers.last_change, &[]);
            self.s.rest();
            if next == Next::Woken && waits != Err(Refusal::Checking) {
                assert_eq!((waits, self.text.refused()), (Ok(()), 0));
                let d = self.s.desk.describe(self.console).unwrap();
                assert_eq!(d.shown, d.last_change);
                return;
            }
        }
        panic!("it never comes to rest");
    }

    /// The screen from the first text row on is this console's.
    fn is(&self, want: &Kernel, whom: &str) {
        for y in want.top()..want.height {
            let row = self.s.easel.front(y as i32, 0, want.width as i32);
            for (x, (is, want)) in (0..).zip(row.chunks(4).zip(want.row(y))) {
                let is = [is[2], is[1], is[0]];
                assert_eq!(is, *want, "{whom}: {x}, {y}");
            }
        }
    }

    /// What a console shows that has only what the ring still has.
    fn anew(&self, screen: Size, top: u32) -> Kernel {
        let (_, height) = self.kernel.cell();
        let mut new = Kernel::new(atlas(height), screen.width, screen.height, top, self.level);
        for r in &self.ring.all[self.ring.dropped..] {
            new.record(r);
        }
        new
    }

    /// The kernel would have drawn this record as well.
    fn push(&mut self, level: Level, tag: &str, text: &str) {
        let record = self.ring.push(level, tag, text);
        self.kernel.record(record);
    }
}

/// All of ASCII, signs that only the fallback fonts have, some that nobody has,
/// ends of lines within a record, and one longer than any row.
fn texts() -> Vec<String> {
    let mut all: Vec<String> = [
        "[    0.000000] ASPIS on a machine",
        "\u{250c}\u{2500}\u{2510} \u{263a} \u{221e} \u{e9}\u{fc}\u{df} \u{3b1}\u{3c9}",
        "   three spaces   and more   ",
        "nobody has \u{1f600} or \u{4e2d}, \u{202e}nobody turns around",
        "",
        "two lines\nof one record\n",
        "over\rO, a tab\there, \u{7}, \u{1b}[1m, \u{85} and \u{ad}",
    ]
    .map(String::from)
    .to_vec();
    all.extend((32u8..127).collect::<Vec<_>>().chunks(32).map(|c| {
        let letters = c.iter().copied().map(char::from);
        letters.collect::<String>()
    }));
    all.push("0123456789".repeat(40));
    all
}

fn fill(ring: &mut Ring, kernel: &mut Kernel, records: usize) {
    for (i, text) in texts().iter().cycle().take(records).enumerate() {
        let tag = if i % 5 == 3 { "user:2a" } else { "kernel" };
        let record = ring.push(LEVELS[i % 6], tag, text);
        kernel.record(record);
    }
}

#[test]
fn the_console_goes_on_where_the_kernel_stopped() {
    let sizes = [(16, 800, 607), (24, 1280, 800), (32, 2560, 1440)];
    for (height, width, screen_height) in sizes {
        let screen = Size {
            width,
            height: screen_height,
        };
        // Half a screen, and more than one, whose first record began above it.
        for (records, level) in [(9, Level::Debug), (90, Level::Info)] {
            let whom = format!("{height} pixels, {records} records");
            let mut w = World::new(
                height,
                screen,
                7,
                level,
                |ring, kernel| fill(ring, kernel, records),
                |_| {},
            );
            w.rest();
            w.is(&w.kernel, &whom);
            assert_eq!(w.s.desk.describe(w.console).unwrap().last_change, 1);
            // And what follows, a few at a time.
            for (i, text) in texts().iter().enumerate() {
                w.push(LEVELS[i % 6], "kernel", text);
                w.push(Level::Panic, "user:7", "not the kernel's");
                if i % 4 == 3 {
                    w.rest();
                    w.is(&w.kernel, &format!("{whom}, then {i}"));
                }
            }
            w.rest();
            w.is(&w.kernel, &whom);
        }
    }
}

const SCREEN: Size = Size {
    width: 1024,
    height: 768,
};

/// The servers' records that came between the kernel's last one and the first
/// reading may have pushed the first ones out.
#[test]
fn a_lost_beginning_is_left_out() {
    for dropped in [0, 1, 40, 75, 90] {
        let mut w = World::new(
            16,
            SCREEN,
            2,
            Level::Info,
            |ring, kernel| fill(ring, kernel, 80),
            |ring| {
                for _ in 0..20 {
                    ring.push(Level::Error, "user:1", "a server's");
                }
                ring.dropped = dropped;
            },
        );
        w.rest();
        // What had scrolled away is no loss.
        let first = w.kernel.on_screen(&w.ring).position;
        let lost = w.ring.next(first).is_none_or(|i| i.lost);
        assert_eq!(lost, dropped >= 40, "{dropped}");
        let want = w.anew(SCREEN, 2);
        w.is(if lost { &want } else { &w.kernel }, "after a loss");
    }
}

/// The text is laid out anew for each size, from what the ring still has, and
/// nobody sees how.
#[test]
fn a_new_size_reads_the_ring_again() {
    let mut w = World::new(
        16,
        SCREEN,
        2,
        Level::Info,
        |ring, kernel| fill(ring, kernel, 500),
        |ring| ring.dropped = 100,
    );
    w.rest();
    let mut elements = 0;
    for (width, height) in [(500, 300), (1024, 768), (333, 77), (5, 5), (640, 401)] {
        let size = Size { width, height };
        w.s.desk.resize(DM, w.console, size).unwrap();
        let was = w.s.desk.describe(w.console).unwrap().last_change;
        let turns = w.ring.all.len().div_ceil(CONSOLE_RECORDS);
        for _ in 0..(400 / CONSOLE_RECORDS) {
            assert_ne!(w.turn(), Next::Woken);
            let d = w.s.desk.describe(w.console).unwrap();
            assert_eq!(d.last_change, was, "of {turns} turns");
        }
        w.rest();
        let place = shows(
            1,
            w.console,
            PixelRect::new(0, 0, width as i32, height as i32),
        );
        let ops = [&[aspis_svg::Op::Remove { element: 1 }], &place[..]].concat();
        w.s.change(w.root, &ops).unwrap();
        w.s.rest();
        if width >= 16 && height >= 16 {
            let want = w.anew(size, 0);
            w.is(&want, &format!("{width} by {height}"));
        }
        let octets = w.s.studio.document(w.console).unwrap().octets();
        assert_ne!(octets, elements, "rows come and go");
        elements = octets;
    }
}

/// However many come, there is one batch at a time, and what lies in between
/// was never drawn.
#[test]
fn a_flood_of_records_is_one_batch() {
    let mut w = World::new(16, SCREEN, 0, Level::Info, |_, _| {}, |_| {});
    w.rest();
    let was = w.s.desk.describe(w.console).unwrap().last_change;
    let count = 10 * CONSOLE_RECORDS;
    for i in 0..count {
        w.push(Level::Notice, "kernel", &format!("{i} of a flood"));
    }
    let mut turns = 0;
    while w.turn() != Next::Woken {
        turns += 1;
    }
    assert_eq!(turns, 10);
    // The first went off after the first turn, and the rest waits for its
    // answer.
    w.rest();
    let now = w.s.desk.describe(w.console).unwrap().last_change;
    assert_eq!(now, was + 2);
    w.is(&w.kernel, "after a flood");
}

/// The attention key hides it with the clients', and only the window manager's
/// parts are seen.
#[test]
fn the_console_is_hidden_with_the_clients() {
    let mut w = World::new(16, SCREEN, 0, Level::Info, |_, _| {}, |_| {});
    w.push(Level::Error, "kernel", "a secret of the kernel's");
    w.rest();
    w.is(&w.kernel, "before");
    w.s.press();
    w.s.rest();
    assert_eq!(w.s.desk.mode(), Mode::Pressed);
    let ground = w.s.easel.front(0, 0, 1).to_vec();
    for y in 0..768 {
        let row = w.s.easel.front(y, 0, 1024);
        assert!(row.chunks(4).all(|p| p == ground), "{y}");
    }
    assert_ne!(ground[..3], [0x1f, 0x18, 0x14]);
}

/// On a screen of 1024 by 768, all of it at once stays below the memory and the
/// budget of a round, so the log is never slower than a frame.
#[test]
fn a_full_screen_fits_a_round() {
    let mut w = World::new(16, SCREEN, 0, Level::Debug, |_, _| {}, |_| {});
    for i in 0..60 {
        let letter = ['\u{1f600}', '\u{263a}', 'M'][i % 3];
        w.push(Level::Notice, "kernel", &letter.to_string().repeat(200));
    }
    w.rest();
    w.is(&w.kernel, "full");
    let octets = w.s.studio.document(w.console).unwrap().octets();
    let shown = |w: &World| w.s.desk.describe(w.console).unwrap().shown;
    let (was, before) = (w.s.studio.work(), shown(&w));
    for i in 0..48 {
        w.push(Level::Notice, "kernel", &i.to_string().repeat(100));
    }
    w.rest();
    assert_eq!(shown(&w), before + 1);
    let work = w.s.studio.work() - was;
    println!("a full console of 1024 by 768: {octets} octets, {work} units with a frame");
    assert!(octets <= CONSOLE_MEMORY / 2);
    assert_eq!(w.s.desk.describe(w.console).unwrap().overruns, 0);
}

/// On screens far larger than today's a full console is more than a document may
/// be. Then the oldest rows are empty, and the newest are seen all the same,
/// whatever comes and goes, and whatever size it gets.
#[test]
fn the_newest_rows_are_seen_on_the_largest_screens() {
    let size = |width, height| Size { width, height };
    for (height, width, screen_height, cut) in [
        (16, 1920, 1080, false),
        (16, 3840, 2160, true),
        (24, 3840, 2160, true),
        (32, 3840, 2160, true),
        (16, 4096, 4096, true),
    ] {
        let screen = size(width, screen_height);
        let whom = format!("{width} by {screen_height} at {height}");
        let mut w = World::new(height, screen, 0, Level::Debug, |_, _| {}, |_| {});
        let work = |w: &World| {
            let document = w.s.studio.document(w.console).unwrap().document();
            assert!(
                document.work() <= limits::WORK,
                "{whom}: {}",
                document.work()
            );
            document.work()
        };
        // How many of the last rows are the kernel's.
        let right = |w: &World| {
            let (_, cell) = w.kernel.cell();
            let rows = screen.height / cell;
            let is = |row: u32| {
                (row * cell..(row + 1) * cell).all(|y| {
                    let is = w.s.easel.front(y as i32, 0, width as i32);
                    let mut pixels = is.chunks(4).zip(w.kernel.row(y));
                    pixels.all(|(is, want)| [is[2], is[1], is[0]] == *want)
                })
            };
            (
                rows,
                (0..rows).rev().take_while(|row| is(*row)).count() as u32,
            )
        };
        let columns = width / w.kernel.cell().0;
        // Letters of one octet and of four.
        for letter in ["M", "\u{1f600}"] {
            for i in 0..300 {
                w.push(LEVELS[i % 6], "kernel", &letter.repeat(columns as usize));
                if i % 50 == 0 {
                    w.rest();
                }
            }
            w.rest();
            let (rows, seen) = right(&w);
            println!("{whom}: {seen} of {rows} rows, {} units", work(&w));
            assert_eq!(seen < rows, cut, "{whom}: {seen} of {rows}");
            // It leaves no more of them empty than it has to.
            assert!(!cut || work(&w) > limits::WORK * 9 / 10, "{}", work(&w));
        }
        // As the full ones go up, short ones come, and in the end all fit.
        for i in 0..300 {
            w.push(LEVELS[i % 6], "kernel", &format!("{i}, a short one"));
            if i % 20 == 0 {
                w.rest();
                work(&w);
                assert!(right(&w).1 > 9, "{whom}: {i}");
            }
        }
        w.rest();
        w.is(&w.kernel, &whom);
        // From a ground that costs little to one that costs much, with full rows.
        for i in 0..300 {
            w.push(
                LEVELS[i % 6],
                "kernel",
                &"\u{1f600}".repeat(columns as usize),
            );
        }
        for smaller in [
            size(width, screen_height / 2),
            size(width / 2, screen_height),
            screen,
        ] {
            w.s.desk.resize(DM, w.console, smaller).unwrap();
            w.rest();
            work(&w);
        }
        assert!(right(&w).1 > 9, "{whom}");
    }
}

fn runs() -> u64 {
    let scale = std::env::var("KSCHED_RUNS_SCALE").ok();
    let scale: u64 = scale.map_or(1, |s| s.parse().expect("a number"));
    60 * scale
}

/// Records of any kind at any moment, and new sizes among them. The model is
/// the kernel's console with all the records since the last size.
#[test]
fn seeded_logs_look_as_the_kernels() {
    let letters: Vec<char> = "ab  \u{e9}\u{263a}\u{4e2d}\n\r\t\u{7}".chars().collect();
    for seed in 0..runs() {
        let mut r = Random(seed);
        let text = |r: &mut Random| -> String {
            let most = *[0, 5, 40, 120].get(r.below(4) as usize).unwrap();
            let count = r.within(0, most);
            (0..count).filter_map(|_| r.of(&letters)).collect()
        };
        let screen = Size {
            width: r.within(16, 200) as u32,
            height: r.within(40, 150) as u32,
        };
        let top = r.within(0, 1) as u32;
        let level = r.of(&LEVELS[..4]).unwrap();
        let mut early = vec![];
        for _ in 0..r.below(12) {
            let tag = r.of(&["user:1", "kernel", "kernel"]).unwrap();
            early.push((r.of(&LEVELS).unwrap(), tag, text(&mut r)));
        }
        let mut w = World::new(
            16,
            screen,
            top,
            level,
            |ring, kernel| {
                for (level, tag, text) in &early {
                    kernel.record(ring.push(*level, tag, text));
                }
            },
            |_| {},
        );
        for step in 0..30 {
            match r.below(10) {
                0..5 => {
                    let tag = r.of(&["user:1", "kernel", "kernel"]).unwrap();
                    let level = r.of(&LEVELS).unwrap();
                    let words = text(&mut r);
                    w.push(level, tag, &words);
                }
                5 | 6 => _ = w.turn(),
                7 => {
                    for _ in 0..r.below(20) {
                        w.s.turn();
                    }
                }
                8 if top == 0 && r.one_in(4) => {
                    let size = Size {
                        width: r.within(16, screen.width as i32) as u32,
                        height: r.within(16, screen.height as i32) as u32,
                    };
                    w.s.desk.resize(DM, w.console, size).unwrap();
                    let (right, bottom) = (size.width as i32, size.height as i32);
                    let place = shows(1, w.console, PixelRect::new(0, 0, right, bottom));
                    let ops = [&[aspis_svg::Op::Remove { element: 1 }], &place[..]].concat();
                    w.s.change(w.root, &ops).unwrap();
                    w.kernel = w.anew(size, 0);
                }
                _ => {
                    w.rest();
                    w.is(&w.kernel, &format!("seed {seed}, step {step}"));
                }
            }
        }
        w.rest();
        w.is(&w.kernel, &format!("seed {seed}, at its end"));
    }
}

/// A run of the server that isn't the first takes the cells that the kernel
/// would have taken.
#[test]
fn the_cells_are_as_high_as_the_kernels() {
    let widths = [0, 1_024, 1_279, 1_280, 2_559, 2_560, 4_096];
    let high = widths.map(cell_height);
    assert_eq!(high, [16, 16, 16, 24, 24, 32, 32]);
    let kernel = include_str!("../../../kernel/src/console.rs");
    for line in ["0..1280 => 16,", "1280..2560 => 24,", "_ => 32,"] {
        assert!(kernel.contains(line), "{line}");
    }
}

/// The threads' shares are the entry's, and a key comes before a document.
#[test]
fn the_shares_are_the_entrys() {
    let part = |s: Share| f64::from(s.budget_us) / f64::from(s.period_us);
    let whole = f64::from(WHOLE_US) / f64::from(PERIOD_US);
    // Letters come beside the rest, which has less than half of the core.
    let rest = part(KEYS) + part(DRAWING) + part(WAKER);
    let sum = rest + part(FONTS);
    assert!((whole - sum).abs() < 1e-9 && rest < 0.5, "{whole}");
    assert!(part(FONTS) <= 0.05);
    const { assert!(KEYS.priority > DRAWING.priority && WAKER.priority >= KEYS.priority) };
    const { assert!(FONTS.priority < DRAWING.priority) };
}
