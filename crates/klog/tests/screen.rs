// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The console's layout against a model (C24; ADR 0080, rule 7).
//!
//! The model keeps every line of text the console ever drew, broken where
//! the console's width breaks it, and never scrolls: the screen is its last
//! lines. A run writes random records to a small ring, the kernel's and
//! servers', draws the kernel's at or above a level through
//! [`klog::screen::Screen`], and checks that
//!
//! - the characters drawn, with the scrolls they ask for, give the model's
//!   screen;
//! - the claim's answer ([`Screen::on_screen`]) names the record and the
//!   line on the first text row;
//! - [`replay`] lays out the same screen from the ring, with the records
//!   written after the claim below it, or, when the ring has dropped the
//!   first record, the text from the oldest left on.
//!
//! 2,000 seeds per change; `KSCHED_RUNS_SCALE` times as many nightly, as for
//! the other seeded host tests.

use klog::screen::{Item, Layout, MAX_RECORDS, OnScreen, Put, RowStart, Screen, replay};
use klog::{Level, Ring, user_tag};

/// 64 KiB of storage: rings of 4 to 64 KiB.
type TestRing = Ring<8192>;

/// The number of seeded runs: 2,000 per change, times `KSCHED_RUNS_SCALE`
/// if it is set, as the nightly workflow sets it for every seeded host
/// test.
fn runs() -> u64 {
    let scale = std::env::var("KSCHED_RUNS_SCALE")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(1)
        .max(1);
    2_000u64.saturating_mul(scale)
}

/// SplitMix64.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

/// Prints the seed of a run that panics.
struct Seed(u64);

impl Drop for Seed {
    fn drop(&mut self) {
        if std::thread::panicking() {
            eprintln!("klog screen: seed {:#x} failed", self.0);
        }
    }
}

/// The characters on a screen, as the pixels would show them.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Grid {
    top: usize,
    cells: Vec<Vec<char>>,
}

const EMPTY: char = '\u{0}';

impl Grid {
    fn new(columns: u32, rows: u32, top: u32) -> Self {
        Grid {
            top: top as usize,
            cells: vec![vec![EMPTY; columns as usize]; rows as usize],
        }
    }

    /// Does what the console's drawing does with one character.
    fn draw(&mut self, put: Put, c: char) {
        if put.scroll {
            let row = self.cells.remove(self.top);
            self.cells.push(vec![EMPTY; row.len()]);
        }
        if let Some((column, row)) = put.at {
            assert!(row as usize >= self.top, "text over the title");
            self.cells[row as usize][column as usize] = c;
        }
    }
}

/// A line of the text drawn: the record it is of, by its index among the
/// records drawn, its number in that record, and its characters.
#[derive(Clone, Debug)]
struct Line {
    record: usize,
    line: u32,
    text: Vec<char>,
}

/// Every line drawn, and where each record drawn lies in the ring.
struct Model {
    columns: usize,
    text_rows: usize,
    top: u32,
    lines: Vec<Line>,
    positions: Vec<u64>,
}

impl Model {
    fn new(columns: u32, rows: u32, top: u32) -> Self {
        Model {
            columns: columns as usize,
            text_rows: (rows - top) as usize,
            top,
            lines: Vec::new(),
            positions: Vec::new(),
        }
    }

    fn record(&mut self, at: u64, text: &str) {
        let record = self.positions.len();
        self.positions.push(at);
        for (n, line) in self.broken(text).into_iter().enumerate() {
            self.lines.push(Line {
                record,
                line: n as u32,
                text: line,
            });
        }
    }

    /// The text broken into lines. A carriage return goes back to the start
    /// of the line on the screen, over what is there.
    fn broken(&self, text: &str) -> Vec<Vec<char>> {
        let mut out = Vec::new();
        for part in text.split('\n') {
            let mut line: Vec<char> = Vec::new();
            for (i, over) in part.split('\r').enumerate() {
                let mut at = 0;
                if i > 0 && over.is_empty() {
                    continue;
                }
                for c in over.chars() {
                    if at == self.columns {
                        out.push(std::mem::take(&mut line));
                        at = 0;
                    }
                    match line.get_mut(at) {
                        Some(old) => *old = c,
                        None => line.push(c),
                    }
                    at += 1;
                }
            }
            out.push(line);
        }
        out
    }

    /// The number of the line at the top of the screen. The cursor's empty
    /// line is one more than there are.
    fn first_shown(&self) -> usize {
        (self.lines.len() + 1).saturating_sub(self.text_rows)
    }

    /// The screen, of the lines from `from` on alone.
    fn grid(&self, from: usize) -> Grid {
        let rows = self.top as usize + self.text_rows;
        let mut g = Grid::new(self.columns as u32, rows as u32, self.top);
        let from = from.max(self.first_shown());
        for (i, line) in self.lines.iter().skip(from).enumerate() {
            g.cells[self.top as usize + i][..line.text.len()].copy_from_slice(&line.text);
        }
        g
    }

    /// The claim's answer now, with the ring's head at `head`: a record's
    /// last line end leaves the cursor on the line after it.
    fn on_screen(&self, head: u64) -> OnScreen {
        let first = self.first_shown();
        let (position, line) = match (self.lines.get(first), self.lines.last()) {
            (Some(l), _) => (self.positions[l.record], l.line),
            (None, Some(l)) => (self.positions[l.record], l.line + 1),
            (None, None) => (head, 0),
        };
        OnScreen {
            position,
            line,
            columns: self.columns as u32,
            rows: self.top + self.text_rows as u32,
            first_row: self.top,
            cursor_column: 0,
            cursor_row: self.top + (self.lines.len() - first) as u32,
        }
    }
}

/// A console on a ring, as `kernel/src/log.rs` and `console.rs` have it, and
/// its model.
struct World {
    ring: Box<TestRing>,
    level: Level,
    starts: Vec<RowStart>,
    layout: Layout,
    first: usize,
    grid: Grid,
    model: Model,
}

impl World {
    fn new(columns: u32, rows: u32, top: u32, ring: usize, level: Level) -> Self {
        let r = Box::new(TestRing::new());
        r.configure(ring);
        assert_eq!(r.size(), ring);
        let mut starts = vec![RowStart::UNUSED; rows as usize];
        let s = Screen::new(columns, rows, top, &mut starts);
        let (layout, first) = (s.layout, s.first);
        assert_eq!(layout, Layout::new(columns, rows, top));
        World {
            ring: r,
            level,
            starts,
            layout,
            first,
            grid: Grid::new(columns, rows, top),
            model: Model::new(columns, rows, top),
        }
    }

    fn screen(&mut self) -> Screen<'_> {
        Screen {
            layout: self.layout,
            first: self.first,
            starts: &mut self.starts,
        }
    }

    /// Writes a record, and draws it if it is the kernel's and high enough.
    fn log(&mut self, level: Level, tag: &str, text: &str) {
        let at = self.ring.push(level, 0, tag, text, || 0).position;
        if level < self.level || tag.starts_with(klog::USER_TAG) {
            return;
        }
        let mut puts = Vec::new();
        let mut s = self.screen();
        s.record(at);
        for c in text.chars().chain(['\n']) {
            puts.push((s.put(c), c));
        }
        (self.layout, self.first) = (s.layout, s.first);
        for (put, c) in puts {
            self.grid.draw(put, c);
        }
        self.model.record(at, text);
    }

    fn on_screen(&mut self) -> OnScreen {
        let head = self.ring.bounds().1;
        let s = self.screen().on_screen(head);
        assert_eq!(s, self.model.on_screen(head), "the claim's answer");
        s
    }

    /// Lays the text out again from what a claim answered, maybe a while
    /// ago, and checks it. Returns whether the ring had dropped the record.
    fn check_replay(&self, claim: &OnScreen) -> bool {
        let mut got = Grid::new(claim.columns, claim.rows, claim.first_row);
        let mut lost = false;
        let end = replay(
            claim,
            self.level,
            |p| {
                let item = self.ring.next(p);
                lost |= item.is_some_and(|i| i.lost);
                item
            },
            |put, c| got.draw(put, c),
        );
        // The first line that the replay had to lay out.
        let (oldest, head) = self.ring.bounds();
        let m = &self.model;
        let from = m
            .lines
            .iter()
            .position(|l| {
                let at = m.positions[l.record];
                at >= oldest
                    && (at > claim.position || at == claim.position && l.line >= claim.line)
            })
            .unwrap_or(m.lines.len());
        assert_eq!(got, m.grid(from), "the text laid out again: {claim:?}");
        if !lost {
            assert_eq!(end.layout, self.layout, "the cursor");
        }
        assert_eq!(end.position, head.max(claim.position), "the end");
        lost
    }

    /// The characters drawn give the model's screen, and so does a replay.
    fn check(&mut self) {
        assert_eq!(self.grid, self.model.grid(0), "what the kernel drew");
        let claim = self.on_screen();
        self.check_replay(&claim);
    }
}

const WIDE: &[char] = &['é', '€', '𝄞', '漢', '\t'];

fn text(rng: &mut Rng, columns: u32) -> String {
    let c = u64::from(columns);
    let chars = match rng.below(16) {
        0 => 0,
        1 => c,
        2 => c * (1 + rng.below(3)),
        3 => c + 1,
        4 => klog::MAX_TEXT as u64,
        5 => 300 + rng.below(1000),
        _ => rng.below(60),
    };
    let (breaks, wide) = (rng.below(3) == 0, rng.below(4) == 0);
    let mut s = String::new();
    for _ in 0..chars {
        let ch = match rng.below(12) {
            0 if breaks => '\n',
            1 if breaks => '\r',
            2 if wide => WIDE[rng.below(WIDE.len() as u64) as usize],
            _ => char::from(b'a' + rng.below(26) as u8),
        };
        // What the kernel's line buffer keeps (`kernel/src/log.rs`).
        if s.len() + ch.len_utf8() > klog::MAX_TEXT {
            break;
        }
        s.push(ch);
    }
    s
}

/// What the runs reached, summed.
#[derive(Debug, Default)]
struct Totals {
    records: u64,
    lines: u64,
    scrolled: u64,
    lost: u64,
    claims_mid_record: u64,
}

fn run(seed: u64, t: &mut Totals) {
    let _seed = Seed(seed);
    let mut rng = Rng(seed);
    let rows = 3 + rng.below(58) as u32;
    let widest = [12, 200][rng.below(2) as usize];
    let columns = 1 + rng.below(widest) as u32;
    let top = rng.below(7).min(u64::from(rows) - 1) as u32;
    let size = 4096usize << rng.below(5);
    let level = Level::from_u8(rng.below(5) as u8);
    let mut w = World::new(columns, rows, top, size, level);
    let records = rng.below(301);
    let servers = [0, 1, 5, 9][rng.below(4) as usize];
    let mut claim = None;
    for _ in 0..records {
        let level = Level::from_u8(rng.below(6) as u8);
        if rng.below(10) < servers {
            // A server's text is one line of at most 512 octets, but a
            // replay that takes it must be wrong whatever it is.
            let tag = user_tag(rng.next() >> 20);
            let chars = 1 + rng.below(512);
            let text: String = (0..chars).map(|_| 'S').collect();
            w.log(level, tag.as_str(), &text);
        } else {
            let text = text(&mut rng, columns);
            w.log(level, "kernel", &text);
        }
        match rng.below(60) {
            0 => w.check(),
            1 if claim.is_none() => claim = Some(w.on_screen()),
            _ => {}
        }
    }
    w.check();
    // A claim made a while ago: what was logged since comes below it.
    if let Some(c) = claim {
        t.lost += u64::from(w.check_replay(&c));
        t.claims_mid_record += u64::from(c.line > 0);
    }
    t.records += records;
    t.lines += w.model.lines.len() as u64;
    t.scrolled += u64::from(w.model.first_shown() > 0);
}

#[test]
fn a_replay_gives_the_screen_the_kernel_drew() {
    let mut t = Totals::default();
    for seed in 0..runs() {
        run(0xc24_1000 + seed, &mut t);
    }
    eprintln!("klog screen: {} runs, {t:?}", runs());
    // The runs reach what they are for.
    assert!(t.scrolled > 0 && t.lost > 0 && t.claims_mid_record > 0);
}

#[test]
fn one_text_row_holds_the_empty_line_after_the_last_record() {
    for top in [0, 2] {
        let mut w = World::new(10, top + 1, top, 4096, Level::Info);
        for text in ["one", "two\nlines", "a line that wraps"] {
            w.log(Level::Info, "kernel", text);
            w.check();
        }
        // The row is empty, and the record's lines are all above it.
        let claim = w.on_screen();
        assert_eq!((claim.line, claim.cursor_row), (2, top));
    }
}

#[test]
fn a_record_that_ends_at_the_last_column_takes_one_line() {
    let mut w = World::new(8, 5, 0, 4096, Level::Info);
    w.log(Level::Info, "kernel", "12345678");
    assert_eq!(w.on_screen().cursor_row, 1);
    w.log(Level::Info, "kernel", "123456789");
    assert_eq!(w.on_screen().cursor_row, 3);
    w.check();
    // One more line scrolls the first away, and the second's first line is
    // on top; another, and it starts at its second.
    w.log(Level::Info, "kernel", "x");
    w.log(Level::Info, "kernel", "y");
    w.check();
    assert_eq!(w.on_screen().line, 0);
    w.log(Level::Info, "kernel", "z");
    w.check();
    assert_eq!(w.on_screen().line, 1);
}

#[test]
fn a_record_longer_than_the_screen_shows_its_end() {
    let mut w = World::new(10, 6, 2, 16384, Level::Info);
    w.log(Level::Info, "kernel", "before");
    let long: String = (0..1024u32)
        .map(|i| char::from(b'a' + (i % 26) as u8))
        .collect();
    w.log(Level::Info, "kernel", &long);
    w.check();
    // 103 lines, of which 3 fit above the cursor's.
    assert_eq!(w.on_screen().line, 100);
}

#[test]
fn nothing_drawn_yet_starts_at_the_head() {
    let mut w = World::new(80, 25, 2, 4096, Level::Warning);
    let head = |w: &World| w.ring.bounds().1;
    assert_eq!(w.on_screen().position, 0);
    w.log(Level::Info, "kernel", "below the level");
    w.log(Level::Panic, user_tag(3).as_str(), "a server's");
    let claim = w.on_screen();
    assert!(head(&w) > 0);
    assert_eq!((claim.position, claim.line), (head(&w), 0));
    w.check();
    // What comes after the claim is all there is.
    w.log(Level::Error, "kernel", "the first");
    assert!(!w.check_replay(&claim));
}

#[test]
fn a_console_has_at_most_as_many_rows_as_its_table() {
    let mut starts = vec![RowStart::UNUSED; 512];
    for (rows, want) in [(511, 511), (512, 512), (513, 512), (u32::MAX, 512)] {
        assert_eq!(Screen::new(80, rows, 2, &mut starts).layout.rows, want);
    }
    let mut w = World::new(4, 512, 6, 65536, Level::Info);
    for i in 0..600 {
        w.log(Level::Info, "kernel", &format!("{i}"));
        if i % 101 == 0 || (504..508).contains(&i) {
            w.check();
        }
    }
    w.check();
    // 506 text rows, one of them the cursor's: records 95 to 599.
    let claim = w.on_screen();
    assert_eq!(claim.position, w.model.positions[95]);
    // No table: nothing can be shown, and nothing panics.
    let mut none = Screen::new(80, 25, 2, &mut []);
    none.record(8);
    assert_eq!(none.put('x').at, Some((0, 0)));
    assert_eq!(none.on_screen(16).position, 16);
}

/// A number that a field might hold: small, near a size, or anything.
fn odd(rng: &mut Rng) -> u32 {
    match rng.below(6) {
        0 => 0,
        1 => u32::MAX,
        2 => u32::MAX - rng.below(3) as u32,
        3 => rng.next() as u32,
        _ => rng.below(9) as u32,
    }
}

/// A panic can interrupt a draw anywhere, and the panic path draws with what
/// it finds: nothing may panic whatever the fields hold, and a reset makes
/// everything new.
#[test]
fn a_screen_never_panics_and_a_reset_makes_it_new() {
    let mut rng = Rng(0xc24_5000);
    for _ in 0..200_000 {
        let places = rng.below(9) as usize;
        let mut starts: Vec<RowStart> = (0..places)
            .map(|_| RowStart {
                at: rng.next() >> rng.below(64),
                line: odd(&mut rng),
                used: rng.below(2) == 0,
            })
            .collect();
        let mut s = Screen {
            layout: Layout {
                columns: odd(&mut rng),
                rows: odd(&mut rng),
                top: odd(&mut rng),
                column: odd(&mut rng),
                row: odd(&mut rng),
            },
            first: match rng.below(3) {
                0 => usize::MAX - rng.below(2) as usize,
                1 => rng.next() as usize,
                _ => rng.below(9) as usize,
            },
            starts: &mut starts,
        };
        for _ in 0..rng.below(12) {
            match rng.below(6) {
                0 => s.record(rng.next()),
                1 => _ = s.put('\n'),
                2 => _ = s.put('\r'),
                _ => _ = s.put('x'),
            }
            _ = s.rows_left();
        }
        let claim = s.on_screen(rng.next());
        let mut left = 3;
        let end = replay(
            &claim,
            Level::Info,
            |p| {
                left -= 1;
                (left > 0).then_some(Item {
                    level: Level::Error,
                    tag: "kernel",
                    text: "some text\nof two lines",
                    position: p.wrapping_add(64),
                    lost: false,
                })
            },
            |_, _| (),
        );
        assert!(end.position >= claim.position);

        let (columns, rows, top) = (odd(&mut rng), odd(&mut rng), odd(&mut rng));
        s.reset(columns, rows, top);
        let (layout, first) = (s.layout, s.first);
        assert_eq!(
            (starts.as_slice(), first),
            (&*vec![RowStart::UNUSED; places], 0)
        );
        let mut fresh = vec![RowStart::UNUSED; places];
        let new = Screen::new(columns, rows, top, &mut fresh);
        assert_eq!(layout, new.layout);
        assert!(layout.rows as usize <= places);
        assert!(layout.top < layout.rows || layout.rows == 0 && layout.top == 0);
        assert_eq!((layout.column, layout.row), (0, layout.top));
    }
}

/// Whatever the reader gives it, a replay ends.
#[test]
fn a_replay_is_bounded() {
    assert_eq!(MAX_RECORDS, 32_768);
    let claim = Layout::new(80, 25, 2);
    let claim = OnScreen {
        position: 8,
        columns: claim.columns,
        rows: claim.rows,
        first_row: claim.top,
        ..OnScreen::default()
    };
    // A reader that always has another, and one that never moves on.
    for (step, reads, lines) in [(32, MAX_RECORDS, MAX_RECORDS), (0, 1, 0)] {
        let (mut read, mut ends) = (0, 0);
        let end = replay(
            &claim,
            Level::Debug,
            |p| {
                read += 1;
                assert!(read <= MAX_RECORDS, "a replay reads without end");
                Some(Item {
                    level: Level::Info,
                    tag: "kernel",
                    text: "",
                    position: p + step,
                    lost: false,
                })
            },
            |put, _| ends += usize::from(put.line_end),
        );
        assert_eq!((read, ends), (reads, lines));
        assert_eq!(end.position, 8 + step * reads as u64);
    }
}
