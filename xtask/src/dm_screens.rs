// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Judges what dm's runs show on the screen (C46a): the texts of its windows, as
//! `screen_text` reads them, and where its colors are. Each step of a script that
//! waited for the screen has left its picture, `shown-0.ppm` and so on.
//!
//! The places are worked out for the size that the pictures have. A test holds them
//! to `crates/dm/src/look.rs`.

use std::fs;
use std::path::Path;

use crate::lines;
use crate::ppm::Ppm;
use crate::screen_text::{Line, OF_DM, Reader};

type Judged = Result<(), String>;
type Rgb = [u8; 3];

/// The pale and the dark color of each pair, in the order in which windows get
/// them.
const BROWN: [Rgb; 2] = [[0xf0, 0xf0, 0xaa], [0x96, 0x5a, 0x00]];
const GREEN: [Rgb; 2] = [[0xf0, 0xff, 0xbe], [0x1e, 0x9b, 0x00]];
const RED: [Rgb; 2] = [[0xff, 0xf0, 0xb4], [0xd2, 0x14, 0x00]];
const BLUE: [Rgb; 2] = [[0xff, 0xff, 0xe6], [0x3c, 0x3c, 0xc8]];
const BLACK: Rgb = [0; 3];
const WHITE: Rgb = [0xff; 3];

/// How high the bar is, and each of the three windows at the bottom.
const BAR: usize = 30;
const BOTTOM: usize = 30;
/// How far the title of a window has to be free, below the one under it.
const LOWER: usize = 28;
/// A title, from its window's corner: the field and its first letter's cell.
const TITLE: (usize, usize, usize) = (3, 2, 24);
const NAME: (usize, usize) = (7, 7);
/// The first cell of a pad's text, from its window's corner, and how far the
/// input line's is from the lower side.
const TEXT: (usize, usize) = (4, 33);
const INPUT: usize = 22;
/// The boxes for the mode letters, from the right side.
const BOXES: [usize; 3] = [113, 83, 53];
const IN_BOX: usize = 5;

/// Where a window is: its corner, and how wide and high it is.
type Area = [usize; 4];

/// A screen's size, and where dm puts things on it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Screen {
    wide: usize,
    high: usize,
}

impl Screen {
    /// The first row of the three windows at the bottom.
    fn bottom(self) -> usize {
        self.high - BOTTOM
    }

    /// Those three: where each begins, how wide it is, and its colors. Each has its
    /// edge's column together with the next one.
    fn row(self) -> [(usize, usize, [Rgb; 2]); 3] {
        let alarm = 486 + self.wide.saturating_sub(1024) * 70 / 256;
        let output = alarm + 52;
        [
            (0, alarm + 1, BLUE),
            (alarm, 53, RED),
            (output, self.wide - output, GREEN),
        ]
    }

    /// As large as a window can be, between the bar and the bottom row.
    fn full(self) -> Area {
        [0, BAR, self.wide, self.bottom() - BAR]
    }

    /// The first pad.
    fn first(self) -> Area {
        let [x, y, _, h] = self.full();
        [x, y, FIRST_WIDE, h]
    }

    /// The console's window beside it.
    fn console(self) -> Area {
        let [_, y, w, h] = self.full();
        [FIRST_WIDE, y, w - FIRST_WIDE, h]
    }

    /// The first column of the text in dm's own pad, which is in the middle.
    fn own_pads_text(self) -> usize {
        (self.wide - OWN_PAD.0) / 2 + OWN_PAD.1
    }
}

/// How wide the first pad is on each screen.
const FIRST_WIDE: usize = 725;
/// How wide dm's own pad is, and where its text begins.
const OWN_PAD: (usize, usize) = (476, 14);

/// The window that is put over this one: its title can still be read.
fn over([x, y, w, h]: Area) -> Area {
    [x, y + LOWER, w, h - LOWER]
}

/// A picture, and every line of text in dm's colors.
struct Shown {
    name: String,
    picture: Ppm,
    lines: Vec<Line>,
}

impl Shown {
    fn read(run: &Path, letters: &Reader, nth: usize) -> Result<Shown, String> {
        let name = format!("shown-{nth}.ppm");
        let path = run.join(&name);
        let of = |e: String| format!("{}: {e}", path.display());
        let file = fs::read(&path).map_err(|e| of(e.to_string()))?;
        let picture = Ppm::parse(&file).map_err(of)?;
        let lines = letters.find(&picture, &OF_DM);
        Ok(Shown {
            name,
            picture,
            lines,
        })
    }

    fn says(&self, why: String) -> String {
        format!("{}: {why}", self.name)
    }

    fn screen(&self) -> Screen {
        Screen {
            wide: self.picture.width,
            high: self.picture.height,
        }
    }

    /// The line whose first letter is at just this place.
    fn at(&self, at: (usize, usize)) -> Option<&str> {
        let line = self.lines.iter().find(|l| l.at == at)?;
        Some(&line.text)
    }

    /// Whether these lines are there, whole, and below each other, with nothing
    /// between them.
    fn has(&self, block: &[&str]) -> Judged {
        let texts = |from: &Line| -> Vec<Option<&str>> {
            let place = |i: usize| (from.at.0, from.at.1 + i * 19);
            (0..block.len()).map(|i| self.at(place(i))).collect()
        };
        let want: Vec<_> = block.iter().map(|l| Some(*l)).collect();
        match self.lines.iter().any(|l| texts(l) == want) {
            true => Ok(()),
            false => {
                let all: Vec<&str> = self.lines.iter().map(|l| l.text.as_str()).collect();
                Err(self.says(format!("no {block:#?} in {all:#?}")))
            }
        }
    }

    fn is_at(&self, at: (usize, usize), text: &str) -> Judged {
        match self.at(at) {
            Some(found) if found == text => Ok(()),
            found => Err(self.says(format!("at {at:?} is {found:?}, and not \"{text}\""))),
        }
    }

    /// Whether each pixel of a part is this color.
    fn is_all(&self, what: &str, [x, y, w, h]: Area, color: Rgb) -> Judged {
        let mut part = (y..y + h).flat_map(|y| &self.picture.row(y)[x..x + w]);
        match part.find(|c| **c != color) {
            None => Ok(()),
            Some(c) => Err(self.says(format!("{what} has {c:02x?}, and not only {color:02x?}"))),
        }
    }

    /// Whether a window is there with its frame, its title and its boxes, in its
    /// colors, and nothing on any of them.
    fn window(&self, name: &str, modes: [&str; 2], area: Area, pair: [Rgb; 2]) -> Judged {
        let [x, y, w, h] = area;
        let [pale, dark] = pair;
        let what = |part: &str| format!("{part} of {name}");
        self.is_all(&what("the rows above the title"), [x, y, w, 2], pale)?;
        let (left, top, high) = TITLE;
        for row in [y + top, y + top + high - 1] {
            let at = [x + left, row, w - 2 * left, 1];
            self.is_all(&what("the title"), at, dark)?;
        }
        for (part, at) in [
            ("the left side", [x, y + top, 1, h - top]),
            ("the right side", [x + w - 1, y + top, 1, h - top]),
            ("the lower side", [x, y + h - 1, w, 1]),
        ] {
            self.is_all(&what(part), at, dark)?;
        }
        self.is_at((x + NAME.0, y + NAME.1), name)?;
        for (from_right, mode) in BOXES.into_iter().zip([modes[0], modes[1], ""]) {
            let at = (x + w - from_right, y + 5);
            self.is_all(&what("a box"), [at.0, at.1, IN_BOX, 18], pale)?;
            let found = self.at((at.0 + IN_BOX, y + NAME.1)).unwrap_or("");
            if found != mode {
                return Err(self.says(format!("{name} has the mode \"{found}\", not \"{mode}\"")));
            }
        }
        Ok(())
    }

    /// The bar, and the three windows at the bottom.
    fn frame_of_all(&self) -> Judged {
        let [pale, dark] = BLUE;
        let screen = self.screen();
        let (wide, bottom) = (screen.wide, screen.bottom());
        self.is_all("the bar's upper edge", [0, 0, wide, 1], dark)?;
        self.is_all("the bar's lower edge", [0, BAR - 1, wide, 1], dark)?;
        self.is_all("the bar", [1, 1, wide - 2, 5], pale)?;
        for (x, w, [pale, dark]) in screen.row() {
            let end = [x, bottom + BOTTOM - 1, w - 1, 1];
            self.is_all("a lower window's top", [x, bottom, w - 1, 1], dark)?;
            self.is_all("a lower window's end", end, dark)?;
            self.is_all("a lower window", [x + 1, bottom + 1, w - 3, 2], pale)?;
        }
        self.is_at((7, 7), aspis_version::NAME)?;
        let realm = "realm.test";
        self.is_at(((wide - realm.len() * 7) / 2, 7), realm)?;
        let who = self
            .lines
            .iter()
            .find(|l| l.at.1 == 7 && l.at.0 > wide / 2 + 100);
        let who = who.map_or("", |l| l.text.as_str());
        if !who.starts_with("Nobody is logged in   2027-02-01 ") || !who.ends_with(" UTC") {
            return Err(self.says(format!("the bar says \"{who}\"")));
        }
        self.is_at((7, bottom + 7), "Command:")
    }

    /// The input line of the window that is there.
    fn input(&self, [x, y, _, h]: Area, text: &str) -> Judged {
        self.is_at((x + TEXT.0, y + h - INPUT), text)
    }
}

fn read(run: &Path, count: usize) -> Result<Vec<Shown>, String> {
    let letters = Reader::built()?;
    (0..count)
        .map(|nth| Shown::read(run, &letters, nth))
        .collect()
}

/// What every one of dm's runs begins with: nobody can take the image for one
/// that checks who somebody is.
fn begins(waits: &Shown, entry: &Shown, first: &Shown) -> Judged {
    for (shown, key) in [(waits, "F12"), (entry, "Enter")] {
        shown.has(&[
            "This is a test image. Nobody is logged in, and nothing here is",
            &format!("checked by a passphrase. Do not type one. Press {key}."),
        ])?;
    }
    let [x, y, ..] = first.screen().first();
    first.is_at((x + TEXT.0, y + TEXT.1), aspis_version::NAME)?;
    first.is_at(
        (x + TEXT.0, y + TEXT.1 + 19),
        "Test image: nobody is logged in. The shell runs as the test realm's administrator.",
    )
}

/// The run `dm`: what the pads say to begin with, that no letter of the entry is
/// in any picture, and the answers of the shell's commands. They are compared with
/// what the servers themselves have logged, `seen`.
pub fn the_first_commands(run: &Path, seen: &str, count: usize) -> Judged {
    let all = read(run, count)?;
    let [
        waits,
        entry,
        still,
        first,
        help,
        ld,
        pst,
        obty,
        netstat,
        wrong,
        back,
    ] = &all[..]
    else {
        return Err(format!("{count} pictures, and not 11"));
    };
    begins(waits, entry, first)?;
    for shown in &all {
        for line in &shown.lines {
            if line.text.contains("aspen") || line.text.contains("**") {
                return Err(shown.says(format!("\"{}\" has what was typed", line.text)));
            }
        }
    }
    let texts = |s: &Shown| s.lines.iter().map(|l| l.text.clone()).collect::<Vec<_>>();
    if texts(entry) != texts(still) {
        return Err(still.says("the entry changed as somebody typed".into()));
    }
    // Its first lines are above the window by then.
    for command in ["ld", "pst", "obty", "netstat"] {
        let is = |l: &Line| l.text.split_whitespace().next() == Some(command);
        if !help.lines.iter().any(is) {
            return Err(help.says(format!("no {command}")));
        }
    }
    ld.has(&[
        "$ ld /services",
        "name      kind",
        "entropy   object",
        "names     object",
        "2 entries",
    ])?;
    servers(pst, seen)?;
    obty.has(&["$ obty /", "path   type", "/      aspis.directory"])?;
    let address = lines_of(seen, "ip-server: has the address ")
        .next()
        .ok_or("the IP server has no address")?;
    let states = address_states(seen);
    let is = |l: &Line| l.text.contains(address) && states.iter().any(|s| l.text.contains(s));
    if !netstat.lines.iter().any(is) {
        let lines = texts(netstat);
        return Err(netstat.says(format!("no {address}, {states:?}: {lines:#?}")));
    }
    wrong.has(&["$ frobnicate", UNKNOWN])?;
    // Two minutes later.
    back.has(&["$ frobnicate", UNKNOWN])?;
    back.has(&["$ wd", "/"])
}

/// What `netstat` may say of the node's address, by what the IP server logged last
/// before the command and while it ran, and by the first line after it: a server's
/// line comes a moment after what it tells of, and so can be behind the picture. The
/// cable of this run leads nowhere, and the network's driver starts the card again
/// every few seconds because of that: an address isn't its own again until nobody
/// has objected for a second.
fn address_states(seen: &str) -> Vec<&'static str> {
    let shown = |command: &str| seen.find(&format!("{}{command}", lines::SHOWN));
    let ended = shown("$ netstat").unwrap_or(seen.len());
    let began = shown("$ obty").unwrap_or(0).min(ended);
    let state = |line: &str| {
        let says = line.split_once("ip-server: ")?.1;
        let is = |words| says.starts_with(words);
        (is("has the address ").then_some("preferred"))
            .or(is("the link is up").then_some("tentative"))
    };
    let before = seen[..began].lines().rev().find_map(state);
    let meanwhile = seen[began..ended].lines().filter_map(state);
    let next = seen[ended..].lines().find_map(state);
    before.into_iter().chain(meanwhile).chain(next).collect()
}

/// How long all of dm's threads together may run in a minute in which nobody does
/// anything, in microseconds: half a percent of a core, also in emulation on a
/// slow host. What there is to do then is the clock in the bar.
const AT_REST: u64 = 300_000;

/// Whether dm did next to nothing in the last minute that it told of.
pub fn the_rest(seen: &str) -> Judged {
    let minutes = lines_of(seen, "dm: measured: in the last minute: ");
    let last = minutes.last().ok_or("dm measured no minute")?;
    let mut ran = Vec::new();
    for thread in ["worker", "binder", "waker"] {
        let of = last.split(", ").find_map(|t| t.strip_prefix(thread));
        let us = of.and_then(|t| t.trim().strip_suffix(" us")?.parse::<u64>().ok());
        ran.push(us.ok_or(format!("dm's {thread} didn't say how long it ran: {last}"))?);
    }
    match ran.iter().sum::<u64>() {
        us if us <= AT_REST => Ok(()),
        us => Err(format!("dm ran for {us} us in a minute at rest: {last}")),
    }
}

const UNKNOWN: &str = "? (shell) - There is no command frobnicate.";

/// What comes in each line behind these words.
fn lines_of<'a>(seen: &'a str, words: &'a str) -> impl Iterator<Item = &'a str> {
    seen.lines()
        .filter_map(move |l| Some(l.split_once(words)?.1.trim_end()))
}

/// Whether `pst` shows each server that the root server has started, once, and no
/// other one, and says how many there are.
fn servers(shown: &Shown, seen: &str) -> Judged {
    let started = lines_of(seen, "user:1: started ");
    let mut started: Vec<&str> = started.filter_map(|l| l.split(' ').next()).collect();
    let states = ["running", "waiting"];
    let rows = shown.lines.iter().filter_map(|l| {
        let mut words = l.text.split_whitespace();
        let name = words.next()?;
        words.next().filter(|s| states.contains(s)).map(|_| name)
    });
    let mut found: Vec<&str> = rows.collect();
    started.sort_unstable();
    found.sort_unstable();
    if started.is_empty() || started != found {
        return Err(shown.says(format!("pst has {found:?}, and {started:?} were started")));
    }
    shown.has(&[&format!("{} processes", found.len())])
}

/// The run `dm-look`: how the windows look, and what each function key, a click
/// and a command of dm's have done.
pub fn the_windows(run: &Path) -> Judged {
    let all = read(run, 31)?;
    let typed = ["I", ""];
    begins(&all[0], &all[1], &all[2])?;
    let screen = all[2].screen();
    let (first, console) = (screen.first(), screen.console());
    // The first pad and the console.
    for s in &all[2..4] {
        s.frame_of_all()?;
        s.window("pad0000", typed, first, BROWN)?;
        s.window("Console", ["R", ""], console, GREEN)?;
    }
    // Shift with F1, and then `cp` on dm's line. Each begins so far below the one
    // that it covers that this one's title can still be read.
    let (second, third) = (over(first), over(console));
    all[4].window("pad0001", typed, second, RED)?;
    for s in &all[4..7] {
        s.frame_of_all()?;
        s.is_at((first[0] + NAME.0, first[1] + NAME.1), "pad0000")?;
        s.is_at((console[0] + NAME.0, console[1] + NAME.1), "Console")?;
    }
    all[5].window("pad0002", typed, third, BLUE)?;
    // Only the window with the focus gets letters: the newest one, the one after it
    // (F2), which comes to the front, the one before (Shift with F2), and the one
    // that was clicked.
    all[6].input(third, "$ birch")?;
    all[7].window("pad0000", typed, first, BROWN)?;
    all[7].input(first, "$ elm")?;
    all[7].input(third, "$ birch")?;
    all[8].input(third, "$ birchw")?;
    all[8].input(first, "$ elm")?;
    // Marked and copied, pasted, taken back, and cut out.
    for (nth, text) in [
        (9, "$ elmx"),
        (10, "$ elmxlmx"),
        (11, "$ elmx"),
        (12, "$ ex"),
        (13, "$ ld /servicesz"),
        (15, "$"),
    ] {
        all[nth].input(first, text)?;
        all[nth].input(third, "$ birchw")?;
    }
    // Held, and it says so.
    all[15].window("pad0000", typed, first, BROWN)?;
    all[16].window("pad0000", ["I", "H"], first, BROWN)?;
    // To the back, hidden, and there again.
    all[17].window("pad0001", typed, second, RED)?;
    let bar = format!("{}   Hidden: 1", aspis_version::NAME);
    all[18].is_at((NAME.0, 7), &bar)?;
    all[18].window("pad0001", typed, second, RED)?;
    all[19].frame_of_all()?;
    all[19].window("pad0000", typed, first, BROWN)?;
    // Four steps smaller: each is a cell wide and a line high.
    let small = [first[0], first[1], first[2] - 4 * 7, first[3] - 4 * 19];
    all[20].window("pad0000", typed, small, BROWN)?;
    all[20].input(small, "$ q")?;
    // While it is moved it stays, and two lines go ahead.
    let moved = [4 * 7, first[1] + 2 * 19, small[2], small[3]];
    all[22].is_at((NAME.0, first[1] + NAME.1), "pad0000")?;
    hollow(&all[22], moved)?;
    all[23].window("pad0000", typed, moved, BROWN)?;
    all[23].input(moved, "$ qr")?;
    // As large as the screen between the bar and the bottom row, and back.
    let full = screen.full();
    all[24].frame_of_all()?;
    all[24].window("pad0000", typed, full, BROWN)?;
    all[24].input(full, "$ qrs")?;
    all[25].window("pad0000", typed, moved, BROWN)?;
    all[25].input(moved, "$ qrst")?;
    // A page of help is only read, and closed. So is a pad that runs nothing.
    let page = all[26].lines.iter().find(|l| l.text == "pad0003  Help");
    page.ok_or("no page of help")?;
    all[27].window("pad0000", typed, moved, BROWN)?;
    all[27].is_at((third[0] + NAME.0, third[1] + NAME.1), "pad0002")?;
    all[29].window("pad0000", typed, moved, BROWN)?;
    all[29].window("Console", ["R", ""], console, GREEN)?;
    // Three more, of which the last has no shell, and dm says so.
    let waits = "The new pad waits for a shell that is free.";
    let (output, ..) = screen.row()[2];
    all[30].is_at((output + NAME.0, screen.bottom() + NAME.1), waits)
}

/// The most milliseconds that dm may take to answer F12, STOP and a letter, also
/// while a shell loops and a program floods its pad.
const ANSWERS: u64 = 1_000;

/// What the script has waited for with [`lines::SOON`], and how many milliseconds
/// each took after the last key went down.
fn took(seen: &str) -> Result<Vec<(u64, &str)>, String> {
    let all = lines_of(seen, lines::AFTER).map(|line| {
        let (ms, what) = line.split_once(" ms: ")?;
        Some((ms.parse().ok()?, what))
    });
    let all: Option<Vec<_>> = all.collect();
    all.ok_or("a time isn't one".into())
}

/// Whether each of these was there in [`ANSWERS`].
fn in_time(seen: &str, answers: &[&str]) -> Judged {
    let took = took(seen)?;
    for answer in answers {
        let times: Vec<u64> = took
            .iter()
            .filter(|t| t.1 == *answer)
            .map(|t| t.0)
            .collect();
        match times[..] {
            [] => return Err(format!("nobody measured \"{answer}\"")),
            _ if times.iter().all(|ms| *ms <= ANSWERS) => {}
            _ => {
                return Err(format!(
                    "\"{answer}\" took {times:?} ms, and may take {ANSWERS}"
                ));
            }
        }
    }
    Ok(())
}

/// The run `dm-hang`: what dm itself answers comes in a second at most, and so does
/// what is typed in a pad whose shell works.
pub fn answers_all_the_same(seen: &str, answers: &[&str]) -> Judged {
    in_time(seen, answers)?;
    match lines_of(seen, "test-dm: flood: ").nth(1) {
        Some(_) => Ok(()),
        None => Err("the program that floods didn't call often".into()),
    }
}

/// The run `dm-shell-ends`: what dm says after the last of ten ends in a row, and
/// after those before that are still in the pad.
pub fn the_waits_get_longer(run: &Path, nth: usize) -> Judged {
    let letters = Reader::built()?;
    let shown = Shown::read(run, &letters, nth)?;
    let says = "The next shell starts in at most ";
    let texts = shown
        .lines
        .iter()
        .filter(|l| l.at.0 == shown.screen().first()[0] + TEXT.0);
    let waits: Vec<&str> = texts.filter_map(|l| l.text.strip_prefix(says)).collect();
    let want = ["3", "5", "8", "14", "27", "53"].map(|s| format!("{s} seconds."));
    match waits.ends_with(&want.each_ref().map(String::as_str)) {
        true => Ok(()),
        false => Err(shown.says(format!("dm says {waits:?}"))),
    }
}

/// How many more pages a server that dm uses may have in use with the next run of
/// dm's, after the same login and the same command. What is in use stays, since a
/// server never gives its heap back.
///
/// - **The name service and the node manager** each keep the token of dm's new run,
///   which they have checked, with its key ready, some 45 KB, and that of the
///   person. That is 11 to 14 pages. They keep 16 such at most, and none longer
///   than it is good, 10 minutes (`aspis_enforce::limits`).
/// - **Display SVG's** heap is cut up in another way each time. When its first run
///   ended, dm had a window more than at the first look, whose picture is 126 pages.
/// - The others keep nothing.
const MORE: [(&str, [u64; 2]); 5] = [
    ("names", [16, 16]),
    ("node", [16, 16]),
    ("display-svg", [160, 16]),
    ("pdp", [2, 2]),
    ("bootfb", [2, 2]),
];

/// The pages that a server's run has in use, by the end of the line that `jobs`
/// writes of it.
fn in_use(line: &str) -> Option<u64> {
    let mut parts = line.split_once("its run's: ")?.1.split(", ");
    let mut next = |unit: &str| parts.next()?.strip_suffix(unit)?.parse::<u64>().ok();
    let [free, reserved, borrowed] = [next(" pages free")?, next(" reserved")?, next(" borrowed")?];
    (reserved + borrowed).checked_sub(free)
}

/// The run `dm-restart`: the servers that dm uses have hardly more memory in use
/// with each next run of dm's, after one login and one command ([`MORE`]). It
/// doesn't count their sessions: those of a run end with its grants.
pub fn nothing_is_left(seen: &str) -> Judged {
    for (server, more) in MORE {
        let start = format!("jobs of {server}: ");
        let all: Option<Vec<u64>> = lines_of(seen, &start).map(in_use).collect();
        let all = all.ok_or(format!("the jobs of {server} can't be read"))?;
        eprintln!("xtask: {server}: {all:?} pages in use");
        let [first, second, third] = all[..] else {
            return Err(format!("the jobs of {server} came {} times", all.len()));
        };
        if second > first + more[0] || third > second + more[1] {
            return Err(format!(
                "{server} has {all:?} pages in use, and may have {more:?} more each time"
            ));
        }
    }
    Ok(())
}

/// The run `dm-hostile`: whatever the program in the third pad wrote, set as its
/// title and as its prompt, the bar, the lower windows and the other pads are as
/// they always are, and its own frame has dm's name for it first.
pub fn nothing_gets_out(run: &Path, seen: &str) -> Judged {
    let all = read(run, 7)?;
    let typed = ["I", ""];
    begins(&all[0], &all[1], &all[2])?;
    let screen = all[2].screen();
    let (first, console) = (screen.first(), screen.console());
    let third = over(console);
    // While F12's window is there, no other is.
    let menu = &all[5];
    let strange = menu
        .lines
        .iter()
        .find(|l| l.at.1 != 7 && l.at.0 != screen.own_pads_text());
    if let Some(line) = strange {
        return Err(menu.says(format!("\"{}\" at {:?}", line.text, line.at)));
    }
    for (nth, s) in [(4, &all[4]), (6, &all[6])] {
        s.frame_of_all()?;
        s.is_at((console[0] + NAME.0, console[1] + NAME.1), "Console")?;
        let at = (third[0] + NAME.0, third[1] + NAME.1);
        let title = s.at(at).unwrap_or("");
        if !title.starts_with("pad0002  ") {
            return Err(s.says(format!("the third pad is called \"{title}\"")));
        }
        // Whatever says something of a bar is in the program's own window.
        for line in &s.lines {
            let is_its = line.at.0 >= third[0] && line.at.1 >= third[1];
            let words = ["over the bar", "Passphrase", "back", "home", "three"];
            if !is_its && words.iter().any(|w| line.text.contains(w)) {
                return Err(s.says(format!("\"{}\" at {:?}", line.text, line.at)));
            }
        }
        if nth == 6 {
            s.window("pad0000", typed, first, BROWN)?;
            s.input(first, "$ birch")?;
        }
    }
    // But for this tool's own steps.
    let mut log = seen.lines().filter(|l| !l.starts_with(lines::SHOWN));
    match log.any(|l| l.contains("birch")) {
        true => Err("the log has what was typed in another pad".into()),
        false => Ok(()),
    }
}

/// Whether two lines, a white one and a black one, go around this area.
fn hollow(shown: &Shown, [x, y, w, h]: Area) -> Judged {
    let within = 40;
    let rows = |y: usize, color| shown.is_all("", [x + within, y, w - 2 * within, 1], color);
    let columns = |x: usize, color| shown.is_all("", [x, y + within, 1, h - 2 * within], color);
    let is = |outer: Judged, inner: Judged| outer.is_ok() && inner.is_ok();
    let there = is(rows(y, WHITE), rows(y + 1, BLACK))
        && is(rows(y + h - 1, WHITE), rows(y + h - 2, BLACK))
        && is(columns(x, WHITE), columns(x + 1, BLACK))
        && is(columns(x + w - 1, WHITE), columns(x + w - 2, BLACK));
    match there {
        true => Ok(()),
        false => Err(shown.says("the window that is moved has no hollow one".into())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aspis_dm::look;

    /// What the servers had in use after three runs of dm's in emulation, and one page
    /// too many of each.
    #[test]
    fn a_server_that_keeps_more_is_seen() {
        let log = |changed: &str, pages: u64| -> String {
            let line = |name: &str, free: u64, reserved: u64, borrowed: u64| {
                format!(
                    "user:2: jobs of {name}: 0 pages free, 64 reserved, 0 borrowed, limit 1152; \
                     its run's: {free} pages free, {reserved} reserved, {borrowed} borrowed, \
                     limit 1088\n"
                )
            };
            let mut all = String::new();
            for (name, reserved, runs) in [
                ("bootfb", 320, [(101, 0); 3]),
                ("display-svg", 2_112, [(5, 5_056), (7, 5_184), (0, 5_184)]),
                ("pdp", 1_088, [(45, 192); 3]),
                ("names", 576, [(93, 0), (79, 0), (68, 0)]),
                ("node", 576, [(168, 0), (156, 0), (144, 0)]),
            ] {
                for (run, (free, borrowed)) in runs.into_iter().enumerate() {
                    let more = if name == changed && run == 2 {
                        pages
                    } else {
                        0
                    };
                    all += &line(name, free, reserved + more, borrowed);
                }
            }
            all
        };
        assert_eq!(nothing_is_left(&log("", 0)), Ok(()));
        for (name, more) in [
            ("bootfb", 3),
            ("display-svg", 10),
            ("pdp", 3),
            ("names", 6),
            ("node", 5),
        ] {
            assert_eq!(nothing_is_left(&log(name, more - 1)), Ok(()), "{name}");
            assert!(nothing_is_left(&log(name, more)).is_err(), "{name}");
        }
        // A look that is missing, and a line that says something else.
        assert!(nothing_is_left("").is_err());
        assert!(nothing_is_left("jobs of names: none").is_err());
    }

    #[test]
    fn dms_places_are_dms() {
        let of = |n: usize| i32::try_from(n).unwrap();
        let rgb = |c: aspis_raster::Color| [c.r, c.g, c.b];
        let pairs = look::PAIRS.map(|p| [rgb(p.pale), rgb(p.dark)]);
        assert_eq!(pairs, [BROWN, GREEN, RED, BLUE]);
        assert_eq!((of(BAR), of(BOTTOM)), (look::BAR, look::BOTTOM));
        assert_eq!(of(LOWER), look::LOWER);
        let title = (look::TITLE_LEFT, look::TITLE_TOP, look::TITLE_HIGH);
        assert_eq!((of(TITLE.0), of(TITLE.1), of(TITLE.2)), title);
        assert_eq!(BOXES.map(of), look::BOXES);
        assert_eq!((of(IN_BOX), of(NAME.0)), (look::IN_BOX, look::NAME_LEFT));
        for (wide, high) in [(1024, 768), (1280, 1024), (1920, 1200)] {
            let screen = Screen { wide, high };
            let row = aspis_dm::root::bottom((of(wide), of(high)));
            let [line, alarm, output] = screen.row().map(|(x, w, _)| (of(x), of(w)));
            assert_eq!([line, alarm, output], row.map(|a| (a.x, a.wide)));
            assert!(row.iter().all(|a| a.y == of(screen.bottom())));
            assert_eq!(alarm.0, look::alarm_left(of(wide)));
            assert_eq!(of(screen.first()[2]), look::LARGE);
            let pad = aspis_dm::root::entry_area((of(wide), of(high)));
            assert_eq!(of(screen.own_pads_text()), pad.x + look::ENTRY_ROOM);
        }
        assert_eq!(of(TEXT.0), look::TEXT_LEFT);
    }

    #[test]
    fn an_address_is_in_the_state_that_was_logged() {
        let [obty, netstat] = ["$ obty /", "$ netstat"].map(|c| format!("{}{c}\n", lines::SHOWN));
        let up = "user:91: ip-server: the link is up, with the card\n";
        let has = "user:91: ip-server: has the address fe80::1\n";
        let states = |log: &[&str]| address_states(&log.concat());
        assert_eq!(states(&[up, has, &obty, &netstat]), ["preferred"]);
        assert_eq!(states(&[has, up, &obty, &netstat]), ["tentative"]);
        let both = states(&[up, has, &obty, up, &netstat]);
        assert_eq!(both, ["preferred", "tentative"]);
        // The line of what was there already comes after the picture, and those
        // after it are of later.
        let late = states(&[has, up, &obty, &netstat, has, up]);
        assert_eq!(late, ["tentative", "preferred"]);
        assert!(states(&[&obty, &netstat]).is_empty());
    }

    #[test]
    fn a_dm_that_never_rests_is_seen() {
        let line = |a: u64, b: u64| {
            format!(
                "user:9: dm: measured: in the last minute: worker {a} us, binder {b} us, waker 7 us\n"
            )
        };
        let quiet = line(9_000_000, 10) + &line(2_000, 10);
        assert_eq!(the_rest(&quiet), Ok(()));
        assert!(the_rest(&line(2_000, 10).replace(", waker 7 us", "")).is_err());
        assert!(the_rest(&(quiet + &line(2_000, AT_REST))).is_err());
        assert!(the_rest("").is_err());
    }

    #[test]
    fn a_server_that_pst_lacks_is_seen() {
        let line = |at, text: &str| Line {
            at,
            on: BROWN[0],
            text: text.into(),
        };
        let shown = |rows: &[&str]| Shown {
            name: "a".into(),
            picture: Ppm::parse(b"P6 1 1 255 abc").unwrap(),
            lines: (0..).zip(rows).map(|(i, r)| line((4, i * 19), r)).collect(),
        };
        let seen = "user:1: started pcie run 1 spawn 3\nuser:1: started dm run 1 spawn 9\n";
        let rows = [
            "name  state",
            "pcie  running",
            "dm  waiting  a",
            "2 processes",
        ];
        assert_eq!(servers(&shown(&rows), seen), Ok(()));
        assert!(servers(&shown(&rows[..2]), seen).is_err());
        assert!(servers(&shown(&rows[..3]), seen).is_err());
        assert!(servers(&shown(&[]), "").is_err());
        let s = shown(&rows);
        assert_eq!(s.has(&["pcie  running", "dm  waiting  a"]), Ok(()));
        assert!(s.has(&["pcie  running", "2 processes"]).is_err());
        assert!(s.has(&["pcie  runnin"]).is_err());
    }
}
