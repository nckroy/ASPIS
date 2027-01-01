// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The target of what the log service keeps (C74a; ADR 0068, rules 1, 4 and
//! 5), `log-kept`, over `aspis-log-service`: the pages of its object, which a
//! tool on another computer reads too, and the cursor that a reader gives
//! back.
//!
//! Octet 0 of an input, modulo 2, picks what the rest is:
//!
//! - **0, a writer's place by a script:** steps ([`op`]) that begin pages and
//!   stretches, put lines, repetitions and any frames into them, damage them,
//!   and read. The object has three stretches, so that the fourth takes the
//!   place of the first, whose pages stay there.
//!   A reader goes on from its cursor in calls of a few pages each, and all
//!   its calls together must give what [`crate::log_kept_model`] says, which
//!   reads all pages at once. The newest page is found as the model finds it,
//!   for each half that the log service may have left.
//! - **1, one of the other pages:** the object's first, the boots, the names,
//!   a crash record's four, or those of who read. The octets that an input
//!   puts there get their checks made right if it says so, or no input would
//!   come past a check. The model reads the same, and what was read is
//!   written and read again.
//!
//! Each check takes what the library gave, so `tests/oracles.rs` can hand it
//! a wrong result and show that it fails.

use std::collections::{BTreeMap, BTreeSet};

use aspis_interfaces::aspis::log::v1::MINOR;
use aspis_log_service::{
    boots::Boots,
    crash,
    form::{self, KERNEL, Key, Layout, Page, Rows, Stored, Stretches},
    limits,
    names::Names,
    view::{self, Cursor, Ends, Pages},
    who::Who,
};
use idl_rt::wire::{DecodeCx, EncodeCx, Mode, Writer, decode_all};

use crate::{
    log_kept_model::{self as model, Begins, HEAD, PAGE, Place},
    log_target::{RIGHT, is_record},
};

/// The longest input.
pub const KEPT_MAX: usize = 4_096;

/// The writer whose place it is, the first with a small one.
const WRITER: usize = form::BIG;
/// The pages of its ring.
pub const COUNT: usize = 8;
/// The stretches of the object, and the writer's pages in each.
const PLACES: usize = 3;
const EACH: usize = 10;
const LAYOUT: Layout = Layout::SMALL.with(PLACES as u32);

/// The steps of a script, each an octet, modulo [`op::COUNT`](self::op), and
/// what it takes. Those that write take a half first, modulo 2.
pub mod op {
    /// Begins the half's next page, if the newest stretch has another one.
    /// Takes its day, which counts from that stretch's first.
    pub const PAGE: u8 = 0;
    /// A line after the last of its page, with the next number. Takes how
    /// many numbers are left out, and which of the right records it has.
    pub const LINE: u8 = 1;
    /// A repetition of the line before. Takes how often.
    pub const REPEAT: u8 = 2;
    /// Any frame. Takes its kind, the length of its body, and the body.
    pub const FRAME: u8 = 3;
    /// A line of any octets. Takes how many, and them.
    pub const TEXT: u8 = 4;
    /// Changes an octet of a page. Takes which page of the ring or of all
    /// stretches, 2 octets for where, and what it is xored with.
    pub const DAMAGE: u8 = 5;
    /// A page with a right head of any number. Takes which page, and 8
    /// octets, of which 0 is for a blank page.
    pub const HEAD: u8 = 6;
    /// The next boot, whose numbers begin anew. Its half isn't used.
    pub const BOOT: u8 = 7;
    /// Sets the number of the last record. Takes 8 octets. Its half isn't
    /// used.
    pub const NUMBER: u8 = 8;
    /// Reads all that comes after the cursor. The first octet is how many
    /// pages a call may look at, modulo 16, and 2 more. Takes how many lines
    /// a call takes at most.
    pub const READ: u8 = 9;
    /// Any cursor. Takes 4, 8, 8, 8 and 8 octets. Its half isn't used.
    pub const CURSOR: u8 = 10;
    /// The first cursor again. Its half isn't used.
    pub const ANEW: u8 = 11;
    /// Begins a new stretch. The first octet modulo 4 is how many are left
    /// out. With 4 its first page is damaged, and with 8 the third page
    /// forgets where the writer was. Takes nothing else.
    pub const STRETCH: u8 = 12;
    /// How many there are.
    pub const COUNT: u8 = 13;
}

/// The most steps of a script, and the most lines that it puts.
const STEPS: usize = 256;

/// The pages that mode 1 may be about.
pub mod about {
    pub const FORM: u8 = 0;
    pub const BOOTS: u8 = 1;
    pub const NAMES: u8 = 2;
    pub const RECORD: u8 = 3;
    pub const WHO: u8 = 4;
    /// How many there are.
    pub const COUNT: u8 = 5;
}

kinds! {
    /// What `log-kept` reaches.
    pub const KEPT_KINDS = [
        "line", "line-dropped", "read", "nothing", "in-parts", "repeated", "lost",
        "over-both-halves", "ends", "ends-any", "ends-none",
        "boots", "anchor", "no-boots", "names", "no-names", "bound", "former", "mark",
        "record-boot", "record-end", "no-record", "report", "report-damaged", "copied",
        "who", "nobody", "stretch", "stretch-again", "stretch-lost", "days", "was",
    ];
    /// What the first page is.
    pub fn form_kind(form: Option<(bool, u32)>) {
        None => "no-form",
        Some((false, _)) => "form-small",
        Some((true, _)) => "form-large",
    }
    /// What a page of lines begins with.
    pub fn begins_kind(begins: Begins) {
        Begins::Blank => "page-blank",
        Begins::Wrong => "page-wrong",
        Begins::Number(_) => "page",
    }
}

/// The octets of an input, one after another. Past the end there are none.
struct Input<'a>(&'a [u8]);

impl<'a> Input<'a> {
    fn octet(&mut self) -> Option<u8> {
        let (first, rest) = self.0.split_first()?;
        self.0 = rest;
        Some(*first)
    }

    /// An octet, or 0 past the end.
    fn one(&mut self) -> usize {
        usize::from(self.octet().unwrap_or(0))
    }

    fn some(&mut self, most: usize) -> &'a [u8] {
        let (now, later) = self.0.split_at(most.min(self.0.len()));
        self.0 = later;
        now
    }

    /// An integer of `len` octets, the most significant first.
    fn number(&mut self, len: usize) -> u64 {
        self.some(len).iter().fold(0, |n, b| n << 8 | u64::from(*b))
    }
}

/// Some runs of pages of the object, each from one number on. It counts how
/// often it is read.
pub struct Kept {
    runs: Vec<(u32, Vec<Vec<u8>>)>,
    /// Below this number all other pages are blank. Nobody may read any
    /// further.
    blank: u32,
    looks: usize,
}

impl Kept {
    /// One run, beside which nobody may read.
    pub fn new(first: u32, pages: Vec<Vec<u8>>) -> Kept {
        Kept {
            runs: vec![(first, pages)],
            blank: 0,
            looks: 0,
        }
    }

    /// The page at this place of a run, in the object.
    fn at(&self, (run, i): (usize, usize)) -> u32 {
        self.runs[run].0 + i as u32
    }
}

impl Pages for Kept {
    type Error = core::convert::Infallible;

    fn page(&mut self, page: u32, into: &mut Page) -> Result<(), Self::Error> {
        self.looks += 1;
        let mut runs = self.runs.iter();
        let found = runs.find_map(|(first, pages)| {
            let i = page.checked_sub(*first)?;
            pages.get(i as usize)
        });
        match found {
            Some(found) => into.copy_from_slice(found),
            None => {
                assert!(page < self.blank, "page {page} isn't one of these");
                into.fill(0);
            }
        }
        Ok(())
    }
}

/// Without the error that never comes.
fn sure<T>(result: Result<T, core::convert::Infallible>) -> T {
    let Ok(it) = result;
    it
}

/// A line as the crate reads it, in the model's words.
pub fn line(l: &Stored<'_>) -> model::Line {
    let mut written = vec![0; PAGE];
    let mut w = Writer::new(&mut written);
    l.written
        .encode(&mut w, &EncodeCx::ANY)
        .expect("it was read");
    let length = w.len();
    written.truncate(length);
    let key = |k: Key| (k.boot, k.sequence, k.observed);
    model::Line {
        key: key(l.key),
        last: key(l.last),
        lost: l.lost,
        repeated: l.repeated,
        written,
    }
}

/// Holds the ends of a half to the model's. `looks` is how often it was read.
pub fn check_ends(want: Option<(u64, u64)>, got: Ends, looks: usize) -> &'static str {
    assert!(looks <= 2 * COUNT + 3, "{looks} looks to find the ends");
    if let Some(want) = want {
        assert_eq!((got.oldest, got.newest), want, "other ends");
        return if want.1 == 0 { "ends-none" } else { "ends" };
    }
    // Whatever the pages say, the numbers belong together.
    if got.newest > 0 {
        let count = COUNT as u64;
        assert!(got.newest >= count && got.newest <= model::HIGHEST);
        assert!(got.oldest >= count && got.oldest <= got.newest);
        assert!(got.newest - got.oldest < count);
    }
    "ends-any"
}

/// The same for the day's half.
pub fn check_days(want: Option<(u64, u64)>, got: Ends, looks: usize) -> &'static str {
    assert!(
        looks <= PLACES * (2 * EACH + 3),
        "{looks} looks for the ends"
    );
    if let Some(want) = want {
        assert_eq!((got.oldest, got.newest), want, "other ends");
        return if want.1 == 0 { "ends-none" } else { "ends" };
    }
    assert!(got.newest == 0 || got.oldest <= got.newest);
    "ends-any"
}

/// Holds the table of the stretches to the model's, which has the stretch of
/// each place.
pub fn check_stretches(want: &[Option<u32>], got: &Stretches) {
    let all: Vec<_> = (0..want.len()).map(|place| got.at(place)).collect();
    assert_eq!(all, want, "other stretches");
    for (place, stretch) in want.iter().enumerate() {
        if let Some(stretch) = stretch {
            assert_eq!(got.find(*stretch), Some(place), "a stretch elsewhere");
        }
    }
    let newest = want.iter().flatten().max();
    assert_eq!(got.newest().map(|(_, s)| s), newest.copied());
}

/// Holds one call to its bounds. It says whether there may be more.
pub fn check_call(looks: usize, may_look: usize, lines: usize, most: usize) {
    assert!(looks <= may_look, "{looks} pages looked at");
    assert!(lines <= most, "{lines} lines");
}

/// Holds what all calls gave to the model's.
pub fn check_lines(want: &[model::Line], got: &[model::Line]) {
    let differs = got.iter().zip(want).position(|(a, b)| a != b);
    assert_eq!(differs, None, "another line");
    assert_eq!(got.len(), want.len(), "another count of lines");
}

/// The `log-kept` target's entry.
pub fn log_kept(data: &[u8]) {
    kept_kinds(data);
}

/// The kinds an input reaches.
pub fn kept_kinds(data: &[u8]) -> Vec<&'static str> {
    let mut input = Input(data);
    let kinds = match input.octet().map(|mode| mode % 2) {
        None => BTreeSet::new(),
        Some(0) => Script::new().run(&mut input),
        Some(_) => other(&mut input),
    };
    kinds.into_iter().collect()
}

/// Where the next frame of a half goes.
#[derive(Clone, Copy)]
struct Now {
    /// The run of its newest page, and the page's place in that.
    page: (usize, usize),
    /// The page's number.
    number: u64,
    /// The octet. [`PAGE`] if no page was begun yet.
    at: usize,
    /// No page of the newest stretch was begun yet.
    fresh: bool,
}

/// Mode 0: a writer's place. Its first runs of pages are those in the
/// stretches, by place, then comes the ring, and then the kernel's first page
/// of each stretch.
struct Script {
    place: Kept,
    now: [Now; 2],
    /// The stretch of each place, as the log service would have it in memory.
    stretches: [Option<u32>; PLACES],
    /// The newest page of the day's half, or 0.
    newest_day: u64,
    /// The same when the newest stretch began, if the third page has it.
    was: Option<u64>,
    /// Nothing was damaged, so that `was` is right.
    whole: bool,
    /// The boot and the number of the last line.
    boot: u32,
    number: u64,
    cursor: Cursor,
    kinds: BTreeSet<&'static str>,
    /// The grammar is asked once about the same octets.
    known: BTreeMap<Vec<u8>, bool>,
}

/// The runs of the ring, and of the kernel's first pages.
const RING: usize = PLACES;
const FIRSTS: usize = PLACES + 1;

impl Script {
    fn new() -> Script {
        let blank = |count| vec![vec![0; PAGE]; count];
        let run = |writer, place| LAYOUT.day(writer, place, None).first;
        let days = (0..PLACES).map(|place| (run(WRITER, place), blank(EACH)));
        let ring = (LAYOUT.recent(WRITER).first, blank(COUNT));
        let firsts = (0..PLACES).map(|place| (run(KERNEL, place), blank(1)));
        let nothing = |page, count: usize| Now {
            page,
            number: count as u64 - 1,
            at: PAGE,
            fresh: true,
        };
        let mut script = Script {
            place: Kept {
                runs: days.chain([ring]).chain(firsts).collect(),
                blank: LAYOUT.pages(),
                looks: 0,
            },
            now: [nothing((0, 0), EACH), nothing((RING, 0), COUNT)],
            stretches: [None; PLACES],
            newest_day: 0,
            was: None,
            whole: true,
            boot: 1,
            number: 0,
            cursor: Cursor::default(),
            kinds: BTreeSet::new(),
            known: BTreeMap::new(),
        };
        script.stretch(0, true);
        script
    }

    /// Begins a stretch in the place of none, or else of the oldest.
    fn stretch(&mut self, stretch: u32, whole: bool) {
        let places = self.stretches.iter().enumerate();
        let oldest = places.min_by_key(|(_, s)| **s);
        let place = oldest.map_or(0, |(place, _)| place);
        self.kinds.insert("stretch");
        if self.stretches[place].is_some() {
            self.kinds.insert("stretch-again");
        }
        self.was = Some(self.newest_day);
        self.stretches[place] = Some(stretch);
        let count = u64::from(LAYOUT.day(KERNEL, place, None).count);
        let run = FIRSTS + place;
        let number = (u64::from(stretch) + 1) * count;
        let head = model::head(self.place.at((run, 0)), number, stretch * model::DAYS);
        let page = &mut self.place.runs[run].1[0];
        page.fill(0);
        page[..HEAD].copy_from_slice(&head);
        if !whole {
            page[9] ^= 1;
            self.whole = false;
            self.kinds.insert("stretch-lost");
        }
        self.now[0] = Now {
            page: (place, 0),
            number: (u64::from(stretch) + 1) * EACH as u64 - 1,
            at: PAGE,
            fresh: true,
        };
    }

    fn run(mut self, input: &mut Input<'_>) -> BTreeSet<&'static str> {
        for _ in 0..STEPS {
            let Some(step) = input.octet() else { break };
            let first = input.one();
            self.step(step % op::COUNT, first, input);
        }
        self.read(16, 64);
        self.cursor = Cursor::default();
        self.read(2, 5);
        let (_, days) = self.days();
        let ring = [self.ring()];
        let all = days.iter().chain(&ring).flat_map(|half| {
            let begins = (0..half.pages.len()).map(|i| begins_kind(half.begins(i)));
            begins.collect::<Vec<_>>()
        });
        let mut kinds: BTreeSet<_> = all.collect();
        kinds.append(&mut self.kinds);
        kinds
    }

    /// The page of a half that is written now: its run and its place there,
    /// its number in the object, and its number in the half.
    fn newest(&self, half: usize) -> ((usize, usize), u32, u64) {
        let now = self.now[half];
        (now.page, self.place.at(now.page), now.number)
    }

    fn page(&mut self, (run, i): (usize, usize)) -> &mut Vec<u8> {
        &mut self.place.runs[run].1[i]
    }

    /// Puts a frame after the last one, if it has room.
    fn put(&mut self, half: usize, kind: u8, body: &[u8]) -> bool {
        let (i, page, number) = self.newest(half);
        let at = self.now[half].at;
        let frame = model::frame(page, number, at, kind, body);
        let to = self.page(i).get_mut(at..at + frame.len());
        let Some(to) = to else { return false };
        to.copy_from_slice(&frame);
        self.now[half].at += frame.len();
        true
    }

    /// A line of these octets, by the crate if they are a record.
    fn line(&mut self, half: usize, lost: u32, record: &[u8]) {
        self.number = self.number.saturating_add(1);
        let key = Key {
            boot: self.boot,
            sequence: self.number,
            observed: self.number.wrapping_mul(100),
        };
        let body = [
            &key.boot.to_be_bytes()[..],
            &key.sequence.to_be_bytes(),
            &key.observed.to_be_bytes(),
            &lost.to_be_bytes(),
            record,
        ]
        .concat();
        let mut cx = DecodeCx::new(MINOR, Mode::Tolerant, 0);
        let written = decode_all(record, &mut cx, form_written);
        // The crate writes the same frame as the model.
        let ours = written.ok().map(|written| {
            let (i, page, number) = self.newest(half);
            let mut to: Page = self.page(i)[..].try_into().expect("a page");
            let seed = model::frame_seed(page, number, 0);
            let at = self.now[half].at;
            let end = form::put_line(&mut to, seed, at, key, lost, &written);
            (i, end, to)
        });
        let put = self.put(half, 1, &body);
        self.kinds.insert(if put { "line" } else { "line-dropped" });
        if let Some((i, end, page)) = ours {
            assert_eq!(end, put.then_some(self.now[half].at), "a line's end");
            assert!(!put || page[..] == self.page(i)[..], "a line");
        }
    }

    fn step(&mut self, step: u8, first: usize, input: &mut Input<'_>) {
        let half = first % 2;
        match step {
            op::PAGE => {
                let day = input.one() as u32;
                let (count, day) = if half == 0 {
                    let first = self.newest_stretch() * model::DAYS;
                    (EACH, first + day % model::DAYS)
                } else {
                    (COUNT, day)
                };
                let now = &mut self.now[half];
                let next = now.number.saturating_add(1);
                let i = (next % count as u64) as usize;
                if half == 0 && i == 0 && !now.fresh {
                    // The stretch has no other page.
                    return;
                }
                *now = Now {
                    page: (now.page.0, i),
                    number: next,
                    at: HEAD,
                    fresh: false,
                };
                if half == 0 {
                    self.newest_day = next;
                }
                let (i, page, number) = self.newest(half);
                let head = model::head(page, number, day);
                self.page(i).fill(0);
                self.page(i)[..HEAD].copy_from_slice(&head);
            }
            op::LINE => {
                let lost = input.one() as u32;
                self.number = self.number.saturating_add(u64::from(lost));
                let record = &RIGHT[input.one() % RIGHT.len()];
                self.line(half, lost, record);
            }
            op::REPEAT => {
                let repeated = input.one() as u32;
                self.number = self.number.saturating_add(u64::from(repeated));
                let body = [
                    &repeated.to_be_bytes()[..],
                    &self.number.to_be_bytes(),
                    &self.number.wrapping_mul(100).to_be_bytes(),
                ]
                .concat();
                self.put(half, 2, &body);
            }
            op::FRAME => {
                let (kind, length) = (input.one() as u8, input.one());
                let body = input.some(length);
                self.put(half, kind, body);
            }
            op::TEXT => {
                let length = input.one();
                let record = input.some(length);
                self.line(half, 0, record);
            }
            op::DAMAGE => {
                let i = Script::some_page(half, input);
                let at = input.number(2) as usize % PAGE;
                self.page(i)[at] ^= input.one() as u8;
                self.whole = false;
            }
            op::HEAD => {
                let page = Script::some_page(half, input);
                let number = input.number(8);
                // The nearest number of this place.
                let (i, count) = (page.1 as u64, if half == 0 { EACH } else { COUNT });
                let number = number - number % count as u64;
                let number = number.checked_add(i).unwrap_or(i);
                // In a stretch, its first day.
                let day = match half {
                    0 => (number / count as u64).saturating_sub(1) as u32,
                    _ => 0,
                };
                let day = day.wrapping_mul(model::DAYS);
                let head = model::head(self.place.at(page), number, day);
                self.page(page).fill(0);
                self.whole = false;
                if number >= count as u64 {
                    self.page(page)[..HEAD].copy_from_slice(&head);
                    self.now[half] = Now {
                        page,
                        number,
                        at: HEAD,
                        fresh: false,
                    };
                }
            }
            op::BOOT => (self.boot, self.number) = (self.boot.saturating_add(1), 0),
            op::NUMBER => self.number = input.number(8),
            op::READ => {
                let most = input.one() % 64 + 1;
                self.read(first % 16 + 2, most);
            }
            op::CURSOR => {
                self.cursor = Cursor {
                    key: Key {
                        boot: input.number(4) as u32,
                        sequence: input.number(8),
                        observed: input.number(8),
                    },
                    pages: [input.number(8), input.number(8)],
                }
            }
            op::STRETCH => {
                let next = self.newest_stretch() + 1 + first as u32 % 4;
                self.stretch(next, first & 4 == 0);
                if first & 8 != 0 {
                    self.was = None;
                }
            }
            _ => self.cursor = Cursor::default(),
        }
    }

    fn newest_stretch(&self) -> u32 {
        self.stretches.iter().flatten().max().copied().unwrap_or(0)
    }

    /// Any page of the ring, or of the stretches.
    fn some_page(half: usize, input: &mut Input<'_>) -> (usize, usize) {
        let i = input.one();
        match half {
            0 => (i / EACH % PLACES, i % EACH),
            _ => (RING, i % COUNT),
        }
    }

    fn ring(&self) -> model::Half<'_> {
        let (first, pages) = &self.place.runs[RING];
        model::Half {
            first: *first,
            pages,
            stretch: None,
        }
    }

    /// The stretch of each place, as the pages say it, and the writer's pages
    /// in each, from the oldest to the newest.
    fn days(&self) -> (Vec<Option<u32>>, Vec<model::Half<'_>>) {
        let mut all: Vec<Option<u32>> = Vec::new();
        let count = u64::from(LAYOUT.day(KERNEL, 0, None).count);
        for place in 0..PLACES {
            let (at, kernel) = &self.place.runs[FIRSTS + place];
            let (first, own) = &self.place.runs[place];
            let own = (&own[0][..], *first, EACH as u64);
            let stretch = model::stretch_at((&kernel[0], *at, count), &[own]);
            // One that another place has already isn't here.
            all.push(stretch.filter(|s| !all.contains(&Some(*s))));
        }
        let mut days: Vec<_> = (0..PLACES)
            .filter(|place| all[*place].is_some())
            .map(|place| model::Half {
                first: self.place.runs[place].0,
                pages: &self.place.runs[place].1,
                stretch: all[place],
            })
            .collect();
        days.sort_by_key(|half| half.stretch);
        (all, days)
    }

    /// Reads all that comes after the cursor, in calls that look at so many
    /// pages, and take so many lines.
    fn read(&mut self, may_look: usize, most: usize) {
        let mut buffers = [[0; PAGE]; 2];
        let found = sure(view::stretches(&mut self.place, &LAYOUT, &mut buffers[0]));
        check_stretches(&self.days().0, &found);
        let [day, ring] = Rows::both(LAYOUT, WRITER, &found);
        let mut find = |rows: &Rows<'_>, was| {
            self.place.looks = 0;
            let ends = view::find_newest(&mut self.place, rows, was, &mut buffers[0]);
            (sure(ends), self.place.looks)
        };
        let (days, looks) = find(&day, None);
        let (recent, ring_looks) = find(&ring, None);
        // What the third page says saves looks, and changes nothing.
        if let Some(was) = self.was.filter(|_| self.whole) {
            let (again, fewer) = find(&day, Some(was));
            assert_eq!(again, days, "the third page leads elsewhere");
            assert!(fewer <= looks, "{fewer} looks, and {looks} without it");
        }
        let want = model::days_ends(&self.days().1);
        self.kinds.insert(check_days(want, days, looks));
        let want = self.ring().ends();
        self.kinds.insert(check_ends(want, recent, ring_looks));
        let halves = [(day, days), (ring, recent)];
        let ends = halves.map(|(_, ends)| (ends.oldest, ends.newest));
        let key = self.cursor.key;
        let key = (key.boot, key.sequence, key.observed);
        let mut known = std::mem::take(&mut self.known);
        let mut ask = |octets: &[u8]| {
            if let Some(is) = known.get(octets) {
                return *is;
            }
            let is = is_record(octets);
            known.insert(octets.to_vec(), is);
            is
        };
        let (_, stretches) = self.days();
        let from = self.cursor.pages;
        let want = model::after([&stretches, &[self.ring()]], ends, key, from, &mut ask);
        self.known = known;
        let mut got = Vec::new();
        // Each call but the last takes a line, or goes on to another page.
        let bound = want.len() + COUNT + PLACES * EACH + 2;
        let mut calls = 0;
        loop {
            calls += 1;
            assert!(calls <= bound, "the reader comes to no end");
            let before = got.len();
            self.place.looks = 0;
            let cursor = &mut self.cursor;
            let place = &mut self.place;
            let more = view::lines(place, halves, cursor, may_look, &mut buffers, |l| {
                if got.len() - before == most {
                    return false;
                }
                got.push(line(l));
                true
            });
            check_call(self.place.looks, may_look, got.len() - before, most);
            if !sure(more) {
                break;
            }
        }
        check_lines(&want, &got);
        let mut found = |is: bool, kind| {
            if is {
                self.kinds.insert(kind);
            }
        };
        found(want.is_empty(), "nothing");
        found(!want.is_empty(), "read");
        found(calls > 1, "in-parts");
        found(want.iter().any(|l| l.repeated > 0), "repeated");
        found(want.iter().any(|l| l.lost > 0), "lost");
        let both = ends.iter().all(|e| e.1 > 0);
        found(both && want.len() > 1, "over-both-halves");
    }
}

use aspis_interfaces::aspis::log::v1::types::Written;

fn form_written<'a>(
    r: &mut idl_rt::wire::Reader<'a>,
    cx: &mut DecodeCx,
) -> Result<Written<'a>, idl_rt::wire::DecodeError> {
    Written::decode(r, cx)
}

/// Mode 1: one of the other pages. An octet says which, the next has which
/// slot or page of its kind, and whether the checks are made right: they are
/// if it is even. Then come patches: 2 octets for where, one for how many,
/// and as many.
fn other(input: &mut Input<'_>) -> BTreeSet<&'static str> {
    let about = input.one() as u8 % about::COUNT;
    let which = input.one();
    let (sealed, which) = (which.is_multiple_of(2), which / 2);
    let count = if about == about::RECORD {
        form::RECORD_PAGES
    } else {
        1
    };
    let mut octets = vec![0; count * PAGE];
    while !input.0.is_empty() {
        let at = input.number(2) as usize % octets.len();
        let length = input.one();
        for (to, from) in octets[at..].iter_mut().zip(input.some(length)) {
            *to = *from;
        }
    }
    let slot = which % form::RECORDS;
    let n = which % form::WHO_PAGES;
    let places = match about {
        about::FORM => vec![model::FORM],
        about::BOOTS => model::boot_places(),
        about::NAMES => model::names_places(),
        about::RECORD => model::record_places(slot).to_vec(),
        _ => model::who_places(n),
    };
    if sealed {
        for place in &places {
            model::seal(&mut octets, place);
        }
    }
    let page: &Page = octets.first_chunk().expect("a page");
    match about {
        about::FORM => [check_form(model::form(page), Layout::read(page))].into(),
        about::BOOTS => check_boots(&model::boots(page), &Boots::read(page)),
        about::NAMES => check_names(&model::names(page), &Names::read(page)),
        about::RECORD => {
            let first = Layout::SMALL.record(slot);
            let pages = octets.chunks(PAGE).map(<[u8]>::to_vec).collect();
            let want = model::record(&octets, slot);
            check_record(want.as_ref(), &mut Kept::new(first, pages), slot)
        }
        _ => check_who(page, n, &places),
    }
}

/// Holds the object's first page to the model's.
pub fn check_form(want: Option<(bool, u32)>, got: Option<Layout>) -> &'static str {
    let layout = want.map(|(large, stretches)| {
        let least = if large { Layout::LARGE } else { Layout::SMALL };
        least.with(stretches)
    });
    assert_eq!(got, layout, "another form");
    if let Some(layout) = got {
        let mut page = [0; PAGE];
        layout.write(&mut page);
        assert_eq!(model::form(&page), want, "a form written again");
    }
    form_kind(want)
}

/// Holds the boots to the model's.
pub fn check_boots(want: &[model::Boot], got: &Boots) -> BTreeSet<&'static str> {
    let all: Vec<_> = got.iter().map(boot).collect();
    assert_eq!(all, want, "other boots");
    let mut page = [0; PAGE];
    got.write(&mut page);
    assert_eq!(model::boots(&page), want, "boots written again");
    for (boot, want) in got.iter().zip(want) {
        for count in [0, 1, boot.start, boot.last, boot.last / 2, u64::MAX] {
            let date = model::date(want, count);
            assert_eq!(boot.date_at(count), date, "another date");
            if date.is_some() {
                assert_eq!(got.newest_date(boot.number, count), date);
            }
            // It never runs over, and nothing goes in a time without a date.
            boot.ran_at(count);
            let known = got.newest_date(boot.number, count).is_some();
            for days in [limits::LEAST_DAYS, limits::KEEP_DAYS, limits::MOST_DAYS] {
                let gone = got.expired(boot.number, count, i64::MAX, days);
                assert!(known || !gone, "erased, though nobody knows how old it is");
                let gone = got.expired(boot.number, count, i64::MIN, days);
                assert!(!gone, "newer than now");
            }
        }
    }
    for count in [0, want.last().map_or(0, |b| b.last), u64::MAX] {
        let date = want.last().and_then(|b| model::date(b, count));
        match got.sure_date(count) {
            Some(Ok(sure)) => assert_eq!(Some(sure), date, "sure of another date"),
            Some(Err(jump)) => assert!(date.is_some() && jump > 0, "no jump"),
            None => {}
        }
    }
    let mut kinds = BTreeSet::from([if want.is_empty() { "no-boots" } else { "boots" }]);
    if want.iter().any(|b| b.anchor.is_some()) {
        kinds.insert("anchor");
    }
    kinds
}

fn boot(b: &aspis_log_service::boots::Boot) -> model::Boot {
    model::Boot {
        number: b.number,
        start: b.start,
        last: b.last,
        frequency: b.frequency,
        ran_before: b.ran_before,
        anchor: b.anchor.map(|a| (a.at, a.seconds)),
    }
}

/// Holds the third page to the model's.
pub fn check_names(want: &model::Names, got: &Names) -> BTreeSet<&'static str> {
    let read = |names: &Names| {
        let all = (0..form::PLACES).map(|i| names.get(i + form::BIG).map(str::to_owned));
        model::Names {
            names: all.collect(),
            bound: (names.bound.below, names.bound.before),
            formers: names
                .formers
                .map(|f| f.map(|f| (f.authority.octets(), f.boot, f.at, f.date))),
            mark: names
                .mark
                .map(|(boot, words)| (boot, words.as_str().to_owned())),
            days: names.days,
            was: names.was.map(|was| model::Was {
                stretch: was.stretch,
                stale: was.stale,
                writers: was
                    .writers
                    .iter()
                    .map(|w| (w.page, w.last.0, w.last.1))
                    .collect(),
            }),
        }
    };
    assert_eq!(read(got), *want, "other names");
    for (i, name) in want.names.iter().enumerate() {
        if let Some(name) = name {
            assert_eq!(got.find(name), Some(i + form::BIG), "another place");
        }
    }
    let mut page = [0; PAGE];
    got.write(&mut page);
    // An entry of zeros alone is none, so one that says nothing but zeros
    // goes.
    let mut again = want.clone();
    for former in &mut again.formers {
        *former = former.filter(|f| *f != ([0; 16], 0, 0, None));
    }
    again.mark = again
        .mark
        .filter(|(boot, words)| *boot > 0 || !words.is_empty());
    assert_eq!(model::names(&page), again, "names written again");
    let some = want.names.iter().any(Option::is_some);
    let mut kinds = BTreeSet::from([if some { "names" } else { "no-names" }]);
    let parts = [
        (want.bound != (0, None), "bound"),
        (want.formers.iter().any(Option::is_some), "former"),
        (want.mark.is_some(), "mark"),
        (want.days.is_some(), "days"),
        (want.was.is_some(), "was"),
    ];
    kinds.extend(parts.iter().filter(|(is, _)| *is).map(|(_, kind)| *kind));
    kinds
}

/// Holds a crash record and its report to the model's.
pub fn check_record(
    want: Option<&model::Record>,
    pages: &mut Kept,
    slot: usize,
) -> BTreeSet<&'static str> {
    let layout = Layout::SMALL;
    let mut first = [0; PAGE];
    let got = sure(view::record(pages, &layout, slot, &mut first));
    let mut report = vec![0; limits::REPORT + 1];
    let mut buffer = [0; PAGE];
    let Some(want) = want else {
        assert_eq!(got, None, "a record that is none");
        let none = sure(view::report(
            pages,
            &layout,
            slot,
            0,
            0,
            &mut report,
            &mut buffer,
        ));
        assert_eq!(none, None, "a report of no record");
        return ["no-record"].into();
    };
    let got = got.expect("a record");
    assert_eq!(
        (got.number, got.kind == crash::Kind::Boot, got.run, got.boot),
        (want.number, want.is_boot, want.run, want.boot)
    );
    assert_eq!((got.observed, got.sequence), (want.observed, want.sequence));
    assert_eq!(
        (got.name, got.summary, got.copied),
        (&want.name[..], &want.summary[..], &want.copied[..])
    );
    // The report, whole and in parts, the last of which is past its end.
    let number = got.number;
    let mut whole = Vec::new();
    for part in [limits::REPORT + 1, 1000] {
        whole.clear();
        for _ in 0..=want.report.len() / part + 1 {
            let from = whole.len();
            let into = &mut report[..part];
            let read = view::report(pages, &layout, slot, number, from, into, &mut buffer);
            let read = sure(read).expect("its report");
            whole.extend_from_slice(&report[..read]);
        }
        assert_eq!(whole, want.report, "another report");
    }
    assert_eq!(view::report_is_whole(&got, &whole), want.whole);
    let other = number.wrapping_add(1);
    let none = sure(view::report(
        pages,
        &layout,
        slot,
        other,
        0,
        &mut report,
        &mut buffer,
    ));
    assert_eq!(none, None, "the report of another record");
    // Written again, and read by the model.
    let mut again = pages.runs[0].1.concat();
    let mut page = [0; PAGE];
    got.write(&mut page, slot);
    crash::put_report(&mut page, 0, &whole);
    again[..PAGE].copy_from_slice(&page);
    assert_eq!(model::record(&again, slot).as_ref(), Some(want));
    let mut kinds = BTreeSet::from([if want.is_boot {
        "record-boot"
    } else {
        "record-end"
    }]);
    if !want.copied.is_empty() {
        kinds.insert("copied");
    }
    if !want.report.is_empty() {
        kinds.insert(if want.whole {
            "report"
        } else {
            "report-damaged"
        });
    }
    kinds
}

/// Holds a page of who read to the model's.
fn check_who(page: &Page, n: usize, places: &[Place]) -> BTreeSet<&'static str> {
    let mut who = Who::new();
    *who.page_mut(n).expect("one of the pages") = *page;
    let mut kinds = BTreeSet::new();
    for (i, place) in places.iter().enumerate() {
        let want = model::who(page, place);
        let got = who.get(n * places.len() + i);
        kinds.insert(check_reader(want.as_ref(), got));
    }
    // Whoever comes is counted, whatever the page says of others.
    let before = places.iter().filter_map(|p| model::who(page, p)).count();
    who.count("a new reader", 7, 8, 9, false);
    who.count("a new reader", 7, 9, 10, true);
    let all = (0..aspis_log_service::who::ENTRIES).filter_map(|i| who.get(i));
    let mut own = 0;
    let mut count = 0;
    for r in all {
        count += 1;
        own += usize::from(r.label == "a new reader" && r.day == 7);
    }
    let was = places
        .iter()
        .filter_map(|p| model::who(page, p))
        .filter(|w| w.0 == "a new reader" && w.1 == 7)
        .count();
    assert_eq!(own, was.max(1), "one entry for a reader and a day");
    assert_eq!(count, before + usize::from(was == 0), "somebody was lost");
    kinds
}

/// Holds one entry of who read to the model's.
pub fn check_reader(
    want: Option<&model::Who>,
    got: Option<aspis_log_service::who::Reader<'_>>,
) -> &'static str {
    let got = got.map(|r| {
        let label = r.label.to_owned();
        (label, r.day, r.boot, r.first, r.bound, r.refused)
    });
    assert_eq!(got.as_ref(), want, "another reader");
    if want.is_some() { "who" } else { "nobody" }
}

/// The generated seeds.
pub fn kept_seeds() -> Vec<(String, Vec<u8>)> {
    let page = |half: u8| vec![op::PAGE, half, 3];
    let put = |half: u8, lost: u8, which: u8| vec![op::LINE, half, lost, which];
    let repeat = |half: u8, n: u8| vec![op::REPEAT, half, n];
    let read = |look: u8, most: u8| vec![op::READ, look, most];
    let damage = |half: u8, page: u8, at: u16, by: u8| {
        [&[op::DAMAGE, half, page][..], &at.to_be_bytes(), &[by]].concat()
    };
    let head = |half: u8, i: u8, n: u64| [&[op::HEAD, half, i][..], &n.to_be_bytes()].concat();
    let boot = || vec![op::BOOT, 0];
    let number = |n: u64| [&[op::NUMBER, 0][..], &n.to_be_bytes()].concat();
    let cursor = |boot: u32, n: u64, day: u64, recent: u64| {
        let mut all = vec![op::CURSOR, 0];
        all.extend(boot.to_be_bytes());
        for n in [n, 0, day, recent] {
            all.extend(n.to_be_bytes());
        }
        all
    };
    let frame = |half: u8, kind: u8, body: &[u8]| {
        [&[op::FRAME, half, kind, body.len() as u8][..], body].concat()
    };
    let stretch = |how: u8| vec![op::STRETCH, how];
    let text = |half: u8, text: &[u8]| [&[op::TEXT, half, text.len() as u8][..], text].concat();
    let script = |steps: &[Vec<u8>]| [&[0][..], &steps.concat()].concat();
    // Lines that go by turns into both halves.
    let turns = |n: u8| {
        (0..n)
            .flat_map(|i| put(i / 3 % 2, 0, i))
            .collect::<Vec<u8>>()
    };
    // So many pages of a half, each with two lines.
    let pages = |half: u8, n: u8| {
        let one = [page(half), put(half, 0, 0), put(half, 1, 1)].concat();
        one.repeat(usize::from(n))
    };

    // The other pages.
    let patch = |at: usize, octets: &[u8]| {
        let mut all = Vec::new();
        for (i, part) in octets.chunks(255).enumerate() {
            all.extend(((at + i * 255) as u16).to_be_bytes());
            all.push(part.len() as u8);
            all.extend_from_slice(part);
        }
        all
    };
    let other = |about: u8, which: u8, patches: &[Vec<u8>]| {
        [&[1, about, which][..], &patches.concat()].concat()
    };
    let string = |s: &str| [&(s.len() as u32).to_be_bytes()[..], s.as_bytes()].concat();
    let form = |sizes: [u32; 4]| {
        let sizes = sizes.map(u32::to_be_bytes).concat();
        patch(4, &[b"ASPISLOG", &[0, 2][..], &sizes].concat())
    };
    let days = |days: u32| patch(2064, &days.to_be_bytes());
    let was = |number: u32, stale: u8| {
        let writers = (0..38u8).flat_map(|n| [n; 20]).collect::<Vec<_>>();
        patch(
            2072,
            &[&number.to_be_bytes()[..], &[stale], &writers].concat(),
        )
    };
    let one_boot = |i: usize, n: u32, frequency: u32, anchor: Option<(u64, i64)>| {
        let (at, date) = anchor.unwrap_or((0, 0));
        let body = [
            &n.to_be_bytes()[..],
            &1000u64.to_be_bytes(),
            &9000u64.to_be_bytes(),
            &frequency.to_be_bytes(),
            &50u64.to_be_bytes(),
            &[u8::from(anchor.is_some())],
            &at.to_be_bytes(),
            &date.to_be_bytes(),
        ];
        patch(i * 60 + 4, &body.concat())
    };
    let name = |i: usize, name: &str| patch(i * 40 + 4, &string(name));
    let bound = |known: u8| {
        let all = [
            &5u32.to_be_bytes()[..],
            &[known],
            &1_800_000_000i64.to_be_bytes(),
        ];
        patch(1444, &all.concat())
    };
    let former = |n: usize, date: Option<i64>| {
        let body = [
            &[7 + n as u8; 16][..],
            &3u32.to_be_bytes(),
            &9u64.to_be_bytes(),
            &[u8::from(date.is_some())],
            &date.unwrap_or(0).to_be_bytes(),
        ];
        patch(1464 + 48 * n, &body.concat())
    };
    let mark = |words: &str| patch(1656, &[&[0, 0, 0, 4][..], &string(words)].concat());
    let record = |kind: u8, name: &str, summary: &str, report: &[u8], sum: u32| {
        let body = [
            &6u32.to_be_bytes()[..],
            &[kind, 0, 2],
            &3u32.to_be_bytes(),
            &77u64.to_be_bytes(),
            &12u64.to_be_bytes(),
            &(report.len() as u32).to_be_bytes(),
            &sum.to_be_bytes(),
            &string(name),
            &string(summary),
        ];
        [patch(4, &body.concat()), patch(1024, report)].concat()
    };
    let report = "the kernel panics\n".repeat(190);
    let report = report.as_bytes();
    let sum = model::check(0x5250, report);
    let reader = |i: usize, label: &str, day: u32| {
        let counts = [day, 2, 0, 500, 3, 1].map(u32::to_be_bytes).concat();
        patch(i * 96 + 4, &[counts, string(label)].concat())
    };
    let ended = "ended entry=time run=2 next=again what=it left";

    let mut seeds = vec![
        ("empty", script(&[read(0, 9)])),
        (
            "one-line",
            script(&[page(0), put(0, 0, 0), read(14, 64), read(0, 0)]),
        ),
        (
            "each-record",
            script(&[page(1), turns(3), put(1, 0, 3), put(1, 9, 4)]),
        ),
        (
            "both-halves",
            script(&[page(0), page(1), turns(24), read(0, 2)]),
        ),
        (
            "many-pages",
            script(&[pages(0, 5), pages(1, 7), read(0, 0), read(14, 63)]),
        ),
        (
            "around",
            script(&[pages(0, 8), read(0, 1), pages(0, 5), pages(1, 20)]),
        ),
        (
            "goes-on",
            script(&[
                page(0),
                turns(2),
                read(9, 9),
                put(0, 0, 1),
                read(9, 9),
                pages(0, 1),
            ]),
        ),
        (
            "repeated",
            script(&[
                page(0),
                put(0, 0, 0),
                repeat(0, 9),
                put(0, 0, 0),
                repeat(0, 1),
                repeat(0, 1),
                put(0, 0, 0),
            ]),
        ),
        (
            "repeated-since",
            script(&[
                page(0),
                put(0, 0, 0),
                read(9, 9),
                repeat(0, 9),
                read(9, 9),
                put(0, 0, 0),
                read(9, 9),
            ]),
        ),
        (
            "long-lines",
            script(&[page(0), put(0, 0, 2).repeat(9), page(0), put(0, 0, 2)]),
        ),
        (
            "boots",
            script(&[
                pages(0, 1),
                boot(),
                pages(1, 1),
                boot(),
                put(0, 0, 1),
                read(3, 3),
            ]),
        ),
        (
            "damaged-line",
            script(&[pages(0, 3), damage(0, 1, 60, 1), read(3, 3)]),
        ),
        (
            "damaged-head",
            script(&[
                pages(0, 3),
                damage(0, 1, 9, 1),
                pages(1, 9),
                damage(1, 0, 0, 7),
            ]),
        ),
        (
            "newest-damaged",
            script(&[pages(0, 11), damage(0, 2, 5, 1), read(1, 9)]),
        ),
        (
            "all-damaged",
            script(&[
                pages(0, 8),
                (0..8).flat_map(|i| damage(0, i, 30, 4)).collect(),
            ]),
        ),
        (
            "first-damaged",
            script(&[pages(0, 2), damage(0, 0, 4, 4), damage(0, 1, 4, 4)]),
        ),
        (
            "blank-between",
            script(&[pages(0, 6), head(0, 2, 0), read(5, 5)]),
        ),
        (
            "wild-head",
            script(&[pages(0, 6), head(0, 2, 1 << 40), put(0, 0, 1), read(5, 5)]),
        ),
        (
            "highest",
            script(&[head(0, 0, 1 << 62), put(0, 0, 0), head(1, 1, 1 << 62)]),
        ),
        (
            "last-number",
            script(&[head(1, 7, u64::MAX), put(1, 0, 0), page(1)]),
        ),
        (
            "out-of-order",
            script(&[
                page(0),
                number(50),
                put(0, 0, 0),
                number(5),
                put(0, 0, 0),
                number(60),
                put(0, 0, 1),
            ]),
        ),
        (
            "same-line-twice",
            script(&[page(0), page(1), put(0, 0, 0), number(0), put(1, 0, 1)]),
        ),
        (
            "numbers-end",
            script(&[page(0), number(u64::MAX - 1), put(0, 0, 0), put(0, 0, 0)]),
        ),
        (
            "any-frame",
            script(&[page(0), put(0, 0, 0), frame(0, 3, b"what"), put(0, 0, 0)]),
        ),
        (
            "short-line",
            script(&[page(0), frame(0, 1, &[0; 23]), put(0, 0, 0)]),
        ),
        (
            "short-repeat",
            script(&[page(0), put(0, 0, 0), frame(0, 2, &[0; 19]), put(0, 0, 0)]),
        ),
        (
            "no-record-in-it",
            script(&[page(0), text(0, b"no record"), put(0, 0, 0)]),
        ),
        (
            "a-record-as-text",
            script(&[page(0), text(0, &RIGHT[4]), put(0, 0, 0)]),
        ),
        (
            "cursor-ahead",
            script(&[
                pages(0, 4),
                cursor(9, 9, 9, 9),
                read(9, 9),
                vec![op::ANEW, 0],
                read(9, 9),
            ]),
        ),
        (
            "cursor-within",
            script(&[pages(0, 9), pages(1, 3), cursor(1, 6, 10, 0), read(1, 9)]),
        ),
        (
            "cursor-wild",
            script(&[pages(0, 9), cursor(0, u64::MAX, u64::MAX, 1), read(1, 9)]),
        ),
        (
            "stretches",
            script(&[
                pages(0, 3),
                stretch(0),
                pages(0, 2),
                pages(1, 2),
                stretch(2),
                pages(0, 9),
                read(0, 3),
            ]),
        ),
        (
            "stretch-full",
            script(&[pages(0, 12), stretch(0), pages(0, 11), read(1, 1)]),
        ),
        (
            "stretch-again",
            script(&[
                pages(0, 6),
                stretch(0),
                pages(0, 2),
                stretch(1),
                stretch(0),
                read(0, 9),
                pages(0, 2),
                read(9, 9),
                stretch(0),
            ]),
        ),
        (
            "stretch-quiet",
            script(&[pages(0, 2), stretch(0), stretch(0), read(4, 4)]),
        ),
        (
            "stretch-forgets",
            script(&[pages(0, 2), stretch(8), stretch(9), stretch(8)]),
        ),
        (
            "stretch-damaged",
            script(&[pages(0, 2), stretch(4), pages(0, 2), stretch(4), read(4, 4)]),
        ),
        (
            "stretch-damaged-again",
            script(&[
                pages(0, 2),
                stretch(0),
                pages(0, 1),
                stretch(0),
                stretch(4),
                read(4, 4),
            ]),
        ),
        (
            "stretch-gap",
            script(&[
                pages(0, 4),
                head(0, 1, 0),
                stretch(0),
                pages(0, 2),
                damage(0, 10, 9, 1),
                read(4, 4),
            ]),
        ),
        (
            "stretch-wiped",
            script(&[
                pages(0, 5),
                pages(1, 1),
                head(0, 1, 0),
                number(90),
                put(0, 0, 0),
                number(91),
                page(0),
                put(0, 0, 1),
                read(1, 1),
            ]),
        ),
        (
            "stretch-cursor",
            script(&[
                pages(0, 4),
                stretch(0),
                pages(0, 4),
                cursor(1, 3, 12, 0),
                read(1, 9),
                stretch(3),
                pages(0, 1),
                cursor(1, 3, 35, 0),
                read(1, 9),
            ]),
        ),
        ("form-small", other(about::FORM, 0, &[form([8, 32, 1, 1])])),
        (
            "form-large",
            other(about::FORM, 0, &[form([128, 512, 4, 366])]),
        ),
        ("form-odd", other(about::FORM, 0, &[form([8, 512, 1, 1])])),
        (
            "form-too-many",
            other(about::FORM, 0, &[form([8, 32, 1, 367])]),
        ),
        ("form-none", other(about::FORM, 0, &[form([8, 32, 1, 0])])),
        (
            "form-unsealed",
            other(about::FORM, 1, &[form([8, 32, 1, 1])]),
        ),
        (
            "boots-page",
            other(
                about::BOOTS,
                0,
                &[
                    one_boot(0, 1, 1000, None),
                    one_boot(1, 2, 1000, Some((5000, 1_800_000_000))),
                    one_boot(2, 2, 1, None),
                    one_boot(3, 9, 0, Some((u64::MAX, i64::MIN))),
                    one_boot(63, u32::MAX, 7, None),
                ],
            ),
        ),
        (
            "boots-back",
            other(
                about::BOOTS,
                0,
                &[one_boot(0, 5, 1, None), one_boot(1, 4, 1, None)],
            ),
        ),
        (
            "boots-none",
            other(about::BOOTS, 1, &[one_boot(0, 5, 1, None)]),
        ),
        (
            "names-page",
            other(
                about::NAMES,
                0,
                &[
                    name(0, "names"),
                    name(1, "time"),
                    name(35, "names"),
                    name(4, ""),
                    bound(1),
                    former(0, Some(1_790_000_000)),
                    former(1, None),
                    former(3, Some(-1)),
                    mark("a restart"),
                    days(365),
                    was(3, 1),
                ],
            ),
        ),
        (
            "names-days",
            other(about::NAMES, 0, &[days(7), was(u32::MAX, 0)]),
        ),
        (
            "names-days-odd",
            other(about::NAMES, 0, &[days(6), was(0, 1)]),
        ),
        (
            "names-odd",
            other(
                about::NAMES,
                0,
                &[bound(2), mark("a\0b"), name(3, "\u{fdd0}")],
            ),
        ),
        ("names-nobody", other(about::NAMES, 0, &[bound(0)])),
        (
            "record-boot",
            other(
                about::RECORD,
                0,
                &[record(1, "", "lost its power", report, sum)],
            ),
        ),
        (
            "record-end",
            other(
                about::RECORD,
                22,
                &[
                    record(2, "time", ended, &[], model::check(0x5250, &[])),
                    patch(636, &string("copied whole")),
                ],
            ),
        ),
        (
            "record-damaged",
            other(about::RECORD, 2, &[record(1, "", "x", report, 5)]),
        ),
        (
            "record-kind",
            other(about::RECORD, 2, &[record(2, "", "x", &[], 5)]),
        ),
        (
            "record-text",
            other(about::RECORD, 22, &[record(2, "a\0b", "x", &[], 5)]),
        ),
        (
            "record-none",
            other(about::RECORD, 3, &[record(1, "", "x", &[], 5)]),
        ),
        (
            "who",
            other(
                about::WHO,
                0,
                &[reader(0, "operator", 1), reader(41, "a new reader", 7)],
            ),
        ),
        (
            "who-zeros",
            other(about::WHO, 0, &[patch(4 + 24, &string("r"))]),
        ),
        (
            "who-odd",
            other(
                about::WHO,
                6,
                &[reader(1, "\u{ffff}", 1), reader(2, &"r".repeat(65), 1)],
            ),
        ),
        (
            "who-full",
            other(
                about::WHO,
                2,
                &(0..42)
                    .map(|i| reader(i, "r", i as u32))
                    .collect::<Vec<_>>(),
            ),
        ),
    ];
    let mut max = script(&[pages(0, 9), pages(1, 9)]);
    max.extend(text(0, &[b'x'; 200]).repeat(15));
    max.resize(KEPT_MAX, op::READ);
    seeds.push(("max-len", max));
    let named = seeds.into_iter();
    named
        .map(|(name, octets)| (name.to_owned(), octets))
        .collect()
}
