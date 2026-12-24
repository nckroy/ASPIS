// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The target of what the log service keeps (C74a; ADR 0068, rules 1, 4 and
//! 5), `log-kept`, over `aspis-log-service`: the pages of its object, which a
//! tool on another computer reads too, and the cursor that a reader gives
//! back.
//!
//! Octet 0 of an input, modulo 2, picks what the rest is:
//!
//! - **0, a writer's place by a script:** steps ([`op`]) that begin pages,
//!   put lines, repetitions and any frames into them, damage them, and read.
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
    form::{self, Half, Key, Layout, Page, Stored},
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

/// The writer whose place it is, the first with a small one, and the pages of
/// each half.
const WRITER: usize = form::BIG;
/// The pages of a half.
pub const COUNT: usize = 8;

/// The steps of a script, each an octet, modulo [`op::COUNT`](self::op), and
/// what it takes. Those that write take a half first, modulo 2.
pub mod op {
    /// Begins the half's next page. Takes its day.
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
    /// Changes an octet of a page. Takes which page, 2 octets for where, and
    /// what it is xored with.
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
    /// How many there are.
    pub const COUNT: u8 = 12;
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
        "who", "nobody",
    ];
    /// What the first page is.
    pub fn form_kind(large: Option<bool>) {
        None => "no-form",
        Some(false) => "form-small",
        Some(true) => "form-large",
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

/// Pages from one number of the object on. It counts how often it is read.
pub struct Kept {
    first: u32,
    pages: Vec<Vec<u8>>,
    looks: usize,
}

impl Kept {
    pub fn new(first: u32, pages: Vec<Vec<u8>>) -> Kept {
        Kept {
            first,
            pages,
            looks: 0,
        }
    }
}

impl Pages for Kept {
    type Error = core::convert::Infallible;

    fn page(&mut self, page: u32, into: &mut Page) -> Result<(), Self::Error> {
        self.looks += 1;
        let i = page.checked_sub(self.first).expect("a page before these");
        into.copy_from_slice(self.pages.get(i as usize).expect("a page after these"));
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

/// Mode 0: a writer's place.
struct Script {
    place: Kept,
    /// The number of each half's newest page, and where its next frame goes.
    now: [(u64, usize); 2],
    /// The boot and the number of the last line.
    boot: u32,
    number: u64,
    cursor: Cursor,
    kinds: BTreeSet<&'static str>,
    /// The grammar is asked once about the same octets.
    known: BTreeMap<Vec<u8>, bool>,
}

impl Script {
    fn new() -> Script {
        let first = Layout::SMALL.span(WRITER, Half::Day).first;
        Script {
            place: Kept::new(first, vec![vec![0; PAGE]; 2 * COUNT]),
            now: [(COUNT as u64 - 1, PAGE); 2],
            boot: 1,
            number: 0,
            cursor: Cursor::default(),
            kinds: BTreeSet::new(),
            known: BTreeMap::new(),
        }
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
        let halves = self.halves();
        let begins = halves
            .iter()
            .flat_map(|half| (0..COUNT).map(|i| begins_kind(half.begins(i))));
        let mut kinds: BTreeSet<_> = begins.collect();
        kinds.append(&mut self.kinds);
        kinds
    }

    /// The page of a half that is written now: which of the 16, its number in
    /// the object, and its number in the half.
    fn newest(&self, half: usize) -> (usize, u32, u64) {
        let number = self.now[half].0;
        let i = half * COUNT + (number % COUNT as u64) as usize;
        (i, self.place.first + i as u32, number)
    }

    /// Puts a frame after the last one, if it has room.
    fn put(&mut self, half: usize, kind: u8, body: &[u8]) -> bool {
        let (i, page, number) = self.newest(half);
        let at = self.now[half].1;
        let frame = model::frame(page, number, at, kind, body);
        let to = self.place.pages[i].get_mut(at..at + frame.len());
        let Some(to) = to else { return false };
        to.copy_from_slice(&frame);
        self.now[half].1 += frame.len();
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
            let mut to: Page = self.place.pages[i][..].try_into().expect("a page");
            let seed = model::frame_seed(page, number, 0);
            let at = self.now[half].1;
            let end = form::put_line(&mut to, seed, at, key, lost, &written);
            (i, end, to)
        });
        let put = self.put(half, 1, &body);
        self.kinds.insert(if put { "line" } else { "line-dropped" });
        if let Some((i, end, page)) = ours {
            assert_eq!(end, put.then(|| self.now[half].1), "a line's end");
            assert!(!put || page[..] == self.place.pages[i][..], "a line");
        }
    }

    fn step(&mut self, step: u8, first: usize, input: &mut Input<'_>) {
        let half = first % 2;
        match step {
            op::PAGE => {
                self.now[half] = (self.now[half].0.saturating_add(1), HEAD);
                let (i, page, number) = self.newest(half);
                let head = model::head(page, number, input.one() as u32);
                self.place.pages[i].fill(0);
                self.place.pages[i][..HEAD].copy_from_slice(&head);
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
                let i = half * COUNT + input.one() % COUNT;
                let at = input.number(2) as usize % PAGE;
                self.place.pages[i][at] ^= input.one() as u8;
            }
            op::HEAD => {
                let i = input.one() % COUNT;
                let number = input.number(8);
                // The nearest number of this place.
                let number = number - number % COUNT as u64;
                let number = number.checked_add(i as u64).unwrap_or(i as u64);
                let at = half * COUNT + i;
                let head = model::head(self.place.first + at as u32, number, 0);
                let blank = number < COUNT as u64;
                self.place.pages[at].fill(0);
                if !blank {
                    self.place.pages[at][..HEAD].copy_from_slice(&head);
                    self.now[half] = (number, HEAD);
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
            _ => self.cursor = Cursor::default(),
        }
    }

    fn halves(&self) -> [model::Half<'_>; 2] {
        let (day, recent) = self.place.pages.split_at(COUNT);
        let first = self.place.first;
        let half = |first, pages| model::Half { first, pages };
        [half(first, day), half(first + COUNT as u32, recent)]
    }

    /// Reads all that comes after the cursor, in calls that look at so many
    /// pages, and take so many lines.
    fn read(&mut self, may_look: usize, most: usize) {
        let mut buffers = [[0; PAGE]; 2];
        let halves = Half::ALL.map(|half| {
            let span = Layout::SMALL.span(WRITER, half);
            self.place.looks = 0;
            let ends = sure(view::find(&mut self.place, &span, &mut buffers[0]));
            let want = self.halves()[half as usize].ends();
            let kind = check_ends(want, ends, self.place.looks);
            self.kinds.insert(kind);
            (span, ends)
        });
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
        let want = model::after(self.halves(), ends, key, self.cursor.pages, &mut ask);
        self.known = known;
        let mut got = Vec::new();
        // Each call but the last takes a line, or goes on to another page.
        let bound = want.len() + 2 * COUNT + 2;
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
        about::FORM => [check_form(model::is_large(page), Layout::read(page))].into(),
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
pub fn check_form(want: Option<bool>, got: Option<Layout>) -> &'static str {
    let layout = want.map(|large| if large { Layout::LARGE } else { Layout::SMALL });
    assert_eq!(got, layout, "another form");
    if let Some(layout) = got {
        let mut page = [0; PAGE];
        layout.write(&mut page);
        assert_eq!(model::is_large(&page), want, "a form written again");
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
            let gone = got.expired(boot.number, count, i64::MAX);
            assert!(known || !gone, "erased, though nobody knows how old it is");
            assert!(!got.expired(boot.number, count, i64::MIN), "newer than now");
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
            former: names.former.map(|f| (f.authority.octets(), f.boot, f.at)),
            mark: names
                .mark
                .map(|(boot, words)| (boot, words.as_str().to_owned())),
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
    again.former = again.former.filter(|f| *f != ([0; 16], 0, 0));
    again.mark = again
        .mark
        .filter(|(boot, words)| *boot > 0 || !words.is_empty());
    assert_eq!(model::names(&page), again, "names written again");
    let some = want.names.iter().any(Option::is_some);
    let mut kinds = BTreeSet::from([if some { "names" } else { "no-names" }]);
    let parts = [
        (want.bound != (0, None), "bound"),
        (want.former.is_some(), "former"),
        (want.mark.is_some(), "mark"),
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
    let mut again = pages.pages.concat();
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
    let form = |sizes: [u32; 3]| {
        let sizes = sizes.map(u32::to_be_bytes).concat();
        patch(4, &[b"ASPISLOG", &[0, 1][..], &sizes].concat())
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
    let former = || patch(1464, &[&[7; 16][..], &[0, 0, 0, 3], &[0; 7], &[9]].concat());
    let mark = |words: &str| patch(1508, &[&[0, 0, 0, 4][..], &string(words)].concat());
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
        ("form-small", other(about::FORM, 0, &[form([16, 64, 1])])),
        ("form-large", other(about::FORM, 0, &[form([256, 1024, 4])])),
        ("form-odd", other(about::FORM, 0, &[form([16, 1024, 1])])),
        ("form-unsealed", other(about::FORM, 1, &[form([16, 64, 1])])),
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
                    former(),
                    mark("a restart"),
                ],
            ),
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
