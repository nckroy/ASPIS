// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The target of what the font service and whoever draws tell each other,
//! `font-calls` (C44; ADR 0010, rule 11; ADR 0068, rules 1, 4 and 5). Neither
//! believes the other. The files are the small ones of `font-file`'s seeds.
//!
//! An input is a script. Its first octet says which side is the hostile one.
//!
//! **A hostile client** of the real service sends any octets as any method, and
//! asks what a client may ask, while fonts come. What is held:
//!
//! - every request has exactly one answer, and none is longer than [`LONGEST`];
//! - lists, widths and outlines are what the files have, whatever was asked for
//!   before, and a font that isn't there is an error of its own;
//! - it may also have fonts loaded, taken away and chosen. The thread that does
//!   that is played. Only what was loaded ever goes, one task runs at a time, and
//!   each ends as it did.
//!
//! **A hostile service** answers the real client: with any octets, with its right
//! answer changed in some places, late, or not at all. It ends, and begins anew
//! with other numbers. What is held:
//!
//! - nothing panics, and whoever draws can always go on: each letter that is there
//!   is as large as was said of it, and takes no longer;
//! - a number means one font for good, and lists come no more often than they may;
//! - the client makes at most two calls in a step, and never turns around without
//!   doing anything;
//! - **as soon as the service does as it should, everything is there again:** all
//!   fonts, no wish that nobody answers, and then rest.
//!
//! That a list lies can't be seen by anybody, so which fonts there are and how they
//! look isn't judged while it does.
//!
//! The judge takes any [`Sides`], so `tests/oracles.rs` can hand it wrong ones.

use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::OnceLock;

use aspis_fonts::{
    Catalog, Checked,
    info::{About, BLOCK, Name},
    library::{self, Job, What},
    service::{Digest, FontService, Outside},
};
use aspis_interfaces::aspis::font::v1::{self as font, methods as m, types};
use aspis_raster::{Num, Path, Raster};
use aspis_rt::slots::CSlot;
use aspis_svg::{Ask, Generic, Glyphs, Letters, Looks, Pen, work};
use aspis_text::{
    Text, Wish,
    client::asks,
    fetch::{Fetcher, Heard, LISTS, News, No, Ready, Source, State, Theirs},
    limits::WISHES,
};
use idl_rt::{
    cap::{CapIn, Rights},
    channel::{
        CallOptions, CapOps, CapsOut, Channel, Deadline, Received, Request, Responder, Sent,
        SessionState, Unanswered,
    },
    envelope,
    error::LocalError,
    meta::Identity,
    view::{Seq, Str, Unknown},
    wire::{EncodeError, Writer},
};

use crate::font_target::{console, fonts};

/// The longest input.
pub const CALLS_MAX: usize = 4 << 10;
/// The most heap at once, in MiB: outlines of up to 4, and a renderer.
pub const HEAP_MIB: u32 = 16;
/// The longest answer without its header, in octets. A message has 960 with it.
const LONGEST: usize = 880;
/// The most things that a client does, and that happen to one.
const DEEDS: usize = 1_000;
/// The most steps of the client before the service does as it should.
const STEPS: usize = 4_000;

const MS: u64 = 1_000_000;
const SECOND: u64 = 1_000 * MS;

kinds! {
    /// What `font-calls` reaches: of a hostile client the answers, and of a hostile
    /// service what it did and what whoever draws heard.
    pub const CALLS_KINDS = [
        "raw-answered", "raw-refused", "list", "changed", "widths", "outlines", "chain",
        "no-font", "font-added", "octets-changed", "any-octets", "no-answer", "began-anew",
        "session-lied", "unsound-letters", "letters", "picture", "task", "busy",
        "font-loaded", "font-gone", "shipped-stays", "font-chosen", "disk",
    ];
    /// What was heard.
    fn kind(news: &News) {
        News::Fonts(..) => "fonts",
        News::Answer(_, None) => "no-letters",
        News::Answer(..) => "answer",
        News::Away => "away",
        News::Back => "back",
    }
}

/// The two sides, or something with a fault.
#[derive(Clone, Copy)]
pub struct Sides {
    /// Changes a service's answer to this method on its way.
    pub answer: fn(u16, &mut Vec<u8>),
    pub hear: fn(&mut Text<'static>, News) -> Heard,
}

/// `aspis-fonts` and `aspis-text`.
pub const LIBRARY: Sides = Sides {
    answer: |_, _| {},
    hear: |text, news| text.hear(news),
};

/// The input, which has zeros past its end.
struct Script<'a>(&'a [u8]);

impl Script<'_> {
    fn octet(&mut self) -> u8 {
        let Some((first, rest)) = self.0.split_first() else {
            return 0;
        };
        self.0 = rest;
        *first
    }

    fn number(&mut self) -> u32 {
        u32::from_be_bytes([(); 4].map(|()| self.octet()))
    }

    fn octets(&mut self) -> Vec<u8> {
        let count = usize::from(self.octet()).min(self.0.len());
        let (octets, rest) = self.0.split_at(count);
        self.0 = rest;
        octets.to_vec()
    }

    /// A block: often one that the files have, and else any number.
    fn block(&mut self) -> u32 {
        match self.octet() {
            of @ 0..=127 => [1, 2, 3, 0x2588 / BLOCK][usize::from(of % 4)],
            _ => self.number(),
        }
    }
}

struct File {
    octets: Vec<u8>,
    checked: Checked,
    digest: Digest,
}

/// The four files that are taken, once for the process.
fn files() -> &'static [File] {
    static FILES: OnceLock<Vec<File>> = OnceLock::new();
    FILES.get_or_init(|| {
        let four = fonts().into_iter().take(4).zip(1..);
        four.map(|((_, octets), n)| File {
            checked: Checked::new(&octets).expect("a font of the seeds"),
            octets,
            digest: [n; 64],
        })
        .collect()
    })
}

fn name(text: &str) -> Name {
    Name::new(text).expect("a name")
}

/// The thread that checks fonts, which the target plays.
#[derive(Default)]
struct Other {
    jobs: Vec<Job>,
    now: Cell<u64>,
}

impl Outside for Other {
    fn changed(&mut self) {}

    fn now(&self) -> u64 {
        self.now.replace(self.now.get() + SECOND)
    }

    fn ask(&mut self, job: Job) -> bool {
        let has_room = self.jobs.len() < 2;
        if has_room {
            self.jobs.push(job);
        }
        has_room
    }
}

type Real = FontService<library::File, Other>;

/// Any slot will do: nobody looks at it.
const SLOT: CSlot = CSlot {
    root: 1,
    address: 2,
    index: 3,
    depth: 4,
    node_index: 5,
    node_depth: 6,
    offset: 7,
};

/// A run of the service without a font.
fn run() -> Real {
    let catalog = Catalog::new(name("Plain"), name("Parts"), vec![name("Drawn")]);
    FontService::new(catalog, 1, SLOT, Other::default())
}

/// Gives it the next file, if there is one. Whether it did.
fn next_file(service: &mut Real, given: &mut usize) -> bool {
    let Some(file) = files().get(*given) else {
        return false;
    };
    *given += 1;
    let octets = library::File::Image(&file.octets);
    let added = service.add(octets, file.checked.clone(), file.digest, true);
    added.expect("room for four fonts");
    service.checks(*given < files().len());
    true
}

/// What the server's runtime gives a method.
#[derive(Default)]
struct Response {
    out: Vec<u8>,
    answers: usize,
    failed: bool,
    gives: Option<CSlot>,
}

macro_rules! capabilities {
    ($of:ty) => {
        impl CapOps for $of {
            type Cap = CSlot;
            fn dup(&mut self, cap: &CSlot, _: Deadline) -> Result<CSlot, LocalError> {
                Ok(*cap)
            }
            fn attenuate(&mut self, cap: &CSlot, _: Rights) -> Result<CSlot, LocalError> {
                Ok(*cap)
            }
            fn close(&mut self, _: CSlot) {}
            fn delete(&mut self, _: CSlot) {}
        }
    };
}
capabilities!(Response);
capabilities!(Wire<'_>);

fn encoded(body: &mut dyn FnMut(&mut Writer<'_>) -> Result<(), EncodeError>) -> Vec<u8> {
    let mut buf = [0; 2 * LONGEST];
    let mut w = Writer::new(&mut buf);
    body(&mut w).expect("an answer that has room");
    let len = w.len();
    buf[..len].to_vec()
}

impl Responder for Response {
    fn identify(&mut self, _: u8) -> Option<Identity<'static>> {
        None
    }

    fn reply(
        &mut self,
        body: &mut dyn FnMut(&mut Writer<'_>) -> Result<(), EncodeError>,
        caps: CapsOut<CSlot>,
    ) {
        self.answers += 1;
        self.out = encoded(body);
        self.gives = caps.into_iter().map(|cap| *cap.cap()).next();
    }

    fn error(
        &mut self,
        fields: &envelope::Fields<'_>,
        detail: &mut dyn FnMut(&mut Writer<'_>) -> Result<(), EncodeError>,
    ) {
        self.answers += 1;
        self.out = encoded(&mut |w| envelope::encode(w, fields, detail));
        self.failed = true;
    }
}

/// The service's answer to any octets.
fn ask(service: &mut Real, method: u16, body: &[u8]) -> Response {
    let none: [CapIn<CSlot>; 0] = [];
    let request = Request {
        method,
        body,
        caps: &none,
        session: SessionState {
            minor: font::MINOR,
            remote: false,
        },
        badge: 1,
        request_id: [7; 16],
        deadline: None,
    };
    let mut response = Response::default();
    font::dispatch(service, request, &mut response);
    assert_eq!(response.answers, 1, "answers to method {method}");
    assert!(response.out.len() <= LONGEST, "{}", response.out.len());
    response
}

/// What happens to an answer on its way.
enum Twist {
    None,
    /// Any octets come in its place, as an answer or as an error.
    Other(Vec<u8>, bool),
    /// Some of its octets are others: where, and what they are.
    Changed(Vec<[u8; 3]>),
}

/// A session with the service, over the octets that both sides write and read.
struct Wire<'s> {
    service: &'s mut Real,
    answer: fn(u16, &mut Vec<u8>),
    twist: Twist,
    is: Response,
}

fn wire(service: &mut Real, sides: Sides, twist: Twist) -> font::Client<Wire<'_>> {
    font::Client {
        channel: Wire {
            service,
            answer: sides.answer,
            twist,
            is: Response::default(),
        },
    }
}

impl Channel for Wire<'_> {
    fn session_minor(&self) -> u16 {
        font::MINOR
    }

    fn call(
        &mut self,
        method: u16,
        _: &CallOptions,
        body: &mut dyn FnMut(&mut Writer<'_>) -> Result<(), EncodeError>,
        _: CapsOut<CSlot>,
    ) -> Result<Sent, Unanswered> {
        self.is = ask(self.service, method, &encoded(body));
        (self.answer)(method, &mut self.is.out);
        match &mut self.twist {
            Twist::None => {}
            Twist::Other(octets, failed) => {
                self.is.out = core::mem::take(octets);
                self.is.failed = *failed;
            }
            Twist::Changed(places) => {
                for [high, low, to] in places {
                    let place = usize::from(u16::from_be_bytes([*high, *low]));
                    let len = self.is.out.len().max(1);
                    if let Some(octet) = self.is.out.get_mut(place % len) {
                        *octet = *to;
                    }
                }
            }
        }
        Ok(Sent {
            request_id: [7; 16],
            deadline: None,
            first_sent: 0,
            may_have_run: false,
        })
    }

    fn received(&self) -> Received<'_> {
        if self.is.failed {
            return Received::Error(&self.is.out);
        }
        Received::Reply {
            body: &self.is.out,
            caps: u8::from(self.is.gives.is_some()),
        }
    }

    fn identify(&mut self, _: u8) -> Option<Identity<'static>> {
        None
    }

    fn take(&mut self) -> [Option<CSlot>; 3] {
        [self.is.gives.take(), None, None]
    }

    fn send(
        &mut self,
        _: u16,
        _: &CallOptions,
        _: &mut dyn FnMut(&mut Writer<'_>) -> Result<(), EncodeError>,
        _: CapsOut<CSlot>,
    ) -> Result<(), Unanswered> {
        unreachable!("every method has an answer")
    }
}

/// The `font-calls` target's entry.
pub fn font_calls(data: &[u8]) {
    calls_kinds(data);
}

/// The kinds an input reaches.
pub fn calls_kinds(data: &[u8]) -> Vec<&'static str> {
    judge(LIBRARY, data)
}

/// Holds both sides to all of the above, and says which kinds the input reaches.
pub fn judge(sides: Sides, data: &[u8]) -> Vec<&'static str> {
    let mut script = Script(data);
    let mut kinds = BTreeSet::new();
    match script.octet() % 2 {
        0 => client(sides, script, &mut kinds),
        _ => service(sides, script, &mut kinds),
    }
    kinds.into_iter().collect()
}

fn unknown() -> Unknown<'static> {
    Unknown::default()
}

/// What the other thread does with all that it was asked for, as the script has
/// it. `there` is which files are in use, and whether each came with the system.
fn play(
    service: &mut Real,
    script: &mut Script<'_>,
    (given, there): (&mut usize, &mut Vec<(Digest, bool)>),
    kinds: &mut BTreeSet<&'static str>,
) {
    for job in std::mem::take(&mut service.out.jobs) {
        let (task, what) = match job {
            Job::Look => {
                let state = types::DiskState(script.octet() % 4);
                let heard = service.hear(library::News::Disk(state, Vec::new()));
                heard.expect("what the disk has");
                kinds.insert("disk");
                continue;
            }
            Job::Task(task, what) => (task, what),
        };
        let how = script.octet();
        if how >= 192 {
            // It takes longer.
            service.out.jobs.push(job);
            continue;
        }
        let old = files()[usize::from(how % 4)].digest;
        let mut gone = Vec::new();
        let news = match what {
            What::Load { .. } => files().get(*given).map(|file| {
                *given += 1;
                gone.extend((how >= 64).then_some(old));
                kinds.insert("font-loaded");
                library::News::Passed {
                    file: library::File::Image(&file.octets),
                    font: Box::new(file.checked.clone()),
                    digest: file.digest,
                    shipped: false,
                    instead_of: gone.clone(),
                }
            }),
            What::Remove(_) => {
                gone.push(old);
                Some(library::News::Gone(gone.clone()))
            }
            What::Choose(family) => {
                kinds.insert("font-chosen");
                Some(library::News::Chosen(family))
            }
        };
        for digest in &gone {
            if there.contains(&(*digest, true)) {
                kinds.insert("shipped-stays");
            }
            let before = there.len();
            there.retain(|one| *one != (*digest, false));
            if there.len() < before {
                kinds.insert("font-gone");
            }
        }
        if let Some(library::News::Passed { digest, .. }) = &news {
            there.push((*digest, false));
        }
        for news in news.into_iter().chain([library::News::Ended {
            task,
            family: None,
            problem: (how % 2 == 1).then_some(types::FontProblem(how)),
        }]) {
            service.hear(news).expect("room for four fonts");
        }
        let mut to = wire(service, LIBRARY, Twist::None);
        let req = m::task::Request {
            task,
            unknown_: unknown(),
        };
        let is = to.task(&CallOptions::default(), req).expect("its end");
        let problem = (how % 2 == 1).then_some(how);
        assert_eq!(is.problem.map(|p| p.0), problem, "how a task ended");
        let want = match problem {
            None => types::Progress::DONE,
            Some(_) => types::Progress::FAILED,
        };
        assert_eq!(is.progress, want, "a task that is over");
    }
}

/// A client asks the real service.
fn client(sides: Sides, mut script: Script<'_>, kinds: &mut BTreeSet<&'static str>) {
    let mut service = run();
    let mut given = 0;
    let mut there = Vec::new();
    let options = CallOptions::default();
    for _ in 0..DEEDS {
        let all = service.catalog().fonts().list;
        let abouts: Vec<_> = all.iter().map(|font| font.about).collect();
        for file in files() {
            let is_there = there.iter().any(|(digest, _)| *digest == file.digest);
            assert_eq!(abouts.contains(&file.checked.about), is_there, "a font");
        }
        assert_eq!(abouts.len(), there.len(), "fonts that nobody gave");
        if script.0.is_empty() {
            break;
        }
        let deed = script.octet();
        match deed % 8 {
            0 => {
                if next_file(&mut service, &mut given) {
                    there.push((files()[given - 1].digest, true));
                    kinds.insert("font-added");
                }
            }
            1 | 2 => {
                // Method 0 never comes this far: the call's header refuses it. The
                // last one isn't there.
                let method = 1 + u16::from(script.octet() % 12);
                let is = ask(&mut service, method, &script.octets());
                kinds.insert(match is.failed {
                    true => "raw-refused",
                    false => "raw-answered",
                });
                play(
                    &mut service,
                    &mut script,
                    (&mut given, &mut there),
                    kinds,
                );
            }
            3 => {
                let mine = service.catalog().generation();
                let generation = mine.wrapping_add((script.octet() / 64).into());
                let from = script.octet() % 8;
                let all = service.catalog().fonts().list;
                let mut to = wire(&mut service, sides, Twist::None);
                let is = asks::list(&mut to, &options, generation, from);
                let Ok((some, more)) = is else {
                    assert!(generation != mine, "the list isn't given");
                    assert_eq!(is.unwrap_err(), No::Changed);
                    kinds.insert("changed");
                    continue;
                };
                assert_eq!(generation, mine, "a list of another generation");
                let rest = all.get(usize::from(from)..).unwrap_or(&[]);
                assert!(some.len() == rest.len() || more && !some.is_empty());
                for (is, font) in some.iter().zip(rest) {
                    assert_eq!((is.serial, is.about), (font.serial, font.about));
                    let of = |file: &&File| file.checked.about == is.about;
                    let file = files().iter().find(of).expect("a file");
                    assert_eq!(is.digest, file.digest);
                }
                kinds.insert("list");
            }
            4 => {
                let (serial, block) = (u32::from(script.octet() % 6), script.block());
                let of = service.catalog().font(serial);
                let glyph = |at: u32| {
                    let letter = block.checked_mul(BLOCK).and_then(|b| b.checked_add(at));
                    of.as_ref()?.glyph(letter.and_then(char::from_u32)?)
                };
                let glyphs: Vec<_> = (0..BLOCK).map(glyph).collect();
                let want: Option<Vec<u16>> = of.as_ref().map(|font| {
                    let widths = glyphs.iter().map(|g| g.map_or(0, |g| font.advance(g)));
                    widths.collect()
                });
                let there = |(at, g): (u32, &Option<_>)| u32::from(g.is_some()) << at;
                let present: u32 = (0..).zip(&glyphs).map(there).sum();
                let mut to = wire(&mut service, sides, Twist::None);
                let req = m::widths::Request {
                    serial,
                    block,
                    unknown_: unknown(),
                };
                let is = to.widths(&options, req);
                let is = is
                    .ok()
                    .map(|is| (is.present, is.advances.0.iter().collect()));
                assert_eq!(is, want.map(|widths| (present, widths)), "widths");
                kinds.insert(if is.is_some() { "widths" } else { "no-font" });
            }
            6 => {
                let what = script.octet();
                let name = ["Parts", "Nobody", "Drawn", "Plain"][usize::from(what / 64)];
                let runs = (service.out.jobs.iter()).any(|job| matches!(job, Job::Task(..)));
                let mut to = wire(&mut service, sides, Twist::None);
                let begun = match what % 4 {
                    0 => to
                        .load(
                            &options,
                            m::load::Request {
                                file: "a.ttf".into(),
                                by: None,
                                at: None,
                                unknown_: unknown(),
                            },
                        )
                        .map(|r| r.task)
                        .ok(),
                    1 => to
                        .remove(
                            &options,
                            m::remove::Request {
                                family: name.into(),
                                unknown_: unknown(),
                            },
                        )
                        .map(|r| r.task)
                        .ok(),
                    2 => to
                        .choose(
                            &options,
                            m::choose::Request {
                                family: (what < 128).then(|| name.into()),
                                unknown_: unknown(),
                            },
                        )
                        .map(|r| r.task)
                        .ok(),
                    _ => {
                        let req = m::offers::Request {
                            from: script.octet(),
                            unknown_: unknown(),
                        };
                        to.offers(&options, req).expect("what the disk has");
                        play(
                            &mut service,
                            &mut script,
                            (&mut given, &mut there),
                            kinds,
                        );
                        continue;
                    }
                };
                // One at a time.
                assert_eq!(begun.is_none(), runs, "a task beside another");
                kinds.insert(if runs { "busy" } else { "task" });
                play(
                    &mut service,
                    &mut script,
                    (&mut given, &mut there),
                    kinds,
                );
            }
            5 => {
                let (serial, block) = (u32::from(script.octet() % 6), script.block());
                let want = service.catalog().block(serial, block);
                let mut octets = Vec::new();
                loop {
                    let before = octets.len();
                    let mut to = wire(&mut service, sides, Twist::None);
                    let most = aspis_fonts::info::limits::BLOCK_OCTETS;
                    let is = asks::outlines(&mut to, &options, (serial, block), &mut octets, most);
                    let Some(want) = &want else {
                        assert_eq!(is, Err(No::NoFont));
                        kinds.insert("no-font");
                        break;
                    };
                    assert_eq!(is, Ok(want.len()), "the length of a block");
                    if octets.len() == want.len() {
                        assert_eq!(&octets[..], &want[..], "a block's octets");
                        kinds.insert("outlines");
                        break;
                    }
                    assert!(octets.len() > before, "an empty part");
                }
            }
            _ => {
                let families = ["Parts", "Nobody", "Drawn", "Plain"].map(Str::Borrowed);
                let count = usize::from(script.octet() % 5);
                let req = m::chain::Request {
                    families: Seq::Slice(&families[..count]),
                    generic: match script.octet() % 3 {
                        0 => types::Generic::MONO,
                        1 => types::Generic::SANS,
                        _ => types::Generic(77),
                    },
                    weight: script.number() as u16,
                    unknown_: unknown(),
                };
                let all = service.catalog().fonts().list;
                let mut to = wire(&mut service, sides, Twist::None);
                let is = to.chain(&options, req).expect("a chain for everybody");
                let chain: Vec<u32> = is.fonts.iter().collect();
                let whole: BTreeSet<_> = chain.iter().collect();
                assert_eq!(whole.len(), chain.len(), "a font twice");
                assert!(chain.iter().all(|n| all.iter().any(|f| f.serial == *n)));
                assert_eq!(chain.is_empty(), all.is_empty(), "nobody for a letter");
                kinds.insert("chain");
            }
        }
    }
}

/// A service that does what the script says, and at its end what it should.
struct Liar<'a> {
    sides: Sides,
    script: Script<'a>,
    real: Real,
    given: usize,
    session: u64,
    count: u64,
    /// Nobody answers.
    gone: bool,
    /// From now on it does as it should.
    good: bool,
    calls: usize,
    now: u64,
    kinds: BTreeSet<&'static str>,
}

impl Liar<'_> {
    /// Each run has other numbers.
    fn others(&self) -> u32 {
        100 * self.session as u32
    }

    fn restart(&mut self) {
        (self.real, self.given) = (run(), 0);
        self.session += 1;
        self.count = 0;
    }

    /// What happens to the next call.
    fn begin(&mut self) -> Result<Twist, No> {
        self.calls += 1;
        self.now += MS;
        if self.good {
            return Ok(Twist::None);
        }
        if self.gone {
            return Err(No::Away);
        }
        let what = self.script.octet();
        self.now += u64::from(self.script.octet() / 32) * 100 * MS;
        match what {
            0..=127 => Ok(Twist::None),
            128..=175 => {
                self.kinds.insert("octets-changed");
                let places = (0..=what % 4).map(|_| [(); 3].map(|()| self.script.octet()));
                Ok(Twist::Changed(places.collect()))
            }
            176..=215 => {
                self.kinds.insert("any-octets");
                Ok(Twist::Other(self.script.octets(), what.is_multiple_of(2)))
            }
            216..=235 => {
                self.kinds.insert("no-answer");
                Err([No::Away, No::Changed, No::NoFont][usize::from(what % 3)])
            }
            _ => {
                self.kinds.insert("began-anew");
                self.restart();
                Err(No::Away)
            }
        }
    }
}

impl Source for Liar<'_> {
    fn ready(&mut self) -> Result<Ready, No> {
        if self.gone && !self.good {
            self.calls += 1;
            self.now += MS;
            return Err(No::Away);
        }
        if !self.good && self.script.octet() > 240 {
            self.kinds.insert("session-lied");
            self.count = self.script.number().into();
        }
        Ok(Ready {
            session: self.session,
            count: self.count,
        })
    }

    fn state(&mut self) -> Result<State, No> {
        let twist = self.begin()?;
        let mut to = wire(&mut self.real, self.sides, twist);
        asks::state(&mut to, &CallOptions::default()).map_err(|(no, _)| no)
    }

    fn list(&mut self, generation: u64, from: u8) -> Result<(Vec<Theirs>, bool), No> {
        let twist = self.begin()?;
        let others = self.others();
        let mut to = wire(&mut self.real, self.sides, twist);
        let (mut list, more) = asks::list(&mut to, &CallOptions::default(), generation, from)?;
        for font in &mut list {
            font.serial = font.serial.wrapping_add(others);
        }
        Ok((list, more))
    }

    fn outlines(
        &mut self,
        serial: u32,
        block: u32,
        into: &mut Vec<u8>,
        most: usize,
    ) -> Result<usize, No> {
        let twist = self.begin()?;
        let of = (serial.wrapping_sub(self.others()), block);
        let mut to = wire(&mut self.real, self.sides, twist);
        asks::outlines(&mut to, &CallOptions::default(), of, into, most)
    }
}

/// Whoever draws, and what has to hold of all that it hears.
struct Desk<'a> {
    sides: Sides,
    text: Text<'static>,
    fetcher: Fetcher<Liar<'a>>,
    now: u64,
    /// What each number has meant, for good.
    meant: BTreeMap<u32, About>,
    listed: Option<u64>,
    /// How many there are now.
    fonts: usize,
    steps: usize,
}

impl<'a> Desk<'a> {
    fn liar(&mut self) -> &mut Liar<'a> {
        self.fetcher.source_mut()
    }

    fn hear(&mut self, news: News) {
        self.liar().kinds.insert(kind(&news));
        if let News::Answer(_, Some(opened)) = &news
            && !opened.is_sound()
        {
            self.liar().kinds.insert("unsound-letters");
        }
        if let News::Fonts(fonts, _) = &news {
            assert!(fonts.is_sound() && !fonts.list.is_empty());
            let soon = self.listed.is_some_and(|last| self.now < last + LISTS);
            assert!(!soon, "a list too soon after another");
            (self.listed, self.fonts) = (Some(self.now), fonts.list.len());
            for font in &fonts.list {
                let meant = *self.meant.entry(font.serial).or_insert(font.about);
                assert_eq!(meant, font.about, "a number that means another font");
            }
        }
        (self.sides.hear)(&mut self.text, news);
    }

    /// The loop of the thread that fetches, for so long.
    fn run(&mut self, nanos: u64) {
        let end = self.now + nanos;
        let mut idle = 0;
        while self.now < end {
            if !self.liar().good {
                self.steps += 1;
                if self.steps > STEPS {
                    return;
                }
            }
            while self.fetcher.has_room()
                && let Some(wish) = self.text.wish()
            {
                self.fetcher.wish(wish, self.now);
            }
            let next = self.fetcher.next(self.now);
            assert!(next >= self.now, "its next step is long over");
            if next > self.now {
                (self.now, idle) = (next.min(end), 0);
                continue;
            }
            let now = self.now;
            let liar = self.liar();
            liar.now = now;
            let calls = liar.calls;
            let news = self.fetcher.step(now);
            let after = self.liar().calls;
            assert!(after <= calls + 2, "{} calls in a step", after - calls);
            idle = match news.is_some() || after > calls {
                true => 0,
                false => idle + 1,
            };
            // A wish for a font that is gone is dropped in a step.
            assert!(idle < WISHES + 6, "it turns without doing anything");
            self.now = self.liar().now.max(now);
            if let Some(news) = news {
                self.hear(news);
            }
        }
    }

    /// A document has these letters, and draws those that are there.
    fn draw(&mut self, letters: &[char], pixels: i32, (raster, path): (&mut Raster, &mut Path)) {
        let size = Num::whole(pixels).expect("a size");
        for generic in [Generic::Mono, Generic::Sans] {
            let face = self.text.face(&Ask::generic(generic, size, 400));
            for letter in letters {
                let said = self.text.letter(face, *letter);
                self.liar().kinds.insert("letters");
                let mut pen = Pen::new(raster, path);
                let glyph = self.text.glyph(face, *letter, &mut pen);
                let Looks::Mask { reach, making } = said.looks else {
                    assert!(
                        glyph.is_none(),
                        "{letter:?}: a picture that nobody spoke of"
                    );
                    continue;
                };
                assert!(making < work::LARGEST * work::UNIT, "{letter:?}: {making}");
                let glyph = glyph.expect("a picture that was said");
                let size = (glyph.mask.width() as i32, glyph.mask.height() as i32);
                let is = (reach.x1 - reach.x0, reach.y1 - reach.y0);
                assert_eq!(size, is, "{letter:?}: its size");
                assert!(pen.took() <= making, "{letter:?}: longer than was said");
                self.liar().kinds.insert("picture");
            }
        }
    }
}

/// The real client asks a service that lies.
fn service(sides: Sides, script: Script<'_>, kinds: &mut BTreeSet<&'static str>) {
    let mut desk = Desk {
        sides,
        text: Text::new(console()),
        fetcher: Fetcher::new(Liar {
            sides,
            script,
            real: run(),
            given: 0,
            session: 1,
            count: 0,
            gone: false,
            good: false,
            calls: 0,
            now: 0,
            kinds: BTreeSet::new(),
        }),
        now: 0,
        meant: BTreeMap::new(),
        listed: None,
        fonts: 0,
        steps: 0,
    };
    let mut raster = Raster::new().expect("room for a renderer");
    let mut path = Path::new();
    for _ in 0..DEEDS {
        let liar = desk.liar();
        if liar.script.0.is_empty() {
            break;
        }
        match liar.script.octet() % 8 {
            0 | 1 => {
                let added = next_file(&mut liar.real, &mut liar.given);
                liar.count = liar.count.wrapping_add(added.into());
                if added {
                    liar.kinds.insert("font-added");
                }
            }
            2 => liar.gone = !liar.gone,
            3 => liar.restart(),
            4 | 5 => {
                let pixels = 4 + i32::from(liar.script.octet() % 61);
                let first = liar.script.block();
                let at = u32::from(liar.script.octet());
                let any = (0..4).filter_map(|i| {
                    char::from_u32(first.checked_mul(BLOCK)?.checked_add((at + i) % BLOCK)?)
                });
                let letters: Vec<char> = any.chain(['a', 'A']).collect();
                desk.draw(&letters, pixels, (&mut raster, &mut path));
            }
            _ => {
                let millis = u64::from(liar.script.octet()) * 16;
                desk.run(millis * MS);
            }
        }
    }

    // A new run does everything right.
    let liar = desk.liar();
    (liar.good, liar.gone) = (true, false);
    liar.restart();
    while next_file(&mut liar.real, &mut liar.given) {
        liar.count += 1;
    }
    desk.run(60 * SECOND);
    assert!(
        !desk.fetcher.is_away(),
        "it doesn't see that the service is back"
    );
    assert_eq!(desk.text.wish(), None, "a wish that nobody was told of");
    assert!(!desk.text.waits(), "a letter that never comes");
    let ask = Ask::generic(Generic::Mono, Num::whole(15).expect("a size"), 400);
    let face = desk.text.face(&ask);
    assert_eq!(desk.fonts, files().len(), "a font that never comes");
    let calls = desk.liar().calls;
    desk.run(5 * SECOND);
    assert_eq!(desk.liar().calls, calls, "it isn't at rest");
    let shown = ['a', 'A', 'b', ' ', '\u{2588}', '\u{10_ffff}'];
    for _ in 0..3 {
        desk.draw(&shown, 15, (&mut raster, &mut path));
        desk.run(SECOND);
    }
    for letter in shown {
        assert!(
            !desk.text.letter(face, letter).waits,
            "{letter:?} isn't there"
        );
    }
    // A wish by a number that nobody has is dropped.
    let nobody = Wish {
        font: u32::MAX,
        block: 1,
    };
    desk.fetcher.wish(nobody, desk.now);
    desk.run(SECOND);
    kinds.append(&mut desk.liar().kinds);
}

/// `font-calls`' seeds.
pub fn calls_seeds() -> Vec<(String, Vec<u8>)> {
    let client: &[(&str, &[&[u8]])] = &[
        (
            "client-early",
            &[&[3, 0, 0], &[4, 0, 0], &[5, 0, 1], &[7, 2, 0, 0, 0, 1, 144]],
        ),
        (
            "client-asks",
            &[
                &[0, 0, 0, 0],
                &[3, 0, 0],
                &[3, 0, 2],
                &[3, 255, 0],
                &[4, 1, 0],
                &[4, 2, 3],
                &[4, 1, 255, 255, 255, 255, 255],
                &[5, 1, 2],
                &[5, 3, 0],
                &[5, 5, 0],
                &[7, 4, 1, 0, 0, 2, 188],
                &[7, 0, 2, 0, 0, 0, 0],
            ],
        ),
        (
            "client-any-octets",
            &[
                &[0],
                &[1, 0, 4, 0, 0, 0, 0],
                &[1, 1, 13, 0, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0, 0, 0],
                &[1, 2, 4, 255, 255, 255, 255],
                &[1, 3, 12, 0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0, 0],
                &[1, 4, 16, 0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0, 9, 0, 0, 0, 0],
                &[1, 5, 4, 0, 0, 0, 0],
                &[1, 7, 0],
                &[1, 11, 0],
                &[1, 4, 1, 1],
            ],
        ),
        (
            "client-changes-fonts",
            &[
                &[0],
                // Two are loaded, the second instead of the first.
                &[6, 0, 1, 6, 0, 65, 3, 0, 0],
                // The system's own stays, and the other goes.
                &[6, 1, 0, 6, 65, 2, 3, 0, 0, 5, 3, 0],
                // One is chosen, which takes a while, so others wait.
                &[6, 66, 255, 6, 1, 255, 6, 0, 0, 7, 2, 0, 0, 0, 1, 144],
                &[6, 3, 0, 3, 6, 3, 1, 2],
            ],
        ),
    ];
    // Zeros are calls that go well, and past those one more file at a time.
    let well: &[u8] = &[0; 300];
    let service: &[(&str, &[&[u8]])] = &[
        ("service-empty", &[]),
        (
            "service-well",
            &[&[0, 0, 0, 0, 6, 60], well, &[4, 11, 3, 8, 6, 60], well],
        ),
        // States and lists with other octets, and then outlines.
        (
            "service-lies",
            &[
                &[0, 0, 6, 60, 0, 131, 0, 0, 9, 200, 0, 17, 255],
                &[129; 90],
                well,
                &[6, 200],
                well,
            ],
        ),
        (
            "service-lies-of-letters",
            &[
                &[0, 0, 0, 0, 6, 60],
                well,
                &[6, 200],
                well,
                &[4, 11, 3, 8, 6, 255],
                &[128; 60],
                &[4, 11, 1, 8, 6, 255],
                &[130; 120],
            ],
        ),
        (
            "service-any-octets",
            &[
                &[0, 6, 60, 0, 176, 0, 5, 1, 2, 3, 4, 5, 0, 177, 0, 2, 0, 9],
                well,
                &[6, 200],
                well,
                &[4, 60, 200, 0, 0, 1, 0, 1],
            ],
        ),
        (
            "service-goes",
            &[
                &[0, 0, 0, 0, 6, 200],
                well,
                &[6, 200],
                well,
                &[2, 6, 255, 6, 255],
                &[4, 11, 200, 0, 0, 0, 60, 0, 6, 100, 2, 6, 255],
                well,
                &[3, 0, 6, 100],
                well,
            ],
        ),
        (
            "service-changes",
            &[
                &[0, 6, 60, 0, 217, 0, 0, 218, 0, 0, 219, 255],
                well,
                &[0, 6, 100],
                &[255; 60],
                well,
                &[6, 200],
                well,
            ],
        ),
    ];
    let of = |side: u8| {
        move |(name, parts): &(&str, &[&[u8]])| {
            ((*name).to_owned(), [&[side][..], &parts.concat()].concat())
        }
    };
    let mut out: Vec<_> = client.iter().map(of(0)).collect();
    out.extend(service.iter().map(of(1)));
    out
}
