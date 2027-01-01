// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Loading fonts, taking them away and choosing one, over a store that fails, or
//! ends with the service, at every call. **After each of these a font is there
//! whole or not at all.**

mod common;
#[path = "common/disks.rs"]
mod disks;

use std::{
    cell::RefCell,
    collections::BTreeMap,
    fmt,
    panic::{AssertUnwindSafe, catch_unwind, resume_unwind},
    rc::Rc,
};

use aspis_fonts::{
    Catalog, Full,
    disk::{FileName, Offer},
    info::Name,
    library::{
        Around, CHOSEN, DIGEST, File, Id, Job, LOADED, Library, Listed, Lost, News, PAGE, Store,
        What,
    },
    limits,
    loading::{Memory, WORDS, Words},
    service::{FontService, Outside},
};
use aspis_interfaces::aspis::font::v1::types::{DiskState, FontProblem as Problem};
use common::{Made, Random};
use disks::{Drive, Then, image};

#[derive(Clone, Debug, Default, PartialEq)]
struct Object {
    octets: Vec<u8>,
    attributes: BTreeMap<u32, Vec<u8>>,
}

/// What a store does at a call that a test names.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Fault {
    /// It did nothing.
    Says(Lost),
    /// It did it, and the answer is lost.
    DoneUnsure,
    /// The service ends before the call, or after it.
    EndsBefore,
    EndsAfter,
    /// The node loses its power: what wasn't committed is gone.
    PowerBefore,
    PowerAfter,
    /// The storage server is gone from this call on, for this run.
    AwayFromNow,
}

/// What ends a run in these tests.
struct Ends;

#[derive(Debug, Default)]
struct Volume {
    kept: BTreeMap<Id, Object>,
    /// As the manager sees them.
    now: BTreeMap<Id, Object>,
    next: u8,
    calls: usize,
    fault: Option<(usize, Fault)>,
    away: bool,
    missing: bool,
    /// Octets that fit.
    room: usize,
    /// The disk can't read this object's pages, and its attributes neither if it
    /// says so.
    broken: Option<(Id, bool)>,
}

impl Volume {
    fn power(&mut self) {
        self.now = self.kept.clone();
    }

    fn call<R>(&mut self, does: impl FnOnce(&mut Self) -> Result<R, Lost>) -> Result<R, Lost> {
        let at = self.calls;
        self.calls += 1;
        let fault = self.fault.filter(|(n, _)| *n == at).map(|(_, f)| f);
        match fault {
            Some(Fault::EndsBefore) => resume_unwind(Box::new(Ends)),
            Some(Fault::PowerBefore) => {
                self.power();
                resume_unwind(Box::new(Ends))
            }
            Some(Fault::AwayFromNow) => {
                self.power();
                self.away = true;
            }
            Some(Fault::Says(why)) => return Err(why),
            _ => {}
        }
        if self.away {
            return Err(Lost::Away);
        }
        let done = does(self);
        match fault {
            Some(Fault::DoneUnsure) => Err(Lost::Unsure),
            Some(Fault::EndsAfter) => resume_unwind(Box::new(Ends)),
            Some(Fault::PowerAfter) => {
                self.power();
                resume_unwind(Box::new(Ends))
            }
            _ => done,
        }
    }

    fn object(&mut self, id: &Id) -> Result<&mut Object, Lost> {
        self.now.get_mut(id).ok_or(Lost::Away)
    }
}

#[derive(Clone, Debug)]
struct Real(Rc<RefCell<Volume>>);

impl Store for Real {
    fn begin(&mut self) {}

    fn objects(&mut self) -> Result<Listed, Lost> {
        self.0.borrow_mut().call(|v| {
            // One whose deletion isn't committed is listed too.
            let all: std::collections::BTreeSet<Id> =
                v.now.keys().chain(v.kept.keys()).copied().collect();
            Ok(Listed {
                objects: all.into_iter().collect(),
                missing: v.missing,
            })
        })
    }

    fn create(&mut self, octets: usize) -> Result<Id, Lost> {
        self.0.borrow_mut().call(|v| {
            let used: usize = v.now.values().map(|o| o.octets.len()).sum();
            if used + octets > v.room {
                return Err(Lost::NoSpace);
            }
            v.next += 1;
            let id = [v.next; 32];
            let object = Object {
                octets: vec![0; octets],
                ..Object::default()
            };
            v.now.insert(id, object);
            Ok(id)
        })
    }

    fn attribute(&mut self, id: &Id, attribute: u32) -> Result<Option<Vec<u8>>, Lost> {
        self.0.borrow_mut().call(|v| {
            if v.broken == Some((*id, true)) {
                return Err(Lost::Broken);
            }
            let object = v.now.get(id);
            Ok(object.and_then(|o| o.attributes.get(&attribute).cloned()))
        })
    }

    fn set_attribute(&mut self, id: &Id, attribute: u32, value: &[u8]) -> Result<(), Lost> {
        self.0.borrow_mut().call(|v| {
            let object = v.object(id)?;
            object.attributes.insert(attribute, value.to_vec());
            Ok(())
        })
    }

    fn read_page(&mut self, id: &Id, page: u32, into: &mut Vec<u8>) -> Result<u64, Lost> {
        self.0.borrow_mut().call(|v| {
            if v.broken.is_some_and(|(broken, _)| broken == *id) {
                return Err(Lost::Broken);
            }
            let octets = &v.object(id)?.octets;
            let rest = octets.get(page as usize * PAGE..).ok_or(Lost::Damaged)?;
            into.extend(&rest[..rest.len().min(PAGE)]);
            Ok(octets.len() as u64)
        })
    }

    fn write_page(&mut self, id: &Id, page: u32, octets: &[u8]) -> Result<(), Lost> {
        self.0.borrow_mut().call(|v| {
            let at = page as usize * PAGE;
            v.object(id)?.octets[at..at + octets.len()].copy_from_slice(octets);
            Ok(())
        })
    }

    fn delete(&mut self, id: &Id) -> Result<(), Lost> {
        self.0.borrow_mut().call(|v| {
            v.object(id)?;
            v.now.remove(id);
            Ok(())
        })
    }

    fn revert(&mut self, id: &Id) -> Result<(), Lost> {
        self.0.borrow_mut().call(|v| {
            match v.kept.get(id).cloned() {
                Some(object) => v.now.insert(*id, object),
                None => v.now.remove(id),
            };
            Ok(())
        })
    }

    fn commit(&mut self, set: &[Id]) -> Result<(), Lost> {
        self.0.borrow_mut().call(|v| {
            for id in set {
                match v.now.get(id).cloned() {
                    Some(object) => v.kept.insert(*id, object),
                    None => v.kept.remove(id),
                };
            }
            Ok(())
        })
    }
}

#[derive(Clone, Debug)]
struct Page(Rc<RefCell<Vec<u64>>>);

impl Words for Page {
    fn get(&self, at: usize) -> u64 {
        self.0.borrow()[at]
    }

    fn set(&mut self, at: usize, word: u64) {
        self.0.borrow_mut()[at] = word;
    }
}

struct Nobody;

impl Outside for Nobody {
    fn changed(&mut self) {}

    fn now(&self) -> u64 {
        0
    }

    fn ask(&mut self, _: Job) -> bool {
        true
    }
}

/// The service of this run, which hears all.
struct Heard {
    service: FontService<File, Nobody>,
    ended: Option<(Option<Name>, Option<Problem>)>,
    disk: Option<(DiskState, Vec<Offer>)>,
    refused: u8,
    not_taken: Vec<Full>,
    log: Vec<String>,
    /// The checks end the run.
    checks_end: bool,
}

impl Around for Heard {
    fn tell(&mut self, news: News) {
        match &news {
            News::Ended {
                family, problem, ..
            } => self.ended = Some((*family, *problem)),
            News::Disk(state, files) => self.disk = Some((*state, files.clone())),
            News::Refused(count) => self.refused = *count,
            _ => {}
        }
        if let Err(why) = self.service.hear(news) {
            self.not_taken.push(why);
        }
    }

    fn log(&mut self, line: fmt::Arguments<'_>) {
        let line = line.to_string();
        // Each task has one, and the others say what was wrong.
        if !line.starts_with("task ") {
            self.log.push(line);
        }
    }

    fn rests(&mut self) {
        if self.checks_end {
            resume_unwind(Box::new(Ends));
        }
    }
}

fn name(text: &str) -> Name {
    Name::new(text).unwrap()
}

/// The font that came with the system in these tests.
fn mono() -> &'static [u8] {
    Box::leak(Made::plain("Noto Sans Mono").file().into_boxed_slice())
}

struct Node {
    volume: Rc<RefCell<Volume>>,
    page: Page,
    mono: &'static [u8],
}

/// One run of the service.
struct Run {
    library: Library<Real, Page>,
    heard: Heard,
}

impl Node {
    fn new() -> Self {
        let volume = Volume {
            room: usize::MAX,
            ..Volume::default()
        };
        Self {
            volume: Rc::new(RefCell::new(volume)),
            page: Page(Rc::new(RefCell::new(vec![0; WORDS]))),
            mono: mono(),
        }
    }

    /// A run that has looked at the shipped font, and not at the store.
    fn run(&self) -> Run {
        let catalog = Catalog::new(name("Noto Sans Mono"), name("Noto Sans Mono"), vec![]);
        let nothing = aspis_session::testing::Node::new().process().slot(1);
        let mut heard = Heard {
            service: FontService::new(catalog, 1, nothing, Nobody),
            ended: None,
            disk: None,
            refused: 0,
            not_taken: Vec::new(),
            log: Vec::new(),
            checks_end: false,
        };
        let store = Some(Real(self.volume.clone()));
        let mut library = Library::new(store, Memory::new(self.page.clone()));
        let digest = initfs::sha512(self.mono);
        library.shipped("mono", Some((self.mono, &digest)), &mut heard);
        Run { library, heard }
    }

    /// A run that has read the store too.
    fn started(&self) -> Run {
        let mut run = self.run();
        assert!(run.library.wants_sync());
        run.library.sync(&mut run.heard).unwrap();
        assert!(!run.library.wants_sync());
        run
    }

    fn fault(&self, at: usize, fault: Fault) {
        let mut volume = self.volume.borrow_mut();
        volume.calls = 0;
        volume.fault = Some((at, fault));
    }

    /// The store is well again, if it was away.
    fn mend(&self) {
        let mut volume = self.volume.borrow_mut();
        volume.fault = None;
        volume.away = false;
    }

    /// What is kept for good, without the objects' numbers.
    fn kept(&self) -> Vec<Object> {
        let volume = self.volume.borrow();
        let mut all: Vec<_> = volume.kept.values().cloned().collect();
        all.sort_by_key(|o| (o.attributes.get(&DIGEST).cloned(), o.octets.len()));
        all
    }
}

impl Run {
    fn does(&mut self, what: What, disk: &mut Drive) -> Result<Option<Name>, Problem> {
        self.heard.ended = None;
        let job = Job::Task(1, what);
        self.library.job(job, disk, &mut self.heard);
        let (family, problem) = self.heard.ended.take().expect("it says how it went");
        problem.map_or(Ok(family), Err)
    }

    /// The loaded fonts that clients see, by family and weight, and the family of
    /// windows.
    fn seen(&self) -> (Vec<(String, u16)>, String) {
        let catalog = self.heard.service.catalog();
        let fonts = catalog.fonts();
        let loaded = fonts.list.iter().filter(|f| !catalog.is_shipped(f.serial));
        let mut loaded: Vec<_> = loaded
            .map(|f| (f.about.family.as_str().to_string(), f.about.weight))
            .collect();
        loaded.sort();
        (loaded, fonts.mono.as_str().to_string())
    }
}

fn load(file: &str) -> What {
    What::Load {
        file: FileName::new(file).unwrap(),
        by: Some([9; 32]),
        at: Some(1_800_000_000),
    }
}

/// Two files of one face, which are larger than a page, and others.
fn files() -> Vec<(&'static str, Vec<u8>)> {
    let mut second = Made::plain("Squares");
    second.letters[5].advance = 400;
    second.letters[6].advance = 400;
    let mut bold = Made::plain("Squares");
    bold.weight = 700;
    vec![
        ("bold.ttf", bold.file()),
        ("broken.ttf", b"this is no font at all".to_vec()),
        ("mono.ttf", {
            let mut mono = Made::plain("noto sans mono");
            mono.letters[7].advance = 500;
            mono.letters.pop();
            mono.file()
        }),
        ("one.ttf", Made::plain("Squares").file()),
        ("other.ttf", Made::plain("Other").file()),
        ("two.ttf", second.file()),
    ]
}

fn disk() -> Drive {
    Drive::new(image(&files()))
}

#[test]
fn a_font_is_loaded_and_there_after_a_restart() {
    let node = Node::new();
    let mut run = node.started();
    assert_eq!(run.seen(), (vec![], "Noto Sans Mono".into()));
    run.library.job(Job::Look, &mut disk(), &mut run.heard);
    let (state, offers) = run.heard.disk.take().unwrap();
    assert_eq!((state, offers.len()), (DiskState::READY, 6));

    let got = run.does(load("one.ttf"), &mut disk());
    assert_eq!(got, Ok(Some(name("Squares"))));
    let squares = vec![("Squares".to_string(), 400)];
    assert_eq!(run.seen(), (squares.clone(), "Noto Sans Mono".into()));
    let got = run.does(What::Choose(Some(name("SQUARES"))), &mut disk());
    assert_eq!(got, Ok(Some(name("Squares"))), "as the font spells it");
    assert_eq!(run.seen().1, "Squares");
    // Who and when are kept.
    let kept = node.kept();
    let font = kept.iter().find(|o| !o.octets.is_empty()).unwrap();
    let by = [&[9; 32][..], &1_800_000_000_i64.to_be_bytes()].concat();
    assert_eq!(font.attributes[&LOADED], by);
    assert!(font.octets.len() > PAGE, "more than one page");

    node.volume.borrow_mut().power();
    let mut run = node.started();
    assert_eq!(run.seen(), (squares, "Squares".into()));

    // It goes, and windows go back. The wish stays.
    let got = run.does(What::Remove(name("squares")), &mut disk());
    assert_eq!(got, Ok(Some(name("Squares"))));
    assert_eq!(run.seen(), (vec![], "Noto Sans Mono".into()));
    let chosen = run.heard.service.catalog().chosen();
    assert_eq!(chosen, Some(name("Squares")));
    let run = node.started();
    assert_eq!(run.seen(), (vec![], "Noto Sans Mono".into()));
    assert!(run.heard.log.is_empty() && run.heard.not_taken.is_empty());
}

#[test]
fn a_font_replaces_the_one_of_the_same_face() {
    let node = Node::new();
    let mut run = node.started();
    for file in ["one.ttf", "bold.ttf", "two.ttf"] {
        run.does(load(file), &mut disk()).unwrap();
    }
    let both = vec![("Squares".to_string(), 400), ("Squares".to_string(), 700)];
    assert_eq!(run.seen().0, both);
    assert_eq!(node.kept().len(), 2);
    assert_eq!(node.started().seen().0, both);
    let two = files().pop().unwrap().1;
    assert!(node.kept().iter().any(|o| o.octets == two));
    // Both go at once.
    run.does(What::Remove(name("Squares")), &mut disk())
        .unwrap();
    assert!(node.kept().is_empty() && run.seen().0.is_empty());
}

#[test]
fn what_cannot_be_done_says_why() {
    let node = Node::new();
    let mut run = node.started();
    let drive = &mut disk();
    run.does(load("one.ttf"), drive).unwrap();
    let before = node.kept();
    let mut gone = Drive::default();
    for (what, why) in [
        (load("nothing.ttf"), Problem::NO_FILE),
        (load("broken.ttf"), Problem::NO_FONT),
        (load("one.ttf"), Problem::THERE_ALREADY),
        (load("mono.ttf"), Problem::SHIPPED),
        (What::Remove(name("Noto Sans Mono")), Problem::SHIPPED),
        (What::Remove(name("Nobody's")), Problem::NO_FAMILY),
        (What::Choose(Some(name("Nobody's"))), Problem::NO_FAMILY),
    ] {
        assert_eq!(run.does(what, drive), Err(why), "{what:?}");
        assert_eq!(node.kept(), before);
    }
    assert_eq!(run.does(load("one.ttf"), &mut gone), Err(Problem::NO_DISK));
    // The one that replaces it isn't of one width, and can be loaded.
    run.does(load("two.ttf"), drive).unwrap();
    let choose = What::Choose(Some(name("Squares")));
    assert_eq!(run.does(choose, drive), Err(Problem::NOT_MONOSPACED));
    assert_eq!(run.does(What::Choose(None), drive), Ok(None));

    node.volume.borrow_mut().room = 0;
    assert_eq!(run.does(load("other.ttf"), drive), Err(Problem::NO_ROOM));
    node.volume.borrow_mut().away = true;
    assert_eq!(run.does(load("other.ttf"), drive), Err(Problem::NOT_KEPT));
    assert!(run.heard.not_taken.is_empty());

    // A node that keeps nothing.
    let mut none = Library::<Real, _>::new(None, Memory::new(node.page.clone()));
    assert!(!none.wants_sync());
    none.job(Job::Task(1, load("one.ttf")), drive, &mut run.heard);
    let problem = run.heard.ended.unwrap().1;
    assert_eq!(problem, Some(Problem::NOT_KEPT));
}

/// Windows take the regular and the bold face of a family, so both have to be
/// monospaced, and as wide as each other, whatever else there is. Whenever that
/// ends they have the system's font.
#[test]
fn windows_get_a_family_only_if_both_their_faces_fit() {
    let squares = What::Choose(Some(name("Squares")));
    let sizes = |advance, weight| {
        let mut made = Made::plain("Squares");
        made.weight = weight;
        made.letters.iter_mut().for_each(|l| l.advance = advance);
        made.file()
    };
    let mut files = files();
    files.push(("wide.ttf", sizes(700, 700)));
    files.push(("light.ttf", {
        let mut light = Made::plain("Squares");
        light.weight = 300;
        light.letters[5].advance = 400;
        light.file()
    }));
    let drive = &mut Drive::new(image(&files));
    // The regular one is varied, and the bold one isn't.
    let node = Node::new();
    let mut run = node.started();
    run.does(load("bold.ttf"), drive).unwrap();
    run.does(squares, drive).unwrap();
    assert_eq!(run.seen().1, "Squares");
    run.does(load("two.ttf"), drive).unwrap();
    assert_eq!(run.seen().1, "Noto Sans Mono");
    assert_eq!(node.started().seen().1, "Noto Sans Mono");
    run.does(What::Choose(None), drive).unwrap();
    assert_eq!(run.does(squares, drive), Err(Problem::NOT_MONOSPACED));
    // Both are monospaced, of two widths.
    run.does(load("one.ttf"), drive).unwrap();
    run.does(squares, drive).unwrap();
    assert_eq!(run.seen().1, "Squares");
    run.does(load("wide.ttf"), drive).unwrap();
    assert_eq!(run.seen().1, "Noto Sans Mono");
    // What windows never use doesn't matter.
    run.does(load("bold.ttf"), drive).unwrap();
    run.does(load("light.ttf"), drive).unwrap();
    assert_eq!(run.seen().1, "Squares");
}

/// No loaded font has a shipped one's name, in no other weight either: a text that
/// asks for that weight would get its letters. One that was there first isn't used.
#[test]
fn no_font_takes_a_shipped_name_at_another_weight() {
    let mut bold = Made::plain("noto sans mono");
    bold.weight = 700;
    let mut files = files();
    files.push(("heavy.ttf", bold.file()));
    let drive = &mut Drive::new(image(&files));
    let mut node = Node::new();
    let mut run = node.started();
    assert_eq!(run.does(load("heavy.ttf"), drive), Err(Problem::SHIPPED));
    assert_eq!(run.seen().0, []);
    run.does(load("other.ttf"), drive).unwrap();
    let mut other = Made::plain("Other");
    other.weight = 700;
    node.mono = Box::leak(other.file().into_boxed_slice());
    let mut run = node.started();
    assert_eq!((run.seen().0, run.heard.refused), (vec![], 1));
    // It can be taken away, and the one that ships can't.
    let gone = What::Remove(name("Other"));
    run.does(gone, drive).unwrap();
    assert_eq!((node.kept().len(), run.heard.refused), (0, 0));
    assert_eq!(run.does(gone, drive), Err(Problem::SHIPPED));
}

#[test]
fn only_so_many_and_so_large_fonts_are_loaded() {
    let node = Node::new();
    let mut run = node.started();
    let families: Vec<&'static str> = (0..=limits::LOADED)
        .map(|i| &*Box::leak(format!("Family {i}").into_boxed_str()))
        .collect();
    let one = |family: &'static str| {
        let file = Made::plain(family).file();
        Drive::new(image(&[("a", file)]))
    };
    for family in &families[..limits::LOADED] {
        run.does(load("a"), &mut one(family)).unwrap();
    }
    let last = families[limits::LOADED];
    let many = run.does(load("a"), &mut one(last));
    assert_eq!(many, Err(Problem::TOO_MANY));
    assert_eq!(run.seen().0.len(), limits::LOADED);
    assert_eq!(node.started().seen().0.len(), limits::LOADED);
    // One may be replaced all the same.
    let mut other = Made::plain(families[3]);
    other.letters.pop();
    let mut drive = Drive::new(image(&[("a", other.file())]));
    run.does(load("a"), &mut drive).unwrap();
    assert_eq!(run.seen().0.len(), limits::LOADED);
    assert!(run.heard.not_taken.is_empty());

    // By octets: files with 3 MiB behind their tables.
    let node = Node::new();
    let mut run = node.started();
    let mut loaded = 0;
    let why = loop {
        let mut file = Made::plain(families[loaded]).file();
        file.resize(3 << 20, 0);
        let mut drive = Drive {
            octets: image(&[("a", file)]),
            there: true,
            ..Drive::default()
        };
        drive.octets.resize(4 << 20, 0);
        match run.does(load("a"), &mut drive) {
            Ok(_) => loaded += 1,
            Err(why) => break why,
        }
    };
    assert_eq!((loaded, why), (5, Problem::TOO_LARGE));
}

/// A stored font that isn't what was stored is counted, and can be taken away or
/// loaded again.
#[test]
fn a_damaged_font_is_not_used() {
    for again in [false, true] {
        let node = Node::new();
        let mut run = node.started();
        run.does(load("one.ttf"), &mut disk()).unwrap();
        run.does(What::Choose(Some(name("Squares"))), &mut disk())
            .unwrap();
        for object in node.volume.borrow_mut().kept.values_mut() {
            if let Some(octet) = object.octets.get_mut(5_000) {
                *octet ^= 1;
            }
        }
        node.volume.borrow_mut().power();
        let mut run = node.started();
        assert_eq!(run.seen(), (vec![], "Noto Sans Mono".into()));
        assert_eq!(run.heard.refused, 1);
        assert_eq!(
            run.heard.log,
            ["a stored font isn't what was stored: \"Squares\""]
        );
        if again {
            run.does(load("one.ttf"), &mut disk()).unwrap();
            assert_eq!(run.seen().1, "Squares");
            assert_eq!(node.kept().len(), 2);
        } else {
            run.does(What::Remove(name("Squares")), &mut disk())
                .unwrap();
            assert_eq!(node.kept().len(), 1, "the wish");
        }
        assert_eq!(run.heard.refused, 0);
    }
}

/// The disk can't read the first of two fonts. The second is used, and the first can
/// be taken away, or loaded again. If even its name can't be read it only stays.
#[test]
fn a_font_that_the_disk_cannot_read_holds_up_no_other() {
    for named in [true, false] {
        let node = Node::new();
        let mut run = node.started();
        for what in [
            load("one.ttf"),
            load("other.ttf"),
            What::Choose(Some(name("Other"))),
        ] {
            run.does(what, &mut disk()).unwrap();
        }
        node.volume.borrow_mut().broken = Some(([1; 32], !named));
        let mut run = node.started();
        let other = (vec![("Other".into(), 400)], "Other".into());
        assert_eq!(run.seen(), other);
        assert_eq!(run.heard.refused, 1);
        let logged = run
            .heard
            .log
            .iter()
            .any(|l| l.contains("the disk can't read"));
        assert!(logged, "{:?}", run.heard.log);
        // Everything else goes on.
        run.does(load("bold.ttf"), &mut disk()).unwrap();
        run.does(What::Choose(None), &mut disk()).unwrap();
        if named {
            run.does(What::Remove(name("Squares")), &mut disk())
                .unwrap();
            assert_eq!((run.seen().0, run.heard.refused), (other.0, 0));
            assert_eq!(node.kept().len(), 1);
        }
        run.does(load("one.ttf"), &mut disk()).unwrap();
        assert!(run.seen().0.contains(&("Squares".into(), 400)));
    }
}

/// If a part of the store's list can't be read, nothing that was there is taken
/// for gone.
#[test]
fn a_list_with_a_hole_takes_nothing_away() {
    let node = Node::new();
    let mut run = node.started();
    run.does(load("one.ttf"), &mut disk()).unwrap();
    {
        let mut volume = node.volume.borrow_mut();
        volume.missing = true;
        volume.kept.clear();
        volume.now.clear();
    }
    run.library.sync(&mut run.heard).unwrap();
    assert_eq!(run.seen().0.len(), 1);
    assert!(run.heard.log[0].contains("damaged"));
}

/// A file that ends the run is known to the next one, also when it is stored.
#[test]
fn a_file_that_ends_the_service_does_not_end_it_for_ever() {
    let node = Node::new();
    let long = std::fs::read(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../assets/fonts/NotoSansMath-Regular.ttf"
    ))
    .unwrap();
    let mut drive = Drive::new(image(&[("long", long)]));
    let mut run = node.started();
    run.heard.checks_end = true;
    let ends = catch_unwind(AssertUnwindSafe(|| run.does(load("long"), &mut drive)));
    assert!(ends.is_err_and(|e| e.is::<Ends>()));
    assert!(node.kept().is_empty());
    let mut run = node.started();
    let why = run.does(load("long"), &mut drive);
    assert_eq!(why, Err(Problem::ENDED_THE_SERVICE));
    // The one after that tries again.
    let mut run = node.started();
    run.does(load("long"), &mut drive).unwrap();
    for refused in [false, true] {
        let mut run = node.run();
        run.heard.checks_end = true;
        let sync = || run.library.sync(&mut run.heard);
        let ends = catch_unwind(AssertUnwindSafe(sync));
        assert_eq!(ends.is_ok(), refused);
    }
}

/// Every change, with a fault at every call that it makes of the store, and then
/// a new run. The store has what it had before or what it should have after, and
/// what the person heard is true.
#[test]
fn a_fault_at_every_call_leaves_a_font_whole_or_not_at_all() {
    let faults = [
        Fault::Says(Lost::Away),
        Fault::Says(Lost::NoSpace),
        Fault::Says(Lost::Unsure),
        Fault::Says(Lost::Broken),
        Fault::DoneUnsure,
        Fault::EndsBefore,
        Fault::EndsAfter,
        Fault::PowerBefore,
        Fault::PowerAfter,
        Fault::AwayFromNow,
    ];
    let squares = What::Choose(Some(name("Squares")));
    let other = What::Choose(Some(name("Other")));
    let first = [load("one.ttf"), load("other.ttf"), squares];
    let mut made = 0;
    for (before, what) in [
        (&[][..], load("one.ttf")),
        (&first[..], load("two.ttf")),
        (&first[..1], load("bold.ttf")),
        (&first[..], What::Remove(name("Squares"))),
        (&first[..2], squares),
        (&first[..], other),
        (&first[..], What::Choose(None)),
    ] {
        let ready = || {
            let node = Node::new();
            let mut run = node.started();
            for what in before {
                run.does(*what, &mut disk()).unwrap();
            }
            (node, run)
        };
        let (node, mut run) = ready();
        let old = (node.kept(), run.seen());
        node.volume.borrow_mut().calls = 0;
        run.does(what, &mut disk()).unwrap();
        let calls = node.volume.borrow().calls;
        let new = (node.kept(), run.seen());
        assert_ne!(old.0, new.0);
        // At least a change and its commit.
        assert!(calls >= 2, "{what:?}: {calls}");
        for at in 0..calls {
            for fault in faults {
                let (node, mut run) = ready();
                node.fault(at, fault);
                let said = catch_unwind(AssertUnwindSafe(|| run.does(what, &mut disk())));
                let it = format!("{what:?}, {fault:?} at {at} of {calls}: {said:?}");
                node.mend();
                let kept = node.kept();
                assert!(kept == old.0 || kept == new.0, "{it}");
                let is_new = kept == new.0;
                match &said {
                    Ok(Ok(_)) => assert!(is_new, "{it}"),
                    // Nobody knew.
                    Ok(Err(Problem::UNSURE)) => assert_eq!(fault, Fault::AwayFromNow, "{it}"),
                    Ok(Err(_)) => assert!(!is_new, "{it}"),
                    Err(_) => {}
                }
                if said.is_ok() {
                    // What clients see of this run is right at once, and once
                    // it could look again.
                    let seen = if is_new { &new.1 } else { &old.1 };
                    if run.library.wants_sync() {
                        run.library.sync(&mut run.heard).unwrap();
                    }
                    assert_eq!(&run.seen(), seen, "{it}");
                    assert!(run.heard.not_taken.is_empty(), "{it}");
                }
                let run = node.started();
                assert_eq!(&run.seen(), if is_new { &new.1 } else { &old.1 }, "{it}");
                let volume = node.volume.borrow();
                assert_eq!(volume.now, volume.kept, "something is left over: {it}");
                made += 1;
            }
        }
    }
    assert!(made > 300, "{made}");
}

/// A fault at every call of a start. The next start finds all.
#[test]
fn a_fault_at_every_call_of_a_start_loses_nothing() {
    let node = Node::new();
    let mut run = node.started();
    for what in [
        load("one.ttf"),
        load("bold.ttf"),
        What::Choose(Some(name("Squares"))),
    ] {
        run.does(what, &mut disk()).unwrap();
    }
    let want = run.seen();
    node.volume.borrow_mut().calls = 0;
    node.started();
    let calls = node.volume.borrow().calls;
    for at in 0..calls {
        for fault in [
            Fault::Says(Lost::Away),
            Fault::DoneUnsure,
            Fault::EndsAfter,
            Fault::AwayFromNow,
        ] {
            node.fault(at, fault);
            let mut run = node.run();
            let done = catch_unwind(AssertUnwindSafe(|| run.library.sync(&mut run.heard)));
            node.mend();
            match done {
                Ok(Ok(())) => {}
                Ok(Err(_)) => {
                    assert!(run.library.wants_sync());
                    run.library.sync(&mut run.heard).unwrap();
                }
                Err(_) => run = node.started(),
            }
            assert_eq!(run.seen(), want, "{fault:?} at {at}");
            assert!(run.heard.not_taken.is_empty());
        }
    }
}

/// The font disk fails or changes at every read of a load.
#[test]
fn a_font_disk_that_changes_loads_a_whole_file_or_none() {
    let mut drive = disk();
    Node::new()
        .started()
        .does(load("one.ttf"), &mut drive)
        .unwrap();
    let calls = drive.calls;
    let other = image(&[("one.ttf", Made::plain("Changed").file())]);
    let mut torn = image(&files());
    let end = torn.len();
    torn[4096..end].fill(0xa5);
    for at in 0..calls {
        for then in [Then::Fails, Then::Is(other.clone()), Then::Is(torn.clone())] {
            let node = Node::new();
            let mut run = node.started();
            let mut drive = disk();
            drive.then = Some((at, then));
            match run.does(load("one.ttf"), &mut drive) {
                Ok(family) => {
                    let whole = ["Squares", "Changed"].map(|n| Some(name(n)));
                    assert!(whole.contains(&family));
                    assert_eq!(node.kept().len(), 1);
                }
                Err(why) => {
                    assert!(matches!(why, Problem::UNREADABLE | Problem::CHANGED));
                    assert!(node.kept().is_empty());
                }
            }
        }
    }
}

/// Changes by chance, with faults, against what should be there.
#[test]
fn many_changes_by_chance() {
    let node = Node::new();
    let mut random = Random(0xf0e1);
    let names = ["one.ttf", "two.ttf", "bold.ttf", "other.ttf", "broken.ttf"];
    let families = ["Squares", "Other", "Noto Sans Mono"];
    let mut run = node.started();
    for _ in 0..1_500 {
        let what = match random.below(4) {
            0 | 1 => load(names[random.below(5)]),
            2 => What::Remove(name(families[random.below(3)])),
            _ => What::Choose(families.get(random.below(4)).map(|family| name(family))),
        };
        let faults = [
            Fault::Says(Lost::Unsure),
            Fault::DoneUnsure,
            Fault::EndsBefore,
            Fault::PowerAfter,
            Fault::AwayFromNow,
        ];
        node.fault(random.below(60), faults[random.below(5)]);
        let before = node.kept();
        let said = catch_unwind(AssertUnwindSafe(|| run.does(what, &mut disk())));
        node.mend();
        match said {
            Err(_) => run = node.started(),
            Ok(Err(why)) if why != Problem::UNSURE => assert_eq!(node.kept(), before),
            Ok(_) => {}
        }
        if run.library.wants_sync() {
            run.library.sync(&mut run.heard).unwrap();
        }
        let volume = node.volume.borrow();
        assert_eq!(volume.now, volume.kept);
        let wish = volume.kept.values();
        let wish = wish.filter(|o| o.attributes.contains_key(&CHOSEN)).count();
        assert!(wish <= 1);
        let fonts = volume.kept.len() - wish;
        drop(volume);
        assert_eq!(run.seen().0.len(), fonts);
        assert_eq!(run.seen(), node.started().seen());
        assert!(run.heard.not_taken.is_empty());
        // The numbers of the model's objects are few.
        let mut volume = node.volume.borrow_mut();
        if volume.next > 200 {
            volume.next = 0;
            volume.kept.clear();
            volume.now.clear();
            drop(volume);
            run = node.started();
        }
    }
}
