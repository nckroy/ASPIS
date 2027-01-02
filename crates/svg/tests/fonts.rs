// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Fonts that come, change and go while a document is there: its picture is
//! always the one that it had if they had been there from the start, and no
//! drawing takes more than the document's work says.

mod common;

use std::{cell::Cell, collections::BTreeSet};

use aspis_raster::Raster;
use aspis_svg::{
    Ask, Attribute, Bound, Came, Document, Face, Families, FontFamily, Generic, Kind, Letter,
    Letters, Line, List, Making, Op, ROOT, Refused, Size, Stand, Step, Tools,
    limits::{FACES, FAMILIES, WORK},
    work::LARGEST,
};
use common::{
    ANY, Random, SCREEN,
    change::{Change, Value, with_ops},
    draw::{Pads, Picture, draw},
    grown::Grown,
    insert, k, keep, made,
    model::Model,
    n, random, refuse, runs, set, state, text, try_keep,
};

/// How often a run met something.
#[derive(Debug, Default)]
struct Tally {
    drawn: u64,
    /// Drawings that were in progress when the letters changed.
    overtaken: u64,
    /// Changes of letters of which something is seen, and all others.
    seen: u64,
    unseen: u64,
    made: u64,
    refused: u64,
    faces: usize,
}

/// The faces of a model's text, as a document counts them.
fn faces(model: &Model, letters: &dyn Letters) -> usize {
    let (seen, _) = model.seen_and_written(letters);
    let mut all = BTreeSet::new();
    for (handle, one) in &seen {
        let element = &model.elements[handle];
        let hidden = one.style.visibility != aspis_svg::Visibility::Visible;
        let Some(place) = one.place.as_ref().filter(|_| !hidden) else {
            continue;
        };
        if element.text.is_empty() || one.style.fill == aspis_svg::Ink::None {
            continue;
        }
        let ask = model.ask(&one.style, Some(place));
        all.insert((
            one.style.font_family,
            ask.weight,
            ask.size,
            ask.scale.map(|k| k.raw()),
        ));
    }
    all.len()
}

/// A text gets another family, size or weight, or the document other lists.
fn dress(r: &mut Random, model: &Model) -> Vec<Change> {
    let texts = model.elements.iter();
    let texts: Vec<_> = texts.filter(|(_, e)| e.kind == Kind::Text).collect();
    let mut changes = vec![random::families(r)];
    if !texts.is_empty() {
        for _ in 0..3 {
            let (handle, _) = r.of(&texts);
            let value = match r.next() % 4 {
                0 => Attribute::FontWeight(r.of(&[400, 700])),
                1 => Attribute::FontSize(n(r.of(&[10.0, 14.5, 16.0, 30.0, 70.0]))),
                _ => Attribute::FontFamily(FontFamily::List(r.within(0, 5) as u8)),
            };
            changes.push(Change::Set(*handle, Value::Plain(value)));
        }
    }
    if r.one_in(2) {
        changes.remove(0);
    }
    changes
}

fn run(seed: u64, tally: &mut Tally) {
    let mut r = Random(seed);
    let size = Size {
        width: r.within(60, 300) as u32,
        height: r.within(60, 300) as u32,
    };
    let mut tools = Tools::new(Grown::default()).unwrap();
    let mut others = Grown::default();
    let mut raster = Raster::new().unwrap();
    let mut document = Document::new(size, true);
    let mut model = Model::new(size, true);
    let mut canvas = Picture::new(size);
    // Some lines in families with names.
    let name = |r: &mut Random| char::from(b'A' + r.within(0, 6) as u8).to_string();
    let lists = (0..5).map(|_| (vec![name(&mut r), name(&mut r)], Generic::Mono));
    let mut first = vec![Change::Families(lists.collect())];
    for i in 1..8 {
        let set = |value| Change::Set(i, Value::Plain(value));
        first.extend([
            Change::Create(i, Kind::Text),
            set(Attribute::X(n(4.0))),
            set(Attribute::Y(n(f64::from(i) * 24.0))),
            set(Attribute::FontFamily(FontFamily::List(i as u8 % 6))),
            Change::Text(i, random::sentence(&mut r)),
            Change::Insert(i, ROOT, None),
        ]);
    }
    model.batch(&first).unwrap();
    with_ops(&first, |ops| {
        try_keep(&mut document, ops, ANY, tools.letters()).unwrap();
    });
    let (mut spent, mut calls) = (0, 0);
    for round in 0..90 {
        let when = format!("seed {seed}, round {round}");
        if r.one_in(3) {
            let was = document.drawing();
            if r.one_in(3) {
                let families = r.next() as u16;
                tools.letters_mut().set_families(families);
                others.set_families(families);
            } else {
                for _ in 0..r.within(1, 6) {
                    let (family, block) = (r.within(2, 8) as u16, r.of(&[1, 2, 3, 3, 3, 7]));
                    tools.letters_mut().comes(family, block);
                    others.comes(family, block);
                }
            }
            let before = *document.damage();
            // A batch does it by itself.
            if r.one_in(4) {
                try_keep(&mut document, &[][..], 0, tools.letters()).unwrap();
            } else if document.refresh(tools.letters()) {
                assert!(!document.drawing(), "{when}");
                tally.seen += 1;
                tally.overtaken += u64::from(was);
            } else {
                assert_eq!(*document.damage(), before, "{when}");
                tally.unseen += 1;
            }
            assert!(!document.refresh(tools.letters()), "{when}");
            if !document.drawing() {
                (spent, calls) = (0, 0);
            }
        }
        let changes = match r.next() % 4 {
            0 => dress(&mut r, &model),
            _ => random::touch(&mut r, &model),
        };
        let mut next = model.clone();
        let fine = next.batch(&changes).is_ok();
        with_ops(&changes, |ops| {
            let was = faces(&model, tools.letters());
            match document.prepare(ops, ANY, tools.letters()) {
                Ok(prepared) if !r.one_in(5) => {
                    prepared.keep();
                    let is = faces(&next, tools.letters());
                    assert!(is <= FACES || is <= was, "{when}: {is} faces after {was}");
                    model = next;
                    (spent, calls) = (0, 0);
                    tally.faces = tally.faces.max(is);
                }
                Ok(_) => {}
                Err(refused) => {
                    let Refused::Over { bound, .. } = refused else {
                        assert!(!fine, "{when}: {refused:?}");
                        return;
                    };
                    tally.refused += 1;
                    if bound == Bound::Faces {
                        let is = faces(&next, tools.letters());
                        assert!(is > FACES && is > was, "{when}: {is} faces after {was}");
                    } else {
                        assert!(bound == Bound::Work || !fine, "{when}: {refused:?}");
                    }
                }
            }
        });
        // What it says of itself is what one says that is made now.
        if r.one_in(8) {
            let mut fresh = Document::new(size, true);
            with_ops(&model.anew(), |ops| {
                let kept = try_keep(&mut fresh, ops, ANY, tools.letters());
                if kept.is_ok() {
                    let (fresh, is) = (state(&fresh), state(&document));
                    assert_eq!((fresh.tree, fresh.work), (is.tree, is.work), "{when}");
                }
            });
        }
        let most = if r.one_in(2) {
            r.within(1, 5)
        } else {
            i64::MAX
        };
        let budget = r.of(&[1, 3, 40, 100_000]);
        for _ in 0..most {
            let painted = document.paint(&mut tools, &mut Pads, &mut canvas.canvas(), budget);
            spent += u64::from(painted.work);
            calls += 1;
            assert!(painted.work <= budget + LARGEST as u32, "{when}");
            let bound = document.work() * 5 / 2 + calls;
            assert!(spent <= bound, "{when}: {spent} of {bound}");
            assert!(calls <= bound, "{when}: it never ends");
            if !painted.done {
                continue;
            }
            (spent, calls) = (0, 0);
            tally.drawn += 1;
            let whole = draw(&model, &mut others, &mut raster);
            let differs = whole.differs(&canvas);
            assert!(differs.is_none(), "{when}: at {differs:?}\n{changes:?}");
            break;
        }
    }
    tally.made += tools.letters().made;
}

#[test]
fn a_picture_is_right_whenever_fonts_come_and_go() {
    let mut tally = Tally::default();
    let runs = runs(60);
    for seed in 0..runs {
        run(seed, &mut tally);
    }
    println!("{tally:?}");
    let some = |n: u64, each: u64| assert!(n > runs * each, "{n}: {tally:?}");
    some(tally.drawn, 30);
    some(tally.seen, 6);
    some(tally.unseen, 1);
    some(tally.made, 100);
    assert!(tally.overtaken > runs / 4 && tally.refused > 0, "{tally:?}");
    assert!(tally.faces > 8, "{tally:?}");
}

/// Counts what a document asks of its letters.
struct Counted<'a>(&'a Grown, Cell<u32>);

impl Counted<'_> {
    fn count(&self) {
        self.1.set(self.1.get() + 1);
    }
}

impl Letters for Counted<'_> {
    fn now(&self) -> Stand {
        self.0.now()
    }
    fn came(&self, since: Stand) -> Came {
        self.0.came(since)
    }
    fn face(&self, ask: &Ask<'_>) -> Face {
        self.count();
        self.0.face(ask)
    }
    fn line(&self, face: Face) -> Line {
        self.0.line(face)
    }
    fn letter(&self, face: Face, letter: char) -> Letter {
        self.count();
        self.0.letter(face, letter)
    }
    fn making(&self, face: Face, block: u32) -> Making {
        self.count();
        self.0.making(face, block)
    }
}

/// Every letter that comes brings every document to look. One that neither has it
/// nor waits for it asks nothing again, however many faces and letters it has.
#[test]
fn letters_of_others_cost_a_document_nothing() {
    let mut letters = Grown::default();
    letters.set_families(1);
    for block in 1..4 {
        letters.comes(2, block);
    }
    let mut document = Document::new(SCREEN, false);
    let list = [Families {
        names: List::new(&["A"]),
        generic: Generic::Mono,
    }];
    let mut ops = vec![Op::Families(List::new(&list))];
    for i in 1..=FACES as u32 {
        ops.extend(made(i, Kind::Text, ROOT));
        // The last one is of a block that isn't there.
        ops.push(text(i, "!Aa\u{201c}"));
        ops.push(set(i, Attribute::Y(n(40.0))));
        ops.push(set(i, Attribute::FontFamily(FontFamily::List(0))));
        ops.push(set(i, Attribute::FontSize(n(f64::from(i) + 8.0))));
    }
    try_keep(&mut document, &ops[..], ANY, &letters).unwrap();
    let asks = |document: &mut Document, letters: &Grown| {
        let counted = Counted(letters, Cell::new(0));
        let again = document.refresh(&counted);
        (again, counted.1.get())
    };
    for block in 40..60 {
        letters.comes(2, block);
        assert_eq!(asks(&mut document, &letters), (false, 0), "{block}");
    }
    // What it waits for, and then nothing any more.
    letters.comes(2, 0x201c / 32);
    let (again, asked) = asks(&mut document, &letters);
    assert!(again && asked >= 4 * FACES as u32, "{asked}");
    assert_eq!(state(&document).work, {
        let mut fresh = Document::new(SCREEN, false);
        try_keep(&mut fresh, &ops[..], ANY, &letters).unwrap();
        state(&fresh).work
    });
    letters.comes(2, 0x201c / 32 + 64);
    let (again, asked) = asks(&mut document, &letters);
    assert!(!again && asked <= FACES as u32, "{asked}");
    // Other fonts are others for every text.
    letters.set_families(0);
    assert!(asks(&mut document, &letters).0);
}

/// A document draws its text in 16 faces, and in none more.
#[test]
fn a_document_has_so_many_faces_and_no_more() {
    let mut document = Document::new(SCREEN, false);
    let mut ops = Vec::new();
    for i in 1..=FACES as u32 {
        ops.extend(made(i, Kind::Text, ROOT));
        ops.push(text(i, "a"));
        ops.push(set(i, Attribute::FontSize(n(f64::from(i)))));
    }
    keep(&mut document, &ops);
    let more = 100;
    let another = [
        aspis_svg::Op::Create {
            element: more,
            kind: Kind::Text,
        },
        text(more, "b"),
        set(more, Attribute::FontSize(n(50.0))),
        insert(more, ROOT),
    ];
    let over = Refused::Over {
        bound: Bound::Faces,
        maximum: FACES as u64,
        at: another.len() as u32,
    };
    assert_eq!(refuse(&mut document, &another), over);
    // One that is there already is fine, and so is one that nobody sees.
    let same = set(more, Attribute::FontSize(n(3.0)));
    keep(&mut document, &[&another[..], &[same]].concat());
    let twice = [Step::Scale(k(2.0), k(2.0))];
    let scaled = set(more, Attribute::Transform(List::new(&twice)));
    assert_eq!(
        refuse(&mut document, &[scaled]),
        Refused::Over {
            bound: Bound::Faces,
            maximum: FACES as u64,
            at: 1
        }
    );
    let hidden = Attribute::Visibility(aspis_svg::Visibility::Hidden);
    keep(&mut document, &[set(more, hidden), scaled]);
    // All of them may be others at once.
    let mut ops = Vec::new();
    for i in 1..=FACES as u32 {
        ops.push(set(i, Attribute::FontSize(n(f64::from(100 + i)))));
    }
    for _ in 0..3 {
        keep(&mut document, &ops);
        let back = |i: u32| set(i, Attribute::FontSize(n(f64::from(i))));
        keep(
            &mut document,
            &(1..=FACES as u32).map(back).collect::<Vec<_>>(),
        );
    }
}

/// Letters of more blocks than there are places, before and after a batch, are
/// counted for the document that is there in the end.
#[test]
fn many_different_letters_cost_what_they_cost_from_the_start() {
    let letters = Grown::default();
    // 100 blocks of letters, and 100 others.
    let some = |from: u32| -> String {
        let all = (0..100).filter_map(|i| char::from_u32(from + i * 32));
        all.collect()
    };
    let (one, other) = (some(0x4e00), some(0x5e00));
    let with = |words: &[&str]| {
        let mut document = Document::new(SCREEN, false);
        keep_with(&mut document, &made(1, Kind::Text, ROOT), &letters);
        for words in words {
            keep_with(&mut document, &[text(1, words)], &letters);
        }
        document
    };
    let (mut changed, fresh) = (with(&[&one, &other]), with(&[&other]));
    assert_eq!(changed.work(), fresh.work());
    // One that isn't kept leaves nothing.
    drop(changed.prepare(&[text(1, &one)][..], ANY, &letters));
    assert_eq!(state(&changed).work, fresh.work());
    keep_with(&mut changed, &[text(1, &one)], &letters);
    assert_eq!(changed.work(), with(&[&one]).work());
    assert!(changed.work() < WORK);
}

fn keep_with(document: &mut Document, ops: &[Op<'_>], letters: &dyn Letters) {
    try_keep(document, ops, ANY, letters).unwrap();
}

/// The same letters again and again are made once, and others each time.
#[test]
fn a_letter_is_paid_for_once_and_its_copies_each_time() {
    let letters = Grown::default();
    let work = |words: &str| {
        let mut document = Document::new(SCREEN, false);
        keep_with(&mut document, &made(1, Kind::Text, ROOT), &letters);
        let empty = document.work();
        let y = set(1, Attribute::Y(n(300.0)));
        keep_with(&mut document, &[y, text(1, words)], &letters);
        document.work() - empty
    };
    let (one, many) = (work("a"), work(&"a".repeat(200)));
    // A copy is some tenth of making it, or less.
    assert!(many < one * 100, "{one} and {many}");
    let block: String = ('`'..='~').collect();
    let all = work(&block);
    assert!(work(&block.repeat(10)) < 5 * all, "{all}");
}

#[test]
fn lists_of_families_have_limits() {
    let mut document = Document::new(SCREEN, false);
    fn list<'a>(names: List<'a, &'a str>) -> Families<'a> {
        Families {
            names,
            generic: Generic::Sans,
        }
    }
    let empty = document.octets();
    let four = ["Noto Sans Mono", "b", "\u{e9}", "d"];
    let lists = [list(List::new(&four)); FAMILIES];
    keep(&mut document, &[Op::Families(List::new(&lists))]);
    assert!(document.octets() > empty);
    // Another one in its place, twice in one batch.
    let one = [list(List::EMPTY)];
    let one = Op::Families(List::new(&one));
    let all = Op::Families(List::new(&lists));
    keep(&mut document, &[one, all, one]);
    keep(&mut document, &[Op::Families(List::EMPTY)]);
    assert_eq!(document.octets(), empty);

    let over = |maximum| Refused::Over {
        bound: Bound::Families,
        maximum,
        at: 0,
    };
    let lists = [list(List::EMPTY); FAMILIES + 1];
    let refused = refuse(&mut document, &[Op::Families(List::new(&lists))]);
    assert_eq!(refused, over(16));
    let five = ["a"; 5];
    let refused = refuse(
        &mut document,
        &[Op::Families(List::new(&[list(List::new(&five))]))],
    );
    assert_eq!(refused, over(4));
    let long = "x".repeat(65);
    for name in ["", "a\nb", "\u{7f}", &long] {
        let names = [name];
        let lists = [list(List::new(&names))];
        let refused = refuse(&mut document, &[Op::Families(List::new(&lists))]);
        let bad = matches!(
            refused,
            Refused::Bad {
                problem: aspis_svg::Problem::BadValue,
                ..
            }
        );
        assert!(bad, "{name:?}: {refused:?}");
    }
}
