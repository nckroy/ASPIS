// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! **What a whole policy decision point takes of its heap, with everything at
//! its limits at once** (ADR 0092, Consequences): its copy of the tree, the
//! next one read to its last page beside it, the static policies, the joined
//! schema, a full cache of templates, and then the largest question.
//!
//! The largest tree that the policy programs keep
//! (`aspis_policy_load::tree::BOUNDS`) was chosen by it. It fits with more
//! than [`FREE`] left, and this test's heap has not even that, so blocks that
//! lie badly count too.
//!
//! The trees are a replica's own, read from a source page by page. **The
//! source is no part of the measurement:** it has the pages in a static. Nor
//! are the server's tables and buffers in it, and nothing of it ran on ASPIS.

use std::{
    cell::Cell,
    rc::Rc,
    sync::{Mutex, MutexGuard},
};

use aspis_authz::limits::{NODES, UNIT, UNITS};
use aspis_interfaces::aspis::tree::v1::types::FileKind;
use aspis_policy_load::tree::BOUNDS;
use aspis_tree::Path;
use aspis_tree_replica::{
    Pins, Replica, Roots, Seen,
    source::{self, Newest, Page, Part, Proved, Refused, Source, Trust},
};
use aspis_x509::EnterpriseNumber;

use super::*;
use crate::replica::{
    at,
    authz::{
        check::Plain,
        papers::{DOMAIN, ROOT_CER},
        records::realm,
    },
    model::{Model, pages},
    papers::Papers,
};

/// The policy programs' heap.
pub const WHOLE: usize = 48 << 20;
/// What has to stay free of it for what isn't here: the server's tables and
/// buffers, and what nobody thought of.
pub const FREE: usize = 2 << 20;

// What the authorization service takes, the policy programs can keep.
const _: () = assert!(NODES as usize == BOUNDS.nodes);
const _: () = assert!(UNITS as usize * UNIT as usize == BOUNDS.octets);

/// The most octets of a page and of a part (`aspis.tree`'s `max_part`).
const PART: usize = 8_192;
/// Room for the pages of the largest tree, and for its longer records.
const ROOM: usize = 24 << 20;
static KEPT: Mutex<[u8; ROOM]> = Mutex::new([0; ROOM]);

fn kept() -> MutexGuard<'static, [u8; ROOM]> {
    KEPT.lock().unwrap()
}

/// Where something is in [`KEPT`].
#[derive(Clone, Copy)]
struct Span(usize, usize);

impl Span {
    fn put(end: &mut usize, octets: &[u8]) -> Self {
        let span = Self(*end, octets.len());
        *end += octets.len();
        kept()[span.0..*end].copy_from_slice(octets);
        span
    }

    fn part(self, from: u32) -> Part {
        let octets = &kept()[self.0..][..self.1][from as usize..];
        Part {
            octets: octets[..octets.len().min(PART)].to_vec(),
            length: self.1 as u32,
        }
    }
}

/// A realm with one tree and two epochs of it, and nobody can say what the
/// second changed.
struct Pages {
    papers: Papers,
    roots: [Vec<u8>; 2],
    date: Option<i64>,
    pages: Vec<Span>,
    longer: BTreeMap<Path, Span>,
    /// Which of the two is the newest.
    newest: Cell<usize>,
    /// How many pages were given of it.
    given: Cell<usize>,
}

/// The epoch of the first of them.
const FIRST: u64 = 2;

impl Pages {
    fn new(records: BTreeMap<Path, Vec<u8>>) -> Rc<Self> {
        let model = Model::new(Papers::first());
        let mut inner = model.at();
        let mut plain: Plain = inner.plain().clone();
        plain.records.extend(records);
        let (mut end, mut all, mut longer) = (0, Vec::new(), BTreeMap::new());
        pages(&plain, PART, |page, more| {
            all.push(Span::put(&mut end, page));
            for (path, record) in more {
                longer.insert(*path, Span::put(&mut end, record));
            }
        });
        let mut root = |plain| {
            inner.jump(plain);
            inner.epochs.last().unwrap().root.clone()
        };
        let roots = [root(plain.clone()), root(plain)];
        Rc::new(Self {
            papers: inner.papers.clone(),
            roots,
            date: inner.date,
            pages: all,
            longer,
            newest: Cell::new(0),
            given: Cell::new(0),
        })
    }

    fn is_newest(&self, epoch: u64) {
        assert_eq!(epoch, FIRST + self.newest.get() as u64);
    }
}

/// What the replica has of it.
#[derive(Clone)]
struct Reader(Rc<Pages>);

impl Source for Reader {
    fn newest(&mut self) -> Result<Newest, Refused> {
        Ok(Newest {
            root: Some(self.0.roots[self.0.newest.get()].clone()),
            current: true,
            crl_number: self.0.papers.crl_number,
        })
    }

    fn trust(&mut self) -> Result<Trust, Refused> {
        let papers = &self.0.papers;
        Ok(Trust {
            certificate: papers.tree.clone(),
            crl_number: papers.crl_number,
            crl_length: papers.crl.len() as u32,
        })
    }

    fn file(&mut self, which: FileKind, from: u32) -> Result<Part, Refused> {
        let all = match which {
            FileKind::ROOT_CERTIFICATE => &self.0.papers.root,
            FileKind::CRL => &self.0.papers.crl,
            _ => return Err(Refused::Absent),
        };
        let rest = &all[from as usize..];
        Ok(Part {
            octets: rest[..rest.len().min(PART)].to_vec(),
            length: all.len() as u32,
        })
    }

    fn changes(&mut self, _: u64, _: u32) -> Result<Part, Refused> {
        Err(Refused::Gone)
    }

    /// They come one after another, each once.
    fn list(&mut self, epoch: u64, after: Option<[u8; Path::LEN]>) -> Result<Page, Refused> {
        self.0.is_newest(epoch);
        let n = self.0.given.replace(self.0.given.get() + 1);
        assert_eq!(n == 0, after.is_none());
        let page = self.0.pages[n];
        Ok(Page {
            items: kept()[page.0..][..page.1].to_vec(),
            more: n + 1 < self.0.pages.len(),
        })
    }

    fn record(&mut self, epoch: u64, path: &Path, from: u32) -> Result<Part, Refused> {
        self.0.is_newest(epoch);
        Ok(self.0.longer[path].part(from))
    }

    fn prove(&mut self, _: &Path) -> Result<Proved, Refused> {
        Err(Refused::NotNow)
    }
}

impl source::Clock for Reader {
    fn date(&mut self) -> Option<i64> {
        self.0.date
    }
}

/// An object inside others, as deep as a list can have it. Cedar keeps most for
/// such a question.
fn deep(inner: &str) -> String {
    nested("a", &format!("{{\"a\": {inner}}}"))
}

/// Texts of the first kind, then of the next, as many of each as all of them
/// leave room for.
fn as_many(texts: &mut Vec<String>, make: impl Fn(usize, usize) -> String) {
    let (mut n, mut size) = (0, 1_300);
    while size > 0 {
        texts.push(make(n, size));
        if Schemas::join(texts.iter().map(|t| &**t)).is_ok() {
            n += size;
        } else {
            texts.pop();
            size /= 2;
        }
    }
}

/// The largest schema that is known, with what the question needs. It has as
/// many actions as may be.
fn fragments() -> Vec<String> {
    let mut texts = vec![schemas::BASE.into(), kinds(&deep("Long")), ACTION.into()];
    as_many(&mut texts, |from, size| {
        let actions: String = (from..from + size)
            .map(|n| format!("action \"{n}\";"))
            .collect();
        format!("namespace aspis {{{actions}}}")
    });
    texts
}

/// The longest list of objects that a text can have, of which nothing holds.
/// Cedar keeps most for it.
fn list(kind: Kind, head: &str, n: usize) -> String {
    let text = |words| {
        let more = ",{a:1}".repeat(words);
        format!("{head}[{{a:{n}}}{more}].isEmpty() }};")
    };
    let fits = |text: &str| match kind {
        Kind::Policy => Policies::new().load(kind, "p", text).is_ok(),
        Kind::Template => Templates::new().load("p", text).is_ok(),
    };
    let most = (0..WORDS / 4).rev().map(text).find(|t| fits(t));
    most.unwrap()
}

const TEMPLATE: &str = "permit (principal in ?principal, action in [aspis::Action::\"a.b/1/look\"], resource in ?resource) when { ";

/// Which templates fill the cache.
#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Fill {
    /// As many as may be.
    Many,
    /// As large as may be.
    Large,
}

/// As many templates as the cache has room for.
fn templates(fill: Fill) -> Vec<String> {
    let mut all = Vec::new();
    let mut cache = Templates::new();
    loop {
        let n = all.len();
        let text = match fill {
            Fill::Many => format!("{TEMPLATE}0 == {} }};", n + 1),
            Fill::Large => list(Kind::Template, TEMPLATE, n),
        };
        if cache.load(&n.to_string(), &text).is_err() {
            say(&format!("    {fill:?}: {:?}", cache.sizes()));
            return all;
        }
        all.push(text);
    }
}

/// The texts of `programs/test-tree` are the ones that are found here.
pub fn recipes() {
    use aspis_test_tree::{texts, worlds};
    let same = |ours: &[String], theirs: &[String]| {
        assert_eq!(ours.len(), theirs.len());
        for (ours, theirs) in ours.iter().zip(theirs) {
            // The one that says which attributes there are has other spaces.
            let words = |text: &str| {
                text.split_whitespace()
                    .map(String::from)
                    .collect::<Vec<_>>()
            };
            assert_eq!(words(ours), words(theirs));
        }
    };
    same(&fragments(), &texts::fragments());
    let statics = |n| (0..n).map(|n| list(Kind::Policy, worst::INSIDE, n));
    let n = worst::a_set(&texts::static_policy(1)).len();
    assert_eq!(n, texts::STATICS);
    let theirs: Vec<_> = (0..n).map(texts::static_policy).collect();
    same(&statics(n).collect::<Vec<_>>(), &theirs);
    same(&templates(Fill::Many), &texts::templates(texts::Fill::Many));
    same(
        &templates(Fill::Large),
        &texts::templates(texts::Fill::Large),
    );
    let refused = texts::refused();
    assert_eq!(refused, worst::words(&format!("{TEMPLATE}["), ","));
    assert!(Templates::new().load("p", &refused).is_err());
    assert_eq!(texts::TEMPLATE, TEMPLATE);
    assert_eq!(texts::INSIDE, worst::INSIDE);
    assert_eq!(texts::BASE, schemas::BASE);
    assert_eq!(worlds::RECORDS, BOUNDS.nodes / 2);
    assert_eq!(worlds::OCTETS, BOUNDS.octets);
}

/// A tree with as many octets and nodes as it may have, for [`Largest`]. It
/// has the static policies and the fragments, and as many objects above one
/// another with 1,024 grants as there is room for.
fn tree(fill: Fill) -> Flat {
    let mut realm = Realm::new(&[]);
    realm.tree = Flat::default();
    for (n, text) in fragments().iter().enumerate() {
        realm.tree.put(fragment(n, text));
    }
    let text = |n| list(Kind::Policy, worst::INSIDE, n);
    let statics = worst::a_set(&text(1)).len().min(STATICS);
    for n in 0..statics {
        realm.tree.put(policy(&format!("p{n}"), &text(n)));
    }
    Largest::people(&mut realm.tree);
    // The last one is read behind all others, and Cedar refuses it.
    let mut texts = templates(fill);
    texts.pop();
    texts.push(worst::words(&format!("{TEMPLATE}["), ","));
    let mut templates: Vec<_> = texts
        .iter()
        .map(|text| realm.raw_template(&["a.b/1/look"], text, None))
        .collect();
    let refused = templates.pop().unwrap();
    // A tree of n records has 2 n - 1 nodes. The model's own come to it.
    let leaves = BOUNDS.nodes / 2 - 16;
    // The last ones are for what fills the octets.
    let grants = leaves - realm.tree.records.len() - 256;
    let objects = (grants / (OBJECT_GRANTS + 1)).min(15);
    for n in 0..objects * OBJECT_GRANTS {
        let at = Place(1, 1 + (n % OBJECT_GRANTS) as u32, 0, 0);
        let on = object(1 + (n / OBJECT_GRANTS) as u64);
        let is_last = n + 1 == objects * OBJECT_GRANTS;
        let by = if is_last {
            refused
        } else {
            templates[n % templates.len()]
        };
        realm.grant_on(on, at, person(1), by, 0, None);
    }
    let size = |tree: &Flat| tree.records.values().map(Vec::len).sum::<usize>();
    let left = leaves - realm.tree.records.len();
    let has = size(&realm.tree) + PART;
    assert!(has < BOUNDS.octets, "{has} octets without what fills it");
    let fill = |realm: &mut Realm, n: usize, each: usize| {
        realm.raw_template(&["a.b/1/look"], &format!("//{n:0>each$}"), None);
    };
    let before = size(&realm.tree);
    fill(&mut realm, 0, 1_000);
    let more = size(&realm.tree) - before - 1_000;
    let each = (BOUNDS.octets - has) / left - more;
    for n in 1..left {
        fill(&mut realm, n, each);
    }
    assert!(size(&realm.tree) > BOUNDS.octets - (32 << 10));
    say(&format!(
        "    {} records of {} octets, {objects} objects with {OBJECT_GRANTS} grants, {statics} static policies",
        realm.tree.records.len(),
        size(&realm.tree),
    ));
    realm.tree
}

/// The most in use since the last time, over what there was at the start.
fn peak(what: &str, start: usize) -> usize {
    let most = ALLOCATOR.inner().most() - start;
    let now = ALLOCATOR.inner().start() - start;
    say(&format!("    {what}: {most} octets at most, {now} kept"));
    most
}

/// Reads until only one page is left, or until the tree is there.
fn read(replica: &mut Replica<Reader>, pages: &Pages, all: bool) {
    let last = pages.pages.len() - usize::from(!all);
    let mut steps = 0;
    let has = |replica: &Replica<Reader>| {
        let tree = replica.decide_on(at(1));
        tree.is_ok_and(|tree| tree.epoch() == FIRST + pages.newest.get() as u64)
    };
    while pages.given.get() < last || (all && !has(replica)) {
        steps += 1;
        assert!(steps < 20_000, "{:?}", replica.problem());
        replica.step(at(1));
    }
}

pub fn at_its_limits(fill: Fill) {
    let tree = tree(fill);
    let pages = Pages::new(tree.records);
    let largest = Largest::new(&|n| deep(&n.to_string()));
    let refused = worst::words(&format!("{}[", worst::INSIDE), ",");

    // From here on it is the program's.
    let start = ALLOCATOR.inner().start();
    let pins = Pins {
        realm: realm(),
        domain: DOMAIN,
        root_certificate: ROOT_CER,
        seen: Seen::default(),
    };
    let number = Some(EnterpriseNumber::example());
    let roots = Roots::new(Reader(pages.clone()), number, &pins, 1).unwrap();
    let mut replica = Replica::new(roots, BOUNDS, 1);
    read(&mut replica, &pages, true);
    let mut most = peak("the tree", start);

    pages.newest.set(1);
    pages.given.set(0);
    replica.changed();
    read(&mut replica, &pages, false);
    most = most.max(peak("the next one but its last page", start));

    // Nothing of the old policies is there while new ones are read.
    let tree = replica.decide_on(at(1)).unwrap();
    assert_eq!(tree.epoch(), FIRST);
    let all = Schemas::whole(tree).unwrap();
    most = most.max(peak("the schema", start));
    let mut rules = Rules::new(all, Statics::whole(tree).unwrap());
    most = most.max(peak("the static policies", start));
    // The text that takes most while it is read, in place of the last one.
    let mut one = Policies::new();
    let answer = one.load(Kind::Policy, "p", &refused);
    assert!(matches!(
        answer,
        Err(aspis_policy_load::Refused::Unreadable(_))
    ));
    drop((one, answer));
    most = most.max(peak("and one that is refused", start));

    for what in ["the largest question", "again"] {
        let clock = Real::new();
        let at = At {
            records: tree,
            epoch: NonZeroU64::new(tree.epoch()).unwrap(),
            parents: &largest.parents,
            date: Some(NOW),
            role: &largest.role,
            look: &clock,
        };
        match rules.evaluate(&at, &largest.request) {
            Ok(answer) => {
                assert!(answer.contains("\"decision\":false"));
                let pieces = clock.longest.borrow();
                assert!(pieces.contains_key(&Piece::Ask), "it saw no grant");
            }
            // On a slow host.
            Err(end) => assert_eq!(end, LIMIT),
        }
        clock.show(what);
        most = most.max(peak(what, start));
    }

    read(&mut replica, &pages, true);
    most = most.max(peak("the next tree, whole", start));
    let left = WHOLE.saturating_sub(most);
    say(&format!(
        "    {most} octets at most, {left} of {WHOLE} left"
    ));
    assert!(left >= FREE, "only {left} octets of the heap are left");
}
