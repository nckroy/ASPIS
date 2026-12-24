// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Realms that take most of a policy decision point, or most of its time, each
//! with the question that does. The boot tests `pdp-sizes` and `pdp-times` have
//! them, and `std-programs/pdp-check/tests/slow.rs` measures the same on a
//! host.
//!
//! **Each has one tree,** and a second epoch with the same records. The service
//! doesn't say what that changed, so its reader reads the whole tree anew.

use alloc::{format, string::String, vec, vec::Vec};

use aspis_object_id::ObjectId;
use aspis_policy::{limits::GROUP_LEVELS, shipped::SHIPPED};

use crate::{
    largest::{ASKED, LARGEST, LOOK, PEOPLE, Question, SMALL, folder},
    papers::Failed,
    realm::{
        Change, FRAGMENTS, Records, fragment, grant, group, head, policy, principal, realm,
        template,
    },
    texts::{self, Fill},
    who::{self, FOLDER_TYPE, ITEM, ITEM_TYPE, READ, THING_TYPE, object, person},
};

/// The records and the octets of them that a tree can have, by the limits of
/// the authorization service and of its readers. A tree of `n` records has 2
/// `n` - 1 nodes.
pub const RECORDS: usize = 16_384;
pub const OCTETS: usize = 8 << 20;

/// The grants that an object can have (`aspis_policy::limits::OBJECT_GRANTS`).
pub const GRANTS: u32 = aspis_policy::limits::OBJECT_GRANTS as u32;
/// The objects with that many that one tree has room for.
pub const FULL: u64 = 15;
/// The records that are kept for what brings the tree to its octets.
const FILLERS: usize = 256;

/// The groups at each of the levels.
const GROUPS: u64 = 16;
/// The people of [`World::Page`].
const CROWD: u64 = 8_000;
/// The questions of [`World::Batch`], the groups of whoever asks, and the grants
/// on each thing.
const BATCH: u64 = 64;
const BATCH_GROUPS: u64 = 8;
const BATCH_GRANTS: u32 = 16;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum World {
    /// A tree at its limits: the largest schema, the static policies that take
    /// most, and [`FULL`] folders above one another, each with as many grants as
    /// it can have. The last grant's template is one that Cedar refuses.
    Full(Fill),
    /// The same, without what is there only to fill the tree.
    Chain,
    /// An administrator beside as many slow policies as a realm can have.
    /// **An administrator's question stops at the first condition of each.**
    Administrator,
    /// The same realm, and somebody else asks. All of each condition counts.
    Stranger,
    /// The slowest static policy, as often as a realm can have it.
    Slowest,
    /// One thing with as many grants as it can have, each by a template of its
    /// own.
    Grants,
    /// A search for the people who may look at a thing, among many.
    Page,
    /// A batch of ordinary questions.
    Batch,
}

/// The method of `aspis.pdp/1` that a question is for.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Method {
    Evaluate,
    Evaluations,
    SearchSubject,
}

impl World {
    /// Those whose question is the slowest of its kind.
    pub const SLOW: [Self; 7] = [
        Self::Administrator,
        Self::Stranger,
        Self::Slowest,
        Self::Grants,
        Self::Chain,
        Self::Page,
        Self::Batch,
    ];

    /// The question that it is for.
    pub fn question(self) -> (Method, String) {
        let written = |question: Question| {
            let mut text = String::new();
            // A string takes everything.
            let _ = question.write(&mut text);
            (Method::Evaluate, text)
        };
        let local = "\"context\":{\"aspis\":{\"channel\":\"local\"}}";
        let who = person(1);
        match self {
            Self::Full(_) | Self::Chain => written(LARGEST),
            Self::Grants => written(SMALL),
            Self::Administrator | Self::Stranger => {
                let who = person(if self == Self::Stranger { 2 } else { 1 });
                let text = format!(
                    "{{\"subject\":{{\"type\":\"aspis.principal\",\"id\":\"{who}\"}},\
                     \"action\":{{\"name\":\"aspis.policy/1/put_policy\"}},\
                     \"resource\":{{\"type\":\"aspis.policy\",\"id\":\"{}\"}},\
                     \"context\":{{\"aspis\":{{\"channel\":\"local\",\"token\":{}}}}}}}",
                    object(1),
                    texts::largest_token()
                );
                (Method::Evaluate, text)
            }
            Self::Slowest => {
                let (_, small) = written(SMALL);
                let properties = texts::slowest_properties();
                (
                    Method::Evaluate,
                    small.replace("\"people\":[]", &properties),
                )
            }
            Self::Page => {
                let text = format!(
                    "{{\"subject\":{{\"type\":\"aspis.principal\"}},\
                     \"action\":{{\"name\":\"{}\"}},\
                     \"resource\":{{\"type\":\"{ITEM}\",\"id\":\"{}\"}},{local}}}",
                    who::LOOK,
                    object(1)
                );
                (Method::SearchSubject, text)
            }
            Self::Batch => {
                let one = |n| {
                    format!(
                        "{{\"action\":{{\"name\":\"{}\"}},\
                         \"resource\":{{\"type\":\"{ITEM}\",\"id\":\"{}\"}}}}",
                        who::LOOK,
                        object(n)
                    )
                };
                let all: Vec<_> = (1..=BATCH).map(one).collect();
                let text = format!(
                    "{{\"subject\":{{\"type\":\"aspis.principal\",\"id\":\"{who}\"}},{local},\
                     \"evaluations\":[{}],\
                     \"options\":{{\"evaluations_semantic\":\"execute_all\"}}}}",
                    all.join(",")
                );
                (Method::Evaluations, text)
            }
        }
    }

    /// The records of its tree.
    pub fn records(self) -> Result<Records, Failed> {
        let mut all = Tree(Records::new());
        all.put(realm()?);
        match self {
            Self::Full(fill) => {
                all.at_its_limits(fill)?;
                all.fill()?;
            }
            Self::Chain => all.at_its_limits(Fill::Many)?,
            Self::Administrator | Self::Stranger => {
                let administrators = who::group(1);
                all.fragments(&FRAGMENTS)?;
                all.put(principal(person(1), &[administrators])?);
                all.put(principal(person(2), &[])?);
                all.put(group(administrators, "administrators", &[])?);
                for one in &SHIPPED {
                    all.put(policy(one.name, &one.text(&administrators))?);
                }
                let slow = texts::beside(&administrators);
                for n in 0..texts::BESIDE {
                    all.put(policy(&format!("slow-{n}"), &slow)?);
                }
            }
            Self::Slowest => {
                all.fragments(&texts::slowest_fragments())?;
                all.put(principal(person(1), &[])?);
                let slow = texts::slowest_policy();
                for n in 0..texts::SLOWEST {
                    all.put(policy(&format!("slow-{n}"), &slow)?);
                }
            }
            Self::Grants => {
                all.fragments(&texts::fragments()[..3])?;
                all.put(principal(person(1), &[])?);
                all.put(head(ASKED, THING_TYPE)?);
                for n in 0..GRANTS {
                    let (at, record, hash) = template(LOOK, &texts::numbered(n as usize))?;
                    all.put((at, Some(record)));
                    all.put(grant(ASKED, n + 1, person(1), &hash)?);
                }
            }
            Self::Page => {
                all.fragments(&FRAGMENTS)?;
                all.put(policy("all", "permit (principal, action, resource);")?);
                all.put(group(who::group(1), "a group", &[])?);
                for n in 1..=CROWD {
                    all.put(principal(person(n), &[who::group(1)])?);
                }
            }
            Self::Batch => {
                all.fragments(&FRAGMENTS)?;
                all.put(policy(
                    "no-external",
                    "forbid (principal, action, resource) when { principal.kind == \"external\" };",
                )?);
                let groups: Vec<_> = (1..=BATCH_GROUPS).map(who::group).collect();
                for id in &groups {
                    all.put(group(*id, "a group", &[])?);
                }
                all.put(principal(person(1), &groups)?);
                all.put(principal(person(2), &[])?);
                let text = format!(
                    "permit (principal in ?principal, action in [aspis::Action::\"{READ}\"], \
                     resource == ?resource);"
                );
                let (at, record, reader) = template(READ, &text)?;
                all.put((at, Some(record)));
                for thing in (1..=BATCH).map(object) {
                    all.put(head(thing, ITEM_TYPE)?);
                    for n in 1..=BATCH_GRANTS {
                        let to = person(if n == BATCH_GRANTS { 1 } else { 2 });
                        all.put(grant(thing, n, to, &reader)?);
                    }
                }
            }
        }
        Ok(all.0)
    }
}

/// The records of a tree that is being made.
struct Tree(Records);

impl Tree {
    /// None of these takes one away.
    fn put(&mut self, (at, record): Change) {
        self.0.extend(record.map(|record| (at, record)));
    }

    fn fragments(&mut self, texts: &[impl AsRef<str>]) -> Result<(), Failed> {
        for (n, text) in texts.iter().enumerate() {
            self.put(fragment(n, text.as_ref())?);
        }
        Ok(())
    }

    /// People in as many groups as there may be: each group of a level is in
    /// every one of the next.
    fn people(&mut self) -> Result<(), Failed> {
        let levels = GROUP_LEVELS as u64;
        let of = |level: u64, n: u64| who::group(1 + 100 * level + n);
        for level in 0..levels {
            let last = level + 1 == levels;
            let above: Vec<ObjectId> = match last {
                true => vec![],
                false => (0..GROUPS).map(|n| of(level + 1, n)).collect(),
            };
            for n in 0..GROUPS {
                self.put(group(of(level, n), "a group", &above)?);
            }
        }
        for n in 1..=PEOPLE {
            self.put(principal(person(n), &[of(0, n % GROUPS)])?);
        }
        Ok(())
    }

    fn at_its_limits(&mut self, fill: Fill) -> Result<(), Failed> {
        self.fragments(&texts::fragments())?;
        for n in 0..texts::STATICS {
            self.put(policy(&format!("p{n}"), &texts::static_policy(n))?);
        }
        self.people()?;
        let mut hashes = Vec::new();
        let mut texts = texts::templates(fill);
        // The last one is read behind all others.
        texts.pop();
        texts.push(texts::refused());
        for text in &texts {
            let (at, record, hash) = template(LOOK, text)?;
            self.put((at, Some(record)));
            hashes.push(hash);
        }
        let refused = hashes.pop().ok_or(Failed("a template"))?;
        let mut by = hashes.iter().cycle();
        for level in 1..=FULL {
            self.put(head(folder(level), FOLDER_TYPE)?);
            for n in 1..=GRANTS {
                let is_last = level == FULL && n == GRANTS;
                let next = by.next().ok_or(Failed("a template"))?;
                let by = if is_last { &refused } else { next };
                self.put(grant(folder(level), n, person(1), by)?);
            }
        }
        Ok(())
    }

    /// Brings the tree to as many records and octets as it can have.
    fn fill(&mut self) -> Result<(), Failed> {
        let left = RECORDS.checked_sub(self.0.len());
        let left = left.filter(|left| *left >= FILLERS);
        let left = left.ok_or(Failed("room for what fills the tree"))?;
        let has: usize = self.0.values().map(Vec::len).sum();
        let one = |octets| template(LOOK, &texts::filler(0, octets));
        // A record's octets around its text, which is as long as the others'.
        let around = one(2_000)?.1.len() - 2_000;
        let room = OCTETS.checked_sub(has).ok_or(Failed("room for octets"))?;
        let each = (room / left).checked_sub(around);
        let each = each.ok_or(Failed("room for each"))?;
        for n in 0..left {
            let (at, record, _) = template(LOOK, &texts::filler(n, each))?;
            self.put((at, Some(record)));
        }
        Ok(())
    }
}
