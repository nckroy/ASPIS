// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The grants on an object: which of them count for a principal, and how many
//! there are.
//!
//! A grant counts if all of this holds:
//!
//! - it is of the object's current generation, and about the whole ID, of
//!   which a key holds only a part (ADR 0084, rule 6);
//! - it is for the principal, or for a group that the principal is in;
//! - its template is there, and names the action or a group of the action;
//! - it hasn't expired;
//! - every grant above it, from which it was passed on, is there, names the
//!   action too, hasn't expired, and could be passed on more often; and its
//!   template is the same, or one that the lower one narrows.
//!
//! **Who issued a grant, and who holds the ones above it, isn't looked at.**
//! Access that somebody passed on stays when they are revoked (the project
//! owner's answer Q15). Whoever wants it to end revokes the grant.
//!
//! A grant or a template that can't be read is left out. It could only have
//! permitted something. Whether a grant's conditions hold is for the policy
//! engine to say.

use alloc::{collections::BTreeMap, vec::Vec};
use core::{num::NonZeroU8, ops::ControlFlow};

use aspis_object_id::ObjectId;
use aspis_tree::{
    Hash, Path, Prefix, hash,
    key::{Key, Levels, ObjectKey},
    record::{Date, Entry, Grant, ObjectHead, Template, are_about, check},
};
use aspis_tree_replica::tree::Held;

use crate::{
    No, limits,
    principals::Principal,
    records::{At, Place, Records, read},
    roles::Managed,
};

/// The bits of a path up to its object's generation: a tree's number, an
/// authority, a sequence number and a generation.
const GENERATION_BITS: u16 = 8 * (1 + 16 + 8 + 1);
/// The same, with a grant's first level.
const FIRST_BITS: u16 = GENERATION_BITS + 24;

/// A time, in seconds since 1970 and nanoseconds.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub struct Moment {
    /// The seconds.
    pub seconds: i64,
    /// The nanoseconds beside them.
    pub nanos: u32,
}

impl From<&Date> for Moment {
    fn from(date: &Date) -> Self {
        Self {
            seconds: date.seconds,
            nanos: date.nanos,
        }
    }
}

/// What is asked about the grants of an object.
#[derive(Clone, Copy, Debug)]
pub struct Asked<'q> {
    /// The object. For an object above the one that is asked about, too.
    pub object: &'q ObjectId,
    /// Who asks, with all groups.
    pub who: &'q Principal,
    /// The names that cover the action: the method and each of its groups.
    /// They come from the schema, never from a caller (ADR 0085, rule 9).
    pub names: &'q [&'q str],
    /// The latest that it can be now: the date and its uncertainty. **With no
    /// date, a grant that expires gives nothing.**
    pub now: Option<Moment>,
}

impl Asked<'_> {
    fn has_expired(&self, end: Option<Moment>) -> bool {
        end.is_some_and(|end| self.now.is_none_or(|now| now >= end))
    }

    fn is_named_by(&self, template: &Template<'_>) -> bool {
        let mut actions = template.actions.iter();
        actions.any(|action| self.names.contains(&&*action))
    }
}

/// A template, and where it is.
#[derive(Clone, Debug)]
pub struct TemplateAt<'a> {
    /// Its path.
    pub path: Path,
    /// Its record's hash, by which a grant names it.
    pub hash: Hash,
    /// Its record.
    pub record: Template<'a>,
}

/// Says whether the first template, whose record says that it narrows the
/// second, does so by its text. That takes the policy engine, so the caller
/// brings it: `narrows` of `aspis-policy-load`. It may also end the whole
/// question.
pub type Narrows<'f> = &'f mut dyn FnMut(&TemplateAt<'_>, &TemplateAt<'_>) -> Result<bool, No>;

/// A grant that counts, if its conditions hold.
#[derive(Clone, Debug)]
pub struct Counting<'a> {
    /// Its path.
    pub path: Path,
    /// Where it is under its object.
    pub levels: Levels,
    /// Its record.
    pub grant: Grant<'a>,
    /// Its template.
    pub template: TemplateAt<'a>,
    /// The paths of the grants above it, and of their templates.
    pub above: Vec<Path>,
    /// When it or a grant above it ends, whichever is first.
    pub ends: Option<Moment>,
}

impl Counting<'_> {
    /// Every record that a permit by this grant rests on, but for the grant
    /// itself: its template, and the grants above it with theirs.
    pub fn rests_on(&self) -> impl Iterator<Item = &Path> {
        core::iter::once(&self.template.path).chain(&self.above)
    }
}

/// An object's head, if it is about this whole ID.
pub fn head<'a>(records: &'a dyn Records, object: &ObjectId) -> Result<Option<ObjectHead<'a>>, No> {
    Ok(match read(records, &Key::Head(ObjectKey::of(object)))? {
        At::Entry(Entry::Object(head)) if head.object == object.octets() => Some(head),
        _ => None,
    })
}

/// Whether the tree knows this object as one of another type. **The type in a
/// question is only what its asker says.** An object with no head is unknown
/// here, and has no grants.
pub fn is_of_another_type(
    records: &dyn Records,
    object: &ObjectId,
    of: &Managed<'_>,
) -> Result<bool, No> {
    let head = head(records, object)?;
    Ok(head.is_some_and(|head| of.id.is_none_or(|id| id.octets() != head.object_type)))
}

/// The grants that count, in the order of their paths. `Limit` if the object
/// has more than [`limits::OBJECT_GRANTS`] grants and markers in its current
/// generation.
pub fn counting<'a>(
    records: &'a dyn Records,
    asked: &Asked<'_>,
    narrows: Narrows<'_>,
) -> Result<Vec<Counting<'a>>, No> {
    let Some(head) = head(records, asked.object)? else {
        return Ok(Vec::new());
    };
    let Some(generation) = NonZeroU8::new(head.generation) else {
        return Ok(Vec::new());
    };
    let object = ObjectKey::of(asked.object);
    let mut grants: BTreeMap<Levels, Grant<'a>> = BTreeMap::new();
    walk(records, &object, generation, &mut |place| {
        // A marker needs no word: what it revokes isn't in the tree.
        if let Place::Record { path, octets } = place {
            grants.extend(grant_in(&path, octets, asked.object, &head));
        }
    })?;

    let mut templates = Templates {
        records,
        read: BTreeMap::new(),
    };
    let mut out = Vec::new();
    let of = Chain {
        asked,
        grants: &grants,
        object,
        generation,
    };
    for (levels, grant) in &grants {
        if !of.is_for_who_asks(grant) {
            continue;
        }
        if let Some(counting) = of.check(*levels, grant, &mut templates, narrows)? {
            out.push(counting);
        }
    }
    Ok(out)
}

/// The grant at a path, if it is one about this whole ID.
fn grant_in<'a>(
    path: &Path,
    octets: &'a [u8],
    object: &ObjectId,
    head: &ObjectHead<'_>,
) -> Option<(Levels, Grant<'a>)> {
    let Some(Key::Grant { levels, .. }) = Key::parse(path) else {
        return None;
    };
    match check(path, octets) {
        Ok(Entry::Grant(grant)) if are_about(object, head, &grant) => Some((levels, grant)),
        _ => None,
    }
}

/// Reads one grant again that [`counting`] handed out, by its path. So nobody
/// has to keep all that count, of which there can be thousands.
///
/// **It is for the same question and the same tree.** All is checked anew but
/// the comparison of two templates, which was made then. None if the grant
/// isn't one that counts.
pub fn again<'a>(
    records: &'a dyn Records,
    asked: &Asked<'_>,
    path: &Path,
) -> Result<Option<Counting<'a>>, No> {
    let object = ObjectKey::of(asked.object);
    let Some(head) = head(records, asked.object)? else {
        return Ok(None);
    };
    let (generation, levels) = match Key::parse(path) {
        Some(Key::Grant {
            object: of,
            generation,
            levels,
        }) if of == object && generation.get() == head.generation => (generation, levels),
        _ => return Ok(None),
    };
    let mut grants = BTreeMap::new();
    let mut next = Some(levels);
    // At most three, by the key's form.
    while let Some(levels) = next {
        let path = self::path(&object, generation, levels);
        if let Held::Record(octets) = records.get(&path)? {
            grants.extend(grant_in(&path, octets, asked.object, &head));
        }
        next = above(levels);
    }
    let mut templates = Templates {
        records,
        read: BTreeMap::new(),
    };
    let of = Chain {
        asked,
        grants: &grants,
        object,
        generation,
    };
    match grants.get(&levels) {
        Some(grant) if of.is_for_who_asks(grant) => {
            of.check(levels, grant, &mut templates, &mut |_, _| Ok(true))
        }
        _ => Ok(None),
    }
}

/// Hands out everything in a generation of an object's grants, markers too.
/// It goes one past the bound, and then it is `Limit`.
fn walk<'a>(
    records: &'a dyn Records,
    object: &ObjectKey,
    generation: NonZeroU8,
    each: &mut dyn FnMut(Place<'a>),
) -> Result<(), No> {
    let mut found = 0;
    records.walk(whole(object, generation)?, None, &mut |place| {
        found += 1;
        if found > limits::OBJECT_GRANTS {
            return ControlFlow::Break(());
        }
        each(place);
        ControlFlow::Continue(())
    })?;
    if found > limits::OBJECT_GRANTS {
        return Err(No::Limit);
    }
    Ok(())
}

/// The branch of a generation's grants.
fn whole(object: &ObjectKey, generation: NonZeroU8) -> Result<Prefix, No> {
    let first = Levels::new(1, 0, 0).ok_or(No::Damaged)?;
    Prefix::new(&path(object, generation, first), GENERATION_BITS).ok_or(No::Damaged)
}

fn path(object: &ObjectKey, generation: NonZeroU8, levels: Levels) -> Path {
    let key = Key::Grant {
        object: *object,
        generation,
        levels,
    };
    key.path()
}

/// The grant that one was passed on from.
const fn above(levels: Levels) -> Option<Levels> {
    match levels.depth() {
        3 => Levels::new(levels.first(), levels.second(), 0),
        2 => Levels::new(levels.first(), 0, 0),
        _ => None,
    }
}

/// The templates of one object's grants, each read once.
struct Templates<'a> {
    records: &'a dyn Records,
    read: BTreeMap<[u8; 32], Option<TemplateAt<'a>>>,
}

impl<'a> Templates<'a> {
    fn get(&mut self, grant: &Grant<'_>) -> Result<Option<&TemplateAt<'a>>, No> {
        let Some(octets) = hash_of(grant.template.iter()) else {
            return Ok(None);
        };
        if !self.read.contains_key(&octets) {
            let found = template(self.records, Hash::from_octets(octets))?;
            self.read.insert(octets, found);
        }
        Ok(self.read.get(&octets).and_then(Option::as_ref))
    }
}

/// The template whose record has this hash. A key holds 31 of the hash's 32
/// octets, so the whole of it is compared.
pub fn template<'a>(records: &'a dyn Records, of: Hash) -> Result<Option<TemplateAt<'a>>, No> {
    let path = Key::template(&of).path();
    let Held::Record(octets) = records.get(&path)? else {
        return Ok(None);
    };
    Ok(match check(&path, octets) {
        Ok(Entry::Template(record)) if hash::record(octets) == of => Some(TemplateAt {
            path,
            hash: of,
            record,
        }),
        _ => None,
    })
}

fn hash_of(octets: impl Iterator<Item = u8>) -> Option<[u8; 32]> {
    octets.collect::<Vec<u8>>().try_into().ok()
}

/// The grants of an object among which the ones above a grant are.
struct Chain<'c, 'a> {
    asked: &'c Asked<'c>,
    grants: &'c BTreeMap<Levels, Grant<'a>>,
    object: ObjectKey,
    generation: NonZeroU8,
}

impl<'a> Chain<'_, 'a> {
    fn is_for_who_asks(&self, grant: &Grant<'_>) -> bool {
        let grantee = ObjectId::from_octets(grant.grantee);
        self.asked.who.is_or_is_in(&grantee)
    }

    /// The grant, if it counts.
    fn check(
        &self,
        levels: Levels,
        grant: &Grant<'a>,
        templates: &mut Templates<'a>,
        narrows: Narrows<'_>,
    ) -> Result<Option<Counting<'a>>, No> {
        let Some((template, mut ends)) = self.link(grant, templates)? else {
            return Ok(None);
        };
        let mut paths = Vec::new();
        let mut lower = (levels, grant, template.clone());
        // At most two, by the key's form.
        while let Some(at) = above(lower.0) {
            let Some(upper) = self.grants.get(&at) else {
                return Ok(None);
            };
            if upper.may_pass_on <= lower.1.may_pass_on {
                return Ok(None);
            }
            let Some((wider, end)) = self.link(upper, templates)? else {
                return Ok(None);
            };
            if wider.hash != lower.2.hash {
                let named = lower.2.record.narrows.as_ref();
                let named = named.and_then(|h| hash_of(h.iter()));
                if named != Some(wider.hash.octets()) || !narrows(&lower.2, &wider)? {
                    return Ok(None);
                }
            }
            paths.extend([path(&self.object, self.generation, at), wider.path]);
            ends = [ends, end].into_iter().flatten().min();
            lower = (at, upper, wider);
        }
        Ok(Some(Counting {
            path: path(&self.object, self.generation, levels),
            levels,
            grant: grant.clone(),
            template,
            above: paths,
            ends,
        }))
    }

    /// What every grant of a chain has: a template that names the action, and
    /// an end that isn't reached.
    fn link(
        &self,
        grant: &Grant<'_>,
        templates: &mut Templates<'a>,
    ) -> Result<Option<(TemplateAt<'a>, Option<Moment>)>, No> {
        let end = grant.expires.as_ref().map(Moment::from);
        if self.asked.has_expired(end) {
            return Ok(None);
        }
        let template = templates.get(grant)?;
        Ok(template
            .filter(|t| self.asked.is_named_by(&t.record))
            .map(|t| (t.clone(), end)))
    }
}

/// How many grants an object has in one generation. **The marker of a revoked
/// grant counts like a grant,** since it is never taken away (ADR 0016, rule
/// 3), and takes the place of all that was beneath it.
#[derive(Clone, Default, PartialEq, Eq, Debug)]
pub struct Counts {
    /// All of them.
    pub all: usize,
    /// Those that were passed on.
    pub passed_on: usize,
    /// The most that are beneath one first grant.
    pub beneath_one: usize,
}

impl Counts {
    /// Whether the policy service may leave an object so.
    pub const fn are_within_limits(&self) -> bool {
        self.all <= limits::OBJECT_GRANTS
            && self.passed_on <= limits::PASSED_ON
            && self.beneath_one <= limits::BENEATH_ONE
    }
}

/// Counts the grants of an object's generation. Past
/// [`limits::OBJECT_GRANTS`] it is `Limit`, and the rest isn't read.
pub fn count(
    records: &dyn Records,
    object: &ObjectId,
    generation: NonZeroU8,
) -> Result<Counts, No> {
    let mut counts = Counts::default();
    let mut beneath: BTreeMap<Prefix, usize> = BTreeMap::new();
    walk(records, &ObjectKey::of(object), generation, &mut |place| {
        counts.all += 1;
        let place = place.prefix();
        // The path of a first grant has zeros behind its level.
        let first = Prefix::new(place.first(), FIRST_BITS);
        let is_first = first.is_some_and(|f| f.first() == place.first());
        if let Some(first) = first.filter(|_| !is_first) {
            counts.passed_on += 1;
            *beneath.entry(first).or_default() += 1;
        }
    })?;
    counts.beneath_one = beneath.into_values().max().unwrap_or_default();
    Ok(counts)
}
