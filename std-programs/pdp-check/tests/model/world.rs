// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A small realm, made by chance. It is a plain model: people, groups, objects,
//! policies, templates and grants, by their numbers. The tree's records are
//! made from it for the policy decision point, and Cedar's objects for the
//! oracle, which never sees a record.

use std::collections::{BTreeMap, BTreeSet};

use aspis_object_id::ObjectId;
use aspis_policy::shipped::{
    EXTERNAL_PRINCIPALS, NODES_CERTIFY, PEOPLE_LOOK, SHIPPED, Shipped, TOKEN_CEILING,
};
use aspis_tree::{
    Hash, Key, Path, Prefix, hash,
    record::{Entry, PrincipalKind, PrincipalState, encode},
};
use idl_rt::view::{Array, Seq, Unknown};

use super::common::{
    self, BOX, GrantAt, ITEM, ITEMS, LOOK, Place, READ, Rng, SHAKE, group, group_record, head_as,
    object, person, policy, principal, shared::realm::node,
};

pub const PEOPLE: usize = 24;
pub const GROUPS: usize = 32;
/// The first half are boxes, and the rest items.
pub const OBJECTS: usize = 8;
pub const BOXES: usize = OBJECTS / 2;
/// The same in every realm, since a node's ID comes from its key.
pub const NODES: usize = 3;
/// Policies and templates.
pub const TEXTS: usize = 24;
/// The date of the realms that have one, with nanoseconds.
pub const DATE: (i64, u32) = (1_000_000, 500);

/// Those that ship and name no administrators, but for the one about the realm's
/// people, which no question here is about. Whoever adds one to those that ship
/// says here whether it is another.
const PLAIN: [Shipped; 4] = [
    TOKEN_CEILING,
    EXTERNAL_PRINCIPALS,
    NODES_CERTIFY,
    PEOPLE_LOOK,
];
const _: () = assert!(SHIPPED.len() == PLAIN.len() + 8);

const BIG: &str = "org.example.kinds/1/big";
/// What a policy sees of an owner that was revoked, as ADR 0085, rule 13 has
/// it. It is written here again, since the library's own word is what is
/// tested.
pub const REVOKED: &str = "revoked";
/// One who was revoked in every other realm, and who owns some of the objects
/// there. No grant of these realms names this one, but some name its groups.
const REMOVED: usize = PEOPLE - 1;
/// One who is suspended in every other realm, whether or not the one above was
/// removed there. This one owns as many objects, is in a group at least, and
/// no grant names it either.
const SUSPENDED: usize = PEOPLE - 2;

/// Whether a record is in the tree.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum There {
    Yes,
    Never,
    Revoked,
}

#[derive(Clone, Debug)]
pub struct Person {
    pub there: There,
    pub kind: PrincipalKind,
    pub state: PrincipalState,
    pub groups: Vec<usize>,
}

impl Person {
    /// Whether the record is there, and says that this one is suspended.
    pub fn is_suspended(&self) -> bool {
        self.there == There::Yes && self.state == PrincipalState::SUSPENDED
    }
}

#[derive(Clone, Debug)]
pub struct Group {
    pub there: There,
    /// The groups that it is directly in.
    pub above: Vec<usize>,
}

#[derive(Clone, Debug)]
pub struct Object {
    /// The boxes that it is directly in. A box is in one at most.
    pub parents: Vec<usize>,
    /// Whether the policy decision point knows where this box is.
    pub is_known: bool,
    /// Its current generation. None if it has no head.
    pub generation: Option<u8>,
    pub owner: Option<usize>,
    /// The attributes that only a box has.
    pub tier: u8,
    pub title: &'static str,
    pub labels: Vec<&'static str>,
    pub teams: Option<Vec<usize>>,
}

/// One condition. As text it has no "and" at its top, so a comparison of two
/// templates by their parts is one of these.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Part {
    Local,
    HasToken,
    HasScope(&'static str),
    /// An error without a token, or with one that doesn't say.
    IsStrong,
    IsKind(&'static str),
    IsInGroup(usize),
    IsOwner,
    /// An error if the object has no owner.
    IsOwnerBare,
    OwnerIsIn(usize),
    /// What the object's owner is, or that it was revoked.
    OwnerIsKind(&'static str),
    IsInBox(usize),
    IsBox,
    /// An error for an item.
    TierBelow(u8),
    TierBelowIfAny(u8),
    HasLabel(&'static str),
    HasTitle(&'static str),
    IsInTeams,
    ComesFrom(usize),
    /// Holds always. Each number is another part.
    Holds(u8),
    Never,
    Overflows,
}

impl Part {
    const fn may_fail(self) -> bool {
        matches!(
            self,
            Self::IsStrong | Self::IsOwnerBare | Self::TierBelow(_) | Self::Overflows
        )
    }
}

/// A static policy, written as it is.
#[derive(Clone, Debug)]
pub struct Static {
    pub name: String,
    pub text: String,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Action {
    Look,
    Shake,
    Read,
    /// Any other method. No policy, template or token here names one.
    Other,
}

impl Action {
    pub const fn name(self) -> &'static str {
        match self {
            Self::Look => LOOK,
            Self::Shake => SHAKE,
            Self::Read => READ,
            Self::Other => BIG,
        }
    }

    /// Whether naming this covers that method.
    pub fn covers(self, method: Action) -> bool {
        self == method || self == Self::Read && method == Self::Look
    }
}

#[derive(Clone, Debug)]
pub struct Template {
    pub is_there: bool,
    pub actions: Vec<Action>,
    /// `resource in ?resource`, and not `==`.
    pub beneath: bool,
    pub parts: Vec<Part>,
    /// Which one its record says that it narrows.
    pub narrows: Option<usize>,
    pub text: String,
    pub hash: Hash,
    pub record: Vec<u8>,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Grantee {
    Person(usize),
    Group(usize),
}

#[derive(Clone, Debug)]
pub struct Grant {
    pub object: usize,
    pub generation: u8,
    pub levels: (u32, u16, u16),
    /// The number of the grant that it was passed on from.
    pub above: Option<usize>,
    pub there: There,
    pub grantee: Grantee,
    pub template: usize,
    pub passes: u8,
    pub expires: Option<(i64, u32)>,
}

pub struct World {
    /// What is added to the numbers of its IDs. **No two realms share one,** so
    /// that one tree can have them after one another.
    base: u64,
    pub people: Vec<Person>,
    pub nodes: Vec<Person>,
    pub groups: Vec<Group>,
    pub objects: Vec<Object>,
    pub statics: Vec<Static>,
    pub templates: Vec<Template>,
    pub grants: Vec<Grant>,
    pub date: Option<(i64, u32)>,
}

fn chance(rng: &mut Rng, percent: usize) -> bool {
    rng.below(100) < percent
}

fn pick<T: Copy>(rng: &mut Rng, of: &[T]) -> T {
    of[rng.below(of.len())]
}

/// Up to `most` numbers below `n`, each once.
fn some(rng: &mut Rng, most: usize, from: usize, n: usize) -> Vec<usize> {
    let mut all = BTreeSet::new();
    if from < n {
        for _ in 0..rng.below(most + 1) {
            all.insert(from + rng.below(n - from));
        }
    }
    all.into_iter().collect()
}

/// `rare` of 1,000 were never there, and as many were revoked.
fn there(rng: &mut Rng, rare: usize) -> There {
    match rng.below(1_000) {
        n if n < rare => There::Never,
        n if n < 2 * rare => There::Revoked,
        _ => There::Yes,
    }
}

impl World {
    pub fn new(rng: &mut Rng, number: u64) -> Self {
        let mut world = Self {
            base: number * 64,
            people: Vec::new(),
            nodes: Vec::new(),
            groups: Vec::new(),
            objects: Vec::new(),
            statics: Vec::new(),
            templates: Vec::new(),
            grants: Vec::new(),
            date: (!chance(rng, 12)).then_some(DATE),
        };
        world.principals(rng);
        world.make_objects(rng);
        world.policies(rng);
        for object in 0..OBJECTS {
            world.grants_on(rng, object);
        }
        world
    }

    pub fn person(&self, n: usize) -> ObjectId {
        person(self.base + n as u64)
    }

    pub fn node(n: usize) -> ObjectId {
        node(n as u8 + 1)
    }

    pub fn group(&self, n: usize) -> ObjectId {
        group(self.base + n as u64)
    }

    pub fn object(&self, n: usize) -> ObjectId {
        object(self.base + n as u64)
    }

    pub const fn kind(n: usize) -> &'static str {
        if n < BOXES { BOX } else { ITEM }
    }

    pub fn grantee(&self, of: Grantee) -> ObjectId {
        match of {
            Grantee::Person(n) => self.person(n),
            Grantee::Group(n) => self.group(n),
        }
    }

    fn principals(&mut self, rng: &mut Rng) {
        // Four groups on each of eight levels, and each in some of the next.
        let level = GROUPS / 8;
        for n in 0..GROUPS {
            let next = (n / level + 1) * level;
            let above = some(rng, 2, next, (next + level).min(GROUPS));
            // A question names ten or so, and each has to be there.
            let there = there(rng, 4);
            self.groups.push(Group { there, above });
        }
        for _ in 0..PEOPLE {
            // Mostly in low groups, so that there is much above them.
            let among = if chance(rng, 80) { 8 } else { GROUPS };
            self.people.push(Person {
                there: there(rng, 10),
                kind: pick(
                    rng,
                    &[
                        PrincipalKind::PERSON,
                        PrincipalKind::PERSON,
                        PrincipalKind::PERSON,
                        PrincipalKind::SERVICE,
                        PrincipalKind::EXTERNAL,
                    ],
                ),
                state: if chance(rng, 97) {
                    PrincipalState::ACTIVE
                } else {
                    pick(rng, &[PrincipalState::SUSPENDED, PrincipalState::ADMITTED])
                },
                groups: some(rng, 2, 0, among),
            });
        }
        if chance(rng, 50) {
            self.people[REMOVED].there = There::Revoked;
        }
        if chance(rng, 50) {
            let groups = [&[rng.below(8)][..], &some(rng, 1, 8, GROUPS)].concat();
            let one = &mut self.people[SUSPENDED];
            (one.there, one.state) = (There::Yes, PrincipalState::SUSPENDED);
            one.groups = groups;
        }
        for n in 0..NODES {
            self.nodes.push(Person {
                there: if n == 1 { There::Never } else { There::Yes },
                kind: PrincipalKind::NODE,
                state: if n == 2 {
                    PrincipalState::SUSPENDED
                } else {
                    PrincipalState::ACTIVE
                },
                groups: some(rng, 1, 0, GROUPS),
            });
        }
    }

    fn make_objects(&mut self, rng: &mut Rng) {
        // Of three objects these two own one each, where they are what they are
        // here for. The last is anybody's.
        let removed = self.people[REMOVED].there == There::Revoked;
        let suspended = self.people[SUSPENDED].is_suspended();
        let owners = [
            removed.then_some(REMOVED),
            suspended.then_some(SUSPENDED),
            None,
        ];
        for n in 0..OBJECTS {
            let is_box = n < BOXES;
            let owner = pick(rng, &owners).unwrap_or_else(|| rng.below(PEOPLE));
            self.objects.push(Object {
                // A box is in one with a larger number, so none is in itself.
                parents: if is_box {
                    let one = n + 1 < BOXES && chance(rng, 70);
                    one.then(|| n + 1 + rng.below(BOXES - n - 1))
                        .into_iter()
                        .collect()
                } else {
                    some(rng, 2, 0, BOXES)
                },
                is_known: !chance(rng, 3),
                generation: (!chance(rng, 5)).then(|| 1 + rng.below(3) as u8),
                owner: (is_box || chance(rng, 50)).then_some(owner),
                tier: rng.below(4) as u8,
                title: pick(rng, &["", "blue", "blue box", "red\"},{"]),
                labels: some(rng, 3, 0, 3)
                    .iter()
                    .map(|n| ["a", "b", "c"][*n])
                    .collect(),
                teams: chance(rng, 60).then(|| some(rng, 2, 0, GROUPS)),
            });
        }
    }

    /// Any group, and half of the time one that somebody is in who owns an
    /// object here: else hardly a question would meet it.
    fn group_of_an_owner(&self, rng: &mut Rng) -> usize {
        let owner = self.objects[rng.below(OBJECTS)].owner;
        let its = owner.map_or(&[][..], |n| &self.people[n].groups);
        if its.is_empty() || chance(rng, 50) {
            return rng.below(GROUPS);
        }
        pick(rng, its)
    }

    fn part(&self, rng: &mut Rng) -> Part {
        match rng.below(28) {
            0 | 1 => Part::Local,
            2 | 3 => Part::HasToken,
            4 | 5 => Part::HasScope(pick(rng, &[LOOK, "extra"])),
            6 => Part::IsStrong,
            7 | 8 => Part::IsKind(pick(rng, &["person", "service", "external", "node"])),
            9 | 10 => Part::IsInGroup(rng.below(GROUPS)),
            11 | 12 => Part::IsOwner,
            13 => Part::IsOwnerBare,
            14 => Part::OwnerIsIn(self.group_of_an_owner(rng)),
            15 | 16 => Part::IsInBox(rng.below(BOXES)),
            17 => Part::IsBox,
            18 => Part::TierBelow(rng.below(5) as u8),
            19 => Part::TierBelowIfAny(rng.below(5) as u8),
            20 => Part::HasLabel(pick(rng, &["a", "b", "c"])),
            21 => Part::HasTitle(pick(rng, &["blue", "blue*", "*", "*\\\"},*"])),
            22 => Part::IsInTeams,
            23 => Part::ComesFrom(rng.below(NODES)),
            24 => Part::Overflows,
            25 | 26 => Part::OwnerIsKind(pick(rng, &[REVOKED, REVOKED, "person", "service"])),
            _ => Part::Never,
        }
    }

    /// The text of a part. An `if` keeps it one part, and out of errors.
    fn text(&self, part: Part) -> String {
        let group = |n: &usize| format!("aspis::group::\"{}\"", self.group(*n));
        let its = |name: &str, then: String, or: bool| {
            format!("if resource has {name} then {then} else {or}")
        };
        match &part {
            Part::Local => "context.channel == \"local\"".into(),
            Part::HasToken => "context has token".into(),
            Part::HasScope(scope) => format!(
                "if context has token then context.token.scopes.contains(\"{scope}\") else false"
            ),
            Part::IsStrong => "context.token.acr == \"strong\"".into(),
            Part::IsKind(kind) => format!("principal.kind == \"{kind}\""),
            Part::IsInGroup(n) => format!("principal in {}", group(n)),
            Part::IsOwner => its("owner", "resource.owner == principal".into(), false),
            Part::IsOwnerBare => "resource.owner == principal".into(),
            Part::OwnerIsIn(n) => its("owner", format!("resource.owner in {}", group(n)), false),
            Part::OwnerIsKind(kind) => {
                its("owner", format!("resource.owner.kind == \"{kind}\""), false)
            }
            Part::IsInBox(n) => format!("resource in org::example::box::\"{}\"", self.object(*n)),
            Part::IsBox => "resource is org::example::box".into(),
            Part::TierBelow(n) => format!("resource.tier < {n}"),
            Part::TierBelowIfAny(n) => its("tier", format!("resource.tier < {n}"), true),
            Part::HasLabel(l) => its(
                "labels",
                format!("resource.labels.contains(\"{l}\")"),
                false,
            ),
            Part::HasTitle(like) => its("title", format!("resource.title like \"{like}\""), false),
            Part::IsInTeams => its("teams", "principal in resource.teams".into(), false),
            Part::ComesFrom(n) => format!(
                "if context has node then context.node == aspis::principal::\"{}\" else false",
                Self::node(*n)
            ),
            Part::Holds(n) => format!("{n} == {n}"),
            Part::Never => "1 == 2".into(),
            Part::Overflows => "9223372036854775807 + 1 == 0".into(),
        }
    }

    fn policies(&mut self, rng: &mut Rng) {
        // Those that ship and name no administrators, as they ship.
        for shipped in PLAIN {
            if chance(rng, 30) {
                self.statics.push(Static {
                    name: shipped.name.into(),
                    text: shipped.written().into(),
                });
            }
        }
        for n in 0..rng.below(5) {
            let text = self.static_text(rng);
            let name = format!("policy-{n}");
            self.statics.push(Static { name, text });
        }
        let first = 3 + rng.below(3);
        for n in 0..first {
            let mut parts = vec![Part::Holds(n as u8)];
            for _ in 0..pick(rng, &[0, 0, 0, 1, 1, 2]) {
                parts.push(self.part(rng));
            }
            let mut actions = self.actions(rng);
            if chance(rng, 3) {
                actions.clear();
            }
            let beneath = chance(rng, 60);
            self.template(rng, actions, beneath, parts, None);
        }
        while self.statics.len() + self.templates.len() < TEXTS - rng.below(8) {
            let of = rng.below(self.templates.len());
            self.derived(rng, of);
        }
    }

    fn actions(&self, rng: &mut Rng) -> Vec<Action> {
        use Action::{Look, Read, Shake};
        let all: [&[Action]; 9] = [
            &[Read],
            &[Read],
            &[Read],
            &[Read, Shake],
            &[Read, Shake],
            &[Look],
            &[Shake],
            &[Look, Shake],
            &[Shake, Read],
        ];
        pick(rng, &all).to_vec()
    }

    fn static_text(&self, rng: &mut Rng) -> String {
        let action = |a: &Action| format!("aspis::Action::\"{}\"", a.name());
        let is_forbid = chance(rng, 40);
        let principal = match rng.below(10) {
            0 => format!(
                "principal == aspis::principal::\"{}\"",
                self.person(rng.below(PEOPLE))
            ),
            1..4 => format!(
                "principal in aspis::group::\"{}\"",
                self.group(rng.below(GROUPS))
            ),
            4 => format!(
                "principal is aspis::principal in aspis::group::\"{}\"",
                self.group(rng.below(GROUPS))
            ),
            _ => "principal".into(),
        };
        let actions = match rng.below(4) {
            0 => format!(
                "action == {}",
                action(&pick(rng, &[Action::Look, Action::Shake]))
            ),
            1 | 2 => {
                let all: Vec<_> = self.actions(rng).iter().map(action).collect();
                format!("action in [{}]", all.join(", "))
            }
            _ => "action".into(),
        };
        let object = rng.below(OBJECTS);
        let of = |n: usize| {
            format!(
                "{}::\"{}\"",
                Self::kind(n).replace('.', "::"),
                self.object(n)
            )
        };
        let resource = match rng.below(8) {
            0 => format!("resource == {}", of(object)),
            1 => format!("resource in {}", of(rng.below(BOXES))),
            2 => "resource is org::example::box::item".into(),
            3 => format!(
                "resource is org::example::box::item in {}",
                of(rng.below(BOXES))
            ),
            _ => "resource".into(),
        };
        let mut text = format!(
            "{} ({principal}, {actions}, {resource})",
            if is_forbid { "forbid" } else { "permit" }
        );
        // A `forbid` has more of them, or nothing would be left to permit.
        for _ in 0..if is_forbid {
            2 + rng.below(2)
        } else {
            rng.below(3)
        } {
            let sign = pick(rng, &[" && ", " || "]);
            let parts: Vec<_> = (0..1 + rng.below(2))
                .map(|_| {
                    // An error of one denies everything, so there are few.
                    let mut part = self.part(rng);
                    if part.may_fail() && chance(rng, 40) {
                        part = self.part(rng);
                    }
                    format!("({})", self.text(part))
                })
                .collect();
            let word = if chance(rng, 80) { "when" } else { "unless" };
            text += &format!(" {word} {{ {} }}", parts.join(sign));
        }
        text + ";"
    }

    fn template(
        &mut self,
        rng: &mut Rng,
        actions: Vec<Action>,
        beneath: bool,
        parts: Vec<Part>,
        narrows: Option<usize>,
    ) {
        let list: Vec<_> = actions
            .iter()
            .map(|a| format!("aspis::Action::\"{}\"", a.name()))
            .collect();
        let sign = if beneath { "in" } else { "==" };
        let mut text = format!(
            "permit (principal in ?principal, action in [{}], resource {sign} ?resource)",
            list.join(", ")
        );
        // In any order, and one after the other or joined by "and".
        let mut order = parts.clone();
        for n in (1..order.len()).rev() {
            order.swap(n, rng.below(n + 1));
        }
        for (n, part) in order.iter().enumerate() {
            let part = self.text(*part);
            if n > 0 && chance(rng, 50) {
                text.truncate(text.len() - 2);
                text += &format!(" && ({part}) }}");
            } else {
                text += &format!(" when {{ ({part}) }}");
            }
        }
        text += ";";
        let names: Vec<_> = actions.iter().map(|a| a.name().into()).collect();
        let upper = narrows.map(|n: usize| self.templates[n].hash.octets());
        let record = encode(&Entry::Template(aspis_tree::record::Template {
            name: format!("template-{}", self.templates.len()).as_str().into(),
            actions: Seq::Slice(&names),
            text: (&*text).into(),
            narrows: upper.as_ref().map(|h| Array(Seq::Slice(&h[..]))),
            unknown_: Unknown::default(),
        }))
        .unwrap();
        self.templates.push(Template {
            is_there: !chance(rng, 3),
            actions,
            beneath,
            parts,
            narrows,
            text,
            hash: hash::record(&record),
            record,
        });
    }

    /// A template from another one. Six of ten say nothing of it, or give more
    /// than it in one of three ways, if they can.
    fn derived(&mut self, rng: &mut Rng, of: usize) {
        let upper = self.templates[of].clone();
        let (mut actions, mut beneath) = (upper.actions, upper.beneath);
        let mut parts = upper.parts;
        let mut says = Some(of);
        // What gives less.
        beneath &= !chance(rng, 30);
        if chance(rng, 50) {
            parts.push(Part::Holds(100 + self.templates.len() as u8));
        }
        if chance(rng, 20) {
            parts.push(self.part(rng));
        }
        if chance(rng, 30) && actions.contains(&Action::Read) {
            actions.retain(|a| *a != Action::Read);
            actions.push(Action::Look);
        }
        match rng.below(10) {
            0 | 4 => beneath = true,
            1 if !parts.is_empty() => drop(parts.remove(rng.below(parts.len()))),
            2 | 5 => match pick(rng, &[Action::Read, Action::Shake]) {
                more if !actions.contains(&more) => actions.push(more),
                _ => {}
            },
            3 => says = None,
            _ => {}
        }
        self.template(rng, actions, beneath, parts, says);
    }

    fn grants_on(&mut self, rng: &mut Rng, object: usize) {
        let now = self.objects[object].generation.unwrap_or(1);
        for generation in 1..=now {
            // Those of an older generation are still in the tree.
            if generation < now && !chance(rng, 50) {
                continue;
            }
            for first in 0..rng.below(5) {
                let levels = (1 + first as u32, 0, 0);
                let one = self.grant(rng, object, generation, levels, None);
                for second in 0..pick(rng, &[0, 1, 1, 2]) {
                    let levels = (levels.0, 1 + second, 0);
                    let two = self.grant(rng, object, generation, levels, Some(one));
                    if chance(rng, 70) {
                        self.grant(rng, object, generation, (levels.0, levels.1, 1), Some(two));
                    }
                }
            }
        }
    }

    fn grant(
        &mut self,
        rng: &mut Rng,
        object: usize,
        generation: u8,
        levels: (u32, u16, u16),
        above: Option<usize>,
    ) -> usize {
        let has_lower = |n: usize| self.templates.iter().any(|t| t.narrows == Some(n));
        let mut any = rng.below(self.templates.len());
        if !has_lower(any) && chance(rng, 60) {
            any = rng.below(self.templates.len());
        }
        let upper = above.map(|n| self.grants[n].clone());
        let (template, passes) = match &upper {
            None => (any, pick(rng, &[0, 1, 2, 2, 2])),
            Some(upper) => {
                let below: Vec<_> = (0..self.templates.len())
                    .filter(|n| self.templates[*n].narrows == Some(upper.template))
                    .collect();
                let template = match rng.below(20) {
                    0 => any,
                    1..13 if !below.is_empty() => pick(rng, &below),
                    _ => upper.template,
                };
                // One of ten is passed on as often as the one above it.
                let less = u8::from(!chance(rng, 10));
                // How deep it is, and what is left, are three at most.
                let most = if levels.2 == 0 { 1 } else { 0 };
                (template, upper.passes.saturating_sub(less).min(most))
            }
        };
        let grantee = if chance(rng, 45) {
            Grantee::Person(rng.below(PEOPLE / 4))
        } else {
            Grantee::Group(rng.below(GROUPS))
        };
        let (day, nanos) = DATE;
        let expires = match rng.below(20) {
            0..=11 => None,
            12 => Some((day - 5, 0)),
            13 => Some((day, nanos)),
            14 => Some((day, nanos + 1)),
            n => Some((day + n as i64 / 2, 7)),
        };
        // What was revoked takes all beneath it along.
        let there = match upper {
            Some(upper) if upper.there == There::Revoked => There::Revoked,
            _ => there(rng, 20),
        };
        self.grants.push(Grant {
            object,
            generation,
            levels,
            above,
            there,
            grantee,
            template,
            passes,
            expires,
        });
        self.grants.len() - 1
    }

    pub fn grant_path(&self, grant: &Grant) -> Path {
        self.place(grant).path(&self.object(grant.object))
    }

    fn place(&self, grant: &Grant) -> Place {
        let (first, second, third) = grant.levels;
        Place(grant.generation, first, second, third)
    }

    /// Every record of the realm, and every branch that was revoked.
    pub fn records(&self) -> (BTreeMap<Path, Vec<u8>>, BTreeSet<Prefix>) {
        let mut records = BTreeMap::new();
        let mut revoked = BTreeSet::new();
        let mut put = |there: There, (path, record): (Path, Vec<u8>)| match there {
            There::Yes => drop(records.insert(path, record)),
            There::Never => {}
            There::Revoked => drop(revoked.insert(Prefix::whole(&path))),
        };
        let groups = |all: &[usize]| all.iter().map(|n| self.group(*n)).collect::<Vec<_>>();
        for (n, one) in self.people.iter().enumerate() {
            let (id, above) = (self.person(n), groups(&one.groups));
            put(one.there, principal(id, one.kind, one.state, &above));
        }
        for (n, one) in self.nodes.iter().enumerate() {
            let above = groups(&one.groups);
            put(
                one.there,
                principal(Self::node(n), one.kind, one.state, &above),
            );
        }
        for (n, one) in self.groups.iter().enumerate() {
            put(one.there, group_record(self.group(n), &groups(&one.above)));
        }
        for (n, one) in self.objects.iter().enumerate() {
            if let Some(generation) = one.generation {
                let of = if n < BOXES { common::BOXES } else { ITEMS };
                put(There::Yes, head_as(self.object(n), &of, generation));
            }
        }
        for one in &self.statics {
            put(There::Yes, policy(&one.name, &one.text));
        }
        for one in self.templates.iter().filter(|t| t.is_there) {
            put(
                There::Yes,
                (Key::template(&one.hash).path(), one.record.clone()),
            );
        }
        for grant in &self.grants {
            let object = self.object(grant.object);
            let record = GrantAt {
                object,
                at: self.place(grant),
                grantee: self.grantee(grant.grantee),
                template: self.templates[grant.template].hash,
                passes: grant.passes,
                expires: grant.expires,
            };
            if grant.there == There::Yes {
                put(There::Yes, record.record());
            }
        }
        for grant in self.grants.iter().filter(|g| g.there == There::Revoked) {
            // The branch of the first that was revoked holds the others.
            if grant
                .above
                .is_none_or(|n| self.grants[n].there != There::Revoked)
            {
                revoked.insert(self.place(grant).branch(&self.object(grant.object)));
            }
        }
        (records, revoked)
    }
}
