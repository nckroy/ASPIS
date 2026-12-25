// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What the answer has to be, by an unmodified Cedar that is asked once, with
//! everything: every static policy, every grant that counts, on whatever object
//! it is, and all entities. **It never sees the tree,** and none of ASPIS's code
//! that reads one.
//!
//! What Cedar can't know is worked out here from the model, by ADR 0085, rules
//! 7, 8 and 13, and ADR 0092, rules 5 to 9: who may ask at all, which grants
//! count, and which one of several an answer names.

use std::{
    cell::Cell,
    collections::{BTreeMap, BTreeSet, HashMap},
};

use aspis_object_id::ObjectId;
use aspis_tree::{
    Key, Path,
    record::{PrincipalKind, PrincipalState},
};
use cedar_policy::{
    AuthorizationError, Authorizer, Context, Decision, Entities, EntityUid, Policy, PolicyId,
    PolicySet, Request, SlotId, Template,
};
use serde_json::{Value, json};

use super::{
    common::{BOX, LOOK, Permit, READ, SHAKE},
    world::{Action, BOXES, Grant, Grantee, OBJECTS, Person, REVOKED, There, World},
};

/// Where a session comes from, and its token.
#[derive(Clone, Debug)]
pub struct Session {
    /// None is this node.
    pub node: Option<usize>,
    pub token: Option<Token>,
}

#[derive(Clone, Debug)]
pub struct Token {
    pub scopes: Vec<&'static str>,
    pub exp: u64,
    pub acr: Option<&'static str>,
}

/// May this person do that to this object?
#[derive(Clone, Debug)]
pub struct Question {
    pub subject: usize,
    pub action: Action,
    pub object: usize,
    /// Whether its asker says that a box is an item, or an item a box.
    pub lies: bool,
}

/// The realm as Cedar has it.
pub struct Oracle<'w> {
    world: &'w World,
    /// The static policies and the templates.
    policies: PolicySet,
    /// Whether the last answer was a denial for an error in a static policy
    /// alone.
    pub failed: Cell<bool>,
}

fn uid(kind: &str, id: impl ToString) -> Value {
    json!({ "type": kind.replace('.', "::"), "id": id.to_string() })
}

fn entity(kind: &str, id: impl ToString) -> Value {
    json!({ "__entity": uid(kind, id) })
}

const PRINCIPAL: &str = "aspis.principal";
const GROUP: &str = "aspis.group";

fn cedar_uid(value: Value) -> EntityUid {
    EntityUid::from_json(value).unwrap()
}

impl<'w> Oracle<'w> {
    #[expect(
        clippy::disallowed_methods,
        reason = "the oracle has Cedar's own functions"
    )]
    pub fn new(world: &'w World) -> Self {
        let mut policies = PolicySet::new();
        for (n, one) in world.statics.iter().enumerate() {
            let id = PolicyId::new(format!("s{n}"));
            policies
                .add(Policy::parse(Some(id), &one.text).unwrap())
                .unwrap();
        }
        for (n, one) in world.templates.iter().enumerate() {
            let id = PolicyId::new(format!("t{n}"));
            let template = Template::parse(Some(id), &one.text).unwrap();
            policies.add_template(template).unwrap();
        }
        Self {
            world,
            policies,
            failed: Cell::new(false),
        }
    }

    /// Everything that Cedar may be asked about, with the object's attributes
    /// as its manager knows them.
    #[expect(
        clippy::disallowed_methods,
        reason = "the oracle has Cedar's own functions"
    )]
    fn entities(&self) -> Entities {
        let world = self.world;
        let groups =
            |all: &[usize]| -> Vec<_> { all.iter().map(|n| uid(GROUP, world.group(*n))).collect() };
        let mut all = Vec::new();
        let mut person = |id: ObjectId, one: &Person| {
            // Of one that was revoked nobody knows what it was, or in which
            // groups. It is here as an object's owner alone. One that is
            // suspended keeps its kind and its groups, and nothing here says
            // that it is suspended.
            let is_revoked = one.there == There::Revoked;
            let kind = match one.kind {
                _ if is_revoked => REVOKED,
                PrincipalKind::PERSON => "person",
                PrincipalKind::SERVICE => "service",
                PrincipalKind::NODE => "node",
                _ => "external",
            };
            let above = if is_revoked { &[][..] } else { &one.groups };
            all.push(json!({
                "uid": uid(PRINCIPAL, id),
                "attrs": { "kind": kind },
                "parents": groups(above),
            }));
        };
        for (n, one) in world.people.iter().enumerate() {
            person(world.person(n), one);
        }
        for (n, one) in world.nodes.iter().enumerate() {
            person(World::node(n), one);
        }
        for (n, one) in world.groups.iter().enumerate() {
            all.push(json!({
                "uid": uid(GROUP, world.group(n)),
                "attrs": {},
                "parents": groups(&one.above),
            }));
        }
        for (n, one) in world.objects.iter().enumerate() {
            let parents: Vec<_> = one
                .parents
                .iter()
                .map(|n| uid(BOX, world.object(*n)))
                .collect();
            let mut attributes = serde_json::Map::new();
            if let Some(owner) = one.owner {
                attributes.insert("owner".into(), entity(PRINCIPAL, world.person(owner)));
            }
            if n < BOXES {
                attributes.insert("tier".into(), one.tier.into());
                attributes.insert("title".into(), one.title.into());
                attributes.insert("labels".into(), one.labels.clone().into());
                if let Some(teams) = &one.teams {
                    let teams: Vec<_> = teams
                        .iter()
                        .map(|n| entity(GROUP, world.group(*n)))
                        .collect();
                    attributes.insert("teams".into(), teams.into());
                }
            }
            all.push(json!({
                "uid": uid(World::kind(n), world.object(n)),
                "attrs": attributes,
                "parents": parents,
            }));
        }
        let read = uid("aspis.Action", READ);
        all.push(json!({ "uid": read, "attrs": {}, "parents": [] }));
        all.push(json!({ "uid": uid("aspis.Action", LOOK), "attrs": {}, "parents": [read] }));
        all.push(json!({ "uid": uid("aspis.Action", SHAKE), "attrs": {}, "parents": [] }));
        let other = uid("aspis.Action", Action::Other.name());
        all.push(json!({ "uid": other, "attrs": {}, "parents": [] }));
        Entities::from_json_value(all.into(), None).unwrap()
    }

    #[expect(
        clippy::disallowed_methods,
        reason = "the oracle has Cedar's own functions"
    )]
    fn context(session: &Session, action: Action) -> Context {
        let scopes = match action {
            Action::Look => vec![LOOK, READ],
            one => vec![one.name()],
        };
        let mut context = json!({
            "channel": if session.node.is_some() { "remote" } else { "local" },
            "action_scopes": scopes,
        });
        if let Some(node) = session.node {
            context["node"] = entity(PRINCIPAL, World::node(node));
        }
        if let Some(token) = &session.token {
            context["token"] = json!({
                "iss": "https://example.org", "scopes": token.scopes, "exp": token.exp,
            });
            if let Some(acr) = token.acr {
                context["token"]["acr"] = acr.into();
            }
        }
        Context::from_json_value(context, None).unwrap()
    }

    /// The groups that these are in, at any level, with themselves. None if one
    /// of them isn't there.
    fn all_groups(&self, of: &[usize]) -> Option<BTreeSet<usize>> {
        let mut all = BTreeSet::new();
        let mut open = of.to_vec();
        while let Some(n) = open.pop() {
            if self.world.groups[n].there != There::Yes {
                return None;
            }
            if all.insert(n) {
                open.extend(&self.world.groups[n].above);
            }
        }
        Some(all)
    }

    /// The groups of a person, if each is there.
    pub fn groups_of(&self, person: usize) -> BTreeSet<usize> {
        let all = self.all_groups(&self.world.people[person].groups);
        all.unwrap_or_default()
    }

    /// The records of who asks, or of the node that a question comes from, and
    /// of its groups. None if it doesn't count.
    fn principal(&self, id: ObjectId, one: &Person) -> Option<BTreeSet<Path>> {
        (one.state == PrincipalState::ACTIVE).then_some(())?;
        self.its_records(id, one)
    }

    /// The records of an owner and its groups. One that is suspended closes
    /// nothing to the others, as if it were active. One that was only admitted
    /// does.
    fn owner(&self, id: ObjectId, one: &Person) -> Option<BTreeSet<Path>> {
        [PrincipalState::ACTIVE, PrincipalState::SUSPENDED]
            .contains(&one.state)
            .then_some(())?;
        self.its_records(id, one)
    }

    fn its_records(&self, id: ObjectId, one: &Person) -> Option<BTreeSet<Path>> {
        if one.there != There::Yes {
            return None;
        }
        let mut records = self.group_records(&one.groups)?;
        records.insert(Key::Principal(id).path());
        Some(records)
    }

    fn group_records(&self, of: &[usize]) -> Option<BTreeSet<Path>> {
        let all = self.all_groups(of)?;
        let paths = all
            .iter()
            .map(|n| Key::Principal(self.world.group(*n)).path());
        Some(paths.collect())
    }

    /// The records that every permit of a question rests on. None if the
    /// question is denied before any policy is asked.
    pub fn may_ask(&self, session: &Session, question: &Question) -> Option<BTreeSet<Path>> {
        let world = self.world;
        // The tree has a head for it, which says what it is.
        if question.lies {
            assert!(world.objects[question.object].generation.is_some());
            return None;
        }
        // With no date nobody knows whether a token is still good.
        let ended = |token: &Token| world.date.is_none_or(|(now, _)| now >= token.exp as i64);
        if session.token.as_ref().is_some_and(ended) {
            return None;
        }
        let subject = &world.people[question.subject];
        let mut records = self.principal(world.person(question.subject), subject)?;
        if let Some(node) = session.node {
            records.extend(self.principal(World::node(node), &world.nodes[node])?);
        }
        let object = &world.objects[question.object];
        if let Some(owner) = object.owner {
            let (id, owner) = (world.person(owner), &world.people[owner]);
            match owner.there {
                // It closes nothing to the others. The answer rests on its
                // marker, which is where its record was.
                There::Revoked => drop(records.insert(Key::Principal(id).path())),
                _ => records.extend(self.owner(id, owner)?),
            }
        }
        if let Some(teams) = object.teams.as_ref().filter(|_| question.object < BOXES) {
            records.extend(self.group_records(teams)?);
        }
        let above = self.above(question.object);
        above
            .iter()
            .all(|n| world.objects[*n].is_known)
            .then_some(records)
    }

    pub fn above(&self, object: usize) -> BTreeSet<usize> {
        let mut all = BTreeSet::new();
        let mut open = self.world.objects[object].parents.clone();
        while let Some(n) = open.pop() {
            all.insert(n);
            open.extend(&self.world.objects[n].parents);
        }
        all
    }

    /// Whether a grant counts for this action, and when it ends, by itself and
    /// by those above it. Whom it is for and what it is about is Cedar's to say.
    fn counts(&self, grant: &Grant, action: Action) -> Option<Option<(i64, u32)>> {
        let world = self.world;
        let mut ends: Option<(i64, u32)> = None;
        let mut at = grant;
        loop {
            let template = &world.templates[at.template];
            let has_ended = at
                .expires
                .is_some_and(|end| world.date.is_none_or(|now| now >= end));
            if at.there != There::Yes
                || !template.is_there
                || !template.actions.iter().any(|a| a.covers(action))
                || has_ended
            {
                return None;
            }
            ends = [ends, at.expires].into_iter().flatten().min();
            let Some(above) = at.above else {
                return Some(ends);
            };
            let upper = &world.grants[above];
            if upper.passes <= at.passes || !self.narrows(at.template, upper.template) {
                return None;
            }
            at = upper;
        }
    }

    /// Whether one template gives no more than another, by how the two were
    /// made. **Their texts are never compared.**
    fn narrows(&self, lower: usize, upper: usize) -> bool {
        if lower == upper {
            return true;
        }
        let (low, up) = (&self.world.templates[lower], &self.world.templates[upper]);
        low.narrows == Some(upper)
            && (up.beneath || !low.beneath)
            && up.parts.iter().all(|part| low.parts.contains(part))
            && low
                .actions
                .iter()
                .all(|a| up.actions.iter().any(|b| b.covers(*a)))
    }

    /// The one right answer.
    pub fn answer(&self, session: &Session, question: &Question) -> Option<Permit> {
        self.failed.set(false);
        let world = self.world;
        let records = self.may_ask(session, question)?;

        let mut set = self.policies.clone();
        let mut linked = BTreeMap::new();
        for (n, grant) in world.grants.iter().enumerate() {
            // Those of another generation are none. An object without a head
            // has no generation.
            if world.objects[grant.object].generation != Some(grant.generation) {
                continue;
            }
            let Some(ends) = self.counts(grant, question.action) else {
                continue;
            };
            linked.insert(format!("g{n}"), (grant, ends));
            let grantee = match grant.grantee {
                Grantee::Person(n) => uid(PRINCIPAL, world.person(n)),
                Grantee::Group(n) => uid(GROUP, world.group(n)),
            };
            let object = uid(World::kind(grant.object), world.object(grant.object));
            let places = HashMap::from([
                (SlotId::principal(), cedar_uid(grantee)),
                (SlotId::resource(), cedar_uid(object)),
            ]);
            let template = PolicyId::new(format!("t{}", grant.template));
            set.link(template, PolicyId::new(format!("g{n}")), places)
                .unwrap();
        }
        let request = Request::new(
            cedar_uid(uid(PRINCIPAL, world.person(question.subject))),
            cedar_uid(uid("aspis.Action", question.action.name())),
            cedar_uid(uid(
                World::kind(question.object),
                world.object(question.object),
            )),
            Self::context(session, question.action),
            None,
        );
        let answer = Authorizer::new().is_authorized(&request.unwrap(), &set, &self.entities());

        // An error of a grant is its own. One of a static policy denies.
        let failed = answer.diagnostics().errors().any(|e| match e {
            AuthorizationError::PolicyEvaluationError(e) => {
                e.policy_id().to_string().starts_with('s')
            }
        });
        self.failed
            .set(failed && answer.decision() == Decision::Allow);
        if failed || answer.decision() != Decision::Allow {
            return None;
        }
        let reasons: Vec<_> = answer
            .diagnostics()
            .reason()
            .map(ToString::to_string)
            .collect();
        let statics: BTreeSet<_> = reasons
            .iter()
            .filter_map(|id| id.strip_prefix('s'))
            .map(|n| Key::policy(&world.statics[number(n)].name).path())
            .collect();
        if !statics.is_empty() {
            return Some(Permit {
                policies: statics.into_iter().collect(),
                depends: records.into_iter().collect(),
                expires: None,
            });
        }
        // Of the grants that permit: the one that ends last, then the one that
        // was passed on least, then the first by its path.
        let mut best: Option<(&Grant, Option<(i64, u32)>)> = None;
        for (grant, ends) in reasons.iter().map(|id| linked[id]) {
            let depth = |g: &Grant| (g.levels.1 != 0, g.levels.2 != 0);
            let is_better = best.is_none_or(|(b, its)| {
                let (mine, its) = (ends.unwrap_or((i64::MAX, 0)), its.unwrap_or((i64::MAX, 0)));
                let (a, z) = (world.grant_path(grant), world.grant_path(b));
                mine > its || mine == its && (depth(grant), a) < (depth(b), z)
            });
            if is_better {
                best = Some((grant, ends));
            }
        }
        let (grant, ends) = best.unwrap();
        let mut depends = records;
        let mut at = grant;
        loop {
            depends.insert(Key::template(&world.templates[at.template].hash).path());
            let Some(above) = at.above else { break };
            at = &world.grants[above];
            depends.insert(world.grant_path(at));
        }
        Some(Permit {
            policies: vec![world.grant_path(grant)],
            depends: depends.into_iter().collect(),
            expires: ends.map(|(seconds, _)| seconds as u64),
        })
    }
}

fn number(digits: &str) -> usize {
    let digits = digits.bytes().map(|d| usize::from(d - b'0'));
    digits.fold(0, |n, d| n * 10 + d)
}

const _: () = assert!(OBJECTS > BOXES);
