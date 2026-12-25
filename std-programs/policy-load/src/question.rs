// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A question as Cedar takes it: a request, and the entities that it is about
//! (ADR 0085, rules 3 and 9; ADR 0092, proposed).
//!
//! `aspis-policy` reads what a manager asks, and what the realm's tree says of
//! the principals and groups in it. This gives an object's attributes the types
//! that the schema declares, and puts it all together. Cedar then holds it
//! against the schema once more.
//!
//! **Nothing here ends a call.** What a manager says of its object may be wrong,
//! and then the answer is no. Only an action or a type that no fragment
//! declares is a mistake of the request itself ([`NoQuestion::Shape`]).
//!
//! **Cedar never works out who is in what.** It would go from group to group
//! with a function that calls itself, and that ends the process when the stack
//! is nearly full. A chain of groups can be as long as an answer has room for,
//! though each is a short way from the principal. So every entity comes with
//! all that is above it, by lists.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::sync::Arc;

use aspis_authzen::{Channel, MAX_STRING, MAX_VALUES, value};
use aspis_object_id::ObjectId;
use aspis_policy::{
    Denial, No, People, limits,
    parents::{Ancestor, Parents, ancestors},
    request,
};
use aspis_tree::record::PrincipalKind;
use cedar_policy::{Context, Entities, EntityUid, Request, RestrictedExpression};
use cedar_policy_core::{
    ast::{self, PartialValue},
    entities::{Entities as CoreEntities, TCComputation},
    extensions::Extensions,
    validator::CoreSchema,
};
use idl_rt::names::is_member_name;

use crate::{
    Schemas,
    schema::{Attribute, GROUP, PRINCIPAL, Type, Values},
};

/// The `kind` of a principal that an attribute names and that was revoked. A
/// policy that has to hold beyond its owner's time names it (ADR 0085, rule
/// 13). No record of a principal can have this kind.
pub const REVOKED: &str = "revoked";

/// Why there is no question for Cedar.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NoQuestion {
    /// No fragment declares the action or the object's type. The call fails
    /// with `bad_request`, and its fault `shape`.
    Shape,
    /// The answer is no, or a bound was passed.
    No(No),
}

impl<T: Into<No>> From<T> for NoQuestion {
    fn from(why: T) -> Self {
        Self::No(why.into())
    }
}

/// A question that Cedar can be asked.
#[derive(Debug)]
pub struct Question<'t> {
    /// For `Authorizer::is_authorized`.
    pub request: Request,
    /// The same.
    pub entities: Entities,
    /// The objects above the one that is asked about. A grant on one of them
    /// may hold for it too.
    pub above: Vec<Ancestor<'t>>,
}

impl Schemas {
    /// Puts a question together. `people` reads the principals and groups from
    /// the tree, and afterward knows the records that the answer rests on.
    ///
    /// The names in `action_scopes` are worked out here. What a caller says of
    /// them never counts.
    pub fn question<'t>(
        &self,
        people: &mut People<'_>,
        subject: &ObjectId,
        context: &request::Context,
        asked: &request::Question<'_>,
        parents: &'t dyn Parents,
    ) -> Result<Question<'t>, NoQuestion> {
        let object = &asked.resource;
        let (Some(action), Some(of)) = (
            self.action(&asked.action),
            self.object_type(&object.object.kind),
        ) else {
            return Err(NoQuestion::Shape);
        };
        if !of.actions.contains(&*asked.action) {
            return Err(Denial::Action.into());
        }
        people.subject(subject, &asked.action)?;
        if let Channel::Remote(node) = &context.channel {
            people.node(node)?;
        }
        // If the question is about a principal or a group, the tree says what
        // groups it is in.
        let id = &object.object.id;
        let its_groups = match &*object.object.kind {
            PRINCIPAL => people.about(id)?.all.clone(),
            GROUP => people.group(id)?.clone(),
            _ => BTreeSet::new(),
        };
        let mut left = MAX_VALUES;
        let mut attributes = BTreeMap::new();
        for given in &object.attributes {
            let declared = of.attributes.get(&given.name).ok_or(Denial::Object)?;
            let value = self.value(&declared.kind, given.value, people, &mut left)?;
            if attributes.insert(given.name.clone(), value).is_some() {
                return Err(Denial::Object.into());
            }
        }
        lacks_none(&of.attributes, |name| attributes.contains_key(name))?;

        let direct = object.parents.iter().map(|p| (&*p.kind, p.id));
        let above = ancestors(id, direct, parents)?;
        let above_it = above.iter().map(|a| {
            let uid = self.object(a.directory.kind, &a.id);
            uid.map(Into::into).ok_or(No::Denied(Denial::Parent))
        });
        let mut above_it: HashSet<ast::EntityUID> = above_it.collect::<Result<_, No>>()?;
        // In a circle a group is above itself, which Cedar doesn't need.
        for group in its_groups.iter().filter(|group| *group != id) {
            above_it.insert(self.known(GROUP, group)?.into());
        }
        let resource = self.known(&object.object.kind, id)?;

        // Everything above an entity is in it already.
        let computed = TCComputation::AssumeAlreadyComputed;
        let extensions = Extensions::all_available();
        let schema = CoreSchema::new(self.schema.as_ref());
        // The object goes first and alone: while Cedar checks an attribute it
        // has all of it in another form too, and that is the most memory of a
        // question.
        let the_object = [entity(&resource, attributes, above_it)];
        let entities = CoreEntities::from_entities(the_object, Some(&schema), computed, extensions)
            .map_err(|_| Denial::Object)?;
        // A principal or a group that the question is about comes again here,
        // as the tree has it. Cedar refuses two that differ.
        let everybody = self.everybody(people)?.into_iter().map(Arc::new);
        let entities = entities
            .add_entities(everybody, Some(&schema), computed, extensions)
            .map_err(|_| Denial::Object)?;
        let principal = self.known(PRINCIPAL, subject)?;
        let context = self.context(context, &action.scopes)?;
        let schema = Some(&self.schema);
        let request = Request::new(principal, action.uid.clone(), resource, context, schema)
            .map_err(|_| Denial::Object)?;
        Ok(Question {
            request,
            entities: entities.into(),
            above,
        })
    }

    /// An object as an entity, for the place of a grant's object. None if no
    /// fragment declares its type.
    pub fn object(&self, kind: &str, id: &ObjectId) -> Option<EntityUid> {
        self.entity(kind, &id.to_string())
    }

    /// A principal or a group as an entity, for the place of a grantee.
    pub fn grantee(&self, id: &ObjectId) -> Option<EntityUid> {
        let is_group = id.class() == aspis_object_id::Class::GROUP;
        self.object(if is_group { GROUP } else { PRINCIPAL }, id)
    }

    fn known(&self, kind: &str, id: &ObjectId) -> Result<EntityUid, No> {
        self.object(kind, id).ok_or(Denial::Object.into())
    }

    /// The principals and the named groups, each with every group above it, and
    /// whoever was revoked.
    fn everybody(&self, people: &People<'_>) -> Result<Vec<ast::Entity>, No> {
        let mut everybody = Vec::new();
        let mut memberships = 0;
        // A group above many others is one entity's name, not one for each.
        let mut groups: BTreeMap<ObjectId, EntityUid> = BTreeMap::new();
        let mut above = |id: &ObjectId, all: &BTreeSet<ObjectId>| {
            memberships += all.len();
            if memberships > limits::MEMBERSHIPS {
                return Err(No::Limit);
            }
            let mut out = HashSet::with_capacity(all.len());
            // In a circle a group is above itself, which Cedar doesn't need.
            for group in all.iter().filter(|group| *group != id) {
                let uid = match groups.get(group) {
                    Some(uid) => uid.clone(),
                    None => {
                        let uid = self.known(GROUP, group)?;
                        groups.insert(*group, uid.clone());
                        uid
                    }
                };
                out.insert(uid.into());
            }
            Ok(out)
        };
        for principal in people.principals() {
            let kind = match principal.kind {
                PrincipalKind::PERSON => "person",
                PrincipalKind::SERVICE => "service",
                PrincipalKind::NODE => "node",
                PrincipalKind::EXTERNAL => "external",
                _ => return Err(Denial::NotActive.into()),
            };
            let attributes = BTreeMap::from([("kind".to_string(), ast::Value::from(kind))]);
            let uid = self.known(PRINCIPAL, &principal.id)?;
            everybody.push(entity(
                &uid,
                attributes,
                above(&principal.id, &principal.all)?,
            ));
        }
        // An owner that was revoked: in no group, and nobody knows what it was.
        // Without it here, a policy that asks for its kind would end in an
        // error.
        for id in people.revoked() {
            let kind = BTreeMap::from([("kind".to_string(), ast::Value::from(REVOKED))]);
            everybody.push(entity(&self.known(PRINCIPAL, id)?, kind, HashSet::new()));
        }
        for (id, all) in people.named_groups() {
            let uid = self.known(GROUP, id)?;
            everybody.push(entity(&uid, BTreeMap::new(), above(id, all)?));
        }
        Ok(everybody)
    }

    /// What a session is, by the type `aspis::Context`.
    fn context(&self, of: &request::Context, scopes: &[Arc<str>]) -> Result<Context, No> {
        let text = |s: &str| RestrictedExpression::new_string(s.into());
        let texts = |all: &mut dyn Iterator<Item = &str>| {
            RestrictedExpression::new_set(all.map(text).collect::<Vec<_>>())
        };
        let (channel, node) = match &of.channel {
            Channel::Local => ("local", None),
            Channel::Remote(node) => ("remote", Some(node)),
        };
        let mut members = vec![
            ("channel".to_string(), text(channel)),
            (
                "action_scopes".into(),
                texts(&mut scopes.iter().map(|s| &**s)),
            ),
        ];
        if let Some(node) = node {
            let node = RestrictedExpression::new_entity_uid(self.known(PRINCIPAL, node)?);
            members.push(("node".into(), node));
        }
        if let Some(token) = &of.token {
            let mut claims = vec![
                ("iss".to_string(), text(&token.iss)),
                (
                    "scopes".into(),
                    texts(&mut token.scopes.iter().map(|s| &**s)),
                ),
                ("exp".into(), RestrictedExpression::new_long(token.exp)),
            ];
            claims.extend(token.acr.as_ref().map(|acr| ("acr".into(), text(acr))));
            let at = token.auth_time.map(RestrictedExpression::new_long);
            claims.extend(at.map(|at| ("auth_time".into(), at)));
            let token = RestrictedExpression::new_record(claims);
            // No name is there twice.
            members.push(("token".into(), token.map_err(|_| Denial::Object)?));
        }
        Context::from_pairs(members).map_err(|_| Denial::Object.into())
    }

    /// An attribute's text as a value of its type (ADR 0085, rule 3). The type
    /// bounds how deep this goes, and the schema's limits bound the type.
    ///
    /// `left` is how many values this question may still have: together as many
    /// as a request may ([`MAX_VALUES`]). **One number of a few octets can stand
    /// for 64 flags,** and a list has room for many such numbers. A manager that
    /// sends names never meets this limit before the request's own.
    fn value(
        &self,
        of: &Type,
        given: value::Value<'_>,
        people: &mut People<'_>,
        left: &mut usize,
    ) -> Result<ast::Value, No> {
        let wrong = No::Denied(Denial::Object);
        spend(left, 1)?;
        Ok(match of {
            Type::Bool => given.bool().ok_or(wrong)?.into(),
            Type::Long => long(given).ok_or(wrong)?.into(),
            Type::String => string(given).ok_or(wrong)?.into(),
            Type::Enum(values) => {
                let name = string(given).ok_or(wrong)?;
                match numbered(&name).ok_or(wrong)? {
                    Some(number) => match values.get(&number) {
                        Some(name) => name.clone().into(),
                        None => name.into(),
                    },
                    None => name.into(),
                }
            }
            Type::Flags(values) => {
                let names = flags(given, values).ok_or(wrong)?;
                spend(left, names.len())?;
                ast::Value::set(names.into_iter().map(Into::into), None)
            }
            Type::Entity(kind) => {
                let named = request::named(given).map_err(|_| wrong)?;
                if named.kind != **kind {
                    return Err(wrong);
                }
                match &**kind {
                    PRINCIPAL => drop(people.named(&named.id)?),
                    GROUP => drop(people.group(&named.id)?),
                    // Another manager's object, of which nobody here knows
                    // more than its ID.
                    _ => {}
                }
                ast::Value::from(ast::EntityUID::from(self.known(kind, &named.id)?))
            }
            Type::Set(element) => {
                let mut all = Vec::new();
                for one in given.array().ok_or(wrong)? {
                    all.push(self.value(element, one, people, left)?);
                }
                ast::Value::set(all, None)
            }
            Type::Record(fields) => {
                let mut all: BTreeMap<String, ast::Value> = BTreeMap::new();
                for (name, one) in given.object().ok_or(wrong)? {
                    let name: String = name.chars().collect();
                    let field = fields.get(&name).ok_or(wrong)?;
                    let one = self.value(&field.kind, one, people, left)?;
                    if all.insert(name, one).is_some() {
                        return Err(wrong);
                    }
                }
                lacks_none(fields, |name| all.contains_key(name))?;
                ast::Value::record(all, None)
            }
        })
    }
}

/// Takes `n` values from those that a question may still have.
fn spend(left: &mut usize, n: usize) -> Result<(), No> {
    *left = left.checked_sub(n).ok_or(No::Limit)?;
    Ok(())
}

/// Whether everything is there that every object of a type has.
fn lacks_none(
    declared: &BTreeMap<String, Attribute>,
    has: impl Fn(&str) -> bool,
) -> Result<(), No> {
    let mut required = declared.iter().filter(|(_, of)| of.required);
    if required.all(|(name, _)| has(name)) {
        return Ok(());
    }
    Err(Denial::Object.into())
}

/// An entity, with everything that it is in at any level.
fn entity(
    uid: &EntityUid,
    attributes: BTreeMap<String, ast::Value>,
    above: HashSet<ast::EntityUID>,
) -> ast::Entity {
    let attributes = attributes.into_iter();
    ast::Entity::new_with_attr_partial_value(
        uid.clone().into(),
        attributes.map(|(name, value)| (name.into(), PartialValue::from(value))),
        HashSet::new(),
        above,
        [],
    )
}

/// A string of at most [`MAX_STRING`] octets.
fn string(given: value::Value<'_>) -> Option<String> {
    let text: String = given.string()?.chars().collect();
    (text.len() <= MAX_STRING).then_some(text)
}

/// A number that Cedar has one for. The schema doesn't say how wide an integer
/// is, so it may be a JSON number, as the IDL's narrow ones are written, or
/// digits in a string, as the wide ones are. It has one form in either.
fn long(given: value::Value<'_>) -> Option<i64> {
    let text = match given.string() {
        Some(text) => text.chars().take(21).collect(),
        None => given.as_str().to_string(),
    };
    let digits = text.strip_prefix('-').unwrap_or(&text);
    let one_form = match digits.as_bytes() {
        [b'0'] => digits.len() == text.len(),
        [b'1'..=b'9', rest @ ..] => rest.iter().all(u8::is_ascii_digit),
        _ => false,
    };
    #[expect(clippy::disallowed_methods, reason = "a number, not a policy's text")]
    let number = text.parse().ok();
    number.filter(|_| one_form)
}

/// The number in `"@7"`, which a manager sends for a value that it has no name
/// for. `Some(None)` is a name, and `None` is neither.
fn numbered(name: &str) -> Option<Option<u64>> {
    let Some(digits) = name.strip_prefix('@') else {
        return is_member_name(name.as_bytes()).then_some(None);
    };
    #[expect(clippy::disallowed_methods, reason = "a number, not a policy's text")]
    let number: u64 = digits.parse().ok()?;
    (number.to_string() == digits).then_some(Some(number))
}

/// Flags as the set of their names. The bits in `"@24"` that have names get
/// them, and the others stay together, as `aspis-authzen` writes them. All bits
/// are joined first, so that no name is made more than once.
fn flags(given: value::Value<'_>, values: &Values) -> Option<BTreeSet<String>> {
    let mut names = BTreeSet::new();
    let mut bits = 0u64;
    for one in given.array()? {
        let name = string(one)?;
        match numbered(&name)? {
            None => drop(names.insert(name)),
            Some(0) => return None,
            Some(more) => bits |= more,
        }
    }
    for (bit, name) in values {
        if bits & bit != 0 {
            bits &= !bit;
            names.insert(name.clone());
        }
    }
    if bits != 0 {
        names.insert(format!("@{bits}"));
    }
    Some(names)
}
