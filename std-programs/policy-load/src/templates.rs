// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The templates of grants, and the grants linked to them (ADR 0092,
//! proposed, rules 5 and 9).
//!
//! **A template is one form of `permit`:** `principal in ?principal`, a list of
//! actions, and `resource == ?resource` or `resource in ?resource`. `in` holds
//! for a principal itself and for every member of a group, at any level. With
//! `==` a grant to a group would give nobody anything.
//!
//! They are a set apart from the static policies, with half of the limits
//! ([`Size::HALF`]). A template never changes, so this set is a cache: it is
//! emptied when it is full, and no static policy ever has less room for it.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::fmt;

use cedar_policy::{
    ActionConstraint, Decision, Effect, Entities, EntityUid, PolicyId, Request, Template,
    TemplatePrincipalConstraint, TemplateResourceConstraint,
};
use cedar_policy_core::{ast, authorizer::Authorizer};

use crate::{
    Kind, Made, Refused, Schemas, Size,
    ask::{Asking, Failed},
    read,
    schema::is_group,
    start_of,
};

/// Grants that are linked at once.
pub const LINKS: usize = 128;

/// What of a text isn't a grant's template.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Misfit {
    /// It is a `forbid`.
    Effect,
    /// Its head isn't `principal in ?principal`.
    Principal,
    /// Its head names no action.
    Action,
    /// Its head is neither `resource == ?resource` nor `resource in
    /// ?resource`.
    Resource,
}

/// Why a template isn't taken.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NoTemplate {
    /// It is over a limit, its name is taken, or Cedar can't read it.
    Refused(Refused),
    /// It has another form than a grant's.
    Misfit(Misfit),
}

impl fmt::Display for NoTemplate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Refused(why) => write!(f, "{why}"),
            Self::Misfit(Misfit::Effect) => f.write_str("a grant can only permit"),
            Self::Misfit(Misfit::Principal) => {
                f.write_str("its head has to say `principal in ?principal`")
            }
            Self::Misfit(Misfit::Action) => f.write_str("its head has to name its actions"),
            Self::Misfit(Misfit::Resource) => f.write_str(
                "its head has to say `resource == ?resource` or `resource in ?resource`",
            ),
        }
    }
}

impl std::error::Error for NoTemplate {}

/// Why a grant isn't linked.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NoLink {
    /// There are [`LINKS`] already.
    Full,
    /// There is no such template.
    NotThere,
    /// Another grant or a template has this name.
    NameTaken,
}

/// What a template's head says, past the principal.
struct Head {
    actions: ActionConstraint,
    /// Whether it reaches what is beneath the object, too.
    beneath: bool,
}

/// The head of a grant's template, or why it isn't one.
fn head(template: &Template) -> Result<Head, Misfit> {
    if template.effect() != Effect::Permit {
        return Err(Misfit::Effect);
    }
    // `None` is the place for the grant's own.
    if template.principal_constraint() != TemplatePrincipalConstraint::In(None) {
        return Err(Misfit::Principal);
    }
    let actions = template.action_constraint();
    if actions == ActionConstraint::Any {
        return Err(Misfit::Action);
    }
    let beneath = match template.resource_constraint() {
        TemplateResourceConstraint::Eq(None) => false,
        TemplateResourceConstraint::In(None) => true,
        _ => return Err(Misfit::Resource),
    };
    Ok(Head { actions, beneath })
}

/// Reads a grant's template.
fn grants(id: &PolicyId, text: &str, others: Size) -> Result<(Template, Head, Size), NoTemplate> {
    let made = read(id, Kind::Template, text, others, Size::HALF);
    match made.map_err(NoTemplate::Refused)? {
        (Made::Template(template), size) => {
            let head = head(&template).map_err(NoTemplate::Misfit)?;
            Ok((template, head, size))
        }
        // `read` gives what it is asked for.
        (Made::Policy(_), _) => Err(NoTemplate::Misfit(Misfit::Principal)),
    }
}

/// What the grants say to a question.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Said {
    /// The names of those that permit it, in no order.
    pub permit: Vec<String>,
    /// How many ended in an error. **Such a grant gives nothing, and takes
    /// nothing from the others:** whoever may pass on a grant could else close
    /// an object to somebody, by a condition that overflows.
    pub errors: usize,
}

/// Templates, and the grants that are linked to them.
///
/// It has the set that Cedar's authorizer works with, and not the one of its
/// public interface. That one copies a template's text, or a tree of it, for
/// each grant: 128 grants for the largest templates take over 20 MB there, and
/// less than one here.
#[derive(Debug, Default)]
pub struct Templates {
    set: ast::PolicySet,
    templates: HashSet<String>,
    links: HashSet<String>,
    /// All templates added up.
    all: Size,
}

impl Templates {
    /// None yet.
    pub fn new() -> Self {
        Self::default()
    }

    /// Reads a template and keeps it under the name `id`, which is the
    /// caller's own and short. If it is [`Refused::Full`], it fits after
    /// [`clear`](Self::clear).
    pub fn load(&mut self, id: &str, text: &str) -> Result<(), NoTemplate> {
        let taken = || NoTemplate::Refused(Refused::NameTaken);
        if self.templates.contains(id) || self.links.contains(id) {
            return Err(taken());
        }
        let (template, _, size) = grants(&PolicyId::new(id), text, self.all)?;
        let tree: &ast::Template = template.as_ref();
        let put = self.set.add_template(tree.clone());
        put.map_err(|_| taken())?;
        self.templates.insert(id.into());
        self.all = self.all.plus(size);
        Ok(())
    }

    /// Whether a template is there.
    pub fn contains(&self, id: &str) -> bool {
        self.templates.contains(id)
    }

    /// Links a grant, under a name of its own: this principal or group may do
    /// with this object what the template says.
    pub fn link(
        &mut self,
        template: &str,
        id: &str,
        grantee: EntityUid,
        object: EntityUid,
    ) -> Result<(), NoLink> {
        if self.links.len() >= LINKS {
            return Err(NoLink::Full);
        }
        if !self.templates.contains(template) {
            return Err(NoLink::NotThere);
        }
        if self.links.contains(id) || self.templates.contains(id) {
            return Err(NoLink::NameTaken);
        }
        let places = HashMap::from([
            (ast::SlotId::principal(), grantee.into()),
            (ast::SlotId::resource(), object.into()),
        ]);
        let name = ast::PolicyID::from_string;
        // The template has these two places, and the name is free.
        (self.set)
            .link(name(template), name(id), places)
            .map_err(|_| NoLink::NameTaken)?;
        self.links.insert(id.into());
        Ok(())
    }

    /// Takes every grant out. The templates stay.
    pub fn unlink_all(&mut self) {
        for id in self.links.drain() {
            // Each is there, since `link` put it there.
            let _ = self.set.unlink(&ast::PolicyID::from_string(id));
        }
    }

    /// Empties it.
    pub fn clear(&mut self) {
        *self = Self::default();
    }

    /// Asks Cedar what the linked grants say. A template without a grant says
    /// nothing. **The static policies are asked first:** no `forbid` is here.
    pub fn ask(&self, request: &Request, entities: &Entities) -> Said {
        let request: &ast::Request = request.as_ref();
        let answer = Authorizer::new().is_authorized(request.clone(), &self.set, entities.as_ref());
        let permit = match answer.decision {
            Decision::Allow => answer.diagnostics.reason,
            Decision::Deny => HashSet::new(),
        };
        Said {
            permit: permit.iter().map(ToString::to_string).collect(),
            errors: answer.diagnostics.errors.len(),
        }
    }

    /// Asks Cedar about one template: would a grant by it, of this principal or
    /// group and this object, permit the question? No grant is linked. None if
    /// the template isn't there.
    ///
    /// An error is that grant's own, as in [`Said::errors`]: it gives nothing.
    pub fn permits(
        &self,
        template: &str,
        grantee: EntityUid,
        object: EntityUid,
        asking: &Asking<'_>,
    ) -> Option<Result<bool, Failed>> {
        let name = ast::PolicyID::from_string(template);
        let of = self.set.get_template_arc(&name)?;
        let places = HashMap::from([
            (ast::SlotId::principal(), grantee.into()),
            (ast::SlotId::resource(), object.into()),
        ]);
        // The template has these two places.
        let grant = ast::Template::link(of, name, places).ok()?;
        Some(asking.holds(&grant))
    }

    /// What the templates take of [`Size::HALF`].
    pub fn sizes(&self) -> Size {
        self.all
    }

    /// How many grants are linked.
    pub fn links(&self) -> usize {
        self.links.len()
    }
}

/// **The first action in which a template's text and its record differ,** none
/// if they say the same. A grant is shown to people by its record, and gives
/// what the text says.
///
/// Their order doesn't matter. A name that the record has twice is a
/// difference. So is a group behind `==`, which gives nobody anything.
pub fn unlike(text: &str, record: &[&str]) -> Result<Option<String>, NoTemplate> {
    let (_, head, _) = grants(&PolicyId::new("template"), text, Size::default())?;
    let (actions, exact) = named(&head.actions);
    let of_the_text: BTreeSet<&str> = actions.iter().map(|a| a.id().unescaped()).collect();
    let mut of_the_record = BTreeSet::new();
    let twice = record.iter().find(|name| !of_the_record.insert(**name));
    let nothing = of_the_text.iter().find(|name| exact && is_group(name));
    let differs = of_the_text.symmetric_difference(&of_the_record).next();
    let first = differs.or(nothing).or(twice);
    Ok(first.map(start_of))
}

impl Schemas {
    /// **Whether `lower` gives no more than `upper`,** so that whoever holds a
    /// grant by the upper template may pass on one by the lower. All of this
    /// has to hold:
    ///
    /// 1. Its head reaches no further: `resource in ?resource` only beneath
    ///    the same. Else access to one directory would open all below it.
    /// 2. It has every condition of the upper one, and maybe more. They are
    ///    the parts that Cedar joins with "and", compared by their form.
    /// 3. Each of its actions is one that the upper names, or one in a group
    ///    that the upper names. **A list of methods never covers a group,**
    ///    since a later minor may add a method to it.
    ///
    /// It says no to some that would be safe, and that is all it gets wrong.
    pub fn narrows(&self, lower: &str, upper: &str) -> Result<bool, NoTemplate> {
        let id = PolicyId::new("template");
        let (lower, low, _) = grants(&id, lower, Size::default())?;
        let (upper, up, _) = grants(&id, upper, Size::default())?;
        if low.beneath && !up.beneath {
            return Ok(false);
        }
        let (low, exact) = named(&low.actions);
        if !low.iter().all(|a| self.covers(&up.actions, a, exact)) {
            return Ok(false);
        }
        let has = conditions(&lower);
        Ok(conditions(&upper)
            .iter()
            .all(|wanted| has.iter().any(|one| one.eq_shape(wanted))))
    }

    /// Whether a head's actions hold for everything that `action` in another
    /// head holds for: for itself alone, if `exact`, and else also for what is
    /// in it.
    fn covers(&self, head: &ActionConstraint, action: &EntityUid, exact: bool) -> bool {
        let name = action.id().unescaped();
        // Nothing is in a method: no schema with that is taken.
        let is_group = is_group(name);
        match head {
            ActionConstraint::Any => true,
            // A group behind `==` is the group itself, which nobody asks for,
            // and none of its methods.
            ActionConstraint::Eq(one) => one == action && (exact || !is_group),
            ActionConstraint::In(list) => {
                list.contains(action)
                    || !is_group
                        && self.action(name).is_some_and(|known| {
                            let mut groups = known.scopes.iter().filter_map(|s| self.action(s));
                            known.uid == *action && groups.any(|group| list.contains(&group.uid))
                        })
            }
        }
    }
}

/// The actions that a head names, and whether it holds for them alone.
fn named(actions: &ActionConstraint) -> (&[EntityUid], bool) {
    match actions {
        ActionConstraint::Any => (&[], false),
        ActionConstraint::Eq(one) => (std::slice::from_ref(one), true),
        ActionConstraint::In(list) => (list, false),
    }
}

/// The parts of a template's conditions that all have to hold. Cedar joins
/// every `when` and `unless` with "and".
fn conditions(template: &Template) -> Vec<&ast::Expr> {
    let tree: &ast::Template = template.as_ref();
    let mut open: Vec<_> = tree.non_scope_constraints().into_iter().collect();
    let mut parts = Vec::new();
    while let Some(e) = open.pop() {
        match e.expr_kind() {
            ast::ExprKind::And { left, right } => open.extend([&**right, &**left]),
            _ => parts.push(e),
        }
    }
    parts
}
