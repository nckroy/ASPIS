// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The forms of policies that the policy service refuses, though Cedar takes
//! them (ADR 0092, proposed, rules 8 and 11). What each means for a change is
//! the service's to say. Here is only what a text is.
//!
//! - [`is_open`]: a `permit` for the whole realm (refusal 3);
//! - [`Schemas::could_stop_administrators`]: a policy that could reach an
//!   administrator's call to the policy service (6);
//! - [`Schemas::misuse`]: a test that a decision point can't make (10), and a
//!   name that an enum or flags don't have (11).
//!
//! The refusal 2 is in [`templates`](crate::templates).
//!
//! One form is taken, and said: [`Schemas::forgets_the_revoked`] finds a rule
//! about an owner that changes on the day that the owner is removed (ADR 0085,
//! rule 13).
//!
//! **How `misuse` works.** What an attribute is depends on the type of the
//! object that is asked about. So the condition is gone through once for each
//! type that the policy can be about, as Cedar's evaluator would: a part that
//! is never reached for a type isn't looked at for it. `resource is
//! org::example::box && resource.color == "red"` says nothing of a shelf's
//! color. What it finds are values of the kinds in [`Seen`], and each place
//! that uses one says which kinds it takes.
//!
//! **Every kind of expression is named here.** One that a later Cedar adds
//! doesn't compile, and one that ASPIS never writes is refused.
//!
//! These take a text that strict validation took ([`Schemas::validate`]).
//! With another one they may refuse for an odd reason, and nothing worse.

use std::cell::RefCell;
use std::collections::BTreeSet;
use std::fmt;

use cedar_policy_core::ast::{
    self, ActionConstraint, BinaryOp, Effect, Expr, ExprKind, Literal,
    PrincipalOrResourceConstraint as Constraint, UnaryOp, Var,
};

use crate::{
    DEPTH, Kind, Refused, Schemas, Size, form, read,
    schema::{Attribute, GROUP, PRINCIPAL, REVOKED, Type, Values, dotted},
    start_of,
};

/// What finds an object. It is in no group yet, and a grant never has it.
const DISCOVER: &str = "aspis.catalog/1/discover";
/// How the policy service's methods and groups begin, of every major.
const POLICY_ACTIONS: &str = "aspis.policy/";
/// The policy service's type.
const POLICY: &str = "aspis.policy";
/// The one attribute of a principal.
const KIND: &str = "kind";
/// How deep an expression may be here: Cedar's own count is at most
/// [`DEPTH`], and it doesn't count each level of the tree.
const LEVELS: usize = 8 * DEPTH;

/// What is wrong with how a policy uses the schema.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Misuse {
    /// It is over a limit, or Cedar can't read it.
    Refused(Refused),
    /// It asks what an entity is in, or whether it has something, and a
    /// decision point knows nothing of that entity: another manager's object,
    /// or one that the policy names itself. The answer would always be no, so
    /// a `forbid` would never hold. The start of what names the entity.
    UnknownAbove(String),
    /// The attribute has no value or flag of this name.
    NoSuchValue {
        /// The attribute.
        attribute: String,
        /// The start of the name.
        name: String,
    },
    /// The attribute is an enum or flags, and is used in another way than
    /// `==` or `!=` with a literal, a literal list's `contains` of it, or its
    /// `contains` of a literal.
    ValueForm(String),
    /// The start of an expression of a kind that ASPIS doesn't have.
    UnknownForm(String),
}

impl fmt::Display for Misuse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Refused(why) => write!(f, "{why}"),
            Self::UnknownAbove(what) => write!(
                f,
                "a decision point knows nothing of `{what}` but its ID, so `in` and `has` would \
                 always be false"
            ),
            Self::NoSuchValue { attribute, name } => {
                write!(f, "`{attribute}` has no value or flag `{name}`")
            }
            Self::ValueForm(attribute) => write!(
                f,
                "compare `{attribute}` with `==` or `!=` and a literal, or with `contains` and \
                 literals: anything else can't be checked"
            ),
            Self::UnknownForm(what) => write!(f, "ASPIS has no use for `{what}`"),
        }
    }
}

impl std::error::Error for Misuse {}

/// Whether a static policy permits something for the whole realm: its head
/// names neither who nor what. A type names nobody.
pub fn is_open(text: &str) -> Result<bool, Refused> {
    let (made, _) = one(Kind::Policy, text)?;
    let policy = form(&made);
    let open = |of: &Constraint| matches!(of, Constraint::Any | Constraint::Is(_));
    Ok(policy.effect() == Effect::Permit
        && open(policy.principal_constraint().as_inner())
        && open(policy.resource_constraint().as_inner()))
}

fn one(kind: Kind, text: &str) -> Result<(crate::Made, Size), Refused> {
    let id = cedar_policy::PolicyId::new("policy");
    read(&id, kind, text, Size::default(), Size::WHOLE)
}

impl Schemas {
    /// The condition behind which a policy leaves the administrators their way
    /// to the policy service. It goes right behind the policy's head, before
    /// every other condition. `administrators` is their group's ID.
    ///
    /// None if no fragment declares groups, which none of a realm's lacks.
    pub fn way_through(&self, administrators: &str) -> Option<String> {
        let group = self.entity(GROUP, administrators)?;
        Some(format!(
            "unless {{ principal in {group} && resource is aspis::policy }}"
        ))
    }

    /// **Whether a static policy could keep an administrator from the policy
    /// service,** by what it is and not by trying it.
    ///
    /// An administrator's call there needs `discover` and the service's own
    /// methods, all in one batch. The policy can touch it if its head leaves
    /// the action open or names one of these, and leaves the object open or
    /// names the service. Such a one is harmless in two cases alone:
    ///
    /// - it is a `permit` without conditions, which stops nobody;
    /// - its first condition is [`way_through`](Self::way_through). Cedar joins
    ///   the conditions with "and" in their order, and stops at the first that
    ///   is false. So for an administrator there nothing behind it holds, nor
    ///   ends in an error.
    ///
    /// Whom the head names doesn't matter: whoever it is may become an
    /// administrator.
    pub fn could_stop_administrators(
        &self,
        text: &str,
        administrators: &str,
    ) -> Result<bool, Refused> {
        let (made, _) = one(Kind::Policy, text)?;
        let policy = form(&made);
        if !self.touches_policy_actions(policy.action_constraint())
            || !self.touches_the_service(policy.resource_constraint().as_inner())
        {
            return Ok(false);
        }
        let Some(mut first) = policy.non_scope_constraints() else {
            return Ok(policy.effect() != Effect::Permit);
        };
        // At most as often as the expression is deep.
        while let ExprKind::And { left, .. } = first.expr_kind() {
            first = left;
        }
        let Some(way) = self.way_through(administrators) else {
            return Ok(true);
        };
        let wanted = format!("forbid (principal, action, resource) {way};");
        let (wanted, _) = one(Kind::Policy, &wanted)?;
        let wanted = form(&wanted).non_scope_constraints();
        Ok(!wanted.is_some_and(|wanted| first.eq_shape(wanted)))
    }

    /// Whether a head's actions hold for something that an administrator's
    /// call to the policy service needs.
    fn touches_policy_actions(&self, head: &ActionConstraint) -> bool {
        let needed = |name: &str| name == DISCOVER || name.starts_with(POLICY_ACTIONS);
        self.covered(head).any(needed)
            // A name that no fragment has, and a group without a method yet.
            || listed(head).is_none_or(|all| all.iter().any(|a| needed(a.eid().as_ref())))
    }

    /// Whether a head's object can be the policy service.
    fn touches_the_service(&self, head: &Constraint) -> bool {
        let Some(service) = self.object_type(POLICY) else {
            // Nobody can say. Every realm's schema has it.
            return true;
        };
        let is_it = |of: &ast::EntityType| dotted(of) == POLICY;
        match head {
            Constraint::Any => true,
            Constraint::Is(of) | Constraint::IsIn(of, _) => is_it(of),
            Constraint::Eq(at) => entity(at).is_none_or(|at| is_it(at.entity_type())),
            // It has no parents, so it is in itself alone.
            Constraint::In(at) => entity(at).is_none_or(|at| {
                let mut above = self.schema.ancestors(&service.name).into_iter().flatten();
                is_it(at.entity_type()) || above.any(|of| of.as_ref() == at.entity_type())
            }),
        }
    }

    /// The methods that a head's actions hold for, by name.
    fn covered<'s>(&'s self, head: &'s ActionConstraint) -> impl Iterator<Item = &'s str> {
        let names = |uid: &ast::EntityUID, name: &str| {
            uid.is_action() && uid.eid().as_ref() as &str == name
        };
        self.actions()
            .filter(move |(name, action)| match head {
                ActionConstraint::Any => true,
                ActionConstraint::Eq(one) => names(one, name),
                ActionConstraint::In(all) => {
                    let mut scopes = action.scopes.iter();
                    scopes.any(|scope| all.iter().any(|one| names(one, scope)))
                }
            })
            .map(|(name, _)| name)
    }

    /// What of a policy or a template a decision point couldn't judge as it is
    /// meant, though strict validation takes it. **It has to be asked again
    /// when the schema changes,** of every text.
    pub fn misuse(&self, kind: Kind, text: &str) -> Result<(), Misuse> {
        self.forgets_the_revoked(kind, text).map(drop)
    }

    /// **Of whom a policy or a template asks something that changes once they
    /// are revoked,** without asking for that: the attributes that name them,
    /// each with the whole way to it, as `owner` or `part.maker`.
    ///
    /// A principal that an attribute names, such as an object's owner, is in no
    /// group once it was revoked, and its kind is [`REVOKED`]. So a rule about
    /// its groups or its kind stops holding then, and one with `unless` begins
    /// to. Whoever writes one is told, unless it compares that kind with
    /// [`REVOKED`] somewhere. The subject and `context.node` don't count, since
    /// a revoked one of those is denied in any case.
    ///
    /// It is found on the way of [`misuse`](Self::misuse), and with what is
    /// wrong there nothing is said of this.
    pub fn forgets_the_revoked(&self, kind: Kind, text: &str) -> Result<BTreeSet<String>, Misuse> {
        let mut forgotten = BTreeSet::new();
        let (made, _) = one(kind, text).map_err(Misuse::Refused)?;
        let policy = form(&made);
        let Some(condition) = policy.non_scope_constraints() else {
            return Ok(forgotten);
        };
        // Also where no object's type leads to. It keeps a list.
        for e in condition.subexpressions() {
            is_known(e)?;
        }
        let methods: BTreeSet<&str> = self.covered(policy.action_constraint()).collect();
        let only = match policy.resource_constraint().as_inner() {
            Constraint::Any | Constraint::In(_) => None,
            Constraint::Is(of) | Constraint::IsIn(of, _) => Some(dotted(of)),
            Constraint::Eq(at) => entity(at).map(|at| dotted(at.entity_type())),
        };
        for (name, of) in self.object_types() {
            let is_asked = of.actions.iter().any(|a| methods.contains(&**a));
            if is_asked && only.as_deref().is_none_or(|only| only == name) {
                let walk = Walk {
                    schemas: self,
                    object: name,
                    asked: RefCell::default(),
                };
                walk.used(&walk.see(condition, LEVELS)?)?;
                let Asked { of, revoked } = walk.asked.into_inner();
                forgotten.extend(of.difference(&revoked).map(ToString::to_string));
            }
        }
        Ok(forgotten)
    }
}

/// The actions that a head lists, or none if it leaves them open.
fn listed(head: &ActionConstraint) -> Option<&[std::sync::Arc<ast::EntityUID>]> {
    match head {
        ActionConstraint::Any => None,
        ActionConstraint::Eq(one) => Some(std::slice::from_ref(one)),
        ActionConstraint::In(all) => Some(all),
    }
}

/// The entity that a head names. None for a template's place.
fn entity(at: &ast::EntityReference) -> Option<&ast::EntityUID> {
    match at {
        ast::EntityReference::EUID(uid) => Some(uid),
        ast::EntityReference::Slot(_) => None,
    }
}

/// Refuses the kinds of expressions that no policy of ASPIS's has.
fn is_known(e: &Expr) -> Result<(), Misuse> {
    let known = match e.expr_kind() {
        // Only a head has a template's places, and a half-known value is for
        // partial evaluation, which ASPIS doesn't use.
        ExprKind::Slot(_) | ExprKind::Unknown(_) => false,
        // No fragment has tags (`schema::Odd::Entities`).
        ExprKind::BinaryApp { op, .. } => match op {
            BinaryOp::GetTag | BinaryOp::HasTag => false,
            BinaryOp::Eq
            | BinaryOp::Less
            | BinaryOp::LessEq
            | BinaryOp::Add
            | BinaryOp::Sub
            | BinaryOp::Mul
            | BinaryOp::In
            | BinaryOp::Contains
            | BinaryOp::ContainsAll
            | BinaryOp::ContainsAny => true,
        },
        ExprKind::Lit(_)
        | ExprKind::Var(_)
        | ExprKind::If { .. }
        | ExprKind::And { .. }
        | ExprKind::Or { .. }
        | ExprKind::UnaryApp { .. }
        | ExprKind::ExtensionFunctionApp { .. }
        | ExprKind::GetAttr { .. }
        | ExprKind::HasAttr { .. }
        | ExprKind::ExtHasAttr { .. }
        | ExprKind::Like { .. }
        | ExprKind::Is { .. }
        | ExprKind::Set(_)
        | ExprKind::Record(_) => true,
    };
    match known {
        true => Ok(()),
        false => Err(Misuse::UnknownForm(start_of(e))),
    }
}

/// What an expression gives, as far as it matters here.
#[derive(Clone, Debug)]
enum Seen<'e> {
    /// Nothing that matters: a number, a string from somewhere, a list.
    Plain,
    /// This, whatever is asked, unless it ends in an error.
    Always(bool),
    /// A string that the policy writes.
    Literal(&'e str),
    /// A list of nothing but such strings.
    Literals(Vec<&'e str>),
    /// An entity of this type.
    Entity {
        kind: String,
        /// Whether a decision point knows what it is in, and has. It loads
        /// who asks, the object, and every principal and group that these two
        /// name (ADR 0085, rule 13). It never reads a policy to see what that
        /// names.
        known: bool,
        /// The way to it. Nothing for the object that is asked about.
        way: String,
        /// Whether an attribute names it, and it is a principal. Then it may
        /// have been revoked.
        may_be_revoked: bool,
    },
    /// The kind of a principal that an attribute names, with the way to that
    /// attribute.
    KindOf(String),
    /// An attribute that holds names of values, or a struct, with the way to
    /// it. **The way is the whole of it, as `part.owner`:** two attributes may
    /// have the same last name, and are about different people.
    Declared {
        name: &'e str,
        kind: &'e Type,
        way: String,
    },
    /// An object that the policy writes.
    Made(Vec<(&'e str, Seen<'e>)>),
    /// One or the other, by `if`.
    Either(Box<Seen<'e>>, Box<Seen<'e>>),
    /// Nothing ever comes back: it ends in an error.
    Never,
}

impl Seen<'_> {
    /// Whether it can't be an entity of which a decision point knows only the
    /// ID.
    fn is_loaded(&self) -> bool {
        match self {
            Self::Entity { known, .. } => *known,
            Self::Either(one, other) => one.is_loaded() && other.is_loaded(),
            Self::Plain
            | Self::Always(_)
            | Self::Literal(_)
            | Self::Literals(_)
            | Self::KindOf(_)
            | Self::Declared { .. }
            | Self::Made(_)
            | Self::Never => true,
        }
    }

    /// The ways to the attributes that name a principal of which this is one,
    /// or its kind.
    fn whose(&self) -> Vec<&str> {
        match self {
            Self::Entity {
                way,
                may_be_revoked: true,
                ..
            }
            | Self::KindOf(way) => vec![way],
            Self::Either(one, other) => [one.whose(), other.whose()].concat(),
            _ => Vec::new(),
        }
    }

    /// Whether this is the word for a revoked one, or a list with it.
    fn is_revoked(&self) -> bool {
        match self {
            Self::Literal(word) => *word == REVOKED,
            Self::Literals(words) => words.contains(&REVOKED),
            _ => false,
        }
    }
}

/// What a condition asks of the principals that attributes name, by the ways
/// to the attributes.
#[derive(Default)]
struct Asked {
    /// Whose groups or kind it asks for.
    of: BTreeSet<String>,
    /// Of whom it asks whether they were revoked.
    revoked: BTreeSet<String>,
}

/// The way through one condition, for objects of one type.
struct Walk<'s> {
    schemas: &'s Schemas,
    object: &'s str,
    asked: RefCell<Asked>,
}

impl<'s> Walk<'s> {
    /// What `e` gives. Everything in it that is evaluated is looked at, and
    /// used as it may be. `left` levels are left, of which no text that Cedar
    /// read runs out.
    fn see<'e>(&self, e: &'e Expr, left: usize) -> Result<Seen<'e>, Misuse>
    where
        's: 'e,
    {
        let Some(left) = left.checked_sub(1) else {
            return Err(Misuse::UnknownForm(start_of(e)));
        };
        let see = |e: &'e Expr| self.see(e, left);
        Ok(match e.expr_kind() {
            ExprKind::Slot(_) | ExprKind::Unknown(_) => {
                return Err(Misuse::UnknownForm(start_of(e)));
            }
            ExprKind::Lit(Literal::Bool(b)) => Seen::Always(*b),
            ExprKind::Lit(Literal::Long(_)) => Seen::Plain,
            ExprKind::Lit(Literal::String(s)) => Seen::Literal(s),
            // `@` begins the ways that aren't the object's, since it begins no
            // attribute's name (ADR 0085, rule 6).
            ExprKind::Lit(Literal::EntityUID(uid)) => Seen::Entity {
                kind: dotted(uid.entity_type()),
                known: false,
                way: format!("@{}", dotted(uid.entity_type())),
                may_be_revoked: false,
            },
            ExprKind::Var(Var::Principal) => known(PRINCIPAL, "@principal"),
            ExprKind::Var(Var::Resource) => known(self.object, ""),
            // With all of its groups, by the schema.
            ExprKind::Var(Var::Action) => known("aspis.Action", "@action"),
            ExprKind::Var(Var::Context) => Seen::Declared {
                name: "context",
                kind: &self.schemas.context,
                way: "@context".into(),
            },
            ExprKind::If {
                test_expr,
                then_expr,
                else_expr,
            } => {
                let test = see(test_expr)?;
                self.used(&test)?;
                match test {
                    Seen::Always(true) => see(then_expr)?,
                    Seen::Always(false) => see(else_expr)?,
                    _ => match (see(then_expr)?, see(else_expr)?) {
                        (Seen::Never, one) | (one, Seen::Never) => one,
                        (one, other) => Seen::Either(one.into(), other.into()),
                    },
                }
            }
            ExprKind::And { left, right } => self.both(see(left)?, false, || see(right))?,
            ExprKind::Or { left, right } => self.both(see(left)?, true, || see(right))?,
            ExprKind::UnaryApp { op, arg } => {
                let arg = see(arg)?;
                self.used(&arg)?;
                match (op, arg) {
                    (UnaryOp::Not, Seen::Always(b)) => Seen::Always(!b),
                    (UnaryOp::Not | UnaryOp::Neg | UnaryOp::IsEmpty, _) => Seen::Plain,
                }
            }
            ExprKind::BinaryApp { op, arg1, arg2 } => {
                let (one, other) = (see(arg1)?, see(arg2)?);
                match op {
                    BinaryOp::Eq => self.equal(&one, &other)?,
                    BinaryOp::Contains => self.contains(&one, &other)?,
                    BinaryOp::In => {
                        is_known_entity(&one, arg1)?;
                        self.asks_of(&one);
                        self.used(&other)?;
                    }
                    BinaryOp::Less
                    | BinaryOp::LessEq
                    | BinaryOp::Add
                    | BinaryOp::Sub
                    | BinaryOp::Mul
                    | BinaryOp::ContainsAll
                    | BinaryOp::ContainsAny => {
                        self.used(&one)?;
                        self.used(&other)?;
                    }
                    BinaryOp::GetTag | BinaryOp::HasTag => {
                        return Err(Misuse::UnknownForm(start_of(e)));
                    }
                }
                Seen::Plain
            }
            ExprKind::ExtensionFunctionApp { args, .. } => {
                for arg in args.iter() {
                    self.used(&see(arg)?)?;
                }
                Seen::Plain
            }
            ExprKind::GetAttr { expr, attr } => {
                let got = self.get(see(expr)?, attr);
                let got = got.ok_or_else(|| Misuse::UnknownForm(start_of(e)))?;
                if attr == KIND {
                    self.asks_of(&got);
                }
                got
            }
            ExprKind::HasAttr { expr, attr } => self.has(see(expr)?, [&**attr], expr)?,
            ExprKind::ExtHasAttr { expr, attrs } => {
                self.has(see(expr)?, attrs.iter().map(|a| &**a), expr)?
            }
            ExprKind::Like { expr, .. } => {
                self.used(&see(expr)?)?;
                Seen::Plain
            }
            ExprKind::Is { expr, entity_type } => match see(expr)? {
                Seen::Entity { kind, .. } => Seen::Always(kind == dotted(entity_type)),
                Seen::Never => Seen::Never,
                other => {
                    self.used(&other)?;
                    Seen::Plain
                }
            },
            ExprKind::Set(items) => {
                let mut literals = Vec::new();
                for item in items.iter() {
                    match see(item)? {
                        Seen::Literal(name) => literals.push(name),
                        other => self.used(&other)?,
                    }
                }
                match literals.len() == items.len() {
                    true => Seen::Literals(literals),
                    false => Seen::Plain,
                }
            }
            ExprKind::Record(fields) => {
                let fields = fields.iter().map(|(name, e)| Ok((&**name, see(e)?)));
                Seen::Made(fields.collect::<Result<_, Misuse>>()?)
            }
        })
    }

    /// "and", or "or" with `ends` true: what ends it at the first operand.
    fn both<'e>(
        &self,
        left: Seen<'e>,
        ends: bool,
        right: impl FnOnce() -> Result<Seen<'e>, Misuse>,
    ) -> Result<Seen<'e>, Misuse> {
        self.used(&left)?;
        if matches!(left, Seen::Always(b) if b == ends) || matches!(left, Seen::Never) {
            return Ok(left);
        }
        let right = right()?;
        self.used(&right)?;
        Ok(match (left, right) {
            (_, Seen::Always(b)) if b == ends => Seen::Always(ends),
            (Seen::Always(_), Seen::Always(b)) => Seen::Always(b),
            _ => Seen::Plain,
        })
    }

    /// What an attribute or a field holds. None if `of` has none at all, which
    /// strict validation refuses.
    fn get<'e>(&self, of: Seen<'e>, attr: &str) -> Option<Seen<'e>>
    where
        's: 'e,
    {
        let of_a_type = |found: Option<(&'e String, &'e Attribute)>, way: &str| match found {
            Some((name, attribute)) => declared(name, &attribute.kind, way),
            // For an object of another type than the policy means.
            None => Seen::Never,
        };
        // The node that a question comes from is in the context alone.
        let is_context = matches!(&of, Seen::Declared { kind, .. } if std::ptr::eq(*kind, &self.schemas.context));
        match of {
            // A principal has this one attribute.
            Seen::Entity {
                way,
                may_be_revoked: true,
                ..
            } if attr == KIND => Some(Seen::KindOf(way)),
            Seen::Entity { kind, way, .. } => {
                let of = self.schemas.object_type(&kind);
                let found = of.and_then(|of| of.attributes.get_key_value(attr));
                Some(of_a_type(found, &way))
            }
            Seen::Declared {
                kind: Type::Record(fields),
                way,
                ..
            } => {
                let mut got = of_a_type(fields.get_key_value(attr), &way);
                if let Seen::Entity { may_be_revoked, .. } = &mut got {
                    *may_be_revoked &= !is_context;
                }
                Some(got)
            }
            Seen::Made(fields) => {
                let field = fields.into_iter().find(|(name, _)| *name == attr);
                Some(field.map_or(Seen::Never, |(_, seen)| seen))
            }
            Seen::Either(one, other) => {
                Some(match (self.get(*one, attr)?, self.get(*other, attr)?) {
                    (Seen::Never, one) | (one, Seen::Never) => one,
                    (one, other) => Seen::Either(one.into(), other.into()),
                })
            }
            Seen::Never => Some(Seen::Never),
            Seen::Plain
            | Seen::Always(_)
            | Seen::Literal(_)
            | Seen::Literals(_)
            | Seen::KindOf(_)
            | Seen::Declared { .. } => None,
        }
    }

    /// Whether something has an attribute, and that one the next, and so on.
    fn has<'e>(
        &self,
        of: Seen<'e>,
        attrs: impl IntoIterator<Item = &'e str>,
        written: &Expr,
    ) -> Result<Seen<'e>, Misuse>
    where
        's: 'e,
    {
        let mut at = of;
        for attr in attrs {
            // For an entity that isn't loaded the answer is always no.
            if !at.is_loaded() {
                return Err(Misuse::UnknownAbove(start_of(written)));
            }
            at = match self.get(at, attr) {
                Some(Seen::Never) => return Ok(Seen::Always(false)),
                Some(at) => at,
                None => return Err(Misuse::UnknownForm(start_of(written))),
            };
        }
        Ok(Seen::Plain)
    }

    /// Whether a value may be used in any way: it has no names of values in
    /// it.
    fn used(&self, seen: &Seen<'_>) -> Result<(), Misuse> {
        match seen {
            Seen::Declared { name, kind, .. } => match with_names(name, kind) {
                Some(name) => Err(Misuse::ValueForm(name.into())),
                None => Ok(()),
            },
            Seen::Made(fields) => fields.iter().try_for_each(|(_, of)| self.used(of)),
            Seen::Either(one, other) => self.used(one).and_then(|()| self.used(other)),
            Seen::Plain
            | Seen::Always(_)
            | Seen::Literal(_)
            | Seen::Literals(_)
            | Seen::KindOf(_)
            | Seen::Entity { .. }
            | Seen::Never => Ok(()),
        }
    }

    /// The condition asks for the groups or the kind of whoever this is.
    fn asks_of(&self, seen: &Seen<'_>) {
        let whose = seen.whose().into_iter().map(String::from);
        self.asked.borrow_mut().of.extend(whose);
    }

    /// The condition asks whether the kind on one side is that of a revoked one.
    fn compares(&self, word: &Seen<'_>, kind: &Seen<'_>) {
        if word.is_revoked() {
            let whose = kind.whose().into_iter().map(String::from);
            self.asked.borrow_mut().revoked.extend(whose);
        }
    }

    fn equal(&self, one: &Seen<'_>, other: &Seen<'_>) -> Result<(), Misuse> {
        self.compares(one, other);
        self.compares(other, one);
        match (one, other) {
            (
                Seen::Declared {
                    name,
                    kind: Type::Enum(values),
                    ..
                },
                Seen::Literal(literal),
            )
            | (
                Seen::Literal(literal),
                Seen::Declared {
                    name,
                    kind: Type::Enum(values),
                    ..
                },
            ) => has_value(name, values, literal),
            _ => self.used(one).and_then(|()| self.used(other)),
        }
    }

    fn contains(&self, list: &Seen<'_>, one: &Seen<'_>) -> Result<(), Misuse> {
        self.compares(list, one);
        match (list, one) {
            (
                Seen::Literals(literals),
                Seen::Declared {
                    name,
                    kind: Type::Enum(values),
                    ..
                },
            ) => literals
                .iter()
                .try_for_each(|literal| has_value(name, values, literal)),
            (
                Seen::Declared {
                    name,
                    kind: Type::Flags(values),
                    ..
                },
                Seen::Literal(literal),
            ) => has_value(name, values, literal),
            (
                Seen::Declared {
                    name,
                    kind: Type::Set(element),
                    ..
                },
                Seen::Literal(literal),
            ) if matches!(**element, Type::Enum(_)) => match &**element {
                Type::Enum(values) => has_value(name, values, literal),
                _ => Ok(()),
            },
            _ => self.used(list).and_then(|()| self.used(one)),
        }
    }
}

fn known(kind: &str, way: &str) -> Seen<'static> {
    Seen::Entity {
        kind: kind.into(),
        known: true,
        way: way.into(),
        may_be_revoked: false,
    }
}

/// What an attribute gives that something has to which `to` is the way.
fn declared<'e>(name: &'e str, kind: &'e Type, to: &str) -> Seen<'e> {
    let way = match to {
        "" => name.into(),
        to => format!("{to}.{name}"),
    };
    match kind {
        Type::Entity(of) => Seen::Entity {
            kind: of.to_string(),
            known: matches!(&**of, PRINCIPAL | GROUP),
            way,
            may_be_revoked: &**of == PRINCIPAL,
        },
        Type::Record(_) => Seen::Declared { name, kind, way },
        _ if with_names(name, kind).is_some() => Seen::Declared { name, kind, way },
        _ => Seen::Plain,
    }
}

/// The name of the first attribute in a type that holds names of values. A
/// fragment's levels bound how deep this goes.
fn with_names<'e>(name: &'e str, kind: &'e Type) -> Option<&'e str> {
    match kind {
        Type::Enum(_) | Type::Flags(_) => Some(name),
        Type::Set(element) => with_names(name, element),
        Type::Record(fields) => {
            let mut fields = fields.iter();
            fields.find_map(|(name, field)| with_names(name, &field.kind))
        }
        Type::Bool | Type::Long | Type::String | Type::Entity(_) => None,
    }
}

/// Whether a value or a flag has this name. **`"@7"` isn't one,** though a
/// request can hold it: it becomes the name as soon as a fragment has one, and
/// then the policy would never match again.
fn has_value(attribute: &str, values: &Values, name: &str) -> Result<(), Misuse> {
    match values.values().any(|value| value == name) {
        true => Ok(()),
        false => Err(Misuse::NoSuchValue {
            attribute: attribute.into(),
            name: start_of(name),
        }),
    }
}

/// Whether everything that this can be is an entity that a decision point
/// loads.
fn is_known_entity(seen: &Seen<'_>, written: &Expr) -> Result<(), Misuse> {
    match seen {
        Seen::Entity { known: true, .. } | Seen::Never => Ok(()),
        Seen::Either(one, other) => {
            is_known_entity(one, written).and_then(|()| is_known_entity(other, written))
        }
        _ => Err(Misuse::UnknownAbove(start_of(written))),
    }
}
