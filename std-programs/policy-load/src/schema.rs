// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The realm's schema: every interface's fragment (ADR 0085, rule 1), joined.
//!
//! | Limit | For one fragment | For all together |
//! |---|---|---|
//! | Octets | [`TEXT`](crate::TEXT) | [`ALL_FRAGMENTS`] |
//! | Words, signs and strings, by [`scan`] | [`FRAGMENT_WORDS`] | [`ALL_FRAGMENT_WORDS`] |
//! | Brackets inside one another | [`FRAGMENT_LEVELS`] | |
//! | Number | | [`FRAGMENTS`] |
//! | What each type and action is in, at every level | | [`MEMBERSHIPS`] |
//! | Checks of one template | | [`CHECKS`] |
//!
//! All but the last two are checked before Cedar gets a text, and these before
//! it joins them.
//!
//! **Why checks are counted.** Cedar's validator goes over a policy once for
//! each action and each type that it applies to, and over a template once more
//! for each type that the grant's object could be of. So one that names no
//! action takes as long as there are many of these.
//!
//! **What is in a string is odd, or it is a name.** A fragment is written by
//! the IDL compiler, whose strings hold names and numbers. One with a bracket,
//! a backslash, two slashes or the end of a line in it is refused. So this and
//! Cedar's parser can't disagree about where a string ends, and nobody can
//! hide a bracket from the count.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt;
use std::sync::Arc;

use cedar_policy::{EntityId, EntityTypeName, EntityUid, Schema, SchemaFragment};
use cedar_policy_core::{
    ast,
    validator::{
        ValidationMode, Validator as CoreValidator,
        typecheck::{PolicyCheck, Typechecker},
    },
};
use serde_json::Value;

use crate::{Kind, Refused, Size, TEXT, form, read, start_of};

/// Fragments in one realm.
pub const FRAGMENTS: usize = 256;
/// Octets of all of them.
pub const ALL_FRAGMENTS: usize = 196_608;
/// Words, signs and strings of one. Cedar's JSON form of a fragment takes the
/// most memory, and there is one at a time.
pub const FRAGMENT_WORDS: usize = 4_000;
/// Words, signs and strings of all of them.
pub const ALL_FRAGMENT_WORDS: usize = 8_000;
/// Brackets inside one another. The IDL compiler writes at most 11: a
/// namespace, a type's attributes, 8 levels in one of them (ADR 0085, rule 3),
/// and an annotation there.
pub const FRAGMENT_LEVELS: usize = 11;
/// The types that each type may be in at every level, and the groups that each
/// action is in, added up. Cedar keeps every one, and finds them with a
/// function that calls itself, at most as often as the longest way up. With
/// this limit that is 128 times.
pub const MEMBERSHIPS: usize = 8_192;
/// How often Cedar goes over a template that says nothing of its actions: for
/// each action, each type of a principal and of an object that it applies to,
/// and each type that either may be in.
pub const CHECKS: usize = 4_096;
/// Octets of an attribute's name, of a type's and of an action's: what the IDL
/// compiler takes at most (ADR 0063, rule 1).
pub const ATTRIBUTE_NAME: usize = 63;
/// The same for a type's.
pub const TYPE_NAME: usize = 255;
/// The same for an action's.
pub const ACTION_NAME: usize = 326;
/// Parts of the type `aspis::Context`, which Cedar copies for each action.
pub const CONTEXT_PARTS: usize = 64;

/// What limits take of a fragment's text.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Scan {
    /// Words, signs and strings: what Cedar's parser gets.
    pub words: usize,
    /// Brackets inside one another.
    pub levels: usize,
}

/// Which limit for all fragments together would be passed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AllOf {
    /// [`FRAGMENTS`].
    Fragments,
    /// [`ALL_FRAGMENTS`].
    Octets,
    /// [`ALL_FRAGMENT_WORDS`].
    Words,
    /// [`MEMBERSHIPS`].
    Memberships,
    /// [`CHECKS`].
    Checks,
}

/// What is wrong with one fragment.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Fault {
    /// More than [`TEXT`](crate::TEXT) octets.
    TooLong(usize),
    /// More than [`FRAGMENT_WORDS`] words, signs and strings.
    TooManyWords(usize),
    /// Brackets inside one another more than [`FRAGMENT_LEVELS`] deep.
    TooDeep,
    /// A bracket that nothing opened, or that closes one of another sort.
    Bracket,
    /// A string with something in it that no name has, or without an end.
    OddString,
    /// Cedar can't read it: the start of what it says.
    Unreadable(String),
    /// A declaration of a form that the IDL compiler doesn't write (ADR 0085,
    /// rules 1 and 3): the start of its name, and what is wrong.
    Form(String, Odd),
}

/// What of a declaration the IDL compiler doesn't write.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Odd {
    /// A type of its own that isn't `aspis::Context`.
    CommonType,
    /// `aspis::Context` has more than [`CONTEXT_PARTS`] parts.
    Context,
    /// An entity type's attributes aren't written in place.
    Shape,
    /// An entity type has tags, or a list of all its entities.
    Entities,
    /// A name of more than this many octets.
    LongName(usize),
    /// A type without its namespace, which could mean something else.
    ShortName,
    /// An action is in something that isn't a group of its own interface, or
    /// a group is in one or applies to something.
    Group,
    /// An action applies to something, and its context isn't
    /// `aspis::Context`.
    Applies,
    /// An attribute's type has no row in ADR 0085, rule 3.
    Type,
    /// Cedar's JSON form of it isn't the one that this was written for.
    Unknown,
    /// `@values` or `@flags` is missing, is there for another type, or doesn't
    /// have the form of `1=red,2=green`.
    Values,
}

impl fmt::Display for Odd {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::CommonType => "write the type in place: only aspis::Context has a name",
            Self::Context => {
                return write!(f, "the context's type has more than {CONTEXT_PARTS} parts");
            }
            Self::Shape => "write the attributes in place, as `= { \"a\": Long }`",
            Self::Entities => "take away the tags, or the list of all entities",
            Self::LongName(most) => return write!(f, "a name has at most {most} octets"),
            Self::ShortName => "write each type with its namespace, as `a::b`",
            Self::Group => {
                "a method may be in groups of its own interface and major, as \
                 `org.example.shelf/1/@read`, and a group is in nothing and applies to nothing"
            }
            Self::Applies => "an action that applies to something needs `context: aspis::Context`",
            Self::Type => "no attribute has this type (ADR 0085, rule 3)",
            Self::Unknown => "Cedar has a form for it that ASPIS doesn't know",
            Self::Values => {
                "an enum needs `@values(\"1=red,2=green\")` before it and flags need \
                 `@flags(...)` with one bit each, nothing else has either, and each number \
                 and each name is there once"
            }
        })
    }
}

impl fmt::Display for Fault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooLong(n) => write!(f, "{n} octets, more than {TEXT}"),
            Self::TooManyWords(n) => write!(
                f,
                "{n} words, signs and strings, more than {FRAGMENT_WORDS}"
            ),
            Self::TooDeep => write!(
                f,
                "brackets inside one another, more than {FRAGMENT_LEVELS} deep"
            ),
            Self::Bracket => {
                f.write_str("a closing bracket without an open one, or of another sort")
            }
            Self::OddString => f.write_str(
                "a string without an end, or with a bracket, a backslash, `//` or the end of a \
                 line in it",
            ),
            Self::Unreadable(why) => write!(f, "unreadable: {why}"),
            Self::Form(name, why) => write!(f, "`{name}`: {why}"),
        }
    }
}

impl fmt::Display for AllOf {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (what, most) = match self {
            Self::Fragments => ("fragments", FRAGMENTS),
            Self::Octets => ("octets", ALL_FRAGMENTS),
            Self::Words => ("words, signs and strings", ALL_FRAGMENT_WORDS),
            Self::Memberships => (
                "memberships of types and actions, at every level",
                MEMBERSHIPS,
            ),
            Self::Checks => (
                "checks of a policy, one for each action, type of principal and type of object",
                CHECKS,
            ),
        };
        write!(f, "all fragments together have more than {most} {what}")
    }
}

/// Why there is no schema.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NoSchema {
    /// Something is wrong with this fragment, by its place among those given.
    Fragment(usize, Fault),
    /// All together are over a limit.
    Full(AllOf),
    /// Cedar can't join them: the start of what it says.
    Unjoined(String),
    /// A name that no fragment declares, and that every realm's schema has.
    Lacks(&'static str),
}

impl fmt::Display for NoSchema {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Fragment(n, fault) => write!(f, "the fragment with index {n}: {fault}"),
            Self::Full(limit) => write!(f, "{limit}"),
            Self::Unjoined(why) => write!(f, "the fragments don't join: {why}"),
            Self::Lacks(name) => write!(f, "no fragment declares {name}"),
        }
    }
}

impl std::error::Error for NoSchema {}

/// Counts what Cedar's parser gets of a fragment, in one pass that recurses
/// nowhere, and refuses what it couldn't count for certain.
///
/// A string is one, a run of ASCII letters, digits and `_` is one or two, as
/// in [`count`](crate::count), and so is every other sign. A comment is none.
pub fn scan(text: &str) -> Result<Scan, Fault> {
    let mut of = Scan::default();
    // The brackets that are open, by what closes them.
    let mut open = Vec::new();
    let mut rest = text.as_bytes();
    while let Some((&first, after)) = rest.split_first() {
        let word = |b: &u8| b.is_ascii_alphanumeric() || *b == b'_';
        let run = |of: &dyn Fn(&u8) -> bool| rest.iter().position(|b| !of(b)).unwrap_or(rest.len());
        let taken = match first {
            b'/' if after.first() == Some(&b'/') => {
                rest = &rest[run(&|b| !matches!(b, b'\n' | b'\r'))..];
                continue;
            }
            b'"' => {
                let end = after.iter().position(|b| *b == b'"');
                let inside = &after[..end.ok_or(Fault::OddString)?];
                let odd = |b: &u8| b"\\{}[]()<>\n\r".contains(b);
                if inside.iter().any(odd) || inside.windows(2).any(|two| two == b"//") {
                    return Err(Fault::OddString);
                }
                of.words += 1;
                inside.len() + 2
            }
            _ if word(&first) => {
                let end = run(&word);
                of.words += crate::count(&rest[..end]);
                end
            }
            _ => {
                let closes = match first {
                    b'{' => Some(b'}'),
                    b'[' => Some(b']'),
                    b'(' => Some(b')'),
                    b'<' => Some(b'>'),
                    _ => None,
                };
                open.extend(closes);
                if open.len() > FRAGMENT_LEVELS {
                    return Err(Fault::TooDeep);
                }
                of.levels = of.levels.max(open.len());
                if b"}])>".contains(&first) && open.pop() != Some(first) {
                    return Err(Fault::Bracket);
                }
                of.words += usize::from(!first.is_ascii_whitespace());
                1
            }
        };
        rest = &rest[taken..];
    }
    Ok(of)
}

/// What an attribute holds (ADR 0085, rule 3).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Type {
    /// `true` or `false`.
    Bool,
    /// A number.
    Long,
    /// A string, an identifier's text among them.
    String,
    /// The name of an enum's value, with the numbers of those that have one.
    Enum(Arc<Values>),
    /// A set of the names of flags, with their bits.
    Flags(Arc<Values>),
    /// An entity of this type, by its dotted name.
    Entity(Arc<str>),
    /// A sequence of these. A policy sees a set.
    Set(Box<Type>),
    /// A struct.
    Record(BTreeMap<String, Attribute>),
}

/// The names of an enum's values, or of flags, by their numbers. Each has at
/// most [`ATTRIBUTE_NAME`] octets, and a flag's number is one bit.
pub type Values = BTreeMap<u64, String>;

/// An attribute of a type, or a field of a struct.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Attribute {
    /// What it holds.
    pub kind: Type,
    /// Whether every object has it.
    pub required: bool,
}

/// An object type.
#[derive(Clone, Debug)]
pub struct ObjectType {
    pub(crate) name: EntityTypeName,
    /// Its attributes.
    pub attributes: BTreeMap<String, Attribute>,
    /// The methods that it may be asked about, in order: those of the
    /// interfaces that it implements, and discovery.
    pub actions: BTreeSet<Arc<str>>,
}

/// A method, or a group of methods.
#[derive(Clone, Debug)]
pub struct Action {
    pub(crate) uid: EntityUid,
    /// The names that cover it: its own, and each of its groups'. A token's
    /// scopes and a grant's actions are compared with them.
    pub scopes: Vec<Arc<str>>,
}

/// The fragments of a realm, joined.
pub struct Schemas {
    pub(crate) schema: Schema,
    actions: BTreeMap<Arc<str>, Action>,
    types: BTreeMap<Arc<str>, ObjectType>,
    /// The struct that `context` is.
    pub(crate) context: Type,
}

/// Who asks, and what they are in.
pub(crate) const PRINCIPAL: &str = "aspis.principal";
pub(crate) const GROUP: &str = "aspis.group";
/// The `kind` of a principal that an attribute names and that was revoked. A
/// policy that has to hold beyond its owner's time names it (ADR 0085, rule
/// 13). No record of a principal can have this kind.
pub const REVOKED: &str = "revoked";

/// Why strict validation refuses a policy.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Invalid {
    /// It is over a limit, or Cedar can't read it.
    Refused(Refused),
    /// It names a type or an action that no fragment declares: the start of
    /// the name.
    Unknown(String),
    /// It names an attribute with more than [`ATTRIBUTE_NAME`] octets, which
    /// none can have: the start of the name.
    LongName(String),
    /// It isn't valid with this schema: the start of the first thing that
    /// Cedar says.
    ByCedar(String),
}

impl fmt::Display for Invalid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Refused(why) => write!(f, "{why}"),
            Self::Unknown(name) => {
                write!(f, "no interface in the realm's schema declares `{name}`")
            }
            Self::LongName(name) => write!(
                f,
                "an attribute's name has at most {ATTRIBUTE_NAME} octets, and one here is longer: \
                 `{name}`"
            ),
            Self::ByCedar(why) => write!(f, "it doesn't fit the realm's schema: {why}"),
        }
    }
}

impl std::error::Error for Invalid {}

impl Schemas {
    /// Joins fragments. Their order doesn't matter, but for which of two that
    /// are both at fault is named.
    pub fn join<'t>(texts: impl IntoIterator<Item = &'t str>) -> Result<Self, NoSchema> {
        let (mut octets, mut words) = (0, 0);
        let mut fragments = Vec::new();
        let mut declared = Declared::default();
        for (n, text) in texts.into_iter().enumerate() {
            let fault = |fault| NoSchema::Fragment(n, fault);
            if n == FRAGMENTS {
                return Err(NoSchema::Full(AllOf::Fragments));
            }
            short_enough(text).map_err(fault)?;
            octets += text.len();
            if octets > ALL_FRAGMENTS {
                return Err(NoSchema::Full(AllOf::Octets));
            }
            words += words_of(text).map_err(fault)?;
            if words > ALL_FRAGMENT_WORDS {
                return Err(NoSchema::Full(AllOf::Words));
            }
            fragments.push(declared.read(text).map_err(fault)?);
        }
        declared.within().map_err(NoSchema::Full)?;
        let mut attributes = declared.attributes;
        #[expect(
            clippy::disallowed_methods,
            reason = "the one place that joins fragments, after their limits"
        )]
        let schema = Schema::from_schema_fragments(fragments)
            .map_err(|e| NoSchema::Unjoined(start_of(e)))?;
        if !schema.is_complete() {
            return Err(NoSchema::Unjoined("an external type or action".into()));
        }

        let entities = schema
            .action_entities()
            .map_err(|e| NoSchema::Unjoined(start_of(e)))?;
        let mut names: BTreeMap<&EntityUid, Arc<str>> = BTreeMap::new();
        for uid in schema.actions() {
            names.insert(uid, uid.id().unescaped().into());
        }
        let mut types: BTreeMap<Arc<str>, ObjectType> = BTreeMap::new();
        for name in schema.entity_types() {
            let dotted = dotted(name);
            let of = ObjectType {
                name: name.clone(),
                attributes: attributes.remove(&*dotted).unwrap_or_default(),
                actions: BTreeSet::new(),
            };
            types.insert(dotted.into(), of);
        }
        let mut actions = BTreeMap::new();
        for (uid, name) in &names {
            // Every action is in this one namespace (ADR 0063, rule 8).
            if uid.type_name().to_string() != "aspis::Action" {
                return Err(NoSchema::Unjoined("an action outside of aspis".into()));
            }
            let mut scopes = vec![name.clone()];
            let groups = entities.ancestors(uid).into_iter().flatten();
            scopes.extend(groups.filter_map(|group| names.get(group).cloned()));
            for kind in schema.resources_for_action(uid).into_iter().flatten() {
                if let Some(kind) = types.get_mut(&*dotted(kind)) {
                    kind.actions.insert(name.clone());
                }
            }
            let uid = (*uid).clone();
            actions.insert(name.clone(), Action { uid, scopes });
        }
        for name in [PRINCIPAL, GROUP] {
            if !types.contains_key(name) {
                return Err(NoSchema::Lacks(name));
            }
        }
        drop(names);
        Ok(Self {
            schema,
            actions,
            types,
            // No action applies to anything without it.
            context: declared.context.unwrap_or(Type::Record(BTreeMap::new())),
        })
    }

    /// A method or a group, by its action string. None if no fragment
    /// declares it.
    pub fn action(&self, name: &str) -> Option<&Action> {
        self.actions.get(name)
    }

    /// Every method and group, in order.
    pub fn actions(&self) -> impl Iterator<Item = (&str, &Action)> {
        self.actions.iter().map(|(name, action)| (&**name, action))
    }

    /// An object type, by its dotted name. None if no fragment declares it.
    pub fn object_type(&self, name: &str) -> Option<&ObjectType> {
        self.types.get(name)
    }

    /// Every object type, with principals and groups, in order.
    pub fn object_types(&self) -> impl Iterator<Item = (&str, &ObjectType)> {
        self.types.iter().map(|(name, of)| (&**name, of))
    }

    /// An entity of a type, given by its dotted name. None if no fragment
    /// declares the type.
    pub fn entity(&self, of: &str, id: &str) -> Option<EntityUid> {
        let name = self.types.get(of)?.name.clone();
        Some(EntityUid::from_type_name_and_id(name, EntityId::new(id)))
    }

    /// Whether Cedar's strict validation takes a text, by all fragments
    /// joined.
    ///
    /// It is what `cedar_policy::Validator` does, pair by pair, and ends at
    /// the first error. That one keeps every error of every pair, which a
    /// text of nothing but mistakes makes many of.
    pub fn validate(&self, kind: Kind, text: &str) -> Result<(), Invalid> {
        let id = cedar_policy::PolicyId::new("policy");
        let (made, _) =
            read(&id, kind, text, Size::default(), Size::WHOLE).map_err(Invalid::Refused)?;
        let policy = form(&made);
        let schema = self.schema.as_ref();
        let by_cedar = |e: &dyn fmt::Display| Invalid::ByCedar(start_of(e));
        self.names_are_known(policy)?;
        let mut names = CoreValidator::validate_entity_types_and_literals(schema, policy);
        if let Some(e) = names.next() {
            return Err(by_cedar(&e));
        }
        let typechecker = Typechecker::new(schema, ValidationMode::Strict);
        for (_, check) in typechecker.typecheck_by_request_env(policy) {
            match check {
                PolicyCheck::Success(_) => {}
                PolicyCheck::Irrelevant(errors, _) if errors.is_empty() => {}
                PolicyCheck::Irrelevant(errors, _) | PolicyCheck::Fail(errors) => {
                    return Err(match errors.first() {
                        Some(e) => by_cedar(e),
                        None => by_cedar(&"a type that Cedar can't name"),
                    });
                }
            }
        }
        Ok(())
    }

    /// Whether every type and action that a policy names is there, and no name
    /// of an attribute is longer than one can be.
    ///
    /// **Cedar may not see any other.** For each name that it doesn't know it
    /// looks for the one that is most like it, in a table with 8 octets for
    /// each pair of their letters. Two names of 24,000 octets, which one text
    /// has room for, take 4.6 GB.
    fn names_are_known(&self, policy: &ast::Template) -> Result<(), Invalid> {
        let unknown = |name: &dyn fmt::Display| Err(Invalid::Unknown(start_of(name)));
        let too_long = |name: &str| Err(Invalid::LongName(start_of(name)));
        let long = |name: &str| name.len() > ATTRIBUTE_NAME;
        let of_a_type = |name: &ast::EntityType| self.types.contains_key(&*dotted(name));
        // It keeps a list, and doesn't recurse.
        for e in policy.condition().subexpressions() {
            match e.expr_kind() {
                ast::ExprKind::Lit(ast::Literal::EntityUID(uid)) => {
                    let action = self.action(uid.eid().as_ref());
                    let known = match uid.is_action() {
                        true => action.is_some_and(|known| known.uid.as_ref() == &**uid),
                        false => of_a_type(uid.entity_type()),
                    };
                    if !known {
                        return unknown(uid);
                    }
                }
                ast::ExprKind::Is { entity_type, .. } if !of_a_type(entity_type) => {
                    return unknown(entity_type);
                }
                ast::ExprKind::GetAttr { attr, .. } | ast::ExprKind::HasAttr { attr, .. }
                    if long(attr) =>
                {
                    return too_long(attr);
                }
                ast::ExprKind::ExtHasAttr { attrs, .. } => {
                    if let Some(attr) = attrs.iter().find(|attr| long(attr)) {
                        return too_long(attr);
                    }
                }
                ast::ExprKind::Record(fields) => {
                    if let Some(attr) = fields.keys().find(|attr| long(attr)) {
                        return too_long(attr);
                    }
                }
                _ => {}
            }
        }
        Ok(())
    }
}

/// A type's name as ASPIS writes it.
pub(crate) fn dotted(name: &impl fmt::Display) -> String {
    name.to_string().replace("::", ".")
}

/// Refuses a fragment that is longer than one text may be.
fn short_enough(text: &str) -> Result<(), Fault> {
    match text.len() > TEXT {
        true => Err(Fault::TooLong(text.len())),
        false => Ok(()),
    }
}

/// The words of a fragment, unless they are too many.
fn words_of(text: &str) -> Result<usize, Fault> {
    let of = scan(text)?;
    match of.words > FRAGMENT_WORDS {
        true => Err(Fault::TooManyWords(of.words)),
        false => Ok(of.words),
    }
}

/// What fragments declare, read from Cedar's JSON form of each. Types have
/// their dotted names.
#[derive(Default)]
pub(crate) struct Declared {
    /// The attributes of each type.
    pub attributes: HashMap<String, BTreeMap<String, Attribute>>,
    /// The types that each type may be directly in.
    pub types: Above,
    /// The groups that each action is directly in.
    pub actions: Above,
    /// The actions that apply to something, each with the types of principals
    /// and of objects. An action of two fragments is here twice, until Cedar
    /// refuses it.
    pub applies: Vec<(String, [Vec<String>; 2])>,
    /// The type `aspis::Context`.
    pub context: Option<Type>,
}

/// What each is directly in.
pub(crate) type Above = BTreeMap<String, BTreeSet<String>>;

/// The name of a declaration that isn't as the IDL compiler writes it, and what
/// is wrong. For something in an attribute the name is the way there.
type NotSo = (String, Odd);

/// Whether an action is a group of methods, by its name's last part.
pub(crate) fn is_group(action: &str) -> bool {
    parts_of_action(action).1.starts_with('@')
}

/// An interface with its major, and what of it: a method or a group.
pub(crate) fn parts_of_action(name: &str) -> (&str, &str) {
    name.rsplit_once('/').unwrap_or(("", name))
}

impl Declared {
    /// What one fragment declares, by itself.
    pub fn of(text: &str) -> Result<Self, Fault> {
        short_enough(text)?;
        words_of(text)?;
        let mut declared = Self::default();
        declared.read(text)?;
        Ok(declared)
    }

    /// Reads a fragment that is within its limits, and adds it.
    fn read(&mut self, text: &str) -> Result<SchemaFragment, Fault> {
        #[expect(
            clippy::disallowed_methods,
            reason = "the one place that reads a schema's text, after its limits"
        )]
        let read = SchemaFragment::from_cedarschema_str(text);
        let unreadable = |e: &dyn fmt::Display| Fault::Unreadable(start_of(e));
        let (fragment, _) = read.map_err(|e| unreadable(&e))?;
        // Its public form in types would be another crate's. This is the one
        // that Cedar documents.
        let json = fragment.clone().to_json_value();
        let json = json.map_err(|e| unreadable(&e))?;
        self.add(&json)
            .map_err(|(name, why)| Fault::Form(start_of(&name), why))?;
        Ok(fragment)
    }

    /// Adds a fragment, or says what in it has a form that the IDL compiler
    /// doesn't write.
    ///
    /// The levels of the text bound how deep this and [`kind_of`] go. What two
    /// fragments declare is Cedar's to refuse.
    fn add(&mut self, fragment: &Value) -> Result<(), NotSo> {
        for (space, declared) in entries(Some(fragment))? {
            // The two that Cedar always writes.
            let all = |of| entries(Some(&declared[of]));
            for (name, of) in entries(declared.get("commonTypes"))? {
                let not_so = |why| (format!("{space}::{name}"), why);
                if space != "aspis" || name != "Context" {
                    return Err(not_so(Odd::CommonType));
                }
                let kind = kind_of(of, None).map_err(|e| within(name, e))?;
                if parts_of(&kind) > CONTEXT_PARTS {
                    return Err(not_so(Odd::Context));
                }
                self.context = Some(kind);
            }
            for (name, of) in all("entityTypes")? {
                let name = format!("{space}.{name}").replace("::", ".");
                self.entity(&name, of).map_err(|e| within(&name, e))?;
            }
            for (name, of) in all("actions")? {
                self.action(name, of)
                    .map_err(|why| (name.to_string(), why))?;
            }
        }
        Ok(())
    }

    fn entity(&mut self, name: &str, of: &Value) -> Result<(), NotSo> {
        let not_so = |why| (String::new(), why);
        let attributes = match of.get("shape") {
            None => BTreeMap::new(),
            Some(shape) => match kind_of(shape, None)? {
                Type::Record(attributes) => attributes,
                _ => return Err(not_so(Odd::Shape)),
            },
        };
        if of.get("tags").is_some() || of.get("enum").is_some() {
            return Err(not_so(Odd::Entities));
        }
        if name.len() > TYPE_NAME {
            return Err(not_so(Odd::LongName(TYPE_NAME)));
        }
        let above = names(of.get("memberOfTypes")).map_err(not_so)?;
        self.types.insert(name.into(), above.into_iter().collect());
        self.attributes.insert(name.into(), attributes);
        Ok(())
    }

    /// **A method is only in groups of its own interface.** Else a method in
    /// another one would widen what `action in [<that method>]` permits, and
    /// one in another interface's group what a grant for the group gives.
    fn action(&mut self, name: &str, of: &Value) -> Result<(), Odd> {
        if name.len() > ACTION_NAME {
            return Err(Odd::LongName(ACTION_NAME));
        }
        let (interface, _) = parts_of_action(name);
        let mut groups = BTreeSet::new();
        for group in items(of.get("memberOf"))? {
            // One with a type would be of another namespace.
            let typed = group.get("type").is_some_and(|kind| !kind.is_null());
            let id = group["id"].as_str().filter(|_| !typed);
            let id = id.filter(|id| is_group(id) && parts_of_action(id).0 == interface);
            groups.insert(id.ok_or(Odd::Group)?.to_string());
        }
        let applies = &of["appliesTo"];
        let of = |types| names(applies.get(types));
        let both = [of("principalTypes")?, of("resourceTypes")?];
        // One that applies to nothing has two empty lists.
        let applies_to_some = both.iter().any(|types| !types.is_empty());
        if is_group(name) && (applies_to_some || !groups.is_empty()) {
            return Err(Odd::Group);
        }
        self.actions.insert(name.into(), groups);
        if applies_to_some {
            if applies["context"]["type"] != "aspis::Context" {
                return Err(Odd::Applies);
            }
            self.applies.push((name.into(), both));
        }
        Ok(())
    }

    /// Which limit all of them together pass, by what Cedar would work out.
    fn within(&self) -> Result<(), AllOf> {
        let mut left = MEMBERSHIPS;
        let types = all_above(&self.types, &mut left).ok_or(AllOf::Memberships)?;
        all_above(&self.actions, &mut left).ok_or(AllOf::Memberships)?;
        let mut checks = 0usize;
        for (_, both) in &self.applies {
            let [principals, objects] = both.each_ref().map(|of| {
                let of = of.iter().map(|kind| 1 + types.get(&**kind).unwrap_or(&0));
                of.sum::<usize>()
            });
            checks = checks.saturating_add(principals.saturating_mul(objects));
        }
        if checks > CHECKS {
            return Err(AllOf::Checks);
        }
        Ok(())
    }
}

/// How many each is in, at every level. None if they are more than `left`
/// together. A circle ends, since each is counted once for each.
fn all_above<'a>(of: &'a Above, left: &mut usize) -> Option<HashMap<&'a str, usize>> {
    let mut all = HashMap::new();
    for (name, direct) in of {
        let mut above: BTreeSet<&str> = BTreeSet::new();
        let mut open: Vec<&BTreeSet<String>> = vec![direct];
        while let Some(more) = open.pop() {
            for one in more {
                if above.insert(one) {
                    *left = left.checked_sub(1)?;
                    open.extend(of.get(one));
                }
            }
        }
        all.insert(&**name, above.len());
    }
    Some(all)
}

/// A list of types with their whole names, dotted. None is an empty one.
fn names(list: Option<&Value>) -> Result<Vec<String>, Odd> {
    let dotted = |name: &Value| {
        let name = name.as_str().filter(|name| name.contains("::"));
        name.map(|name| name.replace("::", "."))
            .ok_or(Odd::ShortName)
    };
    items(list)?.iter().map(dotted).collect()
}

/// What is in a list of Cedar's JSON form, where nothing is an empty one.
fn items(list: Option<&Value>) -> Result<&[Value], Odd> {
    match list {
        None | Some(Value::Null) => Ok(&[]),
        Some(list) => Ok(list.as_array().ok_or(Odd::Unknown)?),
    }
}

/// The same of an object.
fn entries(of: Option<&Value>) -> Result<impl Iterator<Item = (&String, &Value)>, NotSo> {
    let of = match of {
        None => None,
        Some(of) => Some(of.as_object().ok_or((String::new(), Odd::Unknown))?),
    };
    Ok(of.into_iter().flatten())
}

/// The same fault, by the way from `name` to it. A name of a fragment has no
/// limit yet, so only the start is kept.
fn within(name: &str, (at, why): NotSo) -> NotSo {
    let at = match &*at {
        "" => start_of(name),
        at => start_of(format_args!("{name}.{at}")),
    };
    (at, why)
}

/// How many types a type has in it, itself among them.
fn parts_of(of: &Type) -> usize {
    match of {
        Type::Set(element) => 1 + parts_of(element),
        Type::Record(fields) => 1 + fields.values().map(|f| parts_of(&f.kind)).sum::<usize>(),
        _ => 1,
    }
}

/// A type, with the names of values that stand before the attribute.
fn kind_of(of: &Value, values: Option<&(bool, Arc<Values>)>) -> Result<Type, NotSo> {
    let not_so = |why| (String::new(), why);
    match of["type"].as_str() {
        Some("Set") => {
            let element = kind_of(&of["element"], values)?;
            // Flags are a set of strings themselves.
            Ok(match (element, values) {
                (Type::String, Some((true, bits))) => Type::Flags(bits.clone()),
                (element, _) => Type::Set(element.into()),
            })
        }
        Some("Record") => {
            let mut fields = BTreeMap::new();
            for (name, of) in entries(of.get("attributes"))? {
                let field = attribute(name, of).map_err(|e| within(name, e))?;
                fields.insert(name.clone(), field);
            }
            Ok(Type::Record(fields))
        }
        Some("EntityOrCommon") => {
            let name = of["name"].as_str().unwrap_or("");
            Ok(match name.strip_prefix("__cedar::").unwrap_or(name) {
                "Bool" => Type::Bool,
                "Long" => Type::Long,
                "String" => match values {
                    Some((false, values)) => Type::Enum(values.clone()),
                    _ => Type::String,
                },
                // A name without its namespace could mean something else, and
                // the one type that isn't an entity's is the context's.
                name if !name.contains("::") => return Err(not_so(Odd::ShortName)),
                name if name.starts_with("__cedar") || name == "aspis::Context" => {
                    return Err(not_so(Odd::Type));
                }
                name => Type::Entity(name.replace("::", ".").into()),
            })
        }
        _ => Err(not_so(Odd::Type)),
    }
}

/// An attribute or a field, with its annotation.
fn attribute(name: &str, of: &Value) -> Result<Attribute, NotSo> {
    let not_so = |why| (String::new(), why);
    if name.len() > ATTRIBUTE_NAME {
        return Err(not_so(Odd::LongName(ATTRIBUTE_NAME)));
    }
    let named = |annotation| of.get("annotations")?.get(annotation)?.as_str();
    let values = match (named("values"), named("flags")) {
        (None, None) => None,
        (Some(text), None) => Some((false, text)),
        (None, Some(text)) => Some((true, text)),
        (Some(_), Some(_)) => return Err(not_so(Odd::Values)),
    };
    let values = values.map(|(flags, text)| Some((flags, values_of(text, flags)?)));
    let values = values.map(|v| v.ok_or(not_so(Odd::Values))).transpose()?;
    let kind = kind_of(of, values.as_ref())?;
    let mut inner = &kind;
    while let Type::Set(element) = inner {
        inner = element;
    }
    if matches!(inner, Type::Enum(_) | Type::Flags(_)) != values.is_some() {
        return Err(not_so(Odd::Values));
    }
    let required = of.get("required").is_none_or(|r| r == true);
    Ok(Attribute { kind, required })
}

/// `1=red,2=green`, as the IDL compiler writes it. **A name is as short as a
/// member's:** a question may have it as often as a request has room for
/// `"@1"`.
fn values_of(text: &str, flags: bool) -> Option<Arc<Values>> {
    let mut values = Values::new();
    let mut names = BTreeSet::new();
    for pair in text.split(',').filter(|_| !text.is_empty()) {
        let (number, name) = pair.split_once('=')?;
        #[expect(clippy::disallowed_methods, reason = "a number")]
        let number: u64 = number.parse().ok()?;
        let fits = is_value_name(name) && (!flags || number.is_power_of_two());
        if !fits || !names.insert(name) || values.insert(number, name.into()).is_some() {
            return None;
        }
    }
    Some(values.into())
}

/// Whether a value may have this name: `member-name` (ADR 0063, rule 4), but
/// for its reserved words, which harm nothing here. `idl_rt` has that rule,
/// and this crate is also built without it.
fn is_value_name(name: &str) -> bool {
    name.len() <= ATTRIBUTE_NAME
        && name.starts_with(|c: char| c.is_ascii_lowercase())
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
        && !name.contains("__")
        && !name.ends_with('_')
}
