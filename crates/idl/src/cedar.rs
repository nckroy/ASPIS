// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The Cedar back end: one Cedar schema fragment for each interface major
//! (ADR 0085, rules 1 to 4; ADR 0018, rule 4).
//!
//! [`schema`] takes every checked file of a set, because an action lists
//! the object types that implement its interface, and any file of the set
//! may declare one. It joins them, refuses a set whose fragments Cedar
//! couldn't join, and writes each major's fragment as plain Cedar schema
//! text. A policy decision point (PDP) only loads the texts and joins them.
//!
//! - **Actions.** Every method, and every action group, of an interface
//!   that has methods, in the one namespace `aspis`. A `[kernel]` interface
//!   and one the kernel calls ([`KERNEL_CALLED`]) have none.
//! - **Entities.** Every object type, with its attributes and parents.
//! - **The built-in part**: `aspis::principal`, `aspis::group`, the
//!   context's type, and [`DISCOVER`] until `aspis.catalog/1` declares it as
//!   a method. It is part of `aspis.pdp/1`'s fragment. [`base`] writes it
//!   alone, for a set without that interface.
//!
//! Cedar refuses a text that opens one namespace twice, so a fragment
//! gathers each namespace once: `aspis` first, then the others by name.
//! Every type is written with its full path, and every attribute's name in
//! quotes.
//!
//! To Cedar, an enum's value and a flag are plain strings. So an attribute
//! that holds either has the annotation [`VALUES`] or [`FLAGS`] before it,
//! with every number and its name. Cedar takes annotations there and reads none.
//!
//! A struct is written in place wherever it stands, so structs of structs
//! can grow without end. Every step of the writer writes at least one octet
//! (but for an alias, and values nest at most [`crate::Limits::nesting`]
//! deep), and it stops at [`MAX_TEXT`], so its time and memory are bounded.
//!
//! This crate doesn't know Cedar's own library. A test crate in the fuzz
//! workspace loads what this writes with it (ADR 0085, rule 12).

use alloc::{
    collections::{BTreeMap, BTreeSet},
    format,
    string::{String, ToString},
    vec::Vec,
};

use idl_rt::json::EMBED_MEMBERS;

use crate::{
    ast::{self, Attr, AttrArg, BaseType, Field, MemberKind, Type, Value},
    layout::KERNEL_CALLED,
    model::{Checked, Model},
};

/// The longest fragment, in octets, with its comment lines ([`file`]): what
/// one value of the authorization tree holds as text.
pub const MAX_TEXT: usize = 49_152;

/// Most attributes an object type may have. A manager sends them all in one
/// JSON object with the object's parents, and a reader of I-JSON takes
/// [`EMBED_MEMBERS`] members in one (ADR 0085, rule 6).
pub const MAX_ATTRIBUTES: usize = EMBED_MEMBERS - 1;
/// Most fields of a struct in an attribute, for the same reason.
pub const MAX_FIELDS: usize = EMBED_MEMBERS;
/// How deep structs and sequences may nest in one attribute: what
/// `aspis-authzen` writes. A test in the fuzz workspace holds the two equal.
pub const MAX_NESTING: u32 = 8;

/// The action of being discovered, which applies to every object type
/// (ADR 0085, rule 4).
pub const DISCOVER: &str = "aspis.catalog/1/discover";

/// The annotation before an attribute whose type is an enum, also through an
/// alias, in a sequence, or on a field of a struct (ADR 0085, rule 3):
/// `@values("1=red,2=green")`, in the order the file declares them. A type
/// without values has an empty text. The policy decision point turns `"@2"`
/// into `"green"` by it, and the policy service refuses a name that isn't
/// there.
pub const VALUES: &str = "values";
/// The same for flags, whose numbers are their bits as declared. It has a
/// name of its own, since a sequence of an enum is a set of strings to Cedar,
/// as flags are, and `"@3"` means one value there and two bits here.
pub const FLAGS: &str = "flags";

/// The interface whose fragment holds the built-in part.
const PDP: (&str, u16) = ("aspis.pdp", 1);
/// The interface that [`DISCOVER`] is a method of, once it declares it.
const CATALOG: (&str, u16) = ("aspis.catalog", 1);
/// The two entity types no file declares.
const PRINCIPAL: &str = "aspis.principal";
const GROUP: &str = "aspis.group";
/// The namespace of every action.
const ASPIS: &str = "aspis";

/// What a PDP is asked with (ADR 0085, rule 7), and what it works out
/// itself (rule 9). `Context` begins with a capital, so no IDL name meets
/// it.
const CONTEXT: &str = r#"  type Context = {
    "token"?: {
      "iss": String,
      "scopes": Set<String>,
      "exp": Long,
      "acr"?: String,
      "auth_time"?: Long
    },
    "channel": String,
    "node"?: aspis::principal,
    "action_scopes": Set<String>
  };
"#;
/// Whoever asks, and their groups. A principal's kind is person, service,
/// node or external.
const PRINCIPALS: &str = r#"  entity principal in [aspis::group] = {
    "kind": String
  };
  entity group in [aspis::group];
"#;

/// One interface major's part of the Cedar schema.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fragment {
    /// The interface's name, such as `aspis.pdp`.
    pub interface: String,
    pub major: u16,
    /// The minor it was read at: the newest the file describes.
    pub minor: u16,
    /// Plain Cedar schema text, without comments.
    pub text: String,
}

/// Why a set of interfaces has no schema, and the interface at fault.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Problem {
    pub interface: String,
    pub major: u16,
    pub message: String,
}

impl core::fmt::Display for Problem {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{}/{}: {}", self.interface, self.major, self.message)
    }
}

/// Every fragment of a set of interfaces, in order of name and major, or
/// everything that is wrong with the set. A major with neither methods nor
/// object types has no fragment. The order of `set` doesn't matter.
pub fn schema(set: &[&Checked]) -> Result<Vec<Fragment>, Vec<Problem>> {
    let join = Join::new(set)?;
    let mut out = Vec::new();
    let mut problems = Vec::new();
    for i in &join.interfaces {
        if !i.acts && i.objects.is_empty() && i.key() != PDP {
            continue;
        }
        match join.fragment(i) {
            Ok(text) => out.push(Fragment {
                interface: i.name.to_string(),
                major: i.major,
                minor: i.minor,
                text,
            }),
            Err(Full) => problems.push(i.key_problem(too_long())),
        }
    }
    if problems.is_empty() {
        Ok(out)
    } else {
        Err(problems)
    }
}

/// The built-in part alone, as one more fragment for a set that lacks
/// `aspis.pdp/1`, such as an application's own interfaces under test.
pub fn base(set: &[&Checked]) -> Result<String, Vec<Problem>> {
    let join = Join::new(set)?;
    let mut w = Writer::default();
    join.namespace(&mut w, ASPIS, None, true)
        .map(|()| w.text)
        .map_err(|Full| Vec::from([problem(PDP, too_long())]))
}

/// A fragment as the file `v<M>.cedarschema` beside its IDL file, or None
/// when it is over [`MAX_TEXT`]: the IDL file's SPDX lines (`spdx`, without
/// their `// `) and a line that names `source`, as comments, then the text.
pub fn file(fragment: &Fragment, source: &str, spdx: &[String]) -> Option<String> {
    let mut w = Writer::default();
    let mut head = || {
        for l in spdx {
            w.put(&["// ", l, "\n"])?;
        }
        let version = format!("{}.{}", fragment.major, fragment.minor);
        w.put(&[
            "//\n// ",
            &fragment.interface,
            "/",
            &version,
            ": the Cedar schema fragment, generated by idlc from ",
            source,
            "\n// and from every object type that implements it; don't edit (ADR 0085, rule 1).\n\n",
        ])?;
        w.put(&[&fragment.text])
    };
    head().ok().map(|()| w.text)
}

fn too_long() -> String {
    format!("its Cedar schema fragment is over {MAX_TEXT} octets (ADR 0085, rule 1)")
}

fn problem((name, major): (&str, u16), message: String) -> Problem {
    Problem {
        interface: name.to_string(),
        major,
        message,
    }
}

/// The text reached [`MAX_TEXT`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Full;

/// Text of at most [`MAX_TEXT`] octets.
#[derive(Default)]
struct Writer {
    text: String,
}

impl Writer {
    fn put(&mut self, parts: &[&str]) -> Result<(), Full> {
        for p in parts {
            if p.len() > MAX_TEXT - self.text.len() {
                return Err(Full);
            }
            self.text.push_str(p);
        }
        Ok(())
    }

    /// A dotted type name as a Cedar path: each `.` becomes `::`.
    fn path(&mut self, name: &str) -> Result<(), Full> {
        for (n, label) in name.split('.').enumerate() {
            self.put(&[if n > 0 { "::" } else { "" }, label])?;
        }
        Ok(())
    }

    /// `[a::b, c::d]`.
    fn paths<'a>(&mut self, names: impl IntoIterator<Item = &'a str>) -> Result<(), Full> {
        self.put(&["["])?;
        for (n, name) in names.into_iter().enumerate() {
            self.put(&[if n > 0 { ", " } else { "" }])?;
            self.path(name)?;
        }
        self.put(&["]"])
    }
}

/// One object type.
struct Object<'m> {
    /// `type(...)`'s dotted name.
    name: &'m str,
    parents: BTreeSet<&'m str>,
    implements: BTreeSet<(&'m str, u16)>,
    fields: &'m [Field],
}

/// One method, and the groups it is in.
struct Action<'m> {
    name: &'m str,
    groups: BTreeSet<&'m str>,
}

/// One interface major of the set, at its newest minor.
struct Interface<'m> {
    model: &'m Model,
    unit: usize,
    name: &'m str,
    major: u16,
    minor: u16,
    /// Whether its methods and groups are Cedar actions (ADR 0085, rule 4).
    acts: bool,
    groups: BTreeSet<&'m str>,
    methods: Vec<Action<'m>>,
    objects: Vec<Object<'m>>,
}

/// The member names that `groups(...)` or `group(...)` lists.
fn members<'m>(attrs: &'m [Attr], name: &str) -> BTreeSet<&'m str> {
    args(attrs, name)
        .filter_map(|x| match x {
            AttrArg::Member(n, _) => Some(n.as_str()),
            _ => None,
        })
        .collect()
}

/// An attribute's arguments, none when it is absent.
fn args<'m>(attrs: &'m [Attr], name: &str) -> impl Iterator<Item = &'m AttrArg> {
    ast::attr(attrs, name)
        .and_then(|a| a.args.as_ref())
        .into_iter()
        .flatten()
}

/// The dotted name that `type(...)` or `entity(...)` gives.
fn dotted<'m>(attrs: &'m [Attr], name: &str) -> Option<&'m str> {
    args(attrs, name).find_map(|x| match x {
        AttrArg::Name(n, _) => Some(n.as_str()),
        _ => None,
    })
}

impl<'m> Interface<'m> {
    fn new(c: &'m Checked) -> Interface<'m> {
        let unit = c.unit();
        let mut methods = Vec::new();
        let mut objects = Vec::new();
        for m in unit.members() {
            match &m.kind {
                MemberKind::Method(x) => methods.push(Action {
                    name: &x.name.name,
                    groups: members(&m.attrs, "group"),
                }),
                MemberKind::Object { fields, .. } => {
                    // The checker requires type(...).
                    let Some(name) = dotted(&m.attrs, "type") else {
                        continue;
                    };
                    objects.push(Object {
                        name,
                        parents: args(&m.attrs, "parents")
                            .filter_map(|x| match x {
                                AttrArg::Name(n, _) => Some(n.as_str()),
                                _ => None,
                            })
                            .collect(),
                        implements: args(&m.attrs, "implements")
                            .filter_map(|x| match x {
                                AttrArg::Interface(r) => Some((r.name.as_str(), r.major)),
                                _ => None,
                            })
                            .collect(),
                        fields,
                    });
                }
                _ => {}
            }
        }
        let name = unit.name.as_str();
        Interface {
            model: &c.model,
            unit: c.root,
            name,
            major: unit.major(),
            minor: unit.version.minor,
            acts: !unit.is_kernel() && !KERNEL_CALLED.contains(&name) && !methods.is_empty(),
            groups: members(&unit.file.interface.attrs, "groups"),
            methods,
            objects,
        }
    }

    fn key(&self) -> (&'m str, u16) {
        (self.name, self.major)
    }

    fn key_problem(&self, message: String) -> Problem {
        problem(self.key(), message)
    }
}

/// A set whose fragments join.
struct Join<'m> {
    /// By name and major.
    interfaces: Vec<Interface<'m>>,
    /// The types that implement each major.
    served: BTreeMap<(&'m str, u16), BTreeSet<&'m str>>,
    /// Every object type.
    types: BTreeSet<&'m str>,
    /// Whether `aspis.catalog/1` declares [`DISCOVER`].
    discover: bool,
}

/// Whether a dotted name is `aspis`'s own.
fn is_aspis(name: &str) -> bool {
    name.split('.').next() == Some(ASPIS)
}

impl<'m> Join<'m> {
    /// Joins a set, or says everything that stops Cedar from joining its
    /// fragments, or that would give a type or an action to the wrong
    /// interface (ADR 0085, rule 1).
    fn new(set: &[&'m Checked]) -> Result<Join<'m>, Vec<Problem>> {
        let mut interfaces: Vec<Interface<'m>> = set.iter().map(|c| Interface::new(c)).collect();
        interfaces.sort_by_key(Interface::key);
        // Two files of one major: which one the rest should read is
        // unknown, so nothing more is checked.
        let mut problems: Vec<Problem> = interfaces
            .chunk_by(|a, b| a.key() == b.key())
            .filter(|same| same.len() > 1)
            .map(|same| same[0].key_problem("the set has this major twice".into()))
            .collect();
        if !problems.is_empty() {
            return Err(problems);
        }

        let acting: BTreeMap<(&str, u16), bool> =
            interfaces.iter().map(|i| (i.key(), i.acts)).collect();
        let mut owners: BTreeMap<&'m str, (&'m str, u16)> = BTreeMap::new();
        let mut served: BTreeMap<(&'m str, u16), BTreeSet<&'m str>> = BTreeMap::new();
        for i in &interfaces {
            for o in &i.objects {
                let name = o.name;
                if matches!(name, PRINCIPAL | GROUP) {
                    problems.push(
                        i.key_problem(format!("type {name} is built in: no interface declares it")),
                    );
                } else if is_aspis(name) && !is_aspis(i.name) {
                    problems.push(i.key_problem(format!(
                        "type {name} is under aspis., and the interface isn't"
                    )));
                }
                if let Some((other, major)) = owners.get(name) {
                    problems.push(i.key_problem(format!(
                        "type {name} is declared twice: {other}/{major} declares it too"
                    )));
                } else {
                    owners.insert(name, i.key());
                }
                for &(face, major) in &o.implements {
                    match acting.get(&(face, major)) {
                        Some(true) => {
                            served.entry((face, major)).or_default().insert(name);
                        }
                        Some(false) => problems.push(i.key_problem(format!(
                            "type {name} implements {face}/{major}, which has no actions: no policy could name it"
                        ))),
                        None => problems.push(i.key_problem(format!(
                            "type {name} implements {face}/{major}, which isn't in the set"
                        ))),
                    }
                }
            }
        }
        let declared = |t: &str| matches!(t, PRINCIPAL | GROUP) || owners.contains_key(t);
        for i in &interfaces {
            for o in &i.objects {
                for p in o.parents.iter().filter(|p| !declared(p)) {
                    problems.push(i.key_problem(format!(
                        "type {}'s parent {p} is declared nowhere in the set",
                        o.name
                    )));
                }
                for f in o.fields {
                    if let Some(t) = dotted(&f.attrs, "entity").filter(|t| !declared(t)) {
                        problems.push(i.key_problem(format!(
                            "[entity({t})] on '{}' of type {}: {t} is declared nowhere in the set",
                            f.name.name, o.name
                        )));
                    }
                }
            }
        }
        if !problems.is_empty() {
            return Err(problems);
        }
        let discover = interfaces
            .iter()
            .any(|i| i.key() == CATALOG && i.acts && i.methods.iter().any(|m| is_discover(i, m)));
        Ok(Join {
            types: owners.into_keys().collect(),
            interfaces,
            served,
            discover,
        })
    }

    /// An interface's fragment.
    fn fragment(&self, i: &Interface<'m>) -> Result<String, Full> {
        let mut w = Writer::default();
        let builtin = i.key() == PDP;
        // A type's namespace is all of its name but the last label.
        let space = |o: &Object<'m>| o.name.rsplit_once('.').map_or("", |(s, _)| s);
        let mut spaces: BTreeSet<&str> = i.objects.iter().map(space).collect();
        if spaces.remove(ASPIS) || i.acts || builtin {
            self.namespace(&mut w, ASPIS, Some(i), builtin)?;
        }
        for s in spaces {
            self.namespace(&mut w, s, Some(i), false)?;
        }
        Ok(w.text)
    }

    /// One namespace of an interface's fragment, or of no interface's:
    /// entities, then actions, each in the order the file declares them,
    /// but for the groups, which are sorted.
    fn namespace(
        &self,
        w: &mut Writer,
        space: &str,
        i: Option<&Interface<'m>>,
        builtin: bool,
    ) -> Result<(), Full> {
        w.put(&["namespace "])?;
        w.path(space)?;
        w.put(&[" {\n"])?;
        if builtin {
            w.put(&[CONTEXT, PRINCIPALS])?;
        }
        if let Some(i) = i {
            for o in &i.objects {
                if let Some((s, last)) = o.name.rsplit_once('.')
                    && s == space
                {
                    entity(w, i, o, last)?;
                }
            }
            if space == ASPIS && i.acts {
                self.actions(w, i)?;
            }
        }
        if builtin && !self.discover {
            w.put(&["  action \"", DISCOVER, "\""])?;
            applies_to(w, &self.types)?;
        }
        w.put(&["}\n"])
    }

    /// An interface's groups, then its methods.
    fn actions(&self, w: &mut Writer, i: &Interface<'m>) -> Result<(), Full> {
        let major = i.major.to_string();
        for g in &i.groups {
            w.put(&["  action \"", i.name, "/", &major, "/@", g, "\";\n"])?;
        }
        let none = BTreeSet::new();
        for m in &i.methods {
            w.put(&["  action \"", i.name, "/", &major, "/", m.name, "\""])?;
            for (n, g) in m.groups.iter().enumerate() {
                let open = if n > 0 { ", \"" } else { " in [\"" };
                w.put(&[open, i.name, "/", &major, "/@", g, "\""])?;
            }
            if !m.groups.is_empty() {
                w.put(&["]"])?;
            }
            let types = if is_discover(i, m) {
                &self.types
            } else {
                self.served.get(&i.key()).unwrap_or(&none)
            };
            applies_to(w, types)?;
        }
        Ok(())
    }
}

/// Whether a method is [`DISCOVER`].
fn is_discover(i: &Interface<'_>, m: &Action<'_>) -> bool {
    DISCOVER
        .strip_prefix(CATALOG.0)
        .and_then(|r| r.strip_prefix("/1/"))
        .is_some_and(|name| i.key() == CATALOG && m.name == name)
}

/// The end of an action: what may ask for it, and on which types. Cedar
/// refuses an empty list, so an action that no type takes has no
/// `appliesTo`, and no request can use it.
fn applies_to(w: &mut Writer, types: &BTreeSet<&str>) -> Result<(), Full> {
    if types.is_empty() {
        return w.put(&[";\n"]);
    }
    w.put(&[" appliesTo {\n    principal: [aspis::principal],\n    resource: "])?;
    w.paths(types.iter().copied())?;
    w.put(&[",\n    context: aspis::Context\n  };\n"])
}

/// An object type as an entity type named `last` in its namespace.
fn entity(w: &mut Writer, i: &Interface<'_>, o: &Object<'_>, last: &str) -> Result<(), Full> {
    w.put(&["  entity ", last])?;
    if !o.parents.is_empty() {
        w.put(&[" in "])?;
        w.paths(o.parents.iter().copied())?;
    }
    if !o.fields.is_empty() {
        w.put(&[" = {\n"])?;
        for (n, f) in o.fields.iter().enumerate() {
            w.put(&[if n > 0 { ",\n    " } else { "    " }])?;
            field(w, i.model, i.unit, f)?;
        }
        w.put(&["\n  }"])?;
    }
    w.put(&[";\n"])
}

/// The values of the enum or the flags type that a type holds, if it is one
/// or a sequence of one, and its annotation. The checker refuses an alias that names itself, so
/// this ends.
fn values_of<'m>(
    model: &'m Model,
    mut u: usize,
    mut t: &'m Type,
) -> Option<(&'static str, &'m [Value])> {
    loop {
        match &t.base {
            BaseType::Seq(e, _) => t = e,
            BaseType::Ref(r) => {
                let id = model.resolve(u, r)?;
                match &model.member(id).kind {
                    MemberKind::Alias { ty, .. } => (u, t) = (id.unit, ty),
                    MemberKind::Enum { flags, values, .. } => {
                        return Some((if *flags { FLAGS } else { VALUES }, values));
                    }
                    _ => return None,
                }
            }
            _ => return None,
        }
    }
}

/// An annotation with these values, and a space.
fn annotation(w: &mut Writer, name: &str, values: &[Value]) -> Result<(), Full> {
    w.put(&["@", name, "(\""])?;
    let named = values.iter().filter_map(|v| match v {
        Value::Value { name, value, .. } => Some((value.value?, &name.name)),
        Value::Reserved { .. } => None,
    });
    for (n, (number, name)) in named.enumerate() {
        let comma = if n > 0 { "," } else { "" };
        w.put(&[comma, &number.to_string(), "=", name])?;
    }
    w.put(&["\") "])
}

/// `"name"?: Type`, behind its annotation if it has one.
fn field(w: &mut Writer, model: &Model, u: usize, f: &Field) -> Result<(), Full> {
    if let Some((name, values)) = values_of(model, u, &f.ty) {
        annotation(w, name, values)?;
    }
    let mark = if f.ty.optional { "\"?: " } else { "\": " };
    w.put(&["\"", &f.name.name, mark])?;
    ty(w, model, u, &f.ty, dotted(&f.attrs, "entity"))
}

/// A type written in unit `u`, as the table of ADR 0085, rule 3 maps it.
/// `entity` is the type that the IDs in it name, if they name one.
fn ty(w: &mut Writer, model: &Model, u: usize, t: &Type, entity: Option<&str>) -> Result<(), Full> {
    match &t.base {
        BaseType::Bool => w.put(&["Bool"]),
        BaseType::Int(_) => w.put(&["Long"]),
        BaseType::Id => match entity {
            Some(e) => w.path(e),
            None => w.put(&["String"]),
        },
        BaseType::String(_) | BaseType::Uuid => w.put(&["String"]),
        BaseType::Seq(e, _) => {
            w.put(&["Set<"])?;
            ty(w, model, u, e, entity)?;
            w.put(&[">"])
        }
        BaseType::Ref(r) => {
            let Some(id) = model.resolve(u, r) else {
                return unmapped(w);
            };
            match &model.member(id).kind {
                MemberKind::Alias { ty: t, .. } => ty(w, model, id.unit, t, entity),
                MemberKind::Enum { flags, .. } => {
                    w.put(&[if *flags { "Set<String>" } else { "String" }])
                }
                MemberKind::Struct { fields, .. } => {
                    w.put(&["{"])?;
                    for (n, f) in fields.iter().enumerate() {
                        w.put(&[if n > 0 { ", " } else { " " }])?;
                        field(w, model, id.unit, f)?;
                    }
                    w.put(&[if fields.is_empty() { "}" } else { " }" }])
                }
                _ => unmapped(w),
            }
        }
        BaseType::F32
        | BaseType::F64
        | BaseType::Bytes(_)
        | BaseType::Array(..)
        | BaseType::Cap(..)
        | BaseType::Session
        | BaseType::Slot(..) => unmapped(w),
    }
}

/// A type the checker refuses on an object (`crate::check`), so no checked
/// file has one here. If one ever did, the text names a type that nothing
/// declares, so Cedar refuses the fragment: it never reads as another type.
fn unmapped(w: &mut Writer) -> Result<(), Full> {
    w.put(&["aspis::Unmapped"])
}
