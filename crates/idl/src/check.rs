// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The checker: what the grammar can't say (ADR 0067; docs/design/
//! call-language.md, "The IDL grammar", "Types", "Attributes", "How
//! numbers stay stable", "Capability types", "Server streams in the IDL").
//!
//! It runs in two phases. The first checks the header, names, numbers,
//! attributes, `since`, references, bounds and type cycles. When that is
//! clean, every type resolves and none contains itself, so the second can
//! compute the layout and check what depends on it: closed types, element
//! types, capabilities, streams and worst-case sizes.

use alloc::{
    collections::{BTreeMap, BTreeSet},
    format,
    string::{String, ToString},
    vec::Vec,
};

use crate::{
    ast::{
        self, Arm, Attr, AttrArg, BaseType, Bound, Field, IdLit, IfaceRef, IntType, Member,
        MemberKind, ResultsKind, Type, Value, Version,
    },
    cedar::{MAX_ATTRIBUTES, MAX_FIELDS, MAX_NESTING},
    diag::{Code, Diagnostic, Span},
    layout::{
        self, Facts, KERNEL_CALLED, KERNEL_NO_OBJECT, Types, is_kernel_object, result_fields,
        since_of,
    },
    model::{Model, TypeId, Unit},
};

/// What an attribute list belongs to ("Attributes").
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Item {
    Interface,
    /// A struct, union, enum or flags type.
    Type,
    Object,
    /// A constant or an alias.
    Plain,
    Error,
    Method,
    Reserved,
    /// A field, parameter, result or error-detail field.
    Field,
    /// An object type's own attribute.
    Attribute,
    Arm,
    Value,
}

impl Item {
    fn allows(self, name: &str) -> bool {
        let list: &[&str] = match self {
            Item::Interface => &["id", "object_id", "version", "kernel", "local", "groups"],
            Item::Type => &["closed", "since", "deprecated"],
            Item::Object => &["type", "parents", "implements", "since", "deprecated"],
            Item::Plain => &["since", "deprecated"],
            Item::Error => &["refused", "retry", "since", "deprecated"],
            Item::Method => &[
                "local",
                "oneway",
                "group",
                "idempotent",
                "readonly",
                "lossy",
                "coalescing",
                "requires",
                "static",
                "since",
                "deprecated",
            ],
            Item::Reserved => &[],
            Item::Field => &["since", "deprecated", "sensitive", "nonzero", "format"],
            // It has a Cedar mapping, and no wire or text grammar, and a
            // sensitive value must not reach a policy (ADR 0067, rule 5).
            Item::Attribute => &["since", "deprecated", "entity"],
            Item::Arm => &["since", "deprecated", "format"],
            Item::Value => &["since", "deprecated"],
        };
        list.contains(&name)
    }

    fn what(self) -> &'static str {
        match self {
            Item::Interface => "an interface",
            Item::Type => "a type",
            Item::Object => "an object",
            Item::Plain => "a constant or an alias",
            Item::Error => "an error",
            Item::Method => "a method",
            Item::Reserved => "a reserved method",
            Item::Field => "a field",
            Item::Attribute => "an object type's attribute",
            Item::Arm => "a union arm",
            Item::Value => "an enum or flags value",
        }
    }
}

/// What a type of an object's attribute adds to a request about the object.
#[derive(Debug, Clone, Copy, Default)]
struct Reach<'m> {
    /// How deep structs and sequences nest in it.
    levels: u32,
    /// A struct in it with too many fields.
    wide: Option<&'m str>,
}

/// The highest IDL method number: `0xFF00` up are the call protocol's own
/// ("Method numbers").
pub const MAX_METHOD: u16 = 0xFEFF;

/// A member name's generated Rust type or variant name: UpperCamelCase.
pub fn camel(name: &str) -> String {
    let mut out = String::new();
    for part in name.split('_') {
        let mut chars = part.chars();
        if let Some(c) = chars.next() {
            out.push(c.to_ascii_uppercase());
            out.extend(chars);
        }
    }
    out
}

/// Runs every rule on unit `u`, with the front end's `limits`.
pub fn run(model: &Model, u: usize, limits: &crate::Limits) -> Vec<Diagnostic> {
    let unit = model.unit(u);
    let mut c = Checker {
        model,
        u,
        unit,
        nesting: limits.nesting,
        max_minor: limits.minor,
        base: Version {
            major: unit.major(),
            minor: 0,
        },
        diags: Vec::new(),
        kernel: crate::kernel::Memo::default(),
    };
    c.header();
    c.names();
    c.declarations();
    c.cycles();
    if c.diags.is_empty() {
        c.with_layout();
    }
    c.diags.sort_by_key(|d| d.span.start);
    c.diags
}

struct Checker<'m> {
    model: &'m Model,
    u: usize,
    unit: &'m Unit,
    /// How deep a value may nest ([`crate::Limits::nesting`]).
    nesting: usize,
    /// The highest minor `version(M.m)` may name ([`crate::Limits::minor`]).
    max_minor: u16,
    /// M.0.
    base: Version,
    diags: Vec<Diagnostic>,
    /// What the `[kernel]` rules learned of the model's structs, shared by
    /// every method's checks, so that a struct many parameters carry is
    /// walked once (`crate::kernel::Memo`).
    kernel: crate::kernel::Memo,
}

impl<'m> Checker<'m> {
    fn err(&mut self, span: Span, code: Code, message: impl Into<String>) {
        self.diags.push(Diagnostic::new(span, code, message));
    }

    fn members(&self) -> &'m [Member] {
        &self.unit.file.interface.members
    }

    fn kernel(&self) -> bool {
        self.unit.is_kernel()
    }

    // ---- The header (rule 1 of the checker's list) -------------------------

    fn header(&mut self) {
        let iface = &self.unit.file.interface;
        self.attrs(&iface.attrs, Item::Interface);
        // A [kernel] interface's values are its own: the library's ABI
        // and the buffer codecs are generated from one file (`crate::kernel`).
        // Its enums and flags are open, since the kernel may report a value
        // a later minor adds.
        if self.kernel() {
            for u in &self.unit.file.uses {
                self.err(
                    u.span,
                    Code::Import,
                    "a [kernel] interface imports nothing: its types are its own",
                );
            }
            for m in &iface.members {
                if matches!(m.kind, MemberKind::Enum { .. }) && ast::has_attr(&m.attrs, "closed") {
                    self.err(
                        m.span,
                        Code::Type,
                        "a [kernel] interface's enums and flags are open: the kernel may report a value a later minor adds",
                    );
                }
                // Its structs travel as words or in the IPC buffer, whose
                // layouts are the library's ABI and freeze with the
                // major's 1.0 lock (kernel specification, "The entry
                // table"): a field a later minor appended would move them.
                if matches!(m.kind, MemberKind::Struct { .. }) && !ast::has_attr(&m.attrs, "closed")
                {
                    self.err(
                        m.span,
                        Code::Type,
                        "a [kernel] interface's structs are [closed]: their layouts are the library's ABI, which freezes with the major",
                    );
                }
            }
        }
        let span = iface.name.span;
        match ast::attr(&iface.attrs, "id").and_then(|a| a.args.as_deref()) {
            Some([AttrArg::Name(n, s)]) => {
                if n.rsplit('.').next() != Some(iface.name.name.as_str()) {
                    self.err(
                        span,
                        Code::Header,
                        format!(
                            "the interface is named '{}', but id({n}) ends with another label",
                            iface.name.name
                        ),
                    );
                }
                let called = KERNEL_CALLED.contains(&n.as_str());
                if called && (self.kernel() || !ast::has_attr(&iface.attrs, "local")) {
                    self.err(*s, Code::Header, format!("{n} is an interface the kernel calls: it is [local], not [kernel] (ADR 0063, rule 3)"));
                }
            }
            _ => self.err(
                span,
                Code::Header,
                "the header needs id(...), the interface's full dotted name",
            ),
        }
        match ast::version_attr(&iface.attrs, "version") {
            None => self.err(
                span,
                Code::Header,
                "the header needs version(M.m), the newest minor described",
            ),
            Some(v) if v.minor > self.max_minor => {
                let at = ast::attr(&iface.attrs, "version").map_or(span, |a| a.span);
                self.err(
                    at,
                    Code::Limit,
                    format!(
                        "version({}.{}): a major has at most {} minors, 0 to {}; start a new major",
                        v.major,
                        v.minor,
                        u32::from(self.max_minor) + 1,
                        self.max_minor
                    ),
                );
            }
            Some(_) => {}
        }
        match ast::attr(&iface.attrs, "object_id").map(|a| a.args.as_deref()) {
            None => self.err(
                span,
                Code::Header,
                "the header needs object_id(reserved(n)) or object_id(<object ID text>)",
            ),
            // reserved(n) names an interface number of ADR 0070's
            // well-known table: 0x0001 to 0x0fff (rule 5). That bounds n
            // below 2^16, as ADR 0001, rule 4 does.
            Some(Some([AttrArg::Id(IdLit::Reserved(n), s)])) => {
                let interface = n
                    .value
                    .and_then(|v| u16::try_from(v).ok())
                    .is_some_and(aspis_object_id::well_known::is_interface_number);
                if !interface {
                    self.err(
                        *s,
                        Code::Header,
                        "reserved(n) takes an interface number, 0x0001 to 0x0fff (ADR 0070, rule 5)",
                    );
                }
            }
            Some(Some([AttrArg::Id(IdLit::Text(id), s)])) => {
                if let Some(why) = crate::ids::text_problem(id) {
                    self.err(
                        *s,
                        Code::Header,
                        format!("object_id({id}) can't name an interface: {why}"),
                    );
                }
            }
            // attrs() reports any other shape.
            Some(_) => {}
        }
    }

    // ---- Attributes ----------------------------------------------------------

    /// The closed attribute set: each where the table allows it, once, with
    /// the right arguments.
    fn attrs(&mut self, attrs: &[Attr], item: Item) {
        let mut seen = BTreeSet::new();
        for a in attrs {
            let name = a.name.name.as_str();
            if !crate::canon::ATTRIBUTE_ORDER.contains(&name) {
                self.err(
                    a.span,
                    Code::Attribute,
                    format!("unknown attribute '{name}': the attribute set is closed"),
                );
                continue;
            }
            if !item.allows(name) {
                let message = match (item, name) {
                    (Item::Attribute, "nonzero") => "[nonzero] stands on no object attribute: an object's attributes have no wire or text grammar".into(),
                    (Item::Attribute, "sensitive") => "[sensitive] stands on no object attribute: a sensitive value must not reach a policy, so the object doesn't report it".into(),
                    (Item::Field, "entity") => "[entity] stands only on an object type's own attribute".into(),
                    _ => format!("[{name}] can't stand on {}", item.what()),
                };
                self.err(a.span, Code::Attribute, message);
                continue;
            }
            if !seen.insert(name) {
                self.err(a.span, Code::Attribute, format!("[{name}] is given twice"));
                continue;
            }
            self.attr_args(a);
        }
    }

    fn attr_args(&mut self, a: &Attr) {
        let name = a.name.name.as_str();
        let args = a.args.as_deref();
        let ok = match name {
            "kernel" | "local" | "oneway" | "idempotent" | "readonly" | "lossy" | "coalescing" | "static"
            | "sensitive" | "nonzero" | "closed" | "refused" => args.is_none(),
            "version" | "since" | "deprecated" => matches!(args, Some([AttrArg::Version(..)])),
            "id" | "type" | "entity" => matches!(args, Some([AttrArg::Name(..)])),
            // The header check judges the ID itself.
            "object_id" => matches!(args, Some([AttrArg::Id(..)])),
            "parents" => args.is_some_and(|a| a.iter().all(|x| matches!(x, AttrArg::Name(..)))),
            // Which interfaces there are is the schema join's to check
            // (ADR 0085, rule 1): this file doesn't import them.
            "implements" => args.is_some_and(|a| {
                a.iter().all(|x| matches!(x, AttrArg::Interface(r) if r.minor.is_none()))
            }),
            "groups" | "group" => args.is_some_and(|a| a.iter().all(|x| matches!(x, AttrArg::Member(..)))),
            "requires" => args.is_some_and(|a| {
                a.iter().all(|x| matches!(x, AttrArg::Member(r, _) if ["read", "write", "grant", "grant_reply"].contains(&r.as_str())))
            }),
            "retry" => matches!(args, Some([AttrArg::Member(r, _)]) if ["never", "later", "rebind", "higher"].contains(&r.as_str())),
            "format" => matches!(args, Some([AttrArg::Member(f, _)]) if f == "json"),
            _ => true,
        };
        if !ok {
            let shape = match name {
                "version" | "since" | "deprecated" => "a version, M.m",
                "id" | "type" | "entity" => "one dotted name",
                "object_id" => "reserved(n), or an object ID's text form",
                "parents" => "dotted type names",
                "implements" => "interface majors, name/M, without a minor",
                "groups" | "group" => "group names",
                "requires" => "rights: read, write, grant, grant_reply",
                "retry" => "never, later, rebind or higher",
                "format" => "json",
                _ => "no arguments",
            };
            self.err(a.span, Code::Attribute, format!("[{name}] takes {shape}"));
        }
        if let Some(args) = args {
            let mut seen = BTreeSet::new();
            for x in args {
                if let AttrArg::Member(n, s) | AttrArg::Name(n, s) = x
                    && !seen.insert(n.as_str())
                {
                    self.err(*s, Code::Attribute, format!("'{n}' is given twice"));
                }
            }
            let mut majors = BTreeSet::new();
            for x in args {
                if let AttrArg::Interface(r) = x
                    && !majors.insert((r.name.as_str(), r.major))
                {
                    let message = format!("'{}/{}' is given twice", r.name, r.major);
                    self.err(r.span, Code::Attribute, message);
                }
            }
        }
    }

    // ---- Names (rule 3) -------------------------------------------------------

    fn names(&mut self) {
        // Declared types share one namespace with imported names and
        // objects; constants, errors and methods have their own. Rust
        // forms collide where two names give one UpperCamelCase name.
        let mut types: BTreeMap<String, Span> = BTreeMap::new();
        let mut type_rust: BTreeMap<String, String> = BTreeMap::new();
        let mut consts = BTreeMap::new();
        let mut errors = BTreeMap::new();
        let mut error_rust: BTreeMap<String, String> = BTreeMap::new();
        let mut methods = BTreeMap::new();
        let unit = self.unit;
        for use_ in &unit.file.uses {
            for n in &use_.names {
                self.declare(&mut types, &mut type_rust, &n.name, n.span, "type");
            }
        }
        for m in self.members() {
            let Some(n) = m.name() else { continue };
            match &m.kind {
                MemberKind::Const { .. } => self.unique(&mut consts, &n.name, n.span, "constant"),
                MemberKind::Error { .. } => {
                    self.declare(&mut errors, &mut error_rust, &n.name, n.span, "error")
                }
                MemberKind::Method(_) => self.unique(&mut methods, &n.name, n.span, "method"),
                _ => self.declare(&mut types, &mut type_rust, &n.name, n.span, "type"),
            }
        }
    }

    fn unique(&mut self, seen: &mut BTreeMap<String, Span>, name: &str, span: Span, what: &str) {
        if seen.insert(name.to_string(), span).is_some() {
            self.err(
                span,
                Code::Duplicate,
                format!("{what} '{name}' is declared twice"),
            );
        }
    }

    /// A name that is unique, and whose Rust name is unique too.
    fn declare(
        &mut self,
        seen: &mut BTreeMap<String, Span>,
        rust: &mut BTreeMap<String, String>,
        name: &str,
        span: Span,
        what: &str,
    ) {
        if seen.insert(name.to_string(), span).is_some() {
            self.err(
                span,
                Code::Duplicate,
                format!("{what} '{name}' is declared twice"),
            );
            return;
        }
        if let Some(other) = rust.insert(camel(name), name.to_string()) {
            self.err(
                span,
                Code::Duplicate,
                format!(
                    "{what} '{name}' and '{other}' both become the Rust name {}",
                    camel(name)
                ),
            );
        }
    }

    // ---- Members ------------------------------------------------------------

    fn declarations(&mut self) {
        let unit = self.unit;
        // Method numbers (rule 2).
        let mut numbers: BTreeMap<u16, ()> = BTreeMap::new();
        let mut codes: BTreeMap<i128, ()> = BTreeMap::new();
        let declared_groups: Vec<(String, Span)> = ast::attr(&unit.file.interface.attrs, "groups")
            .and_then(|a| a.args.as_ref())
            .map(|args| {
                args.iter()
                    .filter_map(|a| match a {
                        AttrArg::Member(n, s) => Some((n.clone(), *s)),
                        _ => None,
                    })
                    .collect()
            })
            .unwrap_or_default();
        let mut used_groups = BTreeSet::new();

        for m in self.members() {
            let since = self.since_attr(&m.attrs, self.base, m.span);
            match &m.kind {
                MemberKind::Const { name, ty, value } => {
                    self.attrs(&m.attrs, Item::Plain);
                    let (lo, hi) = ty.range();
                    if !value.value.is_some_and(|v| (lo..=hi).contains(&v)) {
                        self.err(
                            value.span,
                            Code::Number,
                            format!("constant '{}' is out of range for {}", name.name, ty.word()),
                        );
                    }
                }
                MemberKind::Alias { ty, .. } => {
                    self.attrs(&m.attrs, Item::Plain);
                    if ty.optional {
                        self.err(ty.span, Code::Type, "an alias names a type, not an optional one: write '?' where it is used");
                    }
                    self.ty(ty, since, false);
                }
                MemberKind::Struct { fields, .. } => {
                    self.attrs(&m.attrs, Item::Type);
                    let closed = ast::has_attr(&m.attrs, "closed");
                    self.fields(fields, since, closed);
                }
                MemberKind::Object { name, fields } => {
                    self.attrs(&m.attrs, Item::Object);
                    match ast::attr(&m.attrs, "type").and_then(|a| a.args.as_deref()) {
                        Some([AttrArg::Name(t, s)]) => {
                            if t.rsplit('.').next() != Some(name.name.as_str()) {
                                self.err(*s, Code::Header, format!("object '{}' needs a type(...) whose last label is its name", name.name));
                            }
                        }
                        _ => self.err(
                            name.span,
                            Code::Header,
                            format!(
                                "object '{}' needs type(...), its full dotted name",
                                name.name
                            ),
                        ),
                    }
                    self.fields_of(fields, since, false, Item::Attribute);
                }
                MemberKind::Union { name, arms } => {
                    self.attrs(&m.attrs, Item::Type);
                    let closed = ast::has_attr(&m.attrs, "closed");
                    self.arms(name.span, arms, since, closed);
                }
                MemberKind::Enum {
                    flags,
                    name,
                    width,
                    width_span,
                    values,
                } => {
                    self.attrs(&m.attrs, Item::Type);
                    if !flags && *width == IntType::U64 {
                        self.err(
                            *width_span,
                            Code::Type,
                            format!("enum '{}' is u8, u16 or u32", name.name),
                        );
                    }
                    let closed = ast::has_attr(&m.attrs, "closed");
                    self.values(values, *flags, *width, since, closed);
                    // A closed enum's values are its only values, so it
                    // needs one, as a closed union needs an arm. Closed
                    // flags with no bits still have one value: no bits.
                    if closed && !flags && !values.iter().any(|v| matches!(v, Value::Value { .. }))
                    {
                        self.err(name.span, Code::Type, "a closed enum needs a value");
                    }
                }
                MemberKind::Error { name, code, fields } => {
                    self.attrs(&m.attrs, Item::Error);
                    match code.value {
                        Some(v @ 1..=65535) => {
                            if codes.insert(v, ()).is_some() {
                                self.err(
                                    code.span,
                                    Code::Number,
                                    format!("error code {v} is used twice"),
                                );
                            }
                        }
                        _ => self.err(
                            code.span,
                            Code::Number,
                            format!("error '{}' needs a code from 1 to 65535", name.name),
                        ),
                    }
                    if let Some(fs) = fields {
                        self.fields(fs, since, false);
                    }
                }
                MemberKind::Method(method) => {
                    self.attrs(&m.attrs, Item::Method);
                    if method.ordinal > MAX_METHOD {
                        self.err(
                            method.ordinal_span,
                            Code::Number,
                            "IDL methods use 1 to 65279: 0xFF00 up are the call protocol's",
                        );
                    }
                    if numbers.insert(method.ordinal, ()).is_some() {
                        self.err(
                            method.ordinal_span,
                            Code::Number,
                            format!("method number {} is used twice", method.ordinal),
                        );
                    }
                    self.method(m, method, since, &declared_groups, &mut used_groups);
                }
                MemberKind::Reserved { ordinal } => {
                    self.attrs(&m.attrs, Item::Reserved);
                    if *ordinal > MAX_METHOD {
                        self.err(
                            m.span,
                            Code::Number,
                            "IDL methods use 1 to 65279: 0xFF00 up are the call protocol's",
                        );
                    }
                    if numbers.insert(*ordinal, ()).is_some() {
                        self.err(
                            m.span,
                            Code::Number,
                            format!("method number {ordinal} is used twice"),
                        );
                    }
                }
            }
        }
        // Rule 10: every declared group has a method.
        let mut seen = BTreeSet::new();
        for (g, s) in &declared_groups {
            if !seen.insert(g.clone()) {
                continue;
            }
            if !used_groups.contains(g) {
                self.err(
                    *s,
                    Code::Group,
                    format!("group '{g}' has no method: a group exists where a method names it"),
                );
            }
        }
    }

    /// A member's `since` and `deprecated` (rule 5). Returns its effective
    /// `since`: its own, or its container's.
    fn since_attr(&mut self, attrs: &[Attr], container: Version, span: Span) -> Version {
        let version = self.unit.version;
        for a in attrs {
            let name = a.name.name.as_str();
            if name != "since" && name != "deprecated" {
                continue;
            }
            let Some(v) = ast::version_attr(core::slice::from_ref(a), name) else {
                continue;
            };
            if v.major != version.major || v.minor > version.minor {
                self.err(
                    a.span,
                    Code::Since,
                    format!(
                        "[{name}({}.{})] must name a minor of {}.0 to {}.{}",
                        v.major, v.minor, version.major, version.major, version.minor
                    ),
                );
            }
            if name == "since" && v < container {
                self.err(
                    a.span,
                    Code::Since,
                    format!(
                        "[since({}.{})] is before its container's, {}.{}",
                        v.major, v.minor, container.major, container.minor
                    ),
                );
            }
        }
        let effective = since_of(attrs, container);
        if let Some(d) = ast::version_attr(attrs, "deprecated")
            && d < effective
        {
            self.err(span, Code::Since, "deprecated before it was added");
        }
        effective
    }

    /// Struct fields, parameters, results, error details and object
    /// attributes: appended in order, and new ones optional (rule 5).
    fn fields(&mut self, fields: &[Field], container: Version, closed: bool) {
        self.fields_of(fields, container, closed, Item::Field);
    }

    fn fields_of(&mut self, fields: &[Field], container: Version, closed: bool, item: Item) {
        let mut names = BTreeSet::new();
        let mut last = container;
        for (i, f) in fields.iter().enumerate() {
            self.attrs(&f.attrs, item);
            if !names.insert(f.name.name.as_str()) {
                self.err(
                    f.name.span,
                    Code::Duplicate,
                    format!("field '{}' is declared twice", f.name.name),
                );
            }
            if let Some((n, s)) = f.ordinal
                && usize::from(n) != i + 1
            {
                self.err(
                    s,
                    Code::Number,
                    format!("field '{}' is at position {}, not {n}", f.name.name, i + 1),
                );
            }
            let since = self.since_attr(&f.attrs, container, f.span);
            if since < last {
                self.err(
                    f.span,
                    Code::Since,
                    format!(
                        "field '{}' comes after a field of a later minor: fields are only appended",
                        f.name.name
                    ),
                );
            }
            last = last.max(since);
            if since > container {
                if closed {
                    self.err(
                        f.span,
                        Code::Since,
                        "a closed type never changes within its major",
                    );
                } else if !f.ty.optional {
                    self.err(
                        f.span,
                        Code::Since,
                        format!(
                            "field '{}' is newer than its container, so it must be optional",
                            f.name.name
                        ),
                    );
                }
            }
            if ast::has_attr(&f.attrs, "format") {
                self.format_json(&f.ty);
            }
            if ast::has_attr(&f.attrs, "nonzero") && !matches!(f.ty.base, BaseType::Int(_)) {
                self.err(
                    f.ty.span,
                    Code::Attribute,
                    "[nonzero] stands only on an integer type, u8 to u64 or i8 to i64, written in the field, optional or not",
                );
            }
            self.ty(&f.ty, since, false);
        }
    }

    fn format_json(&mut self, t: &Type) {
        if !matches!(t.base, BaseType::String(_)) {
            self.err(
                t.span,
                Code::Attribute,
                "[format(json)] stands only on string<N>",
            );
        }
    }

    fn arms(&mut self, span: Span, arms: &[Arm], container: Version, closed: bool) {
        let mut names = BTreeSet::new();
        let mut rust = BTreeMap::new();
        let mut numbers = BTreeSet::new();
        let mut any = false;
        for a in arms {
            let (ordinal, s) = match a {
                Arm::Arm {
                    attrs,
                    ordinal,
                    name,
                    ty,
                    span,
                    ..
                } => {
                    any = true;
                    self.attrs(attrs, Item::Arm);
                    if !names.insert(name.name.as_str()) {
                        self.err(
                            name.span,
                            Code::Duplicate,
                            format!("arm '{}' is declared twice", name.name),
                        );
                    } else if let Some(o) = rust.insert(camel(&name.name), name.name.clone()) {
                        self.err(
                            name.span,
                            Code::Duplicate,
                            format!(
                                "arms '{}' and '{o}' both become the Rust name {}",
                                name.name,
                                camel(&name.name)
                            ),
                        );
                    }
                    let since = self.since_attr(attrs, container, *span);
                    if since > container && closed {
                        self.err(
                            *span,
                            Code::Since,
                            "a closed type never changes within its major",
                        );
                    }
                    if ast::has_attr(attrs, "format") {
                        self.format_json(ty);
                    }
                    self.ty(ty, since, false);
                    (*ordinal, *span)
                }
                Arm::Reserved { ordinal, span } => (*ordinal, *span),
            };
            if !numbers.insert(ordinal) {
                self.err(s, Code::Number, format!("arm @{ordinal} is used twice"));
            }
        }
        if closed && !any {
            self.err(span, Code::Type, "a closed union needs an arm");
        }
    }

    fn values(
        &mut self,
        values: &[Value],
        flags: bool,
        width: IntType,
        container: Version,
        closed: bool,
    ) {
        let mut names = BTreeSet::new();
        let mut rust = BTreeMap::new();
        let mut numbers = BTreeSet::new();
        let (_, max) = width.range();
        for v in values {
            let (lit, span) = match v {
                Value::Value {
                    attrs,
                    name,
                    value,
                    span,
                    ..
                } => {
                    self.attrs(attrs, Item::Value);
                    if !names.insert(name.name.as_str()) {
                        self.err(
                            name.span,
                            Code::Duplicate,
                            format!("value '{}' is declared twice", name.name),
                        );
                    } else if let Some(o) = rust.insert(camel(&name.name), name.name.clone()) {
                        self.err(
                            name.span,
                            Code::Duplicate,
                            format!(
                                "values '{}' and '{o}' both become the Rust name {}",
                                name.name,
                                camel(&name.name)
                            ),
                        );
                    }
                    let since = self.since_attr(attrs, container, *span);
                    if since > container && closed {
                        self.err(
                            *span,
                            Code::Since,
                            "a closed type never changes within its major",
                        );
                    }
                    (value, *span)
                }
                Value::Reserved { value, span } => (value, *span),
            };
            match lit.value {
                Some(n) if (0..=max).contains(&n) => {
                    if flags && n.count_ones() != 1 {
                        self.err(lit.span, Code::Number, "a flag's value is a single bit");
                    }
                    if !numbers.insert(n) {
                        self.err(span, Code::Number, format!("value {n} is used twice"));
                    }
                }
                _ => self.err(
                    lit.span,
                    Code::Number,
                    format!("a value of 0 to {max}, for {}", width.word()),
                ),
            }
        }
    }

    /// A type expression used by an item whose effective `since` is
    /// `since`: references resolve, bounds are in range, and capability
    /// and slot types are well formed (rules 6, 7 and 13).
    fn ty(&mut self, t: &Type, since: Version, element: bool) {
        match &t.base {
            BaseType::String(b) | BaseType::Bytes(b) => self.bound(b, u64::from(u32::MAX), since),
            BaseType::Seq(e, b) => {
                self.bound(b, u64::from(u32::MAX), since);
                self.ty(e, since, true);
            }
            BaseType::Array(e, b) => {
                self.bound(b, 65_535, since);
                self.ty(e, since, true);
            }
            BaseType::Cap(..) | BaseType::Session => {
                if element {
                    self.err(
                        t.span,
                        Code::Capability,
                        "a capability can't be a sequence's or an array's element",
                    );
                }
                // A [kernel] interface's methods take capability addresses
                // in the caller's space, never capabilities (ADR 0066,
                // rule 1; call-language.md, "Capability types").
                if self.kernel() {
                    self.err(
                        t.span,
                        Code::Capability,
                        "a [kernel] interface takes slot<...>, not cap<...>: its calls name capabilities by address",
                    );
                }
                // `cap<session>` names no interface to check.
                if let BaseType::Cap(r, quals) = &t.base {
                    // A transferred endpoint is a session capability, typed
                    // by the interface served on it (ADR 0066, rule 1;
                    // call-language.md, "Capability types").
                    if r.name == "aspis.kernel.endpoint" {
                        self.err(
                            r.span,
                            Code::Capability,
                            "a transferred endpoint is a session: write cap<I/M>, the interface served on it, not cap<aspis.kernel.endpoint/...>",
                        );
                    }
                    self.cap(r, quals);
                }
            }
            BaseType::Slot(r, quals) => {
                if !self.kernel() {
                    self.err(
                        t.span,
                        Code::Capability,
                        "slot<...> stands only in [kernel] interfaces",
                    );
                }
                if element {
                    self.err(
                        t.span,
                        Code::Capability,
                        "a slot can't be a sequence's or an array's element",
                    );
                }
                if !is_kernel_object(&r.name) && !KERNEL_NO_OBJECT.contains(&r.name.as_str()) {
                    self.err(
                        r.span,
                        Code::Capability,
                        "a slot names a kernel object's interface, aspis.kernel.*",
                    );
                }
                self.cap(r, quals);
            }
            BaseType::Ref(r) => match self.model.resolve(self.u, r) {
                Some(id) => {
                    if id.unit == self.u {
                        let target = since_of(&self.model.member(id).attrs, self.base);
                        if target > since {
                            self.err(
                                r.name.span,
                                Code::Since,
                                format!("'{}' is newer than what uses it", r.name.name),
                            );
                        }
                    }
                }
                None => {
                    let what = if self.unit.objects.contains_key(&r.name.name) {
                        "is an object type, which no field may hold"
                    } else if self.unit.consts.contains_key(&r.name.name)
                        || self.unit.errors.contains_key(&r.name.name)
                    {
                        "isn't a type"
                    } else {
                        "names no declared or imported type"
                    };
                    self.err(
                        r.name.span,
                        Code::Reference,
                        format!("'{}' {what}", r.name.name),
                    );
                }
            },
            _ => {}
        }
    }

    fn bound(&mut self, b: &Bound, max: u64, since: Version) {
        let (value, span) = match b {
            Bound::Lit(l) => (l.value, l.span),
            Bound::Const(c) => match self.unit.consts.get(&c.name) {
                Some(&m) => {
                    let target = since_of(&self.members()[m].attrs, self.base);
                    if target > since {
                        self.err(
                            c.span,
                            Code::Since,
                            format!("'{}' is newer than what uses it", c.name),
                        );
                    }
                    (self.model.bound(self.u, b), c.span)
                }
                None => {
                    self.err(
                        c.span,
                        Code::Reference,
                        format!("'{}' names no constant", c.name),
                    );
                    return;
                }
            },
        };
        if !value.is_some_and(|v| v >= 1 && v <= i128::from(max)) {
            self.err(span, Code::Type, format!("a bound is 1 to {max}"));
        }
    }

    /// A capability's interface and qualifiers ("Capability types"). A
    /// session capability's interface isn't resolved. A kernel object's is
    /// checked against ADR 0070's well-known table, not by loading its
    /// file: the name must be bound there to a kernel interface number,
    /// and the major must be 1, the only one (rule 5). So no `use` line is
    /// needed, and no file is read.
    fn cap(&mut self, r: &IfaceRef, quals: &[(ast::CapQual, Span)]) {
        if KERNEL_NO_OBJECT.contains(&r.name.as_str()) {
            self.err(
                r.span,
                Code::Capability,
                format!(
                    "{} names no kernel object: the library runs its methods, and no capability names it",
                    r.name
                ),
            );
        } else if is_kernel_object(&r.name) {
            if layout::kernel_number(&r.name).is_none() {
                self.err(
                    r.span,
                    Code::Reference,
                    format!(
                        "{} isn't a kernel interface: ADR 0070's well-known table binds no such name (rule 5)",
                        r.name
                    ),
                );
            } else if r.major != 1 {
                self.err(
                    r.span,
                    Code::Reference,
                    format!("{} has one major, 1", r.name),
                );
            }
        }
        let mut seen = BTreeSet::new();
        for (q, s) in quals {
            if !seen.insert(*q) {
                self.err(
                    *s,
                    Code::Capability,
                    format!("'{}' is given twice", q.word()),
                );
            }
            if !is_kernel_object(&r.name) {
                self.err(*s, Code::Capability, "rights qualifiers stand only on a kernel object's capability, aspis.kernel.*: a session capability's rights are computed");
            } else if *q == ast::CapQual::Immutable && r.name != "aspis.kernel.memory" {
                self.err(
                    *s,
                    Code::Capability,
                    "'immutable' stands only on aspis.kernel.memory",
                );
            }
        }
    }

    fn method(
        &mut self,
        m: &Member,
        method: &ast::Method,
        since: Version,
        declared: &[(String, Span)],
        used: &mut BTreeSet<String>,
    ) {
        let kernel = self.kernel();
        let local = self.unit.is_local();
        for a in &m.attrs {
            let name = a.name.name.as_str();
            if (name == "requires" || name == "static") && !kernel {
                self.err(
                    a.span,
                    Code::Attribute,
                    format!("[{name}] stands only on a method of a [kernel] interface"),
                );
            }
            if name == "oneway" && !local {
                self.err(
                    a.span,
                    Code::Attribute,
                    "[oneway] stands only on a method of a [local] interface",
                );
            }
        }
        let oneway = ast::has_attr(&m.attrs, "oneway");
        if oneway && (method.results.is_some() || !method.errors.is_empty()) {
            self.err(
                method.name.span,
                Code::Attribute,
                "a [oneway] method has no results and no error(...) list",
            );
        }
        let stream = method.results.as_ref().and_then(|r| r.stream.as_ref());
        let lossy = ast::has_attr(&m.attrs, "lossy");
        let coalescing = ast::has_attr(&m.attrs, "coalescing");
        if (lossy || coalescing) && stream.is_none() {
            self.err(
                method.name.span,
                Code::Attribute,
                "[lossy] and [coalescing] stand only on a stream method",
            );
        }
        if lossy && coalescing {
            self.err(
                method.name.span,
                Code::Attribute,
                "a stream is [lossy] or [coalescing], not both",
            );
        }
        // Groups (rule 10).
        if let Some(a) = ast::attr(&m.attrs, "group") {
            for g in a.args.iter().flatten() {
                if let AttrArg::Member(g, s) = g {
                    if declared.iter().any(|(d, _)| d == g) {
                        used.insert(g.clone());
                    } else {
                        self.err(
                            *s,
                            Code::Group,
                            format!("group '{g}' isn't declared in the header's groups(...)"),
                        );
                    }
                }
            }
        }
        // Errors (rule 11).
        let mut listed = BTreeSet::new();
        for e in &method.errors {
            if !self.unit.errors.contains_key(&e.name) {
                self.err(
                    e.span,
                    Code::ErrorList,
                    format!(
                        "'{}' isn't an error of this interface: system errors are never listed",
                        e.name
                    ),
                );
            } else if !listed.insert(e.name.as_str()) {
                self.err(
                    e.span,
                    Code::ErrorList,
                    format!("'{}' is listed twice", e.name),
                );
            }
        }
        // Parameters and results are open structs.
        let mut names = BTreeSet::new();
        for p in &method.params {
            names.insert(p.name.name.as_str());
        }
        self.fields(&method.params, since, false);
        if let Some(r) = &method.results {
            match &r.kind {
                ResultsKind::Fields(fs) => self.fields(fs, since, false),
                ResultsKind::Single(t) => self.ty(t, since, false),
                ResultsKind::None => {}
            }
            if let Some(s) = &r.stream {
                // Rule 9: a resume parameter, `after: u64?`, as old as the
                // method, so every minor that has the method can resume it.
                let after = method.params.iter().find(|p| {
                    p.name.name == "after"
                        && p.ty.optional
                        && p.ty.base == BaseType::Int(IntType::U64)
                });
                match after {
                    None => self.err(s.name.span, Code::Stream, "a stream method needs the parameter 'after: u64?', so the binding can resume it"),
                    Some(p) if since_of(&p.attrs, since) > since => self.err(
                        p.span,
                        Code::Since,
                        "a stream method's 'after: u64?' is as old as the method: every minor that has the method resumes it",
                    ),
                    Some(_) => {}
                }
                match self.model.resolve(self.u, s) {
                    Some(id) => {
                        if !matches!(self.model.member(id).kind, MemberKind::Struct { .. }) {
                            self.err(
                                s.name.span,
                                Code::Stream,
                                "a stream's item type is a struct",
                            );
                        }
                        // The item is as old as the method, as any type a
                        // field names is (rule 5). An imported item is the
                        // `use` line's minor at every minor of this file.
                        if id.unit == self.u
                            && since_of(&self.model.member(id).attrs, self.base) > since
                        {
                            self.err(
                                s.name.span,
                                Code::Since,
                                format!(
                                    "'{}' is newer than what uses it: a stream's item is as old as its method",
                                    s.name.name
                                ),
                            );
                        }
                    }
                    None => self.err(
                        s.name.span,
                        Code::Reference,
                        format!("'{}' names no declared or imported type", s.name.name),
                    ),
                }
            }
        }
    }

    // ---- Type cycles (rule 6) ---------------------------------------------

    /// No type contains itself, through fields, arms, elements or aliases.
    /// Imported types can't reach back, so only local types are walked.
    fn cycles(&mut self) {
        if !self.diags.is_empty() {
            return;
        }
        let model = self.model;
        let u = self.u;
        let mut done = BTreeSet::new();
        for (i, m) in self.members().iter().enumerate() {
            if !m.is_type() || done.contains(&i) {
                continue;
            }
            // An iterative depth-first walk: each entry is a type and the
            // index of its next reference.
            let mut path: Vec<(usize, Vec<usize>, usize)> = Vec::new();
            let refs = |i: usize| {
                let mut v = Vec::new();
                layout::for_each_ref(model, TypeId { unit: u, member: i }, &mut |d| {
                    if d.unit == u {
                        v.push(d.member)
                    }
                });
                v
            };
            path.push((i, refs(i), 0));
            while let Some((top, deps, next)) = path.last_mut() {
                let top = *top;
                let Some(&d) = deps.get(*next) else {
                    done.insert(top);
                    path.pop();
                    continue;
                };
                *next += 1;
                if done.contains(&d) {
                    continue;
                }
                if path.iter().any(|(p, _, _)| *p == d) {
                    let name = self.members()[d]
                        .name()
                        .map(|n| n.name.clone())
                        .unwrap_or_default();
                    let span = self.members()[d].span;
                    self.err(
                        span,
                        Code::Type,
                        format!(
                            "type '{name}' contains itself: recursive types aren't in edition 2026"
                        ),
                    );
                    return;
                }
                path.push((d, refs(d), 0));
            }
        }
    }

    // ---- Rules that need the layout ---------------------------------------

    fn with_layout(&mut self) {
        let model = self.model;
        let u = self.u;
        let base = self.base;
        let mut types = Types::new(model);
        let members = self.members();
        // The declared types that the object attributes checked so far hold.
        let mut cedar = BTreeSet::new();
        // What each declared type in one adds to a request.
        let mut reaches = BTreeMap::new();
        for (i, m) in members.iter().enumerate() {
            let since = since_of(&m.attrs, base);
            let closed = ast::has_attr(&m.attrs, "closed");
            if let MemberKind::Struct { .. } | MemberKind::Union { .. } | MemberKind::Alias { .. } =
                &m.kind
            {
                // Each declared type is the top of its own rule, so its
                // value walkers and samples start there.
                let t = types.named(TypeId { unit: u, member: i });
                let name = m.name().map(|n| n.name.as_str()).unwrap_or_default();
                self.depth(m.span, &format!("type '{name}'"), t.depth);
                if t.max > layout::MAX_REPLY {
                    self.err(
                        m.span,
                        Code::Size,
                        format!(
                            "type '{name}' may reach {} octets, over {}: no message could hold it",
                            t.max,
                            layout::MAX_REPLY
                        ),
                    );
                }
            }
            match &m.kind {
                MemberKind::Struct { name, fields } => {
                    for f in fields {
                        let t = types.base(u, &f.ty);
                        self.elements(&mut types, &f.ty);
                        if closed && t.open {
                            self.err(f.span, Code::Type, "a closed type holds no open struct or open union, which a later minor could grow");
                        }
                        self.new_member_caps(&f.attrs, since, &t, f.span);
                        // The Rust back end gives every struct of a
                        // [kernel] interface, carried or not, a plain form
                        // and its word layout (`crate::kernel`).
                        if self.kernel()
                            && let Some(why) = crate::kernel::field_problem(model, u, &f.ty)
                        {
                            self.err(f.span, Code::Type, format!("struct '{}''s field '{}' has no word layout, which every struct of a [kernel] interface has, carried or not: {why}", name.name, f.name.name));
                        }
                    }
                }
                MemberKind::Union { arms, .. } => {
                    for a in arms {
                        if let Arm::Arm {
                            attrs, ty, span, ..
                        } = a
                        {
                            let t = types.ty(u, ty);
                            self.elements(&mut types, ty);
                            if closed && t.open {
                                self.err(*span, Code::Type, "a closed type holds no open struct or open union, which a later minor could grow");
                            }
                            self.new_member_caps(attrs, since, &t, *span);
                        }
                    }
                }
                MemberKind::Alias { ty, .. } => self.elements(&mut types, ty),
                MemberKind::Object { name, fields } => {
                    let d = types.fields(u, fields, true).depth;
                    self.depth(m.span, &format!("object '{}'", name.name), d);
                    self.fits_a_request(&name.name, fields, d, &mut reaches);
                    for f in fields {
                        self.elements(&mut types, &f.ty);
                        if let Some(what) = self.not_cedar(&f.ty, &mut cedar) {
                            self.err(f.span, Code::Type, format!("attribute '{}' of object '{}' has no Cedar mapping (ADR 0085, rule 3): {what}", f.name.name, name.name));
                        }
                        if let Some(a) = ast::attr(&f.attrs, "entity")
                            && !self.holds_ids(&f.ty)
                        {
                            self.err(a.span, Code::Attribute, "[entity] stands on an attribute of type id or seq<id, N>, optional or not");
                        }
                    }
                }
                MemberKind::Error { fields, .. } => {
                    let all = fields.as_deref().unwrap_or(&[]);
                    let d = types.fields(u, all, true).depth;
                    let name = m.name().map(|n| n.name.as_str()).unwrap_or_default();
                    self.depth(m.span, &format!("error '{name}''s detail"), d);
                    for f in fields.iter().flatten() {
                        let t = types.base(u, &f.ty);
                        self.elements(&mut types, &f.ty);
                        if t.has_cap || t.has_slot {
                            self.err(f.span, Code::Capability, "errors carry no capabilities");
                        }
                    }
                }
                MemberKind::Method(method) => {
                    let name = &method.name.name;
                    let d = types.fields(u, &method.params, true).depth;
                    self.depth(method.name.span, &format!("method '{name}''s request"), d);
                    let mut all = method.params.clone();
                    if let Some(r) = &method.results {
                        let d = types.fields(u, &result_fields(r), true).depth;
                        self.depth(method.name.span, &format!("method '{name}''s reply"), d);
                        all.extend(result_fields(r));
                        if let Some(s) = &r.stream
                            && let Some(id) = model.resolve(u, s)
                        {
                            let t = types.named(id);
                            if t.has_cap || t.has_slot {
                                self.err(
                                    s.name.span,
                                    Code::Capability,
                                    "a stream item holds no capability",
                                );
                            }
                        }
                    }
                    for f in &all {
                        let t = types.base(u, &f.ty);
                        self.elements(&mut types, &f.ty);
                        self.new_member_caps(&f.attrs, since, &t, f.span);
                    }
                    if self.kernel() {
                        self.kernel_abi(m, method);
                    }
                }
                _ => {}
            }
        }
        if self.kernel() {
            self.kernel_codec_names();
        }
        self.sizes();
    }

    /// What Cedar can't hold in an object attribute's type, if anything,
    /// through aliases, structs and imports (ADR 0085, rule 3). `held`
    /// remembers the declared types already walked, for every attribute of
    /// the file, so the walk is linear in the declarations however structs
    /// nest: a type two attributes hold is reported at the first of them.
    fn not_cedar(&self, t: &'m Type, held: &mut BTreeSet<TypeId>) -> Option<String> {
        let model = self.model;
        // A type expression, its unit, and the declaration it stands in,
        // "" for the attribute itself. Type cycles are refused already,
        // and `held` would stop at one.
        let mut stack = Vec::from([(self.u, t, String::new())]);
        while let Some((u, t, place)) = stack.pop() {
            let what = match &t.base {
                BaseType::Bool
                | BaseType::Int(_)
                | BaseType::Id
                | BaseType::Uuid
                | BaseType::String(_) => continue,
                BaseType::Seq(e, _) if e.optional => "a sequence of optional elements",
                BaseType::Seq(e, _) => {
                    stack.push((u, e, place));
                    continue;
                }
                BaseType::Ref(r) => {
                    let Some(id) = model.resolve(u, r).filter(|id| held.insert(*id)) else {
                        continue;
                    };
                    let name = &r.name.name;
                    match &model.member(id).kind {
                        MemberKind::Alias { ty, .. } => {
                            stack.push((id.unit, ty, format!(", in alias '{name}'")));
                            continue;
                        }
                        MemberKind::Struct { fields, .. } => {
                            for f in fields.iter().rev() {
                                let field = &f.name.name;
                                if ast::has_attr(&f.attrs, "sensitive") {
                                    return Some(format!(
                                        "a [sensitive] field, '{field}' of struct '{name}'"
                                    ));
                                }
                                let place = format!(", in '{field}' of struct '{name}'");
                                stack.push((id.unit, &f.ty, place));
                            }
                            continue;
                        }
                        MemberKind::Union { .. } => {
                            return Some(format!("a union, '{name}'{place}"));
                        }
                        // An enum is a string, and flags are a set of them.
                        _ => continue,
                    }
                }
                BaseType::F32 | BaseType::F64 => "a float",
                BaseType::Bytes(_) => "bytes",
                BaseType::Array(..) => "an array",
                BaseType::Cap(..) | BaseType::Session => "a capability",
                BaseType::Slot(..) => "a slot",
            };
            return Some(format!("{what}{place}"));
        }
        None
    }

    /// Every object of a type must fit the request that asks about it, or no
    /// manager could ever have one decided (ADR 0085, rule 6): its number of
    /// attributes, the fields of each struct in one, and how deep they nest.
    /// `depth` is the object's own, by the layout's count.
    fn fits_a_request(
        &mut self,
        object: &str,
        fields: &'m [Field],
        depth: u32,
        held: &mut BTreeMap<TypeId, Reach<'m>>,
    ) {
        const WHY: &str = "no request about the object could be written (ADR 0085, rule 6)";
        let (n, max) = (fields.len(), MAX_ATTRIBUTES);
        if n > max {
            self.err(
                fields[max].span,
                Code::Limit,
                format!("object '{object}' has {n} attributes, over {max}: {WHY}"),
            );
        }
        // `reach` recurses once a level. Past the nesting limit there is an
        // error already.
        if depth as usize > self.nesting {
            return;
        }
        for f in fields {
            let r = self.reach(self.u, &f.ty, held);
            let name = &f.name.name;
            if r.levels > MAX_NESTING {
                self.err(f.span, Code::Limit, format!("attribute '{name}' of object '{object}' nests {} structs and sequences, over {}: {WHY}", r.levels, MAX_NESTING));
            }
            if let Some(wide) = r.wide {
                self.err(f.span, Code::Limit, format!("attribute '{name}' of object '{object}' holds struct '{wide}', of over {} fields: {WHY}", MAX_FIELDS));
            }
        }
    }

    /// What a type adds to a request. `held` remembers the declared types
    /// already walked, so the walk is linear in the declarations. It runs
    /// only when no type contains itself.
    fn reach(&self, u: usize, t: &'m Type, held: &mut BTreeMap<TypeId, Reach<'m>>) -> Reach<'m> {
        let id = match &t.base {
            BaseType::Seq(e, _) => {
                let r = self.reach(u, e, held);
                return Reach {
                    levels: r.levels + 1,
                    ..r
                };
            }
            BaseType::Ref(r) => self.model.resolve(u, r),
            _ => None,
        };
        let Some(id) = id else {
            return Reach::default();
        };
        if let Some(r) = held.get(&id) {
            return *r;
        }
        let r = match &self.model.member(id).kind {
            MemberKind::Alias { ty, .. } => self.reach(id.unit, ty, held),
            MemberKind::Struct { name, fields } => {
                let mut all = Reach {
                    levels: 0,
                    wide: (fields.len() > MAX_FIELDS).then_some(name.name.as_str()),
                };
                for f in fields {
                    let r = self.reach(id.unit, &f.ty, held);
                    all.levels = all.levels.max(r.levels);
                    all.wide = all.wide.or(r.wide);
                }
                all.levels += 1;
                all
            }
            _ => Reach::default(),
        };
        held.insert(id, r);
        r
    }

    /// Whether a type is `id` or a sequence of them, through aliases.
    fn holds_ids(&self, t: &'m Type) -> bool {
        match self.behind(self.u, t) {
            Some((_, BaseType::Id)) => true,
            Some((u, BaseType::Seq(e, _))) => {
                !e.optional && matches!(self.behind(u, e), Some((_, BaseType::Id)))
            }
            _ => false,
        }
    }

    /// What a type expression is behind its aliases, and the unit it is
    /// written in. It runs only when no type contains itself.
    fn behind(&self, mut u: usize, mut t: &'m Type) -> Option<(usize, &'m BaseType)> {
        while let BaseType::Ref(r) = &t.base {
            let id = self.model.resolve(u, r)?;
            let MemberKind::Alias { ty, .. } = &self.model.member(id).kind else {
                break;
            };
            (u, t) = (id.unit, ty);
        }
        Some((u, &t.base))
    }

    /// No two methods of a `[kernel]` interface make codec functions of
    /// one name in its generated `buffer` module
    /// (`crate::kernel::codec_names`): a stream `m`'s item decoder,
    /// `decode_m_item`, is also a method `m_item`'s result decoder.
    fn kernel_codec_names(&mut self) {
        let mut seen: BTreeMap<String, String> = BTreeMap::new();
        for m in self.members() {
            let MemberKind::Method(method) = &m.kind else {
                continue;
            };
            for f in crate::kernel::codec_names(self.model, &self.kernel, self.u, method) {
                if let Some(other) = seen.get(&f) {
                    self.err(
                        method.name.span,
                        Code::Type,
                        format!(
                            "method '{}''s codec `{f}` is also method '{other}''s: the generated buffer module would define it twice",
                            method.name.name
                        ),
                    );
                } else {
                    seen.insert(f, method.name.name.clone());
                }
            }
        }
    }

    /// A `[kernel]` method's parameters and results travel as words, in
    /// K28's regions, or as the one buffer-borne value of each direction,
    /// and are optional only as a slot, a deadline or a stream's resume
    /// position (`crate::kernel`; ADR 0059, rule 5). A `[static]` method
    /// names no object, so no rights stand on it.
    ///
    /// A method's `In` and `Out` freeze with it: the library a newer kernel
    /// carries is called by programs built against the method's first
    /// minor (ADR 0059, rules 5 and 6; kernel specification, "The entry
    /// table"). So no parameter or result field is newer than its method,
    /// and no error with detail fields, which `Out` carries, is newer than
    /// a method that lists it, or has a field newer than itself. A new
    /// shape is a new method.
    fn kernel_abi(&mut self, m: &Member, method: &ast::Method) {
        let model = self.model;
        let u = self.u;
        let stream = method.results.as_ref().and_then(|r| r.stream.as_ref());
        let since = since_of(&m.attrs, self.base);
        for p in &method.params {
            if since_of(&p.attrs, since) > since {
                self.err(
                    p.span,
                    Code::Since,
                    format!("parameter '{}' is newer than its [kernel] method, whose request's layout freezes with it: a new shape is a new method", p.name.name),
                );
            }
        }
        if let Some(ast::Results {
            kind: ast::ResultsKind::Fields(fs),
            ..
        }) = &method.results
        {
            for f in fs {
                if since_of(&f.attrs, since) > since {
                    self.err(
                        f.span,
                        Code::Since,
                        format!("result '{}' is newer than its [kernel] method, whose reply's layout freezes with it: a new shape is a new method", f.name.name),
                    );
                }
            }
        }
        for e in &method.errors {
            let Some(em) = self
                .members()
                .iter()
                .find(|x| matches!(&x.kind, MemberKind::Error { name, .. } if name.name == e.name))
            else {
                continue;
            };
            let MemberKind::Error { code, fields, .. } = &em.kind else {
                continue;
            };
            // The library's mask of declared codes is a u64: a code past
            // it would come back as `aspis.rpc`'s `internal`.
            if code.value.is_some_and(|c| !(0..64).contains(&c)) {
                self.err(
                    e.span,
                    Code::Type,
                    format!("error '{}''s code is past 63: a [kernel] method's mask of declared codes is one 64-bit word", e.name),
                );
            }
            let Some(fields) = fields else {
                continue;
            };
            if fields.is_empty() {
                continue;
            }
            // Each detail field is one word of the method's `Out`: a word
            // type, or an optional integer whose 0 means none.
            for f in fields {
                let word = crate::kernel::is_word(model, u, &f.ty)
                    || (f.ty.optional && matches!(f.ty.base, BaseType::Int(_)));
                if !word {
                    self.err(
                        f.span,
                        Code::Type,
                        format!("error '{}''s detail field '{}' isn't one word: a [kernel] method's reply carries each detail field in one word of its `Out`, as an integer, a bool, an enum, a flags type, or an optional integer whose 0 means none", e.name, f.name.name),
                    );
                }
            }
            let esince = since_of(&em.attrs, self.base);
            if esince > since {
                self.err(
                    e.span,
                    Code::Since,
                    format!("error '{}' has detail fields, which the [kernel] method's reply carries, and is newer than the method: its reply's layout would change", e.name),
                );
            }
            if fields.iter().any(|f| since_of(&f.attrs, esince) > esince) {
                self.err(
                    e.span,
                    Code::Since,
                    format!("error '{}' has a detail field newer than itself, which would change the [kernel] method's reply", e.name),
                );
            }
        }
        if ast::has_attr(&m.attrs, "static")
            && let Some(a) = ast::attr(&m.attrs, "requires")
        {
            self.err(
                a.span,
                Code::Attribute,
                "a [static] method names no object, so it requires no rights",
            );
        }
        let dir = |c: &mut Self, request: bool, fields: Vec<(Span, &str, Type, bool)>| {
            use crate::kernel::{Pass, Region};
            let what = if request { "request" } else { "reply" };
            let mut buffer = 0;
            // K28's regions: a message, a delivery and receive slots.
            let mut regions = [0usize; 3];
            for (span, name, ty, ok_optional) in fields {
                if ty.optional && !ok_optional {
                    c.err(span, Code::Type, format!("'{name}': a [kernel] call's optional is a slot, `deadline: u64?`, or a stream method's `after: u64?`"));
                    continue;
                }
                match crate::kernel::classify(model, &c.kernel, u, &ty) {
                    Ok(Pass::Buffer(_)) => {
                        buffer += 1;
                        let max = crate::kernel::max_octets(model, &c.kernel, u, &ty);
                        if max > crate::kernel::BUFFER_ROOM {
                            c.err(span, Code::Size, format!("'{name}' may take {max} octets of the IPC buffer, over the {} a [kernel] call's value may fill", crate::kernel::BUFFER_ROOM));
                        }
                    }
                    Ok(Pass::Region(r)) => {
                        let (i, way) = match r {
                            Region::Message => (0, true),
                            Region::Delivery => (1, false),
                            Region::ReceiveSlots => (2, true),
                        };
                        regions[i] += 1;
                        if way != request {
                            c.err(
                                span,
                                Code::Type,
                                format!(
                                    "'{name}' is K28's {r:?} region, which travels only in a {}",
                                    if way { "request" } else { "reply" }
                                ),
                            );
                        }
                        if let Some(want) = crate::kernel::region_problem(model, u, &ty, r) {
                            c.err(span, Code::Type, format!("'{name}' names K28's {r:?} region by its type's name, but {want}"));
                        }
                    }
                    Ok(Pass::Words(_)) => {}
                    Err(why) => c.err(
                        span,
                        Code::Type,
                        format!("'{name}' can't travel in a [kernel] call: {why}"),
                    ),
                }
            }
            if buffer > 1 {
                c.err(
                    method.name.span,
                    Code::Type,
                    format!("method '{}''s {what} has {buffer} values for the IPC buffer: a [kernel] call carries at most one each way", method.name.name),
                );
            }
            if regions.iter().any(|&n| n > 1) {
                c.err(
                    method.name.span,
                    Code::Type,
                    format!("method '{}''s {what} names one of K28's regions twice: each has one place in the IPC buffer", method.name.name),
                );
            }
            // A message's or a delivery's data fills the message area,
            // where a buffer-borne value goes too.
            if buffer > 0 && regions[0] + regions[1] > 0 {
                c.err(
                    method.name.span,
                    Code::Type,
                    format!("method '{}''s {what} has a message or a delivery and a value for the IPC buffer: both fill the buffer's message area", method.name.name),
                );
            }
        };
        let params = method
            .params
            .iter()
            .map(|p| {
                let ok = crate::kernel::optional_ok(model, u, p, stream.is_some());
                (p.span, p.name.name.as_str(), p.ty.clone(), ok)
            })
            .collect();
        dir(self, true, params);
        if let Some(r) = &method.results {
            let span = method.name.span;
            let results: Vec<(String, Type)> = crate::kernel::results(&r.kind);
            let fields = results
                .iter()
                .map(|(n, t)| {
                    (
                        span,
                        n.as_str(),
                        t.clone(),
                        crate::kernel::is_word(model, u, t),
                    )
                })
                .collect();
            dir(self, false, fields);
            if let Some(s) = stream
                && let Some(id) = model.resolve(u, s)
                && let MemberKind::Struct { fields, .. } = &model.member(id).kind
            {
                for f in fields {
                    if let Some(why) =
                        crate::kernel::buffer_problem(model, &self.kernel, id.unit, &f.ty)
                    {
                        self.err(s.name.span, Code::Type, format!("a kernel stream's item travels in the IPC buffer, but its field '{}' can't: {why}", f.name.name));
                    }
                }
                // The library reads a long item in pieces, resumed by the
                // octets of its last field (kernel specification, "The log
                // ring"; `rust::kernel`'s stream glue).
                let last_octets = fields.last().is_some_and(|f| {
                    crate::kernel::deref_base(model, id.unit, &f.ty)
                        .is_some_and(|b| matches!(b, BaseType::String(_) | BaseType::Bytes(_)))
                });
                if !last_octets {
                    self.err(s.name.span, Code::Type, "a kernel stream's item ends in a string or bytes, which the library reads in pieces");
                }
                // Each piece repeats the item's other fields and its last
                // field's length word, which the runtime reads from the
                // piece's area before the octets (`<m>_item_prefix`): they
                // fit in it with room for a word of octets.
                if let Some((_, init)) = fields.split_last() {
                    let prefix = init.iter().fold(16u64, |a, f| {
                        a.saturating_add(crate::kernel::max_octets(
                            model,
                            &self.kernel,
                            id.unit,
                            &f.ty,
                        ))
                    });
                    if prefix > crate::kernel::BUFFER_ROOM {
                        self.err(s.name.span, Code::Size, format!("a kernel stream's item repeats its other fields and its last field's length word in every piece: they may take {} octets, with a word of octets, over the {} of a piece", prefix, crate::kernel::BUFFER_ROOM));
                    }
                }
                // The runtime puts an item's pieces together in a scratch of
                // the item's largest size (`<M>_ITEM_MAX`), which its stream
                // handle holds inline.
                let whole = fields.iter().fold(0u64, |a, f| {
                    a.saturating_add(crate::kernel::max_octets(
                        model,
                        &self.kernel,
                        id.unit,
                        &f.ty,
                    ))
                });
                if whole > crate::kernel::STREAM_ITEM_MAX {
                    self.err(s.name.span, Code::Size, format!("a kernel stream's item may take {whole} octets at its largest, over the {} a [kernel] stream's item may take whole: the runtime's stream handle holds the whole item", crate::kernel::STREAM_ITEM_MAX));
                }
            }
            // A kernel stream's call takes only its resume position, and
            // returns only the stream: the glue reads one item a call.
            if stream.is_some() {
                let only_after = matches!(
                    &method.params[..],
                    [p] if p.name.name == "after"
                        && p.ty.optional
                        && matches!(p.ty.base, BaseType::Int(ast::IntType::U64))
                );
                if !only_after {
                    self.err(method.name.span, Code::Type, format!("kernel stream method '{}' takes one parameter, `after: u64?`, its resume position", method.name.name));
                }
                if !matches!(r.kind, ast::ResultsKind::None) {
                    self.err(method.name.span, Code::Type, format!("kernel stream method '{}' returns only its stream: the library reads one item a call, and no other result", method.name.name));
                }
                // A stream is read from an object's capability: its handle
                // keeps the capability's address for every read.
                if let Some(a) = ast::attr(&m.attrs, "static") {
                    self.err(a.span, Code::Attribute, format!("kernel stream method '{}' reads an object's stream, so it isn't [static]", method.name.name));
                }
            }
        }
        // Every word of the method's `In` and `Out`, its error detail
        // words included, has a name of its own: the back end makes a
        // struct field of each.
        let results: Vec<(String, Type)> = method
            .results
            .as_ref()
            .map(|r| crate::kernel::results(&r.kind))
            .unwrap_or_default();
        let ins = crate::kernel::in_words(model, &self.kernel, u, &method.params, stream.is_some());
        let mut outs = crate::kernel::out_words(model, &self.kernel, u, &results, stream.is_some());
        for e in &method.errors {
            if let Some(MemberKind::Error {
                fields: Some(fs), ..
            }) = self
                .members()
                .iter()
                .map(|x| &x.kind)
                .find(|k| matches!(k, MemberKind::Error { name, .. } if name.name == e.name))
            {
                outs.extend(fs.iter().map(|f| format!("{}_{}", e.name, f.name.name)));
            }
        }
        for (what, words) in [("request", ins), ("reply", outs)] {
            let mut seen = BTreeSet::new();
            for w in &words {
                if !seen.insert(w.as_str()) {
                    self.err(
                        method.name.span,
                        Code::Type,
                        format!("method '{}''s {what} words name '{w}' twice: a flattened struct's field, a parameter, an error's detail field or a stream's word collide", method.name.name),
                    );
                }
            }
        }
    }

    /// No capability or slot inside a sequence's or an array's element,
    /// directly or nested (rule 6). And no element that encodes to zero
    /// octets, such as a closed struct with no fields: a decoder's work
    /// would follow a count the sender picks, not the input's length. In a
    /// `[kernel]` interface, no element that is an array longer than
    /// [`crate::kernel::MAX_DEFAULT_ARRAY`].
    fn elements(&mut self, types: &mut Types<'_>, t: &Type) {
        match &t.base {
            BaseType::Seq(e, _) | BaseType::Array(e, _) => {
                let f = types.ty(self.u, e);
                if f.has_cap || f.has_slot {
                    self.err(
                        e.span,
                        Code::Capability,
                        "a sequence's or an array's element holds no capability or slot",
                    );
                }
                if f.min == 0 {
                    self.err(
                        e.span,
                        Code::Type,
                        "a sequence's or an array's element encodes to at least one octet",
                    );
                }
                // A [kernel] interface's plain values are Rust arrays and
                // `idl_rt::kernel` sequences, whose elements need a
                // `Default`, which core gives only short arrays.
                if self.kernel()
                    && let Some(n) = crate::kernel::long_array(self.model, self.u, e)
                {
                    self.err(
                        e.span,
                        Code::Type,
                        format!(
                            "a [kernel] sequence's or array's element is an array of at most {} elements, not {n}: Rust gives a longer one no Default",
                            crate::kernel::MAX_DEFAULT_ARRAY
                        ),
                    );
                }
                self.elements(types, e);
            }
            _ => {}
        }
    }

    /// A value nests at most [`crate::Limits::nesting`] deep, counted
    /// through named types ("Types", Limits), so every value walker's
    /// recursion is bounded (ADR 0068, rule 5).
    fn depth(&mut self, span: Span, what: &str, depth: u32) {
        if depth as usize > self.nesting {
            self.err(
                span,
                Code::Limit,
                format!(
                    "{what} nests {depth} deep, over {}: each type expression is a level, through named types",
                    self.nesting
                ),
            );
        }
    }

    /// A field or arm newer than its container holds no capability:
    /// preserved octets never do ("Rules for readers").
    fn new_member_caps(&mut self, attrs: &[Attr], container: Version, t: &Facts, span: Span) {
        if since_of(attrs, container) > container && (t.has_cap || t.has_slot) {
            self.err(span, Code::Capability, "a field or arm added in a minor holds no capability: new capabilities come with new methods");
        }
    }

    /// Worst-case sizes and capability counts (rules 7 and 8).
    fn sizes(&mut self) {
        let layout = layout::compute(self.model, self.u);
        let kernel = self.kernel();
        for ml in &layout.methods {
            let span = match &self.members()[ml.member].kind {
                MemberKind::Method(m) => m.name.span,
                _ => self.members()[ml.member].span,
            };
            let name = &ml.name;
            if ml.request.max > layout::MAX_REQUEST {
                self.err(
                    span,
                    Code::Size,
                    format!(
                        "method '{name}''s request may reach {} octets, over {}",
                        ml.request.max,
                        layout::MAX_REQUEST
                    ),
                );
            }
            self.caps(span, name, "request", ml.request, kernel);
            if let Some(r) = ml.reply {
                if r.max > layout::MAX_REPLY {
                    self.err(
                        span,
                        Code::Size,
                        format!(
                            "method '{name}''s reply may reach {} octets, over {}",
                            r.max,
                            layout::MAX_REPLY
                        ),
                    );
                }
                self.caps(span, name, "reply", r, kernel);
            }
            if let Some(s) = ml.stream
                && s.item_max > layout::MAX_ITEM
            {
                self.err(
                    span,
                    Code::Size,
                    format!(
                        "method '{name}''s stream item may reach {} octets, over {}",
                        s.item_max,
                        layout::MAX_ITEM
                    ),
                );
            }
        }
        for el in &layout.errors {
            if el.detail.max > layout::MAX_DETAIL {
                let span = self.members()[el.member].span;
                self.err(span, Code::Size, format!("an error's detail may reach {} octets, over {}: the envelope must stay within 768", el.detail.max, layout::MAX_DETAIL));
            }
        }
    }

    fn caps(&mut self, span: Span, name: &str, dir: &str, b: layout::Body, kernel: bool) {
        if b.caps > layout::MAX_CAPS {
            self.err(span, Code::Capability, format!("method '{name}''s {dir} may carry {} capabilities: at most 3 (a builder session carries more)", b.caps));
        } else if b.may_spill && !kernel && b.caps > layout::MAX_CAPS - 1 {
            self.err(span, Code::Capability, format!("method '{name}''s {dir} may spill, so it carries at most 2 capabilities, not {}", b.caps));
        }
    }
}
