// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Writing AuthZEN requests (ADR 0085, rules 3, 6 and 7).
//!
//! Everything goes through [`JsonWriter`], which escapes each string, so a
//! value can't end its string and begin a member. The first problem sticks:
//! nothing is written after it, and the whole request is refused.

use core::fmt::Write as _;

use aspis_object_id::{ObjectId, Uuid};
use idl_rt::{
    json::JsonWriter,
    names::{ActionTarget, is_member_name, is_name, parse_action_ref},
    wire::is_text,
};

use crate::{
    Channel, Context, Entity, MAX_ATTRIBUTES, MAX_EVALUATIONS, MAX_NESTING, MAX_PAGE_TOKEN,
    MAX_PARENTS, MAX_SCOPES, MAX_STRING, MAX_TEXT, MAX_VALUES, PRINCIPAL, Principal, Semantic,
};

/// Why there is no request. The caller asks nothing, and treats that as no:
/// it refuses the bind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum WriteError {
    /// The buffer is too short. One of [`MAX_TEXT`] octets takes every
    /// request there can be.
    Full,
    /// A name isn't one: an object type, an action (which is a method's,
    /// never a group's or `*`), or an attribute, a field, an enum's value or
    /// a flag. Or one object has the same name twice.
    Name,
    /// A string holds U+0000 or a noncharacter, which no string of ASPIS's
    /// holds. It isn't replaced, because then the PDP would judge another
    /// value.
    Text,
    /// An integer over 2^63 - 1, which Cedar has no number for.
    Number,
    /// Over a limit: a batch of none or of more than [`MAX_EVALUATIONS`],
    /// too many scopes, parents, attributes or fields, structs and
    /// sequences nested too deep, a page token that is empty or too long, a
    /// string of more than [`MAX_STRING`] octets, or a request of more than
    /// [`MAX_VALUES`] values or over [`MAX_TEXT`] octets.
    Limit,
}

impl core::fmt::Display for WriteError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            WriteError::Full => "the buffer is too short for the request",
            WriteError::Name => "a name isn't one, or comes twice",
            WriteError::Text => "a string holds a character that no string may hold",
            WriteError::Number => "an integer is over 2^63 - 1",
            WriteError::Limit => "the request is over a limit",
        })
    }
}

impl core::error::Error for WriteError {}

/// An object that a manager asks about. It says only what the manager
/// itself knows of the object (ADR 0019, rule 5).
pub trait Resource {
    /// Its object type's name, such as `aspis.file`.
    fn kind(&self) -> &str;

    fn id(&self) -> ObjectId;

    /// Writes its attributes, each as its type in the IDL has it. An absent
    /// optional one is left out.
    fn attributes(&self, _: &mut Attributes<'_, '_>) {}

    /// Its direct parents. The PDP completes the chain above them (ADR
    /// 0085, rule 6).
    fn parents(&self) -> &[Entity<'_>] {
        &[]
    }
}

/// A value of an enum.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EnumValue<'v> {
    /// The value's name.
    Known(&'v str),
    /// A value that the manager's interface has no name for. It is written
    /// as `"@7"`, which no name is.
    Unknown(u64),
}

/// The text being written, and the first problem with it.
struct Out<'b> {
    json: JsonWriter<'b>,
    error: Option<WriteError>,
}

impl Out<'_> {
    fn fail(&mut self, e: WriteError) {
        self.error.get_or_insert(e);
    }

    fn check(&mut self, ok: bool, e: WriteError) {
        if !ok {
            self.fail(e);
        }
    }

    /// Whether to go on: no problem so far, and the text still fits.
    fn live(&self) -> bool {
        self.error.is_none() && self.json.finish().is_ok()
    }

    fn string(&mut self, s: &str) {
        self.check(is_text(s), WriteError::Text);
        if self.live() {
            self.json.string(s);
        }
    }

    /// A name that has passed its own check, whose characters need no
    /// escape.
    fn name(&mut self, ok: bool, name: &str) {
        self.check(ok, WriteError::Name);
        if self.live() {
            self.json.string(name);
        }
    }

    fn u64(&mut self, v: u64) {
        self.check(i64::try_from(v).is_ok(), WriteError::Number);
        self.json.u64_string(v);
    }

    /// `"@<digits>"`: what has no name.
    fn unnamed(&mut self, v: u64) {
        let mut s = Digits {
            buf: [0; 21],
            len: 0,
        };
        // 20 digits hold every u64.
        let _ = write!(s, "@{v}");
        self.json
            .string(core::str::from_utf8(&s.buf[..s.len]).unwrap_or_default());
    }

    fn entity(&mut self, e: &Entity<'_>) {
        self.json.begin_object();
        self.json.key("type");
        self.name(is_name(e.kind.as_bytes()), e.kind);
        self.json.key("id");
        self.json.id(e.id.as_octets());
        self.json.end_object();
    }

    fn enumeration(&mut self, v: EnumValue<'_>) {
        match v {
            EnumValue::Known(name) => self.name(is_member_name(name.as_bytes()), name),
            EnumValue::Unknown(v) => self.unnamed(v),
        }
    }

    fn flags(&mut self, names: &[&str], unknown: u64) {
        self.json.begin_array();
        for name in names {
            self.name(is_member_name(name.as_bytes()), name);
        }
        if unknown != 0 {
            self.unnamed(unknown);
        }
        self.json.end_array();
    }

    /// `"action":{"name":"..."}`.
    fn action(&mut self, action: &str) {
        self.json.key("action");
        self.json.begin_object();
        self.json.key("name");
        let method = parse_action_ref(action.as_bytes())
            .is_ok_and(|a| matches!(a.target, ActionTarget::Method(_)));
        self.name(method, action);
        self.json.end_object();
    }

    /// `"subject":{"type":"aspis.principal","id":"..."}`, without the ID
    /// when the subject is what is searched for.
    fn subject(&mut self, subject: Option<Principal>) {
        self.json.key("subject");
        self.json.begin_object();
        self.json.key("type");
        self.json.string(PRINCIPAL);
        if let Some(Principal(id)) = subject {
            self.json.key("id");
            self.json.id(id.as_octets());
        }
        self.json.end_object();
    }

    /// `"resource":{"type":"...","id":"...","properties":{...}}`.
    fn resource(&mut self, r: &dyn Resource) {
        self.json.key("resource");
        self.json.begin_object();
        self.json.key("type");
        self.name(is_name(r.kind().as_bytes()), r.kind());
        self.json.key("id");
        self.json.id(r.id().as_octets());
        self.json.key("properties");
        self.json.begin_object();
        let mut attributes = Attributes::new(self, 0);
        r.attributes(&mut attributes);
        let count = attributes.count;
        let parents = r.parents();
        if !parents.is_empty() {
            self.check(
                parents.len() <= MAX_PARENTS && count < MAX_ATTRIBUTES,
                WriteError::Limit,
            );
            self.json.key("@parents");
            self.json.begin_array();
            for p in parents.iter().take(MAX_PARENTS) {
                self.entity(p);
            }
            self.json.end_array();
        }
        self.json.end_object();
        self.json.end_object();
    }

    /// `"context":{"aspis":{...}}`.
    fn context(&mut self, c: &Context<'_>) {
        self.json.key("context");
        self.json.begin_object();
        self.json.key("aspis");
        self.json.begin_object();
        if let Some(t) = &c.token {
            self.json.key("token");
            self.json.begin_object();
            self.json.key("iss");
            self.string(t.iss);
            self.json.key("scopes");
            self.check(t.scopes.len() <= MAX_SCOPES, WriteError::Limit);
            self.json.begin_array();
            for s in t.scopes.iter().take(MAX_SCOPES) {
                self.string(s);
            }
            self.json.end_array();
            self.json.key("exp");
            self.u64(t.exp);
            if let Some(acr) = t.acr {
                self.json.key("acr");
                self.string(acr);
            }
            if let Some(at) = t.auth_time {
                self.json.key("auth_time");
                self.u64(at);
            }
            self.json.end_object();
        }
        self.json.key("channel");
        match &c.channel {
            Channel::Local => self.json.string("local"),
            Channel::Remote(node) => {
                self.json.string("remote");
                self.json.key("node");
                self.json.id(node.as_octets());
            }
        }
        if let Some(e) = c.min_epoch {
            // An epoch isn't a Cedar number, so it may be any u64.
            self.json.key("min_epoch");
            self.json.u64_string(e.get());
        }
        self.json.end_object();
        self.json.end_object();
    }

    /// `"page":{"token":"..."}`, for a page after the first.
    fn page(&mut self, token: Option<&str>) {
        if let Some(t) = token {
            self.check((1..=MAX_PAGE_TOKEN).contains(&t.len()), WriteError::Limit);
            self.json.key("page");
            self.json.begin_object();
            self.json.key("token");
            self.string(t);
            self.json.end_object();
        }
    }
}

/// A fixed buffer for a number's digits.
struct Digits {
    buf: [u8; 21],
    len: usize,
}

impl core::fmt::Write for Digits {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        let end = self.len + s.len();
        self.buf
            .get_mut(self.len..end)
            .ok_or(core::fmt::Error)?
            .copy_from_slice(s.as_bytes());
        self.len = end;
        Ok(())
    }
}

/// Declares one method per row of ADR 0085, rule 3's table, on
/// [`Attributes`], which names each value, and on [`Items`], which doesn't.
macro_rules! values {
    ($($(#[$m:meta])* $f:ident($($arg:ident: $ty:ty),+) $out:ident => $write:expr;)+) => {
        /// Writes an object's attributes, or a struct's fields: one method
        /// for each type of the table in ADR 0085, rule 3. A name is the
        /// attribute's in the IDL. An absent optional one isn't written.
        ///
        /// The methods report nothing, because the first problem is kept and
        /// refuses the whole request.
        pub struct Attributes<'w, 'b> {
            out: &'w mut Out<'b>,
            /// Where each name written stands in the text, and its length.
            names: [(u32, u8); MAX_ATTRIBUTES],
            count: usize,
            depth: usize,
        }

        /// Writes a sequence's elements, which Cedar takes as a set: it
        /// keeps no order and no repeats.
        pub struct Items<'w, 'b> {
            out: &'w mut Out<'b>,
            depth: usize,
        }

        impl<'b> Attributes<'_, 'b> {
            $($(#[$m])* pub fn $f(&mut self, name: &str, $($arg: $ty),+) {
                if self.name(name) {
                    let $out = &mut *self.out;
                    $write;
                }
            })+

            /// A struct, by its fields.
            pub fn record(&mut self, name: &str, fields: impl FnOnce(&mut Attributes<'_, 'b>)) {
                if self.name(name) {
                    record(self.out, self.depth, fields);
                }
            }

            /// `seq<T, N>`, by its elements.
            pub fn seq(&mut self, name: &str, items: impl FnOnce(&mut Items<'_, 'b>)) {
                if self.name(name) {
                    seq(self.out, self.depth, items);
                }
            }
        }

        impl<'b> Items<'_, 'b> {
            $($(#[$m])* pub fn $f(&mut self, $($arg: $ty),+) {
                if self.out.live() {
                    let $out = &mut *self.out;
                    $write;
                }
            })+

            /// A struct, by its fields.
            pub fn record(&mut self, fields: impl FnOnce(&mut Attributes<'_, 'b>)) {
                if self.out.live() {
                    record(self.out, self.depth, fields);
                }
            }

            /// `seq<T, N>`, by its elements.
            pub fn seq(&mut self, items: impl FnOnce(&mut Items<'_, 'b>)) {
                if self.out.live() {
                    seq(self.out, self.depth, items);
                }
            }
        }
    };
}

values! {
    bool(v: bool) out => out.json.bool(v);
    /// `u8` to `u32`.
    uint(v: u32) out => out.json.uint(u64::from(v));
    /// `i8` to `i32`.
    int(v: i32) out => out.json.int(i64::from(v));
    /// `u64`, at most 2^63 - 1.
    u64(v: u64) out => out.u64(v);
    i64(v: i64) out => out.json.i64_string(v);
    string(v: &str) out => out.string(v);
    uuid(v: Uuid) out => out.json.uuid(v.as_octets());
    /// `id` without `[entity(...)]`: a string to Cedar.
    id(v: ObjectId) out => out.json.id(v.as_octets());
    /// `id` with `[entity(type)]`: the entity it names.
    entity(v: Entity<'_>) out => out.entity(&v);
    /// An enum's value.
    enumeration(v: EnumValue<'_>) out => out.enumeration(v);
    /// A flags value: the names of the bits that have one, and all the
    /// others together.
    flags(names: &[&str], unknown: u64) out => out.flags(names, unknown);
}

fn record<'b>(out: &mut Out<'b>, depth: usize, fields: impl FnOnce(&mut Attributes<'_, 'b>)) {
    out.check(depth < MAX_NESTING, WriteError::Limit);
    if out.live() {
        out.json.begin_object();
        fields(&mut Attributes::new(out, depth + 1));
        out.json.end_object();
    }
}

fn seq<'b>(out: &mut Out<'b>, depth: usize, items: impl FnOnce(&mut Items<'_, 'b>)) {
    out.check(depth < MAX_NESTING, WriteError::Limit);
    if out.live() {
        out.json.begin_array();
        items(&mut Items {
            out,
            depth: depth + 1,
        });
        out.json.end_array();
    }
}

impl<'w, 'b> Attributes<'w, 'b> {
    fn new(out: &'w mut Out<'b>, depth: usize) -> Self {
        Attributes {
            out,
            names: [(0, 0); MAX_ATTRIBUTES],
            count: 0,
            depth,
        }
    }

    /// Writes a name, unless it isn't one or this object has it already.
    /// Whether its value may follow.
    fn name(&mut self, name: &str) -> bool {
        self.out
            .check(is_member_name(name.as_bytes()), WriteError::Name);
        self.out
            .check(self.count < MAX_ATTRIBUTES, WriteError::Limit);
        let written = self.out.json.finish().unwrap_or_default();
        let twice = self.names[..self.count].iter().any(|&(at, len)| {
            let at = at as usize;
            written.get(at..at + usize::from(len)) == Some(name.as_bytes())
        });
        self.out.check(!twice, WriteError::Name);
        if !self.out.live() {
            return false;
        }
        self.out.json.key(name);
        // The key ends with the name, a quote and a colon. A name is at most
        // 63 octets, and the text at most 65,536.
        self.names[self.count] = (
            (self.out.json.len().saturating_sub(name.len() + 2)) as u32,
            name.len() as u8,
        );
        self.count += 1;
        self.out.live()
    }
}

/// The JSON values of a text that the writer wrote, and the octets of its
/// longest string or name. `aspis_policy_load::shape` counts the same way,
/// before the policy engine sees the text.
fn shape(text: &[u8]) -> (usize, usize) {
    let mut octets = text.iter().copied();
    let (mut values, mut longest) = (1, 0);
    // Behind a bracket: what comes next is a first member, or closes it.
    let mut open = false;
    while let Some(b) = octets.next() {
        let first = open && !matches!(b, b']' | b'}');
        values += usize::from(first || b == b',');
        open = matches!(b, b'[' | b'{');
        if b == b'"' {
            let mut n = 0;
            while let Some(b) = octets.next().filter(|b| *b != b'"') {
                n += 1;
                if b == b'\\' {
                    n += usize::from(octets.next().is_some());
                }
            }
            longest = longest.max(n);
        }
    }
    (values, longest)
}

/// Writes one request, or erases what it wrote of one.
fn request(buf: &mut [u8], write: impl FnOnce(&mut Out<'_>)) -> Result<&str, WriteError> {
    let whole = buf.len() >= MAX_TEXT;
    let cap = buf.len().min(MAX_TEXT);
    let mut out = Out {
        json: JsonWriter::new(&mut buf[..cap]),
        error: None,
    };
    out.json.begin_object();
    write(&mut out);
    out.json.end_object();
    let end = match (out.error, out.json.finish()) {
        (Some(e), _) => Err(e),
        (None, Ok(text)) => {
            let (values, longest) = shape(text);
            if values > MAX_VALUES || longest > MAX_STRING {
                Err(WriteError::Limit)
            } else {
                Ok(text.len())
            }
        }
        // A longer buffer would help only if this one was short.
        (None, Err(_)) if whole => Err(WriteError::Limit),
        (None, Err(_)) => Err(WriteError::Full),
    };
    match end {
        // The writer writes nothing but UTF-8.
        Ok(n) => core::str::from_utf8(&buf[..n]).map_err(|_| WriteError::Text),
        Err(e) => {
            // It may hold a token's claims.
            buf[..cap].fill(0);
            Err(e)
        }
    }
}

/// Writes AuthZEN's Access Evaluation request: may `subject` do `action`,
/// a method's action string, to `resource`?
///
/// After an error the buffer holds zeros.
pub fn evaluate<'b>(
    buf: &'b mut [u8],
    subject: Principal,
    context: &Context<'_>,
    action: &str,
    resource: &dyn Resource,
) -> Result<&'b str, WriteError> {
    request(buf, |out| {
        out.subject(Some(subject));
        out.action(action);
        out.resource(resource);
        out.context(context);
    })
}

/// Writes AuthZEN's Access Evaluations request: several questions about one
/// principal, each an action and a resource, answered in this order.
///
/// After an error the buffer holds zeros.
pub fn evaluations<'b>(
    buf: &'b mut [u8],
    subject: Principal,
    context: &Context<'_>,
    semantic: Semantic,
    questions: &[(&str, &dyn Resource)],
) -> Result<&'b str, WriteError> {
    request(buf, |out| {
        out.check(
            (1..=MAX_EVALUATIONS).contains(&questions.len()),
            WriteError::Limit,
        );
        out.subject(Some(subject));
        out.context(context);
        out.json.key("evaluations");
        out.json.begin_array();
        for (action, resource) in questions.iter().take(MAX_EVALUATIONS) {
            if !out.live() {
                break;
            }
            out.json.begin_object();
            out.action(action);
            out.resource(*resource);
            out.json.end_object();
        }
        out.json.end_array();
        out.json.key("options");
        out.json.begin_object();
        out.json.key("evaluations_semantic");
        out.json.string(semantic.name());
        out.json.end_object();
    })
}

/// Writes AuthZEN's Subject Search request: which principals may do
/// `action` to `resource`? `page` is the token that the page before gave,
/// and everything else is as it was for that page.
///
/// After an error the buffer holds zeros.
pub fn search_subject<'b>(
    buf: &'b mut [u8],
    context: &Context<'_>,
    action: &str,
    resource: &dyn Resource,
    page: Option<&str>,
) -> Result<&'b str, WriteError> {
    request(buf, |out| {
        out.subject(None);
        out.action(action);
        out.resource(resource);
        out.context(context);
        out.page(page);
    })
}

/// Writes AuthZEN's Action Search request: what may `subject` do to
/// `resource`? `page` is as for [`search_subject`].
///
/// After an error the buffer holds zeros.
pub fn search_action<'b>(
    buf: &'b mut [u8],
    subject: Principal,
    context: &Context<'_>,
    resource: &dyn Resource,
    page: Option<&str>,
) -> Result<&'b str, WriteError> {
    request(buf, |out| {
        out.subject(Some(subject));
        out.resource(resource);
        out.context(context);
        out.page(page);
    })
}
