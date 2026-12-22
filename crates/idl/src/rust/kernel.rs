// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The Rust back end's `[kernel]` parts (ADR 0059, rules 1 and 5; ADR
//! 0067, rule 10; docs/design/call-language.md, "Back ends"):
//!
//! - in each `[kernel]` interface's module: `KERNEL_NUMBER`; `plain`, the
//!   interface's structs as plain values with no borrow, and the buffer
//!   layout of them and of its enums (`idl_rt::kernel::Words`); `buffer`,
//!   the codecs of each method's buffer-borne value; and `trait Calls`,
//!   one function per method over plain values, which `aspis-rt`
//!   implements over the library's entry table;
//! - [`abi`]: one interface major's ABI module, the `#[repr(C)]` request
//!   and result structs of each table function, which the library and
//!   `aspis-rt` both include, so both see one layout.
//!
//! How each value travels is `crate::kernel`'s classification, the one
//! the checker enforces.

use alloc::{
    format,
    string::{String, ToString},
    vec::Vec,
};
use core::fmt::Write as _;

use super::{Gen, lit, snake};
use crate::{
    ast::{self, BaseType, MemberKind, Type},
    check::camel,
    kernel::{self as k, Pass, Region, Shape},
    layout,
    model::{Checked, TypeId},
};

/// Where generated code names plain structs and IDL types from.
#[derive(Clone, Copy)]
pub(super) struct Paths {
    plain: &'static str,
    types: &'static str,
}

/// From the interface module's top level.
const TOP: Paths = Paths {
    plain: "plain::",
    types: "types::",
};
/// From inside `plain`.
const PLAIN: Paths = Paths {
    plain: "",
    types: "super::types::",
};
/// From inside `buffer`.
const BUFFER: Paths = Paths {
    plain: "super::plain::",
    types: "super::types::",
};
/// From inside `methods::<m>`.
const METHOD: Paths = Paths {
    plain: "super::super::plain::",
    types: "super::super::types::",
};

/// The error every generated call returns.
const ERR: &str = "rt::error::CallError<'static, errors::Error<'static>>";

/// Each field's name, and whether it is `[sensitive]`.
fn sensitivity(fields: &[ast::Field]) -> Vec<(&str, bool)> {
    fields
        .iter()
        .map(|f| (f.name.name.as_str(), ast::has_attr(&f.attrs, "sensitive")))
        .collect()
}

/// A plain struct's derives: `Debug` unless it has a `[sensitive]` field,
/// and `Default` unless core has none for one of its arrays.
fn derived(secret: bool, default: bool) -> &'static str {
    match (secret, default) {
        (false, true) => "#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]",
        (false, false) => "#[derive(Debug, Clone, Copy, PartialEq, Eq)]",
        (true, true) => "#[derive(Clone, Copy, PartialEq, Eq, Default)]",
        (true, false) => "#[derive(Clone, Copy, PartialEq, Eq)]",
    }
}

impl Gen<'_, '_> {
    /// The interface's ADR 0070 number: 0 for a name the table doesn't bind,
    /// which only the compiler's own test inputs use.
    fn kernel_number(&self) -> u16 {
        layout::kernel_number(&self.c.unit().name).unwrap_or(0)
    }

    /// A value's plain Rust type.
    fn pty(&self, u: usize, t: &Type, p: Paths) -> String {
        let b = self.pty_base(u, t, p);
        if t.optional && !matches!(t.base, BaseType::Ref(_)) {
            format!("::core::option::Option<{b}>")
        } else {
            b
        }
    }

    fn pty_base(&self, u: usize, t: &Type, p: Paths) -> String {
        match &t.base {
            BaseType::Bool => "bool".into(),
            BaseType::Int(w) => w.word().into(),
            BaseType::Slot(r, _) => format!(
                "rt::kernel::Slot<{:#06x}>",
                layout::kernel_number(&r.name).unwrap_or(0)
            ),
            BaseType::String(b) => format!("rt::kernel::Text<{}>", self.bound(u, b)),
            BaseType::Bytes(b) => format!("rt::kernel::Bytes<{}>", self.bound(u, b)),
            BaseType::Seq(e, b) => format!(
                "rt::kernel::Bounded<{}, {}>",
                self.pty(u, e, p),
                self.bound(u, b)
            ),
            BaseType::Array(e, b) => format!("[{}; {}]", self.pty(u, e, p), self.bound(u, b)),
            BaseType::Ref(r) => match self.s.resolve(u, r) {
                Some(id) => match &self.c.model.member(id).kind {
                    MemberKind::Alias { ty, .. } => {
                        let inner = self.pty(id.unit, ty, p);
                        if t.optional && !ty.optional {
                            format!("::core::option::Option<{inner}>")
                        } else {
                            inner
                        }
                    }
                    MemberKind::Struct { .. } => {
                        format!("{}{}", p.plain, camel(self.s.type_name(id)))
                    }
                    _ => format!("{}{}", p.types, camel(self.s.type_name(id))),
                },
                None => "()".into(),
            },
            // The checker refuses the rest in a [kernel] interface: in a
            // value a call carries (`crate::kernel::classify`) and in a
            // field of any of its structs, carried or not
            // (`crate::kernel::field_problem`), since `plain` gives every
            // struct a word layout.
            _ => "()".into(),
        }
    }

    /// A value's type as a generated call takes it: a buffer-borne
    /// sequence, bytes or string borrowed as a slice or `str`, a struct or
    /// an array by reference, the rest by value.
    fn param_ty(&self, u: usize, t: &Type, p: Paths) -> String {
        match k::classify(&self.c.model, &self.kernel, u, t) {
            Ok(Pass::Words(_)) => self.pty(u, t, p),
            Ok(Pass::Region(Region::ReceiveSlots)) | Ok(Pass::Buffer(Shape::Seq)) => {
                match self.deref_base(u, t) {
                    Some((u2, BaseType::Seq(e, _))) => format!("&[{}]", self.pty(u2, &e, p)),
                    _ => self.pty(u, t, p),
                }
            }
            Ok(Pass::Buffer(Shape::Octets)) => match self.deref_base(u, t) {
                Some((_, BaseType::String(_))) => "&str".to_string(),
                _ => "&[u8]".to_string(),
            },
            _ => format!("&{}", self.pty(u, t, p)),
        }
    }

    /// The base type a type names, through aliases.
    fn deref_base(&self, u: usize, t: &Type) -> Option<(usize, BaseType)> {
        let mut cur = (u, t.clone());
        for _ in 0..64 {
            let BaseType::Ref(r) = &cur.1.base else {
                return Some((cur.0, cur.1.base));
            };
            let id = self.s.resolve(cur.0, r)?;
            match &self.c.model.member(id).kind {
                MemberKind::Alias { ty, .. } => cur = (id.unit, ty.clone()),
                _ => return Some((cur.0, cur.1.base)),
            }
        }
        None
    }

    /// `KERNEL_NUMBER`, `plain` and `buffer`, before the methods.
    pub(super) fn kernel_items(&mut self) {
        let n = self.kernel_number();
        self.l("/// The interface's number in ADR 0070's well-known table (rule 5), which the library's entry table keys on.");
        self.l(format!("pub const KERNEL_NUMBER: u16 = {n:#06x};"));
        self.l("");
        self.plain_module();
        self.buffer_module();
    }

    /// The root unit's structs as plain values, and the buffer layout of
    /// them and of its enums and flags.
    fn plain_module(&mut self) {
        let u = self.root();
        let members: Vec<usize> = self
            .c
            .unit()
            .members()
            .iter()
            .enumerate()
            .filter(|(_, m)| matches!(m.kind, MemberKind::Struct { .. } | MemberKind::Enum { .. }))
            .map(|(i, _)| i)
            .collect();
        self.l("/// The interface's structs as plain values, with no borrow, as `[kernel]` calls take and return them, and the IPC buffer's word layout of them and of its enums and flags (`rt::kernel`).");
        self.open("pub mod plain {");
        self.use_rt();
        for i in members {
            let id = TypeId { unit: u, member: i };
            let m = &self.c.unit().members()[i];
            let docs = self.member_docs(u, i);
            match &m.kind {
                MemberKind::Struct { name, fields } => {
                    let name = camel(&name.name);
                    let named = sensitivity(fields);
                    let secret = named.iter().any(|(_, s)| *s);
                    let fields: Vec<(String, String, bool, Vec<String>)> = fields
                        .iter()
                        .map(|f| {
                            let array =
                                matches!(self.deref_base(u, &f.ty), Some((_, BaseType::Array(..))))
                                    && !f.ty.optional;
                            (
                                snake(&f.name.name),
                                self.pty(u, &f.ty, PLAIN),
                                array,
                                f.docs.clone(),
                            )
                        })
                        .collect();
                    // core derives Default for arrays of at most 32
                    // elements; a longer one's Default is written out.
                    let lens: Vec<Option<u64>> = fields
                        .iter()
                        .map(|(f, _, array, _)| {
                            array.then(|| self.array_len(u, &fields_ty(self, i, f)))
                        })
                        .collect();
                    let derive = lens.iter().flatten().all(|n| *n <= 32);
                    self.l("");
                    self.docs(&docs);
                    self.l(derived(secret, derive));
                    self.open(format!("pub struct {name} {{"));
                    for (f, ty, _, d) in &fields {
                        self.docs(d);
                        self.l(format!("pub {f}: {ty},"));
                    }
                    self.close("}");
                    self.l("");
                    if secret {
                        let header = format!("impl ::core::fmt::Debug for {name}");
                        self.redacting_debug(&header, &name, &named, false);
                    }
                    if !derive {
                        self.open(format!("impl ::core::default::Default for {name} {{"));
                        self.open("fn default() -> Self {");
                        self.open("Self {");
                        for ((f, _, _, _), len) in fields.iter().zip(&lens) {
                            match len {
                                Some(n) => self
                                    .l(format!("{f}: [::core::default::Default::default(); {n}],")),
                                None => {
                                    self.l(format!("{f}: ::core::default::Default::default(),"))
                                }
                            }
                        }
                        self.close("}");
                        self.close("}");
                        self.close("}");
                        self.l("");
                    }
                    self.open(format!("impl rt::kernel::Words for {name} {{"));
                    self.open("fn put(&self, w: &mut rt::kernel::Writer<'_>) -> ::core::result::Result<(), rt::kernel::Overflow> {");
                    for (f, _, _, _) in &fields {
                        self.l(format!("rt::kernel::Words::put(&self.{f}, w)?;"));
                    }
                    self.l("::core::result::Result::Ok(())");
                    self.close("}");
                    self.open("fn get(r: &mut rt::kernel::Reader<'_>) -> ::core::result::Result<Self, rt::kernel::Malformed> {");
                    self.open("::core::result::Result::Ok(Self {");
                    for (f, _, _, _) in &fields {
                        self.l(format!("{f}: rt::kernel::Words::get(r)?,"));
                    }
                    self.close("})");
                    self.close("}");
                    self.close("}");
                }
                MemberKind::Enum { .. } => {
                    // One word, as its integer type's (`rt::kernel::Words`).
                    let ty = format!("super::types::{}", camel(self.s.type_name(id)));
                    self.l("");
                    self.open(format!("impl rt::kernel::Words for {ty} {{"));
                    self.open("fn put(&self, w: &mut rt::kernel::Writer<'_>) -> ::core::result::Result<(), rt::kernel::Overflow> {");
                    self.l("rt::kernel::Words::put(&self.0, w)");
                    self.close("}");
                    self.open("fn get(r: &mut rt::kernel::Reader<'_>) -> ::core::result::Result<Self, rt::kernel::Malformed> {");
                    self.l("rt::kernel::Words::get(r).map(Self)");
                    self.close("}");
                    self.close("}");
                }
                _ => {}
            }
        }
        self.close("}");
        self.l("");
    }

    /// The length of the array a struct's field `f` holds.
    fn array_len(&self, u: usize, t: &Option<Type>) -> u64 {
        match t.as_ref().and_then(|t| self.deref_base(u, t)) {
            Some((u2, BaseType::Array(_, b))) => self.bound(u2, &b),
            _ => 0,
        }
    }

    /// The codecs of each method's buffer-borne values: `encode_<m>` for a
    /// request's, `decode_<m>` for a reply's, `decode_<m>_item` for a
    /// kernel stream's item, in `rt::kernel`'s word layout. K28's regions
    /// (a message, a delivery, receive slots) have fixed places of their
    /// own, which `aspis-rt` fills.
    fn buffer_module(&mut self) {
        let u = self.root();
        self.l("/// The codecs of each method's value that travels in the IPC buffer's message area (`rt::kernel`'s word layout).");
        self.open("pub mod buffer {");
        self.use_rt();
        for i in self.method_members() {
            let method = self.s.method(i).clone();
            let name = method.name.name.clone();
            for p in &method.params {
                let Ok(Pass::Buffer(shape)) = k::classify(&self.c.model, &self.kernel, u, &p.ty)
                else {
                    continue;
                };
                let ty = self.param_ty(u, &p.ty, BUFFER);
                self.l("");
                self.l(format!(
                    "/// Encodes `{name}`'s `{}` from the start of `out`: the octets written.",
                    p.name.name
                ));
                self.open(format!("pub fn encode_{name}(v: {ty}, out: &mut [u8]) -> ::core::result::Result<usize, rt::kernel::Overflow> {{"));
                match (shape, self.deref_base(u, &p.ty)) {
                    (Shape::Seq, Some((_, BaseType::Seq(_, b)))) => {
                        let n = self.bound(u, &b);
                        self.l(format!("if v.len() > {n} {{ return ::core::result::Result::Err(rt::kernel::Overflow); }}"));
                        self.l("let mut w = rt::kernel::Writer::new(out);");
                        self.l("w.word(v.len() as u64)?;");
                        self.l("for e in v { rt::kernel::Words::put(e, &mut w)?; }");
                        self.l("::core::result::Result::Ok(w.len())");
                    }
                    (Shape::Octets, Some((_, BaseType::String(b) | BaseType::Bytes(b)))) => {
                        let n = self.bound(u, &b);
                        let octets = if ty == "&str" { "v.as_bytes()" } else { "v" };
                        // A `str`'s length is its octets'.
                        self.l(format!("if v.len() > {n} {{ return ::core::result::Result::Err(rt::kernel::Overflow); }}"));
                        self.l("let mut w = rt::kernel::Writer::new(out);");
                        self.l(format!("w.octets({octets})?;"));
                        self.l("::core::result::Result::Ok(w.len())");
                    }
                    _ => self.l("rt::kernel::encode(v, out)"),
                }
                self.close("}");
            }
            let results = method
                .results
                .as_ref()
                .map(|r| k::results(&r.kind))
                .unwrap_or_default();
            for (rn, t) in &results {
                let Ok(Pass::Buffer(shape)) = k::classify(&self.c.model, &self.kernel, u, t) else {
                    continue;
                };
                let ty = self.pty(u, t, BUFFER);
                self.l("");
                match (shape, self.deref_base(u, t)) {
                    (Shape::Seq, _) => {
                        self.l(format!("/// Decodes `{name}`'s `{rn}`: `count` elements, with no count word, since the count comes back in a result word."));
                        self.open(format!("pub fn decode_{name}(input: &[u8], count: u64) -> ::core::result::Result<{ty}, rt::kernel::Malformed> {{"));
                        self.l(
                            "<{ty}>::get_counted(&mut rt::kernel::Reader::new(input), count)"
                                .replace("{ty}", &ty),
                        );
                    }
                    (Shape::Octets, Some((u2, base))) => {
                        let text = matches!(base, BaseType::String(_));
                        let n = match &base {
                            BaseType::String(b) | BaseType::Bytes(b) => self.bound(u2, b),
                            _ => 0,
                        };
                        self.l(format!("/// Decodes `{name}`'s `{rn}`: `length` octets, with no length word, since the length comes back in a result word, padded with zeros to a word."));
                        self.open(format!("pub fn decode_{name}(input: &[u8], length: u64) -> ::core::result::Result<{ty}, rt::kernel::Malformed> {{"));
                        self.l(format!(
                            "let octets = rt::kernel::Reader::new(input).octets_counted(length, {n})?;"
                        ));
                        if text {
                            self.l(format!("<{ty}>::new(::core::str::from_utf8(octets).map_err(|_| rt::kernel::Malformed)?).ok_or(rt::kernel::Malformed)"));
                        } else {
                            self.l(format!(
                                "<{ty}>::from_slice(octets).ok_or(rt::kernel::Malformed)"
                            ));
                        }
                    }
                    _ => {
                        self.l(format!(
                            "/// Decodes `{name}`'s `{rn}` from the start of `input`."
                        ));
                        self.open(format!("pub fn decode_{name}(input: &[u8]) -> ::core::result::Result<{ty}, rt::kernel::Malformed> {{"));
                        self.l("rt::kernel::decode(input)");
                    }
                }
                self.close("}");
            }
            if let Some(id) = self.s.item(i) {
                let ty = format!("super::plain::{}", camel(self.s.type_name(id)));
                self.l("");
                self.l(format!(
                    "/// Decodes one item of `{name}`'s stream, whole, from the start of `input`."
                ));
                self.open(format!("pub fn decode_{name}_item(input: &[u8]) -> ::core::result::Result<{ty}, rt::kernel::Malformed> {{"));
                self.l("rt::kernel::decode(input)");
                self.close("}");
                self.stream_prefix(&name, id);
            }
        }
        self.close("}");
        self.l("");
    }

    /// The word codec's fuzz entry, `fuzz::words`, and its seeds,
    /// `fuzz::words_seed`, in a `[kernel]` interface's `fuzz` module (ADR
    /// 0068, rules 2 and 4; docs/design/call-language.md, "Trust-boundary
    /// parsers"). Each arm is one decoder `aspis-rt` runs on the IPC
    /// buffer: each struct's and enum's words (`plain`), and each
    /// `buffer` decoder, a counted one taking its count from the input's
    /// first word. The first octet picks the arm. The decoders are strict
    /// (`rt::kernel`), so a value an arm accepts must re-encode to exactly
    /// the octets it was decoded from, and decode to itself; a stream's
    /// item prefix must end within its input.
    pub(super) fn kernel_fuzz(&mut self) {
        let u = self.root();
        // (name, decode arm, seed arm)
        let mut arms: Vec<(String, Vec<String>, Vec<String>)> = Vec::new();
        // The decoder is strict, so a value it accepts re-encodes to
        // exactly the octets it took (`rt::kernel::decode_span`).
        let round_trip = |dec: &str, ty: &str| -> Vec<String> {
            alloc::vec![
                format!("::core::option::Option::Some(match rt::kernel::decode_span::<{ty}>(input) {{"),
                "    ::core::result::Result::Err(_) => {".to_string(),
                format!("        ::core::assert!({dec}(input).is_err(), \"{dec} agrees with the word layout\");"),
                "        false".to_string(),
                "    }".to_string(),
                "    ::core::result::Result::Ok((v, used)) => {".to_string(),
                format!("        ::core::assert_eq!({dec}(input).ok().as_ref(), ::core::option::Option::Some(&v), \"{dec} agrees with the word layout\");"),
                "        let n = rt::kernel::encode(&v, &mut out).expect(\"a decoded value re-encodes\");".to_string(),
                format!("        ::core::assert_eq!(out.get(..n), input.get(..used), \"{ty} re-encodes to the octets it was decoded from\");"),
                "        true".to_string(),
                "    }".to_string(),
                "})".to_string(),
            ]
        };
        // The value all-zero words decode to: 0, false, empty, and each
        // array of those, re-encoded (an array longer than 32 has no
        // `Default`).
        let zero_seed = |dec: &str| -> Vec<String> {
            alloc::vec![
                "let zeros = [0u8; 1 << 14];".to_string(),
                format!("let v = {dec}(&zeros).ok()?;"),
                "rt::kernel::encode(&v, rest).ok()?".to_string(),
            ]
        };
        for (i, m) in self.c.unit().members().iter().enumerate() {
            let ty = match &m.kind {
                MemberKind::Struct { name, .. } => format!("super::plain::{}", camel(&name.name)),
                MemberKind::Enum { .. } => format!(
                    "super::types::{}",
                    camel(self.s.type_name(TypeId { unit: u, member: i }))
                ),
                _ => continue,
            };
            let dec = format!("rt::kernel::decode::<{ty}>");
            arms.push((ty.clone(), round_trip(&dec, &ty), zero_seed(&dec)));
        }
        for i in self.method_members() {
            let method = self.s.method(i).clone();
            let name = method.name.name.clone();
            let results = method
                .results
                .as_ref()
                .map(|r| k::results(&r.kind))
                .unwrap_or_default();
            for (_, t) in &results {
                let Ok(Pass::Buffer(shape)) = k::classify(&self.c.model, &self.kernel, u, t) else {
                    continue;
                };
                let ty = self.pty(u, t, BUFFER);
                let f = format!("super::buffer::decode_{name}");
                match (shape, self.deref_base(u, t)) {
                    (Shape::Seq, _) => arms.push((
                        f.clone(),
                        alloc::vec![
                            "let ::core::option::Option::Some((c, rest)) = input.split_first_chunk::<8>() else { return ::core::option::Option::Some(false) };".to_string(),
                            "let count = u64::from_le_bytes(*c);".to_string(),
                            format!("::core::option::Option::Some(match {f}(rest, count) {{"),
                            "    ::core::result::Result::Err(_) => false,".to_string(),
                            "    ::core::result::Result::Ok(v) => {".to_string(),
                            "        ::core::assert_eq!(v.len() as u64, count, \"a counted decode keeps its count\");".to_string(),
                            "        let mut w = rt::kernel::Writer::new(&mut out);".to_string(),
                            "        v.put_elements(&mut w).expect(\"decoded elements re-encode\");".to_string(),
                            "        let n = w.len();".to_string(),
                            format!("        ::core::assert_eq!(out.get(..n), rest.get(..n), \"{f}'s elements re-encode to the octets they were decoded from\");"),
                            format!("        ::core::assert_eq!({f}(&out[..n], count).ok(), ::core::option::Option::Some(v), \"{f}'s elements re-encoded decode to themselves\");"),
                            "        true".to_string(),
                            "    }".to_string(),
                            "})".to_string(),
                        ],
                        alloc::vec![
                            format!("let mut v = <{ty}>::new();"),
                            "v.push(::core::default::Default::default()).ok()?;".to_string(),
                            "let mut w = rt::kernel::Writer::new(rest);".to_string(),
                            "w.word(1).ok()?;".to_string(),
                            "v.put_elements(&mut w).ok()?;".to_string(),
                            "w.len()".to_string(),
                        ],
                    )),
                    (Shape::Octets, base) => {
                        let octets = match base {
                            Some((_, BaseType::String(_))) => "v.as_str().as_bytes()",
                            _ => "v.as_slice()",
                        };
                        arms.push((
                        f.clone(),
                        alloc::vec![
                            "let ::core::option::Option::Some((c, rest)) = input.split_first_chunk::<8>() else { return ::core::option::Option::Some(false) };".to_string(),
                            "let length = u64::from_le_bytes(*c);".to_string(),
                            format!("::core::option::Option::Some(match {f}(rest, length) {{"),
                            "    ::core::result::Result::Err(_) => false,".to_string(),
                            "    ::core::result::Result::Ok(v) => {".to_string(),
                            format!("        ::core::assert_eq!(usize::try_from(length).ok().and_then(|n| rest.get(..n)), ::core::option::Option::Some({octets}), \"{f} keeps its octets\");"),
                            "        true".to_string(),
                            "    }".to_string(),
                            "})".to_string(),
                        ],
                        alloc::vec![
                            "let mut w = rt::kernel::Writer::new(rest);".to_string(),
                            "w.word(0).ok()?;".to_string(),
                            "w.len()".to_string(),
                        ],
                    ));
                    }
                    _ => arms.push((f.clone(), round_trip(&f, &ty), zero_seed(&f))),
                }
            }
            if let Some(id) = self.s.item(i) {
                let item = format!("super::buffer::decode_{name}_item");
                let ty = format!("super::plain::{}", camel(self.s.type_name(id)));
                arms.push((item.clone(), round_trip(&item, &ty), zero_seed(&item)));
                if self.has_item_prefix(id) {
                    let f = format!("super::buffer::{name}_item_prefix");
                    arms.push((
                        f.clone(),
                        alloc::vec![
                            format!("::core::option::Option::Some(match {f}(input) {{"),
                            "    ::core::result::Result::Err(_) => false,".to_string(),
                            "    ::core::result::Result::Ok(n) => {".to_string(),
                            format!("        ::core::assert!(n <= input.len(), \"{f} ends within its input\");"),
                            "        true".to_string(),
                            "    }".to_string(),
                            "})".to_string(),
                        ],
                        zero_seed(&item),
                    ));
                }
            }
        }
        self.l("");
        self.l("/// The word codec's arms (`words`), in the order the first octet picks them.");
        let names: Vec<String> = arms.iter().map(|(n, _, _)| lit(n)).collect();
        self.l(format!(
            "pub const WORD_ARMS: &[&str] = &[{}];",
            names.join(", ")
        ));
        self.l("");
        self.l("/// The word codec's fuzz entry, over its arms: each declared struct's and enum's `Words` decoder, and each buffer-borne result's decoder: the first octet picks an arm of `WORD_ARMS`, modulo their number; the rest is the buffer, a counted decoder's count its first word, little-endian. `None` for no input or no arms, else whether the arm accepted it. The decoders are strict, so an accepted value must re-encode to exactly the octets it was decoded from, and decode to itself. It panics only when that breaks.");
        self.open("pub fn words(data: &[u8]) -> ::core::option::Option<bool> {");
        if arms.is_empty() {
            self.l("let _ = data;");
            self.l("::core::option::Option::None");
        } else {
            self.l("let (&pick, input) = data.split_first()?;");
            self.l("// Room for any value an input of up to 16 KiB decodes to.");
            self.l("let mut out = [0u8; 1 << 14];");
            self.open("match usize::from(pick) % WORD_ARMS.len() {");
            for (n, (_, dec, _)) in arms.iter().enumerate() {
                self.open(format!("{n} => {{"));
                for l in dec {
                    self.l(l.clone());
                }
                self.close("}");
            }
            self.l("_ => ::core::option::Option::None,");
            self.close("}");
        }
        self.close("}");
        self.l("");
        self.l("/// A seed for arm `arm` of `words`, written to `out`: its octet, then the words of the value all-zero words decode to (a counted decoder's with one element). The octets written, or `None` for no such arm or no room.");
        self.open(
            "pub fn words_seed(arm: usize, out: &mut [u8]) -> ::core::option::Option<usize> {",
        );
        if arms.is_empty() {
            self.l("let _ = (arm, out);");
            self.l("::core::option::Option::None");
        } else {
            self.l("let (pick, rest) = out.split_first_mut()?;");
            self.l("*pick = u8::try_from(arm).ok()?;");
            self.open("let n = match arm {");
            for (n, (_, _, seed)) in arms.iter().enumerate() {
                self.open(format!("{n} => {{"));
                for l in seed {
                    self.l(l.clone());
                }
                self.close("}");
            }
            self.l("_ => return ::core::option::Option::None,");
            self.close("};");
            self.l("::core::option::Option::Some(1 + n)");
        }
        self.close("}");
    }

    /// Whether `buffer_module` writes `<m>_item_prefix` for a stream whose
    /// item is `id` ([`Self::stream_prefix`]'s test).
    fn has_item_prefix(&self, id: TypeId) -> bool {
        let MemberKind::Struct { fields, .. } = &self.c.model.member(id).kind else {
            return false;
        };
        fields.last().is_some_and(|last| {
            matches!(
                self.deref_base(id.unit, &last.ty),
                Some((_, BaseType::String(_) | BaseType::Bytes(_)))
            )
        })
    }

    /// For a kernel stream whose item ends in a string or bytes, which the
    /// kernel may write in pieces (kernel specification, "The log ring"):
    /// `<M>_ITEM_MAX`, the most octets one item takes whole, and
    /// `<m>_item_prefix`, which reads a piece's fields before that last
    /// field's octets, and its length word, and returns where its octets
    /// start. The runtime puts the pieces together after one prefix, and
    /// decodes the whole with `decode_<m>_item`; it reads nothing itself.
    fn stream_prefix(&mut self, name: &str, id: TypeId) {
        let MemberKind::Struct { fields, .. } = &self.c.model.member(id).kind else {
            return;
        };
        let Some((last, init)) = fields.split_last() else {
            return;
        };
        if !matches!(
            self.deref_base(id.unit, &last.ty),
            Some((_, BaseType::String(_) | BaseType::Bytes(_)))
        ) {
            return;
        }
        let max = fields.iter().fold(0u64, |a, f| {
            a.saturating_add(k::max_octets(&self.c.model, &self.kernel, id.unit, &f.ty))
        });
        let init: Vec<String> = init
            .iter()
            .map(|f| self.pty(id.unit, &f.ty, BUFFER))
            .collect();
        self.l("");
        self.l(format!(
            "/// The most octets one item of `{name}`'s stream takes, whole."
        ));
        self.l(format!(
            "pub const {}_ITEM_MAX: usize = {max};",
            super::upper(name)
        ));
        self.l("");
        self.l(format!("/// Where the octets of a piece of an item of `{name}`'s stream start: past its other fields and its last field's length word, which every piece repeats."));
        self.open(format!("pub fn {name}_item_prefix(input: &[u8]) -> ::core::result::Result<usize, rt::kernel::Malformed> {{"));
        self.l("let mut r = rt::kernel::Reader::new(input);");
        for ty in init {
            self.l(format!("let _: {ty} = rt::kernel::Words::get(&mut r)?;"));
        }
        self.l("r.word()?;");
        self.l("::core::result::Result::Ok(r.position())");
        self.close("}");
    }

    /// A kernel method's results struct, in its `methods::<m>` module,
    /// when it returns more than one value.
    pub(super) fn kernel_results(&mut self, i: usize) {
        let u = self.root();
        let method = self.s.method(i).clone();
        let Some(ast::ResultsKind::Fields(fs)) = method.results.as_ref().map(|r| &r.kind) else {
            return;
        };
        // core derives Default for arrays of at most 32 elements; a
        // longer one's Default is written out, as `plain_module` does.
        let lens: Vec<Option<u64>> = fs
            .iter()
            .map(|f| match self.deref_base(u, &f.ty) {
                Some((u2, BaseType::Array(_, b))) if !f.ty.optional => Some(self.bound(u2, &b)),
                _ => None,
            })
            .collect();
        let derive = lens.iter().flatten().all(|n| *n <= 32);
        self.l("");
        self.l("/// The call's results, as plain values.");
        let named = sensitivity(fs);
        let secret = named.iter().any(|(_, s)| *s);
        self.l(derived(secret, derive));
        self.open("pub struct Results {");
        for f in fs {
            self.docs(&f.docs);
            let ty = self.pty(u, &f.ty, METHOD);
            self.l(format!("pub {}: {ty},", snake(&f.name.name)));
        }
        self.close("}");
        if secret {
            self.l("");
            self.redacting_debug(
                "impl ::core::fmt::Debug for Results",
                "Results",
                &named,
                false,
            );
        }
        if !derive {
            self.l("");
            self.open("impl ::core::default::Default for Results {");
            self.open("fn default() -> Self {");
            self.open("Self {");
            for (f, len) in fs.iter().zip(&lens) {
                let f = snake(&f.name.name);
                match len {
                    Some(n) => self.l(format!("{f}: [::core::default::Default::default(); {n}],")),
                    None => self.l(format!("{f}: ::core::default::Default::default(),")),
                }
            }
            self.close("}");
            self.close("}");
            self.close("}");
        }
    }

    /// `trait Calls`: one function per method, over plain values.
    pub(super) fn kernel_calls_trait(&mut self) {
        let u = self.root();
        let methods = self.method_members();
        self.l("/// The interface's calls, over plain values, which `aspis-rt` implements over the kernel interface library's entry table (ADR 0059, rules 1 and 5). A call on an object takes the object's capability address as `self`; a `[static]` one names no object. A kernel stream's call returns a handle whose items the runtime reads one at a time.");
        self.open("pub trait Calls {");
        for i in &methods {
            if let Some(id) = self.s.item(*i) {
                let name = self.s.member_name(*i).to_string();
                self.l(format!(
                    "/// The handle `{name}` returns, which yields `plain::{}` items.",
                    camel(self.s.type_name(id))
                ));
                self.l(format!("type {}Stream;", camel(&name)));
            }
        }
        for i in methods {
            let name = self.s.member_name(i).to_string();
            let method = self.s.method(i).clone();
            let attrs = self.c.unit().members()[i].attrs.clone();
            let is_static = ast::has_attr(&attrs, "static");
            let mut params = Vec::new();
            if !is_static {
                params.push("&self".to_string());
            }
            for p in &method.params {
                params.push(format!(
                    "{}: {}",
                    snake(&p.name.name),
                    self.param_ty(u, &p.ty, TOP)
                ));
            }
            let ret = if self.s.item(i).is_some() {
                format!("Self::{}Stream", camel(&name))
            } else {
                match method.results.as_ref().map(|r| &r.kind) {
                    None | Some(ast::ResultsKind::None) => "()".into(),
                    Some(ast::ResultsKind::Single(t)) => self.pty(u, t, TOP),
                    Some(ast::ResultsKind::Fields(_)) => {
                        format!("methods::{}::Results", snake(&name))
                    }
                }
            };
            let docs = self.member_docs(u, i);
            self.l("");
            self.docs(&docs);
            let bound = if is_static { " where Self: Sized" } else { "" };
            // A kernel call takes its arguments as registers, as many as
            // the method declares.
            if params.len() > 7 {
                self.l("#[allow(clippy::too_many_arguments)]");
            }
            self.l(format!(
                "fn {}({}) -> ::core::result::Result<{ret}, {ERR}>{bound};",
                snake(&name),
                params.join(", ")
            ));
        }
        self.close("}");
        self.l("");
    }
}

/// The type of struct member `i`'s field `f` (a snake name).
fn fields_ty(g: &Gen<'_, '_>, i: usize, f: &str) -> Option<Type> {
    match &g.c.unit().members()[i].kind {
        MemberKind::Struct { fields, .. } => fields
            .iter()
            .find(|x| snake(&x.name.name) == f)
            .map(|x| x.ty.clone()),
        _ => None,
    }
}

/// One `[kernel]` interface major's ABI module, named `<label>_v<M>`
/// (`eventcount_v1`): `INTERFACE`, `MAJOR`, `MINOR` and `FUNCTIONS`, the
/// function table's length; and for each method its table index, whether
/// it is `[static]`, whether it uses the IPC buffer in each direction, and
/// its `In` and `Out` structs, one `u64` word a value in declaration order
/// (`crate::kernel::in_words`, `out_words`). The library's stubs load and
/// store registers by these structs' offsets, and `aspis-rt` fills and
/// reads them, so both include this module (ADR 0059, rule 5; K59). It
/// holds no code. `source` and `spdx` are as for [`super::generate`].
pub fn abi(c: &Checked, source: &str, spdx: &[String]) -> String {
    let memo = k::Memo::default();
    let unit = c.unit();
    let model = &c.model;
    let u = c.root;
    let mut out = String::new();
    for l in spdx {
        let _ = writeln!(out, "// {l}");
    }
    let _ = writeln!(
        out,
        "// {}/{}.{}: the ABI module, generated by idlc from {source}; don't edit.",
        unit.name,
        unit.major(),
        unit.version.minor
    );
    let label = unit.name.rsplit('.').next().unwrap_or_default();
    let methods: Vec<(usize, &ast::Member, &ast::Method)> = unit
        .members()
        .iter()
        .enumerate()
        .filter_map(|(i, m)| match &m.kind {
            MemberKind::Method(x) => Some((i, m, x)),
            _ => None,
        })
        .collect();
    let functions = methods
        .iter()
        .map(|(_, _, m)| u32::from(m.ordinal) + 1)
        .max()
        .unwrap_or(1);
    let _ = writeln!(
        out,
        "/// `{}` {}: the library's table functions' request and result layouts (ADR 0059, rule 5).",
        unit.name,
        unit.major()
    );
    let _ = writeln!(out, "#[allow(dead_code)]");
    let _ = writeln!(out, "pub mod {label}_v{} {{", unit.major());
    let _ = writeln!(out, "    /// The interface's ADR 0070 number.");
    let _ = writeln!(
        out,
        "    pub const INTERFACE: u16 = {:#06x};",
        layout::kernel_number(&unit.name).unwrap_or(0)
    );
    let _ = writeln!(out, "    pub const MAJOR: u16 = {};", unit.major());
    let _ = writeln!(out, "    /// The newest minor described.");
    let _ = writeln!(out, "    pub const MINOR: u16 = {};", unit.version.minor);
    let _ = writeln!(
        out,
        "    /// The function table's length: the highest method number, plus one. Slot 0, and a number no method has, hold 0."
    );
    let _ = writeln!(out, "    pub const FUNCTIONS: u16 = {functions};");
    // The interface's errors: each one's code, and its detail fields'
    // names as written. A detail word's name joins the error's name and
    // the field's before it becomes a Rust name, as `In`'s and `Out`'s
    // other words do (`k::in_words`): a field named after a Rust keyword
    // makes no raw identifier inside the joined word.
    let errors: Vec<(&str, i128, Vec<String>)> = unit
        .members()
        .iter()
        .filter_map(|m| match &m.kind {
            MemberKind::Error { name, code, fields } => Some((
                name.name.as_str(),
                code.value.unwrap_or_default(),
                fields
                    .iter()
                    .flatten()
                    .map(|f| f.name.name.clone())
                    .collect(),
            )),
            _ => None,
        })
        .collect();
    for (_, m, method) in methods {
        let stream = method
            .results
            .as_ref()
            .and_then(|r| r.stream.as_ref())
            .is_some();
        let results = method
            .results
            .as_ref()
            .map(|r| k::results(&r.kind))
            .unwrap_or_default();
        let ins = k::in_words(model, &memo, u, &method.params, stream);
        let mut outs = k::out_words(model, &memo, u, &results, stream);
        // The declared errors: their codes as a mask, and a result word
        // for each detail field, after the results, which the function
        // writes whatever the result (K30; `its_setup`'s `need_bits`).
        let mut mask = 0u64;
        for e in &method.errors {
            if let Some((name, code, fields)) = errors.iter().find(|x| x.0 == e.name) {
                if (0..64).contains(code) {
                    mask |= 1 << code;
                }
                outs.extend(fields.iter().map(|f| format!("{name}_{f}")));
            }
        }
        let buffer_in = method.params.iter().any(|p| {
            matches!(
                k::classify(model, &memo, u, &p.ty),
                Ok(Pass::Buffer(_) | Pass::Region(_))
            )
        });
        let buffer_out = stream
            || results.iter().any(|(_, t)| {
                matches!(
                    k::classify(model, &memo, u, t),
                    Ok(Pass::Buffer(_) | Pass::Region(_))
                )
            });
        let _ = writeln!(out);
        for d in crate::doc::rustdoc(&m.docs) {
            let _ = writeln!(out, "    #[doc = {}]", lit(&d));
        }
        let _ = writeln!(out, "    pub mod {} {{", snake(&method.name.name));
        let _ = writeln!(
            out,
            "        /// The method's number: its index in the function table."
        );
        let _ = writeln!(out, "        pub const INDEX: u16 = {};", method.ordinal);
        let _ = writeln!(
            out,
            "        /// `[static]`: the function ignores its target."
        );
        let _ = writeln!(
            out,
            "        pub const STATIC: bool = {};",
            ast::has_attr(&m.attrs, "static")
        );
        let _ = writeln!(
            out,
            "        /// Whether the request, and the reply, use the IPC buffer."
        );
        let _ = writeln!(out, "        pub const BUFFER_IN: bool = {buffer_in};");
        let _ = writeln!(out, "        pub const BUFFER_OUT: bool = {buffer_out};");
        let _ = writeln!(
            out,
            "        /// The interface's own errors the method declares: bit c for code c. The library returns any other status as `aspis.rpc`'s `internal` (K30)."
        );
        let _ = writeln!(out, "        pub const ERRORS: u64 = {mask:#x};");
        for (name, words) in [("In", &ins), ("Out", &outs)] {
            let _ = writeln!(out, "        #[repr(C)]");
            let _ = writeln!(
                out,
                "        #[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]"
            );
            if words.is_empty() {
                let _ = writeln!(out, "        pub struct {name} {{}}");
            } else {
                let _ = writeln!(out, "        pub struct {name} {{");
                for w in words {
                    let _ = writeln!(out, "            pub {}: u64,", snake(w));
                }
                let _ = writeln!(out, "        }}");
            }
        }
        let _ = writeln!(out, "    }}");
    }
    glue(c, &mut out);
    let _ = writeln!(out, "}}");
    out
}

/// The runtime's glue, inside an ABI module under `#[cfg(aspis_rt_glue)]`,
/// which only `aspis-rt` enables (ADR 0059, rule 1; ADR 0067, rule 10;
/// docs/design/call-language.md, "Back ends"): the interface's generated
/// `Calls`, implemented for `crate::kernel::Object<N>`, N its ADR 0070
/// number. Each call fills the method's `In`, puts its buffer-borne value
/// and K28's regions in the thread's IPC buffer, calls the table function
/// through `crate::glue::call`, and turns the return word and `Out` into
/// the result or a `CallError`, decoding a buffer-borne result through the
/// interface's generated `buffer` codecs. The runtime parses nothing
/// itself (ADR 0068, rule 2). The items it names in `crate` are aspis-rt's.
/// Its locals and helpers (`i_`, `o_`, `w_`, `page_`, `area_`, `c_`,
/// `own_`) end in `_`, as the generator's own items do, since no member
/// name does (names.abnf): a parameter named `i`, `page` or `own` can't
/// shadow them.
fn glue(c: &Checked, out: &mut String) {
    super::with_gen(c, |g| glue_with(c, g, out));
}

/// An error's detail field, as the glue fills it: its name as written,
/// whether it is one word, and whether it is optional.
type DetailField = (String, bool, bool);

fn glue_with(c: &Checked, gen_: &Gen<'_, '_>, out: &mut String) {
    let unit = c.unit();
    // An interface with no methods, such as its_device's, has no `Calls`.
    if !unit
        .members()
        .iter()
        .any(|m| matches!(m.kind, MemberKind::Method(_)))
    {
        return;
    }
    let model = &c.model;
    let u = c.root;
    let number = layout::kernel_number(&unit.name).unwrap_or(0);
    let api = format!(
        "::aspis_interfaces::{}::v{}",
        unit.name
            .split('.')
            .map(super::ident)
            .collect::<Vec<_>>()
            .join("::"),
        unit.major()
    );
    let mut g = String::new();
    let mut l = |indent: usize, line: &str| {
        if line.is_empty() {
            g.push('\n');
        } else {
            let _ = writeln!(g, "{}{line}", "    ".repeat(indent));
        }
    };
    l(0, "");
    l(
        1,
        "/// The runtime's glue: `Calls` over the library's table functions. Only aspis-rt enables it (ADR 0059, rule 1).",
    );
    l(1, "#[cfg(aspis_rt_glue)]");
    // `glue_`, not `glue`: a method's module of that name stands beside it.
    l(1, "mod glue_ {");
    l(2, "#[allow(unused_imports)]");
    l(2, "use ::idl_rt as rt;");
    l(2, &format!("use {api} as api;"));
    l(2, "/// The interface's own errors.");
    l(2, "type E = api::errors::Error<'static>;");
    l(
        2,
        "type R<T> = ::core::result::Result<T, rt::error::CallError<'static, E>>;",
    );
    l(2, "");
    // The interface's errors, each with its detail fields' names and
    // whether each is one word, and optional.
    let errors: Vec<(String, i128, Vec<DetailField>)> = unit
        .members()
        .iter()
        .filter_map(|m| match &m.kind {
            MemberKind::Error { name, code, fields } => Some((
                name.name.clone(),
                code.value.unwrap_or_default(),
                fields
                    .iter()
                    .flatten()
                    .map(|f| {
                        (
                            f.name.name.clone(),
                            k::is_word(model, u, &f.ty) || f.ty.optional,
                            f.ty.optional,
                        )
                    })
                    .collect(),
            )),
            _ => None,
        })
        .collect();
    l(
        2,
        "/// One of the interface's own errors by its code, with its detail fields at their defaults.",
    );
    l(2, "#[allow(dead_code)]");
    l(2, "fn own_(code: u16) -> E {");
    l(3, "match code {");
    for (name, code, fields) in &errors {
        let mut lit = String::new();
        for (f, _, _) in fields {
            let _ = write!(lit, "{}: ::core::default::Default::default(), ", snake(f));
        }
        l(
            4,
            &format!(
                "{code} => E::{v}(api::errors::detail::{v} {{ {lit}unknown_: ::core::default::Default::default() }}),",
                v = camel(name)
            ),
        );
    }
    l(
        4,
        "c => E::Unknown_ { code: c, detail: rt::view::Bytes::Borrowed(&[]) },",
    );
    l(3, "}");
    l(2, "}");
    l(2, "");

    let methods: Vec<(&ast::Member, &ast::Method)> = unit
        .members()
        .iter()
        .filter_map(|m| match &m.kind {
            MemberKind::Method(x) => Some((m, x)),
            _ => None,
        })
        .collect();
    let mut chunks = Vec::new();
    l(
        2,
        &format!("impl api::Calls for crate::kernel::Object<{number:#06x}> {{"),
    );
    for (m, method) in &methods {
        let name = snake(&method.name.name);
        let is_static = ast::has_attr(&m.attrs, "static");
        let stream = method.results.as_ref().and_then(|r| r.stream.as_ref());
        let results = method
            .results
            .as_ref()
            .map(|r| k::results(&r.kind))
            .unwrap_or_default();
        let cls = |t: &Type| k::classify(model, &gen_.kernel, u, t);
        let uses_buffer = method
            .params
            .iter()
            .any(|p| matches!(cls(&p.ty), Ok(Pass::Buffer(_) | Pass::Region(_))))
            || results
                .iter()
                .any(|(_, t)| matches!(cls(t), Ok(Pass::Buffer(_) | Pass::Region(_))));
        let target = if is_static { "0" } else { "self.0" };

        if let Some(r) = stream {
            // A kernel stream: the call returns a handle, and each read is
            // the `<m>_chunk` function below, which `crate::kernel::Stream`
            // calls with the position and the text offset.
            let item = model
                .resolve(u, r)
                .and_then(|id| match &model.member(id).kind {
                    MemberKind::Struct { name, .. } => Some(camel(&name.name)),
                    _ => None,
                })
                .unwrap_or_default();
            let upper = super::upper(&method.name.name);
            let raw = &method.name.name;
            l(
                3,
                &format!(
                    "type {}Stream = crate::kernel::Stream<api::plain::{item}, E, {{ api::buffer::{upper}_ITEM_MAX }}>;",
                    camel(raw)
                ),
            );
            l(3, "");
            l(
                3,
                &format!(
                    "fn {name}(&self, after: ::core::option::Option<u64>) -> R<Self::{}Stream> {{",
                    camel(raw)
                ),
            );
            l(
                4,
                &format!(
                    "::core::result::Result::Ok(crate::kernel::Stream::new(self.0, after, {raw}_chunk, api::buffer::{raw}_item_prefix, api::buffer::decode_{raw}_item))"
                ),
            );
            l(3, "}");
            chunks.push((raw.clone(), refusal(method, &errors)));
            continue;
        }

        let mut params = Vec::new();
        if !is_static {
            params.push("&self".to_string());
        }
        let mut body: Vec<String> = Vec::new();
        let ins = k::in_words(model, &gen_.kernel, u, &method.params, false);
        let mutable_in = !ins.is_empty();
        body.push(format!(
            "let {}i_ = super::{name}::In::default();",
            if mutable_in { "mut " } else { "" }
        ));
        body.push(format!("let mut o_ = super::{name}::Out::default();"));
        if uses_buffer {
            body.push("let page_ = crate::buffer::Page::current().ok_or(crate::kernel::Local::NoBuffer).map_err(crate::kernel::local)?;".into());
        }
        for p in &method.params {
            let pn = snake(&p.name.name);
            params.push(format!(
                "{pn}: {}",
                prefix_api(&gen_.param_ty(u, &p.ty, TOP))
            ));
            match cls(&p.ty) {
                Ok(Pass::Words(sfx)) if p.ty.optional && !k::is_word(model, u, &p.ty) => {
                    let _ = sfx;
                    body.push(format!("i_.{pn} = rt::kernel::deadline({pn});"));
                }
                Ok(Pass::Words(sfx)) if sfx.len() == 1 && sfx[0].is_empty() => {
                    body.push(format!("i_.{pn} = rt::kernel::word(&{pn});"));
                }
                // A struct of no fields is no words: nothing reads it.
                Ok(Pass::Words(sfx)) if sfx.is_empty() => {
                    body.push(format!("let _ = {pn};"));
                }
                Ok(Pass::Words(sfx)) => {
                    for f in sfx {
                        body.push(format!(
                            "i_.{} = rt::kernel::word(&{pn}.{});",
                            snake(&format!("{}_{f}", p.name.name)),
                            snake(&f)
                        ));
                    }
                }
                Ok(Pass::Region(Region::Message)) => body.push(format!(
                    "i_.{} = crate::ipc::put_message(page_, {pn}.label, {pn}.data.as_slice(), {pn}.caps.as_slice()).map_err(crate::kernel::local)?;",
                    snake(&format!("{}_info", p.name.name))
                )),
                Ok(Pass::Region(Region::ReceiveSlots)) => body.push(format!(
                    "crate::ipc::put_receive_slots(page_, {pn}.iter().map(|s| (s.cnode, s.index, s.depth))).map_err(crate::kernel::local)?;"
                )),
                Ok(Pass::Buffer(_)) => body.push(format!(
                    "crate::kernel::put_buffer(page_, |area_| api::buffer::encode_{}({pn}, area_)).map_err(crate::kernel::local)?;",
                    method.name.name
                )),
                _ => {}
            }
        }
        let buffer_arg = if uses_buffer {
            "page_.ptr()"
        } else {
            "::core::ptr::null_mut()"
        };
        body.push("// SAFETY: `In` and `Out` are this method's layouts in its ABI module, and the buffer, if any, is the thread's.".into());
        body.push(format!(
            "let w_ = unsafe {{ crate::glue::call(super::INTERFACE, super::MAJOR, super::{name}::INDEX, {target}, &i_, &mut o_, {buffer_arg}) }}.map_err(crate::kernel::local)?;"
        ));
        // The own error, with the detail words the method's `Out` carries.
        body.push(refusal(method, &errors));
        // The results.
        let value = |n: &str, t: &Type, ty_path: Option<String>| -> String {
            match cls(t) {
                Ok(Pass::Words(sfx)) if sfx.len() == 1 && sfx[0].is_empty() => {
                    format!("crate::kernel::result(o_.{})?", snake(n))
                }
                Ok(Pass::Words(sfx)) => {
                    let mut lit = String::new();
                    for f in &sfx {
                        let _ = write!(
                            lit,
                            "{}: crate::kernel::result(o_.{})?, ",
                            snake(f),
                            snake(&format!("{n}_{f}"))
                        );
                    }
                    format!("{} {{ {lit}}}", ty_path.unwrap_or_default())
                }
                Ok(Pass::Region(Region::Delivery)) => format!(
                    "{{ let d = crate::ipc::take_delivery(page_, o_.{}, o_.{}).map_err(crate::kernel::local)?; api::plain::Delivery {{ label: d.label, data: d.data, transferred: d.transferred, unwrapped: d.unwrapped, badges: d.badges, advance: d.advance, badge: d.badge }} }}",
                    snake(&format!("{n}_info")),
                    snake(&format!("{n}_badge"))
                ),
                Ok(Pass::Buffer(Shape::Seq)) => format!(
                    "crate::kernel::take_buffer(page_, |area_| api::buffer::decode_{}(area_, o_.{})).map_err(crate::kernel::local)?",
                    method.name.name,
                    snake(&format!("{n}_count"))
                ),
                Ok(Pass::Buffer(Shape::Octets)) => format!(
                    "crate::kernel::take_buffer(page_, |area_| api::buffer::decode_{}(area_, o_.{})).map_err(crate::kernel::local)?",
                    method.name.name,
                    snake(&format!("{n}_length"))
                ),
                Ok(Pass::Buffer(Shape::Fixed)) => format!(
                    "crate::kernel::take_buffer(page_, |area_| api::buffer::decode_{}(area_)).map_err(crate::kernel::local)?",
                    method.name.name
                ),
                _ => "::core::default::Default::default()".into(),
            }
        };
        let plain_struct = |t: &Type| {
            k::struct_of(model, u, t).map(|(_, _, sn)| format!("api::plain::{}", camel(sn)))
        };
        let (ret, expr) = match method.results.as_ref().map(|r| &r.kind) {
            None | Some(ast::ResultsKind::None) => ("()".to_string(), "()".to_string()),
            Some(ast::ResultsKind::Single(t)) => (
                prefix_api(&gen_.pty(u, t, TOP)),
                value("result", t, plain_struct(t)),
            ),
            Some(ast::ResultsKind::Fields(fs)) => {
                let mut lit = String::new();
                for f in fs {
                    let _ = write!(
                        lit,
                        "{}: {}, ",
                        snake(&f.name.name),
                        value(&f.name.name, &f.ty, plain_struct(&f.ty))
                    );
                }
                (
                    format!("api::methods::{name}::Results"),
                    format!("api::methods::{name}::Results {{ {lit}}}"),
                )
            }
        };
        body.push(format!("::core::result::Result::Ok({expr})"));

        l(3, "");
        if params.len() > 7 {
            l(3, "#[allow(clippy::too_many_arguments)]");
        }
        l(
            3,
            &format!("fn {name}({}) -> R<{ret}> {{", params.join(", ")),
        );
        for b in &body {
            l(4, b);
        }
        l(3, "}");
    }
    l(2, "}");

    // Each kernel stream's read of one piece. A refusal carries its
    // error's detail words, as any other method's does.
    for (raw, refusal) in chunks {
        l(2, "");
        l(
            2,
            &format!(
                "/// One read of `{raw}`'s stream: the item after `after`, or the oldest, from `offset` in its last field (kernel specification, \"The log ring\")."
            ),
        );
        l(
            2,
            &format!(
                "fn {raw}_chunk(target: u64, after: ::core::option::Option<u64>, offset: u64) -> R<crate::kernel::Chunk> {{"
            ),
        );
        l(
            3,
            "let page_ = crate::buffer::Page::current().ok_or(crate::kernel::Local::NoBuffer).map_err(crate::kernel::local)?;",
        );
        l(
            3,
            &format!(
                "let i_ = super::{}::In {{ after_present: u64::from(after.is_some()), after: after.unwrap_or(0), offset }};",
                snake(&raw)
            ),
        );
        l(
            3,
            &format!("let mut o_ = super::{}::Out::default();", snake(&raw)),
        );
        l(
            3,
            "// SAFETY: `In` and `Out` are this method's layouts in its ABI module, and the buffer is the thread's.",
        );
        l(
            3,
            &format!(
                "let w_ = unsafe {{ crate::glue::call(super::INTERFACE, super::MAJOR, super::{}::INDEX, target, &i_, &mut o_, page_.ptr()) }}.map_err(crate::kernel::local)?;",
                snake(&raw)
            ),
        );
        l(3, &refusal);
        l(
            3,
            "::core::result::Result::Ok(crate::kernel::Chunk { page: page_, position: o_.position, written: o_.written, length: o_.length, present: o_.present != 0, lost: o_.lost != 0 })",
        );
        l(2, "}");
    }
    l(1, "}");
    out.push_str(&g);
}

/// The glue's line that turns a nonzero return word into the call's
/// error: one of the interface's own errors the method lists, with its
/// detail fields read from their words of `Out` (K30), or any other code
/// by `own_`, with its detail fields at their defaults. Each detail word is
/// named by the error's name and the field's, joined, as `abi` names it.
fn refusal(method: &ast::Method, errors: &[(String, i128, Vec<DetailField>)]) -> String {
    let mut arms = String::new();
    for e in &method.errors {
        let Some((en, code, fields)) = errors.iter().find(|x| x.0 == e.name) else {
            continue;
        };
        if fields.is_empty() {
            continue;
        }
        let mut lit = String::new();
        for (f, word, optional) in fields {
            let src = format!("o_.{}", snake(&format!("{en}_{f}")));
            let v = match (word, optional) {
                (true, true) => format!("crate::kernel::detail_opt({src})"),
                (true, false) => format!("crate::kernel::detail({src})"),
                _ => "::core::default::Default::default()".into(),
            };
            let _ = write!(lit, "{}: {v}, ", snake(f));
        }
        let _ = write!(
            arms,
            "{code} => E::{v}(api::errors::detail::{v} {{ {lit}unknown_: ::core::default::Default::default() }}), ",
            v = camel(en)
        );
    }
    if arms.is_empty() {
        "if w_ != 0 { return ::core::result::Result::Err(crate::kernel::fail(w_, own_)); }".into()
    } else {
        format!(
            "if w_ != 0 {{ return ::core::result::Result::Err(crate::kernel::fail(w_, |c_| match c_ {{ {arms}c_ => own_(c_) }})); }}"
        )
    }
}

/// Puts `api::` before the interface module's own paths, `plain::`,
/// `types::` and `methods::`, wherever they start a path.
fn prefix_api(ty: &str) -> String {
    let mut out = String::new();
    let mut rest = ty;
    while !rest.is_empty() {
        let at = ["plain::", "types::", "methods::"]
            .iter()
            .filter_map(|p| rest.find(p).map(|i| (i, *p)))
            .filter(|(i, _)| {
                // Only at a path's start: not after `::` or a letter.
                let before = &rest[..*i];
                !(before.ends_with("::")
                    || before.ends_with(|ch: char| ch.is_alphanumeric() || ch == '_'))
            })
            .min_by_key(|(i, _)| *i);
        match at {
            Some((i, p)) => {
                out.push_str(&rest[..i]);
                out.push_str("api::");
                out.push_str(p);
                rest = &rest[i + p.len()..];
            }
            None => {
                out.push_str(rest);
                break;
            }
        }
    }
    out
}
