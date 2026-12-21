// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! How a `[kernel]` method's parameters and results travel between a
//! program, the kernel interface library and the kernel (ADR 0059, rules 1
//! and 5; ADR 0067, rule 10; docs/design/call-language.md, "Back ends";
//! kernel specification K28 and "The kernel interface library").
//!
//! The checker enforces these rules on every `[kernel]` method, and the
//! Rust back end lays out the library's `#[repr(C)]` request and result
//! structs, and the buffer codecs, from the same classification:
//!
//! - **Words.** An integer, a bool, an enum, a flags type or a
//!   `slot<...>` is one 64-bit word of the method's `In` or `Out` struct,
//!   in declaration order. A struct of at most [`MAX_FLAT`] such fields,
//!   such as a slot named seL4's way, flattens into one word a field.
//! - **K28's regions.** An endpoint's `message` and `delivery`, and its
//!   receive slots, a `seq<slot_name, 3>`, travel where K28 puts them: the
//!   message's info word and register words, its capabilities and badges,
//!   and the receive slots, each in its fixed place in the IPC buffer.
//! - **The buffer.** Besides those, at most one value in each direction
//!   travels in the IPC buffer's message area, in `idl_rt::kernel`'s word
//!   layout: a sequence, bytes, a string, an array, or a larger struct.
//!   A message and receive slots travel only in a request, a delivery
//!   only in a reply, each at most once, and a message or a delivery never
//!   beside a buffer-borne value, since both fill the message area. A
//!   region's struct has K28's fields, by name, type and order, since the
//!   runtime's glue moves them into and out of fixed types.
//! - **Optionals.** A `deadline: u64?` on any method (0 for none), an
//!   `after: u64?` on a stream method (a presence word and the value), and
//!   an optional slot (0 for none). An error's detail field may also be an
//!   optional integer, one word whose 0 means none. No other optional.
//! - **Errors.** Each detail field of an error a method lists is one word
//!   of its `Out`, and every error code a method lists is below 64, since
//!   the library's mask of declared codes is one word.
//! - **Streams.** A stream method names an object, takes only
//!   `after: u64?` and returns only its stream, whose item ends in a
//!   string or bytes, which the library reads in pieces. The item's other
//!   fields and its last field's length word fit in one piece with room
//!   for a word of octets ([`BUFFER_ROOM`]), since the runtime reads them
//!   from each piece. The whole item, at its largest encoding, is at most
//!   [`STREAM_ITEM_MAX`] octets, since the runtime puts the pieces
//!   together in a scratch of that size.
//! - **Arrays.** An array longer than [`MAX_DEFAULT_ARRAY`] is never a
//!   sequence's or an array's element: Rust derives no `Default` for it.
//! - **Names.** No two words of a method's `In` or `Out` share a name, and
//!   no two methods' codecs share a function's name ([`codec_names`]).
//!
//! Floats, IDs, UUIDs, unions and capabilities never travel in a
//! `[kernel]` call: the kernel reads words, and names capabilities by their
//! address in the caller's space.

use alloc::{collections::BTreeMap, format, string::String, vec::Vec};
use core::cell::RefCell;

use crate::{
    ast::{BaseType, Field, IntType, MemberKind, ResultsKind, Type},
    model::{Model, TypeId},
};

/// The most fields a struct flattens into words.
pub const MAX_FLAT: usize = 8;

/// The octets of the IPC buffer's message area that a buffer-borne value
/// may fill: the 960-octet message area, less its first 32 octets, which
/// mirror registers x2 to x5 (K28). A kernel stream's item may be larger:
/// the library reads it in pieces.
pub const BUFFER_ROOM: u64 = 960 - 32;

/// The most octets a kernel stream's item may take whole, at its largest
/// encoding: 4 KiB. `aspis-rt`'s stream handle puts an item's pieces
/// together in a scratch it holds inline (`Stream`'s `N`, the generated
/// `<M>_ITEM_MAX`), so the bound keeps a handle at one page, the IPC
/// buffer's size, on a `no_std` program's stack.
pub const STREAM_ITEM_MAX: u64 = 4096;

/// The names of K28's region types, which an endpoint's methods use.
pub const MESSAGE: &str = "message";
pub const DELIVERY: &str = "delivery";
/// The element of a `seq<slot_name, 3>` of receive slots.
pub const SLOT_NAME: &str = "slot_name";

/// One of K28's regions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Region {
    /// A message to send: its info word in `In`, its data in the message
    /// area (the first 32 octets in registers x2 to x5), its capabilities'
    /// addresses at the buffer's capability words.
    Message,
    /// What a receive delivers: its info word and badge in `Out`, its data
    /// in the message area, its badges at the buffer's badge words.
    Delivery,
    /// Up to three receive slots, at the buffer's receive-slot words.
    ReceiveSlots,
}

/// How one value travels.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Pass {
    /// Words of `In` or `Out`, named by these suffixes: one empty suffix
    /// for a scalar, a field name each for a flattened struct.
    Words(Vec<String>),
    Region(Region),
    /// The value in the buffer, of this shape.
    Buffer(Shape),
}

/// What a buffer-borne value is, for the word that sizes it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Shape {
    /// A sequence: a result's count comes back in a word of `Out`.
    Seq,
    /// Bytes or a string: a result's length comes back in a word of `Out`.
    Octets,
    /// A struct or an array: fixed in size, with no count.
    Fixed,
}

/// The type a reference names, through aliases: its unit and member, and
/// whether an alias on the way was optional.
fn deref<'m>(model: &'m Model, u: usize, t: &'m Type) -> Option<(usize, &'m Type)> {
    let mut cur = (u, t);
    // Aliases can't form a cycle in a checked file; bound the walk anyway.
    for _ in 0..64 {
        let BaseType::Ref(r) = &cur.1.base else {
            return Some(cur);
        };
        let id = model.resolve(cur.0, r)?;
        match &model.member(id).kind {
            MemberKind::Alias { ty, .. } => cur = (id.unit, ty),
            _ => return Some(cur),
        }
    }
    None
}

/// A type's base, through aliases, with the unit it resolves in.
pub fn deref_base<'m>(model: &'m Model, u: usize, t: &'m Type) -> Option<&'m BaseType> {
    deref(model, u, t).map(|(_, t2)| &t2.base)
}

/// The fields K28 gives each region's struct, in order, with their types
/// as written: the library's glue reads and writes them at fixed places,
/// by these names, into and out of `aspis-rt`'s fixed types
/// (`put_message`, `put_receive_slots`, `take_delivery`).
const REGION_FIELDS: [(Region, &[(&str, &str)]); 3] = [
    (
        Region::Message,
        &[
            ("label", "u64"),
            ("data", "bytes<960>"),
            ("caps", "seq<u64, 3>"),
        ],
    ),
    (
        Region::Delivery,
        &[
            ("label", "u64"),
            ("data", "bytes<960>"),
            ("transferred", "u8"),
            ("unwrapped", "u8"),
            ("badges", "seq<u64, 3>"),
            ("advance", "bool"),
            ("badge", "u64"),
        ],
    ),
    (
        Region::ReceiveSlots,
        &[("cnode", "u64"), ("index", "u64"), ("depth", "u8")],
    ),
];

/// A region field's type as K28's table writes it, through aliases: a
/// bool, an integer, bytes or a sequence of them; anything else is `?`,
/// which no entry matches.
fn region_type(model: &Model, u: usize, t: &Type, depth: usize) -> String {
    let Some((u2, t2)) = deref(model, u, t).filter(|_| depth < 8) else {
        return "?".into();
    };
    if t.optional || t2.optional {
        return "?".into();
    }
    let bound = |b: &crate::ast::Bound| {
        model
            .bound(u2, b)
            .map_or_else(|| "?".into(), |n| alloc::string::ToString::to_string(&n))
    };
    match &t2.base {
        BaseType::Bool => "bool".into(),
        BaseType::Int(w) => w.word().into(),
        BaseType::Bytes(b) => format!("bytes<{}>", bound(b)),
        BaseType::Seq(e, b) => format!(
            "seq<{}, {}>",
            region_type(model, u2, e, depth + 1),
            bound(b)
        ),
        _ => "?".into(),
    }
}

/// Why a value [`classify`] took for a region by its struct's name isn't
/// that region's shape, if it isn't: its struct (for receive slots, its
/// element's) must have K28's fields, by name, type and order.
pub fn region_problem(model: &Model, u: usize, t: &Type, r: Region) -> Option<String> {
    let (su, fields) = match r {
        Region::ReceiveSlots => {
            let (u2, t2) = deref(model, u, t)?;
            let BaseType::Seq(e, b) = &t2.base else {
                return Some("it isn't a sequence".into());
            };
            if model.bound(u2, b) != Some(3) {
                return Some("receive slots are a seq<slot_name, 3>".into());
            }
            let (id, fields, _) = struct_of(model, u2, e)?;
            (id.unit, fields)
        }
        _ => {
            let (id, fields, _) = struct_of(model, u, t)?;
            (id.unit, fields)
        }
    };
    let want = REGION_FIELDS.iter().find(|(x, _)| *x == r)?.1;
    let have: Vec<(&str, String)> = fields
        .iter()
        .map(|f| (f.name.name.as_str(), region_type(model, su, &f.ty, 0)))
        .collect();
    let same = have.len() == want.len()
        && have
            .iter()
            .zip(want)
            .all(|((hn, ht), (wn, wt))| hn == wn && ht == wt);
    (!same).then(|| {
        let fields: Vec<String> = want.iter().map(|(n, t)| format!("{n}: {t}")).collect();
        format!("its fields are not K28's, {}", fields.join(", "))
    })
}

/// The named struct a type is, through aliases.
pub fn struct_of<'m>(
    model: &'m Model,
    u: usize,
    t: &'m Type,
) -> Option<(TypeId, &'m [Field], &'m str)> {
    let (u2, t2) = deref(model, u, t)?;
    let BaseType::Ref(r) = &t2.base else {
        return None;
    };
    let id = model.resolve(u2, r)?;
    match &model.member(id).kind {
        MemberKind::Struct { name, fields } => Some((id, fields, name.name.as_str())),
        _ => None,
    }
}

/// Whether a type is one word: an integer, a bool, an enum, a flags type
/// or a slot, or an optional slot.
pub fn is_word(model: &Model, u: usize, t: &Type) -> bool {
    let Some((u2, t2)) = deref(model, u, t) else {
        return false;
    };
    if t.optional || t2.optional {
        return matches!(t2.base, BaseType::Slot(..));
    }
    match &t2.base {
        BaseType::Bool | BaseType::Int(_) | BaseType::Slot(..) => true,
        BaseType::Ref(r) => model
            .resolve(u2, r)
            .is_some_and(|id| matches!(model.member(id).kind, MemberKind::Enum { .. })),
        _ => false,
    }
}

/// Why a type can't travel in the buffer layout, if it can't.
pub fn buffer_problem(model: &Model, memo: &Memo, u: usize, t: &Type) -> Option<String> {
    Walk::new(model, memo, true)
        .problem(u, t, 0)
        .map(String::from)
}

/// Why a field of a `[kernel]` interface's struct has no word layout, if
/// it hasn't. The Rust back end gives every struct of a `[kernel]`
/// interface, whether or not a call carries it, a plain form and its word
/// layout (`idl_rt::kernel::Words`), so each field is a word or a value
/// the buffer layout holds. A field of a struct type is that struct's own
/// to judge, so this doesn't walk into it; nor does it judge what the
/// checker refuses elsewhere, a name that doesn't resolve or a capability.
pub fn field_problem(model: &Model, u: usize, t: &Type) -> Option<String> {
    // It walks into no struct, so it needs no memo of them.
    Walk::new(model, &Memo::default(), false)
        .problem(u, t, 0)
        .map(String::from)
}

/// What walks of one model's values learned about its named structs, per
/// struct and depth: whether each can travel in the buffer layout
/// ([`buffer_problem`]) and the most octets it takes there
/// ([`max_octets`]). A struct naming another twice, and that one a third
/// twice, and so on, makes a number of paths exponential in its depth, but
/// only as many structs as its depth; and a wide struct that many
/// parameters carry would be walked again for each. So one memo serves a
/// whole check of a unit, or a whole back-end pass, and each struct is
/// walked once at each depth. A memo answers for the model it was first
/// used with only: a [`TypeId`] names a struct of one model.
#[derive(Debug, Default)]
pub struct Memo {
    problems: RefCell<BTreeMap<(TypeId, usize), Option<&'static str>>>,
    octets: RefCell<BTreeMap<(TypeId, usize), u64>>,
}

/// A walk of a value's shape, through a [`Memo`].
struct Walk<'m> {
    model: &'m Model,
    memo: &'m Memo,
    /// Whether to walk into a named struct's fields: a value's whole
    /// shape ([`buffer_problem`]), or a struct's own field's
    /// ([`field_problem`]).
    nested: bool,
}

impl<'m> Walk<'m> {
    fn new(model: &'m Model, memo: &'m Memo, nested: bool) -> Self {
        Walk {
            model,
            memo,
            nested,
        }
    }

    fn problem(&mut self, u: usize, t: &Type, depth: usize) -> Option<&'static str> {
        let model = self.model;
        if depth > 64 {
            return Some("it nests too deep");
        }
        if is_word(model, u, t) {
            return None;
        }
        let Some((u2, t2)) = deref(model, u, t) else {
            return self.nested.then_some("it doesn't resolve");
        };
        if t.optional || t2.optional {
            return Some(
                "a [kernel] value is optional only as a slot, a `deadline: u64?` or a stream's `after: u64?`",
            );
        }
        match &t2.base {
            BaseType::String(_) | BaseType::Bytes(_) => None,
            BaseType::Seq(e, _) | BaseType::Array(e, _) => {
                if e.optional && !matches!(e.base, BaseType::Slot(..)) {
                    return Some("a [kernel] sequence's elements aren't optional");
                }
                self.problem(u2, e, depth + 1)
            }
            BaseType::Ref(r) => {
                let Some(id) = model.resolve(u2, r) else {
                    return self.nested.then_some("it doesn't resolve");
                };
                match &model.member(id).kind {
                    MemberKind::Struct { fields, .. } if self.nested => {
                        if let Some(p) = self.memo.problems.borrow().get(&(id, depth)) {
                            return *p;
                        }
                        let p = fields
                            .iter()
                            .find_map(|f| self.problem(id.unit, &f.ty, depth + 1));
                        self.memo.problems.borrow_mut().insert((id, depth), p);
                        p
                    }
                    MemberKind::Union { .. } => Some("a [kernel] call carries no union"),
                    _ => None,
                }
            }
            BaseType::Cap(..) | BaseType::Session => self
                .nested
                .then_some("a [kernel] call names capabilities by slot<...>"),
            BaseType::F32 | BaseType::F64 => Some("a [kernel] call carries no float"),
            BaseType::Id | BaseType::Uuid => Some("a [kernel] call carries no ID or UUID"),
            // is_word took these.
            BaseType::Bool | BaseType::Int(_) | BaseType::Slot(..) => None,
        }
    }

    fn octets(&mut self, u: usize, t: &Type, depth: usize) -> u64 {
        const W: u64 = 8;
        let model = self.model;
        if depth > 64 {
            return u64::MAX;
        }
        if is_word(model, u, t) {
            return W;
        }
        let Some((u2, t2)) = deref(model, u, t) else {
            return u64::MAX;
        };
        let bound = |b: &crate::ast::Bound| {
            u64::try_from(model.bound(u2, b).unwrap_or(0)).unwrap_or(u64::MAX)
        };
        match &t2.base {
            BaseType::String(b) | BaseType::Bytes(b) => {
                W.saturating_add(bound(b).div_ceil(W).saturating_mul(W))
            }
            BaseType::Seq(e, b) => {
                W.saturating_add(bound(b).saturating_mul(self.octets(u2, e, depth + 1)))
            }
            BaseType::Array(e, b) => bound(b).saturating_mul(self.octets(u2, e, depth + 1)),
            BaseType::Ref(r) => match model.resolve(u2, r).map(|id| (id, &model.member(id).kind)) {
                Some((id, MemberKind::Struct { fields, .. })) => {
                    if let Some(n) = self.memo.octets.borrow().get(&(id, depth)) {
                        return *n;
                    }
                    let n = fields.iter().fold(0u64, |a, f| {
                        a.saturating_add(self.octets(id.unit, &f.ty, depth + 1))
                    });
                    self.memo.octets.borrow_mut().insert((id, depth), n);
                    n
                }
                _ => W,
            },
            _ => W,
        }
    }
}

/// The longest array whose Rust form has a derived `Default`: core
/// implements it for arrays of at most 32 elements. The back end writes a
/// longer array's out where it is a struct's field or a result, but
/// `idl_rt::kernel`'s sequences and arrays need their elements' own
/// `Default`, so a longer array is never a sequence's or an array's
/// element.
pub const MAX_DEFAULT_ARRAY: u64 = 32;

/// The length of the array a type is, through aliases, when it is not
/// optional and longer than [`MAX_DEFAULT_ARRAY`].
pub fn long_array(model: &Model, u: usize, t: &Type) -> Option<u64> {
    let (u2, t2) = deref(model, u, t)?;
    if t.optional || t2.optional {
        return None;
    }
    let BaseType::Array(_, b) = &t2.base else {
        return None;
    };
    let n = u64::try_from(model.bound(u2, b)?).ok()?;
    (n > MAX_DEFAULT_ARRAY).then_some(n)
}

/// The most octets a buffer-borne value takes in the word layout,
/// counting a sequence's count word and an octet string's length word.
pub fn max_octets(model: &Model, memo: &Memo, u: usize, t: &Type) -> u64 {
    Walk::new(model, memo, true).octets(u, t, 0)
}

/// How a parameter, result or struct-typed value travels, or why it
/// can't. Optional integers are the caller's to judge by name
/// ([`optional_ok`]); here an optional `u64` is one word.
pub fn classify(model: &Model, memo: &Memo, u: usize, t: &Type) -> Result<Pass, String> {
    if t.optional && matches!(t.base, BaseType::Int(IntType::U64)) {
        return Ok(Pass::Words(alloc::vec![String::new()]));
    }
    if is_word(model, u, t) {
        return Ok(Pass::Words(alloc::vec![String::new()]));
    }
    if let Some((_, fields, name)) = struct_of(model, u, t) {
        if !t.optional {
            if name == MESSAGE {
                return Ok(Pass::Region(Region::Message));
            }
            if name == DELIVERY {
                return Ok(Pass::Region(Region::Delivery));
            }
        }
        if fields.len() <= MAX_FLAT
            && fields.iter().all(|f| is_word(model, u, &f.ty))
            && !t.optional
        {
            return Ok(Pass::Words(
                fields.iter().map(|f| f.name.name.clone()).collect(),
            ));
        }
    }
    if let Some((u2, t2)) = deref(model, u, t)
        && let BaseType::Seq(e, _) = &t2.base
        && !t.optional
        && struct_of(model, u2, e).is_some_and(|(_, _, n)| n == SLOT_NAME)
    {
        return Ok(Pass::Region(Region::ReceiveSlots));
    }
    if let Some(why) = buffer_problem(model, memo, u, t) {
        return Err(why);
    }
    let shape = match deref(model, u, t).map(|(_, t2)| &t2.base) {
        Some(BaseType::Seq(..)) => Shape::Seq,
        Some(BaseType::String(_) | BaseType::Bytes(_)) => Shape::Octets,
        _ => Shape::Fixed,
    };
    Ok(Pass::Buffer(shape))
}

/// Whether an optional value is one a `[kernel]` call may take: a slot, a
/// `deadline: u64?`, or a stream method's `after: u64?`.
pub fn optional_ok(model: &Model, u: usize, f: &Field, stream: bool) -> bool {
    if !f.ty.optional {
        return true;
    }
    if is_word(model, u, &f.ty) {
        return true;
    }
    let u64_ = matches!(f.ty.base, BaseType::Int(IntType::U64));
    u64_ && (f.name.name == "deadline" || (stream && f.name.name == "after"))
}

/// The result fields of a method, as `(name, type)`: a single result is
/// named `result`.
pub fn results(kind: &ResultsKind) -> Vec<(String, Type)> {
    match kind {
        ResultsKind::None => Vec::new(),
        ResultsKind::Single(t) => alloc::vec![("result".into(), t.clone())],
        ResultsKind::Fields(fs) => fs
            .iter()
            .map(|f| (f.name.name.clone(), f.ty.clone()))
            .collect(),
    }
}

/// The words of a method's `In` struct, in order (ADR 0059, rule 5; K59).
/// A stream method's call reads one item, and takes the octet offset to
/// resume a long item from (kernel specification, "The log ring").
pub fn in_words(
    model: &Model,
    memo: &Memo,
    u: usize,
    params: &[Field],
    stream: bool,
) -> Vec<String> {
    let mut out = Vec::new();
    for p in params {
        let n = &p.name.name;
        if p.ty.optional && stream && n == "after" && !is_word(model, u, &p.ty) {
            out.push(format!("{n}_present"));
            out.push(n.clone());
            continue;
        }
        match classify(model, memo, u, &p.ty) {
            Ok(Pass::Words(sfx)) => out.extend(sfx.iter().map(|s| join(n, s))),
            Ok(Pass::Region(Region::Message)) => out.push(format!("{n}_info")),
            _ => {}
        }
    }
    if stream {
        out.push("offset".into());
    }
    out
}

/// The words of a method's `Out` struct, in order. A stream method's call
/// returns one item's position (its resume token), the octets of its last
/// variable field written and that field's full length, whether an item
/// was written, and whether items before it were lost.
pub fn out_words(
    model: &Model,
    memo: &Memo,
    u: usize,
    results: &[(String, Type)],
    stream: bool,
) -> Vec<String> {
    let mut out = Vec::new();
    for (n, t) in results {
        match classify(model, memo, u, t) {
            Ok(Pass::Words(sfx)) => out.extend(sfx.iter().map(|s| join(n, s))),
            Ok(Pass::Region(Region::Delivery)) => {
                out.push(format!("{n}_info"));
                out.push(format!("{n}_badge"));
            }
            Ok(Pass::Buffer(Shape::Seq)) => out.push(format!("{n}_count")),
            Ok(Pass::Buffer(Shape::Octets)) => out.push(format!("{n}_length")),
            _ => {}
        }
    }
    if stream {
        out.extend(["position", "written", "length", "present", "lost"].map(String::from));
    }
    out
}

/// The functions a method's codecs take in its interface's generated
/// `buffer` module (`rust::kernel`): `encode_<m>` for a buffer-borne
/// parameter, `decode_<m>` for a buffer-borne result, and for a kernel
/// stream `decode_<m>_item` and `<m>_item_prefix`. Two methods' names may
/// make one function's, as `decode_<m>_item` of a stream `m` and
/// `decode_<n>` of a method `n` named `m_item` do.
pub fn codec_names(model: &Model, memo: &Memo, u: usize, m: &crate::ast::Method) -> Vec<String> {
    let name = &m.name.name;
    let mut out = Vec::new();
    if m.params
        .iter()
        .any(|p| matches!(classify(model, memo, u, &p.ty), Ok(Pass::Buffer(_))))
    {
        out.push(format!("encode_{name}"));
    }
    let results = m
        .results
        .as_ref()
        .map(|r| results(&r.kind))
        .unwrap_or_default();
    if results
        .iter()
        .any(|(_, t)| matches!(classify(model, memo, u, t), Ok(Pass::Buffer(_))))
    {
        out.push(format!("decode_{name}"));
    }
    if m.results.as_ref().is_some_and(|r| r.stream.is_some()) {
        out.push(format!("decode_{name}_item"));
        out.push(format!("{name}_item_prefix"));
    }
    out
}

fn join(name: &str, suffix: &str) -> String {
    if suffix.is_empty() {
        name.into()
    } else {
        format!("{name}_{suffix}")
    }
}
