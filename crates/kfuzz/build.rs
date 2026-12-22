// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Generates the method table (`src/table.rs`) from the `[kernel]`
//! interfaces under `interfaces/aspis/kernel/`, as `crates/rt/build.rs`
//! generates the ABI modules: one row a method, with the type of each word
//! of its request and its result, what travels in the IPC buffer, and the
//! errors it declares. So a method an interface gains is in the table with
//! no edit here.
//!
//! The words are named and ordered as the ABI modules' `In` and `Out`
//! (`idl::kernel::in_words`, `out_words`), and the script stops if its own
//! walk of the types gives other names.
//!
//! A path with a space in any component is one of iCloud's conflict
//! copies, and is skipped.

use std::{
    env,
    fmt::Write as _,
    fs,
    path::{Path, PathBuf},
};

use idl::{
    Checked, Limits,
    ast::{self, BaseType, CapQual, MemberKind, Type},
    kernel::{self as k, Memo, Pass, Region, Shape},
    layout,
};
use idl_rt::names::InterfaceRef;

fn main() {
    let manifest = PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    let root = manifest.join("../../interfaces");
    let kernel = root.join("aspis/kernel");
    println!("cargo:rerun-if-changed={}", kernel.display());

    let mut units = Vec::new();
    for f in walk(&kernel) {
        println!("cargo:rerun-if-changed={}", f.display());
        let src = fs::read(&f).unwrap_or_else(|e| panic!("{}: {e}", f.display()));
        let mut resolve = |r: &InterfaceRef<'_>| {
            let p = root
                .join(r.name.replace('.', "/"))
                .join(format!("v{}.idl", r.major));
            fs::read(p).ok()
        };
        let c = idl::check(&src, &mut resolve, &Limits::default())
            .unwrap_or_else(|d| panic!("{}: {d:?}", f.display()));
        // The messages the kernel sends are `[local]`: no calls.
        if c.unit().is_kernel() {
            let n = layout::kernel_number(&c.unit().name)
                .unwrap_or_else(|| panic!("{}: no ADR 0070 number", f.display()));
            units.push((n, c));
        }
    }
    units.sort_by_key(|(n, c)| (*n, c.unit().major()));

    let mut out = String::new();
    let _ = writeln!(
        out,
        "/// The ADR 0070 numbers of the `[kernel]` interfaces, which are the kinds of capability too."
    );
    let _ = writeln!(out, "pub mod kind {{");
    for (n, c) in &units {
        let _ = writeln!(
            out,
            "    pub const {}: u16 = {n:#06x};",
            label(c).to_uppercase()
        );
    }
    let _ = writeln!(
        out,
        "    /// Every kind, with its interface's last name, in number order."
    );
    let _ = writeln!(out, "    pub const ALL: &[(u16, &str)] = &[");
    for (_, c) in &units {
        let _ = writeln!(
            out,
            "        ({}, {:?}),",
            label(c).to_uppercase(),
            label(c)
        );
    }
    let _ = writeln!(out, "    ];\n}}\n");
    let _ = writeln!(
        out,
        "/// Every method of every `[kernel]` interface major, by interface and method number."
    );
    let _ = writeln!(out, "pub static METHODS: &[Method] = &[");
    for (n, c) in &units {
        rows(*n, c, &mut out);
    }
    let _ = writeln!(out, "];");
    let dir = PathBuf::from(env::var_os("OUT_DIR").expect("OUT_DIR"));
    fs::write(dir.join("methods.rs"), out).unwrap_or_else(|e| panic!("methods.rs: {e}"));
}

/// An interface's last name.
fn label(c: &Checked) -> &str {
    c.unit().name.rsplit('.').next().unwrap_or_default()
}

/// The methods of one interface major, in number order.
fn rows(number: u16, c: &Checked, out: &mut String) {
    let memo = Memo::default();
    let (model, u) = (&c.model, c.root);
    let mut methods: Vec<(&ast::Member, &ast::Method)> = c
        .unit()
        .members()
        .iter()
        .filter_map(|m| match &m.kind {
            MemberKind::Method(x) => Some((m, x)),
            _ => None,
        })
        .collect();
    methods.sort_by_key(|(_, m)| m.ordinal);
    for (member, m) in methods {
        let at = format!("{}/{}", label(c), m.name.name);
        let stream = m.results.as_ref().is_some_and(|r| r.stream.is_some());

        let mut words = Vec::new();
        let (mut message, mut receive) = (false, false);
        let mut value = None;
        for p in &m.params {
            let n = &p.name.name;
            if p.ty.optional && !k::is_word(model, u, &p.ty) {
                if stream && n == "after" {
                    words.push((format!("{n}_present"), "Type::Bool".to_owned()));
                    words.push((n.clone(), UINT64.to_owned()));
                } else {
                    // `deadline: u64?`, the one other optional a method
                    // takes (`idl::kernel::optional_ok`).
                    assert_eq!(n, "deadline", "{at}: an optional the table doesn't know");
                    words.push((n.clone(), "Type::Deadline".to_owned()));
                }
                continue;
            }
            match k::classify(model, &memo, u, &p.ty).unwrap_or_else(|e| panic!("{at}: {e}")) {
                Pass::Words(_) => flat(c, n, &p.ty, &mut words),
                Pass::Region(Region::Message) => {
                    message = true;
                    words.push((format!("{n}_info"), "Type::Info".to_owned()));
                }
                Pass::Region(Region::ReceiveSlots) => receive = true,
                Pass::Region(Region::Delivery) => panic!("{at}: a delivery in a request"),
                Pass::Buffer(_) => {
                    assert!(value.is_none(), "{at}: two values in the buffer");
                    value = Some(format!("({n:?}, {})", shape(c, &p.ty)));
                }
            }
        }
        if stream {
            words.push(("offset".to_owned(), UINT64.to_owned()));
        }
        names(
            &at,
            &words,
            &k::in_words(model, &memo, u, &m.params, stream),
        );

        let results = m
            .results
            .as_ref()
            .map(|r| k::results(&r.kind))
            .unwrap_or_default();
        let mut outs = Vec::new();
        let mut buffer_out = stream;
        for (n, t) in &results {
            match k::classify(model, &memo, u, t).unwrap_or_else(|e| panic!("{at}: {e}")) {
                Pass::Words(_) => flat(c, n, t, &mut outs),
                Pass::Region(Region::Delivery) => {
                    buffer_out = true;
                    outs.push((format!("{n}_info"), "Type::Received".to_owned()));
                    outs.push((format!("{n}_badge"), UINT64.to_owned()));
                }
                Pass::Region(_) => panic!("{at}: a request's region in a reply"),
                Pass::Buffer(s) => {
                    buffer_out = true;
                    let bound = || match k::deref_base(model, u, t) {
                        Some(BaseType::Seq(_, b) | BaseType::Bytes(b) | BaseType::String(b)) => {
                            model.bound(u, b).expect("a checked bound")
                        }
                        _ => panic!("{at}: {n} has no bound"),
                    };
                    match s {
                        Shape::Seq => {
                            outs.push((format!("{n}_count"), format!("Type::Uint({:#x})", bound())))
                        }
                        Shape::Octets => outs
                            .push((format!("{n}_length"), format!("Type::Uint({:#x})", bound()))),
                        Shape::Fixed => {}
                    }
                }
            }
        }
        if stream {
            for n in ["position", "written", "length"] {
                outs.push((n.to_owned(), UINT64.to_owned()));
            }
            for n in ["present", "lost"] {
                outs.push((n.to_owned(), "Type::Bool".to_owned()));
            }
        }
        names(&at, &outs, &k::out_words(model, &memo, u, &results, stream));
        // The errors the method declares: their codes as a mask, and each
        // detail field's word, after the results.
        let mut mask = 0u64;
        for e in &m.errors {
            let (code, fields) = c
                .unit()
                .members()
                .iter()
                .find_map(|x| match &x.kind {
                    MemberKind::Error { name, code, fields } if name.name == e.name => {
                        Some((code.value.unwrap_or_default(), fields))
                    }
                    _ => None,
                })
                .unwrap_or_else(|| panic!("{at}: no error {}", e.name));
            let code = u32::try_from(code).expect("an error code");
            mask |= 1u64.checked_shl(code).expect("an error code below 64");
            for f in fields.iter().flatten() {
                outs.push((format!("{}_{}", e.name, f.name.name), "Type::Detail".into()));
            }
        }

        // Its place in the table: how many are written before it.
        let place = out.matches("\n    Method {").count();
        let _ = writeln!(out, "    Method {{");
        let _ = writeln!(out, "        place: {place},");
        let _ = writeln!(
            out,
            "        interface: {number:#06x}, interface_name: {:?}, major: {}, index: {}, name: {:?},",
            label(c),
            c.unit().major(),
            m.ordinal,
            m.name.name
        );
        let _ = writeln!(
            out,
            "        is_static: {}, needs: {:#x}, errors: {mask:#x},",
            ast::has_attr(&member.attrs, "static"),
            idl::rust::requires_bits(&member.attrs)
        );
        let _ = writeln!(
            out,
            "        message: {message}, receive: {receive}, value: {}, buffer_out: {buffer_out},",
            value.map_or("None".into(), |v| format!("Some({v})"))
        );
        for (n, ws) in [("words", &words), ("outs", &outs)] {
            let _ = writeln!(out, "        {n}: &[");
            for (w, t) in ws {
                let _ = writeln!(out, "            Word {{ name: {w:?}, ty: {t} }},");
            }
            let _ = writeln!(out, "        ],");
        }
        let _ = writeln!(out, "    }},");
    }
}

const UINT64: &str = "Type::Uint(0xffffffffffffffff)";

/// Stops the build unless the words walked here are the ABI module's.
fn names(at: &str, words: &[(String, String)], want: &[String]) {
    let have: Vec<&String> = words.iter().map(|(n, _)| n).collect();
    assert_eq!(
        have,
        want.iter().collect::<Vec<_>>(),
        "{at}: the table's words aren't the ABI module's"
    );
}

/// The words of a value that travels in registers: one, or a flattened
/// struct's.
fn flat(c: &Checked, name: &str, t: &Type, out: &mut Vec<(String, String)>) {
    if !k::is_word(&c.model, c.root, t)
        && let Some((_, fields, _)) = k::struct_of(&c.model, c.root, t)
    {
        for f in fields {
            out.push((format!("{name}_{}", f.name.name), word(c, &f.ty)));
        }
        return;
    }
    out.push((name.to_owned(), word(c, t)));
}

/// The table's type of a one-word value.
fn word(c: &Checked, t: &Type) -> String {
    let model = &c.model;
    let base = k::deref_base(model, c.root, t).expect("a checked type");
    match base {
        BaseType::Bool => "Type::Bool".into(),
        BaseType::Int(i) => {
            assert!(!i.signed(), "a signed word: the table has none yet");
            format!("Type::Uint({:#x})", i.range().1)
        }
        BaseType::Slot(i, quals) => {
            let rights = quals.iter().fold(0, |a, (q, _)| {
                a | match q {
                    CapQual::Read => 1,
                    CapQual::Write => 2,
                    CapQual::Grant => 4,
                    CapQual::GrantReply => 8,
                    CapQual::Immutable => 0,
                }
            });
            format!(
                "Type::Slot {{ kind: {:#06x}, rights: {rights:#x}, optional: {} }}",
                layout::kernel_number(&i.name).expect("a kernel object's interface"),
                t.optional
            )
        }
        BaseType::Ref(r) => {
            let id = model.resolve(c.root, r).expect("a checked reference");
            let MemberKind::Enum { flags, values, .. } = &model.member(id).kind else {
                panic!("{} isn't one word", r.name.name);
            };
            let values: Vec<(i128, &str)> = values
                .iter()
                .filter_map(|v| match v {
                    ast::Value::Value { name, value, .. } => {
                        Some((value.value.unwrap_or_default(), name.name.as_str()))
                    }
                    ast::Value::Reserved { .. } => None,
                })
                .collect();
            let list = values
                .iter()
                .map(|(v, n)| format!("({v:#x}, {n:?})"))
                .collect::<Vec<_>>()
                .join(", ");
            format!("Type::{}(&[{list}])", if *flags { "Flags" } else { "Enum" })
        }
        _ => panic!("a type that isn't one word"),
    }
}

/// The table's shape of a value in the IPC buffer.
fn shape(c: &Checked, t: &Type) -> String {
    let (model, u) = (&c.model, c.root);
    if k::is_word(model, u, t) {
        return format!("Shape::Word({})", word(c, t));
    }
    if let Some((_, fields, _)) = k::struct_of(model, u, t) {
        let fields = fields
            .iter()
            .map(|f| format!("({:?}, {})", f.name.name, shape(c, &f.ty)))
            .collect::<Vec<_>>()
            .join(", ");
        return format!("Shape::Struct(&[{fields}])");
    }
    let bound = |b| model.bound(u, b).expect("a checked bound");
    match k::deref_base(model, u, t).expect("a checked type") {
        BaseType::Bytes(b) => format!("Shape::Octets({})", bound(b)),
        BaseType::String(b) => format!("Shape::Text({})", bound(b)),
        BaseType::Seq(e, b) => format!("Shape::Seq(&{}, {})", shape(c, e), bound(b)),
        BaseType::Array(e, b) => format!("Shape::Array(&{}, {})", shape(c, e), bound(b)),
        _ => panic!("a value the buffer doesn't carry"),
    }
}

/// Every `v<M>.idl` under a root, sorted.
fn walk(root: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut dirs = vec![root.to_path_buf()];
    while let Some(d) = dirs.pop() {
        let Ok(entries) = fs::read_dir(&d) else {
            continue;
        };
        for e in entries.flatten() {
            let name = e.file_name().to_string_lossy().into_owned();
            if name.contains(' ') {
                continue;
            }
            let p = e.path();
            if p.is_dir() {
                dirs.push(p);
            } else if name.ends_with(".idl") {
                out.push(p);
            }
        }
    }
    out.sort();
    out
}
